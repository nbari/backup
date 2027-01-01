//! What a restore reads from a rebuilt catalog, beside what it reads from the
//! catalog that captured.

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::{
    db::sqlite::{RestoreAttributes, attributes, history},
    format1::tree::Generation,
    utils::attributes::{ABSENT, RECORDED, UNKNOWN, test_matrix},
};

/// Publish the catalog of `fixture` and rebuild one from its images.
fn rebuilt(fixture: &Fixture) -> Result<SqliteCatalog> {
    let pair = admitted(fixture.dir.path(), &fixture.build(6, true)?)?;
    let path = fixture.dir.path().join("rebuilt.db");
    fs::write(&path, b"")?;
    rebuild(&path, &pair, Generation::new(4)?)?;
    SqliteCatalog::open(&path)
}

fn lost_file() -> Result<Fixture> {
    let f = Fixture::new()?;
    f.entry(1, b"lost", f.version()?, 0)?;
    f.db.execute_batch(
        "INSERT INTO Chunks(hash,size) VALUES(randomblob(32),8);
         INSERT INTO Contents(form,chunk_id,size,chunks,profile) VALUES(1,1,8,1,1);
         UPDATE Entries SET content_id=2,size=8;
         INSERT INTO LostChunks VALUES(1,-9000000000,1);",
    )?;
    Ok(f)
}

#[test]
fn rebuild_refuses_a_live_chunk_without_a_map_or_accepted_loss() -> Result<()> {
    let f = lost_file()?;
    let mut images = f.build(1, true)?;
    Connection::open(&images.content.path)?.execute("DELETE FROM LostChunks", [])?;
    images.content.digest = mark::fingerprint(&images.content.path)?.digest;
    let pair = admitted(f.dir.path(), &images)?;
    let file = tempfile::NamedTempFile::new_in(f.dir.path())?;
    let error = rebuild(file.path(), &pair, Generation::new(4)?)
        .err()
        .context("rebuilt an unacknowledged gap")?;
    assert!(
        error.to_string().contains("no location or accepted loss"),
        "{error:#}"
    );
    assert_eq!(file.as_file().metadata()?.len(), 0);
    Ok(())
}

#[test]
fn compact_and_rebuild_keep_every_lost_place_or_none() -> Result<()> {
    for places in [0, 2] {
        let f = lost_file()?;
        for _ in 0..places {
            pack(&f.db, &[(encoding(&f.db, 1, 8)?, 24)])?;
        }
        let locations = |db: &Connection| -> Result<Vec<Vec<rusqlite::types::Value>>> {
            let mut query = db.prepare(
                "SELECT p.pack_id,p.hash,p.len,p.body_len,m.offset,e.*,k.ident,s.*,w.recipient_id,w.enc,w.wrapped
                 FROM Packs p JOIN PackEntries m USING(pack_id) JOIN Encodings e USING(enc_id)
                 JOIN Keys k USING(key_id) JOIN Sessions s USING(session_id)
                 JOIN SessionWraps w USING(session_id) ORDER BY p.pack_id",
            )?;
            let columns = query.column_count();
            Ok(query
                .query_map([], |r| (0..columns).map(|i| r.get(i)).collect())?
                .collect::<rusqlite::Result<_>>()?)
        };
        let first = f.build(1, false)?;
        let expected = locations(&Connection::open(&first.content.path)?)?;
        assert_eq!(expected.len(), places);
        let again = rebuilt(&f)?;
        assert_eq!(
            locations(&Connection::open(&first.content.path)?)?,
            expected
        );
        let db = again.pool.get()?;
        assert_eq!(locations(&db)?, expected);
        let orphans = again.orphan_packs_page(0)?;
        assert_eq!(orphans.len(), places);
        assert_eq!(
            db.query_one("SELECT shown_version FROM LostChunks", [], |r| r
                .get::<_, i64>(0))?,
            1
        );
        assert_eq!(again.loss_candidates(0)?.len(), places);
        for orphan in orphans {
            again.reclaim_orphan_pack(orphan.id)?;
        }
        assert_eq!(again.loss_candidates(0)?.len(), places);
        assert_eq!(locations(&db)?, expected);
        assert_eq!(
            db.query_one("SELECT accepted_at FROM LostChunks", [], |r| r
                .get::<_, i64>(0))?,
            -9_000_000_000
        );
        assert_eq!(
            db.query_one("SELECT count(*) FROM PackCopies", [], |r| r
                .get::<_, i64>(0))?,
            0
        );
    }
    Ok(())
}

impl Fixture {
    fn found(&self, name: &str, directory: bool, version: i64) -> Result<i64> {
        let id = if directory {
            self.db.query_one(
                "INSERT INTO Entries(path_id,name,kind,first_version,mode,uid,gid,
                     mtime_sec,mtime_nsec)
                 VALUES(1,?,'dir',?,0,1,2,-8,67) RETURNING entry_id",
                params![name.as_bytes(), version],
                |r| r.get(0),
            )?
        } else {
            self.entry(1, name.as_bytes(), version, 0)?
        };
        self.db.execute(
            "UPDATE Entries SET mode=? WHERE entry_id=?",
            params![test_matrix::MODE, id],
        )?;
        Ok(id)
    }
}

/// What a restore of `version` reads of the attributes of each name.
fn read(catalog: &SqliteCatalog, version: i64) -> Result<BTreeMap<String, RestoreAttributes>> {
    let found = catalog
        .restore_snapshot("test", Some(version), None)?
        .context("No version")?;
    let files = found
        .files
        .iter()
        .map(|file| (file.path.as_path(), file.extended));
    let directories = found.others.iter().map(|other| {
        (
            other.path.as_path(),
            found
                .directory_attributes
                .get(&other.path)
                .copied()
                .unwrap_or_default(),
        )
    });
    files
        .chain(directories)
        .map(|(path, attrs)| {
            let name = path.file_name().context("No name")?;
            Ok((name.to_string_lossy().into_owned(), attrs))
        })
        .collect()
}

/// Where a rebuilt catalog may differ. Each is narrower than what was
/// captured, and none takes what is unknown as absent.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Difference {
    /// The image says that something was lost, not why: the bits of a loss
    /// come back as one that was not read. It is told the same, and the next
    /// run records the entry once more.
    Reason,
    /// A directory has one state for both ACLs. Without an item in the set, the
    /// one that was observed absent beside a lost one is lost as well.
    AbsentAccess,
    /// The same for a default ACL observed absent beside a lost access ACL.
    AbsentDefault,
}

fn differences(captured: RestoreAttributes, rebuilt: RestoreAttributes) -> Vec<Difference> {
    let mut found = Vec::new();
    let mut same = rebuilt;
    let acls = |attrs: RestoreAttributes| (i64::from(attrs.access), i64::from(attrs.default));
    if captured.missing != rebuilt.missing && captured.missing != 0 && rebuilt.missing != 0 {
        found.push(Difference::Reason);
        same.missing = captured.missing;
    }
    if acls(rebuilt) == (UNKNOWN, UNKNOWN) {
        if acls(captured) == (ABSENT, UNKNOWN) {
            found.push(Difference::AbsentAccess);
            same.access = captured.access;
        } else if acls(captured) == (UNKNOWN, ABSENT) {
            found.push(Difference::AbsentDefault);
            same.default = captured.default;
        }
    }
    if same == captured { found } else { Vec::new() }
}

/// What the catalog has on record of the attributes of an entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Recorded {
    set: Option<i64>,
    capture: i64,
    acls: [i64; 2],
    missing: i64,
    system: Option<i64>,
    states: [i64; 2],
}

impl Recorded {
    /// What is left of it on another system: what was recorded or unknown is
    /// lost, and where nothing was, it is an entry that nobody looked at.
    fn carried_to(self, system: i64) -> Self {
        let [plain, acl] = self.states;
        let plain_lost = plain == 1 || plain == 3;
        let acl_lost = self.acls.into_iter().any(|acl| acl >= RECORDED);
        if !plain_lost && !acl_lost {
            return Self {
                set: None,
                capture: 0,
                acls: [0; 2],
                missing: 0,
                system: None,
                states: [4; 2],
            };
        }
        Self {
            set: None,
            capture: 2,
            acls: self
                .acls
                .map(|acl| if acl >= RECORDED { UNKNOWN } else { acl }),
            missing: 2,
            system: Some(system),
            states: [
                if plain_lost { 3 } else { plain },
                if acl_lost { 3 } else { acl },
            ],
        }
    }
}

fn recorded(db: &Connection, version: i64) -> Result<BTreeMap<String, Recorded>> {
    Ok(db
        .prepare(
            "SELECT CAST(name AS TEXT),attrs_id,attrs_capture,access_acl,default_acl,
                    attrs_missing,attrs_system,attrs_state,acl_state
             FROM Entries LEFT JOIN Ends USING (entry_id)
             WHERE first_version<=?1 AND (last_version IS NULL OR last_version>=?1)",
        )?
        .query_map([version], |r| {
            Ok((
                r.get(0)?,
                Recorded {
                    set: r.get(1)?,
                    capture: r.get(2)?,
                    acls: [r.get(3)?, r.get(4)?],
                    missing: r.get(5)?,
                    system: r.get(6)?,
                    states: [r.get(7)?, r.get(8)?],
                },
            ))
        })?
        .collect::<rusqlite::Result<_>>()?)
}

/// Carry every entry to a new version of `system`.
fn carry_all(fixture: &Fixture, system: &str, same_system: bool) -> Result<i64> {
    let version = fixture.version()?;
    fixture.db.execute(
        "UPDATE Versions SET system=? WHERE version_id=?",
        params![system, version],
    )?;
    let active = fixture
        .db
        .prepare("SELECT entry_id FROM Entries WHERE is_active=1")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<i64>>>()?;
    for entry in active {
        history::carry_entry(&fixture.db, version, entry, same_system)?;
    }
    Ok(version)
}

/// Carry every entry of the version `before` to another system, once more
/// there, and back, and compare what is left each time.
fn carry_across(
    fixture: &Fixture,
    before: i64,
    labels: &BTreeMap<String, String>,
) -> Result<[i64; 3]> {
    let other = carry_all(fixture, "freebsd", false)?;
    let again_there = carry_all(fixture, "freebsd", true)?;
    let back = carry_all(fixture, "linux", false)?;
    let before = recorded(&fixture.db, before)?;
    let there = recorded(&fixture.db, other)?;
    assert_eq!(before.len(), labels.len());
    for (name, before) in &before {
        assert_eq!(
            there.get(name),
            Some(&before.carried_to(3)),
            "{}, then carried to another system",
            labels.get(name).map_or("?", String::as_str)
        );
    }
    assert_eq!(recorded(&fixture.db, again_there)?, there);
    let home = there
        .into_iter()
        .map(|(name, there)| (name, there.carried_to(1)))
        .collect();
    assert_eq!(recorded(&fixture.db, back)?, home);
    Ok([other, again_there, back])
}

/// Every combination that a capture can write, and those that the catalog
/// makes of them: an access ACL no longer confirmed, no look at all, and names
/// carried on the same system; then all of these carried to another system,
/// once more there, and back. Only files and directories
/// have them: `attributes::check` refuses a look at any other kind.
#[test]
fn a_rebuilt_catalog_reads_as_the_one_that_captured() -> Result<()> {
    let fixture = Fixture::new()?;
    let first = fixture.version()?;
    let mut labels = BTreeMap::new();
    let tx = fixture.db.unchecked_transaction()?;
    let mut seen = BTreeSet::new();
    let mut carried = Vec::new();
    for (index, case) in test_matrix::cases().into_iter().enumerate() {
        let name = format!("look-{index}");
        let entry = fixture.found(&name, case.directory, first)?;
        let attrs = attributes::record_look(&fixture.db, entry, &case.look)
            .with_context(|| case.label.clone())?;
        let kind = (
            (case.directory, attrs.id, attrs.attrs_state, attrs.acl_state),
            (attrs.access, attrs.default, attrs.state, attrs.missing),
        );
        if seen.insert(kind) {
            let name = format!("carried-{index}");
            let entry = fixture.found(&name, case.directory, first)?;
            attributes::record_look(&fixture.db, entry, &case.look)?;
            carried.push(entry);
            labels.insert(name, format!("{}; carried on its system", case.label));
            let name = format!("unconfirmed-{index}");
            let entry = fixture.found(&name, case.directory, first)?;
            attrs
                .access_unconfirmed(&fixture.db, case.directory)?
                .write(&fixture.db, entry, &mut attributes::Sets::default())?;
            labels.insert(name, format!("{}; then not confirmed", case.label));
        }
        labels.insert(name, case.label);
    }
    for directory in [false, true] {
        let name = format!("never-{directory}");
        fixture.found(&name, directory, first)?;
        labels.insert(name, format!("never looked at, directory {directory}"));
        let name = format!("never-unconfirmed-{directory}");
        let entry = fixture.found(&name, directory, first)?;
        attributes::Metadata::default()
            .access_unconfirmed(&fixture.db, directory)?
            .write(&fixture.db, entry, &mut attributes::Sets::default())?;
        labels.insert(
            name,
            format!("never looked at, then not confirmed, directory {directory}"),
        );
    }
    let second = fixture.version()?;
    for entry in carried {
        history::carry_entry(&fixture.db, second, entry, true)?;
    }
    attributes::check(&fixture.db)?;
    let [other, again_there, back] = carry_across(&fixture, second, &labels)?;
    tx.commit()?;
    attributes::check(&fixture.db)?;

    let again = rebuilt(&fixture)?;
    let mut named = BTreeMap::new();
    let mut wrong = Vec::new();
    for version in [first, second, other, again_there, back] {
        let (captured, rebuilt) = (read(&fixture.catalog, version)?, read(&again, version)?);
        assert_eq!(captured.len(), labels.len());
        assert!(captured.keys().eq(rebuilt.keys()));
        for ((name, captured), rebuilt) in captured.into_iter().zip(rebuilt.into_values()) {
            let found = differences(captured, rebuilt);
            if captured != rebuilt && found.is_empty() {
                wrong.push(format!(
                    "{}:\n    captured {captured:?}\n    rebuilt  {rebuilt:?}",
                    labels.get(&name).map_or("?", String::as_str)
                ));
            }
            for difference in found {
                *named.entry(difference).or_insert(0_usize) += 1;
            }
            assert!(
                i64::from(captured.access) != RECORDED || rebuilt.access == captured.access,
                "a recorded access ACL is not given: {name}"
            );
        }
    }
    println!("named: {named:?}; without a name: {}", wrong.len());
    assert!(
        wrong.is_empty(),
        "{} differ without a name, such as\n{}",
        wrong.len(),
        wrong
            .iter()
            .step_by(wrong.len().div_ceil(12).max(1))
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    attributes::check(&*again.pool.get()?)?;
    // A reason that no longer applies is taken off the list.
    assert!(named.keys().eq(&[
        Difference::Reason,
        Difference::AbsentAccess,
        Difference::AbsentDefault,
    ]));
    Ok(())
}

/// A rebuild takes an ACL state of 4 as unknown on an entry that was looked
/// at otherwise. It is lost on another system as well, not unseen.
#[test]
fn an_acl_unknown_without_its_state_is_lost_on_another_system() -> Result<()> {
    let fixture = Fixture::new()?;
    let first = fixture.version()?;
    for (name, directory) in [("file", false), ("directory", true)] {
        let entry = fixture.found(name, directory, first)?;
        fixture.db.execute(
            "UPDATE Entries SET attrs_state=0,acl_state=4,attrs_capture=2,attrs_missing=2,
                 attrs_system=1,access_acl=3,default_acl=? WHERE entry_id=?",
            params![if directory { UNKNOWN } else { 0 }, entry],
        )?;
    }
    let other = carry_all(&fixture, "freebsd", false)?;
    let there = recorded(&fixture.db, other)?;
    assert_eq!(there.len(), 2);
    for (name, before) in recorded(&fixture.db, first)? {
        assert_eq!(there.get(&name), Some(&before.carried_to(3)), "{name}");
    }
    Ok(())
}

/// What a catalog tells of its versions and of packs without a copy.
fn told(catalog: &SqliteCatalog, kept: i64, pruned: i64) -> Result<Vec<String>> {
    let db = Connection::open(catalog.db_path())?;
    let mut told: Vec<String> = [kept, pruned, kept - 1, kept + 1, 0, -1]
        .into_iter()
        .map(|version| match catalog.completed_version("t", version) {
            Ok(version) => format!("version {version}"),
            Err(err) => err.to_string(),
        })
        .collect();
    told.push(
        db.query_one(crate::db::sqlite::status::VERSION_COUNTS, [], |r| {
            Ok(format!(
                "{} completed, {} pruned",
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?
            ))
        })?,
    );
    let orphaned = db
        .prepare("SELECT orphaned FROM Packs ORDER BY pack_id")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<i64>>>()?;
    told.push(format!("orphaned {orphaned:?}"));
    Ok(told)
}

/// Versions that are gone, what could not be read and packs without a copy
/// are told the same after a rebuild.
#[test]
fn a_rebuilt_catalog_tells_pruned_versions_unread_kinds_and_orphans() -> Result<()> {
    use crate::db::sqlite::UnreadKind;

    let fixture = Fixture::new()?;
    let db = &fixture.db;
    let first = fixture.version()?;
    // A run that was stopped keeps its row, so it is not told as pruned.
    db.execute(
        "INSERT INTO Versions(started_at,system,created_gen,needs_gen) VALUES(1,'linux',1,1)",
        [],
    )?;
    let second = fixture.version()?;
    let gone = fixture.entry(1, b"gone", first, 0)?;
    fixture.end(gone, first)?;
    fixture.entry(1, b"kept", second, 0)?;
    fixture.prune(first, 4)?;
    let enoent = i64::from(libc::ENOENT);
    let reasons = [
        (UnreadKind::Other, 0),
        (UnreadKind::Other, enoent),
        (UnreadKind::Other, i64::from(libc::EACCES)),
        (UnreadKind::Other, -1),
        (UnreadKind::Vanished, enoent),
        (UnreadKind::Mount, 0),
        (UnreadKind::Mount, enoent),
    ];
    for (index, (kind, code)) in reasons.into_iter().enumerate() {
        db.execute(
            "INSERT INTO UnreadRoots(version_id,path,subtree,reason_code,detail,unread_kind)
             VALUES(?,?,1,?,'why',?)",
            params![second, format!("/d/{index}").as_bytes(), code, kind as u8],
        )?;
    }
    db.execute_batch(
        "INSERT INTO Destinations(kind,target,ident) VALUES
             ('filesystem','/a',zeroblob(16)),('filesystem','/b',randomblob(16));
         INSERT INTO Chunks(hash,size) VALUES(randomblob(32),13);",
    )?;
    let copies: [&[(i64, &str)]; 4] = [
        &[],
        &[(1, "verified")],
        &[(1, "deleted")],
        &[(1, "deleted"), (2, "uploaded")],
    ];
    for states in copies {
        let encoding = encoding(db, 1, 13)?;
        let pack = pack(db, &[(encoding, 29)])?;
        for (dest, state) in states {
            db.execute(
                "INSERT INTO PackCopies(pack_id,dest_id,state,recorded_gen,retired_gen)
                 VALUES(?1,?2,?3,1,CASE WHEN ?3='deleted' THEN 1 END)",
                params![pack, dest, state],
            )?;
        }
        let counted = states.iter().any(|(_, state)| *state != "deleted");
        db.execute(
            "UPDATE Packs SET orphaned=? WHERE pack_id=?",
            params![!counted, pack],
        )?;
    }

    let again = rebuilt(&fixture)?;
    let expected = [
        "version 3",
        "Backup \"t\" has no version 1: version 1 was removed by prune.",
        "Backup \"t\" has no version 2.",
        "Backup \"t\" has no version 4.",
        "Backup \"t\" has no version 0.",
        "Backup \"t\" has no version -1.",
        "1 completed, 1 pruned",
        "orphaned [1, 0, 1, 0]",
    ];
    let mut wrong = Vec::new();
    for (which, catalog) in [("captured", &fixture.catalog), ("rebuilt", &again)] {
        for (told, expected) in told(catalog, second, first)?.iter().zip(expected) {
            if told != expected {
                wrong.push(format!("{which}: {told}, not {expected}"));
            }
        }
    }
    let captured = fixture.catalog.unread_roots(second)?;
    assert_eq!(captured.len(), reasons.len());
    for (captured, rebuilt) in captured.iter().zip(again.unread_roots(second)?) {
        if *captured != rebuilt {
            wrong.push(format!("captured {captured:?}\n    rebuilt  {rebuilt:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    Ok(())
}
