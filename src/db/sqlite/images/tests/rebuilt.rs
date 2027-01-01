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

/// Every combination that a capture can write, and those that the catalog
/// makes of them: an access ACL no longer confirmed, no look at all, and names
/// carried from the same and from another system. Only files and directories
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
            for same_system in [true, false] {
                let name = format!("carried-{index}-{same_system}");
                let entry = fixture.found(&name, case.directory, first)?;
                attributes::record_look(&fixture.db, entry, &case.look)?;
                carried.push((entry, same_system));
                labels.insert(
                    name,
                    format!("{}; carried, same system {same_system}", case.label),
                );
            }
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
    for (entry, same_system) in carried {
        history::carry_entry(&fixture.db, second, entry, same_system)?;
    }
    tx.commit()?;
    attributes::check(&fixture.db)?;

    let again = rebuilt(&fixture)?;
    let mut named = BTreeMap::new();
    let mut wrong = Vec::new();
    for version in [first, second] {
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
