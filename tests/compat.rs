use anyhow::ensure;
use anyhow::{Context as _, Result};
use rusqlite::params;
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

const SUMS: &str = "d5d91537c2f6802115b44a78d1ee73697916ca85299974edce969b3b354eb686";

fn inventory(root: &Path) -> Result<BTreeSet<PathBuf>> {
    let mut files = BTreeSet::new();
    let mut directories = vec![root.to_owned()];
    while let Some(dir) = directories.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                directories.push(entry.path());
            } else {
                ensure!(kind.is_file(), "non-file in release bundle");
                files.insert(entry.path().strip_prefix(root)?.to_owned());
            }
        }
    }
    Ok(files)
}

fn check_digests(root: &Path) -> Result<()> {
    assert!(root.is_dir(), "missing 0.5.1 compatibility bundle");
    let mut files = inventory(root)?;
    assert!(files.remove(Path::new("SHA256SUMS")), "missing SHA256SUMS");
    let sums = fs::read_to_string(root.join("SHA256SUMS"))?;
    assert_eq!(hex::encode(Sha256::digest(sums.as_bytes())), SUMS);
    for line in sums.lines() {
        let (digest, name) = line.split_once("  ").context("invalid SHA256SUMS")?;
        assert!(files.remove(Path::new(name)), "missing bundle file: {name}");
        let bytes = fs::read(root.join(name))?;
        assert_eq!(
            hex::encode(Sha256::digest(bytes)),
            digest,
            "changed bundle file: {name}"
        );
    }
    assert!(files.is_empty(), "extra bundle files: {files:?}");
    Ok(())
}

#[derive(Deserialize)]
struct Map {
    backup: String,
    source_hex: String,
    retained: Vec<i64>,
    destinations: Vec<Site>,
}

#[derive(Deserialize)]
struct Site {
    id: i64,
    kind: String,
    target: String,
    marker_identity: String,
    objects: BTreeMap<String, BTreeMap<String, Object>>,
}

#[derive(Deserialize)]
struct Object {
    digest: String,
    length: usize,
}

fn check_objects(data: &Path, site: &Site) -> Result<()> {
    let current = match site.kind.as_str() {
        "filesystem" => [1, 2, 3, 3, 3],
        "s3" => [1, 2, 2, 3, 5],
        kind => anyhow::bail!("unexpected destination kind {kind}"),
    };
    assert_eq!(site.objects.len(), 2);
    for (set, expected) in [("current", current), ("candidate", [0, 1, 1, 1, 0])] {
        let objects = site.objects.get(set).context("object set")?;
        let root = data.join(set).join(site.id.to_string());
        let mut files = inventory(&root)?;
        for (name, object) in objects {
            assert!(files.remove(Path::new(name)), "{set}: {name}");
            let bytes = fs::read(root.join(name))?;
            assert_eq!(bytes.len(), object.length);
            assert_eq!(blake3::hash(&bytes).to_hex().as_str(), object.digest);
            if name.contains('/') && !name.starts_with("heads/") {
                let (family, _) = name.split_once('/').context("object family")?;
                let shard = object.digest.get(..2).context("shard")?;
                assert_eq!(name, &format!("{family}/{shard}/{}", object.digest));
            }
        }
        assert!(files.is_empty());
        let counts = [
            "destination",
            "heads/",
            "catalog-manifests/",
            "catalog-pieces/",
            "packs/",
        ]
        .map(|prefix| objects.keys().filter(|key| key.starts_with(prefix)).count());
        assert_eq!(counts, expected);
    }
    Ok(())
}

fn check_site(db: &Connection, data: &Path, site: &Site) -> Result<()> {
    check_objects(data, site)?;
    let (kind, barrier): (String, i64) = db.query_one(
        "SELECT kind, prune_barrier_gen FROM Destinations
         WHERE dest_id=? AND target=? AND ident=? AND acked_gen=9 AND floor_gen=9",
        params![site.id, site.target, hex::decode(&site.marker_identity)?],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(kind, site.kind);
    assert_eq!(barrier, if kind == "s3" { 8 } else { 0 });
    for (set, generation) in [("candidate", 1), ("current", 8), ("current", 9)] {
        let (head, state, retained): (Vec<u8>, Option<Vec<u8>>, bool) = db.query_one(
            "SELECT head_digest, state_digest, retained FROM PublicationHeads
             WHERE dest_id=? AND gen=? AND state='acknowledged'
             AND (NOT retained OR (closure_valid AND prune_proof))",
            (site.id, generation),
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let bytes = fs::read(data.join(format!("{set}/{}/heads/{generation}", site.id)))?;
        assert_eq!(blake3::hash(&bytes).as_bytes().as_slice(), head);
        assert_eq!(retained, generation != 1);
        assert_eq!(bytes.len(), if retained { 332 } else { 146 });
        if retained {
            let path = data.join(format!(".t.publish/{generation}.{}.state", site.id));
            assert_eq!(
                blake3::hash(&fs::read(path)?).as_bytes().as_slice(),
                state.context("state digest")?
            );
        }
    }
    let current = site.objects.get("current").context("current")?;
    let mut copies = db.prepare(
        "SELECT lower(hex(p.hash)), p.len, pc.state FROM Packs p
         JOIN PackCopies pc USING(pack_id) WHERE pc.dest_id=?",
    )?;
    let mut rows = copies.query([site.id])?;
    let mut states = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let hash: String = row.get(0)?;
        let state: String = row.get(2)?;
        let name = format!("packs/{}/{hash}", hash.get(..2).context("pack shard")?);
        let length = usize::try_from(row.get::<_, i64>(1)?)?;
        assert_eq!(
            current.get(&name).map(|o| o.length),
            (state != "deleted").then_some(length)
        );
        *states.entry(state).or_insert(0) += 1;
    }
    let old = if kind == "s3" { "retiring" } else { "deleted" };
    assert_eq!(
        states,
        BTreeMap::from([(old.to_owned(), 2), ("uploaded".to_owned(), 3)])
    );
    Ok(())
}

#[test]
fn release_051_bundle_is_intact_and_has_interrupted_prune() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/compat/0.5.1");
    check_digests(&root)?;
    let data = root.join("data");
    let map: Map = serde_json::from_slice(&fs::read(data.join("address.json"))?)?;
    assert_eq!(map.backup, "t");
    let db = Connection::open_with_flags(data.join("t.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let number = |sql: &str| db.query_one(sql, [], |r| r.get::<_, i64>(0));
    assert_eq!(number("PRAGMA user_version")?, 48);
    assert_eq!(
        db.query_one("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))?,
        "delete"
    );
    let source: Vec<u8> = db.query_one("SELECT path FROM config_directories", [], |r| r.get(0))?;
    assert_eq!(hex::encode(source), map.source_hex);
    assert_eq!(number("SELECT count(*) FROM Recipients")?, 2);
    assert_eq!(
        number("SELECT count(*) FROM Recipients WHERE state='active'")?,
        2
    );
    assert_eq!(number("SELECT count(slot) FROM Recipients")?, 1);
    assert_eq!(number("SELECT count(*) FROM Keys WHERE NOT retired")?, 7);
    assert_eq!(
        number(
            "SELECT count(*) FROM KeyWraps JOIN Keys USING(key_id)
             JOIN Recipients USING(recipient_id) WHERE NOT retired"
        )?,
        14
    );
    assert_eq!(number("SELECT count(*) FROM Destinations")?, 2);
    assert_eq!(
        map.destinations
            .iter()
            .map(|d| d.kind.as_str())
            .collect::<Vec<_>>(),
        ["filesystem", "s3"]
    );
    for site in &map.destinations {
        check_site(&db, &data, site)?;
    }
    let kept = db
        .prepare(
            "SELECT version_id FROM Versions
                  WHERE completed_at IS NOT NULL AND NOT pruned ORDER BY version_id",
        )?
        .query_map([], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert_eq!(kept, [2, 3, 4, 6]);
    assert_eq!(map.retained, kept);
    assert_eq!(
        number("SELECT count(*) FROM Versions WHERE pruned AND version_id IN (1,5)")?,
        2
    );
    assert_eq!(number("SELECT count(*) FROM VersionSeals")?, 8);
    assert_eq!(
        number("SELECT count(*) FROM DeleteIntents WHERE active AND state='pending'")?,
        2
    );
    assert_eq!(
        number(
            "SELECT count(*) FROM DeleteIntents i JOIN Destinations d USING(ident)
             JOIN PackCopies pc USING(dest_id) JOIN Packs p USING(pack_id)
             WHERE i.kind='pack' AND i.active AND i.state='pending' AND NOT i.confirmed
               AND d.kind='s3' AND pc.state='retiring' AND p.hash=i.hash AND p.len=i.object_len
               AND i.barrier_gen=d.prune_barrier_gen AND pc.retired_gen<=i.barrier_gen"
        )?,
        2
    );
    Ok(())
}
