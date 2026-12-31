use super::*;
use std::time::Instant;

const ENTRIES: i64 = 1_000_000;
const PER_PACK: i64 = 1_000;

/// A catalog of one completed version with a million files, each of its own
/// content of one chunk, in packs of a thousand chunks, all of them at the
/// first destination and half of them at the second.
fn large_catalog(cfg: &Path) -> Result<()> {
    drop(SqliteCatalog::initialize(&cfg.join("t.db"))?);
    let mut conn = Connection::open(cfg.join("t.db"))?;
    let tx = conn.transaction()?;
    tx.execute_batch(&format!(
        "INSERT INTO Destinations (dest_id, kind, target, ident, floor_gen, floor_head) VALUES
            (1, 'filesystem', '/mnt/a', randomblob(16), 2, zeroblob(32)),
            (2, 'filesystem', '/mnt/b', randomblob(16), 2, zeroblob(32));
         UPDATE Generations SET copies_changed_gen = 1;
         INSERT INTO Format1Publications (gen, term, term_salt, epoch, parent, published_at,
                                          latest_version, image_commitment, acknowledged)
             VALUES (2, 1, zeroblob(32), 1, zeroblob(32), 0, 1, randomblob(32), 1);
         INSERT INTO Format1PublicationHeads (dest_id, gen, head_hash, state)
             VALUES (1, 2, zeroblob(32), 'acknowledged'), (2, 2, zeroblob(32), 'acknowledged');
         INSERT INTO Versions (version_id, started_at, scanned_at, completed_at, created_gen, needs_gen, system)
             VALUES (1, 1700000000, 1700000000, 1700000000, 1, 1, 'linux');
         INSERT INTO Paths (path_id, path) VALUES (1, CAST('/src' AS BLOB));
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {ENTRIES})
         INSERT INTO Chunks (chunk_id, hash, size) SELECT i, randomblob(32), 1000 FROM n;
         INSERT INTO Contents (content_id, form, chunk_id, size, chunks, profile)
             SELECT chunk_id, 1, chunk_id, 1000, 1, 1 FROM Chunks;
         INSERT INTO ContentChunks (content_id, seq, chunk_id, offset)
             SELECT chunk_id, 0, chunk_id, 0 FROM Chunks;
         INSERT INTO Entries (path_id, name, kind, content_id, first_version, size, mode,
                              uid, gid, mtime_sec, mtime_nsec, state)
             SELECT 1, CAST(chunk_id AS BLOB), 'file', chunk_id, 1, size, 420, 0, 0, 0, 0, 0
             FROM Chunks;
         INSERT INTO SessionIdents (ident) VALUES (x'03030303030303030303030303030303');
         INSERT INTO Sessions (session_id, ident, created_at, term, epoch)
             VALUES (1, x'03030303030303030303030303030303', 0, 1, 1);
         WITH RECURSIVE n(i) AS (
             SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {ENTRIES} / {PER_PACK})
         INSERT INTO Keys (key_id, ident, session_id) SELECT i, randomblob(16), 1 FROM n;
         INSERT INTO Packs (pack_id, hash, len, body_len) SELECT key_id, randomblob(32), 1000000, 1000000 FROM Keys;
         INSERT INTO Encodings (enc_id, chunk_id, key_id, seq, codec, enc_len, enc_hash)
             SELECT chunk_id, chunk_id, (chunk_id - 1) / {PER_PACK} + 1,
                    (chunk_id - 1) % {PER_PACK}, 0, 1000, zeroblob(32)
             FROM Chunks;
         INSERT INTO PackEntries (pack_id, offset, enc_id)
             SELECT key_id, seq * 1000, enc_id FROM Encodings;
         INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen)
             SELECT pack_id, 1, 'uploaded', 1 FROM Packs;
         INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen)
             SELECT pack_id, 2, 'uploaded', 1 FROM Packs WHERE pack_id % 2 = 0;
         INSERT INTO HeldVersions (version_id, dest_id, seal_gen) VALUES (1, 1, 1), (1, 2, 1);"
    ))?;
    tx.commit()?;
    Ok(())
}

/// The resident set of this process now, and the highest since
/// `reset_peak` (`VmRSS`, `VmHWM`), in bytes.
fn memory() -> Result<(u64, u64)> {
    let status = fs::read_to_string("/proc/self/status")?;
    let field = |name: &str| -> Result<u64> {
        let line = status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .context("no such field")?;
        let kib: u64 = line
            .split_whitespace()
            .next()
            .context("no value")?
            .parse()?;
        Ok(kib * 1024)
    };
    Ok((field("VmRSS:")?, field("VmHWM:")?))
}

/// Let the highest resident set start again from the present one.
fn reset_peak() -> Result<()> {
    fs::write("/proc/self/clear_refs", "5")?;
    Ok(())
}

fn measure(cfg: &Path, case: &str) -> Result<Report> {
    reset_peak()?;
    let (before, _) = memory()?;
    let started = Instant::now();
    let report = status(cfg, "t", 1_700_000_060, None, None)?;
    let elapsed = started.elapsed();
    let (_, peak) = memory()?;
    eprintln!(
        "status, {case}: {elapsed:?}, resident {before} bytes before, peak {peak} bytes ({} \
         bytes more)",
        peak.saturating_sub(before)
    );
    Ok(report)
}

#[test]
#[ignore = "manual scale measurement: a million entries, one chunk each"]
fn status_at_one_million_entries() -> Result<()> {
    let root = TempRoot::new()?;
    let started = Instant::now();
    large_catalog(root.path())?;
    eprintln!("catalog built in {:?}", started.elapsed());

    let held = measure(root.path(), "every destination holds the latest version")?;
    assert!(held.ok(), "{:?}", held.reasons);
    assert!(
        held.catalog
            .destinations
            .iter()
            .all(|d| d.coverage.is_none())
    );

    Connection::open(root.path().join("t.db"))?
        .execute("DELETE FROM HeldVersions WHERE dest_id = 2", [])?;
    let behind = measure(root.path(), "the second destination behind")?;
    let coverage = behind
        .catalog
        .destinations
        .get(1)
        .and_then(|d| d.coverage)
        .context("the second destination is counted")?;
    assert_eq!(coverage.owed_chunks, 500_000);
    assert_eq!(coverage.held_chunks, 500_000);
    Ok(())
}
