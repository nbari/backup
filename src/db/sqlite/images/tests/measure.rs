use super::*;
use std::{io::Read as _, time::Instant};

const FILES: i64 = 100_000;
const VERSIONS: i64 = 400;

#[test]
#[ignore = "scale measurement with 100,000 files and 400 image builds"]
fn bounded_history() -> Result<()> {
    let f = Fixture::new()?;
    let start = Instant::now();
    seed_history(&f, FILES)?;
    let append_versions = std::env::var("BACKUP_IMAGE_MEASURE_TAIL")
        .ok()
        .map_or(Ok(VERSIONS - 1), |n| n.parse::<i64>())?;
    ensure!(
        (1..VERSIONS).contains(&append_versions),
        "Invalid measurement tail"
    );
    let base = VERSIONS - append_versions;
    for n in 2..=base {
        change_files(&f, n, FILES)?;
    }
    let setup = start.elapsed();
    let first_build = Instant::now();
    let initial = f.build(base, false)?;
    println!(
        "full build at version {base} {:.3}s, setup {:.3}s, {} + {} bytes",
        first_build.elapsed().as_secs_f64(),
        setup.as_secs_f64(),
        initial.names.length,
        initial.content.length
    );
    let mut previous = [
        page_hashes(&initial.names.path)?,
        page_hashes(&initial.content.path)?,
    ];
    let start = Instant::now();
    let mut seconds = 0.0;
    let mut bytes = Vec::new();
    for n in base + 1..=VERSIONS {
        change_files(&f, n, FILES)?;
        let at = Instant::now();
        let next = f.build(n, false)?;
        seconds += at.elapsed().as_secs_f64();
        assert!(!next.names.rebuilt && !next.content.rebuilt);
        let mut per_version = 0;
        for (old, image) in previous.iter_mut().zip([&next.names, &next.content]) {
            let new = page_hashes(&image.path)?;
            per_version += new
                .iter()
                .enumerate()
                .filter(|(i, page)| old.get(*i) != Some(*page))
                .count()
                * 4096;
            *old = new;
        }
        bytes.push(per_version);
        if n % 50 == 0 {
            println!(
                "version {n} elapsed {:.1}s last changed {per_version} bytes",
                start.elapsed().as_secs_f64()
            );
        }
    }
    bytes.sort_unstable();
    #[allow(clippy::cast_precision_loss)]
    let mean = bytes.iter().sum::<usize>() as f64 / bytes.len() as f64;
    #[allow(clippy::cast_precision_loss)]
    let mean_time = seconds / append_versions as f64;
    println!(
        "{append_versions} appends, build mean {mean_time:.3}s, total {:.1}s, bytes per version min {} median {} mean {mean:.0} max {}",
        start.elapsed().as_secs_f64(),
        bytes.first().context("Missing minimum")?,
        bytes.get(bytes.len() / 2).context("Missing median")?,
        bytes.last().context("Missing maximum")?
    );
    Ok(())
}

pub(super) fn seed_history(f: &Fixture, files: i64) -> Result<()> {
    let first = f.version()?;
    f.db.execute_batch("BEGIN")?;
    f.db.execute(
        "WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i<?)
         INSERT INTO Chunks(hash,size) SELECT randomblob(32),4096 FROM ids",
        [files],
    )?;
    f.db.execute_batch(
        "INSERT INTO Contents(form,chunk_id,size,chunks,profile)
         SELECT 1,chunk_id,4096,1,1 FROM Chunks ORDER BY chunk_id;
         INSERT INTO Entries(path_id,name,kind,content_id,size,first_version,mode,uid,gid,mtime_sec,mtime_nsec)
         SELECT 1,CAST(printf('file-%06d',chunk_id) AS BLOB),'file',content_id,4096,1,420,1000,1000,0,0
         FROM Contents WHERE chunk_id IS NOT NULL ORDER BY content_id;",
    )?;
    for at in (1..=files).step_by(1000) {
        batch(&f.db, at, 1000)?;
    }
    f.db.execute_batch("COMMIT")?;
    assert_eq!(first, 1);
    Ok(())
}

pub(super) fn change_files(f: &Fixture, n: i64, files: i64) -> Result<()> {
    let v = f.version()?;
    f.db.execute_batch("BEGIN")?;
    let first_chunk = files + (n - 2) * 10 + 1;
    for i in 0..10 {
        let name = format!("file-{:06}", 1 + ((n * 10 + i) * 67) % files).into_bytes();
        let id: i64 = f.db.query_one(
            "SELECT entry_id FROM Entries WHERE path_id=1 AND name=? AND is_active=1",
            [&name],
            |r| r.get(0),
        )?;
        f.end(id, v - 1)?;
        let chunk: i64 = f.db.query_one(
            "INSERT INTO Chunks(hash,size) VALUES(randomblob(32),4096) RETURNING chunk_id",
            [],
            |r| r.get(0),
        )?;
        let content:i64 = f.db.query_one(
                "INSERT INTO Contents(form,chunk_id,size,chunks,profile) VALUES(1,?,4096,1,1) RETURNING content_id",
                [chunk],|r|r.get(0))?;
        let e = f.entry(1, &name, v, 0)?;
        f.db.execute(
            "UPDATE Entries SET content_id=?,size=4096 WHERE entry_id=?",
            params![content, e],
        )?;
    }
    batch(&f.db, first_chunk, 10)?;
    f.db.execute_batch("COMMIT")?;
    Ok(())
}

fn batch(db: &Connection, first: i64, count: i64) -> Result<()> {
    let key: i64 = db.query_one(
        "INSERT INTO Keys(ident,kind) VALUES(randomblob(16),'pack') RETURNING key_id",
        [],
        |r| r.get(0),
    )?;
    db.execute(
        "INSERT INTO Encodings(chunk_id,key_id,seq,codec,enc_len,enc_hash)
        SELECT chunk_id,?1,chunk_id-?2,0,4112,randomblob(32) FROM Chunks
        WHERE chunk_id>=?2 AND chunk_id<?2+?3 ORDER BY chunk_id",
        params![key, first, count],
    )?;
    let len = 16 + 4112 * count;
    let padded = i64::try_from(padme(u64::try_from(len)?)?)?;
    let pack:i64 = db.query_one(
        "INSERT INTO Packs(hash,len,body_len,orphaned) VALUES(randomblob(32),?,?,1) RETURNING pack_id",
        params![padded,len],|r|r.get(0))?;
    db.execute(
        "INSERT INTO PackEntries
        SELECT ?1,16+4112*seq,enc_id FROM Encodings WHERE key_id=?2 ORDER BY seq",
        params![pack, key],
    )?;
    Ok(())
}

fn page_hashes(path: &Path) -> Result<Vec<blake3::Hash>> {
    let mut file = fs::File::open(path)?;
    let pages = file.metadata()?.len() / 4096;
    let mut hashes = Vec::with_capacity(usize::try_from(pages)?);
    let mut page = [0; 4096];
    for _ in 0..pages {
        file.read_exact(&mut page)?;
        hashes.push(blake3::hash(&page));
    }
    Ok(hashes)
}
