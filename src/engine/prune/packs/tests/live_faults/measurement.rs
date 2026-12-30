use super::*;
use crate::storage::s3::mock::Request;
use std::{
    collections::BTreeMap,
    os::unix::fs::MetadataExt,
    sync::Mutex,
    time::{Duration, Instant},
};

const PACKS: u64 = 100_000;
const ENTRIES: i64 = 1_000_000;

fn expand_entries(conn: &Connection) -> Result<()> {
    let (path, content): (i64, i64) = conn.query_row(
        "SELECT path_id, content_id FROM Entries WHERE name = x'64656164'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let count: i64 = conn.query_row("SELECT count(*) FROM Entries", [], |row| row.get(0))?;
    let mut insert = conn.prepare(
        "INSERT INTO Entries (path_id, name, kind, content_id, first_version, size,
                             mode, uid, gid, mtime_sec, mtime_nsec, state)
         VALUES (?1, ?2, 'file', ?3, 1, (SELECT size FROM Contents WHERE content_id = ?3), 384, 0, 0, 0, 0, 0)",
    )?;
    let mut end = conn.prepare("INSERT INTO Ends VALUES (?1, 1)")?;
    for entry in count..ENTRIES {
        insert.execute(params![
            path,
            format!("expired-{entry:07}").as_bytes(),
            content
        ])?;
        end.execute([conn.last_insert_rowid()])?;
    }
    Ok(())
}

fn expand_packs(backup: &Backup, conn: &Connection, original: PackHash) -> Result<()> {
    let (pack, enc, offset, id, generation): (i64, i64, i64, i64, i64) = conn.query_row(
        "SELECT pack_id, enc_id, offset, dest_id, recorded_gen FROM Packs
         JOIN PackEntries USING (pack_id) JOIN PackCopies USING (pack_id) WHERE hash = ?1",
        [original.as_bytes().as_slice()],
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        },
    )?;
    let prefix = backup.remote_object(0, "packs/")?;
    let original = backup.remote_pack(0, original)?;
    let mut state = mock::shared().0.state();
    let mut bytes = state.objects.get(&original).context("seed pack")?.clone();
    let mut packs = conn.prepare("INSERT INTO Packs (hash, len, body_len) VALUES (?1, ?2, ?2)")?;
    let mut entries = conn.prepare("INSERT INTO PackEntries VALUES (?1, ?2, ?3)")?;
    let mut copies = conn.prepare(
        "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen) VALUES (?1, ?2, 'uploaded', ?3)",
    )?;
    for salt in 1..PACKS {
        bytes
            .get_mut(..8)
            .context("pack salt")?
            .copy_from_slice(&salt.to_le_bytes());
        let hash = blake3::hash(&bytes);
        let new = packs.insert(params![
            hash.as_bytes().as_slice(),
            i64::try_from(bytes.len())?
        ])?;
        assert!(new > pack);
        entries.execute(params![new, offset, enc])?;
        copies.execute(params![new, id, generation])?;
        let chosen = hash.to_hex();
        let shard = chosen.as_str().get(..2).context("pack shard")?;
        state
            .objects
            .insert(format!("{prefix}{shard}/{chosen}"), bytes.clone());
    }
    Ok(())
}

#[derive(Default, Debug)]
struct Counts {
    requests: u64,
    sent: usize,
    received: usize,
}

fn request_kind(req: &Request) -> String {
    let body = String::from_utf8_lossy(&req.body);
    let name = req
        .query
        .get("prefix")
        .map_or(req.key.as_str(), String::as_str);
    if req.query.contains_key("delete") {
        if body.contains(".canary") {
            return "canary delete".into();
        }
        if body.contains("/packs/") {
            return "pack delete".into();
        }
        return "catalog delete".into();
    }
    if let Some(start) = req
        .query
        .get("start-after")
        .filter(|_| !name.contains("/packs/"))
    {
        return if start.contains("/packs/") && !start.contains(".canar") {
            "pack absence LIST".into()
        } else {
            "other absence LIST".into()
        };
    }
    for key in ["object-lock", "versions", "uploads", "uploadId"] {
        if req.query.contains_key(key) {
            return format!("{} {key}", req.method);
        }
    }
    for family in ["packs", "heads", "catalog-manifests", "catalog-pieces"] {
        if name.contains(&format!("/{family}/")) {
            return format!(
                "{} {family}",
                if req.key.is_empty() {
                    "LIST"
                } else {
                    &req.method
                }
            );
        }
    }
    format!("{} marker/other", req.method)
}

fn allocated(path: &Path) -> u64 {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return 0;
    };
    metadata.blocks() * 512
        + if metadata.is_dir() {
            fs::read_dir(path)
                .into_iter()
                .flatten()
                .filter_map(std::result::Result::ok)
                .map(|entry| allocated(&entry.path()))
                .sum()
        } else {
            0
        }
}

fn peak_rss() -> u64 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("VmRSS:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
        })
        .unwrap_or(0)
        * 1024
}

#[tokio::test]
#[ignore = "manual scale measurement: one million entries and one hundred thousand loopback packs"]
async fn live_prune_at_one_million_entries_and_one_hundred_thousand_packs() -> Result<()> {
    let backup = Backup::new(&[true])?;
    let original = backup.seed(&[DEAD]).await?;
    backup.history().await?;
    let admin = backup.admin()?;
    let mut conn = backup.db()?;
    let tx = conn.transaction()?;
    expand_entries(&tx)?;
    expand_packs(&backup, &tx, original)?;
    tx.commit()?;
    let counters = Arc::new(Mutex::new(BTreeMap::<String, Counts>::new()));
    let report = counters.clone();
    mock::shared().0.add_hook(move |req, state| {
        let reply = state.answer(req);
        if let Ok(mut per_kind) = report.lock() {
            let count = per_kind.entry(request_kind(req)).or_default();
            count.requests += 1;
            count.sent += req.body.len();
            count.received += reply.body.len();
        }
        Some(reply.into())
    });
    let done = Arc::new(AtomicBool::new(false));
    let signal = done.clone();
    let cfg = backup.cfg.clone();
    let sample = std::thread::spawn(move || {
        let (mut rss, mut scratch, mut staging) = (0, 0, 0);
        while !signal.load(Relaxed) {
            rss = rss.max(peak_rss());
            let temporary = fs::read_dir(&cfg)
                .into_iter()
                .flatten()
                .filter_map(std::result::Result::ok)
                .filter(|entry| {
                    entry
                        .file_name()
                        .as_encoded_bytes()
                        .starts_with(b".backup-scratch-")
                })
                .map(|entry| allocated(&entry.path()))
                .sum();
            scratch = scratch.max(temporary);
            staging = staging.max(allocated(&cfg.join(".t.publish")));
            std::thread::sleep(Duration::from_millis(10));
        }
        (rss, scratch, staging)
    });
    let started = Instant::now();
    let (result, summary) = backup.prune(Some(&admin), 2).await;
    let elapsed = started.elapsed();
    done.store(true, Relaxed);
    let (rss, scratch, staging) = sample
        .join()
        .map_err(|_| anyhow::anyhow!("sampling thread"))?;
    eprintln!(
        "prune {elapsed:?}, RSS {rss} bytes, scratch {scratch} bytes, publication staging {staging} bytes"
    );
    let counters = counters
        .lock()
        .map_err(|_| anyhow::anyhow!("traffic counters"))?;
    for (kind, count) in counters.iter() {
        eprintln!(
            "{kind}: {} requests, {} bytes sent, {} bytes received",
            count.requests, count.sent, count.received
        );
    }
    result?;
    let summary = summary.context("measurement summary")?;
    let remote = summary.destinations.first().context("S3 summary")?;
    assert!(remote.packs >= PACKS, "{summary:?}");
    let pack_requests = counters
        .get("pack delete")
        .context("batch deletes")?
        .requests
        + counters
            .get("pack absence LIST")
            .context("pack absence lists")?
            .requests;
    assert!(
        (200..=210).contains(&pack_requests),
        "{pack_requests} pack requests"
    );
    Ok(())
}
