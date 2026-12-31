use super::*;
use crate::{
    db::sqlite::{PackProposal, Supply},
    engine::{
        create::{CreateBackupRequest, created},
        lock::CatalogLock,
        restore::{RestoreOptions, restore, select},
        run::{RunBackupRequest, RunBackupResult, run},
        testing::{TempRoot, pack_path, tree},
        verify::{VerifyReport, verify},
        view::load_snapshot,
        walk::IgnoreRules,
    },
    storage::PackHash,
    utils::stat::{RACY_MARGIN, Unchecked},
};
use anyhow::Context;
use rusqlite::{Connection, OptionalExtension};
use std::{fs, os::unix::fs::MetadataExt, path::PathBuf};

struct Backup {
    root: TempRoot,
    cfg: PathBuf,
    src: PathBuf,
    dest: PathBuf,
    mnemonic: String,
}

impl Backup {
    fn new() -> Result<Self> {
        let root = TempRoot::new()?;
        let cfg = root.path().join("cfg");
        let src = root.path().join("src");
        let dest = root.path().join("dest");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir(&src)?;
        let backup = created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: vec![dest.to_str().context("non-UTF-8 destination")?.into()],
        })?;
        let mnemonic = backup.recovery_phrase;
        Ok(Self {
            root,
            cfg,
            src,
            dest,
            mnemonic,
        })
    }

    async fn run(&self) -> Result<RunBackupResult> {
        let lock = CatalogLock::try_acquire(&self.cfg, "t")?;
        Box::pin(run(RunBackupRequest {
            label: None,
            name: "t".into(),
            config_dir: self.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            lock,
        }))
        .await
    }

    fn retain(&self, now: Timestamp) -> Result<()> {
        let _lock = CatalogLock::try_acquire(&self.cfg, "t")?;
        let scratch = tempfile::NamedTempFile::new_in(&self.cfg)?;
        let catalog = SqliteCatalog::open(&self.cfg.join("t.db"))?;
        let policy = Retention {
            within: Some(Duration::from_secs(10)),
            ..Retention::default()
        };
        let marked = mark(&catalog, scratch.path(), &policy, now)?.context("missing mark")?;
        let marked = marked.check_witnesses(|_, _, pack| {
            let bytes = fs::read(pack_path(&self.dest, pack.hash)?)?;
            Ok(u64::try_from(bytes.len())? == pack.len
                && blake3::hash(&bytes).as_bytes() == pack.hash.as_bytes())
        })?;
        marked.commit()
    }

    async fn check_restore(&self, version: i64, expected: Option<&[u8]>) -> Result<()> {
        let selection = select(&self.cfg, "t", None, Some(version))?.context("missing version")?;
        let into = self.root.path().join(format!("output-{version}"));
        fs::create_dir(&into)?;
        let report = Box::pin(restore(
            selection,
            crate::engine::recipients::parse_phrase(&self.mnemonic)?,
            &RestoreOptions {
                into: into.clone(),
                overwrite: false,
                wider_modes: false,
                temp_dir: None,
            },
        ))
        .await?;
        assert!(report.is_complete(), "{report:?}");
        let restored = into.join(self.src.strip_prefix("/")?);
        if let Some(bytes) = expected {
            assert_eq!(fs::read(restored.join("file"))?, bytes);
        } else {
            assert!(!restored.join("file").try_exists()?);
        }
        assert_eq!(fs::read(restored.join("empty"))?, b"");
        let left = restored.join("left");
        let right = restored.join("right");
        assert_eq!(fs::read(&left)?, b"linked");
        assert_eq!(fs::metadata(left)?.ino(), fs::metadata(right)?.ino());
        Ok(())
    }
}

#[tokio::test]
async fn retention_keeps_restores_and_the_latest_scan_cache() -> Result<()> {
    let fx = Backup::new()?;
    let file = fx.src.join("file");
    fs::write(&file, b"original")?;
    fs::write(fx.src.join("empty"), [])?;
    fs::write(fx.src.join("left"), b"linked")?;
    fs::hard_link(fx.src.join("left"), fx.src.join("right"))?;
    tokio::time::sleep(RACY_MARGIN + Duration::from_millis(50)).await;
    assert_eq!(fx.run().await?.version, 1);
    assert_eq!(fx.run().await?.read_files, 0);
    fs::write(&file, b"changed")?;
    assert_eq!(fx.run().await?.version, 3);
    fs::remove_file(&file)?;
    assert_eq!(fx.run().await?.version, 4);
    fs::write(&file, b"original")?;
    tokio::time::sleep(RACY_MARGIN + Duration::from_millis(50)).await;
    assert_eq!(fx.run().await?.version, 5);

    let db = Connection::open(fx.cfg.join("t.db"))?;
    // Versions 1 and 4 meet the cutoff. The greatest ID is kept despite
    // having an older completion time after a clock change.
    db.execute_batch(
        "UPDATE Versions SET completed_at = CASE version_id
             WHEN 1 THEN 100 WHEN 4 THEN 110 ELSE version_id END;",
    )?;
    let before = tree(&fx.dest)?;
    fx.retain(Timestamp::from_second(110)?)?;
    assert_eq!(before, tree(&fx.dest)?);
    let retired: i64 = db.query_row(
        "SELECT count(*) FROM PackCopies WHERE state = 'retiring'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(retired, 1);
    for version in [2, 3] {
        assert!(select(&fx.cfg, "t", None, Some(version)).is_err());
        assert!(load_snapshot(&fx.cfg, "t", Some(version), None).is_err());
    }
    let check = Box::pin(verify(&fx.cfg, "t", None)).await?;
    assert_eq!(check.retention_pending.len(), 1);
    assert_pending_seal_gap(&check);
    fx.check_restore(1, Some(b"original")).await?;
    fx.check_restore(4, None).await?;
    fx.check_restore(5, Some(b"original")).await?;
    let next = fx.run().await?;
    assert_eq!(
        (next.version, next.scanned_files, next.read_files),
        (6, 4, 0)
    );
    assert_eq!(
        Box::pin(verify(&fx.cfg, "t", None))
            .await?
            .retention_pending,
        [] as [String; 0]
    );
    check_reseal(&fx, &db).await
}

async fn check_reseal(fx: &Backup, db: &Connection) -> Result<()> {
    let retired_chunk: i64 = db.query_row(
        "SELECT e.chunk_id FROM PackCopies AS pc
         JOIN PackEntries AS pe USING (pack_id) JOIN Encodings AS e USING (enc_id)
         WHERE pc.state = 'retiring'",
        [],
        |row| row.get(0),
    )?;
    let counted = || {
        db.query_row(
            "SELECT pc.pack_id FROM PackCopies AS pc
             JOIN PackEntries AS pe USING (pack_id) JOIN Encodings AS e USING (enc_id)
             WHERE pc.state IN ('uploaded', 'verified') AND e.chunk_id = ?1",
            [retired_chunk],
            |row| row.get::<_, i64>(0),
        )
        .optional()
    };
    assert_eq!(counted()?, None);
    fs::write(fx.src.join("file"), b"changed")?;
    let next = fx.run().await?;
    assert_eq!(next.version, 7);
    assert!(counted()?.is_some());
    let sealed: bool = db.query_row(
        "SELECT EXISTS (SELECT 1 FROM VersionSeals WHERE version_id = ?1)",
        [next.version],
        |row| row.get(0),
    )?;
    assert!(sealed);
    fx.check_restore(next.version, Some(b"changed")).await
}

#[tokio::test]
async fn retention_refuses_a_checked_replacement_newer_than_the_credited_head() -> Result<()> {
    let fx = Backup::new()?;
    fs::write(fx.src.join("file"), b"original")?;
    assert_eq!(fx.run().await?.version, 1);
    assert_eq!(fx.run().await?.version, 2);

    let catalog = SqliteCatalog::open(&fx.cfg.join("t.db"))?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .next()
        .context("no destination")?;
    let packs = catalog.packs_page(dest.id, 0, 2)?;
    let [pack] = packs.as_slice() else {
        anyhow::bail!("expected one original pack");
    };
    let original = pack_path(&fx.dest, pack.hash)?;
    let mut bytes = fs::read(&original)?;
    *bytes.first_mut().context("missing pack salt")? ^= 1;
    let hash = PackHash::from_bytes(*blake3::hash(&bytes).as_bytes());
    let replacement = pack_path(&fx.dest, hash)?;
    let writes = catalog.propose_pack(
        &PackProposal {
            hash,
            len: pack.len,
            entries: catalog.pack_entries(pack.id, dest.id, Supply::All)?,
            keys: None,
            body_len: Connection::open(catalog.db_path())?
                .query_one(
                    "SELECT body_len FROM Packs WHERE pack_id=?",
                    [pack.id],
                    |r| r.get::<_, u32>(0),
                )?
                .into(),
        },
        &[dest.id],
    )?;
    let [write] = writes.as_slice() else {
        anyhow::bail!("expected one write intent");
    };
    fs::create_dir_all(replacement.parent().context("missing pack directory")?)?;
    fs::write(&replacement, &bytes)?;
    fs::File::open(&replacement)?.sync_all()?;
    catalog.record_pack_copy(hash, dest.id, write.attempt)?;
    let mut damaged = fs::read(&original)?;
    *damaged.last_mut().context("missing ciphertext")? ^= 1;
    fs::write(original, damaged)?;

    let db = Connection::open(catalog.db_path())?;
    db.execute("UPDATE Versions SET completed_at = version_id", [])?;
    let generations: (i64, i64, i64) = db.query_row(
        "SELECT d.acked_gen, h.seal_gen, max(pc.recorded_gen)
         FROM HeldVersions AS h JOIN DestinationState AS d USING (dest_id)
         JOIN PackCopies AS pc USING (dest_id) WHERE h.version_id = 2",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    assert_eq!(generations, (2, 2, 3));
    let before = fx.root.path().join("before.db");
    crate::engine::prune::testing::snapshot(&catalog, &before)?;
    let err = fx
        .retain(Timestamp::from_second(100)?)
        .err()
        .context("unpublished replacement was accepted")?;
    assert!(err.to_string().contains("needs a catalog publication"));
    let after = fx.root.path().join("after.db");
    crate::engine::prune::testing::snapshot(&catalog, &after)?;
    assert_eq!(fs::read(before)?, fs::read(after)?);
    Ok(())
}

/// A pending retention does not hide a latest version that no published
/// catalog has: `verify` names both.
#[tokio::test]
async fn verify_reports_a_latest_version_behind_a_pending_retention() -> Result<()> {
    use crate::engine::format1::with_stop;

    let fx = Backup::new()?;
    let file = fx.src.join("file");
    fs::write(&file, b"original")?;
    fs::write(fx.src.join("empty"), [])?;
    fs::write(fx.src.join("left"), b"linked")?;
    fs::hard_link(fx.src.join("left"), fx.src.join("right"))?;
    tokio::time::sleep(RACY_MARGIN + Duration::from_millis(50)).await;
    assert_eq!(fx.run().await?.version, 1);
    assert_eq!(fx.run().await?.version, 2);
    let db = Connection::open(fx.cfg.join("t.db"))?;
    db.execute_batch("UPDATE Versions SET completed_at = version_id * 100;")?;
    fx.retain(Timestamp::from_second(200)?)?;
    let catalog = SqliteCatalog::open_to_read(&fx.cfg.join("t.db"))?;
    let dest: i64 = db.query_row("SELECT dest_id FROM Destinations", [], |row| row.get(0))?;
    // Expiring history alone retires no pack and raises no seal.
    assert_eq!(catalog.without_latest_catalog(&[dest])?, [] as [i64; 0]);
    let check = Box::pin(verify(&fx.cfg, "t", None)).await?;
    assert_eq!(check.retention_pending.len(), 1);
    assert_eq!(check.lost_catalogs, [] as [String; 0]);

    // The next run records a version with new content and stops before its
    // catalog is published.
    fs::write(&file, b"changed")?;
    let stopped = with_stop("reservation", fx.run()).await;
    assert!(stopped.is_err());
    let check = Box::pin(verify(&fx.cfg, "t", None)).await?;
    assert_eq!(check.retention_pending.len(), 1);
    assert_pending_seal_gap(&check);
    // The seal check stays as it was while the retention is pending.
    assert_eq!(catalog.without_latest_catalog(&[dest])?, [dest]);
    Ok(())
}

/// The seal gap of a pending retention is told with it, as not confirmed,
/// and not as a catalog lost.
fn assert_pending_seal_gap(check: &VerifyReport) {
    assert_eq!(check.lost_catalogs, [] as [String; 0]);
    assert!(
        matches!(check.retention_pending.as_slice(), [gap] if gap.ends_with("not confirmed until it is published")),
        "{:?}",
        check.retention_pending
    );
}
