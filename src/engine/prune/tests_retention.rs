use super::*;
use crate::{
    engine::{
        create::{CreateBackupRequest, created},
        lock::CatalogLock,
        restore::{RestoreOptions, restore, select},
        run::{RunBackupRequest, RunBackupResult, run},
        testing::{TempRoot, pack_path, tree},
        view::load_snapshot,
        walk::IgnoreRules,
        wkey,
    },
    utils::stat::{RACY_MARGIN, Unchecked},
};
use anyhow::Context;
use bip39::Mnemonic;
use rusqlite::Connection;
use std::{fs, os::unix::fs::MetadataExt, path::PathBuf};

struct Backup {
    root: TempRoot,
    cfg: PathBuf,
    src: PathBuf,
    dest: PathBuf,
    mnemonic: Mnemonic,
}

impl Backup {
    fn new() -> Result<Self> {
        let root = TempRoot::new()?;
        let cfg = root.path().join("cfg");
        let src = root.path().join("src");
        let dest = root.path().join("dest");
        fs::create_dir(&cfg)?;
        fs::create_dir(&src)?;
        let backup = created(CreateBackupRequest {
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: vec![dest.to_str().context("non-UTF-8 destination")?.into()],
        })?;
        let mnemonic = Mnemonic::parse(backup.recovery_phrase)?;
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
        let keys = wkey::cached_keys(&self.cfg, "t")?;
        run(RunBackupRequest {
            name: "t".into(),
            config_dir: self.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            progress: None,
            naming_key: keys.naming_key,
            catalog_key: keys.catalog_key,
            lock,
        })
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

    async fn check_restore(&self, version: i64, file_exists: bool) -> Result<()> {
        let selection = select(&self.cfg, "t", None, Some(version))?.context("missing version")?;
        let into = self.root.path().join(format!("output-{version}"));
        fs::create_dir(&into)?;
        let report = restore(
            selection,
            &self.mnemonic,
            &RestoreOptions {
                into: into.clone(),
                overwrite: false,
                wider_modes: false,
                temp_dir: None,
            },
        )
        .await?;
        assert!(report.is_complete(), "{report:?}");
        let restored = into.join(self.src.strip_prefix("/")?);
        if file_exists {
            assert_eq!(fs::read(restored.join("file"))?, b"original");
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
    for (version, file_exists) in [(1, true), (4, false), (5, true)] {
        fx.check_restore(version, file_exists).await?;
    }
    let next = fx.run().await?;
    assert_eq!(
        (next.version, next.scanned_files, next.read_files),
        (6, 4, 0)
    );
    Ok(())
}
