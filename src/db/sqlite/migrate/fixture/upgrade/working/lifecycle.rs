use super::super::{FOUNDING_PHRASE, SqliteCatalog, restored::Snapshot};
use super::{Bucket, Capture, CatalogLock, Working};
use crate::{
    engine::{
        run::{DestinationOutcome, RunBackupRequest, run},
        testing::TempRoot,
        verify::{Depth, HeadState, verify_to},
        walk::IgnoreRules,
    },
    utils::stat::Unchecked,
};
use anyhow::Result;
use std::fs;

impl Working {
    async fn add_version(&self) -> Result<Snapshot> {
        let source = TempRoot::new()?;
        let root = source.path().to_owned();
        fs::write(root.join("new"), b"written after upgrading the backup")?;
        let expected = Snapshot::new_source(&root)?;
        let cfg = self.cfg.path();
        let lock = CatalogLock::try_acquire(cfg, "t")?;
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        assert_eq!(catalog.configured_files()?, [] as [std::path::PathBuf; 0]);
        catalog.set_directories(std::slice::from_ref(&root))?;
        assert_eq!(
            catalog.configured_directories()?,
            std::slice::from_ref(&root)
        );
        drop(catalog);
        let keys = self.unlock()?;
        let result = run(RunBackupRequest {
            name: "t".into(),
            config_dir: cfg.to_owned(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            naming_key: keys.naming_key,
            catalog_key: keys.catalog_key,
            lock,
        })
        .await?;
        assert_eq!(
            (result.version, result.scanned_files, result.read_files),
            (7, 1, 1)
        );
        assert_eq!((result.torn_files, result.skipped_entries), (0, 0));
        assert_eq!(result.destinations.len(), 2);
        for at in result.destinations {
            assert_eq!(at.outcome, DestinationOutcome::Supplied);
            assert!(
                at.held && at.sealed && at.generation.is_some_and(|n| n > 9),
                "{at:?}"
            );
        }
        drop(source);
        assert!(!root.try_exists()?);
        Ok(expected)
    }

    async fn verify(&self) -> Result<()> {
        for depth in [Depth::Size, Depth::Bytes] {
            let report = verify_to(self.cfg.path(), "t", None, None, depth, None).await?;
            assert_eq!(
                (report.destinations, report.pack_copies.checked),
                (2, 8),
                "{depth:?}: {:?}",
                report.troubles
            );
            assert_eq!(
                (report.pack_copies.missing, report.missing, report.damaged),
                (0, 0, 0)
            );
            assert!(
                report.troubles.is_empty() && report.unrecoverable.is_empty(),
                "{depth:?}: {:?} {:?}",
                report.troubles,
                report.unrecoverable
            );
            for trouble in [
                report.lost_catalogs,
                report.unreached_catalogs,
                report.unsettled_catalogs,
                report.unpublished_since_recovery,
                report.retention_pending,
            ] {
                assert!(trouble.is_empty(), "{depth:?}: {trouble:?}");
            }
            assert_eq!(report.heads.len(), 2);
            for head in report.heads {
                assert!(
                    matches!(
                        head.state,
                        HeadState::Current {
                            version: Some(7),
                            ahead: false,
                            ..
                        }
                    ),
                    "{head:?}"
                );
            }
        }
        Ok(())
    }

    fn sealed(&self, versions: &[i64]) -> Result<()> {
        let db = self.db()?;
        let kept = db
            .prepare("SELECT version_id FROM Versions WHERE NOT pruned ORDER BY version_id")?
            .query_map([], |r| r.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(kept, versions);
        for dest in [1, 2] {
            let sealed = db
                .prepare("SELECT version_id FROM VersionSeals WHERE dest_id=? ORDER BY version_id")?
                .query_map([dest], |r| r.get::<_, i64>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(sealed, versions, "destination {dest}");
        }
        Ok(())
    }
}

#[tokio::test]
async fn release_051_keeps_working_after_upgrade() -> Result<()> {
    let capture = Capture::read()?;
    let backup = capture.working(Bucket::Shared)?;
    backup.sealed(&[2, 3, 4, 6])?;
    let new = backup.add_version().await?;
    backup.verify().await?;
    backup.resume().await?;
    backup.sealed(&[2, 3, 4, 6, 7])?;
    for version in [2, 3, 4, 6] {
        capture
            .restore(backup.cfg.path(), version, FOUNDING_PHRASE)
            .await?;
    }
    let (expired, reports) = backup.prune(2, || anyhow::bail!("missing cache")).await?;
    assert_eq!(expired, 3);
    for at in reports {
        assert_eq!(at.witnesses, 2, "{at:?}");
    }
    backup.settled()?;
    backup.sealed(&[6, 7])?;
    capture
        .restore(backup.cfg.path(), 6, FOUNDING_PHRASE)
        .await?;
    new.restore(backup.cfg.path(), FOUNDING_PHRASE).await
}
