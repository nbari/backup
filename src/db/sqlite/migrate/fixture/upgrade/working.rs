mod lifecycle;
mod readers;
mod retained;
mod settlement;

use super::{
    Bucket, Capture, CatalogLock, Formats, Migration, RELEASE_SCHEMA, bring_forward, compare, data,
    private_copy, replace, replay::Remote, temp_config, test_formats,
};
use crate::db::sqlite::migrate::{CATALOG_FORMAT, CURRENT_SCHEMA, formats};
use crate::engine::{prune, wkey};
use anyhow::{Context as _, Result};
use rusqlite::Connection;
use std::{fs, sync::Arc};
use tempfile::TempDir;
use zeroize::Zeroizing;

const PREDECESSOR: Formats = Formats {
    oldest: CATALOG_FORMAT - 1,
    current: CATALOG_FORMAT,
    schemas: &[CURRENT_SCHEMA; 2],
    steps: &[Migration {
        release: "0.5.1",
        apply: |tx, _| {
            tx.execute(
                "INSERT INTO Config SELECT 'upgraded_versions', group_concat(version_id, ',' ORDER BY version_id)
                 FROM Versions WHERE NOT pruned",
                [],
            )?;
            Ok(())
        },
    }],
};

pub(super) struct Working {
    pub(super) cfg: TempDir,
    pub(super) remote: Remote,
}

impl Working {
    fn unlock(&self) -> Result<wkey::Keys> {
        wkey::unlock(self.cfg.path(), "t", || {
            Ok(Zeroizing::new(super::FOUNDING_PHRASE.to_owned()))
        })
    }

    fn db(&self) -> Result<Connection> {
        Ok(Connection::open_with_flags(
            self.cfg.path().join("t.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?)
    }

    async fn prune(
        &self,
        last: u64,
        ask: impl FnOnce() -> Result<Zeroizing<String>>,
    ) -> Result<(u64, Vec<prune::DestinationSummary>)> {
        let cfg = self.cfg.path();
        let mut result = None;
        prune::run(
            &prune::Request {
                config: cfg,
                name: "t",
                admin: None,
                policy: &prune::Retention {
                    last,
                    ..Default::default()
                },
                limits: prune::RepackLimits::default(),
                deep: false,
                allow_large: None,
            },
            Arc::new(CatalogLock::try_acquire(cfg, "t")?),
            ask,
            |event| {
                if let prune::Event::Summary(summary) = event {
                    assert!(!summary.selection_deferred, "{summary:?}");
                    assert_eq!(summary.destinations.len(), 2);
                    result = Some((summary.versions, summary.destinations.clone()));
                }
                Ok(())
            },
        )
        .await
        .with_context(|| format!("prune: {result:?}"))?;
        result.context("no prune summary")
    }
}

impl Capture {
    pub(super) fn working(&self, bucket: Bucket) -> Result<Working> {
        let original = private_copy(&data().join("t.db"))?;
        let path = original.path().join("t.db");
        let mut listing = fs::read_to_string(data().join("t.expected"))?;
        compare(
            &path,
            &listing,
            Formats {
                oldest: 48,
                current: 48,
                schemas: &[RELEASE_SCHEMA],
                steps: &[],
            },
        )?;
        let lock = CatalogLock::try_acquire(original.path(), "t")?;
        if CATALOG_FORMAT == 48 {
            let _formats = test_formats(PREDECESSOR);
            Connection::open(&path)?.pragma_update(None, "user_version", PREDECESSOR.oldest)?;
            bring_forward(&path, &lock)?;
            replace(
                &mut listing,
                "table ContentChunks ",
                "  \"upgraded_versions\" \"2,3,4,6\"\ntable ContentChunks ",
            )?;
        } else {
            bring_forward(&path, &lock)?;
            for change in super::super::CHANGES {
                change(&mut listing)?;
            }
        }
        compare(&path, &listing, formats())?;
        let cfg = temp_config()?;
        let target = self.relocate(cfg.path(), (&path, listing), bucket)?;
        self.disk(&cfg.path().join("disk"))?;
        let [_, site] = &self.destinations;
        Ok(Working {
            cfg,
            remote: site.serve(&target)?,
        })
    }
}
