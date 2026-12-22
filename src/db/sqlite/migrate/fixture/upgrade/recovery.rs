//! Recover the frozen generation, not a publication made from the live database.

use super::{
    Capture, FOUNDING_PHRASE, Formats, Migration, OTHER_PHRASE, RELEASE_SCHEMA, SqliteCatalog,
    temp_config, test_formats,
};
use crate::{
    engine::{
        catalog_pages::{head::Head, testing::keys},
        recover::{Recovery, Trusted, Witnessed},
        testing::{TempRoot, tree},
    },
    storage::Generation,
};
use anyhow::{Context as _, Result};
use rusqlite::Transaction;
use std::{ffi::OsStr, fs, os::unix::ffi::OsStrExt as _, path::Path};
use zeroize::Zeroizing;

impl Capture {
    fn commitment(&self) -> Result<&str> {
        let [disk, _] = &self.destinations;
        let tip = disk
            .heads
            .iter()
            .max_by_key(|h| h.generation)
            .context("tip")?;
        assert_eq!(tip.generation, 9);
        Ok(&tip.image_commitment)
    }
}

// Before the first change, even a rewrite of the original format number
// would change the pager header and break this commitment.
fn frozen(tx: &Transaction<'_>) -> Result<()> {
    let file: Vec<u8> = tx.query_one(
        "SELECT CAST(file AS BLOB) FROM pragma_database_list WHERE name = 'main'",
        [],
        |row| row.get(0),
    )?;
    let path = Path::new(OsStr::from_bytes(&file));
    let staging = path.parent().context("staging directory")?;
    assert_eq!(fs::read(staging.join("backup"))?, b"t");
    let mode: String = tx.query_one("PRAGMA journal_mode", [], |row| row.get(0))?;
    assert_eq!(mode, "delete");
    let digest = blake3::hash(&fs::read(path)?);
    let commitment = Head::commit_image(
        &keys(FOUNDING_PHRASE)?.catalog_key,
        Generation::new(9)?,
        digest.as_bytes(),
    );
    assert_eq!(
        hex::encode(commitment),
        Capture::read()?.commitment()?,
        "image entering migration"
    );
    Ok(())
}

const RECOVERY: Formats = Formats {
    oldest: 48,
    current: 49,
    schemas: &[RELEASE_SCHEMA; 2],
    steps: &[Migration {
        release: "0.6.0",
        apply: |tx, _| {
            frozen(tx)?;
            tx.execute(
                "INSERT INTO Config VALUES ('staged_upgrade', 'from 48')",
                [],
            )?;
            Ok(())
        },
    }],
};

#[tokio::test(flavor = "current_thread")]
async fn release_051_recovers_in_staging_with_either_phrase() -> Result<()> {
    let capture = Capture::read()?;
    let [disk, peer] = &capture.destinations;
    let source = TempRoot::new()?;
    capture.disk(source.path())?;
    let from = source.path().to_str().context("disk target")?;
    let before = tree(source.path())?;
    let _formats = test_formats(RECOVERY);

    // This test alone serves the original logical prefix. The next
    // recovery sees the moved source with that peer unavailable.
    for phrase in [FOUNDING_PHRASE, OTHER_PHRASE] {
        let cfg = temp_config()?;
        let recovery = Recovery::begin(cfg.path(), "t")?;
        let give = || Ok(Zeroizing::new(phrase.to_owned()));
        let recovered = if phrase == FOUNDING_PHRASE {
            let served = peer.serve(&peer.target)?;
            let objects = served.objects();
            let installed = recovery
                .recover(from, None, give, |trusted: &Trusted| {
                    assert_eq!(trusted.witnesses.len(), 1);
                    assert!(matches!(
                        trusted.witnesses.first().map(|w| &w.seen),
                        Some(Witnessed::Same)
                    ));
                    Ok(true)
                })
                .await?;
            assert_eq!(served.objects(), objects);
            installed
        } else {
            recovery
                .recover_recipient(from, &capture.reference, None, give, |trusted| {
                    assert_eq!(trusted.witnesses.len(), 1);
                    assert!(matches!(
                        trusted.witnesses.first().map(|w| &w.seen),
                        Some(Witnessed::NotChecked(_))
                    ));
                    Ok(true)
                })
                .await?
        };
        assert_eq!(tree(source.path())?, before);
        assert_eq!((recovered.generation, recovered.version), (9, 6));
        assert_eq!(
            recovered.rebound.moved_from.as_deref(),
            Some(disk.target.as_str())
        );
        let catalog = SqliteCatalog::open_to_read(&cfg.path().join("t.db"))?;
        assert_eq!(catalog.format()?, 49);
        let marker: String = catalog.pool.get()?.query_one(
            "SELECT value FROM Config WHERE name='staged_upgrade'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(marker, "from 48");
        let evidence = catalog.head_evidence(disk.id, recovered.generation)?;
        assert_eq!(
            hex::encode(evidence.image_commitment.context("recovered image")?),
            capture.commitment()?
        );
        capture.restore(cfg.path(), 2, phrase).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn release_051_recovery_checks_live_wraps_before_installing() -> Result<()> {
    let source = TempRoot::new()?;
    Capture::read()?.disk(source.path())?;
    let before = tree(source.path())?;
    let cfg = temp_config()?;
    let _formats = test_formats(Formats {
        steps: &[Migration {
            release: "0.6.0",
            apply: |tx, _| {
                frozen(tx)?;
                assert_eq!(
                    tx.execute(
                        "DELETE FROM KeyWraps WHERE key_id=(SELECT min(key_id) FROM Keys WHERE NOT retired)
                         AND recipient_id=(SELECT recipient_id FROM Recipients WHERE slot IS NULL)",
                        [],
                    )?,
                    1
                );
                Ok(())
            },
        }],
        ..RECOVERY
    });
    let result = Recovery::begin(cfg.path(), "t")?
        .recover(
            source.path().to_str().context("disk target")?,
            None,
            || Ok(Zeroizing::new(FOUNDING_PHRASE.to_owned())),
            crate::engine::recover::CONFIRMED,
        )
        .await;
    assert!(result.is_err(), "installed despite a missing live wrap");
    let err = result.err().context("expected check failure")?;
    assert!(
        err.chain().any(|e| e.to_string() == "Catalog check failed"),
        "{err:#}"
    );
    assert_eq!(
        err.root_cause().to_string(),
        "Live key 1 has no wrap for an active recipient"
    );
    let left = fs::read_dir(cfg.path())?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    assert_eq!(
        left,
        ["t.lock"],
        "catalog, key cache or staging left behind"
    );
    assert_eq!(tree(source.path())?, before);
    Ok(())
}
