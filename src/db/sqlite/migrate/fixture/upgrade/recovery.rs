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

static RECORDED_PREFIX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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

    let _guard = RECORDED_PREFIX.lock().await;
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

#[tokio::test]
async fn release_051_restores_from_either_published_destination_without_installing() -> Result<()> {
    use crate::engine::{
        recover::{CONFIRMED, ReadFrom, Selection},
        restore::restore_from_publication,
    };

    let _guard = RECORDED_PREFIX.lock().await;
    let capture = Capture::read()?;
    let [_, peer] = &capture.destinations;
    let source = TempRoot::new()?;
    capture.disk(source.path())?;
    let disk = source.path().to_str().context("disk target")?;
    let served = peer.serve(&peer.target)?;
    let disk_objects = tree(source.path())?;
    let remote_objects = served.objects();
    let host = TempRoot::new()?;
    let config = host.path().join("no-config");
    let scratch = host.path().join("scratch");
    fs::create_dir(&scratch)?;

    for target in [disk, &peer.target] {
        for (phrase, reference) in [
            (FOUNDING_PHRASE, None),
            (OTHER_PHRASE, Some(capture.reference.clone())),
        ] {
            let from = ReadFrom {
                destination: target.to_string(),
                selection: Selection {
                    generation: Some(9),
                    at_least: Some(9),
                    exactly: None,
                },
                reference,
            };
            let backup = from
                .read(
                    &config,
                    Some(&scratch),
                    None,
                    || Ok(Zeroizing::new(phrase.to_owned())),
                    async |trusted| CONFIRMED(trusted),
                    |_| {},
                )
                .await?;
            assert_eq!(backup.catalog.format()?, crate::db::sqlite::CATALOG_FORMAT);
            let result = async {
                for version in [2, 3, 4, 6] {
                    capture
                        .saved_snapshot(version)?
                        .restore_with(
                            &config,
                            backup.catalog.clone(),
                            async |selection, options| {
                                restore_from_publication(&backup, selection, options, None).await
                            },
                        )
                        .await?;
                }
                Ok(())
            }
            .await;
            backup.finish(result)?;
            assert!(!config.exists());
            assert!(fs::read_dir(&scratch)?.next().is_none());
            assert_eq!(tree(source.path())?, disk_objects);
            assert_eq!(served.objects(), remote_objects);
        }
    }
    Ok(())
}

#[tokio::test]
async fn release_051_verify_accepts_only_the_recovered_image_sibling() -> Result<()> {
    use crate::engine::{
        lock::CatalogLock,
        verify::{HeadState, verify},
        wkey,
    };

    let _guard = RECORDED_PREFIX.lock().await;
    let capture = Capture::read()?;
    let [disk, peer] = &capture.destinations;
    let source = TempRoot::new()?;
    capture.disk(source.path())?;
    let served = peer.serve(&peer.target)?;
    let frozen = served.objects();
    let cfg = temp_config()?;
    let cfg = cfg.path();
    let recovered = Recovery::begin(cfg, "t")?
        .recover(
            source.path().to_str().context("disk target")?,
            None,
            || Ok(Zeroizing::new(FOUNDING_PHRASE.to_owned())),
            crate::engine::recover::CONFIRMED,
        )
        .await?;
    assert_eq!(recovered.generation, 9);
    let path = cfg.join("t.db");
    let catalog = SqliteCatalog::open_to_read(&path)?;
    assert!(wkey::load_keys(cfg, "t", &catalog.public_key()?)?.is_some());
    assert!(catalog.head_evidence(disk.id, 9)?.ours.is_some());
    let evidence = catalog.head_evidence(peer.id, 9)?;
    assert_eq!(evidence.ours, None);
    assert_eq!(
        hex::encode(evidence.image_commitment.context("image")?),
        capture.commitment()?
    );
    let dest = catalog
        .destinations()?
        .into_iter()
        .find(|d| d.id == peer.id)
        .context("sibling")?;
    assert_eq!(dest.target, peer.target);
    assert_eq!(dest.heads.floor.map(|f| f.0), Some(8));
    drop(catalog);

    let check = || async {
        let report = verify(cfg, "t", None, None).await?;
        assert_eq!(report.heads.len(), 2);
        let mut heads = report.heads.into_iter();
        let source = heads.next().context("source head")?;
        assert_eq!(
            source.state,
            HeadState::Current {
                generation: 9,
                version: Some(6),
                ahead: false
            }
        );
        let sibling = heads.next().context("sibling head")?;
        assert_eq!(sibling.name, peer.target);
        Ok::<_, anyhow::Error>(sibling.state)
    };
    assert_eq!(
        check().await?,
        HeadState::Current {
            generation: 9,
            version: Some(6),
            ahead: true
        }
    );
    {
        let _lock = CatalogLock::try_acquire(cfg, "t")?;
        assert_eq!(
            rusqlite::Connection::open(&path)?.execute(
                "UPDATE Publications SET image_commitment=zeroblob(32) WHERE gen=9 AND recovered=1",
                [],
            )?,
            1
        );
    }
    let refused = check().await?;
    assert!(
        matches!(&refused, HeadState::Refused { summary, .. } if summary.starts_with("NEWER: generation 9,")),
        "{refused:?}"
    );
    assert_eq!(served.objects(), frozen);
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
