use super::*;
use crate::format1::text::WriterCredential;

use crate::{
    db::sqlite::{OrphanSummary, RepackLimits},
    engine::{
        create::{CreateBackupRequest, created},
        destination::admit,
        format1::Destination as Admitted,
        lock::CatalogLock,
        prune::testing,
        prune::{
            Retention, mark, publish_barriers, remove_old_heads, repack, sweep_catalog_objects,
        },
        recover::Recovery,
        restore::{RestoreOptions, restore, select},
        run::{RunBackupRequest, RunBackupResult, run},
        testing::{TempRoot, namespace_dir, pack_path},
        verify,
        walk::IgnoreRules,
        write::Recorder,
    },
    storage::{
        BlobStore, Namespace, PackHash, Store,
        s3::mock::{self, Reply},
        spool::Scratch,
        store_pack,
    },
    utils::{hash::BlobDigest, stat::Unchecked},
};
use jiff::Timestamp;
use rusqlite::{Connection, params};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
};
use zeroize::Zeroizing;

const KEPT: &[u8] = b"unchanged live chunk";
const DEAD: &[u8] = b"expired data";

struct Backup {
    root: TempRoot,
    cfg: PathBuf,
    src: PathBuf,
    targets: Vec<String>,
    mnemonic: String,
}

impl Backup {
    fn new(remote: &[bool]) -> Result<Self> {
        Self::with_host(remote, "mock")
    }

    fn with_host(remote: &[bool], host: &str) -> Result<Self> {
        let root = TempRoot::new()?;
        let cfg = root.path().join("cfg");
        let src = root.path().join("src");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir(&src)?;
        let targets = remote
            .iter()
            .enumerate()
            .map(|(i, remote)| {
                if *remote {
                    Ok(format!(
                        "s3://{host}/bucket/pack-deletes-{:016x}",
                        rand::random::<u64>()
                    ))
                } else {
                    Ok(root
                        .path()
                        .join(format!("disk-{i}"))
                        .to_str()
                        .context("destination path")?
                        .to_owned())
                }
            })
            .collect::<Result<Vec<_>>>()?;
        let new = created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: targets.clone(),
        })?;
        Ok(Self {
            root,
            cfg,
            src,
            targets,
            mnemonic: new.recovery_phrase,
        })
    }

    fn catalog(&self) -> Result<SqliteCatalog> {
        SqliteCatalog::open(&self.cfg.join("t.db"))
    }

    fn keys(&self) -> Result<Arc<WriterCredential>> {
        Ok(Arc::new(self.catalog()?.prune_writer()?))
    }

    fn disk(&self) -> Result<&Path> {
        Ok(Path::new(self.targets.first().context("disk")?))
    }

    fn path(&self, hash: PackHash) -> Result<PathBuf> {
        pack_path(self.disk()?, hash)
    }

    async fn seed(&self, chunks: &[&[u8]]) -> Result<PackHash> {
        let catalog = self.catalog()?;
        let key = catalog.backup_id()?;
        let scratch = Scratch::new(&self.cfg);
        let lock = std::sync::Arc::new(CatalogLock::try_acquire(&self.cfg, "t")?);
        let (spool, proposal) = testing::sealed(&catalog, &lock, &scratch, chunks)?;
        let dests = catalog.destinations()?;
        let ids: Vec<_> = dests.iter().map(|d| d.id).collect();
        for (dest, intent) in dests.iter().zip(catalog.propose_pack(&proposal, &ids)?) {
            let store = Store::open(dest.kind, &dest.target, &Namespace::format1(&key))?
                .context("store")?;
            store_pack(&store, &spool).await?;
            catalog.record_pack_copy(intent.hash, dest.id, intent.attempt)?;
        }
        Ok(proposal.hash)
    }

    async fn run(&self) -> Result<i64> {
        Ok(self.run_told().await?.version)
    }

    async fn run_told(&self) -> Result<RunBackupResult> {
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
            lock: CatalogLock::try_acquire(&self.cfg, "t")?,
        }))
        .await
    }

    async fn history(&self) -> Result<()> {
        fs::write(self.src.join("kept"), KEPT)?;
        fs::write(self.src.join("dead"), DEAD)?;
        assert_eq!(self.run().await?, 1);
        fs::remove_file(self.src.join("dead"))?;
        fs::write(self.src.join("changed"), b"two")?;
        assert_eq!(self.run().await?, 2);
        fs::write(self.src.join("changed"), b"three")?;
        assert_eq!(self.run().await?, 3);
        Ok(())
    }

    async fn retire(&self) -> Result<()> {
        let pass = Pass::new(self).await?;
        let file = tempfile::NamedTempFile::new_in(&self.cfg)?;
        let policy = Retention {
            last: 2,
            ..Default::default()
        };
        repack::retire(
            || mark(&pass.catalog, file.path(), &policy, Timestamp::UNIX_EPOCH)?.context("mark"),
            &RepackLimits {
                min_dead_percent: 1,
                max_repack: 0,
            },
            &pass.publisher(),
            &pass.outlets()?,
            repack::Evidence::default(),
            |_| Ok(()),
            &mut OrphanSummary::default(),
        )
        .await
        .map(|_| ())
    }

    async fn repair(&self) -> Result<verify::VerifyReport> {
        Box::pin(verify::verify(
            &self.cfg,
            "t",
            Some(CatalogLock::try_acquire(&self.cfg, "t")?),
        ))
        .await
    }
}

struct Pass<'a> {
    backup: &'a Backup,
    catalog: SqliteCatalog,
    recorder: Recorder,
    key: Arc<WriterCredential>,
    scratch: Scratch,
    stores: Vec<(Destination, String, Admitted)>,
}

impl<'a> Pass<'a> {
    async fn new(backup: &'a Backup) -> Result<Self> {
        let lock = Arc::new(CatalogLock::try_acquire(&backup.cfg, "t")?);
        let catalog = backup.catalog()?;
        let key = backup.keys()?;
        let scratch = Scratch::new(&backup.cfg);
        let recorder = Recorder::new(catalog.clone(), lock);
        let mut stores = Vec::new();
        for dest in catalog.destinations()? {
            let admitted = Box::pin(admit(&catalog, recorder.lock.clone(), &dest)).await?;
            stores.push((dest.clone(), dest.label(), admitted));
        }
        Ok(Self {
            backup,
            catalog,
            recorder,
            key,
            scratch,
            stores,
        })
    }

    fn publisher(&self) -> PruneContext<'_> {
        PruneContext {
            now: jiff::Timestamp::now(),
            prior: None,
            turned_away: crate::engine::prune::TurnedAway::default(),
            recorder: &self.recorder,
            config_dir: &self.backup.cfg,
            name: "t",
            key: &self.key,
            scratch: &self.scratch,
        }
    }

    fn outlets(&self) -> Result<Vec<Outlet<'_>>> {
        self.stores
            .iter()
            .map(|(dest, label, at)| {
                Ok(Outlet {
                    dest_id: dest.id,
                    name: label,
                    store: &at.store,
                    ident: dest.ident.context("marker")?,
                    seen: dest.heads.floor.map_or(0, |f| f.0),
                })
            })
            .collect()
    }

    async fn clean_catalog(&self, publish: bool) -> Result<Vec<HeadCleanupReport>> {
        let publisher = self.publisher();
        let outlets = self.outlets()?;
        if publish {
            let result = publish_barriers(&publisher, &outlets).await?;
            assert!(result.troubles.is_empty(), "{result:?}");
        }
        let heads = remove_old_heads(&publisher, &outlets).await?;
        sweep_catalog_objects(&publisher, &outlets, &heads).await?;
        Ok(heads)
    }

    async fn packs(&self, heads: &[HeadCleanupReport]) -> Result<PackDeleteReport> {
        remove_retiring_packs(&self.publisher(), &self.outlets()?, heads)
            .await?
            .into_iter()
            .next()
            .context("pack delete report")
    }

    fn first(&self) -> Result<&Destination> {
        Ok(&self.stores.first().context("destination")?.0)
    }
}

struct Mixed {
    backup: Backup,
    original: PackHash,
    survivor: PackHash,
}

impl Mixed {
    async fn new(remote: &[bool]) -> Result<Self> {
        let backup = Backup::new(remote)?;
        let original = backup.seed(&[KEPT, DEAD]).await?;
        let survivor = backup.seed(&[KEPT]).await?;
        backup.history().await?;
        backup.retire().await?;
        Ok(Self {
            backup,
            original,
            survivor,
        })
    }

    fn kept(&self) -> Result<()> {
        assert!(self.backup.path(self.original)?.is_file());
        assert_eq!(
            state(&self.backup.catalog()?, self.original)?,
            ("retiring".into(), false, 2)
        );
        Ok(())
    }
}

fn state(catalog: &SqliteCatalog, hash: PackHash) -> Result<(String, bool, i64)> {
    let conn = Connection::open(catalog.db_path())?;
    let mut stmt = conn.prepare(
        "SELECT pc.state, p.orphaned, (SELECT count(*) FROM PackEntries WHERE pack_id = p.pack_id)
         FROM Packs AS p JOIN PackCopies AS pc USING (pack_id)
         WHERE p.hash = ?1 ORDER BY pc.dest_id",
    )?;
    let mut rows = stmt.query_map([hash.as_bytes().as_slice()], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })?;
    let first = rows.next().context("pack copy state")??;
    for row in rows {
        assert_eq!(row?, first, "copy states for {hash}");
    }
    Ok(first)
}

/// The last copy of the pack was deleted on purpose: its map went with it,
/// with the copy row and the encodings no other pack holds.
fn reclaimed(catalog: &SqliteCatalog, hash: PackHash) -> Result<()> {
    let conn = Connection::open(catalog.db_path())?;
    let count = |sql: &str, hash: Option<PackHash>| -> Result<i64> {
        Ok(match hash {
            Some(hash) => conn.query_row(sql, [hash.as_bytes().as_slice()], |r| r.get(0))?,
            None => conn.query_row(sql, [], |r| r.get(0))?,
        })
    };
    assert_eq!(
        count("SELECT count(*) FROM Packs WHERE hash = ?1", Some(hash))?,
        0
    );
    assert_eq!(
        count(
            "SELECT count(*) FROM PackCopies WHERE state = 'deleted'",
            None
        )?,
        0
    );
    assert_eq!(
        count(
            "SELECT count(*) FROM PackEntries AS pe
             WHERE NOT EXISTS (SELECT 1 FROM Packs WHERE pack_id = pe.pack_id)",
            None
        )?,
        0
    );
    assert_eq!(
        count(
            "SELECT count(*) FROM Encodings AS e
             WHERE NOT EXISTS (SELECT 1 FROM PackEntries WHERE enc_id = e.enc_id)",
            None
        )?,
        0
    );
    Ok(())
}

fn dest(catalog: &SqliteCatalog) -> Result<Destination> {
    catalog
        .destinations()?
        .into_iter()
        .next()
        .context("destination")
}

fn barrier(catalog: &SqliteCatalog) -> Result<i64> {
    Ok(Connection::open(catalog.db_path())?.query_row(
        "SELECT coalesce(max(prune_barrier_gen), 0) FROM DestinationState",
        [],
        |r| r.get(0),
    )?)
}

fn journal(catalog: &SqliteCatalog, hash: PackHash) -> Result<i64> {
    let dest = dest(catalog)?;
    catalog.record_archival_deletes(
        dest.id,
        dest.ident.context("marker")?,
        &[pack_key(catalog, hash)?],
        barrier(catalog)?,
    )
}

fn pack_key(catalog: &SqliteCatalog, hash: PackHash) -> Result<ObjectKey> {
    let len: u32 = Connection::open(catalog.db_path())?.query_row(
        "SELECT len FROM Packs WHERE hash = ?1",
        [hash.as_bytes().as_slice()],
        |r| r.get(0),
    )?;
    Ok(ObjectKey::Pack(hash, u64::from(len)))
}

#[tokio::test]
async fn refused_packs_do_not_count_parked_receipts_as_given_up() -> Result<()> {
    use crate::db::sqlite::DeleteWait;

    let backup = Backup::new(&[true])?;
    let first = backup.seed(&[KEPT, DEAD]).await?;
    let second = backup.seed(&[DEAD]).await?;
    backup.history().await?;
    backup.retire().await?;
    let pass = Pass::new(&backup).await?;
    let heads = pass.clean_catalog(true).await?;
    let db = &pass.catalog;
    let dest = pass.first()?;
    let ident = dest.ident.context("marker")?;
    let attempt = journal(db, first)?;
    db.start_delete_page(&db.delete_attempt_rows(ident, attempt)?)?;
    db.reconcile_key_only_deletes(ident)?;
    let key = pack_key(db, second)?;
    let bound = db.record_version_delete(dest.id, ident, &key, barrier(db)?, "original")?;
    Connection::open(db.db_path())?.execute("DELETE FROM HeldVersions", [])?;

    let report = pass.packs(&heads).await?;
    assert_eq!(report.intents_given_up, 0, "{report:?}");
    assert_eq!(
        db.delete_attempt(ident, attempt)?.wait,
        Some(DeleteWait::ModeChanged)
    );
    assert_eq!(
        db.delete_attempt(ident, bound.attempt)?.wait,
        Some(DeleteWait::Proof)
    );
    Ok(())
}

#[tokio::test]
async fn pack_delete_requires_both_acknowledgments_at_its_destination() -> Result<()> {
    let mixed = Mixed::new(&[false]).await?;
    let pass = Pass::new(&mixed.backup).await?;
    publish_barriers(&pass.publisher(), &pass.outlets()?).await?;
    Connection::open(pass.catalog.db_path())?.execute(
        "DELETE FROM Format1PublicationHeads WHERE gen < (SELECT max(gen) FROM Format1PublicationHeads)", [],
    )?;
    let report = pass.packs(&pass.clean_catalog(false).await?).await?;
    assert_eq!(report.kept, 1, "{report:?}");
    assert!(report.kept_reason.context("reason")?.contains("two valid"));
    mixed.kept()?;
    assert!(barrier(&pass.catalog)? > 0);
    Ok(())
}

#[tokio::test]
async fn pack_delete_requests_newer_witnesses_for_a_seal_and_refuses_missing_holdings() -> Result<()>
{
    let mixed = Mixed::new(&[false]).await?;
    let pass = Pass::new(&mixed.backup).await?;
    let heads = pass.clean_catalog(true).await?;
    let conn = Connection::open(pass.catalog.db_path())?;
    // A seal that neither retained catalog covers asks for a publication,
    // and nothing goes meanwhile.
    let sealed: i64 = conn.query_row("SELECT max(seal_gen) + 1 FROM HeldVersions", [], |r| {
        r.get(0)
    })?;
    conn.execute("UPDATE HeldVersions SET seal_gen = ?1", [sealed])?;
    let seal = pass.packs(&heads).await?;
    assert_eq!(
        seal.publication_asked_for,
        Some(u64::try_from(sealed)?),
        "{seal:?}"
    );
    assert_eq!(seal.deleted, 0);
    mixed.kept()?;
    conn.execute("DELETE FROM HeldVersions", [])?;
    let holding = pass.packs(&heads).await?;
    assert!(
        holding
            .kept_reason
            .context("holding refusal")?
            .contains("holding or valid seal")
    );
    mixed.kept()
}

#[tokio::test]
async fn pack_delete_excludes_missing_and_retiring_only_survivors() -> Result<()> {
    for retire_survivor in [false, true] {
        let mixed = Mixed::new(&[false]).await?;
        let pass = Pass::new(&mixed.backup).await?;
        let heads = pass.clean_catalog(true).await?;
        let conn = Connection::open(pass.catalog.db_path())?;
        let sql = if retire_survivor {
            "UPDATE PackCopies SET state = 'retiring', retired_gen = ?2
             WHERE pack_id = (SELECT pack_id FROM Packs WHERE hash = ?1)"
        } else {
            "DELETE FROM PackCopies WHERE pack_id = (SELECT pack_id FROM Packs WHERE hash = ?1)
             AND recorded_gen <= ?2"
        };
        conn.execute(
            sql,
            params![
                mixed.survivor.as_bytes().as_slice(),
                barrier(&pass.catalog)?
            ],
        )?;
        let report = pass.packs(&heads).await?;
        assert_eq!(report.dest_id, pass.first()?.id);
        assert_eq!(report.kept, if retire_survivor { 2 } else { 1 });
        assert!(
            report
                .kept_reason
                .context("survivor refusal")?
                .contains("without a counted survivor")
        );
        mixed.kept()?;
    }
    Ok(())
}

#[tokio::test]
async fn pack_delete_requests_publication_for_a_late_survivor_then_deletes() -> Result<()> {
    let mixed = Mixed::new(&[false]).await?;
    let catalog = mixed.backup.catalog()?;
    let id = dest(&catalog)?.id;
    {
        let pass = Pass::new(&mixed.backup).await?;
        pass.clean_catalog(true).await?;
    }
    catalog.record_pack_lost(mixed.survivor, id)?;
    mixed.backup.seed(&[KEPT]).await?;
    catalog.hold_complete_versions(&[id])?;
    {
        let pass = Pass::new(&mixed.backup).await?;
        let heads = pass.clean_catalog(false).await?;
        // The recorded loss already asks for the publication.
        assert!(
            heads.iter().all(|at| at
                .reason
                .as_deref()
                .is_some_and(|why| why.contains("publication is still owed"))),
            "{:?}",
            heads.iter().map(|at| &at.reason).collect::<Vec<_>>()
        );
        let report = pass.packs(&heads).await?;
        assert_eq!(report.deleted, 0, "{report:?}");
        mixed.kept()?;
    }
    let pass = Pass::new(&mixed.backup).await?;
    let report = pass.packs(&pass.clean_catalog(true).await?).await?;
    assert_eq!(report.deleted, 1, "{report:?}");
    assert_eq!(barrier(&catalog)?, 0);
    Ok(())
}

#[tokio::test]
async fn a_dead_pack_and_mixed_pack_delete_with_both_images_still_restorable() -> Result<()> {
    let backup = Backup::new(&[false])?;
    let original = backup.seed(&[KEPT, DEAD]).await?;
    let dead = backup.seed(&[DEAD]).await?;
    backup.history().await?;
    backup.retire().await?;
    let pass = Pass::new(&backup).await?;
    let heads = pass.clean_catalog(true).await?;
    let report = pass.packs(&heads).await?;
    assert_eq!(report.dest_id, pass.first()?.id);
    assert_eq!(report.deleted, 2, "{report:?}");
    for hash in [original, dead] {
        reclaimed(&pass.catalog, hash)?;
        assert!(!backup.path(hash)?.exists());
    }
    assert_eq!(barrier(&pass.catalog)?, 0);
    for head in crate::engine::prune::testing::witnesses(&pass.catalog, pass.first()?.id)? {
        check_recovery(&backup, head.generation).await?;
    }
    Ok(())
}

async fn check_recovery(backup: &Backup, generation: u64) -> Result<()> {
    let cfg = backup.root.path().join(format!("recover-{generation}"));
    crate::engine::create::make_config_dir(&cfg)?;
    Box::pin(Recovery::begin(&cfg, "t")?.recover(
        backup.targets.first().context("target")?,
        Some(generation),
        || Ok(Zeroizing::new(backup.mnemonic.clone())),
        crate::engine::recover::CONFIRMED,
    ))
    .await?;
    assert!(select(&cfg, "t", None, Some(1)).is_err());
    for (version, bytes) in [(2, b"two".as_slice()), (3, b"three".as_slice())] {
        let into = backup
            .root
            .path()
            .join(format!("restore-{generation}-{version}"));
        fs::create_dir(&into)?;
        let selection = select(&cfg, "t", None, Some(version))?.context("kept version")?;
        let result = Box::pin(restore(
            selection,
            crate::engine::recipients::parse_phrase(&backup.mnemonic)?,
            &RestoreOptions {
                into: into.clone(),
                overwrite: false,
                wider_modes: false,
                temp_dir: None,
            },
        ))
        .await?;
        let dir = into.join(backup.src.strip_prefix("/")?);
        assert!(result.is_complete(), "{result:?}");
        assert_eq!(fs::read(dir.join("kept"))?, KEPT);
        assert_eq!(fs::read(dir.join("changed"))?, bytes);
        assert!(!dir.join("dead").exists());
    }
    Ok(())
}

#[tokio::test]
async fn stopped_pack_delete_rechecks_corruption_and_repair_uses_the_retiring_map() -> Result<()> {
    for missing in [false, true] {
        let mixed = Mixed::new(&[false]).await?;
        let catalog = mixed.backup.catalog()?;
        let id = dest(&catalog)?.id;
        {
            let pass = Pass::new(&mixed.backup).await?;
            pass.clean_catalog(true).await?;
            journal(&catalog, mixed.original)?;
        }
        let path = mixed.backup.path(mixed.survivor)?;
        if missing {
            fs::remove_file(path)?;
        } else {
            let mut bytes = fs::read(&path)?;
            *bytes.last_mut().context("pack bytes")? ^= 1;
            fs::write(path, bytes)?;
        }
        {
            let pass = Pass::new(&mixed.backup).await?;
            let report = pass.packs(&pass.clean_catalog(false).await?).await?;
            assert_eq!(report.deleted, 0, "{report:?}");
            assert_eq!(report.intents_given_up, 1);
            assert!(
                report
                    .kept_reason
                    .context("loss reason")?
                    .contains("survivor")
            );
            assert_eq!(catalog.losses()?, 1);
            let inactive = catalog.delete_intents_page(
                pass.first()?.ident.context("marker")?,
                "pending",
                false,
                0,
                1000,
            )?;
            assert!(
                inactive
                    .iter()
                    .any(|at| at.reason.as_deref().is_some_and(|r| r.contains("survivor")))
            );
            mixed.kept()?;
            assert!(barrier(&catalog)? > 0);
            assert_ne!(catalog.missing_chunks_page(id, 0, 10)?, [] as [i64; 0]);
        }
        let repaired = mixed.backup.repair().await?;
        assert_eq!(repaired.missing, 0);
        assert_eq!(catalog.missing_chunks_page(id, 0, 10)?, [] as [i64; 0]);
        let held: i64 = Connection::open(catalog.db_path())?.query_row(
            "SELECT count(*) FROM HeldVersions WHERE dest_id = ?1",
            [id],
            |r| r.get(0),
        )?;
        assert_eq!(held, 2);
        let pass = Pass::new(&mixed.backup).await?;
        let report = pass.packs(&pass.clean_catalog(true).await?).await?;
        assert_eq!(report.deleted, 1, "{report:?}");
        assert_eq!(barrier(&catalog)?, 0);
    }
    Ok(())
}

#[tokio::test]
async fn pack_delete_proves_retained_pieces_again_after_head_cleanup() -> Result<()> {
    let mixed = Mixed::new(&[false]).await?;
    let pass = Pass::new(&mixed.backup).await?;
    let heads = pass.clean_catalog(true).await?;
    let id = pass.first()?.id;
    let older = *crate::engine::prune::testing::witnesses(&pass.catalog, id)?
        .last()
        .context("older witness")?;
    let mut lost = None;
    crate::engine::prune::testing::closure(&pass.catalog, id, older, |object| {
        if let ObjectKey::CatalogPiece(digest) = object {
            lost = Some(digest.hash);
        }
        Ok(())
    })?;
    let hash = hex::encode(lost.context("retained piece")?);
    fs::remove_file(
        namespace_dir(mixed.backup.disk()?)?
            .join("catalog-pieces")
            .join(hash.get(..2).context("piece shard")?)
            .join(&hash),
    )?;
    let report = pass.packs(&heads).await?;
    assert_eq!(report.dest_id, pass.first()?.id);
    assert_eq!(report.deleted, 0, "{report:?}");
    assert!(
        report
            .deferred_reason
            .context("closure loss")?
            .contains("closure object is lost")
    );
    assert!(crate::engine::prune::testing::fresh(&pass.catalog, id)?);
    mixed.kept()
}

#[tokio::test]
async fn pack_dispatch_isolated_and_routine_commands_never_send_pack_deletes() -> Result<()> {
    let mixed = Mixed::new(&[false]).await?;
    let catalog = mixed.backup.catalog()?;
    let ident = dest(&catalog)?.ident.context("marker")?;
    let attempt = journal(&catalog, mixed.original)?;
    mixed.backup.run().await?;
    mixed.backup.repair().await?;
    mixed.kept()?;
    assert_eq!(catalog.pending_pack_deletes(ident)?, 1);
    let pass = Pass::new(&mixed.backup).await?;
    let heads = pass.clean_catalog(true).await?;
    mixed.kept()?;
    let head = ObjectKey::Format1Head(testing::name(&catalog, 1)?.into());
    let digest = BlobDigest {
        hash: [42; 32],
        len: 1,
    };
    let other = [
        head,
        ObjectKey::CatalogManifest(digest),
        ObjectKey::CatalogPiece(digest),
    ];
    catalog.record_archival_deletes(pass.first()?.id, ident, &other, barrier(&catalog)?)?;
    let report = pass.packs(&heads).await?;
    assert_eq!(report.dest_id, pass.first()?.id);
    assert_eq!(report.deleted, 1, "{report:?}");
    assert_eq!(catalog.pending_head_deletes(ident)?, 1);
    assert_eq!(catalog.pending_sweep_deletes(ident, "manifest")?, 1);
    assert_eq!(catalog.pending_sweep_deletes(ident, "piece")?, 1);
    let settled = catalog.delete_intents_page(ident, "settled", true, 0, 1000)?;
    assert!(
        settled
            .iter()
            .any(|at| at.attempt == attempt && matches!(at.key, ObjectKey::Pack(..)))
    );
    assert_eq!(barrier(&catalog)?, 0);
    Ok(())
}

#[tokio::test]
async fn another_markers_failed_publication_preserves_the_retiring_pack() -> Result<()> {
    let mixed = Mixed::new(&[false, true]).await?;
    let pass = Pass::new(&mixed.backup).await?;
    let id = pass.first()?.id;
    let publisher = pass.publisher();
    let outlets = pass.outlets()?;
    let prefix = remote_prefix(&mixed.backup, 1)?;
    mock::shared().0.add_hook(move |request, _| {
        (request.method == "PUT"
            && request.key.starts_with(&prefix)
            && request.key.contains("/heads/"))
        .then(|| Reply::error(403, "AccessDenied").into())
    });
    let result = publish_barriers(&publisher, &outlets).await?;
    assert_eq!(result.reached.iter().filter(|at| **at == id).count(), 2);
    assert_ne!(result.troubles, [] as [(i64, String); 0]);
    let heads = pass.clean_catalog(false).await?;
    let report = pass.packs(&heads).await?;
    assert_eq!(report.dest_id, pass.first()?.id);
    assert_eq!(report.kept, 1, "{report:?}");
    assert!(
        report
            .kept_reason
            .context("credit gate")?
            .contains("retirement generation")
    );
    assert!(barrier(&pass.catalog)? > 0);
    mixed.kept()
}

fn remote_prefix(backup: &Backup, index: usize) -> Result<String> {
    Ok(format!(
        "{}/",
        backup
            .targets
            .get(index)
            .context("remote")?
            .strip_prefix("s3://mock/bucket/")
            .context("mock prefix")?
    ))
}

#[tokio::test]
async fn shared_pack_survivor_is_read_once_and_uncertainty_sends_nothing() -> Result<()> {
    let backup = Backup::new(&[true])?;
    let original = backup.seed(&[KEPT, DEAD]).await?;
    backup.seed(&[KEPT, DEAD]).await?;
    let survivor = backup.seed(&[KEPT]).await?;
    backup.history().await?;
    backup.retire().await?;
    let pass = Pass::new(&backup).await?;
    let heads = pass.clean_catalog(true).await?;
    let attempt = journal(&pass.catalog, original)?;
    let (reads, deny) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicBool::new(true)),
    );
    watch_survivor(&backup, survivor, &reads, &deny)?;
    let before = pack_journal(&pass)?;
    let deferred = pass.packs(&heads).await?;
    assert_eq!(deferred.deferred, 2, "{deferred:?}");
    assert!(
        deferred
            .deferred_reason
            .context("uncertainty")?
            .contains("unreadable")
    );
    assert_eq!(pack_journal(&pass)?, before);
    assert_eq!(pass.catalog.losses()?, 0);
    assert_eq!(state(&pass.catalog, original)?.0, "retiring");
    assert!(barrier(&pass.catalog)? > 0);
    deny.store(false, Relaxed);
    reads.store(0, Relaxed);
    let report = pass.packs(&heads).await?;
    assert_eq!(report.dest_id, pass.first()?.id);
    assert_eq!(report.deleted, 2, "{report:?}");
    assert_eq!(reads.load(Relaxed), 1);
    reclaimed(&pass.catalog, original)?;
    assert!(
        pass.catalog
            .delete_intents_page(
                pass.first()?.ident.context("marker")?,
                "settled",
                true,
                0,
                1000
            )?
            .iter()
            .any(|at| at.attempt == attempt)
    );
    assert_eq!(barrier(&pass.catalog)?, 0);
    Ok(())
}

fn pack_journal(pass: &Pass<'_>) -> Result<Vec<(i64, Option<String>, bool)>> {
    Ok(pass
        .catalog
        .delete_intents_page(
            pass.first()?.ident.context("marker")?,
            "pending",
            true,
            0,
            1000,
        )?
        .into_iter()
        .map(|at| (at.attempt, at.reason, at.confirmed))
        .collect())
}

fn watch_survivor(
    backup: &Backup,
    hash: PackHash,
    reads: &Arc<AtomicUsize>,
    deny: &Arc<AtomicBool>,
) -> Result<()> {
    let prefix = remote_prefix(backup, 0)?;
    let name = hash.to_hex();
    let (reads, deny) = (reads.clone(), deny.clone());
    mock::shared().0.add_hook(move |request, _| {
        if request.method == "GET"
            && request.key.starts_with(&prefix)
            && request.key.ends_with(&name)
        {
            reads.fetch_add(1, Relaxed);
            if deny.load(Relaxed) {
                return Some(Reply::error(403, "AccessDenied").into());
            }
        }
        None
    });
    Ok(())
}

#[tokio::test]
async fn a_failed_survivor_range_requires_a_whole_pack_check_before_recording_loss() -> Result<()> {
    let backup = Backup::new(&[true])?;
    let original = backup.seed(&[KEPT, DEAD]).await?;
    // One chunk that reaches into a second block, so that KEPT is read by a range.
    let extra: Vec<u8> = (0..256 * 1024).map(|_| rand::random()).collect();
    fs::write(backup.src.join("extra"), &extra)?;
    let survivor = backup.seed(&[KEPT, &extra]).await?;
    backup.history().await?;
    backup.retire().await?;
    let pass = Pass::new(&backup).await?;
    let heads = pass.clean_catalog(true).await?;
    let prefix = remote_prefix(&backup, 0)?;
    let name = survivor.to_hex();
    let (ranges, wholes) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (range_reads, whole_reads) = (ranges.clone(), wholes.clone());
    let (look_prefix, look_name) = (prefix.clone(), name.clone());
    let mock = &mock::shared().0;
    mock.add_hook(move |request, _| {
        if request.method == "GET"
            && request.key.starts_with(&look_prefix)
            && request.key.ends_with(&look_name)
        {
            if request.headers.contains_key("range") {
                range_reads.fetch_add(1, Relaxed);
                return Some(Reply::error(403, "AccessDenied").into());
            }
            whole_reads.fetch_add(1, Relaxed);
        }
        None
    });
    let report = pass.packs(&heads).await?;
    assert_eq!(report.dest_id, pass.first()?.id);
    assert_eq!(report.deferred, 1, "{report:?}");
    assert_eq!(pass.catalog.losses()?, 0);
    assert_eq!((ranges.load(Relaxed), wholes.load(Relaxed)), (1, 1));
    let object_len = {
        let mut state = mock.state();
        let (key, bytes) = state
            .objects
            .iter_mut()
            .find(|(key, _)| key.starts_with(&prefix) && key.ends_with(&name))
            .context("survivor object")?;
        assert!(key.contains("/packs/"));
        *bytes.last_mut().context("survivor bytes")? ^= 1;
        u64::try_from(bytes.len())?
    };
    assert!(
        pass.outlets()?
            .first()
            .context("outlet")?
            .store
            .head(&ObjectKey::Pack(survivor, object_len))
            .await?
            .is_some()
    );
    let report = pass.packs(&heads).await?;
    assert_eq!(report.dest_id, pass.first()?.id);
    assert_eq!(report.kept, 1, "{report:?}");
    assert_eq!(pass.catalog.losses()?, 1);
    assert_eq!((ranges.load(Relaxed), wholes.load(Relaxed)), (2, 2));
    assert_eq!(state(&pass.catalog, original)?.0, "retiring");
    Ok(())
}

#[tokio::test]
async fn denied_pack_dispatch_keeps_the_barrier_until_a_proved_retry_settles() -> Result<()> {
    let mixed = Mixed::new(&[true]).await?;
    let deny = Arc::new(AtomicBool::new(true));
    let blocked = deny.clone();
    let sent = Arc::new(AtomicUsize::new(0));
    let requests = sent.clone();
    let prefix = remote_prefix(&mixed.backup, 0)?;
    let name = mixed.original.to_hex();
    mock::shared().0.add_hook(move |request, _| {
        if request.query.contains_key("delete")
            && request
                .body
                .windows(prefix.len())
                .any(|part| part == prefix.as_bytes())
            && request
                .body
                .windows(name.len())
                .any(|part| part == name.as_bytes())
        {
            requests.fetch_add(1, Relaxed);
            if blocked.load(Relaxed) {
                return Some(Reply::error(403, "AccessDenied").into());
            }
        }
        None
    });
    {
        let pass = Pass::new(&mixed.backup).await?;
        let report = pass.packs(&pass.clean_catalog(true).await?).await?;
        assert_eq!(report.deferred, 1, "{report:?}");
        assert_eq!(state(&pass.catalog, mixed.original)?.0, "retiring");
        assert!(barrier(&pass.catalog)? > 0);
        assert_eq!(
            pass.catalog
                .pending_pack_deletes(pass.first()?.ident.context("marker")?)?,
            1
        );
    }
    deny.store(false, Relaxed);
    let pass = Pass::new(&mixed.backup).await?;
    let report = pass.packs(&pass.clean_catalog(false).await?).await?;
    assert_eq!(report.deleted, 1, "{report:?}");
    assert_eq!(sent.load(Relaxed), 2);
    assert_eq!(barrier(&pass.catalog)?, 0);
    Ok(())
}

#[tokio::test]
async fn the_pack_gate_rechecks_the_destination_marker_after_head_cleanup() -> Result<()> {
    let mixed = Mixed::new(&[false]).await?;
    let pass = Pass::new(&mixed.backup).await?;
    let heads = pass.clean_catalog(true).await?;
    let marker = namespace_dir(mixed.backup.disk()?)?.join("destination");
    fs::write(marker, b"foreign marker")?;
    let report = pass.packs(&heads).await?;
    assert_eq!(report.deferred, 1, "{report:?}");
    assert!(
        report
            .deferred_reason
            .context("fence refusal")?
            .contains("fence")
    );
    mixed.kept()
}

async fn live(backup: &Backup, last: u64, limits: RepackLimits) -> Result<()> {
    crate::cli::actions::prune::handle(
        crate::cli::actions::Action::Prune {
            yes: true,
            abandon: None,
            json: false,
            name: "t".into(),
            policy: Retention {
                last,
                ..Retention::default()
            },
            min_dead_percent: limits.min_dead_percent,
            max_repack: limits.max_repack,
            s3_admin_config: None,
            deep: true,
            allow_large: None,
            dry_run: false,
            wait: false,
        },
        &crate::cli::globals::GlobalArgs::new(&backup.cfg, true),
    )
    .await
}

#[tokio::test]
async fn live_prune_repack_allowance_is_charged_only_below_the_threshold() -> Result<()> {
    let backup = Backup::new(&[false])?;
    let mixed = backup.seed(&[KEPT, DEAD]).await?;
    backup.history().await?;
    let original = backup.path(mixed)?;
    let len = fs::metadata(&original)?.len();
    live(&backup, 2, RepackLimits::default()).await?;
    assert!(original.is_file());
    live(
        &backup,
        2,
        RepackLimits {
            min_dead_percent: 50,
            max_repack: len - 1,
        },
    )
    .await?;
    assert!(original.is_file());
    live(
        &backup,
        2,
        RepackLimits {
            min_dead_percent: 50,
            max_repack: len,
        },
    )
    .await?;
    assert!(!original.exists());
    let catalog = backup.catalog()?;
    reclaimed(&catalog, mixed)?;
    let marker = dest(&catalog)?;
    for witness in crate::engine::prune::testing::witnesses(&catalog, marker.id)? {
        check_recovery(&backup, witness.generation).await?;
    }
    Ok(())
}

#[tokio::test]
async fn live_prune_publishes_for_a_late_survivor_in_the_same_invocation() -> Result<()> {
    let mixed = Mixed::new(&[false]).await?;
    let catalog = mixed.backup.catalog()?;
    let id = dest(&catalog)?.id;
    {
        let pass = Pass::new(&mixed.backup).await?;
        pass.clean_catalog(true).await?;
    }
    catalog.record_pack_lost(mixed.survivor, id)?;
    mixed.backup.seed(&[KEPT]).await?;
    catalog.hold_complete_versions(&[id])?;
    let before = catalog.catalog_generation()?;
    live(&mixed.backup, 0, RepackLimits::default()).await?;
    assert_eq!(catalog.catalog_generation()?, before + 2);
    assert!(!mixed.backup.path(mixed.original)?.exists());
    assert_eq!(barrier(&catalog)?, 0);
    Ok(())
}

#[tokio::test]
async fn live_prune_reconciles_and_removes_a_stopped_first_pack_put() -> Result<()> {
    let backup = Backup::new(&[false])?;
    let catalog = backup.catalog()?;
    let place = dest(&catalog)?;
    let scratch = Scratch::new(&backup.cfg);
    let lock = std::sync::Arc::new(CatalogLock::try_acquire(&backup.cfg, "t")?);
    let public = catalog.backup_id()?;
    let (spool, proposal) = testing::sealed(&catalog, &lock, &scratch, &[DEAD])?;
    drop(lock);
    let store =
        Store::open(place.kind, &place.target, &Namespace::format1(&public))?.context("disk")?;
    catalog.propose_pack(&proposal, &[place.id])?;
    store_pack(&store, &spool).await?;
    let path = backup.path(proposal.hash)?;
    assert!(path.exists());
    live(&backup, 1, RepackLimits::default()).await?;
    assert!(!path.exists());
    reclaimed(&catalog, proposal.hash)?;
    assert!(catalog.never_published()?);
    Ok(())
}

#[tokio::test]
async fn live_prune_rechecks_after_a_run_reuses_a_retiring_chunk() -> Result<()> {
    live_faults::assert_revived_chunk(false).await
}

#[tokio::test]
async fn pack_cleanup_requires_head_proof_in_this_pass() -> Result<()> {
    let mixed = Mixed::new(&[false]).await?;
    {
        let pass = Pass::new(&mixed.backup).await?;
        pass.clean_catalog(true).await?;
    }
    let pass = Pass::new(&mixed.backup).await?;
    let report = pass.packs(&[]).await?;
    assert_eq!(report.deleted, 0);
    assert!(
        report
            .deferred_reason
            .is_some_and(|reason| reason.contains("head cleanup"))
    );
    mixed.kept()
}

mod live_faults;

#[tokio::test]
async fn deferred_prepared_cleanup_counts_stopped_intents_without_retiring_rows() -> Result<()> {
    let backup = Backup::new(&[false])?;
    let original = backup.seed(&[KEPT, DEAD]).await?;
    backup.seed(&[DEAD]).await?;
    backup.history().await?;
    backup.retire().await?;
    let pass = Pass::new(&backup).await?;
    let heads = pass.clean_catalog(true).await?;
    let dest = pass.first()?;
    let ident = dest.ident.context("marker")?;
    let copy = ObjectKey::Pack(original, fs::metadata(backup.path(original)?)?.len());
    pass.catalog
        .record_archival_deletes(dest.id, ident, &[copy], barrier(&pass.catalog)?)?;
    Connection::open(pass.catalog.db_path())?.execute(
        "UPDATE PackCopies SET state = 'deleted'
         WHERE pack_id = (SELECT pack_id FROM Packs WHERE hash = ?1)",
        [original.as_bytes().as_slice()],
    )?;
    let publisher = pass.publisher();
    let outlets = pass.outlets()?;
    let outlet = outlets.first().context("destination")?;
    let mut report = PackDeleteReport::default();
    let prepared = prepare_at(
        &publisher,
        &pass.catalog,
        outlet,
        Preconditions {
            head: heads.first(),
            ..Default::default()
        },
        &mut report,
    )
    .await?
    .context("stopped pack intents")?;
    prepared.defer("waiting for peer evidence", &mut report)?;
    assert_eq!(report.deferred, 2, "{report:?}");
    Connection::open(pass.catalog.db_path())?.execute(
        "UPDATE HeldVersions SET seal_gen = ?",
        [i64::try_from(pass.catalog.catalog_generation()?)? + 1],
    )?;
    let report = pass.packs(&heads).await?;
    assert!(report.publication_asked_for.is_some(), "{report:?}");
    assert_eq!(report.deferred, 2, "{report:?}");
    assert_eq!(report.intents_given_up, 1, "{report:?}");
    assert!(backup.path(original)?.is_file());
    Ok(())
}
