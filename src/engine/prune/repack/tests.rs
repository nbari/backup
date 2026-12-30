use super::*;
use crate::{
    engine::{
        create::{CreateBackupRequest, created},
        destination::admit,
        lock::CatalogLock,
        pack::PackBuilder,
        prune::Retention,
        recover::Recovery,
        restore::{RestoreOptions, restore, select},
        run::{RunBackupRequest, run},
        testing::{TempRoot, pack_path},
        walk::IgnoreRules,
        wkey::{self, Keys},
        write::Recorder,
    },
    storage::{
        BlobStore, Namespace, ObjectKey, PackHash, Store,
        spool::{Scratch, Spooled},
        store_pack,
    },
    utils::{format::escaped_path, stat::Unchecked},
};
use bip39::Mnemonic;
use jiff::Timestamp;
use rusqlite::Connection;
use std::{
    cell::RefCell,
    fs,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const KEPT: &[u8] = b"kept file";
const DEAD: &[u8] = b"dead file";

struct Backup {
    root: TempRoot,
    cfg: PathBuf,
    src: PathBuf,
    dest: [PathBuf; 2],
    mnemonic: Mnemonic,
}

impl Backup {
    fn new() -> Result<Self> {
        let root = TempRoot::new()?;
        let cfg = root.path().join("cfg");
        let src = root.path().join("src");
        let dest = [root.path().join("a"), root.path().join("b")];
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir(&src)?;
        let backup = created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: dest
                .iter()
                .map(|path| Ok(path.to_str().context("non-UTF-8 destination")?.to_owned()))
                .collect::<Result<Vec<_>>>()?,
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

    fn catalog(&self) -> Result<SqliteCatalog> {
        SqliteCatalog::open(&self.cfg.join("t.db"))
    }

    fn keys(&self) -> Result<Keys> {
        wkey::cached_keys(&self.cfg, "t")
    }

    async fn seed(&self, chunks: &[&[u8]], at: usize) -> Result<PackHash> {
        self.seed_write(chunks, at, true).await
    }

    async fn seed_write(&self, chunks: &[&[u8]], at: usize, count: bool) -> Result<PackHash> {
        let catalog = self.catalog()?;
        let key = catalog.public_key()?;
        let scratch = Scratch::new(&self.cfg);
        let mut builder = PackBuilder::new(&scratch)?;
        for chunk in chunks {
            builder.push(chunk, &self.keys()?.naming_key)?;
        }
        let (spool, proposal) = builder.finish(&[key])?;
        let destinations = catalog.destinations()?;
        let ids: Vec<_> = destinations.iter().take(at).map(|dest| dest.id).collect();
        let intents = catalog.propose_pack(&proposal, &ids)?;
        for (destination, intent) in destinations.iter().zip(intents) {
            let store = Store::open(destination.kind, &destination.target, &Namespace::of(&key))?
                .context("Missing store")?;
            store_pack(&store, &spool).await?;
            if count {
                catalog.record_pack_copy(intent.hash, destination.id, intent.attempt)?;
            }
        }
        Ok(proposal.hash)
    }

    async fn run(&self) -> Result<i64> {
        let keys = self.keys()?;
        Ok(run(RunBackupRequest {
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
            naming_key: keys.naming_key,
            catalog_key: keys.catalog_key,
            lock: CatalogLock::try_acquire(&self.cfg, "t")?,
        })
        .await?
        .version)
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

    async fn retire(
        &self,
        limits: &RepackLimits,
        before_write: impl Fn(PackHash) -> Result<()>,
    ) -> Result<()> {
        let lock = Arc::new(CatalogLock::try_acquire(&self.cfg, "t")?);
        let catalog = self.catalog()?;
        let keys = Arc::new(self.keys()?.catalog_key);
        let scratch = Scratch::new(&self.cfg);
        let path = tempfile::NamedTempFile::new_in(&self.cfg)?;
        let recorder = Recorder::new(catalog.clone(), lock);
        let public_key = catalog.public_key()?;
        let mut admitted = Vec::new();
        let destinations = catalog.destinations()?;
        let labels: Vec<_> = destinations
            .iter()
            .map(crate::db::sqlite::Destination::label)
            .collect();
        for dest in &destinations {
            let store = Store::open(dest.kind, &dest.target, &Namespace::of(&public_key))?
                .context("Missing store")?;
            admitted.push(admit(&catalog, dest, &store, &keys).await?);
        }
        let mut outlets = Vec::new();
        for ((dest, admitted), name) in destinations.iter().zip(&admitted).zip(&labels) {
            outlets.push(Outlet {
                dest_id: dest.id,
                name,
                store: &admitted.store,
                ident: dest.ident.context("Missing marker")?,
                seen: admitted.seen,
            });
        }
        let publisher = Publisher {
            recorder: &recorder,
            config_dir: &self.cfg,
            name: "t",
            key: &keys,
            scratch: &scratch,
            public_key,
        };
        let policy = Retention {
            last: 2,
            ..Retention::default()
        };
        if let Some((_, reason)) = super::settle(&publisher, &outlets).await?.first() {
            anyhow::bail!("{reason}");
        }
        let checks_file = tempfile::NamedTempFile::new_in(scratch.directory())?;
        let checks = crate::db::sqlite::PackChecks::open(checks_file.path())?;
        let plan = catalog.plan_prune(path.path(), limits, {
            let mut selection =
                crate::engine::prune::Selection::new(&policy, Timestamp::UNIX_EPOCH);
            move |id, time, latest| selection.keep_version(id, time, latest)
        })?;
        crate::engine::prune::content::prove(
            &plan,
            &checks,
            &outlets,
            false,
            &mut crate::engine::prune::content::Report::new(true),
            &mut |_| Ok(()),
        )
        .await?;
        super::retire(
            || {
                catalog
                    .resume_retention_mark(path.path(), &plan)?
                    .context("Missing mark")
            },
            limits,
            &publisher,
            &outlets,
            Some(&checks),
            before_write,
            &mut OrphanSummary::default(),
        )
        .await
        .map(|_| ())
    }

    async fn publish_pending(&self, indices: &[usize]) -> Result<usize> {
        let lock = Arc::new(CatalogLock::try_acquire(&self.cfg, "t")?);
        let catalog = self.catalog()?;
        let keys = Arc::new(self.keys()?.catalog_key);
        let scratch = Scratch::new(&self.cfg);
        let recorder = Recorder::new(catalog.clone(), lock);
        let public_key = catalog.public_key()?;
        let destinations = catalog.destinations()?;
        let mut admitted = Vec::new();
        for index in indices {
            let dest = destinations.get(*index).context("Missing destination")?;
            let store = Store::open(dest.kind, &dest.target, &Namespace::of(&public_key))?
                .context("Missing store")?;
            admitted.push((dest, admit(&catalog, dest, &store, &keys).await?));
        }
        let labels: Vec<_> = admitted.iter().map(|(dest, _)| dest.label()).collect();
        let outlets: Vec<_> = admitted
            .iter()
            .zip(&labels)
            .map(|((dest, at), name)| {
                Ok(Outlet {
                    dest_id: dest.id,
                    name,
                    store: &at.store,
                    ident: dest.ident.context("Missing marker")?,
                    seen: at.seen,
                })
            })
            .collect::<Result<_>>()?;
        let publisher = Publisher {
            recorder: &recorder,
            config_dir: &self.cfg,
            name: "t",
            key: &keys,
            scratch: &scratch,
            public_key,
        };
        let result = crate::engine::prune::publish_barriers(&publisher, &outlets).await?;
        assert!(result.troubles.is_empty(), "{:?}", result.troubles);
        Ok(result.reached.len())
    }

    async fn clean_heads(&self, index: usize) -> Result<crate::engine::prune::HeadCleanupReport> {
        self.clean_heads_after(index, || Ok(())).await
    }

    async fn clean_heads_after(
        &self,
        index: usize,
        after_admit: impl FnOnce() -> Result<()>,
    ) -> Result<crate::engine::prune::HeadCleanupReport> {
        let lock = Arc::new(CatalogLock::try_acquire(&self.cfg, "t")?);
        let catalog = self.catalog()?;
        let keys = Arc::new(self.keys()?.catalog_key);
        let scratch = Scratch::new(&self.cfg);
        let recorder = Recorder::new(catalog.clone(), lock);
        let public_key = catalog.public_key()?;
        let destinations = catalog.destinations()?;
        let dest = destinations.get(index).context("Missing destination")?;
        let store = Store::open(dest.kind, &dest.target, &Namespace::of(&public_key))?
            .context("Missing store")?;
        let admitted = admit(&catalog, dest, &store, &keys).await?;
        after_admit()?;
        let label = dest.label();
        let outlet = Outlet {
            dest_id: dest.id,
            name: &label,
            store: &admitted.store,
            ident: dest.ident.context("Missing marker")?,
            seen: admitted.seen,
        };
        let publisher = Publisher {
            recorder: &recorder,
            config_dir: &self.cfg,
            name: "t",
            key: &keys,
            scratch: &scratch,
            public_key,
        };
        let reports = crate::engine::prune::remove_old_heads(&publisher, &[outlet]).await?;
        reports.into_iter().next().context("Missing cleanup report")
    }

    async fn sweep_catalog(
        &self,
        index: usize,
        head: crate::engine::prune::HeadCleanupReport,
    ) -> Result<crate::engine::prune::CatalogSweepReport> {
        self.sweep_catalog_after(index, head, || Ok(())).await
    }

    async fn sweep_catalog_after(
        &self,
        index: usize,
        head: crate::engine::prune::HeadCleanupReport,
        after_admit: impl FnOnce() -> Result<()>,
    ) -> Result<crate::engine::prune::CatalogSweepReport> {
        let lock = Arc::new(CatalogLock::try_acquire(&self.cfg, "t")?);
        let catalog = self.catalog()?;
        let keys = Arc::new(self.keys()?.catalog_key);
        let scratch = Scratch::new(&self.cfg);
        let recorder = Recorder::new(catalog.clone(), lock);
        let public_key = catalog.public_key()?;
        let destinations = catalog.destinations()?;
        let dest = destinations.get(index).context("Missing destination")?;
        let store = Store::open(dest.kind, &dest.target, &Namespace::of(&public_key))?
            .context("Missing store")?;
        let admitted = admit(&catalog, dest, &store, &keys).await?;
        after_admit()?;
        let label = dest.label();
        let outlet = Outlet {
            dest_id: dest.id,
            name: &label,
            store: &admitted.store,
            ident: dest.ident.context("Missing marker")?,
            seen: admitted.seen,
        };
        let publisher = Publisher {
            recorder: &recorder,
            config_dir: &self.cfg,
            name: "t",
            key: &keys,
            scratch: &scratch,
            public_key,
        };
        let reports =
            crate::engine::prune::sweep_catalog_objects(&publisher, &[outlet], &[head]).await?;
        reports.into_iter().next().context("Missing sweep report")
    }

    async fn check_restore(
        &self,
        cfg: &Path,
        version: i64,
        drive: usize,
        expected: &[u8],
    ) -> Result<()> {
        let selection = select(cfg, "t", None, Some(version))?.context("Missing version")?;
        let into = self.root.path().join(format!("restore-{version}-{drive}"));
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
        assert_eq!(fs::read(restored.join("kept"))?, KEPT);
        assert_eq!(fs::read(restored.join("changed"))?, expected);
        assert!(!restored.join("dead").try_exists()?);
        Ok(())
    }

    fn path(&self, index: usize, hash: PackHash) -> Result<PathBuf> {
        pack_path(self.dest.get(index).context("Missing drive")?, hash)
    }
}

fn salt(path: &Path) -> Result<[u8; 16]> {
    use std::io::Read;
    let mut salt = [0; 16];
    fs::File::open(path)?.read_exact(&mut salt)?;
    Ok(salt)
}

#[tokio::test]
async fn prune_barrier_publishes_twice_per_admitted_marker_and_stops() -> Result<()> {
    let backup = Backup::new()?;
    backup.seed(&[KEPT, DEAD], 2).await?;
    backup.history().await?;
    backup
        .retire(&RepackLimits::default(), |_| {
            anyhow::bail!("Unexpected pack write")
        })
        .await?;
    let catalog = backup.catalog()?;
    let destinations = catalog.destinations()?;
    let [first, second] = destinations.as_slice() else {
        anyhow::bail!("Expected two destinations")
    };
    assert!(!catalog.prune_barrier_met(first.id)?);
    assert!(!catalog.prune_barrier_met(second.id)?);
    assert_eq!(backup.publish_pending(&[0]).await?, 2);
    assert!(catalog.prune_barrier_met(first.id)?);
    assert!(!catalog.prune_barrier_met(second.id)?);
    assert_eq!(backup.publish_pending(&[0]).await?, 0);
    assert_eq!(backup.publish_pending(&[1]).await?, 2);
    assert!(catalog.prune_barrier_met(second.id)?);
    assert_eq!(catalog.retained_closures(first.id)?.len(), 2);
    assert_eq!(catalog.retained_closures(second.id)?.len(), 2);
    for witness in catalog.retained_closures(first.id)? {
        let generation = witness.publication.generation;
        let cfg = backup.root.path().join(format!("retained-{generation}"));
        crate::engine::create::make_config_dir(&cfg)?;
        let recovered = Recovery::begin(&cfg, "t")?
            .recover(
                &escaped_path(&backup.dest[0]),
                Some(generation),
                || Ok(Zeroizing::new(backup.mnemonic.to_string())),
                crate::engine::recover::CONFIRMED,
            )
            .await?;
        assert_eq!(recovered.generation, generation);
        let image = SqliteCatalog::open_to_read(&recovered.db_path)?;
        image.check()?;
        assert_eq!(image.latest_version()?, Some(3));
    }
    let older = catalog
        .retained_closures(first.id)?
        .last()
        .context("Missing older witness")?
        .publication
        .generation;
    let local = crate::engine::publish::publication_dir(&backup.cfg, "t")
        .join(format!("{older}.{}.state", first.id));
    fs::remove_file(local)?;
    assert_eq!(backup.publish_pending(&[0]).await?, 1);
    assert!(catalog.prune_barrier_met(first.id)?);
    Ok(())
}

#[tokio::test]
async fn older_heads_are_removed_after_two_checked_witnesses() -> Result<()> {
    let backup = Backup::new()?;
    backup.seed(&[KEPT, DEAD], 2).await?;
    backup.history().await?;
    backup
        .retire(&RepackLimits::default(), |_| {
            anyhow::bail!("Unexpected pack write")
        })
        .await?;
    assert_eq!(backup.publish_pending(&[0]).await?, 2);
    let report = backup.clean_heads(0).await?;
    assert_eq!(
        report.dest_id,
        backup
            .catalog()?
            .destinations()?
            .first()
            .context("destination")?
            .id
    );
    assert!(report.removed > 0, "{report:?}");
    assert_eq!(report.kept_witnesses, 2);
    assert_eq!(report.kept_newer, 0);
    assert!(report.reason.is_none(), "{report:?}");
    let catalog = backup.catalog()?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .next()
        .context("destination")?;
    for witness in catalog.retained_closures(dest.id)? {
        let generation = witness.publication.generation;
        let cfg = backup
            .root
            .path()
            .join(format!("after-cleanup-{generation}"));
        crate::engine::create::make_config_dir(&cfg)?;
        let recovered = Recovery::begin(&cfg, "t")?
            .recover(
                &escaped_path(&backup.dest[0]),
                Some(generation),
                || Ok(Zeroizing::new(backup.mnemonic.to_string())),
                crate::engine::recover::CONFIRMED,
            )
            .await?;
        SqliteCatalog::open_to_read(&recovered.db_path)?.check()?;
    }
    Ok(())
}

#[tokio::test]
async fn one_retained_head_keeps_older_heads() -> Result<()> {
    let backup = Backup::new()?;
    fs::write(backup.src.join("kept"), KEPT)?;
    backup.run().await?;
    let report = backup.clean_heads(0).await?;
    assert_eq!(report.removed, 0);
    assert!(report.reason.is_some());
    Ok(())
}

fn catalog_object_path(
    backup: &Backup,
    family: &str,
    digest: crate::utils::hash::BlobDigest,
) -> Result<PathBuf> {
    let namespace = Namespace::of(&backup.catalog()?.public_key()?);
    let hash = hex::encode(digest.hash);
    Ok(backup.dest[0]
        .join(namespace.as_str())
        .join(family)
        .join(hash.get(..2).context("shard")?)
        .join(hash))
}

fn loose_catalog_object(
    backup: &Backup,
    family: &str,
    bytes: &[u8],
    old: bool,
) -> Result<(crate::utils::hash::BlobDigest, PathBuf)> {
    let digest = crate::utils::hash::BlobDigest::of(bytes);
    let path = catalog_object_path(backup, family, digest)?;
    fs::create_dir_all(path.parent().context("object parent")?)?;
    fs::write(&path, bytes)?;
    if old {
        fs::File::open(&path)?.set_modified(
            std::time::SystemTime::now()
                - crate::engine::destination::STAGING_IDLE
                - std::time::Duration::from_secs(60),
        )?;
    }
    Ok((digest, path))
}

#[tokio::test]
async fn review_dispatched_sweep_row_whose_object_is_gone_does_not_wedge_disk() -> Result<()> {
    let backup = Backup::new()?;
    backup.history().await?;
    let head = backup.clean_heads(0).await?;
    let catalog = backup.catalog()?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .next()
        .context("destination")?;
    let ident = dest.ident.context("marker")?;
    let (loose, path) = loose_catalog_object(&backup, "catalog-manifests", b"review loose", true)?;
    catalog.record_archival_deletes(dest.id, ident, &[ObjectKey::CatalogManifest(loose)], 0)?;
    let rows = catalog.delete_intents_name_page(ident, None, 10)?;
    catalog.start_delete_page(&rows)?;
    fs::remove_file(&path)?; // The unlink landed; stopped before mark.
    let first = backup.sweep_catalog(0, head).await?;
    let head = backup.clean_heads(0).await?;
    let second = backup.sweep_catalog(0, head).await?;
    assert!(
        first.reason.is_none() && second.reason.is_none(),
        "{first:?} / {second:?}"
    );
    assert_eq!(catalog.pending_sweep_deletes(ident, "manifest")?, 0);
    Ok(())
}

#[tokio::test]
async fn sweep_keeps_pins_and_young_objects_and_resumes_old_intents() -> Result<()> {
    let backup = Backup::new()?;
    backup.history().await?;
    let head = backup.clean_heads(0).await?;
    assert!(head.reason.is_none(), "{head:?}");
    let catalog = backup.catalog()?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .next()
        .context("destination")?;
    let ident = dest.ident.context("marker")?;
    let retained = catalog.retained_closures(dest.id)?;
    let witness = retained.first().context("witness")?.publication;
    let manifest = catalog_object_path(&backup, "catalog-manifests", witness.manifest)?;
    fs::File::open(&manifest)?.set_modified(
        std::time::SystemTime::now()
            - crate::engine::destination::STAGING_IDLE
            - std::time::Duration::from_secs(60),
    )?;
    let mut pinned_piece_paths = Vec::new();
    let scratch = Scratch::new(&backup.cfg);
    for closure in &retained {
        let at = closure.publication;
        let evidence = crate::engine::publish::visit_closure_objects(
            (&backup.cfg, "t"),
            &scratch,
            (dest.id, at.generation, at.state_digest, at.manifest),
            |key| {
                if let ObjectKey::CatalogPiece(digest) = key {
                    let path = catalog_object_path(&backup, "catalog-pieces", digest)?;
                    fs::File::open(&path)?.set_modified(
                        std::time::SystemTime::now()
                            - crate::engine::destination::STAGING_IDLE
                            - std::time::Duration::from_secs(60),
                    )?;
                    pinned_piece_paths.push(path);
                }
                Ok(())
            },
        )
        .await?;
        assert!(matches!(
            evidence,
            crate::engine::publish::Evidence::Valid(())
        ));
    }
    let (loose_manifest, old_manifest) =
        loose_catalog_object(&backup, "catalog-manifests", b"loose manifest", true)?;
    let (loose_piece, old_piece) =
        loose_catalog_object(&backup, "catalog-pieces", b"loose piece", true)?;
    let (young_piece, young_path) =
        loose_catalog_object(&backup, "catalog-pieces", b"young piece", false)?;
    catalog.record_archival_deletes(
        dest.id,
        ident,
        &[
            ObjectKey::CatalogManifest(witness.manifest),
            ObjectKey::CatalogManifest(loose_manifest),
            ObjectKey::CatalogPiece(young_piece),
        ],
        0,
    )?;
    let report = backup.sweep_catalog(0, head).await?;
    assert_eq!(report.dest_id, dest.id);
    assert!(report.reason.is_none(), "{report:?}");
    assert!(report.removed >= 2, "{report:?}");
    assert!(report.kept >= 1, "{report:?}");
    assert!(report.deferred_young >= 1, "{report:?}");
    assert!(manifest.exists());
    assert!(!old_manifest.exists());
    assert!(!old_piece.exists());
    assert!(young_path.exists());
    assert!(pinned_piece_paths.iter().all(|path| path.exists()));
    assert_eq!(catalog.pending_sweep_deletes(ident, "manifest")?, 0);
    assert_eq!(catalog.pending_sweep_deletes(ident, "piece")?, 0);
    assert_eq!(loose_piece.len, u64::try_from(b"loose piece".len())?);
    for closure in retained {
        let generation = closure.publication.generation;
        let cfg = backup.root.path().join(format!("after-sweep-{generation}"));
        crate::engine::create::make_config_dir(&cfg)?;
        let recovered = Recovery::begin(&cfg, "t")?
            .recover(
                &escaped_path(&backup.dest[0]),
                Some(generation),
                || Ok(Zeroizing::new(backup.mnemonic.to_string())),
                crate::engine::recover::CONFIRMED,
            )
            .await?;
        SqliteCatalog::open_to_read(&recovered.db_path)?.check()?;
    }
    Ok(())
}

#[tokio::test]
async fn foreign_head_defers_catalog_sweep() -> Result<()> {
    let backup = Backup::new()?;
    backup.history().await?;
    let first = backup.clean_heads(0).await?;
    assert!(first.reason.is_none(), "{first:?}");
    let namespace = Namespace::of(&backup.catalog()?.public_key()?);
    let foreign = backup.dest[0]
        .join(namespace.as_str())
        .join("heads")
        .join("1");
    fs::write(&foreign, b"foreign")?;
    let (_, old_piece) = loose_catalog_object(&backup, "catalog-pieces", b"foreign wait", true)?;
    let head = backup.clean_heads(0).await?;
    assert!(head.kept_invalid > 0, "{head:?}");
    let report = backup.sweep_catalog(0, head).await?;
    assert!(report.deferred_heads > 0, "{report:?}");
    assert!(old_piece.exists());
    fs::remove_file(&foreign)?;
    let report = backup
        .sweep_catalog_after(0, first, || {
            fs::write(foreign.with_file_name("not-a-generation"), b"foreign")?;
            Ok(())
        })
        .await?;
    assert!(report.deferred_heads > 0, "{report:?}");
    assert!(old_piece.exists());
    Ok(())
}

#[tokio::test]
async fn run_and_repair_leave_pending_catalog_sweep_intent_untouched() -> Result<()> {
    let backup = Backup::new()?;
    backup.history().await?;
    let catalog = backup.catalog()?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .next()
        .context("destination")?;
    let ident = dest.ident.context("marker")?;
    let (digest, path) = loose_catalog_object(&backup, "catalog-pieces", b"pending sweep", true)?;
    catalog.record_archival_deletes(dest.id, ident, &[ObjectKey::CatalogPiece(digest)], 0)?;
    backup.run().await?;
    assert!(path.exists());
    assert_eq!(catalog.pending_sweep_deletes(ident, "piece")?, 1);
    crate::engine::verify::verify(
        &backup.cfg,
        "t",
        Some(CatalogLock::try_acquire(&backup.cfg, "t")?),
        Some(backup.keys()?),
    )
    .await?;
    assert!(path.exists());
    assert_eq!(catalog.pending_sweep_deletes(ident, "piece")?, 1);
    Ok(())
}

#[tokio::test]
async fn a_damaged_retained_manifest_keeps_every_older_head() -> Result<()> {
    for witness_index in 0..2 {
        let backup = Backup::new()?;
        backup.seed(&[KEPT, DEAD], 2).await?;
        backup.history().await?;
        backup
            .retire(&RepackLimits::default(), |_| {
                anyhow::bail!("Unexpected pack write")
            })
            .await?;
        assert_eq!(backup.publish_pending(&[0]).await?, 2);
        let catalog = backup.catalog()?;
        let dest = catalog
            .destinations()?
            .into_iter()
            .next()
            .context("destination")?;
        let witness = catalog
            .retained_closures(dest.id)?
            .get(witness_index)
            .context("retained witness")?
            .publication;
        let path = catalog_object_path(&backup, "catalog-manifests", witness.manifest)?;
        let mut bytes = fs::read(&path)?;
        *bytes.first_mut().context("manifest bytes")? ^= 1;
        fs::write(&path, bytes)?;
        let report = backup.clean_heads(0).await?;
        assert_eq!(report.removed, 0, "{report:?}");
        assert!(
            report
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("lost"))
        );
        assert!(
            catalog
                .retained_closures(dest.id)?
                .iter()
                .all(|at| !at.valid)
        );
    }
    Ok(())
}

#[tokio::test]
async fn damaged_or_missing_retained_piece_keeps_older_heads() -> Result<()> {
    for (witness_index, remove) in [(0, false), (0, true), (1, false), (1, true)] {
        let backup = Backup::new()?;
        backup.seed(&[KEPT, DEAD], 2).await?;
        backup.history().await?;
        backup
            .retire(&RepackLimits::default(), |_| {
                anyhow::bail!("Unexpected pack write")
            })
            .await?;
        assert_eq!(backup.publish_pending(&[0]).await?, 2);
        let catalog = backup.catalog()?;
        let dest = catalog
            .destinations()?
            .into_iter()
            .next()
            .context("destination")?;
        let witness = catalog
            .retained_closures(dest.id)?
            .get(witness_index)
            .context("retained witness")?
            .publication;
        let mut piece = None;
        let evidence = crate::engine::publish::visit_closure_objects(
            (&backup.cfg, "t"),
            &Scratch::new(&backup.cfg),
            (
                dest.id,
                witness.generation,
                witness.state_digest,
                witness.manifest,
            ),
            |object| {
                if let crate::storage::ObjectKey::CatalogPiece(digest) = object {
                    piece.get_or_insert(digest);
                }
                Ok(())
            },
        )
        .await?;
        assert!(matches!(
            evidence,
            crate::engine::publish::Evidence::Valid(())
        ));
        let path = catalog_object_path(&backup, "catalog-pieces", piece.context("piece")?)?;
        if remove {
            fs::remove_file(path)?;
        } else {
            let mut bytes = fs::read(&path)?;
            *bytes.first_mut().context("piece bytes")? ^= 1;
            fs::write(path, bytes)?;
        }
        let report = backup.clean_heads(0).await?;
        assert_eq!(report.removed, 0, "{report:?}");
        assert!(
            catalog
                .retained_closures(dest.id)?
                .iter()
                .all(|at| !at.valid)
        );
    }
    Ok(())
}

#[tokio::test]
async fn damaged_retained_head_keeps_older_heads() -> Result<()> {
    for witness_index in 0..2 {
        let backup = Backup::new()?;
        backup.seed(&[KEPT, DEAD], 2).await?;
        backup.history().await?;
        backup
            .retire(&RepackLimits::default(), |_| {
                anyhow::bail!("Unexpected pack write")
            })
            .await?;
        assert_eq!(backup.publish_pending(&[0]).await?, 2);
        let catalog = backup.catalog()?;
        let dest = catalog
            .destinations()?
            .into_iter()
            .next()
            .context("destination")?;
        let generation = catalog
            .retained_closures(dest.id)?
            .get(witness_index)
            .context("retained witness")?
            .publication
            .generation;
        let namespace = Namespace::of(&catalog.public_key()?);
        let path = backup.dest[0]
            .join(namespace.as_str())
            .join(format!("heads/{generation}"));
        let mut bytes = fs::read(&path)?;
        *bytes.first_mut().context("head bytes")? ^= 1;
        let report = backup
            .clean_heads_after(0, || {
                fs::write(path, bytes)?;
                Ok(())
            })
            .await?;
        assert_eq!(report.removed, 0, "{report:?}");
        assert!(
            catalog
                .retained_closures(dest.id)?
                .iter()
                .all(|at| !at.valid)
        );
    }
    Ok(())
}

#[tokio::test]
async fn unauthentic_old_head_stays_while_authenticated_ones_go() -> Result<()> {
    let backup = Backup::new()?;
    backup.seed(&[KEPT, DEAD], 2).await?;
    backup.history().await?;
    backup
        .retire(&RepackLimits::default(), |_| {
            anyhow::bail!("Unexpected pack write")
        })
        .await?;
    assert_eq!(backup.publish_pending(&[0]).await?, 2);
    let namespace = Namespace::of(&backup.catalog()?.public_key()?);
    let foreign = backup.dest[0].join(namespace.as_str()).join("heads/1");
    fs::write(&foreign, b"another backup's head")?;
    let report = backup.clean_heads(0).await?;
    assert!(report.removed > 0, "{report:?}");
    assert_eq!(report.kept_invalid, 1);
    assert_eq!(fs::read(foreign)?, b"another backup's head");
    Ok(())
}

#[tokio::test]
async fn an_object_of_another_length_at_a_head_name_is_not_read() -> Result<()> {
    use crate::engine::catalog_pages::head::head_len;
    // Far more than a cleanup could read or spool: it has to tell by the
    // length alone. Bytes as long as a head that are no head are read.
    for len in [1 << 40, head_len(0) as u64] {
        let backup = Backup::new()?;
        backup.seed(&[KEPT, DEAD], 2).await?;
        backup.history().await?;
        backup
            .retire(&RepackLimits::default(), |_| {
                anyhow::bail!("Unexpected pack write")
            })
            .await?;
        assert_eq!(backup.publish_pending(&[0]).await?, 2);
        let namespace = Namespace::of(&backup.catalog()?.public_key()?);
        let foreign = backup.dest[0].join(namespace.as_str()).join("heads/1");
        fs::remove_file(&foreign)?;
        fs::File::create(&foreign)?.set_len(len)?;
        let started = std::time::Instant::now();
        let report = backup.clean_heads(0).await?;
        // Reading a terabyte takes many times as long as this.
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
        assert!(report.reason.is_none(), "{report:?}");
        assert!(report.removed > 0, "{report:?}");
        assert_eq!(report.kept_invalid, 1);
        assert_eq!(fs::metadata(&foreign)?.len(), len);
    }
    Ok(())
}

#[tokio::test]
async fn authenticated_sibling_below_witness_is_removed() -> Result<()> {
    use crate::engine::catalog_pages::head::Head;
    let backup = Backup::new()?;
    backup.seed(&[KEPT, DEAD], 2).await?;
    backup.history().await?;
    backup
        .retire(&RepackLimits::default(), |_| {
            anyhow::bail!("Unexpected pack write")
        })
        .await?;
    assert_eq!(backup.publish_pending(&[0]).await?, 2);
    let catalog = backup.catalog()?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .next()
        .context("destination")?;
    let older = catalog
        .retained_closures(dest.id)?
        .last()
        .context("witness")?
        .publication;
    let generation = crate::storage::Generation::new(1)?;
    let sibling = Head {
        generation,
        version: 1,
        destination: dest.ident.context("marker")?,
        manifest: older.manifest,
        image_commitment: [0; 32],
    }
    .encode(&backup.keys()?.catalog_key, &[])?;
    let namespace = Namespace::of(&catalog.public_key()?);
    let path = backup.dest[0].join(namespace.as_str()).join("heads/1");
    fs::write(&path, sibling)?;
    let report = backup.clean_heads(0).await?;
    assert!(report.removed > 0, "{report:?}");
    assert!(!path.exists());
    Ok(())
}

#[tokio::test]
async fn stopped_head_intent_resumes_after_witness_proof() -> Result<()> {
    let backup = Backup::new()?;
    backup.seed(&[KEPT, DEAD], 2).await?;
    backup.history().await?;
    backup
        .retire(&RepackLimits::default(), |_| {
            anyhow::bail!("Unexpected pack write")
        })
        .await?;
    assert_eq!(backup.publish_pending(&[0]).await?, 2);
    let catalog = backup.catalog()?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .next()
        .context("destination")?;
    let ident = dest.ident.context("marker")?;
    let old = crate::storage::ObjectKey::Head(crate::storage::Generation::new(1)?);
    catalog.record_archival_deletes(dest.id, ident, &[old], 0)?;
    assert_eq!(
        catalog
            .delete_intents_page(ident, "pending", true, 0, 10)?
            .len(),
        1
    );
    let report = backup.clean_heads(0).await?;
    assert!(report.reason.is_none(), "{report:?}");
    assert!(
        catalog
            .delete_intents_page(ident, "pending", true, 0, 10)?
            .is_empty()
    );
    assert!(
        !catalog
            .delete_intents_page(ident, "settled", true, 0, 10)?
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn a_journaled_delete_of_a_retained_head_is_never_sent() -> Result<()> {
    let backup = Backup::new()?;
    backup.seed(&[KEPT, DEAD], 2).await?;
    backup.history().await?;
    backup
        .retire(&RepackLimits::default(), |_| {
            anyhow::bail!("Unexpected pack write")
        })
        .await?;
    assert_eq!(backup.publish_pending(&[0]).await?, 2);
    let catalog = backup.catalog()?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .next()
        .context("destination")?;
    let ident = dest.ident.context("marker")?;
    let pair = catalog.retained_closures(dest.id)?;
    let older = pair.get(1).context("older witness")?.publication.generation;
    let heads = || -> Result<Vec<u64>> {
        let directory = crate::engine::testing::namespace_dir(&backup.dest[0])?.join("heads");
        let mut found = Vec::new();
        for entry in fs::read_dir(directory)? {
            let name = entry?.file_name();
            found.push(name.to_str().context("head name")?.parse()?);
        }
        found.sort_unstable();
        Ok(found)
    };
    let before = heads()?;
    assert!(before.contains(&older) && before.contains(&1), "{before:?}");
    // Whatever wrote them, a delete of the older retained head and one of a
    // head below it wait in the journal.
    let keys = [
        crate::storage::ObjectKey::Head(crate::storage::Generation::new(1)?),
        crate::storage::ObjectKey::Head(crate::storage::Generation::new(older)?),
    ];
    catalog.record_archival_deletes(dest.id, ident, &keys, 0)?;
    catalog.start_delete_page(&catalog.delete_intents_name_page(ident, None, 10)?)?;
    let report = backup.clean_heads(0).await?;
    let reason = report.reason.as_deref().context("the cleanup went on")?;
    assert!(reason.contains("not below"), "{reason}");
    assert_eq!(report.removed, 0);
    // Nothing was sent, the head below it included. The delete of the
    // retained head is given up for good; the other one waits.
    assert_eq!(heads()?, before);
    let pending = catalog.delete_intents_page(ident, "pending", true, 0, 10)?;
    assert_eq!(pending.len(), 1);
    assert!(matches!(
        pending.first().map(|intent| &intent.key),
        Some(crate::storage::ObjectKey::Head(generation)) if generation.get() == 1
    ));
    let refused = catalog.delete_intents_page(ident, "pending", false, 0, 10)?;
    assert_eq!(refused.len(), 1);
    assert!(
        refused
            .first()
            .and_then(|intent| intent.reason.as_deref())
            .is_some_and(|text| text.contains("not below"))
    );
    // The next cleanup goes on without it: the older heads go, the pair stays.
    let report = backup.clean_heads(0).await?;
    assert!(report.reason.is_none(), "{report:?}");
    assert!(report.removed > 0, "{report:?}");
    let left = heads()?;
    assert!(!left.contains(&1), "{left:?}");
    for witness in catalog.retained_closures(dest.id)? {
        assert!(left.contains(&witness.publication.generation), "{left:?}");
    }
    assert!(
        catalog
            .delete_intents_page(ident, "pending", true, 0, 10)?
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn authenticated_head_in_witness_gap_forces_one_more_acknowledgment() -> Result<()> {
    use crate::engine::catalog_pages::head::Head;
    let backup = Backup::new()?;
    backup.seed(&[KEPT, DEAD], 2).await?;
    backup.history().await?;
    backup
        .retire(&RepackLimits::default(), |_| {
            anyhow::bail!("Unexpected pack write")
        })
        .await?;
    assert_eq!(backup.publish_pending(&[0]).await?, 2);
    let catalog = backup.catalog()?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .next()
        .context("destination")?;
    let newer = catalog
        .retained_closures(dest.id)?
        .first()
        .context("newer witness")?
        .publication;
    let burned = catalog
        .reserve_paged_generation(newer.generation)?
        .context("generation")?
        .generation();
    catalog.advance_prune_barrier(dest.id, newer.generation)?;
    assert_eq!(backup.publish_pending(&[0]).await?, 1);
    let fake = ObjectKey::Head(crate::storage::Generation::new(burned)?);
    let bytes = Head {
        generation: crate::storage::Generation::new(burned)?,
        version: 3,
        destination: dest.ident.context("marker")?,
        manifest: newer.manifest,
        image_commitment: [0; 32],
    }
    .encode(&backup.keys()?.catalog_key, &[])?;
    let store = Store::open(
        dest.kind,
        &dest.target,
        &Namespace::of(&catalog.public_key()?),
    )?
    .context("store")?;
    store.create_spooled(&fake, &Spooled::of(bytes)).await?;
    let report = backup.clean_heads(0).await?;
    assert!(report.removed > 0, "{report:?}");
    assert!(report.reason.is_none(), "{report:?}");
    assert!(store.head(&fake).await?.is_none());
    Ok(())
}

#[tokio::test]
async fn pending_head_publication_is_settled_before_old_heads_go() -> Result<()> {
    use crate::engine::publish::paged_testing::{Event, with_hook};
    let backup = Backup::new()?;
    backup.seed(&[KEPT, DEAD], 2).await?;
    backup.history().await?;
    backup
        .retire(&RepackLimits::default(), |_| {
            anyhow::bail!("Unexpected pack write")
        })
        .await?;
    assert_eq!(backup.publish_pending(&[0]).await?, 2);
    let catalog = backup.catalog()?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .next()
        .context("destination")?;
    let newest = catalog
        .retained_closures(dest.id)?
        .first()
        .context("witness")?
        .publication
        .generation;
    catalog.advance_prune_barrier(dest.id, newest)?;
    let stopped = with_hook(
        |event| {
            if matches!(event, Event::Head(_)) {
                anyhow::bail!("stopped head");
            }
            Ok(())
        },
        backup.publish_pending(&[0]),
    )
    .await;
    assert!(stopped.is_err());
    assert_ne!(catalog.pending_paged_publications()?, []);
    let report = backup.clean_heads(0).await?;
    assert!(report.removed > 0, "{report:?}");
    assert!(report.reason.is_none(), "{report:?}");
    assert_eq!(catalog.pending_paged_publications()?, []);
    Ok(())
}

#[tokio::test]
async fn cancelled_head_between_witnesses_forces_another_acknowledgment() -> Result<()> {
    use crate::engine::publish::paged_testing::{Event, with_hook};
    let backup = Backup::new()?;
    backup.seed(&[KEPT, DEAD], 2).await?;
    backup.history().await?;
    backup
        .retire(&RepackLimits::default(), |_| {
            anyhow::bail!("Unexpected pack write")
        })
        .await?;
    assert_eq!(backup.publish_pending(&[0]).await?, 2);
    let catalog = backup.catalog()?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .next()
        .context("destination")?;
    let newest = catalog
        .retained_closures(dest.id)?
        .first()
        .context("witness")?
        .publication
        .generation;
    catalog.advance_prune_barrier(dest.id, newest)?;
    let stopped = with_hook(
        |event| {
            if matches!(event, Event::Head(_)) {
                anyhow::bail!("stopped head");
            }
            Ok(())
        },
        backup.publish_pending(&[0]),
    )
    .await;
    assert!(stopped.is_err());
    let cancelled = catalog
        .pending_paged_publications()?
        .first()
        .context("pending")?
        .generation;
    catalog.cancel_paged_publication(dest.id, cancelled)?;
    assert_eq!(backup.publish_pending(&[0]).await?, 1);
    let before = catalog.retained_closures(dest.id)?;
    assert!(before.first().context("newer")?.publication.generation > cancelled);
    assert!(before.last().context("older")?.publication.generation < cancelled);
    let report = backup.clean_heads(0).await?;
    assert!(report.removed > 0, "{report:?}");
    assert!(report.reason.is_none(), "{report:?}");
    let namespace = Namespace::of(&catalog.public_key()?);
    assert!(
        !backup.dest[0]
            .join(namespace.as_str())
            .join(format!("heads/{cancelled}"))
            .exists()
    );
    Ok(())
}

#[tokio::test]
async fn prune_repack_default_leaves_an_equal_fraction_mixed_pack_pinned() -> Result<()> {
    let backup = Backup::new()?;
    let original = backup.seed(&[KEPT, DEAD], 2).await?;
    backup.history().await?;
    backup
        .retire(&RepackLimits::default(), |_| {
            anyhow::bail!("Unexpected pack write")
        })
        .await?;
    let db = Connection::open(backup.catalog()?.db_path())?;
    let counted: i64 = db.query_row(
        "SELECT count(*) FROM PackCopies JOIN Packs USING (pack_id)
         WHERE hash = ?1 AND state = 'uploaded'",
        [original.as_bytes().as_slice()],
        |row| row.get(0),
    )?;
    assert_eq!(counted, 2);
    let entries: i64 = db.query_row(
        "SELECT count(*) FROM PackEntries JOIN Packs USING (pack_id) WHERE hash = ?1",
        [original.as_bytes().as_slice()],
        |row| row.get(0),
    )?;
    assert_eq!(entries, 2);
    Ok(())
}

#[tokio::test]
async fn prune_repack_whole_retirement_set_restores_every_kept_version_on_either_drive()
-> Result<()> {
    let backup = Backup::new()?;
    let original = backup.seed(&[KEPT, DEAD], 2).await?;
    let alternate = backup.seed(&[KEPT, DEAD], 2).await?;
    backup.history().await?;
    let original_salts = [
        salt(&backup.path(0, original)?)?,
        salt(&backup.path(0, alternate)?)?,
    ];
    let proposals = RefCell::new(Vec::new());
    let limits = RepackLimits {
        min_dead_percent: 49,
        max_repack: 0,
    };
    backup
        .retire(&limits, |hash| {
            proposals.borrow_mut().push(hash);
            Ok(())
        })
        .await?;
    let [left, right] = proposals
        .into_inner()
        .try_into()
        .map_err(|_| anyhow::anyhow!("Expected one repack per marker"))?;
    let new_salts = [
        salt(&backup.path(0, left)?)?,
        salt(&backup.path(1, right)?)?,
    ];
    assert_ne!(new_salts.first(), new_salts.last());
    assert!(new_salts.iter().all(|salt| !original_salts.contains(salt)));
    let catalog = backup.catalog()?;
    let db = Connection::open(catalog.db_path())?;
    let retired: i64 = db.query_row(
        "SELECT count(*) FROM PackCopies WHERE state = 'retiring'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(retired, 4);
    assert!(select(&backup.cfg, "t", None, Some(1)).is_err());

    for drive in 0..2 {
        for hash in [original, alternate] {
            fs::remove_file(backup.path(drive, hash)?)?;
        }
    }
    let [a, b] = &backup.dest;
    for (drive, online, offline) in [(0, a, b), (1, b, a)] {
        let away = backup.root.path().join("away");
        fs::rename(offline, &away)?;
        let cfg = backup.root.path().join(format!("recovered-{drive}"));
        crate::engine::create::make_config_dir(&cfg)?;
        Recovery::begin(&cfg, "t")?
            .recover(
                &escaped_path(online),
                None,
                || Ok(Zeroizing::new(backup.mnemonic.to_string())),
                crate::engine::recover::CONFIRMED,
            )
            .await?;
        backup.check_restore(&cfg, 2, drive, b"two").await?;
        backup.check_restore(&cfg, 3, drive, b"three").await?;
        fs::rename(away, offline)?;
    }
    Ok(())
}

#[tokio::test]
async fn prune_repack_backfill_resalts_a_pack_retired_at_only_one_marker() -> Result<()> {
    const ADDED: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for sort_winner_first in [true, false] {
        let backup = Backup::new()?;
        let catalog = backup.catalog()?;
        let db = Connection::open(catalog.db_path())?;
        let by_marker = |descending| {
            db.query_row(
                "SELECT dest_id FROM Destinations
                 ORDER BY CASE WHEN ?1 THEN ident END DESC, ident LIMIT 1",
                [descending],
                |row| row.get::<_, i64>(0),
            )
        };
        let winner = by_marker(false)?;
        let moved = by_marker(sort_winner_first)?;
        // Set the destination order before any copies or versions name these rows.
        db.execute_batch("PRAGMA defer_foreign_keys = ON; BEGIN;")?;
        db.execute(
            "UPDATE Destinations SET dest_id = 3 WHERE dest_id = ?1",
            [moved],
        )?;
        db.execute(
            "UPDATE DestinationAttempts SET dest_id = 3 WHERE dest_id = ?1",
            [moved],
        )?;
        db.execute(
            "UPDATE sqlite_sequence SET seq = 3 WHERE name = 'Destinations'",
            [],
        )?;
        db.execute_batch("COMMIT;")?;
        let retired_dest = if moved == winner { 3 } else { winner };
        let original = backup.seed(&[KEPT, ADDED], 2).await?;
        let original_map = catalog.pack_source(original)?;
        let entries = catalog.pack_entries(
            original_map.id,
            retired_dest,
            crate::db::sqlite::Supply::All,
        )?;
        let added = entries.last().context("Missing added encoding")?;
        assert!(added.digest.len > original_map.len / 2);
        fs::write(backup.src.join("kept"), KEPT)?;
        assert_eq!(backup.run().await?, 1);
        backup
            .retire(
                &RepackLimits {
                    min_dead_percent: 100,
                    max_repack: original_map.len,
                },
                |_| Ok(()),
            )
            .await?;
        let retired_rows = || -> Result<Vec<i64>> {
            Ok(db
                .prepare(
                    "SELECT dest_id FROM PackCopies WHERE pack_id = ?1 AND state = 'retiring'",
                )?
                .query_map([original_map.id], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?)
        };
        assert_eq!(retired_rows()?, [retired_dest]);
        fs::write(backup.src.join("added"), ADDED)?;
        for version in [2, 3] {
            assert_eq!(backup.run().await?, version);
            let seals = catalog.version_seals(version)?;
            assert_eq!(seals.len(), 2);
            assert!(
                seals
                    .iter()
                    .all(|seal| seal.held_at.is_some() && seal.sealed)
            );
            let retired = if sort_winner_first {
                seals.first()
            } else {
                seals.last()
            };
            assert_eq!(
                retired.context("Missing destination seal")?.dest_id,
                retired_dest
            );
        }
        assert_eq!(retired_rows()?, [retired_dest]);
        let (new_hash, old_hashes): (Vec<u8>, i64) = db.query_row(
            "SELECT p.hash, (SELECT count(*) FROM PackCopies WHERE pack_id = ?1)
             FROM PackCopies AS pc JOIN Packs AS p USING (pack_id)
             WHERE pc.dest_id = ?2 AND pc.state = 'uploaded'
               AND EXISTS (SELECT 1 FROM PackEntries WHERE pack_id = p.pack_id AND enc_id = (
                   SELECT enc_id FROM PackEntries WHERE pack_id = ?1 AND offset = ?3
               ))",
            (original_map.id, retired_dest, i64::try_from(added.offset)?),
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_ne!(new_hash, original.as_bytes());
        assert_eq!(old_hashes, 2);
    }
    Ok(())
}

#[tokio::test]
async fn prune_repack_uses_checked_survival_at_each_marker_and_retries_a_conflict() -> Result<()> {
    let backup = Backup::new()?;
    let original = backup.seed(&[KEPT, DEAD], 2).await?;
    backup.history().await?;
    let kept = backup.seed(&[KEPT], 1).await?;
    // A's extra pack is valid. B's counted mixed pack has a bad live
    // encoding, so B needs checked bytes from an alternative source.
    let source = backup.path(1, original)?;
    let mut bytes = fs::read(&source)?;
    *bytes.get_mut(18).context("Missing encoding")? ^= 1;
    fs::write(&source, bytes)?;
    let proposals = RefCell::new(Vec::new());
    backup
        .retire(
            &RepackLimits {
                min_dead_percent: 49,
                max_repack: 0,
            },
            |hash| {
                let mut proposed = proposals.borrow_mut();
                if proposed.is_empty() {
                    let conflict = backup.path(1, hash)?;
                    fs::create_dir_all(conflict.parent().context("Missing pack directory")?)?;
                    fs::write(conflict, b"foreign")?;
                }
                proposed.push(hash);
                Ok(())
            },
        )
        .await?;

    let [conflict, replacement] = proposals.into_inner().try_into().map_err(|_| {
        anyhow::anyhow!("Expected a conflict and its retry at the second marker only")
    })?;
    assert_eq!(fs::read(backup.path(1, conflict)?)?, b"foreign");
    assert_ne!(
        salt(&backup.path(1, replacement)?)?,
        salt(&backup.path(0, original)?)?
    );
    assert_ne!(
        salt(&backup.path(1, replacement)?)?,
        salt(&backup.path(0, kept)?)?
    );
    let catalog = backup.catalog()?;
    let dests = catalog.destinations()?;
    let [a, b] = dests.as_slice() else {
        anyhow::bail!("Expected two markers")
    };
    assert!(catalog.pack_conflicted(conflict, b.id)?);
    assert!(!backup.path(0, replacement)?.try_exists()?);
    let db = Connection::open(catalog.db_path())?;
    for (dest, hash) in [(a.id, kept), (b.id, replacement)] {
        let witnessed: bool = db.query_row(
            "SELECT pc.recorded_gen <= d.acked_gen FROM PackCopies AS pc
             JOIN DestinationState AS d USING (dest_id) JOIN Packs USING (pack_id)
             WHERE d.dest_id = ?1 AND hash = ?2",
            (dest, hash.as_bytes().as_slice()),
            |row| row.get(0),
        )?;
        assert!(witnessed);
    }
    Ok(())
}

#[tokio::test]
async fn prune_repack_refuses_without_a_checked_alternative() -> Result<()> {
    let backup = Backup::new()?;
    let original = backup.seed(&[KEPT, DEAD], 2).await?;
    backup.history().await?;
    for drive in 0..2 {
        fs::remove_file(backup.path(drive, original)?)?;
    }
    let limits = RepackLimits {
        min_dead_percent: 49,
        max_repack: 0,
    };
    let err = backup
        .retire(&limits, |_| {
            anyhow::bail!("A replacement should be impossible")
        })
        .await
        .err()
        .context("Accepted missing coverage")?;
    assert!(err.to_string().contains("Run verify --deep --repair"));
    assert!(select(&backup.cfg, "t", None, Some(1))?.is_some());
    Ok(())
}

#[tokio::test]
async fn prune_repack_keeps_confirmed_replacements_if_mark_rolls_back() -> Result<()> {
    let backup = Backup::new()?;
    let original = backup.seed(&[KEPT, DEAD], 2).await?;
    backup.history().await?;
    let catalog = backup.catalog()?;
    let db = Connection::open(catalog.db_path())?;
    db.execute_batch(
        "CREATE TRIGGER reject_retirement BEFORE UPDATE OF state ON PackCopies
         WHEN NEW.state = 'retiring'
         BEGIN SELECT raise(ABORT, 'retirement refused'); END;",
    )?;
    let proposals = RefCell::new(Vec::new());
    let limits = RepackLimits {
        min_dead_percent: 49,
        max_repack: 0,
    };
    let err = backup
        .retire(&limits, |hash| {
            proposals.borrow_mut().push(hash);
            Ok(())
        })
        .await
        .err()
        .context("Retirement should fail")?;
    assert!(err.to_string().contains("retirement refused"));
    assert!(select(&backup.cfg, "t", None, Some(1))?.is_some());
    let hashes = proposals.into_inner();
    assert_eq!(hashes.len(), 2);
    for hash in hashes {
        let credited: i64 = db.query_row(
            "SELECT count(*) FROM PackCopies JOIN Packs USING (pack_id)
             JOIN DestinationState USING (dest_id)
             WHERE hash = ?1 AND state = 'uploaded' AND recorded_gen <= acked_gen",
            [hash.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        assert_eq!(credited, 1);
    }
    for drive in 0..2 {
        assert!(backup.path(drive, original)?.try_exists()?);
    }
    Ok(())
}

#[tokio::test]
async fn prune_repack_settles_a_stopped_first_put_before_retiring_its_pack() -> Result<()> {
    let backup = Backup::new()?;
    let stopped = backup.seed_write(&[DEAD], 1, false).await?;
    backup
        .retire(&RepackLimits::default(), |_| {
            anyhow::bail!("Unexpected replacement")
        })
        .await?;
    let catalog = backup.catalog()?;
    assert_eq!(catalog.latest_version()?, None);
    let db = Connection::open(catalog.db_path())?;
    let state: (String, i64) = db.query_row(
        "SELECT state, retired_gen FROM PackCopies JOIN Packs USING (pack_id) WHERE hash = ?1",
        [stopped.as_bytes().as_slice()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(state, ("retiring".to_owned(), 1));
    let barrier: i64 = db.query_row(
        "SELECT max(prune_barrier_gen) FROM DestinationState",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(barrier, 0);
    assert!(backup.path(0, stopped)?.try_exists()?);
    Ok(())
}
