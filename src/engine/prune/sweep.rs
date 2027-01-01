//! Sweep aged catalog objects outside every retained, pending or locked closure.

use super::{delete, heads::HeadCleanupReport};
use crate::{
    db::sqlite::SqliteCatalog,
    engine::{
        destination::STAGING_IDLE,
        prune::{Context as PruneContext, Outlet},
    },
    storage::{BlobStore, CatalogObjects, ObjectFamily, ObjectKey, Store},
    utils::hash::BlobDigest,
};
use anyhow::{Context, Result, anyhow};
use rusqlite::{Connection, params};
use std::sync::{Arc, Mutex};

/// Counts and the first reason a marker's catalog object sweep remains open.
#[derive(Debug, Default)]
pub(crate) struct CatalogSweepReport {
    #[cfg(test)]
    pub dest_id: i64,
    pub removed: u64,
    pub kept: u64,
    pub deferred_young: u64,
    pub deferred_heads: u64,
    pub locked_heads: u64,
    pub started: bool,
    pub deferred_delete: u64,
    pub unbound: delete::Unbound,
    pub reason: Option<String>,
}

struct Index {
    _directory: tempfile::TempDir,
    db: Arc<Mutex<Connection>>,
}

const SCHEMA: &str = "CREATE TABLE Pins (
    family INTEGER NOT NULL, hash BLOB NOT NULL,
    PRIMARY KEY (family, hash)
) WITHOUT ROWID;
CREATE TABLE Inventory (
    family INTEGER NOT NULL, hash BLOB NOT NULL, len INTEGER NOT NULL, old INTEGER NOT NULL,
    PRIMARY KEY (family, hash)
) WITHOUT ROWID;
CREATE TABLE AllowedHeads (name TEXT PRIMARY KEY) STRICT;";

impl Index {
    fn new(publisher: &PruneContext<'_>) -> Result<Self> {
        let directory = tempfile::Builder::new()
            .prefix(".backup-catalog-sweep-")
            .tempdir_in(publisher.scratch.directory())?;
        let db = Connection::open(directory.path().join("sweep.sqlite"))?;
        // The index is of this sweep only and is thrown away with it:
        // nothing in it is worth a sync for each object listed.
        db.execute_batch(
            "PRAGMA journal_mode = OFF;
             PRAGMA synchronous = OFF;
             PRAGMA cache_size = -2048;",
        )?;
        db.execute_batch(SCHEMA)?;
        Ok(Self {
            _directory: directory,
            db: Arc::new(Mutex::new(db)),
        })
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow!("catalog sweep index is unavailable"))?;
        f(&db)
    }

    fn pin(&self, key: &ObjectKey) -> Result<()> {
        match key {
            ObjectKey::Format1Head(path) => self.with(|db| {
                db.execute(
                    "INSERT OR IGNORE INTO AllowedHeads (name) VALUES (?1)",
                    [path.as_str()],
                )?;
                Ok(())
            }),
            ObjectKey::CatalogManifest(digest) => self.pin_digest(1, *digest),
            ObjectKey::CatalogPiece(digest) => self.pin_digest(2, *digest),
            _ => Ok(()),
        }
    }

    fn pin_digest(&self, family: i64, digest: BlobDigest) -> Result<()> {
        self.with(|db| {
            db.execute(
                "INSERT OR IGNORE INTO Pins VALUES (?1, ?2)",
                params![family, digest.hash.as_slice()],
            )?;
            Ok(())
        })
    }

    fn removable(&self, family: i64, digest: BlobDigest) -> Result<bool> {
        self.with(|db| {
            Ok(db.query_row(
                "SELECT EXISTS(SELECT 1 FROM Inventory i WHERE i.family = ?1 AND i.hash = ?2
               AND i.old = 1 AND NOT EXISTS(SELECT 1 FROM Pins p
                 WHERE p.family = i.family AND p.hash = i.hash))",
                params![family, digest.hash.as_slice()],
                |row| row.get(0),
            )?)
        })
    }

    fn reprove(&self, family: i64, key: &ObjectKey) -> Result<delete::Reproof> {
        let (ObjectKey::CatalogManifest(d) | ObjectKey::CatalogPiece(d)) = key else {
            anyhow::bail!("not a catalog object");
        };
        if self.removable(family, *d)? {
            self.omit_candidate(family, *d)?;
            return Ok(delete::Reproof::Ready);
        }
        let protected = self.with(|db| {
            Ok(db.query_row(
                "SELECT EXISTS(SELECT 1 FROM Pins WHERE family = ?1 AND hash = ?2)
             OR EXISTS(SELECT 1 FROM Inventory WHERE family = ?1 AND hash = ?2)",
                params![family, d.hash],
                |row| row.get::<_, bool>(0),
            )?)
        })?;
        Ok(if protected {
            delete::Reproof::Refused("catalog object pinned or too young")
        } else {
            delete::Reproof::AbsentOnly
        })
    }

    fn listed(&self, family: i64, digest: BlobDigest) -> Result<bool> {
        self.with(|db| {
            Ok(db.query_row(
                "SELECT EXISTS(SELECT 1 FROM Inventory WHERE family = ?1 AND hash = ?2)",
                params![family, digest.hash.as_slice()],
                |row| row.get(0),
            )?)
        })
    }

    fn counts(&self, family: i64) -> Result<(u64, u64)> {
        self.with(|db| {
            let (kept, young): (i64, i64) = db.query_row(
                "SELECT coalesce(sum(EXISTS(SELECT 1 FROM Pins p WHERE p.family = i.family
                   AND p.hash = i.hash)), 0),
                        coalesce(sum(i.old = 0 AND NOT EXISTS(SELECT 1 FROM Pins p
                   WHERE p.family = i.family AND p.hash = i.hash)), 0)
                 FROM Inventory i WHERE i.family = ?1",
                [family],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            Ok((u64::try_from(kept)?, u64::try_from(young)?))
        })
    }

    fn candidates(&self, family: i64, after: &[u8]) -> Result<Vec<ObjectKey>> {
        self.with(|db| {
            let mut query = db.prepare(
                "SELECT i.hash, i.len FROM Inventory i WHERE i.family = ?1 AND i.hash > ?2
                 AND i.old = 1 AND NOT EXISTS(SELECT 1 FROM Pins p
                   WHERE p.family = i.family AND p.hash = i.hash)
                 ORDER BY i.hash LIMIT 1000",
            )?;
            let rows = query.query_map(params![family, after], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
            })?;
            rows.map(|row| {
                let (hash, len) = row?;
                let digest = BlobDigest {
                    hash: hash
                        .try_into()
                        .map_err(|_| anyhow!("invalid inventory hash"))?,
                    len: u64::try_from(len)?,
                };
                Ok(if family == 1 {
                    ObjectKey::CatalogManifest(digest)
                } else {
                    ObjectKey::CatalogPiece(digest)
                })
            })
            .collect()
        })
    }

    fn omit_candidate(&self, family: i64, digest: BlobDigest) -> Result<()> {
        self.with(|db| {
            db.execute(
                "DELETE FROM Inventory WHERE family = ?1 AND hash = ?2",
                params![family, digest.hash.as_slice()],
            )?;
            Ok(())
        })
    }
}

/// A sweep uses the exact retained pair proved by this pass's head cleanup.
pub(super) async fn sweep_at(
    publisher: &PruneContext<'_>,
    outlet: &Outlet<'_>,
    head: &HeadCleanupReport,
    report: &mut CatalogSweepReport,
    history: Option<&super::preflight::history::Gate>,
) -> Result<()> {
    if head.kept_invalid > 0 || head.kept_newer > 0 {
        report.deferred_heads = head.kept_invalid + head.kept_newer;
        // Confirmed invalid objects stay and still prevent the sweep. They
        // are counted in the summary, not a failure of an otherwise clean
        // pass. Never hide outstanding attempts behind that deferral.
        if head.kept_newer == 0 {
            let marker = outlet.ident;
            let pending = publisher
                .recorder
                .call(move |db| {
                    Ok(db.pending_sweep_deletes(marker, "manifest")? != 0
                        || db.pending_sweep_deletes(marker, "piece")? != 0)
                })
                .await?;
            if !pending {
                return Ok(());
            }
        }
        report.reason = Some("head cleanup is incomplete or a foreign head remains".into());
        return Ok(());
    }
    let id = outlet.dest_id;
    let pair = publisher
        .recorder
        .call(move |db| db.prune_witnesses(id))
        .await?;
    if !head.matches(outlet, &pair) {
        report.deferred_heads = 1;
        report.reason = Some("head cleanup is incomplete for the retained pair".into());
        return Ok(());
    }
    let index = Index::new(publisher)?;
    head.visit_proved(|key, _| index.pin(&key))?;
    if matches!(outlet.store, crate::storage::Store::S3(s) if s.prunes_r2()) {
        head.check_locks(outlet)?;
    }
    report.locked_heads = head.deferred;
    let catalog = publisher.recorder.call(|db| Ok(db.clone())).await?;
    ensure_no_pending(&catalog, id)?;
    catalog.prune_late_pins(id, |key| index.pin(&key))?;
    report.deferred_heads = unknown_heads(publisher, outlet, &index).await?;
    if report.deferred_heads != 0 {
        report.reason = Some("A head outside the checked closures remains".into());
        return Ok(());
    }
    for (family, objects, kind) in FAMILIES {
        inventory(outlet, &index, family, objects, publisher.now).await?;
        report.started = true;
        let (kept, young) = index.counts(family)?;
        report.kept += kept;
        report.deferred_young += young;
        if let Some(reason) =
            sweep_family(publisher, outlet, &index, family, kind, report, history).await?
        {
            report.reason = Some(reason);
            break;
        }
    }
    Ok(())
}

const FAMILIES: [(i64, CatalogObjects, &str); 2] = [
    (1, CatalogObjects::Manifests, "manifest"),
    (2, CatalogObjects::Pieces, "piece"),
];

/// A read-only fast path for an invocation with no local work. Any
/// unfamiliar head or aged unpinned object goes through regular preflight.
pub(super) async fn already_clean(
    publisher: &PruneContext<'_>,
    outlet: &Outlet<'_>,
    report: &mut CatalogSweepReport,
) -> Result<Option<u64>> {
    let index = Index::new(publisher)?;
    let id = outlet.dest_id;
    let pair = publisher
        .recorder
        .call(move |db| db.prune_witnesses(id))
        .await?;
    let db = publisher.recorder.lock.read_catalog()?;
    let dest = super::heads::fence_at(&db, publisher, outlet).await?;
    let site = super::line::admitted(&dest, outlet.store, publisher.key).await?;
    let mut count = 0;
    let mut unknown = false;
    super::line::scan(
        &db,
        &dest,
        outlet.store,
        site.marker(),
        publisher.key,
        |_, head| {
            if let Some(h) = head
                && pair.contains(&(h.name.generation.get(), h.digest))
            {
                count += 1;
                db.prune_objects(id, h.name, h.manifest, |key| index.pin(&key))?;
                index.pin(&ObjectKey::Format1Head(h.name.into()))?;
            } else {
                unknown = true;
            }
            Ok(())
        },
    )
    .await?;
    db.prune_late_pins(id, |key| index.pin(&key))?;
    if unknown || count != pair.len() {
        return Ok(None);
    }
    for (family, objects, _) in FAMILIES {
        inventory(outlet, &index, family, objects, publisher.now).await?;
        if !index.candidates(family, &[])?.is_empty() {
            return Ok(None);
        }
        let (kept, young) = index.counts(family)?;
        report.kept += kept;
        report.deferred_young += young;
    }
    Ok(Some(u64::try_from(pair.len())?))
}

fn ensure_no_pending(catalog: &SqliteCatalog, id: i64) -> Result<()> {
    anyhow::ensure!(
        !catalog.has_pending_publication(id)?,
        "A pending publication still pins catalog objects"
    );
    Ok(())
}
async fn unknown_heads(ctx: &PruneContext<'_>, at: &Outlet<'_>, index: &Index) -> Result<u64> {
    let db = ctx.recorder.lock.read_catalog()?;
    let dest = super::heads::fence_at(&db, ctx, at).await?;
    let site = super::line::admitted(&dest, at.store, ctx.key).await?;
    let mut unknown = 0;
    super::line::scan(
        &db,
        &dest,
        at.store,
        site.marker(),
        ctx.key,
        |name, head| {
            if head.is_none()
                || !index.with(|db| {
                    Ok(db.query_one(
                        "SELECT EXISTS(SELECT 1 FROM AllowedHeads WHERE name=?)",
                        [name],
                        |r| r.get::<_, bool>(0),
                    )?)
                })?
            {
                unknown += 1;
            }
            Ok(())
        },
    )
    .await?;
    Ok(unknown)
}

async fn inventory(
    outlet: &Outlet<'_>,
    index: &Index,
    family: i64,
    objects: CatalogObjects,
    now: jiff::Timestamp,
) -> Result<()> {
    let db = index.db.clone();
    let now = now.as_nanosecond();
    let idle = i128::try_from(STAGING_IDLE.as_nanos())?;
    outlet
        .store
        .inventory(ObjectFamily::Catalog(objects), move |entry| {
            let (ObjectKey::CatalogManifest(digest) | ObjectKey::CatalogPiece(digest)) = entry.key
            else {
                return Err(anyhow!("invalid catalog inventory family"));
            };
            let old = now - entry.modified.as_nanosecond() > idle;
            db.lock()
                .map_err(|_| anyhow!("catalog sweep index is unavailable"))?
                .execute(
                    "INSERT INTO Inventory VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(family, hash) DO UPDATE SET
               len = excluded.len, old = excluded.old",
                    params![
                        family,
                        digest.hash.as_slice(),
                        i64::try_from(entry.size)?,
                        old
                    ],
                )?;
            Ok(())
        })
        .await
}

async fn sweep_family(
    publisher: &PruneContext<'_>,
    outlet: &Outlet<'_>,
    index: &Index,
    family: i64,
    kind: &str,
    report: &mut CatalogSweepReport,
    history: Option<&super::preflight::history::Gate>,
) -> Result<Option<String>> {
    let catalog =
        SqliteCatalog::open(&publisher.config_dir.join(format!("{}.db", publisher.name)))?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .find(|at| at.id == outlet.dest_id)
        .context("destination left the catalog")?;
    if let Some(site) = delete::Qualified::new(&catalog, publisher, outlet, history)? {
        report.removed += site
            .resume(kind, |row| index.reprove(family, &row.key))
            .await?
            .removed;
        let mut after = Vec::new();
        loop {
            let page = index.candidates(family, &after)?;
            if page.is_empty() {
                break;
            }
            for key in &page {
                let (ObjectKey::CatalogManifest(d) | ObjectKey::CatalogPiece(d)) = key else {
                    anyhow::bail!("not a catalog object");
                };
                after = d.hash.to_vec();
                report.removed += u64::from(
                    site.candidate(key, 0, &mut report.unbound).await?
                        == delete::Candidate::Removed,
                );
            }
        }
        report.deferred_delete += catalog.pending_sweep_deletes(outlet.ident, kind)?;
        return Ok(None);
    }
    reprove_pending(&catalog, outlet, index, family, kind).await?;
    let pending = catalog.pending_sweep_deletes(outlet.ident, kind)?;
    let mut pending_locks = 0;
    if pending > 0 {
        let sent = delete::resume_family(&catalog, &dest, outlet.store, publisher.key, kind).await;
        let remaining = catalog.pending_sweep_deletes(outlet.ident, kind)?;
        report.removed += pending.saturating_sub(remaining);
        report.deferred_delete += remaining;
        pending_locks = remaining;
        if let Err(error) = publisher.heed(outlet.dest_id, sent) {
            return Ok(Some(format!(
                "an earlier {kind} delete did not complete: {error:#}"
            )));
        }
    }
    let mut after = Vec::new();
    loop {
        let page = index.candidates(family, &after)?;
        let Some(last) = page.last() else {
            break;
        };
        let digest = match last {
            ObjectKey::CatalogManifest(d) | ObjectKey::CatalogPiece(d) => *d,
            _ => return Err(anyhow!("invalid sweep candidate")),
        };
        after = digest.hash.to_vec();
        let count = u64::try_from(page.len())?;
        let id = outlet.dest_id;
        let ident = outlet.ident;
        publisher
            .recorder
            .call(move |db| db.record_archival_deletes(id, ident, &page, 0))
            .await?;
        let sent = delete::resume_family(&catalog, &dest, outlet.store, publisher.key, kind).await;
        let remaining = catalog.pending_sweep_deletes(outlet.ident, kind)?;
        let previous = pending_locks;
        pending_locks = remaining;
        report.removed += (count + previous).saturating_sub(remaining);
        report.deferred_delete += remaining.saturating_sub(previous);
        if let Err(error) = publisher.heed(outlet.dest_id, sent) {
            return Ok(Some(format!("{kind} deletion did not complete: {error:#}")));
        }
    }
    Ok(None)
}

async fn reprove_pending(
    catalog: &SqliteCatalog,
    outlet: &Outlet<'_>,
    index: &Index,
    family: i64,
    kind: &str,
) -> Result<()> {
    let mut cursor = Some((kind.to_owned(), String::new(), 0));
    loop {
        let page = catalog.delete_intents_name_page(
            outlet.ident,
            cursor
                .as_ref()
                .map(|(kind, name, id)| (kind.as_str(), name.as_str(), *id)),
            1000,
        )?;
        let page: Vec<_> = page
            .into_iter()
            .take_while(|at| match at.key {
                ObjectKey::CatalogManifest(_) => kind == "manifest",
                ObjectKey::CatalogPiece(_) => kind == "piece",
                _ => false,
            })
            .collect();
        let Some(last) = page.last() else {
            return Ok(());
        };
        cursor = Some((kind.to_owned(), last.name.clone(), last.id));
        for intent in page {
            let (ObjectKey::CatalogManifest(digest) | ObjectKey::CatalogPiece(digest)) = intent.key
            else {
                return Err(anyhow!("invalid sweep intent"));
            };
            if index.removable(family, digest)? {
                index.omit_candidate(family, digest)?;
            } else {
                // The unlink of a stopped prune may not be on disk yet.
                if let Store::Local(disk) = outlet.store
                    && !index.listed(family, digest)?
                {
                    disk.sync_absent(&intent.key).await?;
                }
                catalog.deactivate_sweep_intent(
                    &intent,
                    "no current proof that this object is unpinned and old",
                )?;
            }
        }
    }
}

#[cfg(test)]
pub(super) async fn sweep_catalog_objects(
    publisher: &PruneContext<'_>,
    outlets: &[Outlet<'_>],
    heads: &[HeadCleanupReport],
) -> Result<Vec<CatalogSweepReport>> {
    let mut reports = Vec::new();
    for (outlet, head) in outlets.iter().zip(heads) {
        let mut report = CatalogSweepReport {
            dest_id: outlet.dest_id,
            ..Default::default()
        };
        sweep_at(publisher, outlet, head, &mut report, None).await?;
        reports.push(report);
    }
    Ok(reports)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{
            create::{CreateBackupRequest, created},
            destination::admit,
            lock::CatalogLock,
            run::{RunBackupRequest, run},
            testing::TempRoot,
            walk::IgnoreRules,
            write::Recorder,
        },
        storage::{Namespace, s3::mock, spool::Scratch},
        utils::stat::Unchecked,
    };
    use std::{
        fs,
        sync::atomic::{AtomicUsize, Ordering},
    };

    #[test]
    fn a_false_inventory_length_cannot_unpin_a_hash() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(SCHEMA)?;
        let index = Index {
            _directory: tempfile::tempdir()?,
            db: Arc::new(Mutex::new(db)),
        };
        let digest = BlobDigest::of(b"pinned ciphertext");
        index.pin_digest(2, digest)?;
        index.with(|db| {
            db.execute(
                "INSERT INTO Inventory VALUES (2, ?1, 999, 1)",
                [digest.hash.as_slice()],
            )?;
            Ok(())
        })?;
        assert!(!index.removable(2, BlobDigest { len: 999, ..digest })?);
        assert_eq!(index.candidates(2, &[])?, []);
        index.with(|db| {
            crate::db::sqlite::assert_indexed_queries(
                db,
                [(
                    "sweep candidates",
                    "SELECT i.hash, i.len FROM Inventory i WHERE i.family = ?1 AND i.hash > ?2
              AND i.old = 1 AND NOT EXISTS(SELECT 1 FROM Pins p
                WHERE p.family = i.family AND p.hash = i.hash)
              ORDER BY i.hash LIMIT 1000",
                )],
            )
        })?;
        Ok(())
    }

    fn lie_about_manifest(prefix: String, length: u64) -> (Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let pages = Arc::new(AtomicUsize::new(0));
        let seen = pages.clone();
        let piece_pages = Arc::new(AtomicUsize::new(0));
        let pieces_seen = piece_pages.clone();
        mock::shared().0.add_hook(move |request, state| {
            if request.query.contains_key("list-type")
                && request
                    .query
                    .get("prefix")
                    .is_some_and(|at| at.contains(&prefix) && at.contains("/heads/"))
            {
                let mut reply = state.answer(request);
                if let Ok(xml) = String::from_utf8(reply.body.clone()) {
                    reply.body = xml.replace("2026-12-01T00:00:00.000Z", "bad").into_bytes();
                }
                return Some(reply.into());
            }
            if request.query.contains_key("list-type")
                && request
                    .query
                    .get("prefix")
                    .is_some_and(|at| at.contains(&prefix) && at.contains("/catalog-pieces/"))
            {
                pieces_seen.fetch_add(1, Ordering::Relaxed);
            }
            if !request.query.contains_key("list-type")
                || !request
                    .query
                    .get("prefix")
                    .is_some_and(|at| at.contains(&prefix) && at.contains("/catalog-manifests/"))
            {
                return None;
            }
            seen.fetch_add(1, Ordering::Relaxed);
            let mut reply = state.answer(request);
            if let Ok(xml) = String::from_utf8(reply.body.clone()) {
                reply.body = xml
                    .replace(&format!("<Size>{length}</Size>"), "<Size>1</Size>")
                    .into_bytes();
            }
            Some(reply.into())
        });
        (pages, piece_pages)
    }

    async fn s3_three_runs() -> Result<(TempRoot, std::path::PathBuf, String)> {
        let root = TempRoot::new()?;
        let cfg = root.path().join("cfg");
        let source = root.path().join("source");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir(&source)?;
        let prefix = format!("sweep-lie-{:016x}", rand::random::<u64>());
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![source.clone()],
            files: Vec::new(),
            destinations: vec![format!("s3://mock/bucket/{prefix}")],
        })?;
        for bytes in [b"one".as_slice(), b"two", b"three"] {
            fs::write(source.join("file"), bytes)?;

            Box::pin(run(RunBackupRequest {
                label: None,
                name: "t".into(),
                config_dir: cfg.clone(),
                ignore_rules: IgnoreRules::backupignore_only(),
                dry_run: false,
                rehash: false,
                unchecked: Unchecked::NONE,
                accept_unmounted: Vec::new(),
                carry_unmounted: None,
                allow_absent: false,
                temp_dir: None,
                progress: None,
                lock: CatalogLock::try_acquire(&cfg, "t")?,
            }))
            .await?;
        }
        Ok((root, cfg, prefix))
    }

    #[tokio::test]
    async fn a_lying_s3_length_cannot_delete_a_retained_manifest() -> Result<()> {
        let (_root, cfg, prefix) = s3_three_runs().await?;
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let dest = catalog
            .destinations()?
            .into_iter()
            .next()
            .context("destination")?;
        let witness = crate::engine::prune::testing::witnesses(&catalog, dest.id)?
            .into_iter()
            .next()
            .context("retained witness")?;
        let namespace = Namespace::format1(&catalog.backup_id()?);
        let manifest_hash = hex::encode(witness.manifest.hash);
        let shard = manifest_hash.get(..2).context("shard")?;
        let manifest_name =
            format!("{prefix}/{namespace}/catalog-manifests/{shard}/{manifest_hash}");
        let loose = BlobDigest::of(b"loose piece");
        let loose_hash = hex::encode(loose.hash);
        let loose_shard = loose_hash.get(..2).context("shard")?;
        let loose_name = format!("{prefix}/{namespace}/catalog-pieces/{loose_shard}/{loose_hash}");
        mock::shared()
            .0
            .state()
            .objects
            .insert(loose_name.clone(), b"loose piece".to_vec());
        let lock = Arc::new(CatalogLock::try_acquire(&cfg, "t")?);
        let keys = catalog.prune_writer()?;
        let recorder = Recorder::new(catalog.clone(), lock);
        let admitted = Box::pin(admit(&catalog, recorder.lock.clone(), &dest)).await?;
        let label = dest.label();
        let outlet = Outlet {
            dest_id: dest.id,
            name: &label,
            store: &admitted.store,
            ident: dest.ident.context("marker")?,
            seen: dest.heads.floor.map_or(0, |f| f.0),
        };
        let scratch = Scratch::new(&cfg);
        let publisher = PruneContext {
            now: jiff::Timestamp::now(),
            prior: None,
            turned_away: crate::engine::prune::TurnedAway::default(),
            recorder: &recorder,
            config_dir: &cfg,
            name: "t",
            key: &keys,
            scratch: &scratch,
        };
        let heads =
            super::super::remove_old_heads(&publisher, std::slice::from_ref(&outlet)).await?;
        assert!(heads.first().is_some_and(|at| at.reason.is_none()));
        let (pages, piece_pages) = lie_about_manifest(prefix, witness.manifest.len);
        let report = sweep_catalog_objects(&publisher, &[outlet], &heads).await?;
        assert!(
            report.first().is_some_and(|at| at.reason.is_none()),
            "{report:?}"
        );
        assert!(pages.load(Ordering::Relaxed) <= 4);
        assert!(piece_pages.load(Ordering::Relaxed) <= 4);
        let got = admitted
            .store
            .get(&ObjectKey::CatalogManifest(witness.manifest), None)
            .await?;
        assert!(witness.manifest.is_of(&got));
        let state = mock::shared().0.state();
        assert!(state.objects.contains_key(&manifest_name));
        assert!(!state.objects.contains_key(&loose_name));
        Ok(())
    }
}
