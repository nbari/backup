//! Sweep aged catalog objects outside every retained, pending or locked closure.

mod locked;
pub(super) use locked::Recipient;

use super::{delete, heads::HeadCleanupReport};
use crate::{
    db::sqlite::{PendingSweepClosure, SqliteCatalog, SweepClosure},
    engine::{
        destination::STAGING_IDLE,
        publish::{self, Evidence, Outlet, Publisher},
    },
    storage::{BlobStore, CatalogObjects, ObjectFamily, ObjectKey},
    utils::hash::BlobDigest,
};
use anyhow::{Context, Result, anyhow};
use rusqlite::{Connection, params};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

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
    /// An old head's map protects catalog objects, not retiring packs.
    pub locked_closure_unreadable: bool,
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
CREATE TABLE AllowedHeads (gen INTEGER PRIMARY KEY) STRICT;";

impl Index {
    fn new(publisher: &Publisher<'_>) -> Result<Self> {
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
            ObjectKey::Head(generation) => self.with(|db| {
                db.execute(
                    "INSERT OR IGNORE INTO AllowedHeads (gen) VALUES (?1)",
                    [i64::try_from(generation.get())?],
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
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    head: &HeadCleanupReport,
    report: &mut CatalogSweepReport,
    recipient: &mut Recipient<'_>,
    history: Option<&super::preflight::history::Gate>,
) -> Result<()> {
    if head.kept_invalid > 0 || head.kept_newer > 0 {
        report.deferred_heads = head.kept_invalid + head.kept_newer;
        report.reason = Some("head cleanup is incomplete or a foreign head remains".into());
        return Ok(());
    }
    let id = outlet.dest_id;
    let pair = publisher
        .recorder
        .call(move |db| db.retained_closures(id))
        .await?;
    if !head.matches(outlet, &pair) {
        report.deferred_heads = 1;
        report.reason = Some("head cleanup is incomplete for the retained pair".into());
        return Ok(());
    }
    let index = Index::new(publisher)?;
    head.visit_proved(|key, _| index.pin(&key))?;
    if head.deferred > 0 {
        locked::pin(publisher, outlet, &index, recipient, report).await?;
        anyhow::ensure!(
            report.locked_heads == head.deferred,
            "not all pending head deletes were proved locked"
        );
    }
    if let Some(reason) = pin_pending(publisher, outlet, &index).await? {
        report.reason = Some(reason);
        return Ok(());
    }
    report.deferred_heads = unknown_heads(outlet, &index).await?;
    if report.deferred_heads > 0 {
        report.reason = Some("a head outside the checked closures remains".into());
        return Ok(());
    }
    if matches!(outlet.store, crate::storage::Store::S3(s3) if s3.prunes_r2()) {
        publish::release_old_states((publisher.config_dir, publisher.name), id, |generation| {
            index.with(|db| allowed(db, generation))
        })?;
    }
    for (family, objects, kind) in FAMILIES {
        inventory(outlet, &index, family, objects).await?;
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
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    report: &mut CatalogSweepReport,
) -> Result<Option<u64>> {
    let index = Index::new(publisher)?;
    let id = outlet.dest_id;
    let pair = publisher
        .recorder
        .call(move |db| db.retained_closures(id))
        .await?;
    if pair.iter().any(|at| !at.valid) {
        return Ok(None);
    }
    for at in &pair {
        let closure = SweepClosure {
            generation: at.publication.generation,
            state_digest: at.publication.state_digest,
            manifest: at.publication.manifest,
        };
        if pin_closure(publisher, outlet, &index, closure, true)
            .await?
            .is_some()
        {
            return Ok(None);
        }
    }
    if unknown_heads(outlet, &index).await? > 0 {
        return Ok(None);
    }
    for (family, objects, _) in FAMILIES {
        inventory(outlet, &index, family, objects).await?;
        if !index.candidates(family, &[])?.is_empty() {
            return Ok(None);
        }
        let (kept, young) = index.counts(family)?;
        report.kept += kept;
        report.deferred_young += young;
    }
    Ok(Some(u64::try_from(pair.len())?))
}

async fn pin_pending(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    index: &Index,
) -> Result<Option<String>> {
    let id = outlet.dest_id;
    let mut after = 0;
    loop {
        let page = publisher
            .recorder
            .call(move |db| db.pending_sweep_closures(id, after))
            .await?;
        if page.is_empty() {
            return Ok(None);
        }
        for PendingSweepClosure { pending, base } in page {
            after = pending.generation;
            if let Some(reason) = pin_closure(publisher, outlet, index, pending, true).await? {
                return Ok(Some(reason));
            }
            if let Some(base) = base
                && let Some(reason) = pin_closure(publisher, outlet, index, base, false).await?
            {
                return Ok(Some(reason));
            }
        }
    }
}

async fn pin_closure(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    index: &Index,
    closure: SweepClosure,
    allow_head: bool,
) -> Result<Option<String>> {
    let found = publish::visit_closure_objects(
        (publisher.config_dir, publisher.name),
        publisher.scratch,
        (
            outlet.dest_id,
            closure.generation,
            closure.state_digest,
            closure.manifest,
        ),
        |key| {
            if allow_head || !matches!(key, ObjectKey::Head(_)) {
                index.pin(&key)
            } else {
                Ok(())
            }
        },
    )
    .await?;
    Ok(match found {
        Evidence::Valid(()) => None,
        Evidence::Lost => Some("checked local closure evidence is missing".into()),
        Evidence::Unread(error) => Some(format!(
            "checked local closure evidence is unreadable: {error:#}"
        )),
    })
}

fn allowed(db: &Connection, generation: u64) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM AllowedHeads WHERE gen = ?1)",
        [i64::try_from(generation)?],
        |row| row.get(0),
    )?)
}

async fn unknown_heads(outlet: &Outlet<'_>, index: &Index) -> Result<u64> {
    let unknown = Arc::new(AtomicU64::new(0));
    let count = unknown.clone();
    let db = index.db.clone();
    outlet
        .store
        .head_names(move |generation| {
            if let Some(generation) = generation {
                let db = db
                    .lock()
                    .map_err(|_| anyhow!("catalog sweep index is unavailable"))?;
                if !allowed(&db, generation.get())? {
                    count.fetch_add(1, Ordering::Relaxed);
                }
            } else {
                count.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        })
        .await?;
    Ok(unknown.load(Ordering::Relaxed))
}

async fn inventory(
    outlet: &Outlet<'_>,
    index: &Index,
    family: i64,
    objects: CatalogObjects,
) -> Result<()> {
    let db = index.db.clone();
    let now = jiff::Timestamp::now().as_nanosecond();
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
    publisher: &Publisher<'_>,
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
            .resume(kind, |row| {
                let (ObjectKey::CatalogManifest(d) | ObjectKey::CatalogPiece(d)) = row.key else {
                    anyhow::bail!("not a catalog object");
                };
                if index.removable(family, d)? {
                    index.omit_candidate(family, d)?;
                    return Ok(delete::Reproof::Ready);
                }
                let protected = index.with(|db| {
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
            })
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
    reprove_pending(&catalog, outlet.ident, index, family, kind)?;
    let pending = catalog.pending_sweep_deletes(outlet.ident, kind)?;
    let mut pending_locks = 0;
    if pending > 0 {
        let sent = delete::resume_family(&catalog, &dest, outlet.store, publisher.key, kind).await;
        let remaining = catalog.pending_sweep_deletes(outlet.ident, kind)?;
        report.removed += pending.saturating_sub(remaining);
        report.deferred_delete += remaining;
        pending_locks = remaining;
        if let Err(error) = sent {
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
        if let Err(error) = sent {
            return Ok(Some(format!("{kind} deletion did not complete: {error:#}")));
        }
    }
    Ok(None)
}

fn reprove_pending(
    catalog: &SqliteCatalog,
    ident: [u8; 16],
    index: &Index,
    family: i64,
    kind: &str,
) -> Result<()> {
    let mut cursor = Some((kind.to_owned(), String::new(), 0));
    loop {
        let page = catalog.delete_intents_name_page(
            ident,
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
    publisher: &Publisher<'_>,
    outlets: &[Outlet<'_>],
    heads: &[HeadCleanupReport],
) -> Result<Vec<CatalogSweepReport>> {
    let mut reports = Vec::new();
    for (outlet, head) in outlets.iter().zip(heads) {
        let mut report = CatalogSweepReport {
            dest_id: outlet.dest_id,
            ..Default::default()
        };
        let mut recipient = Recipient::new(|| anyhow::bail!("unexpected phrase request"));
        sweep_at(publisher, outlet, head, &mut report, &mut recipient, None).await?;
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
            wkey,
            write::Recorder,
        },
        storage::{Namespace, Store, s3::mock, spool::Scratch},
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
            let keys = wkey::cached_keys(&cfg, "t")?;
            run(RunBackupRequest {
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
                naming_key: keys.naming_key,
                catalog_key: keys.catalog_key,
                lock: CatalogLock::try_acquire(&cfg, "t")?,
            })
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
        let witness = catalog
            .retained_closures(dest.id)?
            .into_iter()
            .next()
            .context("retained witness")?
            .publication;
        let namespace = Namespace::of(&catalog.public_key()?);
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
        let keys = Arc::new(wkey::cached_keys(&cfg, "t")?.catalog_key);
        let recorder = Recorder::new(catalog.clone(), lock);
        let public_key = catalog.public_key()?;
        let store = Store::open(dest.kind, &dest.target, &namespace)?.context("store")?;
        let admitted = admit(&catalog, &dest, &store, &keys).await?;
        let label = dest.label();
        let outlet = Outlet {
            dest_id: dest.id,
            name: &label,
            store: &admitted.store,
            ident: dest.ident.context("marker")?,
            seen: admitted.seen,
        };
        let scratch = Scratch::new(&cfg);
        let publisher = Publisher {
            recorder: &recorder,
            config_dir: &cfg,
            name: "t",
            key: &keys,
            scratch: &scratch,
            public_key,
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
