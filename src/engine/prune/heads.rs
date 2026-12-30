//! Remove catalog heads below two checked retained witnesses.

use super::delete;
use crate::{
    db::sqlite::{Destination, RetainedClosure, SqliteCatalog},
    engine::{
        catalog_pages::head::{HEAD_MAX, Head, is_head_len, stored_len},
        publish::{self, Evidence, Outlet, Publisher},
    },
    storage::{
        BlobCopy, BlobStore, Generation, ObjectFamily, ObjectKey, OtherLength, check_object,
        read_object,
    },
    utils::hash::BlobDigest,
};
use anyhow::{Context, Result, anyhow};
use rusqlite::{Connection, params};
use std::sync::{Arc, Mutex};

/// Counts and the first reason this marker could not finish its head cleanup.
#[derive(Debug, Default)]
pub(crate) struct HeadCleanupReport {
    pub dest_id: i64,
    pub removed: u64,
    pub kept_witnesses: u64,
    pub kept_invalid: u64,
    pub kept_newer: u64,
    pub deferred: u64,
    pub pending_version: bool,
    pub unbound: delete::Unbound,
    pub reason: Option<String>,
    proof: Option<PairProof>,
    headless_marker: Option<[u8; 16]>,
    pub publication_requested: bool,
}

#[derive(Debug)]
struct PairProof {
    pair: [RetainedClosure; 2],
    ident: [u8; 16],
    index: Index,
}

impl HeadCleanupReport {
    pub(super) fn headless(&self, outlet: &Outlet<'_>) -> bool {
        self.dest_id == outlet.dest_id && self.headless_marker == Some(outlet.ident)
    }

    pub(super) fn matches(&self, outlet: &Outlet<'_>, pair: &[RetainedClosure]) -> bool {
        self.proof.as_ref().is_some_and(|proof| {
            self.dest_id == outlet.dest_id && proof.ident == outlet.ident && proof.pair == pair
        })
    }

    pub(super) fn visit_proved(
        &self,
        mut visit: impl FnMut(ObjectKey, BlobDigest) -> Result<()>,
    ) -> Result<()> {
        let proof = self
            .proof
            .as_ref()
            .context("head cleanup has no proof for this pair")?;
        let mut after = 0;
        loop {
            let page = proof.index.proof_page(after)?;
            if page.is_empty() {
                return Ok(());
            }
            for (id, kind, digest, generation) in page {
                after = id;
                visit(proof_key(kind, digest, generation)?, digest)?;
            }
        }
    }

    pub(super) async fn recheck_presence(
        &self,
        publisher: &Publisher<'_>,
        outlet: &Outlet<'_>,
    ) -> Result<Option<ClosureFailure>> {
        let proof = self
            .proof
            .as_ref()
            .context("head cleanup has no proof for this pair")?;
        check_index(publisher, outlet, &proof.index, true).await
    }
}

#[derive(Debug)]
struct Index {
    _directory: tempfile::TempDir,
    db: Arc<Mutex<Connection>>,
}

const INDEX_SCHEMA: &str = "CREATE TABLE Proof (
    id INTEGER PRIMARY KEY, kind INTEGER NOT NULL, hash BLOB NOT NULL,
    len INTEGER NOT NULL, gen INTEGER NOT NULL,
    UNIQUE(kind, hash, gen), CHECK (len >= 0)
) STRICT;
CREATE TABLE Heads (gen INTEGER PRIMARY KEY, eligible INTEGER NOT NULL DEFAULT 0) STRICT;";

impl Index {
    fn new(publisher: &Publisher<'_>) -> Result<Self> {
        let directory = tempfile::Builder::new()
            .prefix(".backup-head-proof-")
            .tempdir_in(publisher.scratch.directory())?;
        let db = Connection::open(directory.path().join("heads.sqlite"))?;
        // The index is of this cleanup only and is thrown away with it:
        // nothing in it is worth a sync for each row.
        db.execute_batch(
            "PRAGMA journal_mode = OFF;
             PRAGMA synchronous = OFF;
             PRAGMA cache_size = -2048;",
        )?;
        db.execute_batch(INDEX_SCHEMA)?;
        Ok(Self {
            _directory: directory,
            db: Arc::new(Mutex::new(db)),
        })
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let db = self
            .db
            .lock()
            .map_err(|_| anyhow!("head proof index is unavailable"))?;
        f(&db)
    }

    fn insert_proof(&self, kind: i64, digest: BlobDigest, generation: u64) -> Result<()> {
        self.with(|db| {
            db.execute(
                "INSERT INTO Proof (kind, hash, len, gen) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(kind, hash, gen) DO UPDATE SET len =
                   CASE WHEN len = excluded.len THEN len ELSE -1 END",
                params![
                    kind,
                    digest.hash.as_slice(),
                    i64::try_from(digest.len)?,
                    i64::try_from(generation)?
                ],
            )?;
            Ok(())
        })
    }

    fn proof_page(&self, after: i64) -> Result<Vec<(i64, i64, BlobDigest, u64)>> {
        self.with(|db| {
            let mut statement = db.prepare(
                "SELECT id, kind, hash, len, gen FROM Proof WHERE id > ?1 ORDER BY id LIMIT 128",
            )?;
            let rows = statement.query_map([after], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })?;
            rows.map(|row| {
                let (id, kind, hash, len, generation) = row?;
                Ok((
                    id,
                    kind,
                    BlobDigest {
                        hash: hash.try_into().map_err(|_| anyhow!("invalid proof hash"))?,
                        len: u64::try_from(len)?,
                    },
                    u64::try_from(generation)?,
                ))
            })
            .collect()
        })
    }

    fn head_page(&self, after: u64) -> Result<Vec<u64>> {
        self.with(|db| {
            let mut statement =
                db.prepare("SELECT gen FROM Heads WHERE gen > ?1 ORDER BY gen LIMIT 128")?;
            statement
                .query_map([i64::try_from(after)?], |row| row.get::<_, i64>(0))?
                .map(|row| Ok(u64::try_from(row?)?))
                .collect()
        })
    }

    fn eligible_page(&self, after: u64) -> Result<Vec<ObjectKey>> {
        self.with(|db| {
            let mut statement = db.prepare(
                "SELECT gen FROM Heads WHERE eligible = 1 AND gen > ?1 ORDER BY gen LIMIT 1000",
            )?;
            statement
                .query_map([i64::try_from(after)?], |row| row.get::<_, i64>(0))?
                .map(|row| Ok(ObjectKey::Head(Generation::new(u64::try_from(row?)?)?)))
                .collect()
        })
    }
}

/// Prove the current retained pair and remove heads it supersedes.
#[cfg(test)]
pub(super) async fn remove_old_heads(
    publisher: &Publisher<'_>,
    outlets: &[Outlet<'_>],
    blocked: &[(i64, String)],
) -> Vec<HeadCleanupReport> {
    remove_with_history(publisher, outlets, blocked, None).await
}

pub(super) async fn remove_with_history(
    publisher: &Publisher<'_>,
    outlets: &[Outlet<'_>],
    blocked: &[(i64, String)],
    history: Option<&super::preflight::history::Gate>,
) -> Vec<HeadCleanupReport> {
    let mut reports = Vec::with_capacity(outlets.len());
    for outlet in outlets {
        let mut report = HeadCleanupReport {
            dest_id: outlet.dest_id,
            ..HeadCleanupReport::default()
        };
        let pair = retained(publisher, outlet.dest_id).await;
        if let Ok(pair) = &pair {
            report.kept_witnesses = pair.iter().filter(|at| at.valid).count() as u64;
        }
        if let Some((_, reason)) = blocked.iter().find(|(id, _)| *id == outlet.dest_id) {
            report.reason = Some(reason.clone());
        } else {
            let result = match pair {
                Ok(pair) => clean_at(publisher, outlet, &pair, &mut report, history).await,
                Err(error) => Err(error),
            };
            if let Err(error) = result {
                report.reason = Some(format!("{error:#}"));
            }
        }
        reports.push(report);
    }
    reports
}

async fn clean_at(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    pair: &[RetainedClosure],
    report: &mut HeadCleanupReport,
    history: Option<&super::preflight::history::Gate>,
) -> Result<()> {
    let id = outlet.dest_id;
    let [newer, older] = pair else {
        let catalog = super::open_catalog(publisher.config_dir, publisher.name)?;
        if catalog.never_published()? {
            fence_at(&catalog, publisher, outlet).await?;
            report.headless_marker = Some(outlet.ident);
        } else {
            report.reason = Some("two valid retained heads are required".into());
            anyhow::ensure!(
                catalog.latest_version()?.is_some(),
                "A catalog with published heads and no completed version cannot publish a retained witness"
            );
            let generation = pair
                .first()
                .map_or(outlet.seen.max(1), |at| at.publication.generation);
            request_publication(publisher, report, generation).await?;
        }
        return Ok(());
    };
    let ready = publisher
        .recorder
        .call(move |db| Ok(db.prune_barrier_met(id)? && !db.has_pending_publication(id)?))
        .await?;
    if !ready {
        report.reason = Some("a publication is still owed or pending".into());
        return Ok(());
    }
    if !newer.valid || !older.valid {
        report.reason = Some("two valid retained heads are required".into());
        request_publication(publisher, report, newer.publication.generation).await?;
        return Ok(());
    }
    let index = Index::new(publisher)?;
    if let Some(reason) = prove_pair(publisher, outlet, pair, &index).await? {
        if !reason.uncertain {
            request_publication(publisher, report, newer.publication.generation).await?;
        }
        report.reason = Some(reason.message);
        return Ok(());
    }
    let (older_gen, newer_gen) = (older.publication.generation, newer.publication.generation);
    // Confirm the current tip before classifying or sending any deletes.
    let catalog = publisher.recorder.call(|db| Ok(db.clone())).await?;
    fence_at(&catalog, publisher, outlet).await?;
    let qualified = delete::Qualified::new(&catalog, publisher, outlet, history)?;
    if let Some(site) = &qualified {
        report.removed += site
            .resume("head", |row| {
                Ok(
                    if matches!(row.key, ObjectKey::Head(g) if g.get() < older_gen) {
                        delete::Reproof::Ready
                    } else {
                        delete::Reproof::Refused("head is not below the older retained witness")
                    },
                )
            })
            .await?
            .removed;
        report.deferred = catalog.pending_head_deletes(outlet.ident)?;
        if report.deferred != 0 {
            report.pending_version = true;
            return Ok(());
        }
    } else if let Some(reason) = resume_pending_heads(publisher, outlet, older_gen, report).await? {
        report.reason = Some(reason);
        return Ok(());
    }
    let locked = report.deferred;
    index_heads(outlet, &index).await?;
    if let Some(reason) =
        classify_heads(publisher, outlet, &index, older_gen, newer_gen, report).await?
    {
        report.reason = Some(reason);
        return Ok(());
    }
    if report.deferred > locked {
        report.reason = Some("an old head could not be read conclusively".into());
        return Ok(());
    }
    if let Some(site) = qualified {
        send_versioned_heads(&site, &index, older_gen, report).await?;
        report.deferred =
            catalog.pending_head_deletes(outlet.ident)? + u64::try_from(report.unbound.len())?;
        if report.deferred != 0 {
            // Do not sweep even part of an old head's closure on a wait.
            report.pending_version = true;
        }
    } else {
        journal_heads(publisher, outlet, &index, older_gen, report).await?;
    }
    if report.reason.is_none() && !report.pending_version {
        report.proof = Some(PairProof {
            pair: [*newer, *older],
            ident: outlet.ident,
            index,
        });
    }
    Ok(())
}

async fn send_versioned_heads(
    site: &delete::Qualified<'_>,
    index: &Index,
    older: u64,
    report: &mut HeadCleanupReport,
) -> Result<()> {
    let mut after = 0;
    loop {
        let page = index.eligible_page(after)?;
        let Some(ObjectKey::Head(last)) = page.last() else {
            return Ok(());
        };
        after = last.get();
        for key in &page {
            report.removed += u64::from(
                site.candidate(key, i64::try_from(older)?, &mut report.unbound)
                    .await?
                    == delete::Candidate::Removed,
            );
        }
    }
}

pub(super) async fn fence_at(
    catalog: &SqliteCatalog,
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
) -> Result<Destination> {
    let dest = catalog
        .destinations()?
        .into_iter()
        .find(|at| at.id == outlet.dest_id && at.ident == Some(outlet.ident))
        .context("head cleanup destination is no longer enrolled")?;
    delete::fence(catalog, &dest, outlet.store, publisher.key).await?;
    Ok(dest)
}

async fn request_publication(
    publisher: &Publisher<'_>,
    report: &mut HeadCleanupReport,
    generation: u64,
) -> Result<()> {
    let id = report.dest_id;
    publisher
        .recorder
        .call(move |db| db.advance_prune_barrier(id, generation))
        .await?;
    report.publication_requested = true;
    Ok(())
}

async fn retained(publisher: &Publisher<'_>, id: i64) -> Result<Vec<RetainedClosure>> {
    publisher
        .recorder
        .call(move |db| db.retained_closures(id))
        .await
}

pub(super) struct ClosureFailure {
    pub message: String,
    pub uncertain: bool,
}

async fn prove_pair(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    pair: &[RetainedClosure],
    index: &Index,
) -> Result<Option<ClosureFailure>> {
    for witness in pair {
        let at = witness.publication;
        // A head's length is not on record: the proof read takes the one
        // the store gives it, and 0 stands for that here.
        index.insert_proof(
            1,
            BlobDigest {
                hash: at.head,
                len: 0,
            },
            at.generation,
        )?;
        match publish::visit_closure_objects(
            (publisher.config_dir, publisher.name),
            publisher.scratch,
            (outlet.dest_id, at.generation, at.state_digest, at.manifest),
            |object| match object {
                ObjectKey::CatalogManifest(digest) => index.insert_proof(2, digest, 0),
                ObjectKey::CatalogPiece(digest) => index.insert_proof(3, digest, 0),
                _ => Ok(()),
            },
        )
        .await?
        {
            Evidence::Valid(()) => {}
            Evidence::Lost => {
                let dest = outlet.dest_id;
                publisher
                    .recorder
                    .call(move |db| db.invalidate_retained(dest, at.generation))
                    .await?;
                return Ok(Some(ClosureFailure {
                    message: "retained local closure evidence is missing".into(),
                    uncertain: false,
                }));
            }
            Evidence::Unread(error) => {
                return Ok(Some(ClosureFailure {
                    message: format!("retained local closure evidence is unreadable: {error:#}"),
                    uncertain: true,
                }));
            }
        }
    }
    check_index(publisher, outlet, index, false).await
}

fn proof_key(kind: i64, digest: BlobDigest, generation: u64) -> Result<ObjectKey> {
    Ok(match kind {
        1 => ObjectKey::Head(Generation::new(generation)?),
        2 => ObjectKey::CatalogManifest(digest),
        _ => ObjectKey::CatalogPiece(digest),
    })
}

async fn check_index(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    index: &Index,
    presence_only: bool,
) -> Result<Option<ClosureFailure>> {
    let mut after = 0;
    loop {
        let page = index.proof_page(after)?;
        if page.is_empty() {
            break;
        }
        for (id, kind, digest, generation) in page {
            after = id;
            let key = proof_key(kind, digest, generation)?;
            if presence_only
                && outlet.store.head(&key).await?.is_some_and(|meta| {
                    if kind == 1 {
                        is_head_len(meta.size)
                    } else {
                        meta.size == digest.len
                    }
                })
            {
                continue;
            }
            match check_proof_object(publisher, outlet, &key, digest).await? {
                BlobCopy::Blob(()) => {}
                BlobCopy::Damaged | BlobCopy::Gone => {
                    let dest = outlet.dest_id;
                    publisher
                        .recorder
                        .call(move |db| db.distrust_closures(dest))
                        .await?;
                    return Ok(Some(ClosureFailure {
                        message: format!("a retained closure object is lost: {key}"),
                        uncertain: false,
                    }));
                }
                BlobCopy::Unread(error) => {
                    return Ok(Some(ClosureFailure {
                        message: format!("a retained closure object is unreadable: {error:#}"),
                        uncertain: true,
                    }));
                }
            }
        }
    }
    Ok(None)
}

async fn check_proof_object(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    key: &ObjectKey,
    digest: BlobDigest,
) -> Result<BlobCopy<()>> {
    let ObjectKey::Head(generation) = key else {
        return check_object(outlet.store, key, digest).await;
    };
    let digest = BlobDigest {
        len: stored_len(outlet.store, key).await,
        ..digest
    };
    Ok(
        match read_object(outlet.store, key, digest, publisher.scratch).await? {
            BlobCopy::Blob(blob) => {
                let mut bytes = vec![0; usize::try_from(digest.len)?];
                if blob.read_at(&mut bytes, 0)? != bytes.len()
                    || Head::decode(publisher.key, &bytes, *generation, outlet.ident).is_err()
                {
                    BlobCopy::Damaged
                } else {
                    BlobCopy::Blob(())
                }
            }
            BlobCopy::Damaged => BlobCopy::Damaged,
            BlobCopy::Gone => BlobCopy::Gone,
            BlobCopy::Unread(error) => BlobCopy::Unread(error),
        },
    )
}

async fn index_heads(outlet: &Outlet<'_>, index: &Index) -> Result<()> {
    let db = index.db.clone();
    outlet
        .store
        .inventory(ObjectFamily::Heads, move |entry| {
            if let ObjectKey::Head(generation) = entry.key {
                db.lock()
                    .map_err(|_| anyhow!("head inventory index is unavailable"))?
                    .execute(
                        "INSERT OR IGNORE INTO Heads (gen) VALUES (?1)",
                        [i64::try_from(generation.get())?],
                    )?;
            }
            Ok(())
        })
        .await
}

async fn classify_heads(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    index: &Index,
    older: u64,
    newer: u64,
    report: &mut HeadCleanupReport,
) -> Result<Option<String>> {
    let mut after = 0;
    loop {
        let page = index.head_page(after)?;
        if page.is_empty() {
            return Ok(None);
        }
        for generation in page {
            after = generation;
            if generation == older || generation == newer {
                continue;
            }
            if generation > newer {
                report.kept_newer += 1;
                continue;
            }
            let key = ObjectKey::Head(Generation::new(generation)?);
            // A resumed lock already has its intent. The sweep reads it
            // again with the other locked heads, after all dispatches.
            if matches!(outlet.store, crate::storage::Store::S3(s3) if s3.locked(&key)) {
                continue;
            }
            match authenticate_head(publisher, outlet, &key).await? {
                HeadLook::Authentic(_) if generation < older => index.with(|db| {
                    db.execute(
                        "UPDATE Heads SET eligible = 1 WHERE gen = ?1",
                        [i64::try_from(generation)?],
                    )?;
                    Ok(())
                })?,
                HeadLook::Authentic(_) if generation > older && generation < newer => {
                    request_publication(publisher, report, newer).await?;
                    return Ok(Some(
                        "a head in the witness gap waits for another acknowledgment".into(),
                    ));
                }
                HeadLook::Invalid => report.kept_invalid += 1,
                HeadLook::Uncertain => report.deferred += 1,
                HeadLook::Gone | HeadLook::Authentic(_) => {}
            }
        }
    }
}

pub(super) enum HeadLook {
    Authentic(Head),
    Invalid,
    Gone,
    Uncertain,
}

pub(super) async fn authenticate_head(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    key: &ObjectKey,
) -> Result<HeadLook> {
    let ObjectKey::Head(generation) = key else {
        return Ok(HeadLook::Invalid);
    };
    // Only as much as a head is long is read: an object of another length
    // at the name is not a head, whatever else it is. The store tells the
    // length, and the read is of exactly that.
    let len = stored_len(outlet.store, key).await;
    let read = Box::pin(outlet.store.get_whole_tagged_into(
        key,
        len,
        publisher.scratch.bounded_spool(HEAD_MAX),
    ))
    .await;
    let (spool, tag) = match read {
        Ok(read) => read,
        Err(err) if err.is::<OtherLength>() => return Ok(HeadLook::Invalid),
        Err(_) => {
            return Ok(match outlet.store.head(key).await {
                Ok(None) => HeadLook::Gone,
                Ok(Some(_)) | Err(_) => HeadLook::Uncertain,
            });
        }
    };
    let blob = spool.finish();
    let mut bytes = vec![0; usize::try_from(len)?];
    if blob.read_at(&mut bytes, 0)? != bytes.len() {
        return Ok(HeadLook::Uncertain);
    }
    if let Ok(head) = Head::decode(publisher.key, &bytes, *generation, outlet.ident) {
        return Ok(HeadLook::Authentic(head));
    }
    // Other bytes than a head of this backup count once the store confirms
    // they are the object at the name.
    Ok(
        if outlet
            .store
            .confirms_other(key, len, tag)
            .await
            .unwrap_or(false)
        {
            HeadLook::Invalid
        } else {
            HeadLook::Uncertain
        },
    )
}

async fn journal_heads(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    index: &Index,
    older: u64,
    report: &mut HeadCleanupReport,
) -> Result<()> {
    let id = outlet.dest_id;
    let ident = outlet.ident;
    let dest = publisher
        .recorder
        .call(move |db| {
            db.destinations()?
                .into_iter()
                .find(|at| at.id == id)
                .context("destination left the catalog")
        })
        .await?;
    let catalog = SqliteCatalog::open(
        publisher
            .config_dir
            .join(format!("{}.db", publisher.name))
            .as_path(),
    )?;
    let mut after = 0;
    loop {
        let page = index.eligible_page(after)?;
        if page.is_empty() {
            break;
        }
        let Some(ObjectKey::Head(last)) = page.last() else {
            return Err(anyhow!("invalid head page"));
        };
        after = last.get();
        let count = u64::try_from(page.len())?;
        let barrier = i64::try_from(older)?;
        publisher
            .recorder
            .call(move |db| db.record_archival_deletes(id, ident, &page, barrier))
            .await?;
        let sent = delete::resume_heads(&catalog, &dest, outlet.store, publisher.key, older).await;
        let pending = catalog.pending_head_deletes(ident)?;
        report.removed += (count + report.deferred).saturating_sub(pending + refused_by(&sent));
        report.deferred = pending;
        if let Err(error) = sent {
            report.reason = Some(format!("head deletion did not complete: {error:#}"));
            return Ok(());
        }
    }
    Ok(())
}

/// The deletes a dispatch gave up without sending: they are not removals.
fn refused_by(sent: &Result<()>) -> u64 {
    sent.as_ref()
        .err()
        .and_then(|error| error.downcast_ref::<delete::HeadsRefused>())
        .map_or(0, |refused| refused.0)
}

async fn resume_pending_heads(
    publisher: &Publisher<'_>,
    outlet: &Outlet<'_>,
    older: u64,
    report: &mut HeadCleanupReport,
) -> Result<Option<String>> {
    let id = outlet.dest_id;
    let ident = outlet.ident;
    let count = publisher
        .recorder
        .call(move |db| db.pending_head_deletes(ident))
        .await?;
    if count == 0 {
        return Ok(None);
    }
    let dest = publisher
        .recorder
        .call(move |db| {
            db.destinations()?
                .into_iter()
                .find(|at| at.id == id)
                .context("destination left the catalog")
        })
        .await?;
    let catalog = SqliteCatalog::open(
        publisher
            .config_dir
            .join(format!("{}.db", publisher.name))
            .as_path(),
    )?;
    let sent = delete::resume_heads(&catalog, &dest, outlet.store, publisher.key, older).await;
    let pending = catalog.pending_head_deletes(ident)?;
    report.removed += count.saturating_sub(pending + refused_by(&sent));
    report.deferred = pending;
    Ok(sent
        .err()
        .map(|error| format!("an earlier head delete did not complete: {error:#}")))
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
        storage::{
            Namespace, Store,
            s3::mock::{self, Reply},
            spool::Scratch,
        },
        utils::stat::Unchecked,
    };
    use std::{
        collections::HashSet,
        fs,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    #[test]
    fn head_proof_pages_use_their_indexes() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(INDEX_SCHEMA)?;
        crate::db::sqlite::assert_indexed_queries(
            &db,
            [
                (
                    "proof page",
                    "SELECT id, kind, hash, len, gen FROM Proof WHERE id > ?1 ORDER BY id LIMIT 128",
                    false,
                ),
                (
                    "head page",
                    "SELECT gen FROM Heads WHERE gen > ?1 ORDER BY gen LIMIT 128",
                    false,
                ),
                (
                    "eligible page",
                    "SELECT gen FROM Heads WHERE eligible = 1 AND gen > ?1 ORDER BY gen LIMIT 1000",
                    false,
                ),
            ],
        )
    }

    async fn run_s3(cfg: &std::path::Path, content: &[u8]) -> Result<()> {
        fs::write(cfg.join("source").join("file"), content)?;
        let keys = wkey::cached_keys(cfg, "t")?;
        run(RunBackupRequest {
            label: None,
            name: "t".into(),
            config_dir: cfg.to_path_buf(),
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
            lock: CatalogLock::try_acquire(cfg, "t")?,
        })
        .await?;
        Ok(())
    }

    async fn s3_history() -> Result<(TempRoot, std::path::PathBuf, String)> {
        let root = TempRoot::new()?;
        let cfg = root.path().join("cfg");
        let src = cfg.join("source");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir(&src)?;
        let prefix = format!("head-proof-{:016x}", rand::random::<u64>());
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![format!("s3://mock/bucket/{prefix}")],
        })?;
        for bytes in [b"one".as_slice(), b"two", b"three"] {
            run_s3(&cfg, bytes).await?;
        }
        Ok((root, cfg, prefix))
    }

    #[tokio::test]
    async fn shared_witness_pieces_are_read_once_at_s3() -> Result<()> {
        let (_root, cfg, prefix) = s3_history().await?;
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let dest = catalog
            .destinations()?
            .into_iter()
            .next()
            .context("destination")?;
        let mut pieces = HashSet::new();
        for witness in catalog.retained_closures(dest.id)? {
            let at = witness.publication;
            let evidence = publish::visit_closure_objects(
                (&cfg, "t"),
                &crate::storage::spool::Scratch::new(&cfg),
                (dest.id, at.generation, at.state_digest, at.manifest),
                |key| {
                    if let ObjectKey::CatalogPiece(digest) = key {
                        pieces.insert(digest.hash);
                    }
                    Ok(())
                },
            )
            .await?;
            assert!(matches!(evidence, Evidence::Valid(())));
        }
        let lock = Arc::new(CatalogLock::try_acquire(&cfg, "t")?);
        let keys = Arc::new(wkey::cached_keys(&cfg, "t")?.catalog_key);
        let recorder = Recorder::new(catalog.clone(), lock);
        let public_key = catalog.public_key()?;
        let store =
            Store::open(dest.kind, &dest.target, &Namespace::of(&public_key))?.context("store")?;
        let admitted = admit(&catalog, &dest, &store, &keys).await?;
        let reads = Arc::new(AtomicUsize::new(0));
        let seen = reads.clone();
        let deny = Arc::new(AtomicBool::new(true));
        let blocked = deny.clone();
        let blocked_prefix = prefix.clone();
        mock::shared().0.add_hook(move |request, _| {
            if blocked.load(Ordering::Relaxed)
                && request.method == "GET"
                && request.key.contains(&blocked_prefix)
                && request.key.contains("/catalog-pieces/")
            {
                return Some(Reply::error(503, "ServiceUnavailable").into());
            }
            None
        });
        mock::shared().0.add_hook(move |request, _| {
            if request.method == "GET"
                && request.key.contains(&prefix)
                && request.key.contains("/catalog-pieces/")
            {
                seen.fetch_add(1, Ordering::Relaxed);
            }
            None
        });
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
        let first = remove_old_heads(&publisher, std::slice::from_ref(&outlet), &[]).await;
        assert_eq!(first.first().context("first report")?.removed, 0);
        assert!(
            first
                .first()
                .context("first report")?
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("unreadable"))
        );
        assert!(
            catalog
                .retained_closures(dest.id)?
                .iter()
                .all(|at| at.valid)
        );
        deny.store(false, Ordering::Relaxed);
        reads.store(0, Ordering::Relaxed);
        let report = remove_old_heads(&publisher, &[outlet], &[]).await;
        assert_eq!(report.first().context("report")?.removed, 1);
        assert_eq!(reads.load(Ordering::Relaxed), pieces.len());
        Ok(())
    }
}
