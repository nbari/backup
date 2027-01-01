//! Record pack writes and reconcile interrupted attempts.
//!
//! A write intent preserves the pack map and its session wraps before the put.
//! The store creates the pack or confirms matching bytes already in place.
//! A copy counts after the catalog commits it. Reconciliation confirms a
//! complete pack (by creating it again where a read does not confirm a
//! durable object), drops an absent attempt, or records a foreign object as a
//! conflict. An uncertain read leaves the attempt on record.

use crate::{
    db::sqlite::{IntentFound, PackProposal, Refused, SqliteCatalog, Supply, WriteIntent},
    engine::{lock::CatalogLock, pack::repack},
    storage::{
        AlreadyThere, BlobCopy, BlobStore, ObjectKey, PackHash, Store, check_pack, read_pack,
        spool::{Scratch, Spooled},
        store_pack,
    },
};
use anyhow::Result;
use std::sync::{Arc, Mutex, PoisonError};

mod loss;
pub(crate) use loss::{probe_losses, probe_run_losses};

pub(super) const DESTINATION_WRITES: usize = 4;

/// A failed store can be tried elsewhere. Catalog errors must stop the writer.
pub(crate) async fn try_save_recovered(
    recorder: &Recorder,
    places: &[Place<'_>],
    scratch: &Scratch,
    pack: super::pack::PackBuilder,
) -> Result<Result<(), String>> {
    let (spool, proposal) = pack.finish()?;
    let Some(first) = places.first() else {
        anyhow::bail!("No destination for recovered chunks")
    };
    let id = first.dest_id;
    recorder
        .call(move |catalog| catalog.propose_pack(&proposal, &[id]))
        .await?;
    let mut failed = Vec::new();
    let mut saved = false;
    // Keep the proposal pinned until the next store has tried the same
    // spool. Settling an absent attempt can release the map and its key.
    for place in places {
        let mut hash = PackHash::from_bytes(spool.digest().hash);
        let why = match write_pack_or_repack(recorder, place, scratch, &spool, |name| {
            hash = name;
            Ok(())
        })
        .await?
        .0
        {
            Wrote::Copy => {
                saved = true;
                break;
            }
            Wrote::Failed(err) => format!("{err:#}"),
            Wrote::Refused(reason) => reason,
            Wrote::Foreign => "Another object is at the replacement pack name".to_owned(),
        };
        failed.push((place, hash, why));
    }
    let mut reasons = Vec::new();
    for (place, hash, mut why) in failed {
        let dest = place.dest_id;
        if let Some(intent) = recorder.catalog.recovery_intent(hash, dest)? {
            match Box::pin(reconcile_pack(recorder, place, scratch, intent, true)).await? {
                Some(PackIssue::Failed(detail) | PackIssue::Conflict(detail)) => {
                    why = format!("{why}; {detail}");
                }
                None => saved |= recorder.catalog.recovery_counted(hash, dest)?,
            }
        }
        reasons.push(format!("{}: {why}", place.name));
    }
    Ok(if saved {
        Ok(())
    } else {
        Err(reasons.join("; "))
    })
}

/// Writes to the catalog for the tasks of a command, one at a time and off
/// the threads that wait for I/O: the catalog has one writer at a time, and
/// the others would wait for it inside SQLite, where a wait that is too long
/// is an error. Each write holds a share of the backup's lock, so it goes
/// through also when the command is no longer there to wait for it.
#[derive(Clone)]
pub(crate) struct Recorder {
    catalog: SqliteCatalog,
    pub(super) lock: Arc<CatalogLock>,
    turn: Arc<Mutex<()>>,
}

impl Recorder {
    pub(crate) fn new(catalog: SqliteCatalog, lock: Arc<CatalogLock>) -> Self {
        Self {
            catalog,
            lock,
            turn: Arc::default(),
        }
    }

    /// Run `op` on the catalog, in its turn.
    ///
    /// # Errors
    /// Returns the error of `op`, or one if it could not be run.
    pub(crate) async fn call<T: Send + 'static>(
        &self,
        op: impl FnOnce(&SqliteCatalog) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let recorder = self.clone();
        tokio::task::spawn_blocking(move || recorder.call_inline(op)).await?
    }

    /// Run in the caller's thread, for a command that already runs synchronously.
    pub(crate) fn call_inline<T>(&self, op: impl FnOnce(&SqliteCatalog) -> Result<T>) -> Result<T> {
        let _turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        op(&self.catalog).map_err(|err| {
            let db = self.catalog.db_path();
            crate::db::space::configuration(err, db.parent().unwrap_or(db))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_catalog_names_the_configuration_directory() -> Result<()> {
        let root = crate::engine::testing::TempRoot::new()?;
        let path = root.path().join("t.db");
        let catalog = SqliteCatalog::initialize(&path)?;
        let lock = CatalogLock::try_acquire(root.path(), "t")?;
        let recorder = Recorder::new(catalog, Arc::new(lock));
        let Err(err) = recorder.call_inline(|catalog| {
            let conn = rusqlite::Connection::open(catalog.db_path())?;
            let pages: u32 = conn.pragma_query_value(None, "page_count", |row| row.get(0))?;
            conn.pragma_update(None, "max_page_count", pages)?;
            conn.execute(
                "INSERT INTO Config VALUES ('full-test', hex(zeroblob(1048576)))",
                [],
            )?;
            Ok(())
        }) else {
            anyhow::bail!("catalog should reach its page limit");
        };
        assert!(matches!(err.downcast_ref::<rusqlite::Error>(),
            Some(rusqlite::Error::SqliteFailure(err, _)) if err.code == rusqlite::ErrorCode::DiskFull));
        let shown = format!("{err:#}");
        assert!(
            shown.contains(&format!(
                "configuration directory {}",
                crate::utils::format::escaped_path(root.path())
            )),
            "{shown}"
        );
        assert!(!shown.contains("temporary directory"), "{shown}");
        Ok(())
    }
}

/// What became of the write of a pack at a destination.
pub(crate) enum Wrote {
    /// The object is in place there, and its copy is on record.
    Copy,
    /// The catalog does not allow the write now: why. Nothing was written.
    Refused(String),
    /// Another object is at the intended name: it is left as it is, and the
    /// conflict is on record.
    Foreign,
    /// The store reported an error. The write stays on record for reconciliation,
    /// since the object may be in place.
    Failed(anyhow::Error),
}

/// A retry uses the same spool and the same pending attempt. Only a create
/// or confirmation counts a copy.
pub(crate) async fn write_pack(
    recorder: &Recorder,
    store: &Store,
    dest_id: i64,
    pack: &Spooled,
) -> Result<Wrote> {
    write_pack_using(recorder, dest_id, pack, store_pack(store, pack)).await
}

/// Write a pack at its intended name. A conflict stays on record while the
/// same encodings are proposed and written under a fresh salt.
pub(crate) async fn write_pack_or_repack(
    recorder: &Recorder,
    place: &Place<'_>,
    scratch: &Scratch,
    pack: &Spooled,
    mut before_write: impl FnMut(PackHash) -> Result<()>,
) -> Result<(Wrote, bool)> {
    let hash = PackHash::from_bytes(pack.digest().hash);
    let dest = place.dest_id;
    before_write(hash)?;
    let wrote = write_pack(recorder, place.store, dest, pack).await?;
    let conflict = match wrote {
        Wrote::Foreign => true,
        Wrote::Refused(_) => {
            recorder
                .call(move |catalog| catalog.pack_conflicted(hash, dest))
                .await?
        }
        _ => false,
    };
    if !conflict {
        return Ok((wrote, false));
    }

    let entries = recorder
        .call(move |catalog| {
            let source = catalog.pack_source(hash)?;
            catalog.pack_entries(source.id, dest, Supply::All)
        })
        .await?;
    let (spool, proposal) = repack::resalt(scratch.clone(), pack.clone(), entries).await?;
    let hash = proposal.hash;
    propose_repack(recorder, dest, proposal).await?;
    before_write(hash)?;
    Ok((write_pack(recorder, place.store, dest, &spool).await?, true))
}

pub(crate) async fn propose_repack(
    recorder: &Recorder,
    dest: i64,
    proposal: PackProposal,
) -> Result<()> {
    recorder
        .call(move |catalog| catalog.propose_repack(&proposal, dest))
        .await
}

async fn write_pack_using(
    recorder: &Recorder,
    dest_id: i64,
    pack: &Spooled,
    put: impl Future<Output = Result<()>>,
) -> Result<Wrote> {
    let digest = pack.digest();
    let hash = PackHash::from_bytes(digest.hash);
    let intended = recorder
        .call(move |catalog| catalog.intend_pack_write(hash, dest_id))
        .await;
    let attempt = match refused(intended)? {
        Ok(attempt) => attempt,
        Err(reason) => return Ok(Wrote::Refused(reason)),
    };
    let intent = WriteIntent {
        hash,
        len: digest.len,
        dest_id,
        attempt,
        conflict: false,
    };
    finish_pack_write(recorder, intent, put.await).await
}

async fn finish_pack_write(
    recorder: &Recorder,
    intent: WriteIntent,
    put: Result<()>,
) -> Result<Wrote> {
    match put {
        Ok(()) => {
            let answer = recorder
                .call(move |catalog| {
                    catalog.record_pack_copy(intent.hash, intent.dest_id, intent.attempt)
                })
                .await;
            Ok(match refused(answer)? {
                Ok(()) => Wrote::Copy,
                Err(reason) => Wrote::Refused(reason),
            })
        }
        Err(err) if err.downcast_ref::<AlreadyThere>().is_some() => {
            recorder
                .call(move |catalog| catalog.resolve_pack_intent(&intent, IntentFound::Foreign))
                .await?;
            Ok(Wrote::Foreign)
        }
        Err(err) => Ok(Wrote::Failed(err)),
    }
}

/// A destination whose writes are reconciled: admitted, and held to the
/// place it was admitted at.
pub(crate) struct Place<'a> {
    pub(crate) dest_id: i64,
    pub(crate) name: &'a str,
    pub(crate) store: &'a Store,
}

/// Reconcile unrecorded pack copies at `places` and look again at
/// conflicts, including objects that no version uses.
/// An intended object in place whole is a copy (on a disk put on disk
/// again, then counted; at S3 counted by the read), nothing at its name gives the write up, and another object
/// there is a conflict, left as it is; a conflict whose object is gone is
/// given up too. A conflict with the intended pack in place is counted as
/// a copy. Gives, for each write that could not be told, its
/// destination and why: it stays on record, and keeps its key.
///
/// # Errors
/// Returns an error if the catalog cannot be read or written, or an object
/// that is read cannot be spooled.
pub(crate) async fn reconcile(
    recorder: &Recorder,
    places: &[Place<'_>],
    scratch: &Scratch,
) -> Result<Vec<(i64, String)>> {
    reconcile_writes(recorder, places, scratch, None).await
}

pub(crate) async fn reconcile_writes(
    recorder: &Recorder,
    places: &[Place<'_>],
    scratch: &Scratch,
    mut pack_conflicts: Option<&mut (dyn FnMut(String) + Send)>,
) -> Result<Vec<(i64, String)>> {
    let at: Vec<i64> = places.iter().map(|place| place.dest_id).collect();
    let packs = recorder
        .call(move |catalog| catalog.write_intents(&at))
        .await?;
    let mut troubles = Vec::new();
    for intent in packs {
        let Some(place) = places.iter().find(|place| place.dest_id == intent.dest_id) else {
            continue;
        };
        let repairing = pack_conflicts.is_some();
        match reconcile_pack(recorder, place, scratch, intent, repairing).await? {
            Some(PackIssue::Conflict(trouble)) => {
                if let Some(report) = pack_conflicts.as_deref_mut() {
                    report(trouble);
                } else {
                    troubles.push((place.dest_id, trouble));
                }
            }
            Some(PackIssue::Failed(trouble)) => troubles.push((place.dest_id, trouble)),
            None => {}
        }
    }
    Ok(troubles)
}

/// Settle stopped creates before choosing packs. An earlier conflict pins
/// its name, and an uncertain attempt stops retention.
pub(crate) async fn reconcile_for_retention(
    recorder: &Recorder,
    place: &Place<'_>,
    scratch: &Scratch,
) -> Result<()> {
    let mut after = i64::MIN;
    let dest = place.dest_id;
    loop {
        let page = recorder
            .call(move |catalog| catalog.intended_packs_page(dest, after))
            .await?;
        if page.is_empty() {
            return Ok(());
        }
        for (id, intent) in page {
            after = id;
            if let Some(PackIssue::Failed(why)) =
                reconcile_pack(recorder, place, scratch, intent, false).await?
            {
                anyhow::bail!("{why}");
            }
        }
    }
}

enum PackIssue {
    Conflict(String),
    Failed(String),
}

pub(crate) fn pack_conflict(hash: PackHash, name: &str) -> String {
    let name = crate::utils::format::escaped_text(name);
    format!("another object is at the name of pack {hash} at {name}, and is left as it is")
}

async fn reconcile_pack(
    recorder: &Recorder,
    place: &Place<'_>,
    scratch: &Scratch,
    mut intent: WriteIntent,
    repairing: bool,
) -> Result<Option<PackIssue>> {
    let hash = intent.hash;
    let foreign = || PackIssue::Conflict(pack_conflict(hash, place.name));
    // A run only revisits a conflict when its object is gone or matches.
    // Repair also reports conflicts still in place and uncertain reads.
    if intent.conflict && !repairing {
        match look_again(place, hash, intent.len).await? {
            Some(ConflictFound::Missing) => {
                recorder
                    .call(move |catalog| catalog.resolve_pack_intent(&intent, IntentFound::Absent))
                    .await?;
                return Ok(None);
            }
            Some(ConflictFound::Matching) => {}
            None => return Ok(None),
        }
    }
    match read_pack(place.store, hash, intent.len, scratch).await? {
        BlobCopy::Blob(pack) => {
            if intent.conflict {
                let conflict = intent.clone();
                recorder
                    .call(move |catalog| catalog.reopen_pack_intent(&conflict))
                    .await?;
                intent.conflict = false;
            }
            // The read compared the whole object with the key. Where that
            // confirms a durable object (S3) the pack counts as it is:
            // creating it again would send it whole once more. A disk
            // creates it again, which syncs it and its names.
            let put = if place.store.complete_read_confirms_durable() {
                Ok(())
            } else {
                store_pack(place.store, &pack).await
            };
            Ok(match finish_pack_write(recorder, intent, put).await? {
                Wrote::Copy => None,
                Wrote::Foreign => Some(foreign()),
                Wrote::Failed(err) => Some(PackIssue::Failed(format!(
                    "cannot put on disk pack {hash} that a write left at {}: {err:#}",
                    crate::utils::format::escaped_text(place.name)
                ))),
                Wrote::Refused(reason) => Some(PackIssue::Failed(reason)),
            })
        }
        BlobCopy::Damaged => {
            if !intent.conflict {
                recorder
                    .call(move |catalog| catalog.resolve_pack_intent(&intent, IntentFound::Foreign))
                    .await?;
            }
            Ok(Some(foreign()))
        }
        BlobCopy::Gone => {
            recorder
                .call(move |catalog| {
                    catalog.resolve_pack_attempt(&intent, IntentFound::Absent, repairing)
                })
                .await?;
            Ok(None)
        }
        BlobCopy::Unread(err) => Ok(Some(PackIssue::Failed(format!(
            "cannot tell what a write of pack {hash} left at {}: {err:#}",
            crate::utils::format::escaped_text(place.name)
        )))),
    }
}

enum ConflictFound {
    Missing,
    Matching,
}

/// Look again at the object of a conflict at `place`, at the name of the write
/// that found it. If present at the expected length, compare the whole object
/// with the encoding on record.
async fn look_again(place: &Place<'_>, hash: PackHash, len: u64) -> Result<Option<ConflictFound>> {
    let Ok(meta) = place.store.head(&ObjectKey::Pack(hash, len)).await else {
        return Ok(None);
    };
    let Some(meta) = meta else {
        return Ok(Some(ConflictFound::Missing));
    };
    if meta.size != len {
        return Ok(None);
    }
    let checked = check_pack(place.store, hash, len).await?;
    Ok(matches!(checked, BlobCopy::Blob(())).then_some(ConflictFound::Matching))
}

/// The answer of a catalog call whose guards may refuse it ([`Refused`]):
/// `Ok(Err(reason))` for a refusal, the error for any other failure.
fn refused<T>(result: Result<T>) -> Result<std::result::Result<T, String>> {
    match result {
        Ok(value) => Ok(Ok(value)),
        Err(err) => match err.downcast::<Refused>() {
            Ok(Refused(reason)) => Ok(Err(reason)),
            Err(err) => Err(err),
        },
    }
}

#[cfg(test)]
mod pack_tests;
