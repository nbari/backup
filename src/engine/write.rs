//! How a blob or pack is written at a destination, by `run` and by `verify --repair`
//! alike, and how the writes that a command which was stopped left behind are
//! reconciled.
//!
//! A write is on record before it begins ([`SqliteCatalog::intend_write`]):
//! whatever it leaves at the destination is then known for this catalog's
//! own, and the key that opens it stays on record until the write is
//! reconciled. The blob is created only where nothing is at its name, or taken
//! where exactly its bytes are ([`store_blob`]); another object there is never
//! written over, and is recorded as a conflict. The copy counts once it is in
//! place ([`SqliteCatalog::record_written_copy`]), which makes a proposed
//! encoding the one of the content with its first copy. For a pack, the
//! proposal records its map, wraps and initial intents together before the
//! same create-and-count sequence.
//!
//! A write that was intended and not recorded (the command was stopped, or
//! the store failed after the blob may have been put in place) is reconciled
//! before anything else is written at its destination: the blob of the intent
//! in place is a copy, nothing there gives the write up, and another object
//! is a conflict. One whose destination cannot be read stays as it is.

use crate::{
    db::sqlite::{IntentFound, PackIntent, Refused, SealedKey, SqliteCatalog, WriteIntent},
    engine::lock::CatalogLock,
    storage::{
        AlreadyThere, BlobCopy, BlobId, BlobStore, ObjectKey, PackHash, Store, check_blob_at,
        check_pack, read_blob, read_pack,
        spool::{Scratch, Spooled},
        store_blob, store_pack,
    },
    utils::hash::{BlobDigest, ContentId},
};
use anyhow::Result;
use std::sync::{Arc, Mutex, PoisonError};

/// Writes to the catalog for the tasks of a command, one at a time and off
/// the threads that wait for I/O: the catalog has one writer at a time, and
/// the others would wait for it inside SQLite, where a wait that is too long
/// is an error. Each write holds a share of the backup's lock, so it goes
/// through also when the command is no longer there to wait for it.
#[derive(Clone)]
pub(crate) struct Recorder {
    catalog: SqliteCatalog,
    lock: Arc<CatalogLock>,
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
        let (catalog, lock, turn) = (self.catalog.clone(), self.lock.clone(), self.turn.clone());
        tokio::task::spawn_blocking(move || {
            let _lock = lock;
            let _turn = turn.lock().unwrap_or_else(PoisonError::into_inner);
            op(&catalog)
        })
        .await?
    }
}

/// A key that a blob was sealed under now, to be proposed for its content.
#[derive(Clone)]
pub(crate) struct FreshKey {
    pub(crate) wrapped: Vec<u8>,
    pub(crate) eph: [u8; 32],
    pub(crate) digest: BlobDigest,
}

/// Propose `key` as the new encoding of `hash` ([`SqliteCatalog::propose`]):
/// `Ok(Err(reason))` when the encoding on record is still needed, and the
/// content cannot be sealed again now.
///
/// # Errors
/// Returns an error if the catalog cannot be written.
pub(crate) async fn propose(
    recorder: &Recorder,
    hash: &ContentId,
    key: FreshKey,
) -> Result<std::result::Result<(), String>> {
    let hash = *hash;
    refused(
        recorder
            .call(move |catalog| {
                catalog.propose(
                    &hash,
                    &SealedKey {
                        wrapped: &key.wrapped,
                        eph: &key.eph,
                        digest: key.digest,
                    },
                )
            })
            .await,
    )
}

/// What became of the write of a blob or pack at a destination.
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

/// Write `blob`, the blob of the content `hash`, at the destination `dest_id` (whose store
/// is `store`), and record the copy: intended first, then created or taken
/// where exactly it is, then counted.
///
/// # Errors
/// Returns an error if the catalog cannot be written. What the store does is
/// the answer, not an error.
pub(crate) async fn write_blob(
    recorder: &Recorder,
    store: &Store,
    dest_id: i64,
    hash: &ContentId,
    blob: &Spooled,
) -> Result<Wrote> {
    let (hash, digest) = (*hash, blob.digest());
    let id = &BlobId::of(&hash);
    let intended = recorder
        .call(move |catalog| catalog.intend_write(&hash, dest_id, digest))
        .await;
    let attempt = match refused(intended)? {
        Ok(attempt) => attempt,
        Err(reason) => return Ok(Wrote::Refused(reason)),
    };
    let intent = WriteIntent {
        hash,
        dest_id,
        digest,
        attempt,
        conflict: false,
    };

    match store_blob(store, id, blob).await {
        Ok(()) => {
            recorder
                .call(move |catalog| {
                    catalog.record_written_copy(&intent.hash, dest_id, intent.digest, attempt)
                })
                .await?;
            Ok(Wrote::Copy)
        }
        Err(err) if err.downcast_ref::<AlreadyThere>().is_some() => {
            recorder
                .call(move |catalog| catalog.resolve_intent(&intent, IntentFound::Foreign))
                .await?;
            Ok(Wrote::Foreign)
        }
        Err(err) => Ok(Wrote::Failed(err)),
    }
}

/// Write a pack whose map is on record. A retry uses the same spool and the
/// same pending attempt. Only a create or confirmation counts a copy.
pub(crate) async fn write_pack(
    recorder: &Recorder,
    store: &Store,
    dest_id: i64,
    pack: &Spooled,
) -> Result<Wrote> {
    write_pack_using(recorder, dest_id, pack, store_pack(store, pack)).await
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
    let intent = PackIntent {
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
    intent: PackIntent,
    put: Result<()>,
) -> Result<Wrote> {
    match put {
        Ok(()) => {
            recorder
                .call(move |catalog| {
                    catalog.record_pack_copy(intent.hash, intent.dest_id, intent.attempt)
                })
                .await?;
            Ok(Wrote::Copy)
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

/// Reconcile unrecorded blob and pack copies at `places` and look again at
/// conflicts, including objects that no version uses.
/// An intended object in place whole is a copy (put on disk again,
/// then counted), nothing at its name gives the write up, and another object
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
    let (intents, packs) = recorder
        .call(move |catalog| Ok((catalog.write_intents(&at)?, catalog.pack_intents(&at)?)))
        .await?;
    let mut troubles = Vec::new();
    for intent in intents {
        let Some(place) = places.iter().find(|place| place.dest_id == intent.dest_id) else {
            continue;
        };
        let id = BlobId::of(&intent.hash);
        let found = if intent.conflict {
            look_again(
                recorder,
                place,
                Conflict::Blob(intent.hash, id.clone(), intent.digest),
            )
            .await?
            .map(|_| IntentFound::Absent)
        } else {
            match read_blob(place.store, &id, intent.digest, scratch).await? {
                BlobCopy::Blob(blob) => {
                    if let Some(trouble) =
                        confirm(recorder, place, &id, &blob, intent.clone()).await?
                    {
                        troubles.push((place.dest_id, trouble));
                    }
                    None
                }
                BlobCopy::Damaged => {
                    troubles.push((place.dest_id, left_as_it_is(&id, place)));
                    Some(IntentFound::Foreign)
                }
                BlobCopy::Gone => Some(IntentFound::Absent),
                BlobCopy::Unread(err) => {
                    troubles.push((
                        place.dest_id,
                        format!(
                            "cannot tell what a write of {id} left at {}: {err:#}",
                            place.name
                        ),
                    ));
                    None
                }
            }
        };
        if let Some(found) = found {
            recorder
                .call(move |catalog| catalog.resolve_intent(&intent, found))
                .await?;
        }
    }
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

enum PackIssue {
    Conflict(String),
    Failed(String),
}

pub(crate) fn pack_conflict(hash: PackHash, name: &str) -> String {
    format!(
        "another object is at the name of pack {hash} at {name}, and is left as it is. Move it away for the pack to be stored there"
    )
}

async fn reconcile_pack(
    recorder: &Recorder,
    place: &Place<'_>,
    scratch: &Scratch,
    mut intent: PackIntent,
    repairing: bool,
) -> Result<Option<PackIssue>> {
    let hash = intent.hash;
    let foreign = || PackIssue::Conflict(pack_conflict(hash, place.name));
    // A run only revisits a conflict when its object is gone or matches.
    // Repair also reports conflicts still in place and uncertain reads.
    if intent.conflict && !repairing {
        match look_again(recorder, place, Conflict::Pack(hash, intent.len)).await? {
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
            let put = store_pack(place.store, &pack).await;
            Ok(match finish_pack_write(recorder, intent, put).await? {
                Wrote::Copy => None,
                Wrote::Foreign => Some(foreign()),
                Wrote::Failed(err) => Some(PackIssue::Failed(format!(
                    "cannot put on disk pack {hash} that a write left at {}: {err:#}",
                    place.name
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
            place.name
        )))),
    }
}

enum Conflict {
    Blob(ContentId, BlobId, BlobDigest),
    Pack(PackHash, u64),
}

enum ConflictFound {
    Missing,
    Matching,
}

/// Look again at the object of a conflict at `place`, at the name of the write
/// that found it. If present at the expected length, compare the whole object
/// with the encoding on record.
async fn look_again(
    recorder: &Recorder,
    place: &Place<'_>,
    conflict: Conflict,
) -> Result<Option<ConflictFound>> {
    let key = match &conflict {
        Conflict::Blob(_, id, named) => ObjectKey::Blob(id.clone(), *named),
        Conflict::Pack(hash, len) => ObjectKey::Pack(*hash, *len),
    };
    let Ok(meta) = place.store.head(&key).await else {
        return Ok(None);
    };
    let Some(meta) = meta else {
        return Ok(Some(ConflictFound::Missing));
    };
    let checked = match conflict {
        Conflict::Pack(hash, len) if meta.size == len => check_pack(place.store, hash, len).await?,
        Conflict::Pack(..) => return Ok(None),
        Conflict::Blob(hash, id, named) => {
            let active = recorder
                .call(move |catalog| catalog.blob_digest(&hash))
                .await?;
            let Some(active) = active.filter(|active| active.len == meta.size) else {
                return Ok(None);
            };
            check_blob_at(place.store, &id, named, active).await?
        }
    };
    Ok(matches!(checked, BlobCopy::Blob(())).then_some(ConflictFound::Matching))
}

/// Why the blob of `id` is not written at `place`: another object is at its
/// name.
fn left_as_it_is(id: &BlobId, place: &Place<'_>) -> String {
    format!(
        "another object is at the name of {id} at {}, and is left as it is (it is not the \
         blob on record: damaged, or not one this backup stored). Move it away for {id} to be \
         stored there",
        place.name
    )
}

/// The blob of `intent` is at `place`, whole: put it on disk again (taken
/// where it is, byte for byte) and count it. Gives why when it could not be.
async fn confirm(
    recorder: &Recorder,
    place: &Place<'_>,
    id: &BlobId,
    blob: &Spooled,
    intent: WriteIntent,
) -> Result<Option<String>> {
    match store_blob(place.store, id, blob).await {
        Ok(()) => {
            let dest_id = place.dest_id;
            recorder
                .call(move |catalog| {
                    catalog.record_written_copy(
                        &intent.hash,
                        dest_id,
                        intent.digest,
                        intent.attempt,
                    )
                })
                .await?;
            Ok(None)
        }
        // Replaced since it was read.
        Err(err) if err.downcast_ref::<AlreadyThere>().is_some() => {
            recorder
                .call(move |catalog| catalog.resolve_intent(&intent, IntentFound::Foreign))
                .await?;
            Ok(Some(left_as_it_is(id, place)))
        }
        Err(err) => Ok(Some(format!(
            "cannot put on disk the blob of {id} that a write left at {}: {err:#}",
            place.name
        ))),
    }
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
