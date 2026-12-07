//! Verify (and optionally repair) that every content blob the catalog references
//! is held by each destination.
//!
//! `run` goes by what the catalog records when it decides what to upload, so if a
//! destination loses blobs neither notices. `verify` looks at the destinations:
//! - **check** (default): does each destination hold each content id? It holds
//!   one when the catalog records the copy and the blob is in place. A blob that
//!   is there without a record (left by a run that was stopped between writing
//!   it and recording it, or by a destination that was removed and added
//!   again) is not counted: nothing says that the key in the catalog opens it.
//! - **`--repair`**: supply the copies that are not held. If another destination
//!   holds the blob, **copy** it over (the recorded key opens it). If no
//!   destination does, **re-seal** it from the source file (fresh key → write to
//!   a destination → record the key together with that copy → the others).
//!   If there is no copy and no source, it is reported as unrecoverable.
//!
//! A repair records what it finds and does as it goes, so that a repair that is
//! stopped half way leaves the catalog right about what it got to: a recorded
//! copy that is gone stops counting before anything is tried about it (which
//! takes the destination's seal off the versions that need it), and each copy
//! that is written counts from then on, before the next one is written. At its
//! end a repair marks the copies it found in place as verified and seals the
//! versions that each destination now holds in full; a repair that was stopped
//! leaves that to the next one. A destination gets new seals only from a repair
//! that got an answer there for every blob.
//!
//! A recorded copy that cannot be looked at or read now (a permission, an I/O
//! error) is not known to be gone: its record stays, the blob is not sealed
//! again while such a copy may still be good, and the report names the trouble
//! (`VerifyReport::troubles`), which makes the command fail. Neither that nor a
//! destination that does not take a blob stops the check of the other blobs.
//!
//! The content that every destination is to hold is that of the versions, old
//! ones included. Content that is on record and that no version has (a run
//! stored it and was stopped before it recorded its version) is owed to no
//! restore: nothing is missing where a destination lacks it, and it is neither
//! copied nor sealed again. Its recorded copies are looked at all the same, for
//! the run that finds the content again goes by them: one that is gone is
//! reported (`VerifyReport::unused_missing`), and a repair records it as lost,
//! so that run stores the content again.
//!
//! "In place" is a check that the blob is there, not of what is in it: checking
//! the bytes needs a hash of the stored blob, which the catalog does not record
//! yet.
//!
//! A repair writes to the catalog and the destinations, so it works under the
//! backup's lock like `run` does; a check alone only reads and needs no lock.

use crate::{
    db::sqlite::{CopyState, SqliteCatalog},
    engine::{
        lock::CatalogLock,
        run::{NamingKey, is_plain_source_file, scan_worker_count},
    },
    storage::{BlobId, BlobStore, ObjectKey, Store, store_blob},
    utils::{
        crypto::{SealedContent, seal_content},
        hash::blake3_keyed_bytes,
    },
};
use anyhow::{Result, anyhow};
use futures::stream::{FuturesUnordered, StreamExt};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
};
use x25519_dalek::PublicKey;

pub struct VerifyReport {
    pub destinations: usize,
    pub content_ids: usize,
    /// (content, destination) pairs where the destination does not hold the
    /// blob: it is not there, or it is there without a record of it.
    pub missing: usize,
    /// Recorded copies of content that no version has, which are gone. Nothing
    /// is missing by that; but a run that finds the content again goes by the
    /// record, so a repair drops it.
    pub unused_missing: usize,
    pub repaired_by_copy: usize,
    pub repaired_by_reseal: usize,
    /// Content ids missing everywhere with no usable source to re-seal from.
    pub unrecoverable: Vec<String>,
    /// What could not be looked at, read or written at a destination, in words.
    /// The copies concerned are on record as they were; everything else was
    /// checked (and repaired) all the same. A command that has any has failed.
    pub troubles: Vec<String>,
}

/// Verify a backup's destinations, repairing missing blobs when `repair` brings
/// the backup's lock.
///
/// `naming_key` is required only to repair by re-sealing from source (it verifies
/// the source still matches the content id); pass `None` for an existence-only check.
///
/// A repair writes, so it is given the lock it works under. Each step that puts
/// a blob in place holds a share of it until the blob is there, so the lock is
/// not free while something of the repair still writes, also when the caller
/// stops waiting for the report.
///
/// # Errors
/// Returns an error if the backup is missing, the lock is not this backup's, or a
/// destination/catalog op fails.
pub async fn verify(
    config_dir: &Path,
    name: &str,
    repair: Option<CatalogLock>,
    naming_key: Option<NamingKey>,
) -> Result<VerifyReport> {
    // Absolute, as the lock is: a repair works on the backup the lock was taken
    // for, wherever the working directory goes meanwhile.
    let config_dir = std::path::absolute(config_dir)?;
    let db_file = config_dir.join(format!("{name}.db"));
    if !db_file.exists() {
        return Err(anyhow!(
            "No backup named \"{name}\" found. Create a new backup first."
        ));
    }
    if let Some(lock) = &repair {
        lock.ensure_covers(&config_dir, name)?;
    }
    let lock = repair.map(Arc::new);
    let repair = lock.is_some();

    // A check only reads, also a catalog that cannot be written.
    let catalog = if repair {
        SqliteCatalog::open(&db_file)?
    } else {
        SqliteCatalog::open_to_read(&db_file)?
    };

    let stores = usable_stores(&catalog, lock.as_ref())?;

    let public_key = catalog.public_key()?;
    let contents = contents_to_check(&catalog)?;

    // For re-seal repair we need a live source file to regenerate a lost blob.
    // Build the map only when repairing (it reads the catalog) — an existence-only
    // verify needs no sources.
    let source_by_id = if repair {
        latest_source_paths(&catalog)?
    } else {
        HashMap::new()
    };

    // Each content id is independent, so check (and repair) them concurrently with
    // a bounded pool — the same bound the upload phase uses. The work is dominated
    // by `exists()` stat calls (one per destination per blob), which are I/O-bound;
    // overlapping them is an order of magnitude faster than awaiting one at a time,
    // especially on networked destinations. Repairs touch only their own blob file
    // and catalog rows, so distinct ids never race.
    //
    // A destination that cannot be looked at, read or written to for one blob
    // is noted (`troubles`) and stops nothing: the other blobs are checked and
    // repaired all the same. A check fails when the catalog cannot be written.
    // Every check that was started is waited for, also after one has failed: a
    // check that is dropped half way leaves its last write to finish on its own,
    // after the lock is gone. Once one has failed, no further check is started.
    let mut report = VerifyReport {
        destinations: stores.len(),
        content_ids: contents.len(),
        missing: 0,
        unused_missing: 0,
        repaired_by_copy: 0,
        repaired_by_reseal: 0,
        unrecoverable: Vec::new(),
        troubles: Vec::new(),
    };
    let mut verified = Vec::new();
    let mut unresolved = HashSet::new();
    let mut failure = None;
    let mut ids = contents.iter();
    let mut checks = FuturesUnordered::new();
    let worker_count = scan_worker_count();
    loop {
        while failure.is_none() && checks.len() < worker_count {
            let Some((id, holders, owed)) = ids.next() else {
                break;
            };
            checks.push(check_content(
                Content {
                    id,
                    holders,
                    owed: *owed,
                    sources: source_by_id.get(id).map_or(&[][..], Vec::as_slice),
                },
                &stores,
                repair.then_some(Repair {
                    catalog: &catalog,
                    public_key,
                    naming_key: naming_key.as_ref(),
                }),
            ));
        }
        let Some(outcome) = checks.next().await else {
            break;
        };
        report.missing += outcome.missing;
        report.unused_missing += outcome.unused_missing;
        report.repaired_by_copy += outcome.repaired_by_copy;
        report.repaired_by_reseal += outcome.repaired_by_reseal;
        if let Some(id) = outcome.unrecoverable {
            report.unrecoverable.push(id);
        }
        verified.extend(outcome.verified);
        report.troubles.extend(outcome.troubles);
        unresolved.extend(outcome.unresolved);
        // The first failure is the one reported.
        if let Some(err) = outcome.failure {
            failure.get_or_insert(err);
        }
    }
    drop(checks);

    // What was lost and what was written is recorded by now. The copies that
    // were found in place are marked in one go, also when a check failed.
    //
    // So are the versions that a destination now holds in full (also the ones
    // an earlier repair completed and did not get to seal), but only where this
    // repair got an answer for every blob: a destination where a copy could not
    // be looked at, read or written gets no new seal from records that were not
    // confirmed, and after a check that failed nothing was confirmed for the
    // blobs that were not checked.
    if let Some(lock) = lock {
        let checked: Vec<i64> = stores
            .iter()
            .map(|dest| dest.id)
            .filter(|dest_id| failure.is_none() && !unresolved.contains(dest_id))
            .collect();
        tokio::task::spawn_blocking(move || {
            // The transactions go through on this thread even when the caller no
            // longer waits for the report.
            let _lock = lock;
            catalog.record_copy_states(&verified)?;
            catalog.seal_complete_versions(&checked)
        })
        .await??;
    }
    if let Some(err) = failure {
        return Err(err);
    }
    // The checks complete out of order; sort so the report is deterministic.
    report.troubles.sort();
    report.unrecoverable.sort();

    Ok(report)
}

/// One entry per distinct content blob: its id, the destinations recorded as
/// holding it, and whether a version has it.
///
/// The content of the versions is what every destination is to hold. Then
/// there is the content that no version has (a run stored it and was stopped
/// before it recorded its version). No restore needs it, so nothing is owed
/// where it is lacking; but the run that finds the content again goes by the
/// copies on record, so those are looked at.
fn contents_to_check(catalog: &SqliteCatalog) -> Result<Vec<(String, Vec<i64>, bool)>> {
    let owed = catalog.recorded_copies_of_versions()?;
    let unused: Vec<(String, Vec<i64>, bool)> = catalog
        .recorded_copies()?
        .into_iter()
        .filter(|(id, holders)| !holders.is_empty() && !owed.contains_key(id))
        .map(|(id, holders)| (id, holders, false))
        .collect();

    Ok(owed
        .into_iter()
        .map(|(id, holders)| (id, holders, true))
        .chain(unused)
        .collect())
}

/// A store for each destination that has a backend (a path; S3 is not wired
/// yet). With the lock of a repair, each write holds a share of it.
fn usable_stores(catalog: &SqliteCatalog, lock: Option<&Arc<CatalogLock>>) -> Result<Vec<Dest>> {
    let mut stores = Vec::new();
    for destination in catalog.destinations()? {
        let Some(store) = Store::open(destination.kind, &destination.target) else {
            tracing::warn!(
                "S3 destination not yet supported, skipping: {}",
                destination.target
            );
            continue;
        };
        stores.push(Dest {
            id: destination.id,
            name: destination.target,
            store: match lock {
                Some(lock) => store.holding(lock.clone()),
                None => store,
            },
        });
    }
    if stores.is_empty() {
        return Err(anyhow!("no usable (filesystem) destinations configured"));
    }

    Ok(stores)
}

/// A destination that can be checked.
struct Dest {
    id: i64,
    name: String,
    store: Store,
}

/// One content id to check.
struct Content<'a> {
    id: &'a str,
    /// The destinations (by id) recorded as holding its blob.
    holders: &'a [i64],
    /// Whether a version has this content, so that every destination is to
    /// hold its blob.
    owed: bool,
    /// The source files that had this content in the latest version.
    sources: &'a [PathBuf],
}

/// What a repair works with.
#[derive(Clone, Copy)]
struct Repair<'a> {
    catalog: &'a SqliteCatalog,
    public_key: PublicKey,
    naming_key: Option<&'a NamingKey>,
}

/// What checking a single content id produced — folded into the [`VerifyReport`]
/// after all ids finish. Returning a value (rather than mutating shared state)
/// keeps the concurrent fan-out race-free.
#[derive(Default)]
struct ContentOutcome {
    missing: usize,
    unused_missing: usize,
    repaired_by_copy: usize,
    repaired_by_reseal: usize,
    unrecoverable: Option<String>,
    /// The copies a repair found in place, for the caller to mark verified:
    /// content id, destination, state. (What a repair finds gone and what it
    /// writes is recorded at once, not here.)
    verified: Vec<(String, i64, CopyState)>,
    /// What could not be looked at, read or written at a destination. The check
    /// goes on past it; the copies concerned keep the record they had.
    troubles: Vec<String>,
    /// The destinations (by id) those troubles are about.
    unresolved: Vec<i64>,
    /// The error that ended the check or the repair of this content: the catalog
    /// could not be written. What was found and done before it is in the other
    /// fields, and in the catalog, all the same.
    failure: Option<anyhow::Error>,
}

impl ContentOutcome {
    /// Note what could not be looked at, read or written at a destination.
    fn trouble(&mut self, dest: &Dest, trouble: String) {
        self.troubles.push(trouble);
        self.unresolved.push(dest.id);
    }
}

/// Check one content id across all destinations and, with `repair`, supply the
/// copies that are not held (copy from a destination that holds the blob, else
/// re-seal from source).
async fn check_content(
    content: Content<'_>,
    stores: &[Dest],
    repair: Option<Repair<'_>>,
) -> ContentOutcome {
    let mut outcome = ContentOutcome::default();
    if let Err(err) = check_into(&mut outcome, content, stores, repair).await {
        outcome.failure = Some(err);
    }
    outcome
}

/// [`check_content`], with what it finds and does written to `outcome` and to
/// the catalog as it goes, so that an error keeps what came before it.
async fn check_into(
    outcome: &mut ContentOutcome,
    content: Content<'_>,
    stores: &[Dest],
    repair: Option<Repair<'_>>,
) -> Result<()> {
    let Content {
        id,
        holders,
        owed,
        sources,
    } = content;
    let blob_id = BlobId::new(id)?;
    if !owed {
        return check_unused(outcome, &blob_id, holders, stores, repair).await;
    }

    // What each destination has of this blob: it holds it (recorded, and in
    // place), it lacks it (not recorded; or recorded and found gone), or the
    // copy it is recorded to hold could not be looked at.
    let mut holding = Vec::new();
    let mut lacking = Vec::new();
    for (idx, dest) in stores.iter().enumerate() {
        if !holders.contains(&dest.id) {
            lacking.push(idx);
            continue;
        }
        match look_for(repair, dest, &blob_id).await? {
            Found::InPlace => holding.push(idx),
            Found::Gone => lacking.push(idx),
            Found::Unknown(trouble) => outcome.trouble(dest, trouble),
        }
    }
    outcome.missing = lacking.len();
    let Some(repair) = repair else {
        return Ok(());
    };

    // A copy to work from: the blob of the first holder that gives it. One that
    // does not give it keeps its record (the blob is there, and may be readable
    // another time), but it is neither a source nor verified.
    let key = ObjectKey::Blob(blob_id.clone());
    let mut blob = None;
    for idx in holding {
        let dest = store_at(stores, idx)?;
        if blob.is_none() && !lacking.is_empty() {
            match dest.store.get(&key, None).await {
                Ok(bytes) => blob = Some(bytes),
                Err(err) => {
                    outcome.trouble(dest, format!("cannot read {id} at {}: {err:#}", dest.name));
                    continue;
                }
            }
        }
        outcome
            .verified
            .push((id.to_string(), dest.id, CopyState::Verified));
    }
    if lacking.is_empty() {
        return Ok(());
    }
    // A recorded copy that could not be looked at or read may still be good.
    let may_be_held = !outcome.troubles.is_empty();

    if let Some(blob) = blob {
        // A destination holds the blob: copy it to the ones that lack it. The
        // content key is unchanged, so every copy stays byte-identical and the
        // catalog key keeps decrypting all of them. A destination that does not
        // take it does not keep the others from getting theirs.
        for idx in &lacking {
            let dest = store_at(stores, *idx)?;
            if store_copy(outcome, repair, dest, &blob_id, &blob, None).await? {
                outcome.repaired_by_copy += 1;
            }
        }
    } else if may_be_held {
        // Not sealed again: that would part the copy that may be good from its
        // key. The trouble is reported, and the next repair tries again.
    } else if holders
        .iter()
        .any(|holder| !stores.iter().any(|dest| dest.id == *holder))
    {
        // A copy on record at a destination that is not looked at here (there
        // is no backend for it) is not known to be gone either.
        outcome.troubles.push(format!(
            "cannot repair {id}: its only recorded copies are at destinations that cannot be read"
        ));
    } else {
        // No destination holds it, and none has a copy that may still be good:
        // seal it again from its source file, for all of them. The catalog keeps
        // its key until a blob sealed under the new one is stored: the first
        // copy is recorded together with the new key.
        let Some(sealed) = seal_from_source(repair, id, sources).await? else {
            outcome.unrecoverable = Some(id.to_string());
            return Ok(());
        };
        let mut has_copy = false;
        for idx in &lacking {
            let dest = store_at(stores, *idx)?;
            let fresh = (!has_copy).then_some(&sealed);
            has_copy |= store_copy(outcome, repair, dest, &blob_id, &sealed.blob, fresh).await?;
        }
        outcome.repaired_by_reseal = usize::from(has_copy);
    }

    Ok(())
}

/// Look at the copies on record of content that no version has. Nothing is
/// owed of it: a destination that lacks the blob does not miss it, and nothing
/// is copied or sealed. But a run that finds the content again stores nothing
/// where a copy is on record, so a copy that is gone has to stop counting: a
/// repair records it as lost, like any other.
async fn check_unused(
    outcome: &mut ContentOutcome,
    id: &BlobId,
    holders: &[i64],
    stores: &[Dest],
    repair: Option<Repair<'_>>,
) -> Result<()> {
    for dest in stores.iter().filter(|dest| holders.contains(&dest.id)) {
        match look_for(repair, dest, id).await? {
            Found::InPlace => {
                outcome
                    .verified
                    .push((id.to_string(), dest.id, CopyState::Verified));
            }
            Found::Gone => outcome.unused_missing += 1,
            Found::Unknown(trouble) => outcome.trouble(dest, trouble),
        }
    }

    Ok(())
}

/// What a destination has of a blob that it is recorded to hold.
enum Found {
    InPlace,
    Gone,
    /// The destination could not be looked at: why, in words.
    Unknown(String),
}

/// Look for a recorded copy. With a repair, one that is gone stops counting at
/// once: before the next destination is looked at, and before anything is tried
/// about it.
async fn look_for(repair: Option<Repair<'_>>, dest: &Dest, id: &BlobId) -> Result<Found> {
    match dest.store.head(&ObjectKey::Blob(id.clone())).await {
        Ok(Some(_)) => Ok(Found::InPlace),
        Ok(None) => {
            if let Some(repair) = repair {
                repair
                    .catalog
                    .record_copy_states(&[(id.to_string(), dest.id, CopyState::Lost)])?;
            }
            Ok(Found::Gone)
        }
        Err(err) => Ok(Found::Unknown(format!(
            "cannot look for {id} at {}: {err:#}",
            dest.name
        ))),
    }
}

/// Put a blob at one destination and record the copy, before anything else is
/// waited for: a repair that is stopped after this has the copy on record.
/// `false` means that the destination did not take the blob, which is noted in
/// `outcome`.
///
/// `fresh` is the content as it was sealed again, when this is the first copy
/// of that blob: its key is recorded together with the copy.
async fn store_copy(
    outcome: &mut ContentOutcome,
    repair: Repair<'_>,
    dest: &Dest,
    id: &BlobId,
    blob: &[u8],
    fresh: Option<&SealedContent>,
) -> Result<bool> {
    if let Err(err) = store_blob(&dest.store, id, blob).await {
        outcome.trouble(dest, format!("cannot store {id} at {}: {err:#}", dest.name));
        return Ok(false);
    }
    match fresh {
        Some(sealed) => repair.catalog.record_sealed_copy(
            id.as_str(),
            &sealed.wrapped_key,
            &sealed.ephemeral_public_key,
            dest.id,
        )?,
        None => {
            repair
                .catalog
                .record_copy_states(&[(id.to_string(), dest.id, CopyState::Uploaded)])?;
        }
    }

    Ok(true)
}

fn store_at(stores: &[Dest], idx: usize) -> Result<&Dest> {
    stores
        .get(idx)
        .ok_or_else(|| anyhow!("store index {idx} out of range"))
}

/// Map each content id to the source paths of the latest completed snapshot.
///
/// A single content id can have several paths (deduplicated identical files), so
/// values are vectors: if one path was deleted, [`seal_from_source`] can still
/// regenerate the blob from a surviving duplicate. Only the latest *completed*
/// version is considered — that is the state a fresh `run` would reproduce.
fn latest_source_paths(catalog: &SqliteCatalog) -> Result<HashMap<String, Vec<PathBuf>>> {
    let mut map: HashMap<String, Vec<PathBuf>> = HashMap::new();
    if let Some(version) = catalog.latest_version()? {
        for entry in catalog.restore_entries(version)? {
            map.entry(entry.hash).or_default().push(entry.path);
        }
    }
    Ok(map)
}

/// Seal a content id again from one of its source files, under a fresh key.
/// Nothing is recorded: the caller stores the blob and then records the key
/// together with the copies it made.
///
/// Returns `Ok(None)` when there is no naming key, no source path, or none of
/// the candidate paths still reads back with matching content — i.e. the blob
/// is genuinely unrecoverable.
async fn seal_from_source(
    repair: Repair<'_>,
    id: &str,
    sources: &[PathBuf],
) -> Result<Option<SealedContent>> {
    let Repair {
        public_key,
        naming_key,
        ..
    } = repair;
    let Some(naming_key) = naming_key else {
        return Ok(None);
    };

    // Find a source file that still exists and whose content matches the id. A
    // path that is now a symlink, or leads through one, is not read: the scan does
    // not follow links.
    let mut bytes = None;
    for path in sources {
        if is_plain_source_file(path).await
            && let Ok(data) = tokio::fs::read(path).await
            && blake3_keyed_bytes(&data, naming_key) == id
        {
            bytes = Some(data);
            break;
        }
    }
    let Some(bytes) = bytes else {
        return Ok(None);
    };

    let seal_id = id.to_string();
    let sealed =
        tokio::task::spawn_blocking(move || seal_content(&bytes, &public_key, &seal_id)).await??;

    Ok(Some(sealed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{
            create::{CreateBackupRequest, create},
            run::{IgnoreRules, RunBackupRequest, run},
            testing::{Blobs, Stepper, TempRoot, stepping_runtime},
            wkey,
        },
        utils::crypto::{content_key_aad, decrypt, open_content},
    };
    use anyhow::anyhow;
    use bip39::{Language, Mnemonic};
    use std::{fs, sync::Arc};

    struct Fixture {
        _tmp: TempRoot,
        cfg: PathBuf,
        src: PathBuf,
        dests: Vec<PathBuf>,
        mnemonic: Mnemonic,
        naming_key: NamingKey,
    }

    /// Build a backup, write `files` into the source dir, and run it so every
    /// filesystem destination holds the blobs.
    ///
    /// `dest_count` filesystem destinations are created (`dest0`, `dest1`, …).
    /// When `with_s3` is set, an extra `s3://…` destination is also *configured*
    /// (to exercise the "skip unsupported backend" path) but is not returned in
    /// `Fixture::dests`, since there is no local store to inspect for it.
    async fn build(files: &[(&str, &[u8])], dest_count: usize, with_s3: bool) -> Result<Fixture> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let src = tmp.path().join("src");
        fs::create_dir_all(&cfg)?;
        fs::create_dir_all(&src)?;
        for (name, contents) in files {
            fs::write(src.join(name), contents)?;
        }

        let dests: Vec<PathBuf> = (0..dest_count)
            .map(|i| tmp.path().join(format!("dest{i}")))
            .collect();

        let mut configured: Vec<String> = dests
            .iter()
            .map(|d| d.to_string_lossy().into_owned())
            .collect();
        if with_s3 {
            configured.push("s3://example-bucket/prefix".to_string());
        }

        let created = create(CreateBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: configured,
        })?;
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &created.recovery_phrase)?;
        let naming_key: NamingKey =
            Arc::new(wkey::load_naming_key(&cfg, "t")?.ok_or_else(|| anyhow!("missing wkey"))?);

        run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            progress: None,
            naming_key: naming_key.clone(),
            lock: CatalogLock::try_acquire(&cfg, "t")?,
        })
        .await?;

        Ok(Fixture {
            _tmp: tmp,
            cfg,
            src,
            dests,
            mnemonic,
            naming_key,
        })
    }

    /// Convenience: one "hello world" file across `dest_count` filesystem
    /// destinations.
    async fn setup(dest_count: usize) -> Result<Fixture> {
        build(&[("a.txt", b"hello world")], dest_count, false).await
    }

    impl Fixture {
        /// The backup's lock, as a repair is given it.
        fn lock(&self) -> Result<CatalogLock> {
            CatalogLock::try_acquire(&self.cfg, "t")
        }

        fn store(&self, i: usize) -> Result<Blobs> {
            self.dests
                .get(i)
                .map(Blobs::new)
                .ok_or_else(|| anyhow!("no destination {i}"))
        }
    }

    /// Decrypt the stored blob for `id` from `store` using the catalog's current
    /// wrapped key and the recovery mnemonic.
    async fn decrypt_blob(
        catalog: &SqliteCatalog,
        store: &Blobs,
        mnemonic: &Mnemonic,
        id: &str,
    ) -> Result<Vec<u8>> {
        let (wrapped, eph) = catalog
            .wrapped_content_key(id)?
            .ok_or_else(|| anyhow!("no wrapped key"))?;
        let key_vec = decrypt(&wrapped, &eph, mnemonic, &content_key_aad(id))?;
        let key: [u8; 32] = key_vec
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("bad key length"))?;
        let blob = store.get(id).await?;
        Ok(open_content(&blob, id, &key)?.to_vec())
    }

    impl Fixture {
        fn catalog(&self) -> Result<SqliteCatalog> {
            SqliteCatalog::open(&self.cfg.join("t.db"))
        }

        /// What the catalog records for each copy of `id`, by destination in the
        /// order they were added: its state, and whether it has an upload and a
        /// verification time.
        fn copies(&self, id: &str) -> Result<Vec<(String, bool, bool)>> {
            let conn = rusqlite::Connection::open(self.cfg.join("t.db"))?;
            let copies = conn
                .prepare(
                    "SELECT BlobCopies.state,
                            BlobCopies.uploaded_at IS NOT NULL,
                            BlobCopies.verified_at IS NOT NULL
                     FROM BlobCopies
                     JOIN Files ON Files.file_id = BlobCopies.file_id
                     WHERE Files.hash = ?1
                     ORDER BY BlobCopies.dest_id",
                )?
                .query_map([id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(copies)
        }

        /// For each destination, whether the latest version is sealed there.
        fn sealed(&self) -> Result<Vec<bool>> {
            let catalog = self.catalog()?;
            let version = catalog
                .latest_version()?
                .ok_or_else(|| anyhow!("no version"))?;
            Ok(catalog
                .version_seals(version)?
                .into_iter()
                .map(|seal| seal.sealed_at.is_some())
                .collect())
        }
    }

    fn state(state: &str, uploaded: bool, verified: bool) -> (String, bool, bool) {
        (state.to_string(), uploaded, verified)
    }

    /// A check writes nothing to the catalog, so it works on one that cannot
    /// be written; a repair does not.
    #[tokio::test]
    async fn a_check_reads_a_catalog_that_cannot_be_written() -> Result<()> {
        let fx = build(&[("a.txt", b"hello")], 1, false).await?;
        let unwritable = crate::engine::testing::Unwritable::new(&fx.cfg)?;

        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!((report.content_ids, report.missing), (1, 0));

        // The same check is all a repair does here, and it has to write.
        assert!(verify(&fx.cfg, "t", Some(fx.lock()?), None).await.is_err());
        drop(unwritable);
        Ok(())
    }

    /// A repair records what it found and what it did; a check records nothing.
    #[tokio::test]
    async fn a_repair_updates_the_recorded_states() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let uploaded = vec![state("uploaded", true, false); 2];
        assert_eq!(fx.copies(&id)?, uploaded);
        assert_eq!(fx.sealed()?, vec![true, true]);

        // A check finds the lost blob and leaves the record as it is.
        fx.store(0)?.remove(&id).await?;
        assert_eq!(verify(&fx.cfg, "t", None, None).await?.missing, 1);
        assert_eq!(fx.copies(&id)?, uploaded);

        // A repair restores it: that copy was written now, the other one was
        // found in place.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;
        assert_eq!((report.missing, report.repaired_by_copy), (1, 1));
        assert_eq!(
            fx.copies(&id)?,
            vec![
                state("uploaded", true, false),
                state("verified", true, true)
            ]
        );
        assert_eq!(fx.sealed()?, vec![true, true]);

        // Nothing to repair: every copy is found in place.
        verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;
        assert_eq!(fx.copies(&id)?, vec![state("verified", true, true); 2]);

        Ok(())
    }

    /// A blob that is lost for good is no longer counted as stored, and the
    /// version that needs it is no longer sealed where it was lost. A run then
    /// stores it again if the file is back.
    #[tokio::test]
    async fn a_blob_lost_for_good_takes_the_seal_off_its_versions() -> Result<()> {
        let fx = build(&[("a.txt", b"hello world"), ("b.txt", b"kept")], 2, false).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let kept = blake3_keyed_bytes(b"kept", &fx.naming_key);

        // Gone from both destinations, and the source file with it.
        fx.store(0)?.remove(&id).await?;
        fx.store(1)?.remove(&id).await?;
        fs::remove_file(fx.src.join("a.txt"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;
        assert_eq!(report.unrecoverable, vec![id.clone()]);
        assert_eq!(fx.copies(&id)?, vec![state("pending", false, false); 2]);
        assert_eq!(fx.copies(&kept)?, vec![state("verified", true, true); 2]);
        assert_eq!(fx.sealed()?, vec![false, false]);

        // The file comes back with the same content: the next run stores it, and
        // the first version is restorable again.
        fs::write(fx.src.join("a.txt"), b"hello world")?;
        let first = fx
            .catalog()?
            .latest_version()?
            .ok_or_else(|| anyhow!("no version"))?;
        run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: fx.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            progress: None,
            naming_key: fx.naming_key.clone(),
            lock: fx.lock()?,
        })
        .await?;
        assert_eq!(fx.copies(&id)?, vec![state("uploaded", true, false); 2]);
        let seals = fx.catalog()?.version_seals(first)?;
        assert!(seals.iter().all(|seal| seal.sealed_at.is_some()));
        for i in 0..2 {
            assert_eq!(
                decrypt_blob(&fx.catalog()?, &fx.store(i)?, &fx.mnemonic, &id).await?,
                b"hello world"
            );
        }

        Ok(())
    }

    /// Makes a directory read-only. `false` means that it can be written to all
    /// the same (a privileged user): there is nothing to test then.
    fn deny_writes(dir: &Path) -> Result<bool> {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(dir, fs::Permissions::from_mode(0o555))?;
        let probe = dir.join("probe");
        let denied = fs::write(&probe, b"").is_err();
        if !denied {
            fs::remove_file(&probe)?;
        }
        Ok(denied)
    }

    fn allow_writes(dir: &Path) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
        Ok(())
    }

    /// The disk of a destination is away, and an empty directory that cannot be
    /// written to is where it was; the other destination lost the blob. A repair
    /// seals the blob again, under a new key, and can store it at the other
    /// destination only. When the disk is back, the blob on it is not what the
    /// catalog has a key for: it must not count as stored.
    #[tokio::test]
    async fn a_blob_under_an_earlier_key_does_not_count() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let dest = fx.dests.first().ok_or_else(|| anyhow!("no destination"))?;
        let away = dest.with_extension("away");
        fs::rename(dest, &away)?;
        fs::create_dir(dest)?;
        fx.store(1)?.remove(&id).await?;
        if !deny_writes(dest)? {
            return Ok(());
        }
        let old_key = fx.catalog()?.wrapped_content_key(&id)?;

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await;
        allow_writes(dest)?;
        assert_eq!(repaired?.troubles.len(), 1);
        // The key was replaced, and only the copy made under the new one counts.
        assert_ne!(fx.catalog()?.wrapped_content_key(&id)?, old_key);
        assert_eq!(
            fx.copies(&id)?,
            vec![
                state("pending", false, false),
                state("uploaded", true, false)
            ]
        );
        assert_eq!(fx.sealed()?, vec![false, true]);

        // The disk is back, with the blob under the old key.
        fs::remove_dir(dest)?;
        fs::rename(&away, dest)?;
        assert!(fx.store(0)?.exists(&id).await?);
        assert!(
            decrypt_blob(&fx.catalog()?, &fx.store(0)?, &fx.mnemonic, &id)
                .await
                .is_err()
        );
        assert_eq!(verify(&fx.cfg, "t", None, None).await?.missing, 1);
        assert_eq!(fx.sealed()?, vec![false, true]);

        // A repair stores it anew, from the copy under the current key.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;
        assert_eq!((report.missing, report.repaired_by_copy), (1, 1));
        assert_eq!(fx.sealed()?, vec![true, true]);
        assert_eq!(
            decrypt_blob(&fx.catalog()?, &fx.store(0)?, &fx.mnemonic, &id).await?,
            b"hello world"
        );

        Ok(())
    }

    /// A repair that can store the re-sealed blob nowhere keeps the key the
    /// catalog has: nothing was stored under a new one.
    #[tokio::test]
    async fn a_reseal_that_is_stored_nowhere_keeps_the_key() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let dest = fx.dests.first().ok_or_else(|| anyhow!("no destination"))?;
        let away = dest.with_extension("away");
        fs::rename(dest, &away)?;
        fs::create_dir(dest)?;
        if !deny_writes(dest)? {
            return Ok(());
        }
        let key = fx.catalog()?.wrapped_content_key(&id)?;

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await;
        allow_writes(dest)?;
        assert_eq!(repaired?.troubles.len(), 1);
        assert_eq!(fx.catalog()?.wrapped_content_key(&id)?, key);
        // The copy that is gone no longer counts.
        assert_eq!(fx.copies(&id)?, vec![state("pending", false, false)]);
        assert_eq!(fx.sealed()?, vec![false]);

        Ok(())
    }

    /// Makes a file or directory inaccessible. `false` means that it can be read
    /// all the same (a privileged user): there is nothing to test then.
    fn deny_access(path: &Path) -> Result<bool> {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(path, fs::Permissions::from_mode(0o000))?;
        Ok(if path.is_dir() {
            fs::read_dir(path).is_err()
        } else {
            fs::read(path).is_err()
        })
    }

    fn blob_path(fx: &Fixture, dest: usize, id: &str) -> Result<PathBuf> {
        Ok(fx
            .dests
            .get(dest)
            .ok_or_else(|| anyhow!("no destination {dest}"))?
            .join(id.get(0..2).ok_or_else(|| anyhow!("short id"))?)
            .join(id.get(2..4).ok_or_else(|| anyhow!("short id"))?)
            .join(id))
    }

    /// A recorded copy that cannot be read now is not lost: its record stays,
    /// the blob is not sealed again over it, and once it can be read it is the
    /// copy the other destination is repaired from. The source file is gone, so
    /// that copy is all there is.
    #[tokio::test]
    async fn a_copy_that_cannot_be_read_now_keeps_its_record() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fs::remove_file(fx.src.join("a.txt"))?;
        fx.store(1)?.remove(&id).await?;
        let only_copy = blob_path(&fx, 0, &id)?;
        if !deny_access(&only_copy)? {
            return Ok(());
        }
        let key = fx.catalog()?.wrapped_content_key(&id)?;

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await;
        allow_writes(&only_copy)?;
        let troubles = repaired?.troubles;
        assert!(
            matches!(troubles.as_slice(), [trouble] if trouble.contains("cannot read")),
            "{troubles:?}"
        );
        assert_eq!(fx.catalog()?.wrapped_content_key(&id)?, key);
        assert_eq!(
            fx.copies(&id)?,
            vec![
                state("uploaded", true, false),
                state("pending", false, false)
            ]
        );
        assert_eq!(fx.sealed()?, vec![true, false]);

        // Readable again: the other destination gets its copy from it.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;
        assert_eq!(
            (report.repaired_by_copy, report.unrecoverable.len()),
            (1, 0)
        );
        assert_eq!(fx.sealed()?, vec![true, true]);
        assert_eq!(
            decrypt_blob(&fx.catalog()?, &fx.store(1)?, &fx.mnemonic, &id).await?,
            b"hello world"
        );

        Ok(())
    }

    /// A destination that cannot be looked at says nothing about its copy: the
    /// record of it stays. What another destination is seen to have lost is
    /// recorded all the same, and the blob is not sealed again meanwhile.
    #[tokio::test]
    async fn a_destination_that_cannot_be_looked_at_is_left_as_recorded() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;
        let shard = blob_path(&fx, 1, &id)?
            .parent()
            .ok_or_else(|| anyhow!("no shard"))?
            .to_path_buf();
        if !deny_access(&shard)? {
            return Ok(());
        }
        let key = fx.catalog()?.wrapped_content_key(&id)?;

        let checked = verify(&fx.cfg, "t", None, None).await;
        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await;
        allow_writes(&shard)?;
        assert_eq!(checked?.troubles.len(), 1);
        let troubles = repaired?.troubles;
        assert!(
            matches!(troubles.as_slice(), [trouble] if trouble.contains("cannot look for")),
            "{troubles:?}"
        );
        assert_eq!(fx.catalog()?.wrapped_content_key(&id)?, key);
        assert_eq!(
            fx.copies(&id)?,
            vec![
                state("pending", false, false),
                state("uploaded", true, false)
            ]
        );
        assert_eq!(fx.sealed()?, vec![false, true]);
        assert!(!fx.store(0)?.exists(&id).await?);

        // Visible again: its copy repairs the other destination.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;
        assert_eq!(report.repaired_by_copy, 1);
        assert_eq!(fx.sealed()?, vec![true, true]);

        Ok(())
    }

    /// What a repair writes is on record as soon as it is written, not when the
    /// whole repair ends: a repair that is stopped after it leaves nothing to
    /// find again. Only the seals are left to the end, and a repair that did
    /// not get there leaves them to the next one.
    #[tokio::test]
    async fn a_repaired_copy_is_recorded_at_once() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;
        let catalog = fx.catalog()?;
        let stores = usable_stores(&catalog, None)?;
        let holders: Vec<i64> = stores.iter().map(|dest| dest.id).collect();

        // The check of this one content, as a repair runs it.
        let outcome = check_content(
            Content {
                id: &id,
                holders: &holders,
                owed: true,
                sources: &[],
            },
            &stores,
            Some(Repair {
                catalog: &catalog,
                public_key: catalog.public_key()?,
                naming_key: Some(&fx.naming_key),
            }),
        )
        .await;

        assert!(outcome.failure.is_none());
        assert_eq!(outcome.repaired_by_copy, 1);
        assert_eq!(
            fx.copies(&id)?,
            vec![
                state("uploaded", true, false),
                state("uploaded", true, false)
            ]
        );
        // The mark of the copy that was found in place, and the seal of the
        // destination that was repaired, are left to the end of the repair.
        assert_eq!(outcome.verified.len(), 1);
        assert_eq!(fx.sealed()?, vec![false, true]);

        // The repair after one that stopped here has nothing to store, and seals.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;
        assert_eq!((report.missing, report.repaired_by_copy), (0, 0));
        assert_eq!(fx.sealed()?, vec![true, true]);

        Ok(())
    }

    /// A recorded copy that is gone stops counting when a repair sees that,
    /// not when it is done with the blob: a repair that is stopped while it
    /// waits for the next destination has it on record. A check records nothing.
    #[tokio::test]
    async fn a_copy_that_is_gone_stops_counting_when_it_is_seen() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;
        let catalog = fx.catalog()?;
        let stores = usable_stores(&catalog, None)?;
        let first = stores.first().ok_or_else(|| anyhow!("no destination"))?;
        let uploaded = state("uploaded", true, false);
        let blob_id = BlobId::new(id.as_str())?;

        assert!(matches!(
            look_for(None, first, &blob_id).await?,
            Found::Gone
        ));
        assert_eq!(fx.copies(&id)?, vec![uploaded.clone(), uploaded.clone()]);

        let repair = Repair {
            catalog: &catalog,
            public_key: catalog.public_key()?,
            naming_key: Some(&fx.naming_key),
        };
        assert!(matches!(
            look_for(Some(repair), first, &blob_id).await?,
            Found::Gone
        ));
        assert_eq!(
            fx.copies(&id)?,
            vec![state("pending", false, false), uploaded]
        );
        assert_eq!(fx.sealed()?, vec![false, true]);

        Ok(())
    }

    /// A copy that cannot be read is reported and holds back nothing else: the
    /// other blobs, more of them than are checked at a time, are all repaired by
    /// the same repair.
    #[tokio::test]
    async fn a_copy_that_cannot_be_read_does_not_hold_back_the_other_blobs() -> Result<()> {
        let files: Vec<(String, Vec<u8>)> = (0..300)
            .map(|n| (format!("f{n}.txt"), format!("content {n}").into_bytes()))
            .collect();
        let borrowed: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(name, contents)| (name.as_str(), contents.as_slice()))
            .collect();
        let fx = build(&borrowed, 2, false).await?;
        // The second destination lost everything, and at the first one blob
        // cannot be read.
        let mut ids = Vec::new();
        for (_, contents) in &files {
            let id = blake3_keyed_bytes(contents, &fx.naming_key);
            fx.store(1)?.remove(&id).await?;
            ids.push(id);
        }
        let unreadable = blob_path(&fx, 0, ids.first().ok_or_else(|| anyhow!("no file"))?)?;
        if !deny_access(&unreadable)? {
            return Ok(());
        }

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await;
        allow_writes(&unreadable)?;
        let report = report?;
        assert_eq!(
            (
                report.missing,
                report.repaired_by_copy,
                report.troubles.len()
            ),
            (300, 299, 1)
        );
        for id in ids.iter().skip(1) {
            assert!(fx.store(1)?.exists(id).await?);
        }

        Ok(())
    }

    /// Each copy is on record before the next one is written: of a blob that
    /// goes to two destinations, the first copy counts while the second is
    /// still to be made. The first copy of a blob that was sealed again comes
    /// with its key.
    #[tokio::test]
    async fn each_copy_is_on_record_before_the_next_is_written() -> Result<()> {
        let fx = setup(3).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let blob = fx.store(0)?.get(&id).await?;
        let catalog = fx.catalog()?;
        let stores = usable_stores(&catalog, None)?;
        let repair = Repair {
            catalog: &catalog,
            public_key: catalog.public_key()?,
            naming_key: Some(&fx.naming_key),
        };
        let dest = |index: usize| stores.get(index).ok_or_else(|| anyhow!("no destination"));
        let lost =
            |index: usize| Ok::<_, anyhow::Error>((id.clone(), dest(index)?.id, CopyState::Lost));
        let (uploaded, pending) = (
            state("uploaded", true, false),
            state("pending", false, false),
        );

        // Gone at the second and the third destination, as a repair finds it.
        fx.store(1)?.remove(&id).await?;
        fx.store(2)?.remove(&id).await?;
        catalog.record_copy_states(&[lost(1)?, lost(2)?])?;

        let mut outcome = ContentOutcome::default();
        let blob_id = BlobId::new(id.as_str())?;
        assert!(store_copy(&mut outcome, repair, dest(1)?, &blob_id, &blob, None).await?);
        assert_eq!(
            fx.copies(&id)?,
            vec![uploaded.clone(), uploaded.clone(), pending.clone()]
        );
        assert!(!fx.store(2)?.exists(&id).await?);

        // Gone everywhere, and sealed again: the key comes with the first copy.
        let old_key = catalog.wrapped_content_key(&id)?;
        catalog.record_copy_states(&[lost(0)?, lost(1)?])?;
        let sources = [fx.src.join("a.txt")];
        let sealed = seal_from_source(repair, &id, &sources)
            .await?
            .ok_or_else(|| anyhow!("the source was not sealed"))?;
        assert_eq!(catalog.wrapped_content_key(&id)?, old_key);

        assert!(
            store_copy(
                &mut outcome,
                repair,
                dest(2)?,
                &blob_id,
                &sealed.blob,
                Some(&sealed)
            )
            .await?
        );
        assert_eq!(outcome.troubles, Vec::<String>::new());
        assert_ne!(catalog.wrapped_content_key(&id)?, old_key);
        assert_eq!(fx.copies(&id)?, vec![pending.clone(), pending, uploaded]);
        assert_eq!(
            decrypt_blob(&catalog, &fx.store(2)?, &fx.mnemonic, &id).await?,
            b"hello world"
        );

        Ok(())
    }

    /// A copy on record at a destination that a repair cannot look at (there is
    /// no backend for it) is not known to be gone: the blob is not sealed again
    /// over it, which would part that copy from its key.
    #[tokio::test]
    async fn a_copy_where_the_repair_cannot_look_keeps_its_key() -> Result<()> {
        let fx = build(&[("a.txt", b"hello world")], 1, true).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let catalog = fx.catalog()?;
        let bucket = catalog
            .destinations()?
            .into_iter()
            .find(|destination| destination.kind == crate::storage::DestinationKind::S3)
            .ok_or_else(|| anyhow!("no bucket"))?;
        catalog.record_copy_states(&[(id.clone(), bucket.id, CopyState::Uploaded)])?;
        fx.store(0)?.remove(&id).await?;
        let key = catalog.wrapped_content_key(&id)?;

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await;
        let troubles = repaired?.troubles;
        assert!(
            matches!(troubles.as_slice(), [trouble] if trouble.contains("cannot be read")),
            "{troubles:?}"
        );
        assert_eq!(catalog.wrapped_content_key(&id)?, key);
        assert!(!fx.store(0)?.exists(&id).await?);

        Ok(())
    }

    /// A repair that fails at one destination still records what it found and
    /// what it wrote at the others.
    #[tokio::test]
    async fn a_repair_that_fails_half_way_records_what_it_did() -> Result<()> {
        let fx = setup(3).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(1)?.remove(&id).await?;
        fx.store(2)?.remove(&id).await?;
        // The third destination cannot take the blob back.
        let shard = fx
            .dests
            .get(2)
            .ok_or_else(|| anyhow!("no destination 2"))?
            .join(id.get(0..2).ok_or_else(|| anyhow!("short id"))?)
            .join(id.get(2..4).ok_or_else(|| anyhow!("short id"))?);
        if !deny_writes(&shard)? {
            return Ok(());
        }

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await;
        allow_writes(&shard)?;
        assert_eq!(repaired?.troubles.len(), 1);
        assert_eq!(
            fx.copies(&id)?,
            vec![
                state("verified", true, true),
                state("uploaded", true, false),
                state("pending", false, false),
            ]
        );
        assert_eq!(fx.sealed()?, vec![true, true, false]);
        assert!(fx.store(1)?.exists(&id).await?);

        Ok(())
    }

    /// A directory where a blob should be is not the blob: that destination
    /// lacks it, and the others are repaired from one that holds it.
    #[tokio::test]
    async fn a_directory_in_place_of_a_blob_is_not_a_copy() -> Result<()> {
        let fx = setup(3).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        // In the first destination a directory is where the blob was; the third
        // lost it.
        let blob = fx
            .dests
            .first()
            .ok_or_else(|| anyhow!("no destination 0"))?
            .join(id.get(0..2).ok_or_else(|| anyhow!("short id"))?)
            .join(id.get(2..4).ok_or_else(|| anyhow!("short id"))?)
            .join(&id);
        fs::remove_file(&blob)?;
        fs::create_dir(&blob)?;
        fx.store(2)?.remove(&id).await?;

        // The directory is in the way of the first destination's own repair,
        // which is the trouble; the third destination got its copy from the second.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;
        assert_eq!((report.troubles.len(), report.repaired_by_copy), (1, 1));
        assert_eq!(
            fx.copies(&id)?,
            vec![
                state("pending", false, false),
                state("verified", true, true),
                state("uploaded", true, false),
            ]
        );
        assert_eq!(fx.sealed()?, vec![false, true, true]);
        assert_eq!(
            decrypt_blob(&fx.catalog()?, &fx.store(2)?, &fx.mnemonic, &id).await?,
            b"hello world"
        );

        // With the directory gone, the first destination is repaired as well.
        fs::remove_dir(&blob)?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;
        assert_eq!((report.missing, report.repaired_by_copy), (1, 1));
        assert_eq!(fx.sealed()?, vec![true, true, true]);

        Ok(())
    }

    /// A blob that is at a destination without a record of it is not counted as
    /// stored there: a destination that was removed and added again is supplied
    /// anew, from the one that kept its record.
    #[tokio::test]
    async fn a_blob_without_a_record_is_not_counted() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let targets: Vec<String> = fx
            .dests
            .iter()
            .map(|dest| dest.to_string_lossy().into_owned())
            .collect();
        let first = targets.first().cloned().ok_or_else(|| anyhow!("no dest"))?;
        fx.catalog()?.set_destinations(&[first])?;
        fx.catalog()?.set_destinations(&targets)?;

        // What is at the second destination now could be anything.
        fx.store(1)?
            .put(&id, b"not what the catalog has a key for")
            .await?;
        assert_eq!(fx.sealed()?, vec![true, false]);
        assert_eq!(verify(&fx.cfg, "t", None, None).await?.missing, 1);

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;
        assert_eq!((report.missing, report.repaired_by_copy), (1, 1));
        assert_eq!(fx.sealed()?, vec![true, true]);
        assert_eq!(
            decrypt_blob(&fx.catalog()?, &fx.store(1)?, &fx.mnemonic, &id).await?,
            b"hello world"
        );

        Ok(())
    }

    #[tokio::test]
    async fn verify_detects_missing_blob_without_repairing() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let store = fx.store(0)?;
        store.remove(&id).await?;

        let report = verify(&fx.cfg, "t", None, None).await?;

        assert_eq!(report.missing, 1);
        assert_eq!(report.repaired_by_copy, 0);
        assert_eq!(report.repaired_by_reseal, 0);
        assert_eq!(report.unrecoverable, Vec::<String>::new());
        // No repair requested -> still missing.
        assert!(!store.exists(&id).await?);

        Ok(())
    }

    // Other platforms' file systems refuse such a name.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn repair_reseals_from_a_source_whose_name_is_not_utf8() -> Result<()> {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

        let fx = setup(1).await?;
        let source = fx
            .src
            .join(OsStr::from_bytes(b"d\xFF"))
            .join(OsStr::from_bytes(b"caf\xE9.txt"));
        fs::create_dir_all(source.parent().ok_or_else(|| anyhow!("no parent"))?)?;
        fs::write(&source, b"only under an invalid name")?;
        run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: fx.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            progress: None,
            naming_key: fx.naming_key.clone(),
            lock: fx.lock()?,
        })
        .await?;

        let id = blake3_keyed_bytes(b"only under an invalid name", &fx.naming_key);
        let store = fx.store(0)?;
        store.remove(&id).await?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;

        assert_eq!(report.missing, 1);
        assert_eq!(report.repaired_by_reseal, 1);
        assert_eq!(report.unrecoverable, Vec::<String>::new());
        let catalog = SqliteCatalog::open(&fx.cfg.join("t.db"))?;
        assert_eq!(
            decrypt_blob(&catalog, &store, &fx.mnemonic, &id).await?,
            b"only under an invalid name"
        );

        Ok(())
    }

    /// A check only reads: it goes through while another command holds the lock.
    #[tokio::test]
    async fn a_check_does_not_need_the_lock() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;

        let _held = fx.lock()?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(report.missing, 1);
        assert!(!fx.store(0)?.exists(&id).await?);

        Ok(())
    }

    #[tokio::test]
    async fn a_repair_under_another_backups_lock_is_refused() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;

        let other = CatalogLock::try_acquire(&fx.cfg, "other")?;
        let Err(err) = verify(&fx.cfg, "t", Some(other), Some(fx.naming_key.clone())).await else {
            return Err(anyhow!("a repair ran under the lock of another backup"));
        };
        assert!(err.to_string().contains("not the lock of backup"), "{err}");
        assert!(!fx.store(0)?.exists(&id).await?);

        Ok(())
    }

    /// Content that is on record and that no version has (a run stored it and
    /// was stopped before it recorded its version) is owed to no destination:
    /// nothing is missing where one lacks it, and a repair neither copies it nor
    /// calls it lost for good. Its recorded copy is looked at all the same: once
    /// that is gone, a repair drops the record, and the run that finds the
    /// content again stores it instead of going by a copy that is not there.
    #[tokio::test]
    async fn a_copy_of_content_that_no_version_has_is_checked_and_not_owed() -> Result<()> {
        let fx = setup(2).await?;
        let contents = b"stored by a run that was stopped";
        let unused = blake3_keyed_bytes(contents, &fx.naming_key);
        let catalog = fx.catalog()?;
        let first = catalog
            .destinations()?
            .first()
            .map(|destination| destination.id)
            .ok_or_else(|| anyhow!("no destination"))?;
        let sealed = seal_content(contents, &catalog.public_key()?, &unused)?;
        fx.store(0)?.put(&unused, &sealed.blob).await?;
        catalog.record_sealed_copy(
            &unused,
            &sealed.wrapped_key,
            &sealed.ephemeral_public_key,
            first,
        )?;
        let repair = || verify(&fx.cfg, "t", fx.lock().ok(), Some(fx.naming_key.clone()));

        // In place: looked at, and wanted nowhere else.
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!((report.content_ids, report.missing), (2, 0));
        assert_eq!(report.unused_missing, 0);
        let report = repair().await?;
        assert_eq!((report.missing, report.unused_missing), (0, 0));
        assert_eq!(report.repaired_by_copy + report.repaired_by_reseal, 0);
        assert!(!fx.store(1)?.exists(&unused).await?);
        assert_eq!(fx.copies(&unused)?, vec![state("verified", true, true)]);

        // Gone: a check says so and leaves the record, a repair drops it.
        fx.store(0)?.remove(&unused).await?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!((report.missing, report.unused_missing), (0, 1));
        assert_eq!(fx.copies(&unused)?, vec![state("verified", true, true)]);
        let report = repair().await?;
        assert_eq!((report.missing, report.unused_missing), (0, 1));
        assert_eq!(report.unrecoverable, Vec::<String>::new());
        assert_eq!(report.troubles, Vec::<String>::new());
        assert_eq!(fx.copies(&unused)?, vec![state("pending", false, false)]);
        assert_eq!(fx.sealed()?, vec![true, true]);
        // Nothing is left to look at.
        let report = repair().await?;
        assert_eq!((report.content_ids, report.unused_missing), (1, 0));

        // The next run finds a file with that content and stores it.
        fs::write(fx.src.join("back.txt"), contents)?;
        let result = run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: fx.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            progress: None,
            naming_key: fx.naming_key.clone(),
            lock: fx.lock()?,
        })
        .await?;
        assert_eq!(result.stored_blobs, 1);
        assert_eq!(fx.sealed()?, vec![true, true]);
        for dest in 0..2 {
            let plain =
                decrypt_blob(&fx.catalog()?, &fx.store(dest)?, &fx.mnemonic, &unused).await?;
            assert_eq!(plain, contents);
        }

        Ok(())
    }

    /// The lock stays held for as long as the repair works.
    #[test]
    fn a_repair_keeps_the_lock_while_it_works() -> Result<()> {
        use crate::engine::lock::CatalogBusy;
        use std::time::Duration;

        stepping_runtime()?.block_on(async {
            let fx = setup(2).await?;
            let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
            fx.store(0)?.remove(&id).await?;
            let missing = blob_path(&fx, 0, &id)?;

            // The repair stands still at its first look at a destination.
            let stepper = Stepper::hold().await?;
            let (cfg, naming_key, lock) = (fx.cfg.clone(), fx.naming_key.clone(), fx.lock()?);
            let repair =
                tokio::spawn(async move { verify(&cfg, "t", Some(lock), Some(naming_key)).await });
            stepper.let_tasks_run().await;

            // It is in the middle of its work: nobody else gets the lock, and
            // nothing is repaired yet.
            assert!(!repair.is_finished());
            assert!(
                fx.lock()
                    .is_err_and(|err| err.downcast_ref::<CatalogBusy>().is_some())
            );
            assert!(!missing.exists());

            // With the thread back, the repair writes the copy and lets go.
            drop(stepper);
            let report = tokio::time::timeout(Duration::from_secs(30), repair).await???;
            assert_eq!(report.repaired_by_copy, 1);
            assert!(missing.is_file());
            fx.lock()?;

            Ok(())
        })
    }

    /// A repair that writes a blob to two destinations has the first copy on
    /// record while it is still writing the second: stopped there, it loses
    /// nothing of what it did.
    #[test]
    fn a_copy_is_on_record_while_the_next_one_is_written() -> Result<()> {
        use std::time::Duration;

        stepping_runtime()?.block_on(async {
            let fx = setup(3).await?;
            let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
            fx.store(1)?.remove(&id).await?;
            fx.store(2)?.remove(&id).await?;
            let last = blob_path(&fx, 2, &id)?;
            let (uploaded, pending) = (
                state("uploaded", true, false),
                state("pending", false, false),
            );

            let mut stepper = Stepper::hold().await?;
            let (cfg, naming_key, lock) = (fx.cfg.clone(), fx.naming_key.clone(), fx.lock()?);
            let repair =
                tokio::spawn(async move { verify(&cfg, "t", Some(lock), Some(naming_key)).await });

            // One blocking call of the repair at a time: first both copies are
            // found gone, then the second destination gets its copy.
            let mut both_gone = false;
            loop {
                stepper.step().await?;
                if repair.is_finished() {
                    return Err(anyhow!(
                        "the repair ended before its first copy was on record"
                    ));
                }
                let copies = fx.copies(&id)?;
                if copies.get(1) == Some(&pending) && copies.get(2) == Some(&pending) {
                    both_gone = true;
                } else if both_gone && copies.get(1) == Some(&uploaded) {
                    // On record, and the last destination is yet to get its blob.
                    assert_eq!(copies.get(2), Some(&pending));
                    assert!(!last.exists());
                    break;
                }
            }

            drop(stepper);
            let report = tokio::time::timeout(Duration::from_secs(30), repair).await???;
            assert_eq!((report.repaired_by_copy, report.troubles.len()), (2, 0));
            assert_eq!(fx.sealed()?, vec![true, true, true]);

            Ok(())
        })
    }

    /// A destination that a repair could not look at gets no new seal from it:
    /// its records were not confirmed. Here an earlier repair that was stopped
    /// left a copy on record there without the seal, and the blob has gone since.
    #[tokio::test]
    async fn a_destination_that_could_not_be_looked_at_gets_no_new_seal() -> Result<()> {
        let fx = setup(3).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let catalog = fx.catalog()?;
        let second = catalog
            .destinations()?
            .get(1)
            .ok_or_else(|| anyhow!("no destination"))?
            .id;
        // What the stopped repair left: the copy at the second destination on
        // record, the version not sealed there yet.
        catalog.record_copy_states(&[(id.clone(), second, CopyState::Lost)])?;
        catalog.record_copy_states(&[(id.clone(), second, CopyState::Uploaded)])?;
        assert_eq!(fx.sealed()?, vec![true, false, true]);
        // Since then that blob went, and its place cannot be looked at; the
        // third destination lost its blob too.
        fx.store(1)?.remove(&id).await?;
        fx.store(2)?.remove(&id).await?;
        let shard = blob_path(&fx, 1, &id)?
            .parent()
            .ok_or_else(|| anyhow!("no shard"))?
            .to_path_buf();
        if !deny_access(&shard)? {
            return Ok(());
        }

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await;
        allow_writes(&shard)?;
        let report = repaired?;
        assert_eq!((report.repaired_by_copy, report.troubles.len()), (1, 1));
        // The third destination is repaired and sealed again; the second is not
        // sealed on the strength of a record nobody could check.
        assert_eq!(fx.sealed()?, vec![true, false, true]);

        // The repair that can look finds the blob gone, stores it, and seals.
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;
        assert_eq!((report.repaired_by_copy, report.troubles.len()), (1, 0));
        assert_eq!(fx.sealed()?, vec![true, true, true]);

        Ok(())
    }

    /// A file where a destination's shard directory should be: the blob cannot
    /// be below it, so the copy is gone, not unknown. It is sealed again for the
    /// destination that can take it, and the one that cannot is reported.
    #[tokio::test]
    async fn a_file_in_place_of_a_shard_directory_means_the_blob_is_gone() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let shard = blob_path(&fx, 0, &id)?
            .parent()
            .ok_or_else(|| anyhow!("no shard"))?
            .to_path_buf();
        fs::remove_dir_all(&shard)?;
        fs::write(&shard, b"not a directory")?;
        fx.store(1)?.remove(&id).await?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;
        assert_eq!(
            (
                report.missing,
                report.repaired_by_reseal,
                report.troubles.len()
            ),
            (2, 1, 1)
        );
        assert_eq!(
            fx.copies(&id)?,
            vec![
                state("pending", false, false),
                state("uploaded", true, false)
            ]
        );
        assert_eq!(fx.sealed()?, vec![false, true]);
        assert_eq!(
            decrypt_blob(&fx.catalog()?, &fx.store(1)?, &fx.mnemonic, &id).await?,
            b"hello world"
        );

        Ok(())
    }

    #[tokio::test]
    async fn repair_copies_from_healthy_destination() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        let broken = fx.store(0)?;
        let healthy = fx.store(1)?;
        broken.remove(&id).await?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;

        assert_eq!(report.missing, 1);
        assert_eq!(report.repaired_by_copy, 1);
        assert_eq!(report.repaired_by_reseal, 0);
        assert_eq!(report.unrecoverable, Vec::<String>::new());

        // Copied back, and both copies are byte-identical (same key preserved).
        assert!(broken.exists(&id).await?);
        assert_eq!(broken.get(&id).await?, healthy.get(&id).await?);

        // Still decrypts with the original (unchanged) catalog key.
        let catalog = SqliteCatalog::open(&fx.cfg.join("t.db"))?;
        let plaintext = decrypt_blob(&catalog, &broken, &fx.mnemonic, &id).await?;
        assert_eq!(plaintext, b"hello world");

        Ok(())
    }

    #[tokio::test]
    async fn repair_reseals_when_gone_everywhere() -> Result<()> {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        for dest in &fx.dests {
            Blobs::new(dest).remove(&id).await?;
        }

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;

        assert_eq!(report.repaired_by_copy, 0);
        assert_eq!(report.repaired_by_reseal, 1);
        assert_eq!(report.unrecoverable, Vec::<String>::new());

        // Re-sealed into every destination; the new (updated) key decrypts it.
        let catalog = SqliteCatalog::open(&fx.cfg.join("t.db"))?;
        for dest in &fx.dests {
            let store = Blobs::new(dest);
            assert!(store.exists(&id).await?);
            let plaintext = decrypt_blob(&catalog, &store, &fx.mnemonic, &id).await?;
            assert_eq!(plaintext, b"hello world");
        }

        Ok(())
    }

    #[tokio::test]
    async fn unrecoverable_when_source_and_all_copies_gone() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;
        fs::remove_file(fx.src.join("a.txt"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;

        assert_eq!(report.repaired_by_copy, 0);
        assert_eq!(report.repaired_by_reseal, 0);
        assert_eq!(report.unrecoverable, vec![id]);

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reseal_does_not_read_a_source_through_a_symlink() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;

        // The only source with that content is now a symlink to a file with the
        // same bytes outside the backed-up directory.
        let outside = fx.cfg.join("outside.txt");
        fs::write(&outside, b"hello world")?;
        fs::remove_file(fx.src.join("a.txt"))?;
        std::os::unix::fs::symlink(&outside, fx.src.join("a.txt"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;

        assert_eq!(report.repaired_by_reseal, 0);
        assert_eq!(report.unrecoverable, vec![id]);

        Ok(())
    }

    #[tokio::test]
    async fn verify_passes_when_all_blobs_present() -> Result<()> {
        let fx = setup(2).await?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(report.missing, 0);
        assert_eq!(report.content_ids, 1);
        assert_eq!(report.destinations, 2);
        Ok(())
    }

    /// Re-sealing must replace the catalog's wrapped key (it cannot reuse the old
    /// one — the host never had the plaintext content key). Guards against a
    /// regression where the blob is rewritten but the key is left stale.
    #[tokio::test]
    async fn reseal_replaces_the_catalog_key() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);

        let catalog = SqliteCatalog::open(&fx.cfg.join("t.db"))?;
        let before = catalog
            .wrapped_content_key(&id)?
            .ok_or_else(|| anyhow!("no key before"))?;

        fx.store(0)?.remove(&id).await?;
        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;
        assert_eq!(report.repaired_by_reseal, 1);

        let after = catalog
            .wrapped_content_key(&id)?
            .ok_or_else(|| anyhow!("no key after"))?;
        assert_ne!(before, after, "reseal should rewrap with a fresh key");

        // And it still decrypts to the original bytes under the new key.
        let plaintext = decrypt_blob(&catalog, &fx.store(0)?, &fx.mnemonic, &id).await?;
        assert_eq!(plaintext, b"hello world");
        Ok(())
    }

    /// Deduplicated content has several source paths; losing one must not make the
    /// blob unrecoverable as long as a duplicate source survives.
    #[tokio::test]
    async fn reseal_uses_a_surviving_duplicate_source() -> Result<()> {
        let fx = build(&[("dup1.txt", b"same"), ("dup2.txt", b"same")], 1, false).await?;
        let id = blake3_keyed_bytes(b"same", &fx.naming_key);

        // One blob for both files; remove it and delete only the first source.
        fx.store(0)?.remove(&id).await?;
        fs::remove_file(fx.src.join("dup1.txt"))?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;
        assert_eq!(report.content_ids, 1);
        assert_eq!(report.repaired_by_reseal, 1);
        assert_eq!(report.unrecoverable, Vec::<String>::new());
        assert!(fx.store(0)?.exists(&id).await?);
        Ok(())
    }

    /// Verify must flag only the blobs that are actually gone, not every blob.
    #[tokio::test]
    async fn verify_reports_only_the_missing_blob() -> Result<()> {
        let fx = build(&[("a.txt", b"alpha"), ("b.txt", b"beta")], 1, false).await?;
        let gone = blake3_keyed_bytes(b"alpha", &fx.naming_key);
        fx.store(0)?.remove(&gone).await?;

        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(report.content_ids, 2);
        assert_eq!(report.missing, 1);
        Ok(())
    }

    /// `s3://` destinations are not wired yet; verify must skip them rather than
    /// fail, and count only the filesystem destinations it can actually check.
    #[tokio::test]
    async fn s3_destinations_are_skipped() -> Result<()> {
        let fx = build(&[("a.txt", b"hello world")], 1, true).await?;
        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(
            report.destinations, 1,
            "only the filesystem dest is checked"
        );
        assert_eq!(report.missing, 0);
        Ok(())
    }

    /// Without a naming key, re-seal cannot verify a source against its content id,
    /// so a blob missing everywhere is reported unrecoverable rather than risk
    /// writing unverified bytes. (The CLI only omits the key for `verify` without
    /// `--repair`; this guards the engine contract directly.)
    #[tokio::test]
    async fn repair_without_naming_key_cannot_reseal() -> Result<()> {
        let fx = setup(1).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.naming_key);
        fx.store(0)?.remove(&id).await?;

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), None).await?;
        assert_eq!(report.repaired_by_reseal, 0);
        assert_eq!(report.unrecoverable, vec![id]);
        Ok(())
    }

    /// Build a backup with `count` distinct files (`f0.txt`…), one blob each.
    async fn build_many(count: usize, dest_count: usize) -> Result<(Fixture, Vec<String>)> {
        let owned: Vec<(String, Vec<u8>)> = (0..count)
            .map(|i| (format!("f{i}.txt"), format!("content-{i}").into_bytes()))
            .collect();
        let files: Vec<(&str, &[u8])> = owned
            .iter()
            .map(|(n, c)| (n.as_str(), c.as_slice()))
            .collect();
        let fx = build(&files, dest_count, false).await?;
        let ids = owned
            .iter()
            .map(|(_, c)| blake3_keyed_bytes(c, &fx.naming_key))
            .collect();
        Ok((fx, ids))
    }

    /// The concurrent fan-out must count every missing blob exactly once across
    /// many content ids (guards the per-id outcome fold).
    #[tokio::test]
    async fn verify_aggregates_missing_across_many_contents() -> Result<()> {
        let (fx, ids) = build_many(12, 1).await?;
        let store = fx.store(0)?;

        let mut removed = 0;
        for (i, id) in ids.iter().enumerate() {
            if i % 3 == 0 {
                store.remove(id).await?;
                removed += 1;
            }
        }

        let report = verify(&fx.cfg, "t", None, None).await?;
        assert_eq!(report.content_ids, 12);
        assert_eq!(report.missing, removed);
        Ok(())
    }

    /// All blobs and all sources gone: every id is unrecoverable, collected from
    /// the out-of-order fan-out and returned sorted (deterministic output).
    #[tokio::test]
    async fn repair_collects_all_unrecoverable_sorted() -> Result<()> {
        let (fx, mut ids) = build_many(8, 1).await?;
        let store = fx.store(0)?;

        for id in &ids {
            store.remove(id).await?;
        }
        for entry in fs::read_dir(&fx.src)? {
            fs::remove_file(entry?.path())?;
        }

        let report = verify(&fx.cfg, "t", Some(fx.lock()?), Some(fx.naming_key.clone())).await?;
        assert_eq!(report.repaired_by_reseal, 0);

        ids.sort();
        assert_eq!(report.unrecoverable, ids);
        Ok(())
    }
}
