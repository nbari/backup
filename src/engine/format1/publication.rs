use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context as _, Result, ensure};

use super::{
    Destination,
    admission::{WriterBlocked, WriterHeads},
    stage::{self, Staged},
};
use crate::{
    db::sqlite::{
        Destination as Configured, SqliteCatalog,
        format1::{
            Format1Writer,
            publications::{HeadIntent, RecordedHead, Reserved},
        },
        images::{Metadata, PublicationRequest},
    },
    engine::lock::CatalogLock,
    format1::{
        head::{self, Authority, HeadDraft, Operation, Publication},
        marker::Marker,
        object_name::HeadName,
        text::WriterCredential,
        tree::Generation,
    },
    storage::{
        AlreadyThere, BlobCopy, BlobStore as _, Namespace, ObjectKey, Store, check_object,
        not_mounted,
        spool::{Scratch, Spooled},
    },
    utils::hash::BlobDigest,
};

const COLLISION_ATTEMPTS: usize = 4;

/// Outcome at one configured destination.
#[derive(Debug)]
pub enum PublicationStatus {
    Acknowledged { generation: Generation, bytes: u64 },
    Away,
    Pending(String),
    Refused(String),
}

/// Publication results and observations made while admitting or retrying destinations.
#[derive(Debug, Default)]
pub struct PublicationReport {
    pub destinations: Vec<(i64, PublicationStatus)>,
    pub notices: Vec<(i64, String)>,
}

/// Inputs to an isolated format 1 publication.
pub struct Publish<'a> {
    pub catalog: &'a SqliteCatalog,
    pub lock: Arc<CatalogLock>,
    pub images: PathBuf,
    pub metadata: &'a Metadata<'a>,
    pub now: i64,
    pub compact: bool,
}

impl Publish<'_> {
    /// Create a marker at a configured, unused destination, or confirm its exact bytes.
    ///
    /// # Errors
    /// Refuses a different marker, an invalid writer, or an uncertain destination.
    pub async fn provision(&self, id: i64) -> Result<()> {
        let configured = self
            .catalog
            .destinations()?
            .into_iter()
            .find(|dest| dest.id == id)
            .context("Destination is not configured")?;
        let writer = self.catalog.format1_writer(&self.lock)?;
        let credential = writer.credential()?;
        let floor = writer.destination_floor(id)?;
        ensure!(
            floor.generation == 0,
            "Destination already has a publication floor"
        );
        let marker = Marker::new(floor.id, credential.certificate().identity().clone());
        let store = self.store(&configured, credential)?.pinned().await?;
        store.prove_create_only().await?;
        let blob = Spooled::of(marker.encode().to_vec());
        Box::pin(store.create_spooled(&ObjectKey::Format1Marker, &blob)).await
    }

    /// Resume any pending destination heads, then publish a shared generation
    /// to the destinations that can prepare a new attempt.
    ///
    /// # Errors
    /// Returns errors in the shared catalog or lock. Destination refusals,
    /// unanswered writes and what could not be prepared appear in the report,
    /// for each destination: a caller has to look at all of them.
    pub async fn run(&self) -> Result<PublicationReport> {
        let writer = self.catalog.format1_writer(&self.lock)?;
        let credential = writer.credential()?;
        let base = self
            .catalog
            .db_path()
            .parent()
            .context("Catalog has no directory")?;
        let stages = stage::directory(self.catalog.db_path())?;
        if let Err(error) = sweep(&stages, &writer) {
            tracing::warn!(%error, "Cannot sweep private publication staging");
        }
        let work = tempfile::Builder::new()
            .prefix(super::super::scratch::SCRATCH_PREFIX)
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(base)?;
        let scratch = Scratch::new(work.path());
        let mut report = PublicationReport::default();
        let admitted = Box::pin(self.admit_destinations(&writer, credential, &mut report)).await?;
        let mut outlets = Vec::new();
        for (mut outlet, retention) in admitted {
            let id = outlet.id;
            match Box::pin(for_writes(outlet.store, retention)).await {
                Ok(store) => outlet.store = store,
                Err(error) => {
                    report
                        .destinations
                        .push((id, PublicationStatus::Refused(error.to_string())));
                    continue;
                }
            }
            match Box::pin(settle_previous(
                &stages,
                &scratch,
                &writer,
                &mut outlet,
                &mut report.notices,
            ))
            .await
            {
                Ok(None) => outlets.push(outlet),
                Ok(Some(status)) => report.destinations.push((id, status)),
                Err(error) => report
                    .destinations
                    .push((id, PublicationStatus::Pending(error.to_string()))),
            }
        }
        for _ in 0..COLLISION_ATTEMPTS {
            if outlets.is_empty() {
                break;
            }
            if let Err(error) = sweep(&stages, &writer).and_then(|()| stage::prepare(&stages)) {
                for outlet in outlets.drain(..) {
                    report.destinations.push((
                        outlet.id,
                        PublicationStatus::Refused(format!(
                            "Cannot prepare private publication staging ({error})"
                        )),
                    ));
                }
                break;
            }
            outlets = Box::pin(self.new_generation(
                &stages,
                &scratch,
                &writer,
                credential,
                outlets,
                &mut report,
            ))
            .await?;
        }
        for outlet in outlets {
            report.destinations.push((
                outlet.id,
                PublicationStatus::Refused(format!(
                    "Stopped after {COLLISION_ATTEMPTS} publication attempts at {}",
                    outlet.label
                )),
            ));
        }
        if let Err(error) = sweep(&stages, &writer) {
            tracing::warn!(%error, "Cannot sweep private publication staging");
        }
        report.destinations.sort_by_key(|(id, _)| *id);
        Ok(report)
    }

    async fn admit_destinations(
        &self,
        writer: &Format1Writer<'_>,
        credential: &WriterCredential,
        report: &mut PublicationReport,
    ) -> Result<Vec<(Outlet, Option<crate::storage::retention::Retention>)>> {
        let mut admitted = Vec::new();
        let mut blocked = None;
        for configured in self.catalog.destinations()? {
            let id = configured.id;
            let outlet =
                Box::pin(self.admit(&configured, writer, credential, &mut report.notices)).await;
            match outlet {
                Ok(outlet) => admitted.push((outlet, configured.retention)),
                Err(err) if err.is::<WriterBlocked>() => {
                    let proof = err.downcast::<WriterBlocked>()?;
                    if blocked
                        .as_ref()
                        .is_none_or(|(_, prior): &(i64, WriterBlocked)| proof.0 > prior.0)
                    {
                        blocked = Some((id, proof));
                    }
                }
                Err(err)
                    if configured.kind == crate::storage::DestinationKind::Detached
                        || not_mounted(&err) =>
                {
                    report.destinations.push((id, PublicationStatus::Away));
                }
                Err(err) => report
                    .destinations
                    .push((id, PublicationStatus::Refused(err.to_string()))),
            }
        }
        if let Some((id, blocked)) = blocked {
            writer.block_publication(id, blocked.0)?;
            return Err(blocked.into());
        }
        Ok(admitted)
    }

    fn store(&self, configured: &Configured, credential: &WriterCredential) -> Result<Store> {
        let namespace = Namespace::format1(credential.backup());
        let store = Store::open(configured.kind, &configured.target, &namespace)?
            .context("Destination is detached")?
            .holding(self.lock.clone());
        Ok(store)
    }

    async fn admit(
        &self,
        configured: &Configured,
        writer: &Format1Writer<'_>,
        credential: &WriterCredential,
        notices: &mut Vec<(i64, String)>,
    ) -> Result<Outlet> {
        let id = configured.id;
        let floor = writer.destination_floor(id)?;
        let label = crate::storage::label(configured.kind, id, &configured.target);
        let destination = Destination::from_store(
            self.store(configured, credential)?,
            credential.backup(),
            label.clone(),
        )
        .await?;
        ensure!(
            *destination.marker().destination() == floor.id,
            "Destination marker changed at {label}"
        );
        let authority = Authority::Writer(credential);
        let mut older = WriterHeads::default();
        let remote = destination
            .scan_newest(authority, Operation::Strict, Some(&mut older))
            .await;
        notices.extend(older.notices.into_iter().map(|notice| (id, notice)));
        // What was proven counts, also when the scan could not end.
        if let Some(seen) = older.seen {
            writer.note_seen_generation(seen)?;
        }
        let remote = remote?;
        for (name, hash) in older.heads {
            if name.generation >= credential.certificate().first_generation()
                || !writer.knows_head(id, name.generation, hash)?
            {
                notices.push((
                    id,
                    format!(
                        "Foreign head at {}",
                        destination.location(&name.to_string())
                    ),
                ));
            }
        }
        let at = if let Some(head) = remote {
            let selected = head.selected(destination.marker())?;
            let binding = selected.admitted().binding();
            let hash = blake3::hash(head.bytes());
            if binding.generation.get() == floor.generation {
                ensure!(
                    floor.head == Some(hash),
                    "Destination head differs from its recorded floor at {label}"
                );
            } else {
                ensure!(
                    binding.generation.get() > floor.generation
                        && writer.knows_head(id, binding.generation, hash)?,
                    "Destination {label} is behind its floor or has a head this catalog did not publish"
                );
            }
            Some((binding.generation, hash))
        } else if floor.generation == 0 {
            None
        } else {
            let generation = Generation::new(floor.generation)?;
            let name = writer.floor_name(generation)?;
            ensure!(
                name.directory.term < credential.term(),
                "Destination {label} has lost its recorded head"
            );
            let hash = floor.head.context("Destination floor has no hash")?;
            destination.floor_matches(name, hash, authority).await?;
            Some((generation, hash))
        };
        Ok(Outlet {
            id,
            store: destination.store,
            marker: destination.marker,
            at,
            label,
        })
    }

    async fn new_generation(
        &self,
        base: &Path,
        scratch: &Scratch,
        writer: &Format1Writer<'_>,
        credential: &WriterCredential,
        outlets: Vec<Outlet>,
        report: &mut PublicationReport,
    ) -> Result<Vec<Outlet>> {
        let reserved = writer.reserve_publication(self.now)?;
        #[cfg(test)]
        stopped("reservation");
        let epoch = writer.epoch()?;
        let mut prepared = Vec::with_capacity(outlets.len());
        let mut commitment = None;
        let mut compact = self.compact;
        for outlet in outlets {
            let previous = match writer.recorded_head(outlet.id, "acknowledged", None) {
                Ok(previous) => previous,
                Err(error) => {
                    report
                        .destinations
                        .push((outlet.id, PublicationStatus::Refused(error.to_string())));
                    continue;
                }
            }
            .filter(|head| head.epoch == epoch && outlet.at == Some((head.generation, head.hash)))
            .and_then(|head| stage::baseline(base, &head, &outlet.marker, credential, scratch));
            let request = PublicationRequest {
                marker: &outlet.marker,
                writer: credential,
                generation: reserved.generation,
                epoch,
                previous: previous.as_ref(),
                now: self.now,
                compact,
            };
            match self.prepare(base, &request, &reserved, commitment) {
                Ok((stage, images)) => {
                    commitment = Some(images);
                    compact = false;
                    prepared.push((outlet, stage));
                }
                Err(error) => report.destinations.push((
                    outlet.id,
                    PublicationStatus::Refused(format!(
                        "Cannot stage publication at {} ({error})",
                        outlet.label
                    )),
                )),
            }
        }
        if prepared.is_empty() {
            return Ok(Vec::new());
        }
        #[cfg(test)]
        stopped("staging");
        record(
            writer,
            &reserved,
            commitment.context("No prepared publication")?,
            &prepared,
        )?;
        let outlets: Vec<_> = prepared
            .into_iter()
            .map(|(outlet, stage)| {
                stage.keep();
                outlet
            })
            .collect();
        #[cfg(test)]
        stopped("intents");
        Ok(Box::pin(deliver_prepared(base, scratch, writer, outlets, report)).await)
    }

    /// Seal and stage what one destination gets, and say which images it has:
    /// the same as the others (`images`) in one publication.
    fn prepare(
        &self,
        base: &Path,
        request: &PublicationRequest<'_>,
        reserved: &Reserved,
        images: Option<blake3::Hash>,
    ) -> Result<(Staged, blake3::Hash)> {
        let (_, publication) = self.catalog.build_image_publication(
            &self.lock,
            &self.images,
            self.metadata,
            request,
        )?;
        let maps = publication.maps();
        let commitment = request.writer.browse_credential(request.epoch)?.commit(
            reserved.generation,
            &maps.names().digest(),
            &maps.content().digest(),
        )?;
        ensure!(
            images.is_none_or(|images| images == commitment),
            "Destinations prepared different images for one publication"
        );
        let head = publication_head(
            request.writer,
            request.marker,
            &publication,
            reserved,
            commitment,
        )?;
        Ok((Staged::new(base, publication, head)?, commitment))
    }
}

async fn deliver_prepared(
    base: &Path,
    scratch: &Scratch,
    writer: &Format1Writer<'_>,
    outlets: Vec<Outlet>,
    report: &mut PublicationReport,
) -> Vec<Outlet> {
    let mut retry = Vec::new();
    for outlet in outlets {
        match Box::pin(deliver_new(base, scratch, writer, &outlet)).await {
            Ok(Delivery::Status(status)) => report.destinations.push((outlet.id, status)),
            Ok(Delivery::Retry(reason)) => {
                report
                    .notices
                    .push((outlet.id, format!("{} {reason}", outlet.label)));
                retry.push(outlet);
            }
            Err(error) => report
                .destinations
                .push((outlet.id, PublicationStatus::Pending(error.to_string()))),
        }
    }
    retry
}

fn publication_head(
    credential: &WriterCredential,
    marker: &Marker,
    publication: &crate::db::sqlite::images::CheckedPublication,
    reserved: &Reserved,
    commitment: blake3::Hash,
) -> Result<head::SealedHead> {
    let head = HeadDraft::new(
        credential,
        marker,
        publication.manifest(),
        Publication {
            version: reserved.version,
            commitment,
            parent: reserved.parent,
        },
    )?
    .sign()?;
    head::inspect(
        head.as_bytes(),
        &head.name().to_string(),
        marker,
        Authority::Writer(credential),
        Operation::Strict,
    )
    .admission?
    .require_clean()?
    .check_parent(reserved.parent)?;
    Ok(head)
}

struct Outlet {
    id: i64,
    label: String,
    store: Store,
    marker: Marker,
    at: Option<(Generation, blake3::Hash)>,
}

async fn for_writes(
    store: Store,
    retention: Option<crate::storage::retention::Retention>,
) -> Result<Store> {
    store.prove_create_only().await?;
    store.admitted_for_writes(None);
    store.with_write_settings(retention).await
}

fn record(
    writer: &Format1Writer<'_>,
    reserved: &Reserved,
    commitment: blake3::Hash,
    prepared: &[(Outlet, Staged)],
) -> Result<()> {
    let intents = prepared
        .iter()
        .map(|(outlet, stage)| {
            Ok(HeadIntent {
                dest: outlet.id,
                generation: reserved.generation,
                head: stage.head.as_bytes(),
                manifest: stage.manifest,
                baseline_hash: stage.baseline,
                stage: stage.name()?,
                pieces: &stage.pieces,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    writer.record_head_intents(reserved, commitment, &intents)
}

fn sweep(base: &Path, writer: &Format1Writer<'_>) -> Result<()> {
    stage::sweep(base, &writer.publication_stages()?)
}

enum Delivery {
    Status(PublicationStatus),
    Retry(String),
}

#[derive(Debug)]
struct StageUnavailable;

impl std::error::Error for StageUnavailable {}

impl std::fmt::Display for StageUnavailable {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("Cannot load private publication staging")
    }
}

async fn settle_previous(
    base: &Path,
    scratch: &Scratch,
    writer: &Format1Writer<'_>,
    outlet: &mut Outlet,
    notices: &mut Vec<(i64, String)>,
) -> Result<Option<PublicationStatus>> {
    let id = outlet.id;
    if let Some((generation, hash)) = outlet.at
        && let Some(late) = writer.recorded_head(id, "cancelled", Some(generation))?
        && late.sent
        && late.hash == hash
    {
        confirm_present(outlet, &late).await?;
        writer.acknowledge_head(id, &late)?;
    }
    let Some(ready) = writer.recorded_head(id, "pending", None)? else {
        return Ok(None);
    };
    match pending_copy(outlet, &ready).await? {
        BlobCopy::Blob(()) => {
            confirm_present(outlet, &ready).await?;
            acknowledge(
                base,
                writer,
                id,
                &ready,
                &writer.staged_pieces(id, ready.generation)?,
            )?;
            outlet.at = Some((ready.generation, ready.hash));
        }
        BlobCopy::Unread(error) => return Err(error),
        BlobCopy::Damaged => {
            writer.cancel_head(id, ready.generation, true)?;
            notices.push((
                id,
                format!(
                    "Occupied publication name at {} {}",
                    outlet.label,
                    head_key(&ready)
                ),
            ));
        }
        BlobCopy::Gone
            if ready.term != writer.credential()?.term() || ready.epoch != writer.epoch()? =>
        {
            writer.cancel_head(id, ready.generation, false)?;
        }
        BlobCopy::Gone => match Box::pin(deliver(base, scratch, writer, outlet, &ready)).await? {
            Delivery::Status(PublicationStatus::Acknowledged { .. }) => {
                outlet.at = Some((ready.generation, ready.hash));
            }
            Delivery::Status(status) => return Ok(Some(status)),
            Delivery::Retry(reason) => notices.push((id, format!("{} {reason}", outlet.label))),
        },
    }
    Ok(None)
}

async fn pending_copy(outlet: &Outlet, ready: &RecordedHead) -> Result<BlobCopy<()>> {
    if outlet.at == Some((ready.generation, ready.hash)) {
        return Ok(BlobCopy::Blob(()));
    }
    check_object(&outlet.store, &head_key(ready), head_digest(ready)).await
}

fn head_key(ready: &RecordedHead) -> ObjectKey {
    ObjectKey::Format1Head(HeadName::new(ready.term, &ready.salt, ready.generation).into())
}

fn head_digest(ready: &RecordedHead) -> BlobDigest {
    BlobDigest {
        len: head::HEAD_LEN as u64,
        hash: *ready.hash.as_bytes(),
    }
}

async fn confirm_present(outlet: &Outlet, ready: &RecordedHead) -> Result<()> {
    if outlet.store.complete_read_confirms_durable() {
        return Ok(());
    }
    let key = head_key(ready);
    let bytes = if let Some(bytes) = &ready.head {
        bytes.clone()
    } else {
        outlet.store.get_whole(&key, head::HEAD_LEN as u64).await?
    };
    let blob = Spooled::of(bytes);
    ensure!(
        blob.digest() == head_digest(ready),
        "{key} changed during confirmation"
    );
    outlet.store.create_spooled(&key, &blob).await
}

fn acknowledge(
    base: &Path,
    writer: &Format1Writer<'_>,
    id: i64,
    ready: &RecordedHead,
    pieces: &[BlobDigest],
) -> Result<()> {
    writer.acknowledge_head(id, ready)?;
    if let Some(name) = &ready.stage
        && let Ok(dir) = stage::path(base, name)
    {
        for &piece in pieces {
            let _ = fs::remove_file(stage::piece_path(&dir, piece));
        }
    }
    #[cfg(test)]
    stopped("acknowledgement");
    Ok(())
}

async fn deliver_new(
    base: &Path,
    scratch: &Scratch,
    writer: &Format1Writer<'_>,
    outlet: &Outlet,
) -> Result<Delivery> {
    let ready = writer
        .recorded_head(outlet.id, "pending", None)?
        .context("Publication intent is missing")?;
    Box::pin(deliver(base, scratch, writer, outlet, &ready)).await
}

async fn deliver(
    base: &Path,
    scratch: &Scratch,
    writer: &Format1Writer<'_>,
    outlet: &Outlet,
    ready: &RecordedHead,
) -> Result<Delivery> {
    let pieces = writer.staged_pieces(outlet.id, ready.generation)?;
    let result = Box::pin(send(base, scratch, writer, outlet, ready, &pieces)).await;
    let status = match result {
        Ok(bytes) => {
            acknowledge(base, writer, outlet.id, ready, &pieces)?;
            PublicationStatus::Acknowledged {
                generation: ready.generation,
                bytes,
            }
        }
        Err(error) if error.is::<AlreadyThere>() || error.is::<StageUnavailable>() => {
            let occupied = error
                .downcast_ref::<AlreadyThere>()
                .is_some_and(|conflict| conflict.key == head_key(ready));
            writer.cancel_head(outlet.id, ready.generation, occupied)?;
            return Ok(Delivery::Retry(format!(
                "Gave up generation {} ({error:#})",
                ready.generation.get()
            )));
        }
        Err(error) if not_mounted(&error) => PublicationStatus::Away,
        Err(error) => PublicationStatus::Pending(error.to_string()),
    };
    Ok(Delivery::Status(status))
}

async fn send(
    base: &Path,
    scratch: &Scratch,
    writer: &Format1Writer<'_>,
    outlet: &Outlet,
    ready: &RecordedHead,
    pieces: &[crate::utils::hash::BlobDigest],
) -> Result<u64> {
    let dir = stage::path(base, ready.stage.as_deref().context(StageUnavailable)?)
        .context(StageUnavailable)?;
    stage::selected(
        ready,
        &outlet.marker,
        Authority::Writer(writer.credential()?),
    )
    .context(StageUnavailable)?;
    let manifest = stage::manifest_blob(&dir, ready, scratch).context(StageUnavailable)?;
    let head = Spooled::of(ready.head.clone().context(StageUnavailable)?);
    let mut bytes = 0;
    for &piece in pieces {
        let object = stage::load(&stage::piece_path(&dir, piece), piece, scratch)
            .context(StageUnavailable)?;
        outlet
            .store
            .create_spooled(&ObjectKey::CatalogPiece(piece), &object)
            .await?;
        bytes += piece.len;
    }
    #[cfg(test)]
    stopped("pieces");
    outlet
        .store
        .create_spooled(&ObjectKey::CatalogManifest(manifest.digest()), &manifest)
        .await?;
    #[cfg(test)]
    stopped("manifest");
    // A request to a bucket can still take effect after the writer gets no answer.
    // The disk writer holds the lock until its blocking operation has finished.
    if matches!(outlet.store, Store::S3(_)) {
        writer.sending_head(outlet.id, ready.generation)?;
    }
    outlet.store.create_spooled(&head_key(ready), &head).await?;
    #[cfg(test)]
    stopped("head");
    Ok(bytes + manifest.digest().len + head.digest().len)
}

#[cfg(test)]
fn stopped(at: &str) {
    if std::env::var("BACKUP_TEST_FORMAT1_STOP_AT").as_deref() == Ok(at) {
        std::process::exit(73);
    }
}
