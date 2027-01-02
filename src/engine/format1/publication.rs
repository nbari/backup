use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context as _, Result, ensure};

use super::{
    Destination, ReadCredential,
    admission::{WriterBlocked, WriterHeads},
    stage::{self, Staged},
};
use crate::{
    db::sqlite::{
        Destination as Configured, SqliteCatalog,
        format1::{
            Format1Writer,
            publications::{HeadIntent, OwnHead, RecordedHead, Reserved},
        },
        images::{Metadata, PublicationRequest},
    },
    engine::{destination, lock::CatalogLock},
    format1::{
        head::{self, Authority, HeadDraft, Operation, Publication},
        marker::Marker,
        object_name::HeadName,
        text::WriterCredential,
        tree::Generation,
    },
    storage::{
        AlreadyThere, BlobCopy, BlobStore as _, DestinationKind, Namespace, ObjectKey, Store,
        check_object, not_mounted,
        s3::{S3Store, target::S3Target},
        spool::{Scratch, Spooled},
    },
    utils::hash::BlobDigest,
};

const COLLISION_ATTEMPTS: usize = 4;

/// The short reason of [`FenceError::Unnamed`] in a run and a check.
pub(crate) const GONE_OR_REPLACED: &str = "Destination catalog head is gone or was replaced";

#[derive(Debug)]
pub(crate) enum FenceError {
    Marker,
    Behind,
    Changed,
    /// Below a floor whose head has no name on record: gone or replaced.
    Unnamed,
    Unknown(u64),
}

impl std::fmt::Display for FenceError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Marker => out.write_str("Destination marker changed"),
            Self::Behind => out.write_str("Destination is behind its recorded floor"),
            Self::Changed => out.write_str("Destination head differs from its recorded floor"),
            Self::Unnamed => out.write_str(
                "Destination shows no head at or above its recorded floor, and this catalog has \
                 no name for the head on record: whether it is gone or replaced is unknown",
            ),
            Self::Unknown(n) => write!(
                out,
                "Destination has a newer head {n} this catalog did not publish"
            ),
        }
    }
}

impl std::error::Error for FenceError {}

/// Outcome at one configured destination.
#[derive(Clone, Debug)]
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
        let store = store(&configured, credential, self.lock.clone())?
            .pinned()
            .await?;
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
        Box::pin(self.execute(false, Vec::new())).await
    }

    /// Destinations in `turned_away` keep the outcome given for them and are
    /// not contacted.
    pub(super) async fn execute(
        &self,
        resume_only: bool,
        turned_away: Vec<(i64, PublicationStatus)>,
    ) -> Result<PublicationReport> {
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
        let mut report = PublicationReport {
            destinations: turned_away,
            notices: Vec::new(),
        };
        let admitted =
            Box::pin(self.admit_destinations(&writer, credential, &mut report, resume_only))
                .await?;
        if admitted.is_empty() {
            report.destinations.sort_by_key(|(id, _)| *id);
            return Ok(report);
        }
        let Some(work) =
            publication_scratch(base, admitted.iter().map(|(site, _)| site.id), &mut report)
        else {
            return Ok(report);
        };
        let scratch = Scratch::new(work.path());
        let mut outlets = Box::pin(settle_admitted(
            &stages,
            &scratch,
            &writer,
            admitted,
            &self.lock,
            &mut report,
        ))
        .await;
        if resume_only {
            report.destinations.sort_by_key(|(id, _)| *id);
            return Ok(report);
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
        resume_only: bool,
    ) -> Result<Vec<(Outlet, Option<crate::storage::retention::Retention>)>> {
        let mut admitted = Vec::new();
        let mut blocked = None;
        for configured in self.catalog.destinations()? {
            let id = configured.id;
            if report
                .destinations
                .iter()
                .any(|(settled, _)| *settled == id)
                || (resume_only && writer.recorded_head(id, "pending", None)?.is_none())
            {
                continue;
            }
            let outlet = Box::pin(Self::admit(
                &configured,
                writer,
                credential,
                self.lock.clone(),
                &mut report.notices,
            ))
            .await;
            match outlet {
                Ok((destination, at)) => admitted.push((
                    Outlet {
                        id,
                        store: destination.store,
                        marker: destination.marker,
                        at,
                        label: crate::storage::label(configured.kind, id, &configured.target),
                    },
                    configured.retention,
                )),
                Err(err) if err.is::<WriterBlocked>() => {
                    let proof = err.downcast::<WriterBlocked>()?;
                    report
                        .destinations
                        .push((id, PublicationStatus::Refused(proof.to_string())));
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
                    .push((id, PublicationStatus::Refused(format!("{err:#}")))),
            }
        }
        if let Some((id, blocked)) = blocked {
            writer.block_publication(id, blocked.0)?;
            for (outlet, _) in admitted.drain(..) {
                report
                    .destinations
                    .push((outlet.id, PublicationStatus::Refused(blocked.to_string())));
            }
        }
        Ok(admitted)
    }

    async fn admit(
        configured: &Configured,
        writer: &Format1Writer<'_>,
        credential: &WriterCredential,
        lock: Arc<CatalogLock>,
        notices: &mut Vec<(i64, String)>,
    ) -> Result<(Destination, Option<(Generation, blake3::Hash)>)> {
        let id = configured.id;
        let floor = writer.destination_floor(id)?;
        let label = crate::storage::label(configured.kind, id, &configured.target);
        let destination = Destination::from_store(
            store(configured, credential, lock)?,
            credential.backup(),
            label.clone(),
        )
        .await?;
        if *destination.marker().destination() != floor.id {
            return Err(FenceError::Marker).with_context(|| {
                format!(
                    "{label} is not the destination on record: its marker is that of another \
                     destination of this backup (are two disks swapped?)"
                )
            });
        }
        let at = Self::fence(&destination, writer, id, floor, notices)
            .await
            .map_err(|error| destination::identified(error, &destination.store))?;
        Ok((destination, at))
    }

    async fn fence(
        destination: &Destination,
        writer: &Format1Writer<'_>,
        id: i64,
        floor: crate::db::sqlite::format1::publications::DestinationFloor,
        notices: &mut Vec<(i64, String)>,
    ) -> Result<Option<(Generation, blake3::Hash)>> {
        let credential = writer.credential()?;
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
        let mut prior_floor = None;
        for (name, hash, binding, publication) in older.heads {
            if name.generation.get() == floor.generation && Some(hash) == floor.head {
                prior_floor = Some(name);
                continue;
            }
            if name.generation >= credential.certificate().first_generation()
                || writer.catalog().own_head(id, hash, binding, publication)? == OwnHead::Unknown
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
            let publication = selected.admitted().publication();
            let manifest = selected.admitted().manifest_extent();
            let hash = blake3::hash(head.bytes());
            if binding.generation.get() == floor.generation {
                if floor.head != Some(hash) {
                    return Err(FenceError::Changed).context(destination::FENCE_ADVICE);
                }
            } else {
                if binding.generation.get() < floor.generation {
                    return Err(Self::below_floor(destination, writer, id).await?)
                        .context(destination::FENCE_ADVICE);
                }
                match writer.catalog().own_head(id, hash, binding, publication)? {
                    OwnHead::Recorded => writer.observe_floor(id, binding.generation, hash)?,
                    OwnHead::OnLine => {
                        let base = writer.catalog().db_path().parent();
                        let base = base.context("Catalog has no directory")?;
                        let reader = ReadCredential::Writer(credential);
                        let read = destination.manifest_pieces(&head, reader, base, None);
                        match Box::pin(read).await? {
                            Some(pieces) => {
                                writer.adopt_head(
                                    id,
                                    binding.generation,
                                    hash,
                                    manifest,
                                    &pieces,
                                )?;
                            }
                            // The head is of this line, its catalog is lost: the
                            // floor counts, and the next publication, which
                            // takes nothing over from it, is the way out.
                            None => writer.observe_floor(id, binding.generation, hash)?,
                        }
                    }
                    OwnHead::Unknown => {
                        return Err(FenceError::Unknown(binding.generation.get()))
                            .context(destination::FENCE_ADVICE);
                    }
                }
            }
            Some((binding.generation, hash))
        } else if floor.generation == 0 {
            None
        } else {
            let generation = Generation::new(floor.generation)?;
            let Some(name) = prior_floor.or(writer.floor_name(generation)?) else {
                return Err(FenceError::Unnamed).context(destination::FENCE_ADVICE);
            };
            if name.directory.term >= credential.term() {
                return Err(Self::below_floor(destination, writer, id).await?)
                    .context(destination::FENCE_ADVICE);
            }
            let hash = floor.head.context("Destination floor has no hash")?;
            destination.floor_matches(name, hash, authority).await?;
            Some((generation, hash))
        };
        Ok(at)
    }

    async fn below_floor(
        destination: &Destination,
        writer: &Format1Writer<'_>,
        id: i64,
    ) -> Result<FenceError> {
        let floors = writer.catalog().published_floors()?;
        let floor = floors.into_iter().find(|floor| floor.dest_id == id);
        let floor = floor.context("Destination floor has no hash")?;
        destination.below_floor(floor.name, floor.head).await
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
        stopped("reservation")?;
        let epoch = writer.epoch()?;
        let mut prepared = Vec::with_capacity(outlets.len());
        let mut commitment = None;
        let mut compact = self.compact;
        for outlet in outlets {
            let previous = match writer.fresh_required(outlet.id).and_then(|fresh| {
                if fresh {
                    Ok(None)
                } else {
                    writer.recorded_head(outlet.id, "acknowledged", None)
                }
            }) {
                Ok(previous) => previous,
                Err(error) => {
                    report
                        .destinations
                        .push((outlet.id, PublicationStatus::Refused(format!("{error:#}"))));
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
                Err(error) => {
                    let error = crate::db::space::publication_plan(error, &self.images);
                    report.destinations.push((
                        outlet.id,
                        PublicationStatus::Refused(format!(
                            "Cannot stage publication at {} ({error})",
                            outlet.label
                        )),
                    ));
                }
            }
        }
        if prepared.is_empty() {
            return Ok(Vec::new());
        }
        #[cfg(test)]
        stopped("staging")?;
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
        stopped("intents")?;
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
        // As when the images do not fit in their directory.
        #[cfg(test)]
        stopped("plan").map_err(|_| std::io::Error::from_raw_os_error(libc::ENOSPC))?;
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

fn publication_scratch(
    base: &Path,
    destinations: impl Iterator<Item = i64>,
    report: &mut PublicationReport,
) -> Option<tempfile::TempDir> {
    match tempfile::Builder::new()
        .prefix(super::super::scratch::SCRATCH_PREFIX)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(base)
    {
        Ok(work) => Some(work),
        Err(err) => {
            for id in destinations {
                report.destinations.push((
                    id,
                    PublicationStatus::Refused(format!(
                        "Cannot prepare publication scratch ({err})"
                    )),
                ));
            }
            report.destinations.sort_by_key(|(id, _)| *id);
            None
        }
    }
}

fn store(
    configured: &Configured,
    credential: &WriterCredential,
    lock: Arc<CatalogLock>,
) -> Result<Store> {
    let namespace = Namespace::format1(credential.backup());
    let opened = match lock.s3_admin.get() {
        Some(admin) if configured.kind == DestinationKind::S3 => Store::S3(S3Store::for_prune(
            &S3Target::parse(&configured.target)?,
            &namespace,
            &crate::storage::s3::open::config_file(),
            Some(admin),
        )?),
        _ => Store::open(configured.kind, &configured.target, &namespace)?
            .context("Destination is detached")?,
    };
    Ok(opened
        .for_owner(rustix::process::geteuid().as_raw())
        .holding(lock))
}

pub(crate) async fn admit(
    catalog: &SqliteCatalog,
    lock: Arc<CatalogLock>,
    configured: &Configured,
) -> Result<Destination> {
    let writer = catalog.format1_writer(&lock)?;
    let mut notices = Vec::new();
    let result = Box::pin(Publish::admit(
        configured,
        &writer,
        writer.credential()?,
        lock.clone(),
        &mut notices,
    ))
    .await;
    for (_, notice) in notices {
        tracing::warn!("{notice}");
    }
    if let Err(err) = &result
        && let Some(blocked) = err.downcast_ref::<WriterBlocked>()
    {
        writer.block_publication(configured.id, blocked.0)?;
    }
    result.map(|(destination, _)| destination)
}

async fn deliver_prepared(
    base: &Path,
    scratch: &Scratch,
    writer: &Format1Writer<'_>,
    outlets: Vec<Outlet>,
    report: &mut PublicationReport,
) -> Vec<Outlet> {
    let mut retry = Vec::new();
    let (disk, bucket): (Vec<_>, Vec<_>) = outlets
        .into_iter()
        .partition(|outlet| matches!(outlet.store, Store::Local(_)));
    for group in [disk, bucket] {
        let mut remaining = group.into_iter();
        while remaining.len() > 0 {
            let batch = remaining.by_ref().take(4).map(|outlet| async move {
                let status = Box::pin(deliver_new(base, scratch, writer, &outlet)).await;
                (outlet, status)
            });
            for (outlet, status) in futures::future::join_all(batch).await {
                match status {
                    Ok(Delivery::Status(status)) => report.destinations.push((outlet.id, status)),
                    Ok(Delivery::Retry(reason)) => {
                        report
                            .notices
                            .push((outlet.id, format!("{} {reason}", outlet.label)));
                        retry.push(outlet);
                    }
                    Err(error) => report
                        .destinations
                        .push((outlet.id, PublicationStatus::Pending(format!("{error:#}")))),
                }
            }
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

/// A piece that the attempt takes over is lost or damaged at the destination.
#[derive(Debug)]
struct InheritedLost(BlobDigest);

impl std::error::Error for InheritedLost {}

impl std::fmt::Display for InheritedLost {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            out,
            "{} is lost or damaged",
            ObjectKey::CatalogPiece(self.0)
        )
    }
}

#[derive(Debug)]
struct StageUnavailable;

impl std::error::Error for StageUnavailable {}

impl std::fmt::Display for StageUnavailable {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("Cannot load private publication staging")
    }
}

/// Settle the pending attempt of each admitted destination, and give back
/// those that can take a new generation.
async fn settle_admitted(
    stages: &Path,
    scratch: &Scratch,
    writer: &Format1Writer<'_>,
    admitted: Vec<(Outlet, Option<crate::storage::retention::Retention>)>,
    lock: &CatalogLock,
    report: &mut PublicationReport,
) -> Vec<Outlet> {
    let mut outlets = Vec::new();
    for (mut outlet, retention) in admitted {
        let id = outlet.id;
        match Box::pin(destination::for_writes(outlet.store, retention, lock)).await {
            Ok(store) => {
                let left = destination::probe_warning(&store);
                report.notices.extend(left.map(|notice| (id, notice)));
                if let Some(warning) = lock.outage_warning.get() {
                    store.admitted_for_writes(*warning);
                }
                outlet.store = store;
            }
            Err(error) => {
                report
                    .destinations
                    .push((id, PublicationStatus::Refused(format!("{error:#}"))));
                continue;
            }
        }
        match Box::pin(settle_previous(
            stages,
            scratch,
            writer,
            &mut outlet,
            &mut report.notices,
        ))
        .await
        {
            Ok(None) => outlets.push(outlet),
            Ok(Some(status)) => report.destinations.push((id, status)),
            Err(error) => report
                .destinations
                .push((id, PublicationStatus::Pending(format!("{error:#}")))),
        }
    }
    outlets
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
        writer.acknowledge_head(id, &late, false)?;
    }
    let Some(ready) = writer.recorded_head(id, "pending", None)? else {
        return Ok(None);
    };
    match pending_copy(outlet, &ready).await? {
        BlobCopy::Blob(()) => {
            confirm_present(outlet, &ready).await?;
            // The head alone was looked at. Something it names may be what a
            // repair found gone since, so a fresh publication stays owed.
            acknowledge(
                base,
                writer,
                id,
                &ready,
                &writer.staged_pieces(id, ready.generation)?,
                false,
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
            if ready.term != writer.credential()?.term()
                || ready.epoch != writer.epoch()?
                || (writer.fresh_required(id)?
                    && writer.inherits_pieces(id, ready.generation)?) =>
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
    fresh: bool,
) -> Result<()> {
    writer.acknowledge_head(id, ready, fresh)?;
    if let Some(name) = &ready.stage
        && let Ok(dir) = stage::path(base, name)
    {
        for &piece in pieces {
            let _ = fs::remove_file(stage::piece_path(&dir, piece));
        }
    }
    #[cfg(test)]
    stopped("acknowledgement")?;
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
            acknowledge(base, writer, outlet.id, ready, &pieces, true)?;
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
        Err(error) if error.is::<InheritedLost>() => {
            writer.require_fresh(outlet.id)?;
            writer.cancel_head(outlet.id, ready.generation, false)?;
            return Ok(Delivery::Retry(format!(
                "Gave up generation {} ({error:#}); a full catalog follows",
                ready.generation.get()
            )));
        }
        Err(error) if not_mounted(&error) => PublicationStatus::Away,
        Err(error) => PublicationStatus::Pending(format!("{error:#}")),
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
    stopped("pieces")?;
    // A prune deletes older catalogs on the strength of this one, so what it
    // takes over from them is read before its head is sent.
    if !writer.catalog().prune_barrier_met(outlet.id)? {
        for piece in writer.inherited_pieces(outlet.id, ready.generation)? {
            match check_object(&outlet.store, &ObjectKey::CatalogPiece(piece), piece).await? {
                BlobCopy::Blob(()) => (),
                BlobCopy::Damaged | BlobCopy::Gone => return Err(InheritedLost(piece).into()),
                BlobCopy::Unread(error) => return Err(error),
            }
        }
    }
    outlet
        .store
        .create_spooled(&ObjectKey::CatalogManifest(manifest.digest()), &manifest)
        .await?;
    #[cfg(test)]
    stopped("manifest")?;
    // A request to a bucket can still take effect after the writer gets no answer.
    // The disk writer holds the lock until its blocking operation has finished.
    if matches!(outlet.store, Store::S3(_)) {
        writer.sending_head(outlet.id, ready.generation)?;
    }
    outlet.store.create_spooled(&head_key(ready), &head).await?;
    #[cfg(test)]
    stopped("head")?;
    Ok(bytes + manifest.digest().len + head.digest().len)
}

#[cfg(test)]
tokio::task_local! {
    static STOP: &'static str;
}

#[cfg(test)]
pub(crate) async fn with_stop<F: Future>(at: &'static str, future: F) -> F::Output {
    STOP.scope(at, future).await
}

#[cfg(test)]
fn stopped(at: &str) -> Result<()> {
    if std::env::var("BACKUP_TEST_FORMAT1_STOP_AT").as_deref() == Ok(at) {
        std::process::exit(73);
    }
    ensure!(
        !STOP.try_with(|stop| *stop == at).unwrap_or(false),
        "Stopped at {at}"
    );
    Ok(())
}
