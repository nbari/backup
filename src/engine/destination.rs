//! The identity of a destination, and what a command may take it for.
//!
//! **Enrollment** (`new`, and `edit` for a destination that is added) gives a
//! local destination its identity: a marker (`destination` in the backup's
//! namespace, see [`published`](crate::engine::published)) that names a random
//! 16-byte identity, tagged with the catalog key. A marker that is there
//! already and is this backup's is adopted, with its identity (a disk that was
//! removed and is added again); one that is not this backup's is refused, and
//! so is a namespace that holds catalogs of the backup without a marker. The
//! marker is on disk with its name before the catalog records the identity, so
//! an enrollment that is stopped in between is done again by the same edit.
//!
//! **Admission** (`run`, `verify --repair`) comes before anything that is
//! recorded of a destination is trusted or anything is written there: its
//! directory and the backup's namespace in it are there (a disk that is
//! mounted), its marker is this backup's and names the identity on record, and
//! the heads there do not go below what this catalog knows of them (the fence:
//! a destination that was rolled back, or that another host published to, is
//! not taken for the one on record). A head above the floor that is taken
//! raises the floor. The store is then held to the namespace that was
//! admitted ([`Store::pinned`]): the command does all its work there.

use crate::{
    db::sqlite::{Destination, GENERATION_MAX, Idents, SqliteCatalog},
    engine::{
        catalog_pages::head::{HEAD_MAX, Head, stored_len},
        published::{MARKER_LEN, check_marker_format, marker, read_marker},
    },
    storage::{
        BlobStore, CatalogObjects, Generation, ObjectKey, OtherLength, Store,
        retention::Retention,
        spool::{Scratch, Spooled},
    },
    utils::{catalog_code::CatalogCode, tag::CatalogKey},
};
use anyhow::{Context, Result, anyhow};
use rand::Rng;

/// One create-only probe per store, at enrollment or write admission.
pub(super) fn probe_warning(store: &Store) -> Option<String> {
    let Store::S3(s3) = store else { return None };
    let name = s3.locked_probe()?;
    Some(format!(
        "{}: R2 bucket lock: probe {name} left in place; its upload may also remain",
        s3.label()
    ))
}

#[derive(Default)]
pub(crate) struct Enrollment {
    pub idents: Idents,
    pub warnings: Vec<String>,
}

/// Enroll the local destinations `made`, each with the store that making its
/// directories gave (held to the namespace that was made): write a marker
/// with a new identity at each, or adopt the marker that is there. `active`
/// are the destinations that stay configured. Returns the identity of each,
/// by target.
///
/// The work is done on a thread of its own, with a runtime of its own, so a
/// caller that is itself on a runtime can wait for it.
///
/// # Errors
/// Returns an error naming the first destination that holds a marker that is
/// not this backup's, holds catalogs of the backup without a marker, is
/// another destination of the backup (its identity is one of `active`, or
/// another one's that is added), or where the marker cannot be read or
/// written.
pub(crate) fn enroll(
    made: Vec<(String, Store)>,
    key: &CatalogKey,
    active: &[Kept],
    retention: &Retentions<'_>,
    on_failure: OnFailure,
) -> Result<Enrollment> {
    enroll_written(made, key, active, retention, on_failure).map(|(enrolled, _)| enrolled)
}

/// Check, before anything is created, that each of the S3 destinations
/// `checked` (on record, with its store) is the one its marker says, fenced as
/// an admission fences it, and that its bucket allows the retention asked
/// for it.
///
/// # Errors
/// Returns an error naming the first destination that is refused.
pub(crate) fn check_retention(
    catalog: &SqliteCatalog,
    key: &CatalogKey,
    checked: Vec<(&Destination, &Store, Option<Retention>)>,
) -> Result<()> {
    if checked.is_empty() {
        return Ok(());
    }
    on_a_thread(async {
        for (destination, store, retention) in checked {
            let label = destination.label();
            let (store, _) = pin_and_fence(catalog, destination, store, key)
                .await
                .map_err(|err| anyhow!("Cannot change the retention of {label}: {err:#}"))?;
            if retention.is_some() {
                store
                    .with_write_settings(retention)
                    .await
                    .map_err(|err| anyhow!("Cannot set the retention of {label}: {err:#}"))?;
            }
        }
        Ok(())
    })
}

/// Requested settings (including explicit clears) and settings carried
/// when a destination is taken back by its authenticated marker.
#[derive(Default)]
pub(crate) struct Retentions<'a> {
    pub by_target: std::collections::BTreeMap<String, Option<Retention>>,
    pub by_marker: std::collections::BTreeMap<[u8; 16], (&'a SqliteCatalog, &'a Destination)>,
}

impl Retentions<'_> {
    /// The marker has already authenticated `ident`. Check its recorded
    /// floor here, not at the old target, before any enrollment can write.
    async fn resolve(
        &self,
        target: &str,
        store: &Store,
        ident: Option<[u8; 16]>,
        key: &CatalogKey,
    ) -> Result<Option<Retention>> {
        let requested = self.by_target.get(target).copied();
        if let Store::S3(_) = store
            && let Some(ident) = ident
            && let Some(&(catalog, row)) = self.by_marker.get(&ident)
        {
            if requested.is_some() || row.retention.is_some() {
                let mut here = row.clone();
                here.target = target.to_owned();
                here.kind = crate::storage::DestinationKind::S3;
                take_tip(catalog, &here, store, key, ident, false).await?;
            }
            return Ok(requested.unwrap_or(row.retention));
        }
        Ok(requested.flatten())
    }
}

/// [`enroll`], with the markers written now, which a `new` takes back if it
/// fails before its catalog is in place.
pub(crate) fn enroll_written(
    made: Vec<(String, Store)>,
    key: &CatalogKey,
    active: &[Kept],
    retention: &Retentions<'_>,
    on_failure: OnFailure,
) -> Result<(Enrollment, Written)> {
    if made.is_empty() {
        return Ok((Enrollment::default(), Written(Vec::new())));
    }
    on_a_thread(enroll_all(made, key, active, retention, on_failure))
}

/// Run `work` on a thread of its own, with a runtime of its own: a store may
/// be used from a runtime that is blocked meanwhile.
fn on_a_thread<T: Send>(work: impl std::future::Future<Output = Result<T>> + Send) -> Result<T> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(work)
            })
            .join()
            .map_err(|_| anyhow!("The enrollment of the destinations stopped"))?
    })
}

/// The markers an enrollment wrote, each with its location and store.
pub(crate) struct Written(Vec<(String, Store)>);

impl Written {
    /// Take the markers back, as far as they can be, after `err`: they are of
    /// a backup that is not made, whose key nobody has. What cannot be
    /// removed is told with `err`.
    pub(crate) fn taken_back(self, err: anyhow::Error) -> anyhow::Error {
        if self.0.is_empty() {
            return err;
        }
        let left = on_a_thread(async { Ok(take_back(&self.0).await) })
            .unwrap_or_else(|_| self.0.iter().map(|(target, _)| target.clone()).collect());
        left_markers(err, &left)
    }
}

/// Delete the markers at `written`: the labels of those that are left. A
/// marker at a bucket is never deleted: backup does not read versioning, and
/// cannot tell that a delete would not leave a delete marker behind.
async fn take_back(written: &[(String, Store)]) -> Vec<String> {
    let mut left = Vec::new();
    for (target, store) in written {
        if matches!(store, Store::S3(_)) || store.delete(&ObjectKey::Marker).await.is_err() {
            left.push(target.clone());
        }
    }
    left
}

/// `err`, with the markers `left` told.
fn left_markers(err: anyhow::Error, left: &[String]) -> anyhow::Error {
    if left.is_empty() {
        err
    } else {
        err.context(format!(
            "and the marker written at {} was left: the backup was not made. \
             Check any retention before cleanup",
            left.join(", ")
        ))
    }
}

/// What an enrollment that fails does with the markers it wrote.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OnFailure {
    /// They stay: they are of a backup that has its key, which takes them
    /// back when the destination is added again (`edit`).
    Keep,
    /// They go, as far as they can: they are of a backup that is not made
    /// (`new`), whose key nobody has. What cannot be removed is told.
    Remove,
}

/// A destination that stays configured in an edit, as an enrollment compares
/// each one that is added with it.
pub(crate) struct Kept {
    /// What it is called in an error ([`Destination::label`]).
    pub label: String,
    /// The command that gives it up (`backup edit NAME --rm-to <path>` for a
    /// disk, `--rm-id <number>` for one whose target is not a path that is
    /// shown), to which `--to <path>` is added to move it with its records.
    pub give_up: String,
    pub ident: [u8; 16],
}

async fn enroll_all(
    made: Vec<(String, Store)>,
    key: &CatalogKey,
    active: &[Kept],
    retention: &Retentions<'_>,
    on_failure: OnFailure,
) -> Result<(Enrollment, Written)> {
    // Every destination is settled with its bucket (its Object Lock, and the
    // explicit retention asked for) before any marker is written.
    let mut settled = Vec::with_capacity(made.len());
    for (target, store) in made {
        let prepared = async {
            let existing = existing_marker(&store, key).await?;
            let wanted = retention
                .resolve(&target, &store, existing.as_ref().map(|(id, _)| *id), key)
                .await?;
            let store = store.with_write_settings(wanted).await?;
            Ok::<_, anyhow::Error>((store, existing))
        }
        .await
        .map_err(|err| anyhow!("Cannot add the destination {target}: {err:#}"))?;
        settled.push((target, prepared));
    }
    let made = settled;
    // Each destination by its label, with the command that gives it up when
    // it stays configured (not one added in this edit).
    let mut known: Vec<(String, Option<&str>, [u8; 16])> = active
        .iter()
        .map(|kept| (kept.label.clone(), Some(kept.give_up.as_str()), kept.ident))
        .collect();
    let mut enrolled = Enrollment::default();
    let mut written: Vec<(String, Store)> = Vec::new();
    let mut failed = None;
    for (target, (store, existing)) in made {
        let (ident, wrote) = match enroll_one(&store, key, existing).await {
            Ok(enrolled) => enrolled,
            Err(err) => {
                failed = Some(anyhow!("Cannot add the destination {target}: {err:#}"));
                break;
            }
        };
        enrolled.warnings.extend(probe_warning(&store));
        if wrote {
            written.push((marker_location(&target, &store), store));
        }
        if let Some((other, give_up, _)) = known.iter().find(|(_, _, known)| *known == ident) {
            let moved = give_up.map_or_else(String::new, |give_up| {
                format!(
                    ". If it is that disk at a new path, move it there with its records in one \
                     edit: `{give_up} --to {}`",
                    crate::utils::format::shell_word(&target)
                )
            });
            failed = Some(anyhow!(
                "Cannot add the destination {target}: it is the destination {other} of this \
                 backup (its marker says so), or a copy of it{moved}"
            ));
            break;
        }
        known.push((target.clone(), None, ident));
        enrolled.idents.insert(target, ident);
    }
    let Some(err) = failed else {
        return Ok((enrolled, Written(written)));
    };
    if on_failure == OnFailure::Keep {
        return Err(err);
    }
    Err(left_markers(err, &take_back(&written).await))
}

fn marker_location(target: &str, store: &Store) -> String {
    match store {
        Store::Local(_) => target.to_owned(),
        Store::S3(_) => format!(
            "{target} (object {})",
            store.object_name(&ObjectKey::Marker)
        ),
    }
}

/// The identity of the destination of `store`, and whether its marker was
/// written now: the one in its marker, which is confirmed on disk, or a new
/// one in a marker that is written now.
async fn enroll_one(
    store: &Store,
    key: &CatalogKey,
    existing: Option<([u8; 16], Vec<u8>)>,
) -> Result<([u8; 16], bool)> {
    // Before anything is written there: a place that would let a create write
    // over what is there is no destination.
    store.prove_create_only().await?;
    if let Some((ident, bytes)) = existing {
        // On disk with its name before the catalog records it: a marker
        // whose write stopped before that counts only now.
        store
            .create_spooled(&ObjectKey::Marker, &Spooled::of(bytes))
            .await?;
        return Ok((ident, false));
    }

    if store.highest().await?.is_some()
        || !store
            .list_catalog_objects(CatalogObjects::Manifests)
            .await?
            .is_empty()
        || !store
            .list_catalog_objects(CatalogObjects::Pieces)
            .await?
            .is_empty()
    {
        return Err(anyhow!(
            "it holds publication objects of this backup but no marker: it is not a destination \
             this backup can take as a new one"
        ));
    }
    let mut ident = [0_u8; 16];
    rand::rng().fill_bytes(&mut ident);
    let result = store
        .create_spooled(&ObjectKey::Marker, &Spooled::of(marker(key, &ident)))
        .await;
    // A failed response does not establish absence. Unlike confirmed
    // writes, this attempt must never enter disk rollback.
    if let Err(err) = result {
        if matches!(store, Store::S3(_)) && !err.is::<crate::storage::AlreadyThere>() {
            return Err(err.context(format!(
                "A marker may have been left at object {}; check its retention before cleanup",
                store.object_name(&ObjectKey::Marker)
            )));
        }
        return Err(err);
    }
    Ok((ident, true))
}

async fn existing_marker(store: &Store, key: &CatalogKey) -> Result<Option<([u8; 16], Vec<u8>)>> {
    if store.head(&ObjectKey::Marker).await?.is_none() {
        return Ok(None);
    }
    let bytes = read_marker_bytes(store).await?;
    check_marker_format(&bytes)?;
    let ident = read_marker(key, &bytes)
        .map_err(|err| anyhow!("{err:#}: it holds the marker of another backup"))?;
    Ok(Some((ident, bytes)))
}

/// The bytes of the marker of `store`, which is there: of the length of a
/// marker, or an error.
async fn read_marker_bytes(store: &Store) -> Result<Vec<u8>> {
    store
        .get_whole(&ObjectKey::Marker, u64::try_from(MARKER_LEN)?)
        .await
        .map_err(|err| anyhow!("its marker cannot be read as a marker: {err:#}"))
}

/// A destination admitted for a command: its store, held to the namespace
/// that was admitted.
pub(crate) struct Admitted {
    pub store: Store,
    /// The generation of the head that was taken there (0: none): a
    /// publication there takes one above it.
    pub seen: u64,
    pub(super) tip: Option<Tip>,
}

/// The highest head at a destination.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tip {
    pub(super) generation: Generation,
    image_commitment: [u8; 32],
    /// The BLAKE3 of the head's bytes.
    pub digest: [u8; 32],
}

impl Tip {
    /// The code of an authenticated head accepted by the destination fence,
    /// once the catalog confirms that this exact head was acknowledged or
    /// that it holds the image the catalog was recovered from.
    pub(super) fn catalog_code(
        self,
        catalog: &SqliteCatalog,
        dest_id: i64,
    ) -> Result<Option<CatalogCode>> {
        let generation = self.generation.get();
        let known = catalog.head_evidence(dest_id, generation)?;
        let confirmed = if known.ours.is_none_or(|digest| digest == self.digest)
            && known.image_commitment == Some(self.image_commitment)
        {
            true
        } else {
            catalog.acknowledged_image(dest_id, generation, &self.digest)?
                == Some(self.image_commitment)
        };
        Ok(confirmed.then(|| CatalogCode::of(self.generation, &self.image_commitment)))
    }

    pub(super) fn from_head(head: &Head, digest: [u8; 32]) -> Self {
        Self {
            generation: head.generation,
            image_commitment: head.image_commitment,
            digest,
        }
    }
}

/// Under the writer lock, report the head matched by admission or the newer
/// head acknowledged by this command (including a resumed publication).
/// Admission sets the floor to its authenticated tip. After that, only an
/// acknowledgment can raise it during a run or repair.
pub(super) fn catalog_code_after_writes(
    catalog: &SqliteCatalog,
    destination: &Destination,
    admitted_tip: Option<Tip>,
) -> Result<Option<CatalogCode>> {
    let Some((generation, digest)) = destination.heads.floor else {
        return Ok(None);
    };
    if let Some(tip) = admitted_tip
        && generation <= tip.generation.get()
    {
        if generation == tip.generation.get()
            && digest == tip.digest
            && !catalog.pending_head_after(destination.id, generation)?
        {
            return tip.catalog_code(catalog, destination.id);
        }
        return Ok(None);
    }
    let generation_key = Generation::new(generation)?;
    Ok(catalog
        .acknowledged_image(destination.id, generation, &digest)?
        .map(|image| CatalogCode::of(generation_key, &image)))
}

/// How long a temporary file in the staging place of a destination is to be
/// left alone before admission takes it for what a stopped write left.
///
/// The backup's lock keeps every other writer on this host away; a backup has
/// one writer, so another host writes there only when that rule is broken
/// (the old host of a recovered backup still running). A day is far longer
/// than a write stalls, and than the clocks of two hosts differ: a file that
/// old is no write's. Should one still be, its write fails and is reconciled
/// like any write that was stopped; nothing on record is lost.
pub(crate) const STAGING_IDLE: std::time::Duration = std::time::Duration::from_hours(24);

/// Admit `destination`, whose store is `store`, for a command: see the module
/// documentation. The store that is given back is held to the namespace that
/// was admitted.
///
/// # Errors
/// Returns an error, which says why, if the destination is not mounted, is
/// not enrolled, holds no marker or one that is not its own, or holds heads
/// that this catalog does not know or that go below what it knows.
pub(crate) async fn admit(
    catalog: &SqliteCatalog,
    destination: &Destination,
    store: &Store,
    key: &CatalogKey,
) -> Result<Admitted> {
    let target = &destination.display_label();
    let (store, tip) = pin_and_fence(catalog, destination, store, key).await?;
    // The authenticated tip becomes the floor before we trust the records here.
    if let Some(tip) = &tip
        && destination
            .heads
            .floor
            .is_none_or(|(floor, _)| tip.generation.get() > floor)
        && let Err(error) = catalog.raise_floor(destination.id, tip.generation.get(), &tip.digest)
    {
        return Err(anyhow::Error::new(Identified { error, store }));
    }

    // How the bucket wants a write made (its Object Lock), read for this
    // command only, before anything is probed or written there.
    let store = match store
        .clone()
        .with_write_settings(destination.retention)
        .await
    {
        Ok(store) => store,
        Err(err) => {
            let error = anyhow!("{target}: {err:#}");
            return Err(anyhow::Error::new(Identified { error, store }));
        }
    };

    // Every write there that must not replace what is there rests on the
    // provider's refusal of a second create: proved when the destination was
    // enrolled, and again before a command writes there, as the place its
    // host leads to may be another provider's now (a destination recovered
    // from, a bucket moved). Nothing is a disk's to prove.
    if let Err(err) = store.prove_create_only().await {
        let error = anyhow!("{target}: {err:#}");
        return Err(anyhow::Error::new(Identified { error, store }));
    }

    // Admitted under the backup's lock, which no other writer of it holds:
    // what a write that was stopped left in staging there goes (see
    // `STAGING_IDLE`).
    match store.sweep_exclusive(STAGING_IDLE).await {
        Ok(0) => {}
        Ok(removed) => tracing::debug!("{target}: removed {removed} file(s) left in staging"),
        Err(err) => tracing::warn!("{target}: {err:#}"),
    }

    // The authenticated tip determines the generation fence.
    let seen = tip.as_ref().map_or(0, |tip| tip.generation.get());
    Ok(Admitted { store, seen, tip })
}

/// Pin the store, authenticate its marker and fence its tip without writing.
pub(crate) async fn pin_and_fence(
    catalog: &SqliteCatalog,
    destination: &Destination,
    store: &Store,
    key: &CatalogKey,
) -> Result<(Store, Option<Tip>)> {
    pin_for(catalog, destination, store, key, false).await
}

pub(in crate::engine) async fn pin_for_prune(
    catalog: &SqliteCatalog,
    destination: &Destination,
    store: &Store,
    key: &CatalogKey,
) -> Result<(Store, Option<Tip>)> {
    pin_for(catalog, destination, store, key, true).await
}

async fn pin_for(
    catalog: &SqliteCatalog,
    destination: &Destination,
    store: &Store,
    key: &CatalogKey,
    prune: bool,
) -> Result<(Store, Option<Tip>)> {
    let target = &destination.display_label();
    let ident = destination.ident.ok_or_else(|| {
        anyhow!("{target} was not enrolled: remove it (`backup edit --rm-to`) and add it again")
    })?;
    let store = marked_as_on_record(target, ident, store, key).await?;

    match take_tip(catalog, destination, &store, key, ident, prune).await {
        Ok(tip) => Ok((store, tip)),
        Err(error) => Err(anyhow::Error::new(Identified { error, store })),
    }
}

/// `store`, the destination `target` on record with the identity `ident`,
/// held to one namespace once its marker there is the one on record: of
/// this backup (its tag made with `key`) and naming `ident`. Nothing is
/// written. Admission and a check both judge the marker by this.
///
/// # Errors
/// Returns [`NotOnRecord`] if the marker is missing, not one of this
/// backup, of another length than a marker, or another destination's; any
/// other error if the store cannot be held or the marker cannot be read.
pub(crate) async fn marked_as_on_record(
    target: &str,
    ident: [u8; 16],
    store: &Store,
    key: &CatalogKey,
) -> Result<Store> {
    let store = store.pinned().await?;

    if store.head(&ObjectKey::Marker).await?.is_none() {
        return Err(NotOnRecord(
            true,
            format!(
                "{target} holds no marker of this backup: it is not the destination on record (is \
             another disk mounted there?). For a new disk in its place, remove the destination \
             (`backup edit --rm-to`) and add it again (`--to`)"
            ),
        )
        .into());
    }
    let bytes = match store
        .get_whole(&ObjectKey::Marker, u64::try_from(MARKER_LEN)?)
        .await
    {
        Ok(bytes) => bytes,
        Err(err) => {
            let why = format!("{target}: its marker cannot be read as a marker: {err:#}");
            return Err(if err.is::<OtherLength>() {
                NotOnRecord(false, why).into()
            } else {
                anyhow!(why)
            });
        }
    };
    match judge_marker(key, ident, &bytes) {
        MarkerVerdict::Same => Ok(store),
        MarkerVerdict::NotThisBackup(err) => {
            Err(NotOnRecord(false, format!("{target}: {err:#}")).into())
        }
        MarkerVerdict::Another => Err(NotOnRecord(
            false,
            format!(
                "{target} is not the destination on record: its marker is that of another \
             destination of this backup (are two disks swapped?)"
            ),
        )
        .into()),
    }
}

/// What a marker read whole says of the identity a destination is known by.
pub(crate) enum MarkerVerdict {
    /// A marker of this backup, naming that identity.
    Same,
    /// Not a marker of this backup (its tag does not hold), and why.
    NotThisBackup(anyhow::Error),
    /// A marker of this backup, naming another destination of it.
    Another,
}

/// What the marker `bytes`, read whole, say of the identity `ident`: of
/// this backup when its tag holds with `key`, and naming `ident` or another
/// destination. The one rule a marker is judged by, whoever read it and
/// however ([`marked_as_on_record`], a recovery's look at its source).
pub(crate) fn judge_marker(key: &CatalogKey, ident: [u8; 16], bytes: &[u8]) -> MarkerVerdict {
    match read_marker(key, bytes) {
        Ok(found) if found == ident => MarkerVerdict::Same,
        Ok(_) => MarkerVerdict::Another,
        Err(err) => MarkerVerdict::NotThisBackup(err),
    }
}

/// Why the marker at a destination is not the one on record (see
/// [`marked_as_on_record`]): what was read there tells it, unlike a marker
/// that could not be read.
#[derive(Debug)]
pub(crate) struct NotOnRecord(bool, String);

impl NotOnRecord {
    pub(crate) fn report_reason(&self) -> &'static str {
        if self.0 {
            "Destination marker is missing"
        } else {
            "Destination marker does not match the catalog"
        }
    }
}

impl std::fmt::Display for NotOnRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.1)
    }
}

impl std::error::Error for NotOnRecord {}

/// A refusal of a destination that holds its own marker: it is the
/// destination on record, held open for read-only checks after refusal.
pub(crate) struct Identified {
    error: anyhow::Error,
    /// Its store, held to the namespace in which the marker was found: what
    /// is looked at there after the refusal is on that disk, wherever its
    /// path leads meanwhile.
    store: Store,
}

impl std::fmt::Debug for Identified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.error)
    }
}

impl std::fmt::Display for Identified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.error)
    }
}

impl std::error::Error for Identified {}

/// The store of the destination that `err`, a refusal of [`admit`], refused
/// after authenticating its marker, held to the namespace in
/// which the marker was found; none for any other refusal.
pub(crate) fn identified_store(err: &anyhow::Error) -> Option<Store> {
    err.downcast_ref::<Identified>()
        .map(|identified| identified.store.clone())
}

/// The head of `store` (the destination `destination`, identified as
/// `ident`) that is taken, fenced against the floor on record.
async fn take_tip(
    catalog: &SqliteCatalog,
    destination: &Destination,
    store: &Store,
    key: &CatalogKey,
    ident: [u8; 16],
    prune: bool,
) -> Result<Option<Tip>> {
    let target = &destination.display_label();
    let floor = destination.heads.floor;
    let tip = match store.highest().await? {
        None => None,
        Some(generation) => {
            if let Some((floor, _)) = floor
                && generation.get() < floor
            {
                return Err(HeadRefusal::new(
                    target,
                    Refused::RolledBack {
                        found: Some(generation.get()),
                        floor,
                    },
                )
                .into());
            }
            if prune
                && let Some((floor, _)) = floor
                && generation.get() > floor
            {
                prune_tip(store, key, ident, generation, floor).await?
            } else {
                if generation.get() > GENERATION_MAX.unsigned_abs() {
                    return Err(anyhow!(
                        "{target} holds head {generation}, past every generation this backup \
                     publishes: it is not a head of this catalog"
                    ));
                }
                Some(read_tip(store, key, generation, ident, target).await?)
            }
        }
    };
    fence(target, floor, tip.as_ref(), |generation| {
        catalog.head_evidence(destination.id, generation)
    })?;
    Ok(tip)
}

// Prune passes objects in the place of heads that are conclusively no heads
// of this backup. One extra name tells whether the read limit hid a tip.
async fn prune_tip(
    store: &Store,
    key: &CatalogKey,
    ident: [u8; 16],
    generation: Generation,
    floor: u64,
) -> Result<Option<Tip>> {
    const LIMIT: usize = 64;
    // The usual case costs one read and no second listing.
    if let Some(tip) = checked_tip(store, key, ident, generation).await? {
        return Ok(Some(tip));
    }
    #[cfg(test)]
    super::prune::fault::check(super::prune::fault::Point::BeforeHeadNames)?;
    let page = std::sync::Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
    let names = page.clone();
    store
        .head_names(move |name| {
            let name = name.context("a head name could not be examined")?;
            if name.get() >= floor {
                let mut page = names
                    .lock()
                    .map_err(|_| anyhow!("head names unavailable"))?;
                page.insert(name);
                if page.len() > LIMIT + 1 {
                    page.pop_first();
                }
            }
            Ok(())
        })
        .await?;
    let page = std::sync::Arc::into_inner(page)
        .context("head names still held")?
        .into_inner()
        .map_err(|_| anyhow!("head names unavailable"))?;
    anyhow::ensure!(
        page.last() == Some(&generation),
        "the highest head changed during listing"
    );
    let more = page.len() > LIMIT;
    // The highest name was read above and counts toward the limit.
    for name in page.into_iter().rev().take(LIMIT).skip(1) {
        if let Some(tip) = checked_tip(store, key, ident, name).await? {
            return Ok(Some(tip));
        }
    }
    anyhow::ensure!(
        !more,
        "64 objects in the place of heads at or above the floor are no heads of this backup and \
         more remain: remove them by hand"
    );
    Ok(None)
}

async fn checked_tip(
    store: &Store,
    key: &CatalogKey,
    ident: [u8; 16],
    generation: Generation,
) -> Result<Option<Tip>> {
    let object = ObjectKey::Head(generation);
    // A head of either format: the store tells the length, the read is exact.
    let len = stored_len(store, &object).await;
    let bytes = Scratch::new(std::env::temp_dir()).bounded_spool(HEAD_MAX);
    let (spool, tag) = match Box::pin(store.get_whole_tagged_into(&object, len, bytes)).await {
        Ok(found) => found,
        Err(error) if error.is::<OtherLength>() => return Ok(None),
        Err(error) => return Err(error.context(format!("head {generation} is unreadable"))),
    };
    let blob = spool.finish();
    let mut bytes = vec![0; usize::try_from(len)?];
    anyhow::ensure!(
        blob.read_at(&mut bytes, 0)? == bytes.len(),
        "head {generation} is unreadable"
    );
    if let Ok(authenticated) = Head::authenticate(key, &bytes) {
        let head = authenticated.bind(generation, ident)?;
        anyhow::ensure!(
            generation.get() <= GENERATION_MAX.unsigned_abs(),
            "head {generation} is past every generation this backup publishes"
        );
        return Ok(Some(Tip {
            generation,
            image_commitment: head.image_commitment,
            digest: *blake3::hash(&bytes).as_bytes(),
        }));
    }
    anyhow::ensure!(
        store.confirms_other(&object, len, tag).await?,
        "head {generation} could not be read conclusively"
    );
    Ok(None)
}

async fn read_tip(
    store: &Store,
    key: &CatalogKey,
    generation: Generation,
    ident: [u8; 16],
    target: &str,
) -> Result<Tip> {
    let object = ObjectKey::Head(generation);
    let bytes = store
        .get_whole(&object, stored_len(store, &object).await)
        .await
        .map_err(|err| anyhow!("{target}: head {generation}: {err:#}"))?;
    let head = Head::decode(key, &bytes, generation, ident)
        .map_err(|err| anyhow!("{target}: head {generation}: {err:#}"))?;
    Ok(Tip::from_head(&head, *blake3::hash(&bytes).as_bytes()))
}

/// The newest head at a destination, as the fence compares it with what the
/// catalog knows of the destination.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Seen {
    pub(crate) generation: u64,
    /// The BLAKE3 of its bytes; none when the object in its place is not of
    /// the length of a head.
    pub(crate) digest: Option<[u8; 32]>,
    /// Its image commitment, once its tag was checked with the catalog key.
    pub(crate) image_commitment: Option<[u8; 32]>,
}

impl From<&Tip> for Seen {
    fn from(tip: &Tip) -> Self {
        Self {
            generation: tip.generation.get(),
            digest: Some(tip.digest),
            image_commitment: Some(tip.image_commitment),
        }
    }
}

/// What the fence makes of the newest head at a destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Fenced {
    /// There is none, and none is on record.
    Empty,
    /// The head on record.
    OnRecord,
    /// Above the floor: a head this catalog made there.
    Ours,
    /// Above the floor: a head of the catalog this one was recovered from,
    /// published there too (its image commitment is the one recovered).
    Sibling,
    /// Above the floor, and not a head this catalog made there: only its
    /// image commitment, once its tag is checked, tells whether it is a
    /// sibling.
    Unauthenticated,
    /// It is not to be taken.
    Refused(Refused),
}

/// Why the fence refuses the newest head at a destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refused {
    /// None (`found`), or one below the floor: the destination was rolled
    /// back, or an older copy of it was put in its place.
    RolledBack { found: Option<u64>, floor: u64 },
    /// Another head at the generation on record.
    Replaced { generation: u64 },
    /// An authenticated head above the floor that this catalog did not
    /// publish: another catalog of the backup published there.
    Newer { generation: u64 },
    /// An object above the floor, in the place of a head, that is not a head
    /// of this destination.
    NotAHead { generation: u64 },
}

impl Refused {
    pub(crate) const fn report_reason(self) -> &'static str {
        match self {
            Self::RolledBack { .. } => "Destination catalog was rolled back",
            Self::Replaced { .. } => "Destination catalog head was replaced",
            Self::Newer { .. } => "Destination holds a newer catalog",
            Self::NotAHead { .. } => "Destination holds an invalid catalog head",
        }
    }

    /// The refusal of `target`, in words, with what to do about it.
    pub(crate) fn told(self, target: &str) -> String {
        match self {
            Self::RolledBack { found, floor } => {
                let found = found.map_or_else(|| "no head".to_string(), |at| format!("head {at}"));
                format!(
                    "{target} holds {found}, below generation {floor} of the catalog that was \
                     there: it was rolled back, or an older copy of it was put in its place. Do \
                     not take it as it is before you know why: check it (`backup verify`), look \
                     at the other destinations and, where the provider keeps the versions of \
                     objects, at their history there. Only for a disk known to be lost or \
                     replaced, remove the destination (`backup edit --rm-to`) and add it again \
                     (`--to`) to take it as it is now"
                )
            }
            Self::Replaced { generation } => format!(
                "{target}: head {generation} is not the one on record: another host published \
                 there, or it was replaced. Find out why before anything is written there: check \
                 it (`backup verify`) and look at the other destinations"
            ),
            Self::Newer { generation } => format!(
                "{target} holds generation {generation} of the catalog, newer than this catalog \
                 knows of: a head that is authentic for this backup and that this catalog did \
                 not publish. Either this catalog is stale (another host, or this one before it was \
                 recovered from an older publication, published there), or someone who holds \
                 the backup's keys wrote it. Most likely another host writes this backup now. \
                 Never run two hosts on one backup: they stop each other, and each one's \
                 versions are lost to the other. If you know which host published it and that \
                 host is yours and sound, then to go on from this host, recover the newer \
                 catalog (`backup recover <name> --from {target}` into an empty configuration \
                 directory: it shows the generation, latest version and time before it installs \
                 anything) and stop the runs of the other host for good; to go on from the \
                 other host, stop the runs of this one. If you do not know, do not recover it: \
                 code on a compromised host publishes heads that authenticate too (see \
                 \"After an attack\" in the README). If this catalog was recovered on purpose \
                 from an older generation, the heads above that generation at this destination \
                 (the objects `heads/<generation>` in the backup's namespace there) have to be \
                 gone before it is written again: removed by hand on a disk, hidden by an \
                 administrator at S3 (a delete without a version ID, which on a versioned bucket \
                 keeps the version). Removing the destination and adding it again does not \
                 help: the head stays unknown to this catalog"
            ),
            Self::NotAHead { generation } => format!(
                "{target}: what is in the place of head {generation} is not a head of this \
                 destination of the backup. Find out what put it there (where the provider \
                 keeps the versions of objects, from its history there). `backup run` and \
                 `backup verify --repair` refuse this destination, with the error of the read \
                 or of the tag, until that object is removed or the right head is back in its \
                 place"
            ),
        }
    }
}

/// A destination refused by the fence.
#[derive(Debug)]
pub(crate) struct HeadRefusal {
    target: String,
    refused: Refused,
}

impl HeadRefusal {
    fn new(target: &str, refused: Refused) -> Self {
        Self {
            target: target.to_string(),
            refused,
        }
    }
}

impl std::fmt::Display for HeadRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.refused.told(&self.target))
    }
}

impl std::error::Error for HeadRefusal {}

/// The generation of the head that `err`, a refusal of [`admit`] or
/// [`pin_and_fence`], found newer than this catalog knows of: another
/// catalog of the backup published there. None for any other refusal.
pub(crate) fn newer_head(err: &anyhow::Error) -> Option<u64> {
    match head_refusal(err)? {
        Refused::Newer { generation } => Some(generation),
        Refused::RolledBack { .. } | Refused::Replaced { .. } | Refused::NotAHead { .. } => None,
    }
}

fn head_refusal(err: &anyhow::Error) -> Option<Refused> {
    err.downcast_ref::<HeadRefusal>()
        .or_else(|| {
            err.downcast_ref::<Identified>()
                .and_then(|identified| identified.error.downcast_ref::<HeadRefusal>())
        })
        .map(|refusal| refusal.refused)
}

/// A short admission failure suitable for a machine-readable report.
pub(crate) fn admission_reason(err: &anyhow::Error) -> &'static str {
    if crate::storage::not_mounted(err) {
        "Disk destination is absent"
    } else if let Some(marker) = err.downcast_ref::<NotOnRecord>() {
        marker.report_reason()
    } else if let Some(refusal) = head_refusal(err) {
        refusal.report_reason()
    } else {
        "Destination could not be admitted"
    }
}

/// What the newest head at a destination, `seen` (none when there is none),
/// is to a catalog that knows the `floor` of the destination: at the floor
/// it is the head on record, above it a head this catalog made or one of the
/// catalog it was recovered from (`evidence`), never below it, and never none
/// once there was one. Admission and a check both judge by this.
///
/// # Errors
/// Returns an error if `evidence` cannot be read.
pub(crate) fn judge(
    floor: Option<(u64, [u8; 32])>,
    seen: Option<Seen>,
    evidence: impl FnOnce(u64) -> Result<crate::db::sqlite::HeadEvidence>,
) -> Result<Fenced> {
    let Some(seen) = seen else {
        return Ok(match floor {
            None => Fenced::Empty,
            Some((floor, _)) => Fenced::Refused(Refused::RolledBack { found: None, floor }),
        });
    };
    let generation = seen.generation;
    match floor {
        Some((floor, _)) if generation < floor => Ok(Fenced::Refused(Refused::RolledBack {
            found: Some(generation),
            floor,
        })),
        Some((floor, digest)) if generation == floor => Ok(if seen.digest == Some(digest) {
            Fenced::OnRecord
        } else {
            Fenced::Refused(Refused::Replaced { generation })
        }),
        _ => {
            let Some(digest) = seen.digest else {
                return Ok(Fenced::Refused(Refused::NotAHead { generation }));
            };
            let known = evidence(generation)?;
            if known.ours == Some(digest) {
                return Ok(Fenced::Ours);
            }
            Ok(match seen.image_commitment {
                None => Fenced::Unauthenticated,
                Some(image) if known.ours.is_none() && known.image_commitment == Some(image) => {
                    Fenced::Sibling
                }
                Some(_) => Fenced::Refused(Refused::Newer { generation }),
            })
        }
    }
}

/// Whether the tip of a destination, authenticated, may be taken as the one
/// on record (see [`judge`]).
fn fence(
    target: &str,
    floor: Option<(u64, [u8; 32])>,
    tip: Option<&Tip>,
    evidence: impl FnOnce(u64) -> Result<crate::db::sqlite::HeadEvidence>,
) -> Result<()> {
    let refused = match judge(floor, tip.map(Seen::from), evidence)? {
        Fenced::Empty | Fenced::OnRecord | Fenced::Ours | Fenced::Sibling => return Ok(()),
        Fenced::Refused(refused) => refused,
        // A tip is authenticated: its commitment is known. Should it not be,
        // it is no head that can be taken.
        Fenced::Unauthenticated => Refused::NotAHead {
            generation: tip.map_or(0, |tip| tip.generation.get()),
        },
    };
    Err(HeadRefusal::new(target, refused).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        db::sqlite::HeadEvidence,
        engine::{
            create::{CreateBackupRequest, created as create},
            edit::{AskPhrase, EditBackupRequest, edit},
            testing::{TempRoot, make_namespace, namespace_dir, set_destinations},
            wkey,
        },
        storage::{DestinationKind, Generation, Namespace},
    };
    use std::{
        fs,
        path::{Path, PathBuf},
    };
    use zeroize::Zeroizing;

    /// A backup `t` with two local destinations, `one` and `two`.
    struct Fixture {
        tmp: TempRoot,
        cfg: PathBuf,
        phrase: String,
        dests: [PathBuf; 2],
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let tmp = TempRoot::new()?;
            let cfg = tmp.path().join("cfg");
            let src = tmp.path().join("src");
            crate::engine::create::make_config_dir(&cfg)?;
            fs::create_dir_all(&src)?;
            let dests = [tmp.path().join("one"), tmp.path().join("two")];
            let created = create(CreateBackupRequest {
                retention: Vec::new(),
                name: "t".to_string(),
                config_dir: cfg.clone(),
                directories: vec![src],
                files: Vec::new(),
                destinations: dests
                    .iter()
                    .map(|dest| dest.to_string_lossy().into_owned())
                    .collect(),
            })?;
            Ok(Self {
                tmp,
                cfg,
                phrase: created.recovery_phrase,
                dests,
            })
        }

        fn catalog(&self) -> Result<SqliteCatalog> {
            SqliteCatalog::open_to_read(&self.cfg.join("t.db"))
        }

        fn key(&self) -> Result<std::sync::Arc<CatalogKey>> {
            Ok(wkey::cached_keys(&self.cfg, "t")?.catalog_key)
        }

        fn dest(&self, index: usize) -> Result<&PathBuf> {
            self.dests
                .get(index)
                .ok_or_else(|| anyhow!("no destination {index}"))
        }

        /// The record of the destination at `path`.
        fn record(&self, path: &Path) -> Result<Destination> {
            let target = path.to_string_lossy();
            self.catalog()?
                .destinations()?
                .into_iter()
                .find(|destination| destination.target == target)
                .ok_or_else(|| anyhow!("{target} is not configured"))
        }

        fn store(&self, path: &Path) -> Result<Store> {
            let namespace = Namespace::of(&self.catalog()?.public_key()?);
            Store::open(
                DestinationKind::Filesystem,
                &path.to_string_lossy(),
                &namespace,
            )?
            .ok_or_else(|| anyhow!("no store"))
        }

        /// Admit the destination at `path` as `run` does.
        async fn admit(&self, path: &Path) -> Result<Admitted> {
            admit(
                &SqliteCatalog::open(&self.cfg.join("t.db"))?,
                &self.record(path)?,
                &self.store(path)?,
                &*self.key()?,
            )
            .await
        }

        /// Put `bytes` at the destination at `path` as head `generation`.
        async fn put_head(&self, path: &Path, generation: u64, bytes: Vec<u8>) -> Result<()> {
            self.store(path)?
                .create_spooled(
                    &ObjectKey::Head(Generation::new(generation)?),
                    &Spooled::of(bytes),
                )
                .await
        }

        fn head(&self, generation: u64, destination: [u8; 16]) -> Result<Vec<u8>> {
            Head {
                generation: Generation::new(generation)?,
                version: 1,
                destination,
                manifest: crate::utils::hash::BlobDigest {
                    len: 4096,
                    hash: [5; 32],
                },
                image_commitment: [6; 32],
            }
            .encode(&*self.key()?, &[])
        }

        fn edit(&self, add: &[&Path], ask: Option<AskPhrase>) -> Result<()> {
            edit(EditBackupRequest {
                retention: Vec::new(),
                name: "t".to_string(),
                config_dir: self.cfg.clone(),
                add_directories: Vec::new(),
                add_files: Vec::new(),
                add_destinations: add
                    .iter()
                    .map(|path| path.to_string_lossy().into_owned())
                    .collect(),
                remove_directories: Vec::new(),
                remove_files: Vec::new(),
                remove_destinations: Vec::new(),
                remove_destination_ids: Vec::new(),
                size_limits: Vec::new(),
                version_edits: Vec::new(),
                ask_phrase: ask,
            })?;
            Ok(())
        }
    }

    /// The names in `directory`, sorted.
    fn names(directory: &Path) -> Result<Vec<String>> {
        let mut names = fs::read_dir(directory)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    }

    fn refused<T>(result: Result<T>, why: &str) -> Result<()> {
        match result {
            Ok(_) => Err(anyhow!("admitted, expected: {why}")),
            Err(err) if format!("{err:#}").contains(why) => Ok(()),
            Err(err) => Err(anyhow!("{err:#}, expected: {why}")),
        }
    }

    /// A destination is admitted only as it was enrolled: its disk mounted,
    /// with the namespace of the backup and the marker on record in it.
    /// Nothing is made or written where it is refused.
    #[tokio::test]
    async fn a_destination_is_admitted_only_as_it_was_enrolled() -> Result<()> {
        let fx = Fixture::new()?;
        let (one, two) = (fx.dest(0)?, fx.dest(1)?);
        assert_eq!(fx.admit(one).await?.seen, 0);
        fx.admit(two).await?;

        // The disk is taken away: nothing is there, and nothing is made.
        let away = fx.tmp.path().join("away");
        fs::rename(one, &away)?;
        assert!(fx.admit(one).await.is_err());
        assert!(!one.exists());

        // An empty mount point.
        fs::create_dir(one)?;
        assert!(fx.admit(one).await.is_err());
        assert_eq!(names(one)?, Vec::<String>::new());

        // Another disk, with a namespace of the backup and no marker.
        let namespace = make_namespace(one, &fx.catalog()?)?;
        refused(fx.admit(one).await, "holds no marker")?;
        assert_eq!(names(&namespace)?, Vec::<String>::new());

        // The marker of the other destination: the disks are swapped.
        let marker =
            |dest: &Path| -> Result<PathBuf> { Ok(namespace_dir(dest)?.join("destination")) };
        fs::copy(marker(two)?, namespace.join("destination"))?;
        refused(fx.admit(one).await, "swapped")?;
        assert_eq!(names(&namespace)?, ["destination"]);

        // A marker that is not one, or not of this backup.
        fs::write(namespace.join("destination"), [7; MARKER_LEN])?;
        assert!(fx.admit(one).await.is_err());
        fs::write(namespace.join("destination"), [7; 3])?;
        refused(fx.admit(one).await, "cannot be read as a marker")?;
        assert_eq!(names(&namespace)?, ["destination"]);

        // The disk is back.
        fs::remove_dir_all(one)?;
        fs::rename(&away, one)?;
        fx.admit(one).await?;

        Ok(())
    }

    /// The heads at a destination are checked against what the catalog knows
    /// before it is admitted: one this catalog did not publish there, one
    /// published at another destination, one that is not a head, and one past
    /// every generation are refused.
    #[tokio::test]
    async fn heads_that_the_catalog_does_not_know_are_refused() -> Result<()> {
        let fx = Fixture::new()?;
        let (one, two) = (fx.dest(0)?, fx.dest(1)?);
        let ident = fx
            .record(one)?
            .ident
            .ok_or_else(|| anyhow!("not enrolled"))?;
        let other = fx
            .record(two)?
            .ident
            .ok_or_else(|| anyhow!("not enrolled"))?;

        fx.put_head(one, 1, fx.head(1, ident)?).await?;
        refused(fx.admit(one).await, "newer than this catalog knows of")?;

        fx.put_head(one, 2, fx.head(2, other)?).await?;
        refused(fx.admit(one).await, "at another destination")?;

        fx.put_head(
            one,
            3,
            vec![0; crate::engine::catalog_pages::head::head_len(0)],
        )
        .await?;
        assert!(fx.admit(one).await.is_err());

        let past = GENERATION_MAX.unsigned_abs() + 1;
        fx.put_head(one, past, fx.head(past, ident)?).await?;
        refused(fx.admit(one).await, "past every generation")?;

        // The other destination is not held up by it.
        fx.admit(two).await?;

        Ok(())
    }

    /// Heads that cannot all be listed are not taken for none: the
    /// destination is refused until they can be.
    #[tokio::test]
    async fn heads_that_cannot_be_listed_refuse_the_destination() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let fx = Fixture::new()?;
        let one = fx.dest(0)?;
        let heads = namespace_dir(one)?.join("heads");
        fs::create_dir_all(&heads)?;
        fs::set_permissions(&heads, fs::Permissions::from_mode(0o000))?;
        // Whoever may read every directory (root) is not kept out by its mode.
        let kept_out = fs::read_dir(&heads).is_err();
        let admitted = fx.admit(one).await;
        fs::set_permissions(&heads, fs::Permissions::from_mode(0o755))?;
        if kept_out {
            assert!(admitted.is_err(), "admitted without its heads");
        }
        fx.admit(one).await?;
        Ok(())
    }

    /// A head of a publication of this catalog is taken, also of one that was
    /// abandoned here, and it is the floor of the destination from then on:
    /// a destination that loses it is refused. The name of a catalog is no
    /// evidence of anything: one past every generation is not looked at, and
    /// does not raise what was seen there.
    #[tokio::test]
    async fn a_head_that_is_taken_is_the_floor_from_then_on() -> Result<()> {
        let fx = Fixture::new()?;
        let one = fx.dest(0)?;
        let ident = fx
            .record(one)?
            .ident
            .ok_or_else(|| anyhow!("not enrolled"))?;
        let head = fx.head(1, ident)?;
        let digest = *blake3::hash(&head).as_bytes();
        let db = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
        version_one_was_given(&db)?;
        db.execute(
            "INSERT INTO Publications (gen, image_commitment, latest_version, state)
             VALUES (1, zeroblob(32), 1, 'published')",
            [],
        )?;
        db.execute(
            "INSERT INTO PublicationHeads
                 (gen, dest_id, head_digest, manifest_len, manifest_digest, state_digest, state)
             VALUES (1, ?1, ?2, 4096, zeroblob(32), zeroblob(32), 'cancelled')",
            rusqlite::params![fx.record(one)?.id, digest.as_slice()],
        )?;
        fx.put_head(one, 1, head).await?;

        let admitted = fx.admit(one).await?;
        assert_eq!(admitted.seen, 1);
        assert_eq!(fx.record(one)?.heads.floor, Some((1, digest)));
        assert_eq!(fx.record(one)?.heads.acked_gen, 0);

        fs::remove_file(namespace_dir(one)?.join("heads").join("1"))?;
        refused(fx.admit(one).await, "holds no head")?;

        fx.store(fx.dest(1)?)?
            .create_spooled(
                &ObjectKey::CatalogManifest(crate::utils::hash::BlobDigest::of(&[1])),
                &Spooled::of(vec![1]),
            )
            .await?;
        assert_eq!(fx.admit(fx.dest(1)?).await?.seen, 0);

        Ok(())
    }

    /// The rows made by hand here name version 1, so the catalog has to know
    /// that this number has been given out.
    fn version_one_was_given(db: &rusqlite::Connection) -> Result<()> {
        let known = db.execute(
            "UPDATE sqlite_sequence SET seq = max(seq, 1) WHERE name = 'Versions'",
            [],
        )?;
        if known == 0 {
            db.execute(
                "INSERT INTO sqlite_sequence (name, seq) VALUES ('Versions', 1)",
                [],
            )?;
        }
        Ok(())
    }

    /// Record a publication of this catalog at `generation` whose head at
    /// `path` is `head`, as a run that made it would.
    fn publication(fx: &Fixture, path: &Path, generation: u64, head: &[u8]) -> Result<()> {
        let db = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
        version_one_was_given(&db)?;
        db.execute(
            "INSERT INTO Publications (gen, image_commitment, latest_version, state)
             VALUES (?1, zeroblob(32), 1, 'published')",
            [i64::try_from(generation)?],
        )?;
        db.execute(
            "INSERT INTO PublicationHeads
                 (gen, dest_id, head_digest, manifest_len, manifest_digest, state_digest, state)
             VALUES (?1, ?2, ?3, 4096, zeroblob(32), zeroblob(32), 'pending')",
            rusqlite::params![
                i64::try_from(generation)?,
                fx.record(path)?.id,
                blake3::hash(head).as_bytes().as_slice()
            ],
        )?;
        Ok(())
    }

    /// A destination that serves an older genuine head of this catalog, the
    /// newer ones taken away, is refused for it: the floor is the newest head
    /// that was taken there, and it is not lowered. The advice is to find out
    /// why before taking it as it is.
    #[tokio::test]
    async fn a_head_below_the_floor_is_refused() -> Result<()> {
        let fx = Fixture::new()?;
        let one = fx.dest(0)?;
        let ident = fx
            .record(one)?
            .ident
            .ok_or_else(|| anyhow!("not enrolled"))?;
        for generation in [1, 2] {
            let head = fx.head(generation, ident)?;
            publication(&fx, one, generation, &head)?;
            fx.put_head(one, generation, head).await?;
        }
        assert_eq!(fx.admit(one).await?.seen, 2);
        let floor = fx.record(one)?.heads.floor;

        fs::remove_file(namespace_dir(one)?.join("heads").join("2"))?;
        let Err(err) = fx.admit(one).await else {
            return Err(anyhow!("an older genuine head was taken"));
        };
        let told = format!("{err:#}");
        assert!(told.contains("holds head 1, below generation 2"), "{told}");
        assert!(told.contains("`backup verify`"), "{told}");
        assert!(told.find("verify") < told.find("--rm-to"), "{told}");
        assert_eq!(newer_head(&err), None);
        assert_eq!(fx.record(one)?.heads.floor, floor);
        Ok(())
    }

    /// A head newer than the catalog knows of is told apart from every other
    /// refusal, through the refusal of a destination that holds its marker.
    /// The advice does not take this catalog for the stale one: it gives both
    /// explanations, and, in this order, never running two hosts on one
    /// backup, recovering the newer catalog to go on from this host and
    /// stopping the other one, and removing the newer heads by hand after a
    /// deliberate older recovery; never removing the destination and adding
    /// it again.
    #[tokio::test]
    async fn a_newer_head_is_told_apart() -> Result<()> {
        let fx = Fixture::new()?;
        let one = fx.dest(0)?;
        let ident = fx
            .record(one)?
            .ident
            .ok_or_else(|| anyhow!("not enrolled"))?;
        fx.put_head(one, 4, fx.head(4, ident)?).await?;
        let Err(err) = fx.admit(one).await else {
            return Err(anyhow!("a head this catalog does not know was taken"));
        };
        assert_eq!(newer_head(&err), Some(4));
        assert!(identified_store(&err).is_some());
        let told = format!("{err:#}");
        assert!(!told.contains("is the stale one"), "{told}");
        assert!(told.contains("Either this catalog is stale"), "{told}");
        assert!(told.contains("holds the backup's keys"), "{told}");
        let steps = [
            "another host writes this backup now",
            "Never run two hosts on one backup",
            &format!("`backup recover <name> --from {}`", one.display()),
            "into an empty configuration directory",
            "stop the runs of the other host",
            "If you do not know, do not recover it",
            "After an attack",
            "removed by hand",
        ]
        .map(|step| told.find(step));
        assert!(steps.iter().all(Option::is_some), "{told}");
        assert!(steps.is_sorted(), "{told}");
        assert!(told.contains("does not help"), "{told}");
        assert!(!told.contains("--rm-to"), "{told}");
        assert_eq!(newer_head(&anyhow!("{told}")), None);
        Ok(())
    }

    /// What is not a head in the place of one is told with what to do: find
    /// out what put it there, and that the destination stays refused until
    /// it is removed by hand.
    #[test]
    fn what_is_not_a_head_is_told_with_advice() {
        let told = Refused::NotAHead { generation: 7 }.told("/mnt/d");
        assert!(
            told.starts_with("/mnt/d: what is in the place of head 7 is not a head"),
            "{told}"
        );
        assert!(told.contains("Find out what put it there"), "{told}");
        assert!(
            told.contains("until that object is removed or the right head is back"),
            "{told}"
        );
    }

    /// A destination refused for what it holds (its marker is its own) gives
    /// its store held to the namespace where the marker was found: what is
    /// looked at there after the refusal is on that disk, also once its path
    /// leads to another one; any other refusal gives none.
    #[tokio::test]
    async fn a_refusal_for_what_is_held_keeps_the_disk_it_looked_at() -> Result<()> {
        let fx = Fixture::new()?;
        let (one, two) = (fx.dest(0)?, fx.dest(1)?);
        let ident = fx
            .record(one)?
            .ident
            .ok_or_else(|| anyhow!("not enrolled"))?;
        fx.put_head(one, 1, fx.head(1, ident)?).await?;
        let Err(err) = fx.admit(one).await else {
            return Err(anyhow!("a head this catalog does not know was taken"));
        };
        let store = identified_store(&err).ok_or_else(|| anyhow!("not identified"))?;

        let aside = fx.tmp.path().join("aside");
        fs::rename(one, &aside)?;
        fs::rename(two, one)?;
        fs::rename(&aside, two)?;
        let found = read_marker(&*fx.key()?, &read_marker_bytes(&store).await?)?;
        assert_eq!(found, ident);
        // The disk at its path now is the other one: refused for its marker.
        let Err(err) = fx.admit(one).await else {
            return Err(anyhow!("a swapped disk was admitted"));
        };
        assert!(identified_store(&err).is_none());

        Ok(())
    }

    /// A destination that is added again is enrolled with the marker it has,
    /// also one that an enrollment that was stopped before the catalog
    /// recorded it left: the identity is the one in the marker.
    #[test]
    fn a_marker_that_is_there_is_adopted() -> Result<()> {
        let fx = Fixture::new()?;
        let (one, two) = (fx.dest(0)?, fx.dest(1)?);
        let ident = fx.record(one)?.ident;
        set_destinations(&fx.cfg, "t", &[two])?;
        set_destinations(&fx.cfg, "t", &[two, one])?;
        assert_eq!(fx.record(one)?.ident, ident);

        // An enrollment that wrote its marker and stopped.
        let three = fx.tmp.path().join("three");
        let target = three.to_string_lossy().into_owned();
        let made = crate::engine::create::make_destination_directories(
            &fx.cfg,
            [&target],
            &[],
            &Namespace::of(&fx.catalog()?.public_key()?),
        )?;
        let written = enroll(
            made,
            &*fx.key()?,
            &[],
            &Retentions::default(),
            OnFailure::Keep,
        )?;
        set_destinations(&fx.cfg, "t", &[two, one, &three])?;
        assert_eq!(
            fx.record(&three)?.ident,
            written.idents.get(&target).copied()
        );

        Ok(())
    }

    /// The marker is written in the namespace that was made, not wherever the
    /// destination's path leads by the time it is written: here another
    /// directory is put in its place in between.
    #[test]
    fn the_marker_goes_where_the_namespace_was_made() -> Result<()> {
        let fx = Fixture::new()?;
        let namespace = Namespace::of(&fx.catalog()?.public_key()?);
        let three = fx.tmp.path().join("three");
        let target = three.to_string_lossy().into_owned();
        let made = crate::engine::create::make_destination_directories(
            &fx.cfg,
            [&target],
            &[],
            &namespace,
        )?;

        let away = fx.tmp.path().join("away");
        fs::rename(&three, &away)?;
        fs::create_dir_all(three.join(namespace.as_str()))?;
        enroll(
            made,
            &*fx.key()?,
            &[],
            &Retentions::default(),
            OnFailure::Keep,
        )?;

        assert!(away.join(namespace.as_str()).join("destination").exists());
        assert!(!three.join(namespace.as_str()).join("destination").exists());

        Ok(())
    }

    /// A disk that holds the marker of a destination of the backup is that
    /// destination, or a copy of it: it is not added as another one. Nor is
    /// a namespace with heads of the backup but no marker.
    #[test]
    fn a_copy_of_a_destination_is_not_added_as_another() -> Result<()> {
        let fx = Fixture::new()?;
        let one = fx.dest(0)?;
        let namespace = Namespace::of(&fx.catalog()?.public_key()?);
        let copy = fx.tmp.path().join("copy");
        fs::create_dir_all(copy.join(namespace.as_str()))?;
        fs::copy(
            namespace_dir(one)?.join("destination"),
            copy.join(namespace.as_str()).join("destination"),
        )?;
        let before = fx.catalog()?.configured_destinations()?;
        refused(fx.edit(&[&copy], None), "or a copy of it")?;
        assert_eq!(fx.catalog()?.configured_destinations()?, before);

        let headed = fx.tmp.path().join("headed");
        fs::create_dir_all(headed.join(namespace.as_str()))?;
        let ident = fx
            .record(one)?
            .ident
            .ok_or_else(|| anyhow!("not enrolled"))?;
        let bytes = fx.head(1, ident)?;
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        runtime.block_on(fx.put_head(&headed, 1, bytes))?;
        refused(fx.edit(&[&headed], None), "but no marker")?;
        assert!(!headed.join(namespace.as_str()).join("destination").exists());
        assert_eq!(fx.catalog()?.configured_destinations()?, before);

        Ok(())
    }

    #[test]
    fn a_manifest_or_piece_without_a_marker_prevents_enrollment() -> Result<()> {
        let fx = Fixture::new()?;
        let namespace = Namespace::of(&fx.catalog()?.public_key()?);
        let before = fx.catalog()?.configured_destinations()?;
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        let bytes = Spooled::of(b"sealed pages".to_vec());
        let digest = bytes.digest();
        for (name, key) in [
            ("manifest", ObjectKey::CatalogManifest(digest)),
            ("piece", ObjectKey::CatalogPiece(digest)),
        ] {
            let target = fx.tmp.path().join(name);
            let at = target.join(namespace.as_str());
            fs::create_dir_all(&at)?;
            runtime.block_on(fx.store(&target)?.create_spooled(&key, &bytes))?;
            refused(
                fx.edit(&[&target], None),
                "it holds publication objects of this backup but no marker: it is not a \
                 destination this backup can take as a new one",
            )?;
            assert!(!at.join("destination").exists());
            assert_eq!(fx.catalog()?.configured_destinations()?, before);
        }
        Ok(())
    }

    /// Adding a local destination needs the catalog key: from the key cache,
    /// without asking, or from the phrase when the cache is not there. Where
    /// nothing can be asked, a missing cache is an error before anything is
    /// made. A bucket needs no key.
    #[test]
    fn adding_a_local_destination_needs_the_key() -> Result<()> {
        let fx = Fixture::new()?;
        let three = fx.tmp.path().join("three");
        fx.edit(&[&three], None)?;
        assert!(fx.record(&three)?.ident.is_some());

        fs::remove_file(wkey::wkey_path(&fx.cfg, "t"))?;
        // An S3 destination needs it too: its marker is written.
        refused(
            fx.edit(&[Path::new("s3://mock/bucket/t")], None),
            "cannot be asked for here",
        )?;
        let four = fx.tmp.path().join("four");
        refused(fx.edit(&[&four], None), "cannot be asked for here")?;
        assert!(!four.exists());

        let wrong = Zeroizing::new(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon about"
                .to_string(),
        );
        refused(
            fx.edit(&[&four], Some(Box::new(move || Ok(wrong)))),
            "Incorrect mnemonic",
        )?;
        assert!(!four.exists());

        let phrase = Zeroizing::new(fx.phrase.clone());
        fx.edit(&[&four], Some(Box::new(move || Ok(phrase))))?;
        assert!(fx.record(&four)?.ident.is_some());
        assert!(wkey::wkey_path(&fx.cfg, "t").exists());

        Ok(())
    }

    /// A disk with the marker of a destination on record is refused, and the
    /// one on record is named by its label: a stored target that does not
    /// parse is not shown.
    #[test]
    fn a_copy_of_a_destination_is_refused_by_its_label() -> Result<()> {
        let fx = Fixture::new()?;
        let [one, _] = &fx.dests;
        let copy = fx.tmp.path().join("copy");
        let copied = std::process::Command::new("cp")
            .arg("-a")
            .arg(one)
            .arg(&copy)
            .status()?;
        assert!(copied.success());
        rusqlite::Connection::open(fx.cfg.join("t.db"))?.execute_batch(&format!(
            "UPDATE Destinations SET kind = 's3', target = 's3://bad/bucket?CANARY'
             WHERE target = '{}';",
            one.to_string_lossy(),
        ))?;
        let Err(err) = fx.edit(&[&copy], None) else {
            return Err(anyhow!("a copy of a destination was added"));
        };
        let shown = format!("{err:#}");
        assert!(
            shown.contains("it is the destination S3 destination #"),
            "{shown}"
        );
        assert!(!shown.contains("CANARY"), "{shown}");
        Ok(())
    }

    fn tip(generation: u64, digest: u8, catalog: u8) -> Result<Tip> {
        Ok(Tip {
            generation: Generation::new(generation)?,
            image_commitment: [catalog; 32],
            digest: [digest; 32],
        })
    }

    fn evidence(ours: Option<u8>, image: Option<u8>) -> HeadEvidence {
        HeadEvidence {
            ours: ours.map(|byte| [byte; 32]),
            image_commitment: image.map(|byte| [byte; 32]),
        }
    }

    fn seen(generation: u64, digest: Option<u8>, image: Option<u8>) -> Seen {
        Seen {
            generation,
            digest: digest.map(|byte| [byte; 32]),
            image_commitment: image.map(|byte| [byte; 32]),
        }
    }

    /// Every outcome of the fence comes from the digest, the floor and what
    /// the catalog knows of the generation alone: a head above the floor
    /// that is not this catalog's waits for its image commitment, and an
    /// object of another length is no head.
    #[test]
    fn the_fence_judges_from_digests_and_evidence_alone() -> Result<()> {
        let floor = Some((3, [7; 32]));
        let none = |_| Ok(HeadEvidence::default());
        let asked = |_| Err(anyhow!("evidence was read"));
        assert_eq!(judge(None, None, asked)?, Fenced::Empty);
        assert_eq!(
            judge(floor, None, asked)?,
            Fenced::Refused(Refused::RolledBack {
                found: None,
                floor: 3
            })
        );
        assert_eq!(
            judge(floor, Some(seen(2, Some(7), None)), asked)?,
            Fenced::Refused(Refused::RolledBack {
                found: Some(2),
                floor: 3
            })
        );
        assert_eq!(
            judge(floor, Some(seen(3, Some(7), None)), asked)?,
            Fenced::OnRecord
        );
        for digest in [Some(8), None] {
            assert_eq!(
                judge(floor, Some(seen(3, digest, None)), asked)?,
                Fenced::Refused(Refused::Replaced { generation: 3 })
            );
        }
        assert_eq!(
            judge(floor, Some(seen(4, None, None)), asked)?,
            Fenced::Refused(Refused::NotAHead { generation: 4 })
        );
        let ours = |_| Ok(evidence(Some(8), None));
        assert_eq!(
            judge(floor, Some(seen(4, Some(8), None)), ours)?,
            Fenced::Ours
        );
        assert_eq!(
            judge(floor, Some(seen(4, Some(9), None)), ours)?,
            Fenced::Unauthenticated
        );
        assert_eq!(
            judge(floor, Some(seen(4, Some(9), Some(5))), ours)?,
            Fenced::Refused(Refused::Newer { generation: 4 })
        );
        let sibling = |_| Ok(evidence(None, Some(5)));
        assert_eq!(
            judge(floor, Some(seen(4, Some(9), Some(5))), sibling)?,
            Fenced::Sibling
        );
        assert_eq!(
            judge(floor, Some(seen(4, Some(9), Some(6))), sibling)?,
            Fenced::Refused(Refused::Newer { generation: 4 })
        );
        assert_eq!(
            judge(None, Some(seen(1, Some(9), Some(6))), none)?,
            Fenced::Refused(Refused::Newer { generation: 1 })
        );
        Ok(())
    }

    #[test]
    fn publication_state_fences_paged_heads_by_exact_evidence_or_recovered_image() -> Result<()> {
        let tip = Tip {
            generation: Generation::new(2)?,
            image_commitment: [4; 32],
            digest: [7; 32],
        };
        let floor = Some((1, [3; 32]));
        fence("/d", floor, Some(&tip), |_| Ok(evidence(Some(7), None)))?;
        assert!(fence("/d", floor, Some(&tip), |_| Ok(evidence(None, Some(5)))).is_err());
        fence("/d", floor, Some(&tip), |_| {
            Ok(HeadEvidence {
                image_commitment: Some([4; 32]),
                ..HeadEvidence::default()
            })
        })?;
        assert!(
            fence("/d", floor, Some(&tip), |_| Ok(HeadEvidence {
                image_commitment: Some([4; 32]),
                ..evidence(Some(8), None)
            }))
            .is_err()
        );
        Ok(())
    }

    /// The fence takes a destination with no history, the head on record at
    /// the floor, and above it a head of its own or of a catalog it
    /// published; it refuses a tip below the floor, none once there was one,
    /// another head at the floor, and a head above it that it does not know.
    #[test]
    fn the_fence_takes_only_what_the_catalog_knows() -> Result<()> {
        let none = |_| Ok(HeadEvidence::default());
        let refused = |result: Result<()>, why: &str| match result {
            Ok(()) => Err(anyhow!("admitted, expected: {why}")),
            Err(err) if err.to_string().contains(why) => Ok(()),
            Err(err) => Err(anyhow!("{err:#}, expected: {why}")),
        };

        fence("/d", None, None, none)?;
        refused(fence("/d", Some((3, [7; 32])), None, none), "holds no head")?;
        refused(
            fence("/d", Some((3, [7; 32])), Some(&tip(2, 7, 0)?), none),
            "below generation 3",
        )?;
        fence("/d", Some((3, [7; 32])), Some(&tip(3, 7, 0)?), none)?;
        refused(
            fence("/d", Some((3, [7; 32])), Some(&tip(3, 8, 0)?), none),
            "not the one on record",
        )?;
        for floor in [None, Some((3, [7; 32]))] {
            refused(
                fence("/d", floor, Some(&tip(4, 8, 9)?), none),
                "newer than this catalog knows of",
            )?;
            fence("/d", floor, Some(&tip(4, 8, 9)?), |_| {
                Ok(evidence(Some(8), None))
            })?;
            fence("/d", floor, Some(&tip(4, 8, 9)?), |_| {
                Ok(evidence(None, Some(9)))
            })?;
            refused(
                fence("/d", floor, Some(&tip(4, 8, 9)?), |_| {
                    Ok(evidence(Some(5), Some(6)))
                }),
                "newer than this catalog knows of",
            )?;
        }

        Ok(())
    }
}
