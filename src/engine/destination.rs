//! Enroll new destinations without replacing existing markers. Before writes,
//! admit the enrolled marker and head under the same fence as publication,
//! then check the bucket's retention and conditional-create contract.

use crate::{
    db::sqlite::{Destination, Idents, SqliteCatalog},
    engine::{format1, lock::CatalogLock},
    format1::{
        marker::{MARKER_LEN, Marker},
        sign::FounderIdentity,
    },
    storage::{BlobStore, CatalogObjects, ObjectKey, Store, retention::Retention, spool::Spooled},
};
use anyhow::{Context, Result, anyhow};
use std::sync::Arc;

/// One create-only probe per bucket and command, at enrollment or at the
/// first write admission.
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
    identity: &FounderIdentity,
    active: &[Kept],
    retention: &Retentions<'_>,
    on_failure: OnFailure,
) -> Result<Enrollment> {
    enroll_written(made, identity, active, retention, on_failure).map(|(enrolled, _)| enrolled)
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
    lock: &Arc<CatalogLock>,
    checked: Vec<(&Destination, Option<Retention>)>,
) -> Result<()> {
    if checked.is_empty() {
        return Ok(());
    }
    on_a_thread(async {
        for (destination, retention) in checked {
            let label = destination.label();
            let admitted = format1::admit(catalog, lock.clone(), destination)
                .await
                .map_err(|err| anyhow!("Cannot change the retention of {label}: {err:#}"))?;
            if retention.is_some() {
                admitted
                    .store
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
    pub by_marker: std::collections::BTreeMap<
        [u8; 16],
        (&'a SqliteCatalog, &'a Arc<CatalogLock>, &'a Destination),
    >,
}

impl Retentions<'_> {
    /// Never carry records to a new location on the strength of the marker
    /// alone. Check the recorded head there and use that same pinned store.
    async fn resolve(
        &self,
        target: &str,
        store: Store,
        ident: Option<[u8; 16]>,
    ) -> Result<(Store, Option<Retention>)> {
        let requested = self.by_target.get(target).copied();
        if let Some(&(catalog, lock, row)) = ident.as_ref().and_then(|id| self.by_marker.get(id)) {
            let mut here = row.clone();
            here.target = target.to_owned();
            here.kind = crate::storage::DestinationKind::of_target(target);
            let admitted = format1::admit(catalog, lock.clone(), &here).await?;
            return Ok((admitted.store, requested.unwrap_or(row.retention)));
        }
        Ok((store, requested.flatten()))
    }
}

/// [`enroll`], with the markers written now, which a `new` takes back if it
/// fails before its catalog is in place.
pub(crate) fn enroll_written(
    made: Vec<(String, Store)>,
    identity: &FounderIdentity,
    active: &[Kept],
    retention: &Retentions<'_>,
    on_failure: OnFailure,
) -> Result<(Enrollment, Written)> {
    if made.is_empty() {
        return Ok((Enrollment::default(), Written(Vec::new())));
    }
    on_a_thread(enroll_all(made, identity, active, retention, on_failure))
}

/// Run `work` on a thread of its own, with a runtime of its own: a store may
/// be used from a runtime that is blocked meanwhile.
pub(super) fn on_a_thread<T: Send>(
    work: impl std::future::Future<Output = Result<T>> + Send,
) -> Result<T> {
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
pub(crate) struct Written(Vec<(String, Store, Vec<u8>)>);

impl Written {
    /// Take the markers back, as far as they can be, after `err`: they are of
    /// a backup that is not made, whose key nobody has. What cannot be
    /// removed is told with `err`.
    pub(crate) fn taken_back(self, err: anyhow::Error) -> anyhow::Error {
        if self.0.is_empty() {
            return err;
        }
        let left = on_a_thread(async { Ok(take_back(&self.0).await) })
            .unwrap_or_else(|_| self.0.iter().map(|(target, ..)| target.clone()).collect());
        left_markers(err, &left)
    }
}

/// Delete the markers at `written`: the labels of those that are left. A
/// marker at a bucket is never deleted: backup does not read versioning, and
/// cannot tell that a delete would not leave a delete marker behind.
async fn take_back(written: &[(String, Store, Vec<u8>)]) -> Vec<String> {
    let mut left = Vec::new();
    for (target, store, expected) in written {
        let key = ObjectKey::Format1Marker;
        if matches!(store, Store::S3(_))
            || !matches!(store.get_whole(&key,MARKER_LEN as u64).await,Ok(bytes) if &bytes==expected)
            || store.delete_batch(&[key]).await.is_err()
        {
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
    identity: &FounderIdentity,
    active: &[Kept],
    retention: &Retentions<'_>,
    on_failure: OnFailure,
) -> Result<(Enrollment, Written)> {
    // Every destination is settled with its bucket (its Object Lock, and the
    // explicit retention asked for) before any marker is written.
    let mut settled = Vec::with_capacity(made.len());
    for (target, store) in made {
        let prepared = async {
            let existing = existing_marker(&store, identity).await?;
            let (store, wanted) = retention
                .resolve(&target, store, existing.as_ref().map(|(id, _)| *id))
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
    let mut written = Vec::new();
    let mut failed = None;
    for (target, (store, existing)) in made {
        let (ident, wrote) = match enroll_one(&store, identity, existing).await {
            Ok(enrolled) => enrolled,
            Err(err) => {
                failed = Some(anyhow!("Cannot add the destination {target}: {err:#}"));
                break;
            }
        };
        enrolled.warnings.extend(probe_warning(&store));
        if let Some(bytes) = wrote {
            written.push((marker_location(&target, &store), store, bytes));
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
            store.object_name(&ObjectKey::Format1Marker)
        ),
    }
}

/// The identity of the destination of `store`, and whether its marker was
/// written now: the one in its marker, which is confirmed on disk, or a new
/// one in a marker that is written now.
async fn enroll_one(
    store: &Store,
    identity: &FounderIdentity,
    existing: Option<([u8; 16], Vec<u8>)>,
) -> Result<([u8; 16], Option<Vec<u8>>)> {
    // Before anything is written there: a place that would let a create write
    // over what is there is no destination.
    store.prove_create_only().await?;
    if let Some((ident, bytes)) = existing {
        // On disk with its name before the catalog records it: a marker
        // whose write stopped before that counts only now.
        store
            .create_spooled(&ObjectKey::Format1Marker, &Spooled::of(bytes))
            .await?;
        return Ok((ident, None));
    }

    if !store.format1_entries("heads", None, 1).await?.is_empty()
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
    let ident = crate::format1::random::destination_id()?;
    let bytes = Marker::new(ident, identity.clone()).encode().to_vec();
    let result = store
        .create_spooled(&ObjectKey::Format1Marker, &Spooled::of(bytes.clone()))
        .await;
    // A failed response does not establish absence. Unlike confirmed
    // writes, this attempt must never enter disk rollback.
    if let Err(err) = result {
        if matches!(store, Store::S3(_)) && !err.is::<crate::storage::AlreadyThere>() {
            return Err(err.context(format!(
                "A marker may have been left at object {}; check its retention before cleanup",
                store.object_name(&ObjectKey::Format1Marker)
            )));
        }
        return Err(err);
    }
    Ok((ident.as_bytes().try_into()?, Some(bytes)))
}

async fn existing_marker(
    store: &Store,
    identity: &FounderIdentity,
) -> Result<Option<([u8; 16], Vec<u8>)>> {
    if store.head(&ObjectKey::Format1Marker).await?.is_none() {
        return Ok(None);
    }
    let bytes = read_marker_bytes(store).await?;
    let marker = Marker::parse(&bytes, identity.backup())
        .context("it does not hold a marker of this backup")?;
    let ident = marker.destination().as_bytes().try_into()?;
    Ok(Some((ident, bytes)))
}

/// The bytes of the marker of `store`, which is there: of the length of a
/// marker, or an error.
async fn read_marker_bytes(store: &Store) -> Result<Vec<u8>> {
    store
        .get_whole_into(
            &ObjectKey::Format1Marker,
            u64::try_from(MARKER_LEN)?,
            Vec::new(),
        )
        .await
        .map_err(|err| anyhow!("its marker cannot be read as a marker: {err:#}"))
}

/// A sweep must not interfere with an in-flight or recent staging write.
pub(crate) const STAGING_IDLE: std::time::Duration = std::time::Duration::from_hours(24);

pub(crate) const FENCE_ADVICE: &str = "Check the destination (`backup verify`) and other copies before writing. Never run two hosts on one backup. See https://backup.sh/docs/guides/protect-a-bucket/#after-suspected-deletion-or-replacement";

pub(crate) fn admit(
    catalog: &SqliteCatalog,
    lock: Arc<CatalogLock>,
    configured: &Destination,
) -> std::pin::Pin<Box<impl Future<Output = Result<format1::Destination>>>> {
    Box::pin(async move {
        let mut destination = format1::admit(catalog, lock.clone(), configured).await?;
        destination.store = for_writes(destination.store().clone(), configured.retention, &lock)
            .await
            .map_err(|error| identified(error, &destination.store))?;
        Ok(destination)
    })
}

pub(crate) async fn for_writes(
    store: Store,
    retention: Option<Retention>,
    lock: &CatalogLock,
) -> Result<Store> {
    let store = store.with_write_settings(retention).await?;
    if !store.prove_create_only_once(&lock.create_proofs).await? {
        // The leftovers went when this command first opened the bucket. A
        // prune by version ID leaves its probe, and sends no other deletes.
        return Ok(store);
    }
    match store.sweep_exclusive(STAGING_IDLE).await {
        Ok(0) => {}
        Ok(removed) => tracing::debug!(removed, "Removed files left in destination staging"),
        Err(err) => tracing::warn!("Cannot sweep destination staging: {err:#}"),
    }
    Ok(store)
}

struct Identified(Store);
impl std::fmt::Debug for Identified {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, out)
    }
}
impl std::fmt::Display for Identified {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("Destination identified but not admitted")
    }
}

pub(crate) fn identified(err: anyhow::Error, store: &Store) -> anyhow::Error {
    err.context(Identified(store.clone()))
}

pub(crate) fn identified_store(err: &anyhow::Error) -> Option<Store> {
    err.downcast_ref::<Identified>().map(|id| id.0.clone())
}

#[derive(Debug)]
pub(crate) struct MissingMarker(pub(crate) String);

impl std::fmt::Display for MissingMarker {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            out,
            "{} holds no marker of this backup: check which destination is mounted",
            self.0
        )
    }
}

pub(crate) fn admission_reason(err: &anyhow::Error) -> &'static str {
    match err.downcast_ref::<format1::FenceError>() {
        Some(format1::FenceError::Unknown(_)) => "Destination holds a newer catalog",
        Some(format1::FenceError::Marker) => "Destination marker does not match the catalog",
        Some(format1::FenceError::Changed) => "Destination catalog head was replaced",
        Some(format1::FenceError::Behind) => "Destination catalog was rolled back",
        Some(format1::FenceError::Unnamed) => format1::GONE_OR_REPLACED,
        None if err.is::<MissingMarker>() => "Destination marker is missing",
        None if crate::storage::not_mounted(err) => "Disk destination is absent",
        None => "Destination could not be admitted",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{
            create::{CreateBackupRequest, created as create},
            edit::{AskPhrase, EditBackupRequest, edit},
            testing::{TempRoot, make_namespace, namespace_dir, set_destinations},
            wkey,
        },
        format1::{
            head::{Authority, HeadDraft, Operation, Publication},
            manifest::ManifestMaps,
            object_name::HeadName,
            page_map::{PageMap, PageRun, PieceRecord},
            random::PieceKey,
            text::WriterCredential,
            tree::{DestinationId, Epoch, FounderRoot, Generation, Term, TermSalt},
        },
        storage::{DestinationKind, Namespace},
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

        fn identity(&self) -> Result<FounderIdentity> {
            Ok(self.catalog()?.certificate()?.0.identity().clone())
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
            let namespace = Namespace::format1(&self.catalog()?.backup_id()?);
            Store::open(
                DestinationKind::Filesystem,
                &path.to_string_lossy(),
                &namespace,
            )?
            .ok_or_else(|| anyhow!("no store"))
        }

        /// Admit the destination at `path` as `run` does.
        async fn admit(&self, path: &Path) -> Result<format1::Destination> {
            admit(
                &SqliteCatalog::open(&self.cfg.join("t.db"))?,
                Arc::new(CatalogLock::try_acquire(&self.cfg, "t")?),
                &self.record(path)?,
            )
            .await
        }

        fn head_name(&self, generation: u64) -> Result<HeadName> {
            let (cert, _) = self.catalog()?.certificate()?;
            Ok(HeadName::new(
                cert.term(),
                cert.salt(),
                Generation::new(generation)?,
            ))
        }

        /// Put `bytes` at the destination at `path` as head `generation`.
        async fn put_head(&self, path: &Path, generation: u64, bytes: Vec<u8>) -> Result<()> {
            self.store(path)?
                .create_spooled(
                    &ObjectKey::Format1Head(self.head_name(generation)?.into()),
                    &Spooled::of(bytes),
                )
                .await
        }

        fn head(&self, generation: u64, destination: [u8; 16]) -> Result<Vec<u8>> {
            let lock = CatalogLock::try_acquire(&self.cfg, "t")?;
            let catalog = SqliteCatalog::open(&self.cfg.join("t.db"))?;
            let writer = catalog.format1_writer(&lock)?;
            self.head_for(
                writer.credential()?,
                writer.epoch()?,
                Generation::new(generation)?,
                destination,
            )
        }

        fn head_for(
            &self,
            credential: &WriterCredential,
            epoch: Epoch,
            generation: Generation,
            destination: [u8; 16],
        ) -> Result<Vec<u8>> {
            let marker = Marker::new(DestinationId::parse(&destination)?, self.identity()?);
            let map = |byte, content| -> Result<PageMap> {
                let digest = blake3::hash(&[byte]);
                let record = PieceRecord::new(digest, 64, 1, PieceKey::parse(&[byte; 32])?)?;
                Ok(PageMap::new(
                    1,
                    digest,
                    content,
                    vec![record],
                    vec![PageRun {
                        piece: 0,
                        first_slot: 0,
                        pages: 1,
                    }],
                )?)
            };
            let content = map(1, None)?;
            let maps = ManifestMaps::new(map(2, Some(content.digest()))?, content)?;
            let manifest = credential.seal_manifest(
                &marker,
                generation,
                epoch,
                &[],
                &maps,
                self.tmp.path(),
            )?;
            let commitment = credential.browse_credential(epoch)?.commit(
                generation,
                &maps.names().digest(),
                &maps.content().digest(),
            )?;
            Ok(HeadDraft::new(
                credential,
                &marker,
                &manifest,
                Publication {
                    version: 1,
                    commitment,
                    parent: None,
                },
            )?
            .sign()?
            .as_bytes()
            .to_vec())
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
        fx.admit(one).await?;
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
        let err = fx
            .admit(one)
            .await
            .err()
            .context("unmarked destination admitted")?;
        assert_eq!(admission_reason(&err), "Destination marker is missing");
        assert_eq!(names(&namespace)?, Vec::<String>::new());

        // The marker of the other destination: the disks are swapped.
        let marker =
            |dest: &Path| -> Result<PathBuf> { Ok(namespace_dir(dest)?.join("destination")) };
        fs::copy(marker(two)?, namespace.join("destination"))?;
        refused(fx.admit(one).await, "marker changed")?;
        assert_eq!(names(&namespace)?, ["destination"]);

        // A marker that is not one, or not of this backup.
        fs::write(namespace.join("destination"), [7; MARKER_LEN])?;
        assert!(fx.admit(one).await.is_err());
        fs::write(namespace.join("destination"), [7; 3])?;
        let err = fx.admit(one).await.err().context("short marker admitted")?;
        assert_eq!(
            admission_reason(&err),
            "Destination marker does not match the catalog"
        );
        assert_eq!(names(&namespace)?, ["destination"]);

        // The disk is back.
        fs::remove_dir_all(one)?;
        fs::rename(&away, one)?;
        fx.admit(one).await?;

        Ok(())
    }

    /// The heads at a destination are checked against what the catalog knows
    /// before it is admitted: one this catalog did not publish there, one
    /// published at another destination, and one that is not a head.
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
        refused(fx.admit(one).await, "this catalog did not publish")?;

        fx.put_head(one, 2, fx.head(2, other)?).await?;
        // A foreign binding cannot make generation 2 the selected head. The
        // genuine but unknown head remains the reason this store is refused.
        assert!(fx.admit(one).await.is_err());
        let destination = format1::Destination::open(
            DestinationKind::Filesystem,
            one.to_str().context("test path")?,
            &fx.catalog()?.backup_id()?,
        )
        .await?;
        assert!(
            destination
                .generation(Authority::Public, Generation::new(2)?, Operation::Strict)
                .await?
                .is_none()
        );
        fx.put_head(one, 3, vec![0; crate::format1::head::HEAD_LEN])
            .await?;
        assert!(
            destination
                .generation(Authority::Public, Generation::new(3)?, Operation::Strict)
                .await?
                .is_none()
        );
        assert!(
            destination
                .generation(Authority::Public, Generation::new(1)?, Operation::Strict)
                .await?
                .is_some()
        );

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
        drop(admitted);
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
        publication(&fx, one, 1, &head)?;
        fx.put_head(one, 1, head).await?;

        fx.admit(one).await?;
        assert_eq!(fx.record(one)?.heads.floor, Some((1, digest)));
        assert_eq!(fx.record(one)?.heads.acked_gen, 0);

        fs::remove_file(namespace_dir(one)?.join(fx.head_name(1)?.to_string()))?;
        refused(fx.admit(one).await, "recorded floor")?;

        fx.store(fx.dest(1)?)?
            .create_spooled(
                &ObjectKey::CatalogManifest(crate::utils::hash::BlobDigest::of(&[1])),
                &Spooled::of(vec![1]),
            )
            .await?;
        fx.admit(fx.dest(1)?).await?;

        Ok(())
    }

    /// A reserved generation and exact cancelled head intent confer evidence, not credit.
    fn publication(fx: &Fixture, path: &Path, generation: u64, head: &[u8]) -> Result<()> {
        let db = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
        let (cert, epoch) = fx.catalog()?.certificate()?;
        db.execute("INSERT INTO Format1Publications(gen, term, term_salt, epoch, parent, published_at) VALUES (?1,?2,?3,?4,zeroblob(32),1)", rusqlite::params![i64::try_from(generation)?, cert.term().get(), cert.salt().as_bytes(), epoch.get()])?;
        db.execute("INSERT INTO Format1PublicationHeads(gen,dest_id,head_hash,state) VALUES(?1,?2,?3,'cancelled')", rusqlite::params![i64::try_from(generation)?, fx.record(path)?.id, blake3::hash(head).as_bytes()])?;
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
        fx.admit(one).await?;
        let floor = fx.record(one)?.heads.floor;

        fs::remove_file(namespace_dir(one)?.join(fx.head_name(2)?.to_string()))?;
        let Err(err) = fx.admit(one).await else {
            return Err(anyhow!("an older genuine head was taken"));
        };
        let told = format!("{err:#}");
        assert_eq!(
            admission_reason(&err),
            "Destination catalog was rolled back"
        );
        assert!(told.contains("`backup verify`"), "{told}");
        assert!(matches!(
            err.downcast_ref::<format1::FenceError>(),
            Some(format1::FenceError::Behind)
        ));
        assert_eq!(fx.record(one)?.heads.floor, floor);
        Ok(())
    }

    /// A head newer than the catalog knows of is told apart from every other
    /// refusal, through the refusal of a destination that holds its marker.
    /// The typed cause survives context, with advice before further writes.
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
        assert!(matches!(
            err.downcast_ref::<format1::FenceError>(),
            Some(format1::FenceError::Unknown(4))
        ));
        assert!(identified_store(&err).is_some());
        let told = format!("{err:#}");
        assert_eq!(admission_reason(&err), "Destination holds a newer catalog");
        assert!(told.contains("Never run two hosts"), "{told}");
        assert!(
            told.contains("#after-suspected-deletion-or-replacement"),
            "{told}"
        );
        assert!(
            anyhow!("{told}")
                .downcast_ref::<format1::FenceError>()
                .is_none()
        );
        Ok(())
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
        let found = Marker::parse(&read_marker_bytes(&store).await?, fx.identity()?.backup())?;
        assert_eq!(found.destination().as_bytes(), ident);
        drop(store);
        drop(err);
        // The disk at its path now is the other one: refused for its marker.
        let Err(err) = fx.admit(one).await else {
            return Err(anyhow!("a swapped disk was admitted"));
        };
        assert!(identified_store(&err).is_none());

        Ok(())
    }

    #[test]
    fn marker_rollback_compares_bytes_and_syncs() -> Result<()> {
        let fx = Fixture::new()?;
        let namespace = Namespace::format1(&fx.catalog()?.backup_id()?);
        let disk = fx.tmp.path().join("rollback");
        let target = disk.to_str().context("target")?.to_owned();
        let made = crate::engine::create::make_destination_directories(
            &fx.cfg,
            [&target],
            &[],
            &namespace,
        )?;
        let (_, written) = enroll_written(
            made,
            &fx.identity()?,
            &[],
            &Retentions::default(),
            OnFailure::Keep,
        )?;
        let dir = disk.join(namespace.as_str());
        let path = dir.join("destination");
        let mut bytes = fs::read(&path)?;
        *bytes.last_mut().context("marker")? ^= 1;
        fs::write(&path, &bytes)?;
        let error = written.taken_back(anyhow!("failed"));
        assert!(path.exists(), "rollback removed replacement: {error:#}");
        assert_eq!(fs::read(path)?, bytes);
        Ok(())
    }

    #[test]
    fn marker_rollback_syncs_removal() -> Result<()> {
        use crate::storage::local::directory_syncs;
        let fx = Fixture::new()?;
        let namespace = Namespace::format1(&fx.catalog()?.backup_id()?);
        let disk = fx.tmp.path().join("rollback");
        let target = disk.to_str().context("target")?.to_owned();
        let made = crate::engine::create::make_destination_directories(
            &fx.cfg,
            [&target],
            &[],
            &namespace,
        )?;
        let (_, written) = enroll_written(
            made,
            &fx.identity()?,
            &[],
            &Retentions::default(),
            OnFailure::Keep,
        )?;
        let dir = disk.join(namespace.as_str());
        let before = directory_syncs(&dir);
        let error = written.taken_back(anyhow!("failed"));
        assert!(!dir.join("destination").exists(), "{error:#}");
        assert!(directory_syncs(&dir) > before, "rollback did not sync");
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
            &Namespace::format1(&fx.catalog()?.backup_id()?),
        )?;
        let written = enroll(
            made,
            &fx.identity()?,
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
        let namespace = Namespace::format1(&fx.catalog()?.backup_id()?);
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
            &fx.identity()?,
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
        let namespace = Namespace::format1(&fx.catalog()?.backup_id()?);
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
        let namespace = Namespace::format1(&fx.catalog()?.backup_id()?);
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

    /// A missing writer needs authorized words before either disk or S3 enrollment.
    #[test]
    fn adding_a_local_destination_needs_the_key() -> Result<()> {
        let fx = Fixture::new()?;
        let three = fx.tmp.path().join("three");
        fx.edit(&[&three], None)?;
        assert!(fx.record(&three)?.ident.is_some());

        fs::remove_file(wkey::writer_path(&fx.cfg, "t"))?;
        // An S3 destination needs it too: its marker is written.
        refused(
            fx.edit(&[Path::new("s3://mock/bucket/t")], None),
            "cannot be asked for here",
        )?;
        let four = fx.tmp.path().join("four");
        refused(fx.edit(&[&four], None), "cannot be asked for here")?;
        assert!(!four.exists());

        let wrong = Zeroizing::new(
            crate::format1::words::Words::generate()?
                .to_text()?
                .expose()
                .to_owned(),
        );
        refused(
            fx.edit(&[&four], Some(Box::new(move || Ok(wrong)))),
            "These 24 recovery words do not match",
        )?;
        assert!(!four.exists());

        let phrase = Zeroizing::new(fx.phrase.clone());
        fx.edit(&[&four], Some(Box::new(move || Ok(phrase))))?;
        assert!(fx.record(&four)?.ident.is_some());
        assert!(wkey::writer_path(&fx.cfg, "t").exists());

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

    #[tokio::test]
    async fn another_genuine_head_at_the_same_floor_is_not_admitted() -> Result<()> {
        let fx = Fixture::new()?;
        let one = fx.dest(0)?;
        let ident = fx.record(one)?.ident.context("not enrolled")?;
        let head = fx.head(1, ident)?;
        let original = *blake3::hash(&head).as_bytes();
        publication(&fx, one, 1, &head)?;
        fx.put_head(one, 1, head).await?;
        fx.admit(one).await?;
        fs::remove_file(namespace_dir(one)?.join(fx.head_name(1)?.to_string()))?;
        fx.put_head(one, 1, fx.head(1, ident)?).await?;
        let err = fx.admit(one).await.err().context("replacement admitted")?;
        assert_eq!(
            admission_reason(&err),
            "Destination catalog head was replaced"
        );
        assert_eq!(fx.record(one)?.heads.floor, Some((1, original)));
        Ok(())
    }

    #[tokio::test]
    async fn a_generation_shared_by_two_terms_needs_a_catalog_code() -> Result<()> {
        let fx = Fixture::new()?;
        let one = fx.dest(0)?;
        let ident = fx.record(one)?.ident.context("not enrolled")?;
        let generation = Generation::new(4)?;
        fx.put_head(one, generation.get(), fx.head(generation.get(), ident)?)
            .await?;
        let founder =
            FounderRoot::from_words(crate::engine::recipients::parse_phrase(&fx.phrase)?)?;
        let replacement =
            founder.issue_writer(Term::new(2)?, TermSalt::parse(&[47; 32])?, generation)?;
        let bytes = fx.head_for(&replacement, Epoch::new(2)?, generation, ident)?;
        let name = HeadName::new(
            replacement.term(),
            replacement.certificate().salt(),
            generation,
        );
        fx.store(one)?
            .create_spooled(&ObjectKey::Format1Head(name.into()), &Spooled::of(bytes))
            .await?;
        let destination = format1::Destination::open(
            DestinationKind::Filesystem,
            one.to_str().context("test path")?,
            replacement.backup(),
        )
        .await?;
        refused(
            destination
                .generation(Authority::Public, generation, Operation::Strict)
                .await,
            "More than one head",
        )?;
        Ok(())
    }
}
