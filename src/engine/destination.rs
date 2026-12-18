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
        catalog_pages::head::{HEAD_LEN, Head},
        published::{MARKER_LEN, marker, read_marker},
    },
    storage::{
        BlobStore, CatalogObjects, Generation, ObjectKey, OtherLength, Store,
        spool::{Scratch, Spooled},
    },
    utils::tag::CatalogKey,
};
use anyhow::{Context, Result, anyhow};
use rand::Rng;

/// Enroll the local destinations `made`, each with the store that making its
/// directories gave (held to the namespace that was made): write a marker
/// with a new identity at each, or adopt the marker that is there. `active`
/// are the targets and identities of the destinations that stay configured.
/// Returns the identity of each, by target.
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
    active: &[(String, [u8; 16])],
    on_failure: OnFailure,
) -> Result<Idents> {
    enroll_written(made, key, active, on_failure).map(|(idents, _)| idents)
}

/// [`enroll`], with the markers written now, which a `new` takes back if it
/// fails before its catalog is in place.
pub(crate) fn enroll_written(
    made: Vec<(String, Store)>,
    key: &CatalogKey,
    active: &[(String, [u8; 16])],
    on_failure: OnFailure,
) -> Result<(Idents, Written)> {
    if made.is_empty() {
        return Ok((Idents::new(), Written(Vec::new())));
    }
    on_a_thread(enroll_all(made, key, active, on_failure))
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

/// The markers an enrollment wrote, each with its destination's label and
/// store.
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

/// Delete the markers at `written`: the labels of those that are left.
async fn take_back(written: &[(String, Store)]) -> Vec<String> {
    let mut left = Vec::new();
    for (target, store) in written {
        if store.delete(&ObjectKey::Marker).await.is_err() {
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
            "and the marker written at {} was left: it is of no backup (this one was not \
             made), and can be removed",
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

async fn enroll_all(
    made: Vec<(String, Store)>,
    key: &CatalogKey,
    active: &[(String, [u8; 16])],
    on_failure: OnFailure,
) -> Result<(Idents, Written)> {
    let mut known: Vec<(String, [u8; 16])> = active.to_vec();
    let mut idents = Idents::new();
    let mut written: Vec<(String, Store)> = Vec::new();
    let mut failed = None;
    for (target, store) in &made {
        let (ident, wrote) = match enroll_one(store, key).await {
            Ok(enrolled) => enrolled,
            Err(err) => {
                failed = Some(anyhow!("Cannot add the destination {target}: {err:#}"));
                break;
            }
        };
        if wrote {
            written.push((target.clone(), store.clone()));
        }
        if let Some((other, _)) = known.iter().find(|(_, known)| *known == ident) {
            failed = Some(anyhow!(
                "Cannot add the destination {target}: it is the destination {other} of this \
                 backup (its marker says so), or a copy of it"
            ));
            break;
        }
        known.push((target.clone(), ident));
        idents.insert(target.clone(), ident);
    }
    let Some(err) = failed else {
        return Ok((idents, Written(written)));
    };
    if on_failure == OnFailure::Keep {
        return Err(err);
    }
    Err(left_markers(err, &take_back(&written).await))
}

/// The identity of the destination of `store`, and whether its marker was
/// written now: the one in its marker, which is confirmed on disk, or a new
/// one in a marker that is written now.
async fn enroll_one(store: &Store, key: &CatalogKey) -> Result<([u8; 16], bool)> {
    // Before anything is written there: a place that would let a create
    // write over what is there is no destination.
    store.prove_create_only().await?;
    if store.head(&ObjectKey::Marker).await?.is_some() {
        let bytes = read_marker_bytes(store).await?;
        let ident = read_marker(key, &bytes)
            .map_err(|err| anyhow!("{err:#}: it holds the marker of another backup"))?;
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
    store
        .create_spooled(&ObjectKey::Marker, &Spooled::of(marker(key, &ident)))
        .await?;
    Ok((ident, true))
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
}

/// The highest head at a destination.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tip {
    pub(super) generation: Generation,
    image_commitment: [u8; 32],
    /// The BLAKE3 of the head's bytes.
    pub digest: [u8; 32],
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
    let target = &destination.label();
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
    Ok(Admitted { store, seen })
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
    let target = &destination.label();
    let ident = destination.ident.ok_or_else(|| {
        anyhow!("{target} was not enrolled: remove it (`backup edit --rm-to`) and add it again")
    })?;
    let store = store.pinned().await?;

    if store.head(&ObjectKey::Marker).await?.is_none() {
        return Err(anyhow!(
            "{target} holds no marker of this backup: it is not the destination on record (is \
             another disk mounted there?). For a new disk in its place, remove the destination \
             (`backup edit --rm-to`) and add it again (`--to`)"
        ));
    }
    let bytes = read_marker_bytes(&store)
        .await
        .map_err(|err| anyhow!("{target}: {err:#}"))?;
    let found = read_marker(key, &bytes).map_err(|err| anyhow!("{target}: {err:#}"))?;
    if found != ident {
        return Err(anyhow!(
            "{target} is not the destination on record: its marker is that of another \
             destination of this backup (are two disks swapped?)"
        ));
    }

    match take_tip(catalog, destination, &store, key, ident, prune).await {
        Ok(tip) => Ok((store, tip)),
        Err(error) => Err(anyhow::Error::new(Identified { error, store })),
    }
}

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
    let target = &destination.label();
    let floor = destination.heads.floor;
    let tip = match store.highest().await? {
        None => None,
        Some(generation) => {
            if let Some((floor, _)) = floor
                && generation.get() < floor
            {
                return Err(rolled_back(target, &format!("head {generation}"), floor));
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
    let bytes = Scratch::new(std::env::temp_dir()).bounded_spool(HEAD_LEN);
    let (spool, tag) =
        match Box::pin(store.get_whole_tagged_into(&object, HEAD_LEN as u64, bytes)).await {
            Ok(found) => found,
            Err(error) if error.is::<OtherLength>() => return Ok(None),
            Err(error) => return Err(error.context(format!("head {generation} is unreadable"))),
        };
    let blob = spool.finish();
    let mut bytes = [0; HEAD_LEN];
    anyhow::ensure!(
        blob.read_at(&mut bytes, 0)? == HEAD_LEN,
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
        store.confirms_other(&object, HEAD_LEN as u64, tag).await?,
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
    let bytes = store
        .get_whole(&ObjectKey::Head(generation), HEAD_LEN as u64)
        .await
        .map_err(|err| anyhow!("{target}: head {generation}: {err:#}"))?;
    let head = Head::decode(key, &bytes, generation, ident)
        .map_err(|err| anyhow!("{target}: head {generation}: {err:#}"))?;
    Ok(Tip {
        generation,
        image_commitment: head.image_commitment,
        digest: *blake3::hash(&bytes).as_bytes(),
    })
}

/// Whether the tip of a destination may be taken as the one on record, given
/// the `floor` that this catalog knows of it: at the floor it is the head on
/// record, above it a head this catalog made or one of a catalog it
/// published (`evidence`), never below it, and never none once there was one.
fn fence(
    target: &str,
    floor: Option<(u64, [u8; 32])>,
    tip: Option<&Tip>,
    evidence: impl FnOnce(u64) -> Result<crate::db::sqlite::HeadEvidence>,
) -> Result<()> {
    let Some(tip) = tip else {
        return match floor {
            None => Ok(()),
            Some((floor, _)) => Err(rolled_back(target, "no head", floor)),
        };
    };
    let generation = tip.generation.get();
    match floor {
        Some((floor, _)) if generation < floor => {
            Err(rolled_back(target, &format!("head {generation}"), floor))
        }
        Some((floor, digest)) if generation == floor => {
            if tip.digest == digest {
                Ok(())
            } else {
                Err(anyhow!(
                    "{target}: head {generation} is not the one on record: another host \
                     published there, or it was replaced"
                ))
            }
        }
        _ => {
            let known = evidence(generation)?;
            let known_image =
                known.ours.is_none() && known.image_commitment == Some(tip.image_commitment);
            if known.ours == Some(tip.digest) || known_image {
                Ok(())
            } else {
                Err(anyhow!(
                    "{target} holds generation {generation} of the catalog, newer than this \
                     catalog knows of: a catalog of the backup other than this one published \
                     there (on another host, or this one before it was recovered from an older \
                     publication). Recover the backup from it (`backup recover`), or remove the \
                     destination (`backup edit --rm-to`) and add it again"
                ))
            }
        }
    }
}

fn rolled_back(target: &str, found: &str, floor: u64) -> anyhow::Error {
    anyhow!(
        "{target} holds {found}, below generation {floor} of the catalog that was there: it \
         was rolled back or replaced. Remove the destination (`backup edit --rm-to`) and add it \
         again (`--to`) to take it as it is"
    )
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
            fs::create_dir_all(&cfg)?;
            fs::create_dir_all(&src)?;
            let dests = [tmp.path().join("one"), tmp.path().join("two")];
            let created = create(CreateBackupRequest {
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
            .encode(&*self.key()?)
        }

        fn edit(&self, add: &[&Path], ask: Option<AskPhrase>) -> Result<()> {
            edit(EditBackupRequest {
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

        fx.put_head(one, 3, vec![0; HEAD_LEN]).await?;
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
        let written = enroll(made, &*fx.key()?, &[], OnFailure::Keep)?;
        set_destinations(&fx.cfg, "t", &[two, one, &three])?;
        assert_eq!(fx.record(&three)?.ident, written.get(&target).copied());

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
        enroll(made, &*fx.key()?, &[], OnFailure::Keep)?;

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
