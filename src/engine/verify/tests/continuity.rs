//! A repair or a run that meets a publication stopped half way, or part of
//! a published catalog lost under one still pending: what they give up,
//! what they settle, what they leave alone, and that every version stays
//! recoverable from what is published.

use super::*;
use crate::{
    engine::{
        format1::{CatalogImages, Destination as Published, ReadCredential, with_stop},
        restore::{RestoreOptions, restore, select},
        testing::namespace_dir,
    },
    format1::{head::Operation, text::SecretText, tree::FounderRoot, words::Words},
    storage::{DestinationKind, ObjectKey, s3::mock},
    utils::hash::BlobDigest,
};
use rusqlite::OptionalExtension as _;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write as _,
    os::unix::fs::PermissionsExt as _,
};

const OLD: &[u8] = b"hello world";
const NEW: &[u8] = b"changed file";
const STEADY: &[u8] = b"unchanged";

/// Two files, backed up once to one disk.
async fn two_files() -> Result<Fixture> {
    build(&[("a.txt", OLD), ("steady", STEADY)], 1, false).await
}

fn disk(fx: &Fixture) -> Result<PathBuf> {
    Ok(fx.dests.first().context("no disk")?.clone())
}

fn dest_id(fx: &Fixture) -> Result<i64> {
    Ok(fx
        .catalog()?
        .destinations()?
        .first()
        .context("no destination")?
        .id)
}

fn raw(fx: &Fixture) -> Result<rusqlite::Connection> {
    Ok(rusqlite::Connection::open(fx.cfg.join("t.db"))?)
}

/// The generation and head hash of the attempt pending at destination `id`.
fn pending(fx: &Fixture, id: i64) -> Result<Option<(u64, [u8; 32])>> {
    raw(fx)?
        .query_row(
            "SELECT gen, head_hash FROM Format1PublicationHeads WHERE dest_id=?1 AND state='pending'",
            [id],
            |row| Ok((row.get::<_, i64>(0)?, row.get(1)?)),
        )
        .optional()?
        .map(|(generation, hash)| Ok((u64::try_from(generation)?, hash)))
        .transpose()
}

/// The state of the attempt of `generation` at destination `id`.
fn state_at(fx: &Fixture, id: i64, generation: u64) -> Result<Option<String>> {
    Ok(raw(fx)?
        .query_row(
            "SELECT state FROM Format1PublicationHeads WHERE dest_id=?1 AND gen=?2",
            [id, i64::try_from(generation)?],
            |row| row.get(0),
        )
        .optional()?)
}

/// Whether the next publication at destination `id` seals every piece anew.
fn fresh_required(fx: &Fixture, id: i64) -> Result<bool> {
    Ok(raw(fx)?.query_row(
        "SELECT publication_fresh FROM DestinationAttempts WHERE dest_id=?1",
        [id],
        |row| row.get(0),
    )?)
}

fn sharded(root: &Path, family: &str, digest: BlobDigest) -> Result<PathBuf> {
    let hex = hex::encode(digest.hash);
    Ok(root
        .join(family)
        .join(hex.get(..2).context("no shard")?)
        .join(&hex))
}

/// The publication the floor of the disk names: its head, its manifest and
/// the pieces on record for it, by their paths.
struct Floor {
    generation: u64,
    head: PathBuf,
    manifest: PathBuf,
    pieces: Vec<PathBuf>,
}

fn floor_at(fx: &Fixture) -> Result<Floor> {
    let catalog = fx.catalog()?;
    let id = dest_id(fx)?;
    let found = catalog
        .published_floors()?
        .into_iter()
        .find(|floor| floor.dest_id == id)
        .context("no floor")?;
    let root = namespace_dir(&disk(fx)?)?;
    let name = found.name.context("no head name on record")?;
    let manifest = found.manifest.context("no manifest on record")?;
    let head = root.join(name.to_string());
    let mut pieces = Vec::new();
    catalog.prune_objects(id, name, manifest, |key| {
        if let ObjectKey::CatalogPiece(digest) = key {
            pieces.push(sharded(&root, "catalog-pieces", digest)?);
        }
        Ok(())
    })?;
    Ok(Floor {
        generation: found.generation.get(),
        head,
        manifest: sharded(&root, "catalog-manifests", manifest)?,
        pieces,
    })
}

/// Every file below `dir` with its bytes, apart from the staging of the store.
fn files_below(dir: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>> {
    let mut found = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name() == ".tmp" {
            continue;
        }
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            found.append(&mut files_below(&path)?);
        } else {
            found.insert(path.clone(), fs::read(&path)?);
        }
    }
    Ok(found)
}

/// The paths of every catalog piece at the disk.
fn pieces_at(disk: &Path) -> Result<BTreeSet<PathBuf>> {
    let pieces = namespace_dir(disk)?.join("catalog-pieces");
    Ok(files_below(&pieces)?.into_keys().collect())
}

/// The generations of the heads at the disk, in order.
fn heads_at(disk: &Path) -> Result<Vec<u64>> {
    let mut found = Vec::new();
    for term in fs::read_dir(namespace_dir(disk)?.join("heads"))? {
        for head in fs::read_dir(term?.path())? {
            let name = head?.file_name();
            found.push(
                name.to_str()
                    .context("a head name that is not text")?
                    .parse()?,
            );
        }
    }
    found.sort_unstable();
    Ok(found)
}

/// The head of `generation` at the disk.
fn head_file(disk: &Path, generation: u64) -> Result<PathBuf> {
    for term in fs::read_dir(namespace_dir(disk)?.join("heads"))? {
        for head in fs::read_dir(term?.path())? {
            let head = head?;
            if head.file_name().to_str().and_then(|name| name.parse().ok()) == Some(generation) {
                return Ok(head.path());
            }
        }
    }
    Err(anyhow!("no head of generation {generation}"))
}

/// The newest catalog published at the disk, opened with the founding
/// words: its generation and how many versions it has.
async fn published(fx: &Fixture, disk: &Path) -> Result<(u64, usize)> {
    let root = FounderRoot::from_words(Words::parse(SecretText::new(fx.words.clone()))?)?;
    let target = crate::utils::format::escaped_path(disk);
    let destination = Box::pin(Published::from_words(
        DestinationKind::Filesystem,
        &target,
        &root,
    ))
    .await?;
    let credential = ReadCredential::Founder(&root);
    let head = destination
        .newest(credential.authority(), Operation::ReadOnly)
        .await?
        .context("no head")?;
    let generation = head
        .selected(destination.marker())?
        .admitted()
        .binding()
        .generation
        .get();
    let opened = destination
        .open_catalog(&head, credential, fx.tmp.path())
        .await?;
    let CatalogImages::Both(pair) = opened.images else {
        anyhow::bail!("the founding words did not open the content");
    };
    let names = pair.names();
    let mut versions = names.versions()?;
    let count = versions
        .rows()
        .collect::<std::result::Result<Vec<_>, _>>()?
        .len();
    Ok((generation, count))
}

/// Restore each version in turn from the destinations: version `n` has
/// `contents[n - 1]` in `a.txt`, and `steady` unchanged.
async fn restore_versions(fx: &Fixture, contents: &[&[u8]]) -> Result<()> {
    for (version, content) in (1..).zip(contents) {
        let into = fx.tmp.path().join(format!("restore-{version}"));
        fs::create_dir(&into)?;
        let selection = select(&fx.cfg, "t", None, Some(version))?.context("no version")?;
        let report = restore(
            selection,
            crate::engine::recipients::parse_phrase(&fx.words)?,
            &RestoreOptions {
                temp_dir: None,
                into: into.clone(),
                overwrite: false,
                wider_modes: false,
            },
        )
        .await?;
        assert!(report.is_complete(), "{report:?}");
        let restored = into.join(fx.src.strip_prefix("/")?);
        assert_eq!(fs::read(restored.join("a.txt"))?, *content);
        assert_eq!(fs::read(restored.join("steady"))?, STEADY);
    }
    Ok(())
}

/// Whether versions 1 to `latest` are sealed at every destination.
fn sealed_through(fx: &Fixture, latest: i64) -> Result<bool> {
    let catalog = fx.catalog()?;
    for version in 1..=latest {
        if !catalog
            .version_seals(version)?
            .iter()
            .all(|seal| seal.sealed)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

#[derive(Clone, Copy, Debug)]
enum Loss {
    Removed,
    Short,
    SameLength,
    Longer,
    Manifest,
}

/// Make the object at `path` other than the one on record.
fn lose(path: &Path, loss: Loss) -> Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    match loss {
        Loss::Short => fs::OpenOptions::new().write(true).open(path)?.set_len(3)?,
        Loss::SameLength => {
            let mut bytes = fs::read(path)?;
            *bytes.first_mut().context("an empty object")? ^= 1;
            fs::write(path, bytes)?;
        }
        Loss::Longer => fs::OpenOptions::new()
            .append(true)
            .open(path)?
            .write_all(b"!")?,
        Loss::Removed | Loss::Manifest => fs::remove_file(path)?,
    }
    Ok(())
}

/// A piece or the manifest of the published catalog is lost (gone, cut
/// short, longer, or other bytes of its length, the last told only by
/// reading) while the next publication is pending there, its pieces sent and
/// not its head. A check tells the loss and records nothing. A repair asks
/// for a fresh publication there, gives the pending successor up before
/// anything more of it is sent (it may name the lost piece), and publishes
/// anew: nothing published since names a piece that was at the disk, and
/// every version opens and restores. A repair stopped after giving the
/// successor up keeps the fresh request and the floor, and writes nothing.
#[tokio::test]
async fn a_repair_gives_up_the_pending_successor_of_a_lost_catalog_object() -> Result<()> {
    for (loss, stop) in [
        (Loss::Removed, false),
        (Loss::Removed, true),
        (Loss::Short, false),
        (Loss::SameLength, true),
        (Loss::Longer, false),
        (Loss::Manifest, false),
        (Loss::Manifest, true),
    ] {
        Box::pin(lost_under_successor(loss, stop))
            .await
            .with_context(|| format!("{loss:?}, stopped: {stop}"))?;
    }
    Ok(())
}

async fn lost_under_successor(loss: Loss, stop: bool) -> Result<()> {
    let fx = two_files().await?;
    let disk = disk(&fx)?;
    let id = dest_id(&fx)?;
    let floor = floor_at(&fx)?;
    let original_head = fs::read(&floor.head)?;
    assert_eq!(floor.generation, 1);
    fs::write(fx.src.join("a.txt"), NEW)?;
    Box::pin(with_stop("pieces", run_again(&fx))).await?;
    let (successor, _) = pending(&fx, id)?.context("no pending successor")?;
    assert_eq!(successor, 2);
    let (path, what) = if matches!(loss, Loss::Manifest) {
        (floor.manifest.clone(), "manifest of generation 1")
    } else {
        (
            floor.pieces.first().context("no piece on record")?.clone(),
            "catalog piece",
        )
    };
    lose(&path, loss)?;
    let depth = if matches!(loss, Loss::SameLength) {
        // A look at its size does not tell other bytes of the same length.
        let shallow = verify(&fx.cfg, "t", None).await?;
        assert!(
            shallow
                .lost_catalogs
                .iter()
                .all(|entry| !entry.contains(what)),
            "{:?}",
            shallow.lost_catalogs
        );
        Depth::Bytes
    } else {
        Depth::Size
    };
    let check = verify_to(&fx.cfg, "t", None, depth, None).await?;
    assert!(
        matches!(check.lost_catalogs.as_slice(), [entry] if entry.contains(what)),
        "{:?}",
        check.lost_catalogs
    );
    assert_eq!(
        pending(&fx, id)?.map(|(generation, _)| generation),
        Some(successor)
    );
    assert_eq!(floor_at(&fx)?.generation, 1);
    assert!(!fresh_required(&fx, id)?);

    if stop {
        let at_disk = files_below(&namespace_dir(&disk)?)?;
        let error = Box::pin(with_stop(
            "reservation",
            verify_to(&fx.cfg, "t", Some(fx.lock()?), depth, None),
        ))
        .await
        .err()
        .context("the repair did not stop")?;
        assert!(
            format!("{error:#}").contains("Stopped at reservation"),
            "{error:#}"
        );
        assert_eq!(files_below(&namespace_dir(&disk)?)?, at_disk);
        assert_eq!(pending(&fx, id)?, None);
        assert_eq!(state_at(&fx, id, successor)?.as_deref(), Some("cancelled"));
        assert!(fresh_required(&fx, id)?);
        assert_eq!(floor_at(&fx)?.generation, 1);
        assert!(
            fx.catalog()?
                .version_seals(1)?
                .iter()
                .all(|seal| seal.held_at.is_some() && !seal.sealed)
        );
    }

    let before = pieces_at(&disk)?;
    let report = verify_to(&fx.cfg, "t", Some(fx.lock()?), depth, None).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(report.lost_catalogs, Vec::<String>::new());
    assert_eq!(report.republished.len(), 1, "{:?}", report.republished);
    assert_eq!(pending(&fx, id)?, None);
    assert_eq!(state_at(&fx, id, successor)?.as_deref(), Some("cancelled"));
    // A stopped repair spent the generation it had reserved.
    let latest = if stop { 4 } else { 3 };
    assert_eq!(heads_at(&disk)?, [1, latest]);
    let now = floor_at(&fx)?;
    assert_eq!(fs::read(&floor.head)?, original_head);
    assert_eq!(now.generation, latest);
    assert!(
        now.pieces.iter().all(|piece| !before.contains(piece)),
        "a piece that was at the disk is named again"
    );
    assert!(!fresh_required(&fx, id)?);
    let check = deep_check(&fx).await?;
    assert!(check.troubles.is_empty(), "{:?}", check.troubles);
    assert_eq!(check.lost_catalogs, Vec::<String>::new());
    assert!(sealed_through(&fx, 2)?);
    assert_eq!(published(&fx, &disk).await?, (latest, 2));
    restore_versions(&fx, &[OLD, NEW]).await
}

/// A check needs no temporary directory to look at the published catalog
/// and the packs: it reads small objects in memory, and creates nothing.
#[tokio::test]
async fn a_check_of_the_published_catalog_needs_no_temporary_directory() -> Result<()> {
    let fx = two_files().await?;
    let id = blake3_keyed_bytes(OLD, &fx.keys);
    fx.store(0)?.remove(&id)?;
    let missing = fx.cfg.join("missing");
    let checked = verify_to(&fx.cfg, "t", None, Depth::Size, Some(&missing)).await?;
    assert_eq!(checked.pack_copies.missing, 1);
    assert!(checked.troubles.is_empty(), "{:?}", checked.troubles);
    assert_eq!(checked.lost_catalogs, Vec::<String>::new());
    assert!(!missing.exists());
    Ok(())
}

/// A backup of two files at a bucket alone, and the prefix of its objects.
async fn in_a_bucket() -> Result<(Fixture, String)> {
    let prefix = format!("verify-continuity-{:016x}", rand::random::<u64>());
    let target = format!("s3://mock/bucket/{prefix}");
    let fx = build_with(&[("a.txt", OLD), ("steady", STEADY)], 0, false, |cfg| {
        crate::engine::testing::set_destinations(cfg, "t", &[Path::new(&target)])
    })
    .await?;
    Ok((fx, format!("{prefix}/")))
}

/// The objects of the bucket below `prefix`, apart from its staging.
fn bucket_objects(prefix: &str) -> BTreeMap<String, Vec<u8>> {
    mock::shared()
        .0
        .state()
        .objects
        .iter()
        .filter(|(key, _)| key.starts_with(prefix) && !key.contains("/.tmp/"))
        .map(|(key, bytes)| (key.clone(), bytes.clone()))
        .collect()
}

/// A published piece, head or manifest that cannot be looked at (its read
/// or its size is refused) is told as such by a check and by a repair, and
/// is no loss: nothing is asked or published afresh, the floor stays, and
/// nothing in the bucket changes. A repair that cannot read the head there
/// refuses that destination instead.
#[tokio::test]
async fn an_unreadable_published_object_takes_nothing_off_record() -> Result<()> {
    for (depth, method, what) in [
        (Depth::Bytes, "GET", "catalog piece"),
        (Depth::Size, "HEAD", "catalog piece"),
        (Depth::Bytes, "GET", "head"),
        (Depth::Bytes, "GET", "manifest"),
    ] {
        Box::pin(unreadable(depth, method, what))
            .await
            .with_context(|| format!("{method} of the {what}"))?;
    }
    Ok(())
}

async fn unreadable(depth: Depth, method: &'static str, what: &str) -> Result<()> {
    let (fx, prefix) = in_a_bucket().await?;
    let catalog = fx.catalog()?;
    let floors = catalog.published_floors()?;
    let floor = catalog
        .published_floors()?
        .into_iter()
        .next()
        .context("no floor")?;
    let name = floor.name.context("no head name on record")?;
    let manifest = floor.manifest.context("no manifest on record")?;
    let suffix = match what {
        "head" => name.to_string(),
        "manifest" => hex::encode(manifest.hash),
        _ => {
            let mut first = None;
            catalog.prune_objects(floor.dest_id, name, manifest, |key| {
                if let ObjectKey::CatalogPiece(digest) = key {
                    first.get_or_insert(digest.hash);
                }
                Ok(())
            })?;
            hex::encode(first.context("no piece on record")?)
        }
    };
    let key = bucket_objects(&prefix)
        .into_keys()
        .find(|key| key.ends_with(&suffix))
        .context("no such object in the bucket")?;
    let before = bucket_objects(&prefix);
    mock::shared().0.add_hook(move |request, _| {
        (request.method == method && request.key == key)
            .then(|| mock::Answer::Reply(mock::Reply::error(403, "AccessDenied")))
    });
    let told = format!("cannot look at the published {what}");

    let checked = verify_to(&fx.cfg, "t", None, depth, None).await?;
    assert!(
        checked
            .troubles
            .iter()
            .any(|trouble| trouble.contains(&told)),
        "{:?}",
        checked.troubles
    );
    assert_eq!(checked.lost_catalogs, Vec::<String>::new());
    let repaired = verify_to(&fx.cfg, "t", Some(fx.lock()?), depth, None).await;
    if what == "head" {
        assert!(
            repaired.is_err(),
            "a head that cannot be read admits nothing"
        );
    } else {
        let repaired = repaired?;
        assert!(
            repaired
                .troubles
                .iter()
                .any(|trouble| trouble.contains(&told)),
            "{:?}",
            repaired.troubles
        );
        assert_eq!(repaired.lost_catalogs, Vec::<String>::new());
        assert_eq!(repaired.republish_requested, Vec::<String>::new());
        assert_eq!(repaired.republished, Vec::<String>::new());
    }
    assert_eq!(catalog.published_floors()?, floors);
    assert!(!fresh_required(&fx, floor.dest_id)?);
    assert_eq!(pending(&fx, floor.dest_id)?, None);
    assert_eq!(bucket_objects(&prefix), before);
    Ok(())
}

/// A pack lost for good takes the seal off the versions that use it and off
/// no other; the published catalog stays whole. With the source back, a
/// repair seals that version again, and every version restores.
#[tokio::test]
async fn a_lost_pack_unseals_only_the_versions_that_need_it() -> Result<()> {
    let fx = two_files().await?;
    let disk = disk(&fx)?;
    fs::write(fx.src.join("a.txt"), NEW)?;
    run_again(&fx).await?;
    let old = blake3_keyed_bytes(OLD, &fx.keys);
    fx.store(0)?.remove(&old)?;

    let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
    assert_eq!(report.unrecoverable, vec![old.to_hex()]);
    assert_eq!(report.lost_catalogs, Vec::<String>::new());
    let catalog = fx.catalog()?;
    assert!(matches!(catalog.version_seals(1)?.as_slice(),
        [seal] if seal.held_at.is_none() && !seal.sealed));
    assert!(matches!(catalog.version_seals(2)?.as_slice(),
        [seal] if seal.held_at.is_some() && seal.sealed));

    fs::write(fx.src.join("a.txt"), OLD)?;
    let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
    assert!(
        report.unrecoverable.is_empty(),
        "{:?}",
        report.unrecoverable
    );
    assert!(matches!(catalog.version_seals(1)?.as_slice(),
        [seal] if seal.held_at.is_some() && seal.sealed));
    assert_eq!(published(&fx, &disk).await?.1, 2);
    restore_versions(&fx, &[OLD, NEW]).await
}

/// A publication asked to be fresh names no piece of the one before, and its
/// attempt inherits nothing even while it is pending. Once a repair has
/// published it, an unchanged run publishes the next generation, and every
/// version opens and restores from the disk.
#[tokio::test]
async fn a_fresh_publication_names_no_earlier_piece_and_every_version_restores() -> Result<()> {
    let fx = two_files().await?;
    let disk = disk(&fx)?;
    let id = dest_id(&fx)?;
    let prior = pieces_at(&disk)?;
    {
        let lock = fx.lock()?;
        fx.catalog()?.format1_writer(&lock)?.require_fresh(id)?;
    }
    fs::write(fx.src.join("a.txt"), NEW)?;
    Box::pin(with_stop("pieces", run_again(&fx))).await?;
    let (successor, _) = pending(&fx, id)?.context("no pending publication")?;
    let inherited: i64 = raw(&fx)?.query_row(
        "SELECT count(*) FROM Format1PublicationPieces WHERE dest_id=?1 AND gen=?2 AND NOT staged",
        [id, i64::try_from(successor)?],
        |row| row.get(0),
    )?;
    assert_eq!(inherited, 0);

    let report = verify_to(&fx.cfg, "t", Some(fx.lock()?), Depth::Bytes, None).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    let fresh = floor_at(&fx)?;
    assert!(fresh.generation >= successor);
    // At least a piece of each image.
    assert!(fresh.pieces.len() >= 2);
    assert!(fresh.pieces.iter().all(|piece| !prior.contains(piece)));
    assert!(!fresh_required(&fx, id)?);

    run_again(&fx).await?;
    let tip = floor_at(&fx)?.generation;
    assert_eq!(tip, fresh.generation + 1);
    assert_eq!(pending(&fx, id)?, None);
    assert!(sealed_through(&fx, 3)?);
    assert_eq!(published(&fx, &disk).await?, (tip, 3));
    restore_versions(&fx, &[OLD, NEW, NEW]).await
}

/// A run whose publication stops keeps the version it recorded. Stopped
/// before its intents, it leaves nothing pending; stopped after its head,
/// the next run first settles that attempt with the head that was sent, and
/// publishes its own version after it.
#[tokio::test]
async fn a_stopped_publication_keeps_the_version_and_the_next_run_settles_it() -> Result<()> {
    let fx = two_files().await?;
    let disk = disk(&fx)?;
    let id = dest_id(&fx)?;
    let catalog = fx.catalog()?;
    fs::write(fx.src.join("a.txt"), NEW)?;
    let error = Box::pin(with_stop("reservation", run_again(&fx)))
        .await
        .err()
        .context("the stop was ignored")?;
    assert!(
        format!("{error:#}").contains("Stopped at reservation"),
        "{error:#}"
    );
    assert_eq!(catalog.latest_version()?, Some(2));
    assert_eq!(pending(&fx, id)?, None);
    assert_eq!(heads_at(&disk)?, [1]);

    Box::pin(with_stop("head", run_again(&fx))).await?;
    assert_eq!(catalog.latest_version()?, Some(3));
    let (attempt, hash) = pending(&fx, id)?.context("no pending attempt")?;
    // Generation 2 was reserved by the run that stopped first.
    assert_eq!(attempt, 3);
    assert_eq!(floor_at(&fx)?.generation, 1);

    run_again(&fx).await?;
    assert_eq!(catalog.latest_version()?, Some(4));
    assert_eq!(state_at(&fx, id, attempt)?.as_deref(), Some("acknowledged"));
    assert_eq!(heads_at(&disk)?, [1, 3, 4]);
    assert_eq!(
        blake3::hash(&fs::read(head_file(&disk, attempt)?)?).as_bytes(),
        &hash
    );
    assert_eq!(floor_at(&fx)?.generation, 4);
    assert!(sealed_through(&fx, 4)?);
    assert_eq!(published(&fx, &disk).await?, (4, 4));
    restore_versions(&fx, &[OLD, NEW, NEW, NEW]).await
}

/// When the images of a publication do not fit, the run names the directory
/// that is full, keeps its version and sends no head; the next run publishes.
#[tokio::test]
async fn a_full_directory_during_publication_planning_is_named() -> Result<()> {
    let fx = two_files().await?;
    let disk = disk(&fx)?;
    fs::write(fx.src.join("a.txt"), NEW)?;
    let error = Box::pin(with_stop("plan", run_again(&fx)))
        .await
        .err()
        .context("the full directory was ignored")?;
    let told = format!("{error:#}");
    let images = crate::engine::format1::image_directory(&fx.cfg.join("t.db"));
    assert!(
        told.contains("temporary directory")
            && told.contains(&crate::utils::format::escaped_path(&images)),
        "{told}"
    );
    assert_eq!(fx.catalog()?.latest_version()?, Some(2));
    assert_eq!(heads_at(&disk)?, [1]);
    run_again(&fx).await?;
    assert!(sealed_through(&fx, 3)?);
    Ok(())
}

/// A repair refuses a destination whose newest head is behind the floor on
/// record, fails, and writes nothing there: its objects, its pending
/// attempt and its floor stay as they are.
#[tokio::test]
async fn a_repair_writes_nothing_at_a_destination_it_refuses() -> Result<()> {
    let fx = two_files().await?;
    let disk = disk(&fx)?;
    let id = dest_id(&fx)?;
    fs::write(fx.src.join("a.txt"), NEW)?;
    Box::pin(with_stop("pieces", run_again(&fx))).await?;
    let (successor, head) = pending(&fx, id)?.context("no pending attempt")?;
    // The pending head on record as the floor: a head this disk never got.
    raw(&fx)?.execute(
        "UPDATE Destinations SET floor_gen=?2, floor_head=?3 WHERE dest_id=?1",
        rusqlite::params![id, i64::try_from(successor)?, head.as_slice()],
    )?;
    let before = files_below(&namespace_dir(&disk)?)?;

    let error = verify(&fx.cfg, "t", Some(fx.lock()?))
        .await
        .err()
        .context("a refused destination must fail the repair")?;
    assert!(format!("{error:#}").contains("refused"), "{error:#}");
    assert_eq!(files_below(&namespace_dir(&disk)?)?, before);
    assert_eq!(pending(&fx, id)?, Some((successor, head)));
    let floor: (i64, [u8; 32]) = raw(&fx)?.query_row(
        "SELECT floor_gen, floor_head FROM Destinations WHERE dest_id=?1",
        [id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(floor, (i64::try_from(successor)?, head));
    Ok(())
}

/// A head that was written and not confirmed says nothing of the pieces it
/// names. Where one of them is gone since, the repair does not count that
/// publication as the fresh one it asks for, and seals every piece anew.
#[tokio::test]
async fn an_unconfirmed_head_settles_no_fresh_publication() -> Result<()> {
    let fx = two_files().await?;
    let (disk, id) = (disk(&fx)?, dest_id(&fx)?);
    raw(&fx)?.execute("UPDATE DestinationAttempts SET publication_fresh=1", [])?;
    let before = pieces_at(&disk)?;
    fs::write(fx.src.join("a.txt"), NEW)?;
    Box::pin(with_stop("head", run_again(&fx))).await?;
    let (stopped, _) = pending(&fx, id)?.context("no pending publication")?;
    assert_eq!(heads_at(&disk)?.last(), Some(&stopped));
    let after = pieces_at(&disk)?;
    let new: Vec<_> = after.difference(&before).collect();
    lose(new.first().context("no new piece")?, Loss::Removed)?;

    let repaired = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
    assert!(
        repaired.lost_catalogs.is_empty(),
        "{:?}",
        repaired.lost_catalogs
    );
    assert!(!fresh_required(&fx, id)?);
    let (generation, versions) = published(&fx, &disk).await?;
    assert!(generation > stopped);
    assert_eq!(versions, 2);
    let checked = verify_to(&fx.cfg, "t", None, Depth::Bytes, None).await?;
    assert!(checked.lost_catalogs.is_empty() && checked.troubles.is_empty());
    restore_versions(&fx, &[OLD, NEW]).await
}
