//! The published catalog at each destination: the head its floor names, the
//! manifest and the pieces on record, what a check tells of them and what a
//! repair does: publish afresh where a piece or the manifest is lost, fail
//! where a destination is refused, and repair every other destination all
//! the same.

use super::*;
use crate::{
    db::sqlite::PublishedFloor,
    engine::{run::DestinationOutcome, testing::namespace_dir},
    storage::ObjectKey,
    utils::hash::BlobDigest,
};
use rusqlite::OptionalExtension as _;

/// Where the published catalog of destination `dest` lies on its disk: the
/// head its floor names, the manifest of that head and its pieces.
struct FloorFiles {
    head: PathBuf,
    manifest: PathBuf,
    pieces: Vec<PathBuf>,
}

fn sharded(namespace: &Path, dir: &str, digest: BlobDigest) -> Result<PathBuf> {
    let hash = hex::encode(digest.hash);
    Ok(namespace
        .join(dir)
        .join(hash.get(..2).context("no shard")?)
        .join(hash))
}

/// The floor on record of destination `dest` (by its place in `fx.dests`).
fn floor(fx: &Fixture, dest: usize) -> Result<PublishedFloor> {
    let catalog = fx.catalog()?;
    let id = catalog
        .destinations()?
        .get(dest)
        .context("no destination")?
        .id;
    catalog
        .published_floors()?
        .into_iter()
        .find(|floor| floor.dest_id == id)
        .context("no floor")
}

fn floor_files(fx: &Fixture, dest: usize) -> Result<FloorFiles> {
    let found = floor(fx, dest)?;
    let namespace =
        crate::engine::testing::namespace_dir(fx.dests.get(dest).context("missing disk")?)?;
    let name = found.name.context("no head name on record")?;
    let manifest = found.manifest.context("no manifest on record")?;
    let mut pieces = Vec::new();
    fx.catalog()?
        .prune_objects(found.dest_id, name, manifest, |key| {
            if let ObjectKey::CatalogPiece(digest) = key {
                pieces.push(sharded(&namespace, "catalog-pieces", digest)?);
            }
            Ok(())
        })?;
    Ok(FloorFiles {
        head: namespace.join(name.to_string()),
        manifest: sharded(&namespace, "catalog-manifests", manifest)?,
        pieces,
    })
}

/// The generation this catalog published and saw acknowledged at each
/// destination (its credit), 0 where it has none.
fn credited(fx: &Fixture) -> Result<Vec<u64>> {
    let catalog = fx.catalog()?;
    let floors = catalog.published_floors()?;
    Ok(catalog
        .destinations()?
        .iter()
        .map(|dest| {
            floors
                .iter()
                .find(|floor| floor.dest_id == dest.id && floor.credited)
                .map_or(0, |floor| floor.generation.get())
        })
        .collect())
}

/// The generations of the heads at the disk of destination `dest`, in order.
fn generations(fx: &Fixture, dest: usize) -> Result<Vec<u64>> {
    Ok(heads(fx.dests.get(dest).context("a destination")?)?
        .into_iter()
        .map(|(generation, _)| generation)
        .collect())
}

/// The publication pending at each destination: its generation and the
/// name of its private staging.
fn pending(fx: &Fixture) -> Result<Vec<Option<(u64, String)>>> {
    let conn = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
    fx.catalog()?
        .destinations()?
        .iter()
        .map(|dest| {
            conn.query_row(
                "SELECT gen, stage FROM Format1PublicationHeads
                 WHERE dest_id = ?1 AND state = 'pending'",
                [dest.id],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?
            .map(|(generation, stage)| Ok((u64::try_from(generation)?, stage)))
            .transpose()
        })
        .collect()
}

/// The private staging of the publications, and the attempts in it.
fn staging(fx: &Fixture) -> Result<(PathBuf, Vec<String>)> {
    let directory = crate::engine::format1::stage::directory(&fx.cfg.join("t.db"))?;
    let mut names = match fs::read_dir(&directory) {
        Ok(entries) => entries
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>>>()?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(err) => return Err(err.into()),
    };
    names.sort();
    Ok((directory, names))
}

/// The staging the catalog keeps a record of (a publication pending, or the
/// newest acknowledged one at a destination, which the next one builds on):
/// nothing else stays staged once a command that publishes is done.
fn kept_stages(fx: &Fixture) -> Result<Vec<String>> {
    let conn = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
    let mut stages = conn
        .prepare("SELECT stage FROM Format1PublicationHeads WHERE stage IS NOT NULL")?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<String>>>()?;
    stages.sort();
    Ok(stages)
}

/// A run in which the heads of destination `dest` cannot be written: its
/// publication stays pending there. `None` when a privileged user can write
/// there all the same.
async fn run_with_heads_denied(
    fx: &Fixture,
    dest: usize,
) -> Result<Option<crate::engine::run::RunBackupResult>> {
    let heads = namespace_dir(fx.dests.get(dest).context("a destination")?)?.join("heads");
    let Some(denied) = Denied::all(&heads)? else {
        return Ok(None);
    };
    let ran = run_again(fx).await;
    drop(denied);
    Ok(Some(ran?))
}

/// Whether each destination got what the run wrote, or only a publication
/// left pending.
fn pending_outcomes(result: &crate::engine::run::RunBackupResult) -> Vec<bool> {
    result
        .destinations
        .iter()
        .map(|report| {
            matches!(&report.outcome, DestinationOutcome::Failed(reason)
                if reason.starts_with("Catalog publication pending"))
        })
        .collect()
}

/// The hash of the head this catalog recorded for destination `dest` at
/// `generation`.
fn recorded_head(fx: &Fixture, dest: usize, generation: u64) -> Result<[u8; 32]> {
    let id = fx
        .catalog()?
        .destinations()?
        .get(dest)
        .context("a destination")?
        .id;
    Ok(rusqlite::Connection::open(fx.cfg.join("t.db"))?.query_row(
        "SELECT head_hash FROM Format1PublicationHeads WHERE dest_id = ?1 AND gen = ?2",
        rusqlite::params![id, i64::try_from(generation)?],
        |row| row.get(0),
    )?)
}

/// The manifest of destination `dest`'s floor taken out of the record: the
/// catalog no longer knows what the head there names. The head's own row
/// lets go of it too; one that names a manifest without its coverage is a
/// damaged catalog, which every command refuses.
fn forget_floor_manifest(fx: &Fixture, dest: usize) -> Result<()> {
    let found = floor(fx, dest)?;
    let conn = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
    let at = rusqlite::params![found.dest_id, i64::try_from(found.generation.get())?];
    for sql in [
        "DELETE FROM CatalogObjects WHERE dest_id = ?1 AND kind = 'manifest' AND first_gen = ?2",
        "UPDATE Format1PublicationHeads SET stage = NULL, head = NULL, baseline_hash = NULL,
             manifest_hash = NULL, manifest_len = NULL WHERE dest_id = ?1 AND gen = ?2",
    ] {
        anyhow::ensure!(conn.execute(sql, at)? == 1, "no manifest on record");
    }
    Ok(())
}

/// Whether a fresh publication is asked for at each destination.
fn fresh(fx: &Fixture) -> Result<Vec<bool>> {
    Ok(fx
        .catalog()?
        .status()?
        .destinations
        .iter()
        .map(|dest| dest.publication.fresh_required)
        .collect())
}

/// Other bytes of the same length in place of `path`.
fn flip_last_byte(path: &Path) -> Result<()> {
    let mut bytes = fs::read(path)?;
    let last = bytes.last_mut().context("an empty object")?;
    *last ^= 1;
    fs::remove_file(path)?;
    Ok(fs::write(path, bytes)?)
}

/// An object of another size is read before it is told damaged: a store that
/// answers with a wrong length for a good copy does not make it so.
#[tokio::test]
async fn a_size_mismatch_is_checked_by_reading_the_object() -> Result<()> {
    use crate::{
        format1::{
            object_name::HeadName,
            tree::{Generation, Term, TermSalt},
        },
        storage::{BlobStore, s3::mock::Answer, spool::Spooled},
    };
    let (mock, store) = crate::storage::s3::mocked().await?;
    let bytes: Vec<u8> = (0..=250_u8).cycle().take(3000).collect();
    let digest = BlobDigest::of(&bytes);
    let name = HeadName::new(
        Term::new(1)?,
        &TermSalt::parse(&[7; 32])?,
        Generation::new(1)?,
    );
    let head = ObjectKey::Format1Head(name.into());
    let manifest = ObjectKey::CatalogManifest(digest);
    for key in [&head, &manifest] {
        store
            .create_spooled(key, &Spooled::of(bytes.clone()))
            .await?;
    }
    mock.hook(|request, state| {
        (request.method == "HEAD").then(|| {
            let mut reply = state.answer(request);
            for (name, value) in &mut reply.headers {
                if name.eq_ignore_ascii_case("content-length") {
                    *value = "2".to_string();
                }
            }
            Answer::from(reply)
        })
    });
    for key in [&head, &manifest] {
        assert!(matches!(
            published::look_at(&store, key, digest, Depth::Size).await,
            crate::storage::BlobCopy::Blob(())
        ));
    }
    Ok(())
}

/// A manifest with other bytes of its length is found only by a check that
/// reads it, one that is gone by any check; neither check records anything.
/// A repair asks for a fresh publication there and publishes: the new head
/// there is acknowledged, nothing is lacking, and the fresh request is
/// settled with it.
#[tokio::test]
async fn a_lost_manifest_is_published_afresh() -> Result<()> {
    let fx = setup(2).await?;
    let before = credited(&fx)?;
    let manifest = floor_files(&fx, 1)?.manifest;

    flip_last_byte(&manifest)?;
    let report = verify(&fx.cfg, "t", None).await?;
    assert_eq!(report.lost_catalogs, Vec::<String>::new());
    let report = deep_check(&fx).await?;
    assert_eq!(report.lost_catalogs.len(), 1, "{:?}", report.lost_catalogs);
    assert!(
        report
            .lost_catalogs
            .iter()
            .all(|lost| lost.contains("manifest of generation") && lost.ends_with("is damaged")),
        "{:?}",
        report.lost_catalogs
    );

    fs::remove_file(&manifest)?;
    let report = verify(&fx.cfg, "t", None).await?;
    assert_eq!(report.lost_catalogs.len(), 1, "{:?}", report.lost_catalogs);
    assert!(
        report
            .lost_catalogs
            .iter()
            .all(|lost| lost.ends_with("is gone")),
        "{:?}",
        report.lost_catalogs
    );
    assert_eq!(credited(&fx)?, before, "a check records nothing");
    assert_eq!(fresh(&fx)?, vec![false, false]);
    assert_eq!(sealed(&fx)?, vec![true, true]);

    let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
    assert_eq!(report.republished.len(), 1, "{:?}", report.republished);
    assert_eq!(report.republish_requested.len(), 1);
    assert_eq!(report.lost_catalogs, Vec::<String>::new());
    assert_eq!(report.troubles, Vec::<String>::new());
    let after = credited(&fx)?;
    assert!(
        after.iter().zip(&before).all(|(now, was)| now > was),
        "{before:?} -> {after:?}"
    );
    assert_eq!(fresh(&fx)?, vec![false, false]);
    assert_eq!(sealed(&fx)?, vec![true, true]);

    let report = deep_check(&fx).await?;
    assert_eq!(report.lost_catalogs, Vec::<String>::new());
    assert_eq!(report.troubles, Vec::<String>::new());
    Ok(())
}

/// A lost piece makes a fresh publication there: the new publication does
/// not name the lost piece again (it would, inherited from the one before),
/// and a deep check after the repair finds everything.
#[tokio::test]
async fn a_lost_piece_is_not_named_again() -> Result<()> {
    let fx = setup(2).await?;
    let files = floor_files(&fx, 1)?;
    let piece = files.pieces.first().context("no piece")?.clone();
    fs::remove_file(&piece)?;
    let report = verify(&fx.cfg, "t", None).await?;
    assert_eq!(report.lost_catalogs.len(), 1, "{:?}", report.lost_catalogs);

    let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
    assert_eq!(report.republished.len(), 1, "{:?}", report.republished);
    assert_eq!(report.troubles, Vec::<String>::new());
    let now = floor_files(&fx, 1)?;
    assert!(now.pieces.iter().all(|path| path.is_file()));
    assert!(!now.pieces.contains(&piece));
    let report = deep_check(&fx).await?;
    assert_eq!(report.lost_catalogs, Vec::<String>::new());
    assert_eq!(report.troubles, Vec::<String>::new());
    Ok(())
}

/// A head that is gone or damaged looks like a destination rolled back: a
/// check tells it, a repair is refused there and fails, and its floor stays
/// where it was. The other destination is repaired all the same: what its
/// lost pack held is stored there again and the catalog is published there.
#[tokio::test]
async fn a_lost_head_fails_the_repair_and_the_others_are_repaired() -> Result<()> {
    for damage in [false, true] {
        let fx = setup(2).await?;
        let id = blake3_keyed_bytes(b"hello world", &fx.keys);
        let before = credited(&fx)?;
        let head = floor_files(&fx, 1)?.head;
        if damage {
            flip_last_byte(&head)?;
        } else {
            fs::remove_file(&head)?;
        }
        fx.store(0)?.remove(&id)?;

        let checked = verify(&fx.cfg, "t", None).await?;
        let state = checked.heads.get(1).map(|head| &head.state);
        assert!(
            matches!(
                state,
                Some(HeadState::Refused { .. } | HeadState::Unknown(_))
            ),
            "{state:?}"
        );
        assert!(!checked.troubles.is_empty() || checked.lost_catalogs.len() == 1);

        let repaired = verify(&fx.cfg, "t", Some(fx.lock()?)).await;
        let err = repaired
            .err()
            .context("a refused destination must fail the repair")?;
        assert!(format!("{err:#}").contains("refused") || format!("{err:#}").contains("Refused"));
        // The refused destination is no source of a copy: the pack is sealed
        // again from the file.
        let packs = fx.counted_pack_paths(0)?;
        assert!(
            !packs.is_empty() && packs.iter().all(|path| path.is_file()),
            "the other destination is repaired: {packs:?}"
        );
        assert_eq!(fx.held()?.first(), Some(&true));
        let after = credited(&fx)?;
        assert!(after.first() > before.first(), "{before:?} -> {after:?}");
        assert_eq!(after.get(1), before.get(1), "a floor never goes down");
        assert_eq!(
            floor(&fx, 1)?.generation.get(),
            *before.get(1).context("no credit")?
        );
        assert_eq!(fresh(&fx)?, vec![false, true]);
        assert_eq!(sealed(&fx)?, vec![true, false]);
    }
    Ok(())
}

/// Disks that swapped places are each taken as they are: the marker names
/// the destination, and nothing is lost or taken off record.
#[tokio::test]
async fn swapped_disks_keep_their_credits() -> Result<()> {
    let fx = setup(2).await?;
    let before = credited(&fx)?;
    let [one, two] = [0, 1].map(|index| fx.dests.get(index).cloned());
    let (Some(one), Some(two)) = (one, two) else {
        return Err(anyhow!("no destinations"));
    };
    let aside = fx.cfg.join("aside");
    let swap = || -> Result<()> {
        fs::rename(&one, &aside)?;
        fs::rename(&two, &one)?;
        Ok(fs::rename(&aside, &two)?)
    };
    swap()?;
    let report = verify_to(&fx.cfg, "t", Some(fx.lock()?), Depth::Bytes, None).await;
    assert!(report.is_err(), "a destination not on record is refused");
    let after = credited(&fx)?;
    assert!(
        after.iter().zip(&before).all(|(now, was)| now >= was),
        "{before:?} -> {after:?}"
    );
    swap()?;

    let report = deep_check(&fx).await?;
    assert_eq!(report.lost_catalogs, Vec::<String>::new());
    assert_eq!(report.troubles, Vec::<String>::new());
    assert_eq!(sealed(&fx)?, vec![true, true]);
    Ok(())
}

/// A repair whose temporary directory cannot be used records nothing: no
/// fresh request, no new publication.
#[tokio::test]
async fn a_repair_without_its_temporary_directory_records_nothing() -> Result<()> {
    let fx = setup(2).await?;
    let before = credited(&fx)?;
    fs::remove_file(floor_files(&fx, 1)?.manifest)?;
    let missing = fx.cfg.join("no such directory");
    let repaired = verify_to(&fx.cfg, "t", Some(fx.lock()?), Depth::Size, Some(&missing)).await;
    assert!(repaired.is_err());
    assert_eq!(credited(&fx)?, before);
    assert_eq!(fresh(&fx)?, vec![false, false]);
    Ok(())
}

/// A destination that cannot take the fresh publication now (its manifest
/// directory denies writes) stays lacking, and the fresh request stays on
/// record; the next repair publishes there.
#[tokio::test]
async fn a_catalog_that_could_not_be_published_again_is_still_lacking() -> Result<()> {
    let fx = setup(2).await?;
    let before = credited(&fx)?;
    let manifest = floor_files(&fx, 1)?.manifest;
    fs::remove_file(&manifest)?;
    let catalogs = manifest
        .parent()
        .and_then(Path::parent)
        .context("no manifest directory")?
        .to_path_buf();
    let Some(denied) = Denied::all(&catalogs)? else {
        return Ok(());
    };
    let repaired = verify(&fx.cfg, "t", Some(fx.lock()?)).await;
    drop(denied);
    let repaired = repaired?;
    assert_eq!(repaired.republished, Vec::<String>::new());
    assert_eq!(
        repaired.lost_catalogs.len(),
        1,
        "{:?}",
        repaired.lost_catalogs
    );
    assert!(
        repaired
            .troubles
            .iter()
            .any(|trouble| trouble.contains("did not finish")),
        "{:?}",
        repaired.troubles
    );
    assert_eq!(credited(&fx)?.get(1), before.get(1));
    assert_eq!(fresh(&fx)?, vec![false, true]);

    let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
    assert_eq!(report.troubles, Vec::<String>::new());
    assert!(credited(&fx)?.get(1) > before.get(1));
    assert_eq!(fresh(&fx)?, vec![false, false]);
    let checked = verify(&fx.cfg, "t", None).await?;
    assert_eq!(checked.lost_catalogs, Vec::<String>::new());
    Ok(())
}

/// A file whose chunk a person gave up is listed with every kept version
/// that has it, and with nothing else; a check that finds everything else
/// in place does not fail for it.
#[tokio::test]
async fn files_given_up_are_listed_with_their_versions() -> Result<()> {
    let fx = build(
        &[("a.txt", b"hello world"), ("b.txt", b"another file")],
        1,
        false,
    )
    .await?;
    let catalog = fx.catalog()?;
    let latest = catalog.latest_version()?.context("no version")?;
    let chunk = fx.keys.chunk(b"hello world");
    {
        let db = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
        db.execute(
            "INSERT INTO LostChunks (chunk_id, accepted_at, shown_version)
             SELECT chunk_id, 1,1 FROM Chunks WHERE hash = ?1",
            [chunk.as_bytes().as_slice()],
        )?;
    }
    let report = verify(&fx.cfg, "t", None).await?;
    let [(version, paths)] = report.given_up.as_slice() else {
        anyhow::bail!("expected one version: {:?}", report.given_up);
    };
    assert_eq!(*version, latest);
    assert_eq!(paths.len(), 1);
    assert!(
        paths
            .iter()
            .all(|path| path.ends_with("a.txt") && path.starts_with(&fx.src))
    );
    assert_eq!(report.troubles, Vec::<String>::new());

    let status = catalog.status()?;
    assert_eq!(status.given_up.len(), 1);
    Ok(())
}

/// Destinations enough to run out of descriptors if each held a file.
const MANY: usize = 72;

/// A repair takes up a publication pending at many destinations under a
/// descriptor limit that leaves room for no file held open per destination.
#[test]
fn publication_credits_many_destinations_under_a_low_descriptor_limit() -> Result<()> {
    use rustix::process::{Resource, Rlimit, setrlimit};

    const CHILD: &str = "BACKUP_TEST_PUBLICATION_NOFILE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let (_, module) = module_path!()
            .split_once("::")
            .context("missing test module")?;
        let test =
            format!("{module}::publication_credits_many_destinations_under_a_low_descriptor_limit");
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", &test, "--nocapture"])
            .env(CHILD, "1")
            .output()?;
        assert!(
            output.status.success() && output.stdout.starts_with(b"\nrunning 1 test\n"),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }

    // Both limits are set in the child because a scan raises the soft limit.
    // The run holds two directories per destination and two files per
    // connection of its pool. Its publication admits every destination anew
    // and holds two directories of its own meanwhile. The fifth per
    // destination is room for what else is open, handles that SQLite keeps
    // of closed connections included. Holding one more file per destination
    // uses all of it up.
    let limit = u64::try_from(5 * MANY)? + 2 * u64::from(crate::db::sqlite::pool_size()?);
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(limit),
            maximum: Some(limit),
        },
    )?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(credit_many_destinations())
}

async fn credit_many_destinations() -> Result<()> {
    let fx = build(&[], MANY, false).await?;
    let before = credited(&fx)?;
    assert!(before.iter().all(|generation| *generation > 0));
    let mut denied = Vec::new();
    for dest in &fx.dests {
        match Denied::all(&namespace_dir(dest)?.join("heads"))? {
            Some(guard) => denied.push(guard),
            None => return Ok(()),
        }
    }
    let ran = run_again(&fx).await;
    drop(denied);
    assert_eq!(pending_outcomes(&ran?), vec![true; MANY]);
    assert!(pending(&fx)?.iter().all(Option::is_some));

    let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    let after = credited(&fx)?;
    assert!(after.iter().zip(&before).all(|(now, was)| now > was));
    assert!(after.windows(2).all(|pair| pair.first() == pair.last()));
    assert!(pending(&fx)?.iter().all(Option::is_none));
    Ok(())
}

/// Every run publishes the catalog at each destination: a generation whose
/// head names the destination and its manifest, has the latest version, and
/// opens with the words to the checked images. The destinations are credited
/// with it, the version is sealed there, and nothing stays staged that no
/// record keeps. The next run publishes the next generation; a dry run
/// publishes nothing.
#[tokio::test]
async fn a_run_publishes_the_catalog_at_every_destination() -> Result<()> {
    use crate::{
        engine::format1::{Destination as Remote, ReadCredential},
        format1::{
            head::{Authority, Operation, inspect},
            tree::FounderRoot,
        },
        storage::DestinationKind,
    };

    let fx = setup(2).await?;
    let first = credited(&fx)?;
    let [one, two] = first.as_slice() else {
        anyhow::bail!("two destinations: {first:?}");
    };
    assert!(*one > 0 && one == two);
    for dest in 0..2 {
        assert_eq!(generations(&fx, dest)?, vec![*one]);
        let files = floor_files(&fx, dest)?;
        assert!(files.manifest.is_file() && files.head.is_file());
        assert!(!files.pieces.is_empty() && files.pieces.iter().all(|path| path.is_file()));
    }
    assert_eq!(sealed(&fx)?, vec![true, true]);
    assert_eq!(pending(&fx)?, vec![None, None]);
    assert_eq!(staging(&fx)?.1, kept_stages(&fx)?);

    let catalog = fx.catalog()?;
    let latest = u64::try_from(catalog.latest_version()?.context("no version")?)?;
    let disk = fx.dests.first().context("a destination")?;
    let founder = FounderRoot::from_words(crate::engine::recipients::parse_phrase(&fx.words)?)?;
    let remote = Remote::open(
        DestinationKind::Filesystem,
        &disk.to_string_lossy(),
        &catalog.backup_id()?,
    )
    .await?;
    let head = remote
        .newest(Authority::Founder(&founder), Operation::ReadOnly)
        .await?
        .context("no head")?;
    let files = floor_files(&fx, 0)?;
    assert_eq!(head.bytes(), fs::read(&files.head)?.as_slice());
    let admitted = inspect(
        head.bytes(),
        head.name(),
        remote.marker(),
        Authority::Founder(&founder),
        Operation::Strict,
    )
    .admission?
    .require_clean()?;
    assert_eq!(admitted.publication().version, latest);
    assert!(admitted.binding().destination == *remote.marker().destination());
    assert_eq!(
        *admitted.manifest_extent().hash().as_bytes(),
        *blake3::hash(&fs::read(&files.manifest)?).as_bytes()
    );
    let opened = remote
        .open_catalog(&head, ReadCredential::Founder(&founder), fx.tmp.path())
        .await?;
    assert_ne!(opened.pieces, Vec::<BlobDigest>::new());

    run_again(&fx).await?;
    let second = credited(&fx)?;
    for dest in 0..2 {
        let at = *second.get(dest).context("a destination")?;
        assert!(at > *one);
        assert_eq!(generations(&fx, dest)?, vec![*one, at]);
    }
    assert_eq!(sealed(&fx)?, vec![true, true]);

    run(RunBackupRequest {
        label: None,
        name: "t".to_string(),
        config_dir: fx.cfg.clone(),
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: true,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        carry_unmounted: None,
        allow_absent: false,
        temp_dir: None,
        progress: None,
        lock: fx.lock()?,
    })
    .await?;
    assert_eq!(credited(&fx)?, second);
    assert_eq!(
        generations(&fx, 0)?,
        vec![*one, *second.first().context("a destination")?]
    );
    Ok(())
}

/// A publication that one destination did not get (its head could not be
/// written there) stays pending, its sealed bytes kept in private staging.
/// Meanwhile a check records nothing and tells only that the latest version
/// is not sealed there, with no trouble (a pending publication is no loss).
/// The next command takes it up: a repair writes those very head bytes
/// there, credits the destination and seals the version there, and lets the
/// staging go that no record keeps.
#[tokio::test]
async fn a_publication_that_did_not_reach_a_destination_is_taken_up() -> Result<()> {
    let fx = setup(2).await?;
    let before = credited(&fx)?;
    let Some(result) = run_with_heads_denied(&fx, 1).await? else {
        return Ok(());
    };
    assert_eq!(pending_outcomes(&result), vec![false, true]);
    let now = credited(&fx)?;
    assert!(now.first() > before.first());
    assert_eq!(now.get(1), before.get(1));
    assert_eq!(sealed(&fx)?, vec![true, false]);
    let pending_now = pending(&fx)?;
    let [None, Some((generation, stage))] = pending_now.as_slice() else {
        anyhow::bail!("one publication pending at the second destination: {pending_now:?}");
    };
    assert_eq!(Some(generation), now.first());
    assert!(staging(&fx)?.1.contains(stage));

    let checked = verify(&fx.cfg, "t", None).await?;
    assert_eq!(checked.troubles, Vec::<String>::new());
    assert!(
        matches!(checked.lost_catalogs.as_slice(), [lacking]
            if lacking.contains("no catalog published there has the latest version")),
        "{:?}",
        checked.lost_catalogs
    );
    assert_eq!(credited(&fx)?, now);
    assert_eq!(pending(&fx)?, pending_now);

    let pinned = recorded_head(&fx, 1, *generation)?;
    let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
    assert_eq!(report.troubles, Vec::<String>::new());
    let (_, written) = heads(fx.dests.get(1).context("a destination")?)?
        .into_iter()
        .find(|(at, _)| at == generation)
        .context("the pending head was not written")?;
    assert_eq!(*blake3::hash(&fs::read(written)?).as_bytes(), pinned);
    assert_eq!(pending(&fx)?, vec![None, None]);
    let after = credited(&fx)?;
    assert!(after.first() == after.get(1) && after.get(1) >= Some(generation));
    assert_eq!(sealed(&fx)?, vec![true, true]);
    assert_eq!(staging(&fx)?.1, kept_stages(&fx)?);
    Ok(())
}

/// A pending publication whose staged manifest is lost is given up, its
/// generation with it: the destination gets the next publication under a
/// new generation, and the one given up is never written there.
#[tokio::test]
async fn a_lost_kept_catalog_gives_its_publication_up() -> Result<()> {
    let fx = setup(2).await?;
    if run_with_heads_denied(&fx, 1).await?.is_none() {
        return Ok(());
    }
    let pending_now = pending(&fx)?;
    let [None, Some((generation, stage))] = pending_now.as_slice() else {
        anyhow::bail!("one publication pending: {pending_now:?}");
    };
    let (directory, _) = staging(&fx)?;
    fs::remove_file(directory.join(stage).join("manifest"))?;

    let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
    assert_eq!(report.troubles, Vec::<String>::new());
    assert!(
        report
            .publication_notices
            .iter()
            .any(|notice| notice.contains(&format!("Gave up generation {generation}"))),
        "{:?}",
        report.publication_notices
    );
    assert!(!generations(&fx, 1)?.contains(generation));
    assert!(generations(&fx, 0)?.contains(generation));
    let after = credited(&fx)?;
    assert!(after.first() == after.get(1) && after.get(1) > Some(generation));
    assert_eq!(sealed(&fx)?, vec![true, true]);
    assert_eq!(pending(&fx)?, vec![None, None]);
    assert_eq!(staging(&fx)?.1, kept_stages(&fx)?);
    Ok(())
}

/// A pending publication that cannot be taken up at a destination (another
/// object has the name of its manifest there) is given up once the next
/// command publishes: the destination gets the next generation, and the
/// object that was not written by this catalog is left as it is.
#[tokio::test]
async fn a_newer_publication_takes_the_place_of_one_left_pending() -> Result<()> {
    let fx = setup(2).await?;
    if run_with_heads_denied(&fx, 1).await?.is_none() {
        return Ok(());
    }
    let pending_now = pending(&fx)?;
    let [None, Some((generation, _))] = pending_now.as_slice() else {
        anyhow::bail!("one publication pending: {pending_now:?}");
    };
    let id = fx
        .catalog()?
        .destinations()?
        .get(1)
        .context("a destination")?
        .id;
    let manifest: [u8; 32] = rusqlite::Connection::open(fx.cfg.join("t.db"))?.query_row(
        "SELECT manifest_hash FROM Format1PublicationHeads WHERE dest_id = ?1 AND gen = ?2",
        rusqlite::params![id, i64::try_from(*generation)?],
        |row| row.get(0),
    )?;
    let hex = hex::encode(manifest);
    let in_the_way = namespace_dir(fx.dests.get(1).context("a destination")?)?
        .join("catalog-manifests")
        .join(hex.get(..2).context("a shard")?)
        .join(&hex);
    fs::create_dir_all(in_the_way.parent().context("a shard")?)?;
    if in_the_way.exists() {
        fs::remove_file(&in_the_way)?;
    }
    fs::write(&in_the_way, b"not the manifest of that generation")?;

    let result = run_again(&fx).await?;
    let supplied: Vec<bool> = result
        .destinations
        .iter()
        .map(|report| report.outcome == DestinationOutcome::Supplied)
        .collect();
    assert_eq!(supplied, vec![true, true]);
    assert!(!generations(&fx, 1)?.contains(generation));
    let after = credited(&fx)?;
    assert!(after.first() == after.get(1) && after.get(1) > Some(generation));
    assert_eq!(sealed(&fx)?, vec![true, true]);
    assert_eq!(pending(&fx)?, vec![None, None]);
    assert_eq!(staging(&fx)?.1, kept_stages(&fx)?);
    assert_eq!(
        fs::read(&in_the_way)?,
        b"not the manifest of that generation",
        "an object that was not written is left as it is"
    );
    Ok(())
}

/// An object at the name of a catalog object is no evidence of anything: it
/// raises no generation. Where it is in the way of a publication (here at
/// the name of the next head of one destination), it is a conflict there
/// alone: it is left as it is, the other destination is published at under
/// that generation, and the destination in the way gets the next one in the
/// same run.
#[tokio::test]
async fn an_object_at_the_name_of_a_catalog_holds_back_only_its_destination() -> Result<()> {
    use crate::format1::{object_name::HeadName, tree::Generation};

    let fx = setup(2).await?;
    let first = *credited(&fx)?.first().context("a destination")?;
    let catalog = fx.catalog()?;
    let next: i64 = rusqlite::Connection::open(fx.cfg.join("t.db"))?.query_row(
        "SELECT max(gen) + 1 FROM Format1Publications",
        [],
        |row| row.get(0),
    )?;
    let next = u64::try_from(next)?;
    let (certificate, _) = catalog.certificate()?;
    let name = HeadName::new(
        certificate.term(),
        certificate.salt(),
        Generation::new(next)?,
    );
    let [one, two] = fx.dests.as_slice() else {
        anyhow::bail!("two destinations");
    };
    let conflict = namespace_dir(one)?.join(name.to_string());
    fs::write(&conflict, b"left by another host")?;
    let unrelated = sharded(
        &namespace_dir(two)?,
        "catalog-manifests",
        BlobDigest::of(b"no head"),
    )?;
    fs::create_dir_all(unrelated.parent().context("missing shard")?)?;
    fs::write(&unrelated, b"no head")?;

    let result = run_again(&fx).await?;
    assert!(
        result
            .destinations
            .iter()
            .all(|report| report.outcome == DestinationOutcome::Supplied),
        "{:?}",
        result.destinations
    );
    assert_eq!(credited(&fx)?, vec![next + 1, next]);
    assert_eq!(generations(&fx, 0)?, vec![first, next, next + 1]);
    assert_eq!(generations(&fx, 1)?, vec![first, next]);
    assert_eq!(sealed(&fx)?, vec![true, true]);

    run_again(&fx).await?;
    assert_eq!(credited(&fx)?, vec![next + 2, next + 2]);
    assert_eq!(staging(&fx)?.1, kept_stages(&fx)?);
    assert_eq!(fs::read(conflict)?, b"left by another host");
    assert_eq!(fs::read(unrelated)?, b"no head");
    Ok(())
}

/// Where the catalog has lost its record of the manifest that the head on
/// record names, a check cannot check the catalog there: it says so, as
/// inconclusive, and records nothing. A repair asks for a fresh publication
/// there and makes it; a check after that is clean.
#[tokio::test]
async fn publication_state_missing_from_paged_credit_is_inconclusive_until_repair() -> Result<()> {
    let fx = setup(1).await?;
    let before = credited(&fx)?;
    forget_floor_manifest(&fx, 0)?;

    let check = verify(&fx.cfg, "t", None).await?;
    assert!(
        matches!(check.troubles.as_slice(), [trouble]
            if trouble.contains("no record of its head or manifest")
                && trouble.contains("check inconclusive")),
        "{:?}",
        check.troubles
    );
    assert_eq!(check.lost_catalogs, Vec::<String>::new());
    assert_eq!(credited(&fx)?, before);
    assert_eq!(fresh(&fx)?, vec![false]);

    let repaired = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
    assert!(repaired.troubles.is_empty(), "{:?}", repaired.troubles);
    assert_eq!(repaired.lost_catalogs, Vec::<String>::new());
    assert_eq!(repaired.republished, Vec::<String>::new());
    assert_eq!(repaired.republish_requested.len(), 1);
    assert!(credited(&fx)?.first() > before.first());
    assert_eq!(fresh(&fx)?, vec![false]);
    let check = deep_check(&fx).await?;
    assert!(check.troubles.is_empty(), "{:?}", check.troubles);
    assert_eq!(check.lost_catalogs, Vec::<String>::new());
    Ok(())
}

/// A fresh publication that cannot be made (the manifest directory there
/// denies writes) keeps the credit there and what is held of every version,
/// and the fresh request stays on record: until it is met no version counts
/// as sealed there, since the catalog there may not open. Every version
/// still restores, and the next repair seals them all again.
#[tokio::test]
async fn failed_republication_keeps_credit_and_holdings() -> Result<()> {
    let fx = build(
        &[("a.txt", b"hello world"), ("steady", b"unchanged")],
        1,
        false,
    )
    .await?;
    fs::write(fx.src.join("a.txt"), b"changed")?;
    run_again(&fx).await?;
    forget_floor_manifest(&fx, 0)?;
    let before = credited(&fx)?;
    let manifests =
        namespace_dir(fx.dests.first().context("a destination")?)?.join("catalog-manifests");
    let Some(denied) = Denied::all(&manifests)? else {
        return Ok(());
    };
    let repaired = verify(&fx.cfg, "t", Some(fx.lock()?)).await;
    drop(denied);
    let repaired = repaired?;
    assert_eq!(repaired.lost_catalogs, Vec::<String>::new());
    assert_eq!(repaired.republished, Vec::<String>::new());
    assert_eq!(repaired.republish_requested.len(), 1);
    assert!(
        repaired
            .troubles
            .iter()
            .any(|trouble| trouble.contains("did not finish")),
        "{:?}",
        repaired.troubles
    );
    assert_eq!(credited(&fx)?, before);
    assert_eq!(fresh(&fx)?, vec![true]);
    let catalog = fx.catalog()?;
    let seals = |sealed: bool| -> Result<()> {
        for version in [1, 2] {
            let seals = catalog.version_seals(version)?;
            assert!(
                matches!(seals.as_slice(), [seal]
                    if seal.held_at.is_some() && seal.sealed == sealed),
                "{seals:?}"
            );
        }
        Ok(())
    };
    seals(false)?;
    for contents in [b"changed".as_slice(), b"unchanged"] {
        let id = blake3_keyed_bytes(contents, &fx.keys);
        assert_eq!(restore_content(&fx, &id).await?, contents);
    }
    let repaired = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
    assert!(repaired.troubles.is_empty(), "{:?}", repaired.troubles);
    assert_eq!(fresh(&fx)?, vec![false]);
    seals(true)
}

/// A destination removed and added again keeps what is on record of its
/// heads (a floor never goes down): the edit that adds it admits it and
/// publishes above that floor at once, a check takes the new head, and a
/// repair admits it.
#[tokio::test]
async fn a_head_is_admitted_after_removing_and_readding_its_marker() -> Result<()> {
    use crate::engine::testing::set_destinations;

    let fx = setup(1).await?;
    let before = floor(&fx, 0)?;
    let [disk] = fx.dests.as_slice() else {
        anyhow::bail!("expected one disk");
    };
    set_destinations(&fx.cfg, "t", &[])?;
    let ids: Vec<i64> = fx
        .catalog()?
        .destinations()?
        .iter()
        .map(|dest| dest.id)
        .collect();
    assert_eq!(ids, Vec::<i64>::new());
    set_destinations(&fx.cfg, "t", &[disk])?;

    let after = floor(&fx, 0)?;
    assert!(after.generation > before.generation, "{before:?} {after:?}");
    assert_eq!(
        generations(&fx, 0)?,
        [before.generation.get(), after.generation.get()]
    );
    let check = verify(&fx.cfg, "t", None).await?;
    assert!(matches!(
        check.heads.first().map(|head| &head.state),
        Some(HeadState::Current { ahead: false, generation, .. })
            if *generation == after.generation.get()
    ));
    let repaired = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
    assert!(repaired.troubles.is_empty(), "{:?}", repaired.troubles);
    Ok(())
}

/// A check reads the head on record and the manifest it names: a manifest
/// of other bytes of its length is found by a check that reads it, a head
/// that is gone by any check. A repair refuses the destination whose head
/// is gone and fails. Its floor and credit stay, and no version is sealed
/// there until a new catalog is.
#[tokio::test]
async fn paged_credit_checks_remote_head_and_manifest() -> Result<()> {
    let fx = setup(1).await?;
    let before = credited(&fx)?;
    let files = floor_files(&fx, 0)?;
    let generation = *before.first().context("a destination")?;
    let valid = fs::read(&files.manifest)?;
    fs::remove_file(&files.manifest)?;
    fs::write(&files.manifest, vec![0; valid.len()])?;
    let shallow = verify(&fx.cfg, "t", None).await?;
    assert_eq!(shallow.lost_catalogs, Vec::<String>::new());
    assert!(shallow.troubles.is_empty(), "{:?}", shallow.troubles);
    let deep = deep_check(&fx).await?;
    assert!(
        matches!(deep.lost_catalogs.as_slice(), [loss]
            if loss.contains(&format!("manifest of generation {generation} is damaged"))),
        "{:?}",
        deep.lost_catalogs
    );

    fs::remove_file(&files.manifest)?;
    fs::write(&files.manifest, valid)?;
    fs::remove_file(&files.head)?;
    let shallow = verify(&fx.cfg, "t", None).await?;
    assert!(
        shallow
            .lost_catalogs
            .iter()
            .any(|loss| loss.contains(&format!("head of generation {generation} is gone"))),
        "{:?}",
        shallow.lost_catalogs
    );
    let repaired = verify(&fx.cfg, "t", Some(fx.lock()?)).await;
    assert!(repaired.is_err(), "a destination rolled back is refused");
    assert_eq!(credited(&fx)?, before);
    assert_eq!(fresh(&fx)?, vec![true]);
    assert_eq!(sealed(&fx)?, vec![false]);
    Ok(())
}

/// What is in place of a staged manifest and cannot be it (a link) gives its
/// publication up, as one that is gone does: it holds back nothing else
/// (here the repair of a pack at the other destination). Staging that no
/// record keeps (a command stopped before it let it go) is let go by the
/// next command that publishes; what a link leads to is left as it is.
#[tokio::test]
async fn what_cannot_be_a_kept_catalog_gives_its_publication_up() -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};

    let fx = setup(2).await?;
    if run_with_heads_denied(&fx, 1).await?.is_none() {
        return Ok(());
    }
    let pending_now = pending(&fx)?;
    let [None, Some((generation, stage))] = pending_now.as_slice() else {
        anyhow::bail!("one publication pending: {pending_now:?}");
    };
    let (directory, _) = staging(&fx)?;
    let kept = directory.join(stage).join("manifest");
    let target = fx.cfg.join("kept elsewhere");
    fs::rename(&kept, &target)?;
    std::os::unix::fs::symlink(&target, &kept)?;
    // Left behind by a command that stopped after its publication settled.
    let leftover = directory.join("stage-zzzzzz");
    fs::DirBuilder::new().mode(0o700).create(&leftover)?;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(leftover.join("manifest"))?;
    let id = blake3_keyed_bytes(b"hello world", &fx.keys);
    fx.store(0)?.remove(&id)?;

    let report = verify(&fx.cfg, "t", Some(fx.lock()?)).await?;
    assert_eq!(report.troubles, Vec::<String>::new());
    assert_eq!(report.repaired_by_copy, 1);
    assert!(!generations(&fx, 1)?.contains(generation));
    let after = credited(&fx)?;
    assert!(after.first() == after.get(1) && after.get(1) > Some(generation));
    assert_eq!(pending(&fx)?, vec![None, None]);
    assert!(!leftover.exists(), "staging no record keeps is let go");
    assert!(target.exists(), "what a link leads to is left as it is");
    Ok(())
}
