//! Publication continuity across retries: what a stopped, refused or
//! conflicting attempt leaves at each destination, what the next
//! publication settles of it, and what it gives up and starts again.

use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    sync::atomic::{AtomicBool, Ordering},
};

use super::*;
use crate::{
    db::sqlite::Idents,
    format1::{manifest::Manifest, object_name::HeadName},
    utils::hash::BlobDigest,
};

const STOPS: [&str; 7] = [
    "reservation",
    "staging",
    "intents",
    "pieces",
    "manifest",
    "head",
    "acknowledgement",
];

/// Where the objects of this backup lie at the disk `disk`.
fn namespace(disk: &Path) -> Result<PathBuf> {
    Ok(disk.join(founder()?.identity()?.backup().namespace()))
}

/// The name of the head of `generation` in the founder's first term.
fn head(generation: u64) -> Result<HeadName> {
    Ok(HeadName::new(
        Term::new(1)?,
        &TermSalt::parse(&[89; 32])?,
        Generation::new(generation)?,
    ))
}

/// The path of the object of `family` named by `hash` below `root`.
fn sharded(root: &Path, family: &str, hash: &[u8]) -> Result<PathBuf> {
    let hex = hex::encode(hash);
    Ok(root
        .join(family)
        .join(hex.get(..2).context("No shard")?)
        .join(&hex))
}

/// Each object below a directory, by its path: its inode and its bytes.
type Objects = BTreeMap<PathBuf, (u64, Vec<u8>)>;

/// Every object below `dir`, apart from the staging of the store.
fn objects(dir: &Path) -> Result<Objects> {
    let mut found = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name() == ".tmp" {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            found.append(&mut objects(&path)?);
        } else {
            found.insert(path.clone(), (meta.ino(), fs::read(&path)?));
        }
    }
    Ok(found)
}

/// How many objects of each family (`heads`, `catalog-pieces`, ...) below
/// `root` are in `after` and not in `before`. Every object of `before` is
/// still there, the same file with the same bytes.
fn added(root: &Path, before: &Objects, after: &Objects) -> Result<BTreeMap<String, usize>> {
    for (path, object) in before {
        ensure!(
            after.get(path) == Some(object),
            "{} was replaced or removed",
            escaped_path(path)
        );
    }
    let mut families = BTreeMap::new();
    for path in after.keys().filter(|path| !before.contains_key(*path)) {
        let family = path
            .strip_prefix(root)?
            .components()
            .next()
            .context("An object without a name")?
            .as_os_str()
            .to_str()
            .context("An object family that is not text")?
            .to_owned();
        *families.entry(family).or_insert(0) += 1;
    }
    Ok(families)
}

/// The head bytes of the attempt pending at destination `id`.
fn pending_head(fixture: &Fixture, id: i64) -> Result<Option<Vec<u8>>> {
    Ok(fixture
        .db
        .query_row(
            "SELECT head FROM Format1PublicationHeads WHERE dest_id=?1 AND state='pending'",
            [id],
            |row| row.get(0),
        )
        .optional()?)
}

/// The state of the attempt of `generation` at destination `id`.
fn state_at(fixture: &Fixture, id: i64, generation: i64) -> Result<Option<String>> {
    Ok(fixture
        .db
        .query_row(
            "SELECT state FROM Format1PublicationHeads WHERE dest_id=?1 AND gen=?2",
            [id, generation],
            |row| row.get(0),
        )
        .optional()?)
}

/// The private staging of the attempt pending at destination `id`.
fn stage_of(fixture: &Fixture, id: i64) -> Result<PathBuf> {
    let name: String = fixture.db.query_one(
        "SELECT stage FROM Format1PublicationHeads WHERE dest_id=?1 AND state='pending'",
        [id],
        |row| row.get(0),
    )?;
    Ok(super::super::stage::directory(fixture.catalog.db_path())?.join(name))
}

/// Stop the next publication once its intents are on record.
async fn stop_after_intents(fixture: &Fixture) -> Result<()> {
    let error = Box::pin(with_stop("intents", fixture.publish()))
        .await
        .err()
        .context("The publication did not stop")?;
    ensure!(
        format!("{error:#}").contains("Stopped at intents"),
        "{error:#}"
    );
    Ok(())
}

/// A bucket destination, and the key of the namespace of the backup there.
fn bucket(fixture: &Fixture) -> Result<(i64, String)> {
    let prefix = format!("f1-{:016x}", rand::random::<u64>());
    let id = fixture.configure(DestinationKind::S3, &format!("s3://mock/bucket/{prefix}"))?;
    Ok((
        id,
        format!("{prefix}/{}", founder()?.identity()?.backup().namespace()),
    ))
}

/// The requests the bucket was sent below `root` since entry `start` of its log.
fn requests(root: &str, start: usize) -> Vec<String> {
    mock::shared()
        .0
        .state()
        .log
        .iter()
        .skip(start)
        .filter(|entry| {
            entry
                .split_once(' ')
                .is_some_and(|(_, key)| key.starts_with(root))
        })
        .cloned()
        .collect()
}

fn mode(path: &Path) -> Result<u32> {
    Ok(fs::symlink_metadata(path)?.permissions().mode() & 0o777)
}

/// A publication stopped at any of its steps, at every destination at once,
/// leaves at each destination what it had sent: nothing up to its intents,
/// then its pieces, its manifest and its head, in that order. The next
/// publication sends the same pinned attempt (or skips the generation that
/// never got intents), replaces nothing that was sent, keeps the staging of
/// the attempts acknowledged last only, without their pieces, and publishes
/// on.
#[tokio::test]
async fn every_stop_keeps_what_was_sent_and_the_next_publication_settles_it() -> Result<()> {
    for stop in STOPS {
        Box::pin(stop_and_settle(stop))
            .await
            .with_context(|| format!("Stopped at {stop}"))?;
    }
    Ok(())
}

async fn stop_and_settle(stop: &'static str) -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (first, first_disk) = fixture.disk("first")?;
    let (second, second_disk) = fixture.disk("second")?;
    let ids = [first, second];
    fixture.initial_files(2)?;
    for id in ids {
        fixture.provision(id).await?;
    }
    let report = fixture.publish().await?;
    for id in ids {
        assert_eq!(acknowledged(&report, id)?.0, 1);
    }
    let roots = [namespace(&first_disk)?, namespace(&second_disk)?];
    let before = roots
        .iter()
        .map(|root| objects(root))
        .collect::<Result<Vec<_>>>()?;
    fixture.append(2)?;

    let stopped = Box::pin(with_stop(stop, fixture.publish())).await;
    let recorded = !matches!(stop, "reservation" | "staging");
    told_stop(stop, &stopped);
    let mut intents = Vec::new();
    for id in ids {
        let floor = if stop == "acknowledgement" { 2 } else { 1 };
        assert_eq!(fixture.floor(id)?, floor);
        let intent = pending_head(&fixture, id)?;
        assert_eq!(intent.is_some(), recorded && stop != "acknowledgement");
        intents.push(intent);
    }
    let mut arrived = Vec::new();
    for (root, before) in roots.iter().zip(&before) {
        arrived.push(arrived_in_order(stop, root, before)?);
    }

    let report = fixture.publish().await?;
    for id in ids {
        assert_eq!(acknowledged(&report, id)?.0, 3);
        assert_eq!(fixture.floor(id)?, 3);
        // Generation 2 is acknowledged everywhere, or it never had intents.
        assert_eq!(
            state_at(&fixture, id, 2)?.as_deref(),
            recorded.then_some("acknowledged")
        );
    }
    for ((root, arrived), intent) in roots.iter().zip(&arrived).zip(&intents) {
        added(root, arrived, &objects(root)?)?;
        if let Some(intent) = intent {
            assert_eq!(&fs::read(root.join(head(2)?.to_string()))?, intent);
        }
    }
    only_acknowledged_stages(&fixture)?;
    Box::pin(read_rows(
        &fixture,
        DestinationKind::Filesystem,
        &escaped_path(&second_disk),
        2,
        3,
    ))
    .await
}

/// Up to its intents the stop is the publication's own error; once it
/// sends, it is what each of the two destinations tells.
fn told_stop(stop: &str, stopped: &Result<Vec<(i64, PublicationStatus)>>) {
    let sending = matches!(stop, "pieces" | "manifest" | "head" | "acknowledgement");
    let stopped_at = format!("Stopped at {stop}");
    match stopped {
        Err(error) => assert!(
            !sending && format!("{error:#}").contains(&stopped_at),
            "{error:#}"
        ),
        Ok(report) => {
            assert!(sending, "{report:?}");
            assert_eq!(report.len(), 2);
            assert!(
                report.iter().all(|(_, status)| matches!(status,
                    PublicationStatus::Pending(reason) if reason.contains(&stopped_at))),
                "{report:?}"
            );
        }
    }
}

/// What a publication stopped at `stop` sent below `root` since `before`:
/// its pieces, then its manifest, then its head, and nothing else.
fn arrived_in_order(stop: &str, root: &Path, before: &Objects) -> Result<Objects> {
    let now = objects(root)?;
    let families = added(root, before, &now)?;
    let count = |family: &str| families.get(family).copied().unwrap_or(0);
    assert_eq!(
        count("catalog-pieces") > 0,
        matches!(stop, "pieces" | "manifest" | "head" | "acknowledgement"),
        "{families:?}"
    );
    assert_eq!(
        count("catalog-manifests"),
        usize::from(matches!(stop, "manifest" | "head" | "acknowledgement")),
        "{families:?}"
    );
    assert_eq!(
        count("heads"),
        usize::from(matches!(stop, "head" | "acknowledgement")),
        "{families:?}"
    );
    assert!(
        families.keys().all(|family| {
            ["catalog-pieces", "catalog-manifests", "heads"].contains(&family.as_str())
        }),
        "{families:?}"
    );
    Ok(now)
}

/// Only the attempts acknowledged last keep their staging, one for each of
/// the two destinations, and without their pieces.
fn only_acknowledged_stages(fixture: &Fixture) -> Result<()> {
    let stages = super::super::stage::directory(fixture.catalog.db_path())?;
    let mut names = BTreeSet::new();
    for entry in fs::read_dir(&stages)? {
        let entry = entry?;
        for file in fs::read_dir(entry.path())? {
            let kept = file?.file_name();
            assert!(
                kept.to_str().is_none_or(|name| !name.starts_with("piece-")),
                "An acknowledged attempt kept its pieces"
            );
        }
        names.insert(
            entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("A staging name that is not text"))?,
        );
    }
    let referenced = {
        let mut query = fixture
            .db
            .prepare("SELECT stage FROM Format1PublicationHeads WHERE stage IS NOT NULL")?;
        query
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<BTreeSet<_>>>()?
    };
    assert_eq!(names, referenced);
    assert_eq!(names.len(), 2);
    Ok(())
}

/// What a resume settles at one destination (an attempt acknowledged, an
/// attempt whose staging is lost given up) stays settled when a later step
/// of the same publication stops it with an error.
#[tokio::test]
async fn what_a_resume_settles_stays_settled_when_a_later_step_stops() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (first, _) = fixture.disk("first")?;
    let (second, _) = fixture.disk("second")?;
    let (lost, lost_disk) = fixture.disk("third")?;
    fixture.initial_files(1)?;
    for id in [first, second, lost] {
        fixture.provision(id).await?;
    }
    stop_after_intents(&fixture).await?;
    fs::remove_dir_all(stage_of(&fixture, lost)?)?;

    let error = Box::pin(with_stop("reservation", fixture.publish()))
        .await
        .err()
        .context("The stop was ignored")?;
    assert!(
        format!("{error:#}").contains("Stopped at reservation"),
        "{error:#}"
    );
    for id in [first, second] {
        assert_eq!(state_at(&fixture, id, 1)?.as_deref(), Some("acknowledged"));
        assert_eq!(fixture.floor(id)?, 1);
    }
    assert_eq!(state_at(&fixture, lost, 1)?.as_deref(), Some("cancelled"));
    assert_eq!(fixture.floor(lost)?, 0);
    for id in [first, second, lost] {
        assert_eq!(pending_head(&fixture, id)?, None);
    }

    let report = fixture.publish().await?;
    for id in [first, second, lost] {
        assert_eq!(acknowledged(&report, id)?.0, 3);
    }
    Box::pin(read_rows(
        &fixture,
        DestinationKind::Filesystem,
        &escaped_path(&lost_disk),
        1,
        1,
    ))
    .await
}

/// Another object at the name of a staged piece, manifest or head stays
/// where it is. It costs only that destination its attempt: the attempt is
/// given up there and a new generation follows, while the other destination
/// keeps the attempt it resumed. Nothing later is held up by it.
#[tokio::test]
async fn an_occupied_name_costs_only_its_destination_the_generation() -> Result<()> {
    for family in ["catalog-pieces", "catalog-manifests", "heads"] {
        let mut fixture = Fixture::new()?;
        let (taken, taken_disk) = fixture.disk("first")?;
        let (other, _) = fixture.disk("second")?;
        fixture.initial_files(2)?;
        fixture.provision(taken).await?;
        fixture.provision(other).await?;
        stop_after_intents(&fixture).await?;
        let root = namespace(&taken_disk)?;
        let path = match family {
            "catalog-pieces" => {
                let hash: Vec<u8> = fixture.db.query_one(
                    "SELECT hash FROM Format1PublicationPieces
                     WHERE dest_id=?1 AND gen=1 AND staged ORDER BY hash LIMIT 1",
                    [taken],
                    |row| row.get(0),
                )?;
                sharded(&root, family, &hash)?
            }
            "catalog-manifests" => {
                let hash: Vec<u8> = fixture.db.query_one(
                    "SELECT manifest_hash FROM Format1PublicationHeads WHERE dest_id=?1 AND gen=1",
                    [taken],
                    |row| row.get(0),
                )?;
                sharded(&root, family, &hash)?
            }
            _ => root.join(head(1)?.to_string()),
        };
        fs::create_dir_all(path.parent().context("No parent")?)?;
        fs::write(&path, b"foreign object")?;

        let report = fixture.publish().await?;
        assert_eq!(acknowledged(&report, taken)?.0, 2, "{family}");
        assert_eq!(acknowledged(&report, other)?.0, 2, "{family}");
        assert_eq!(
            state_at(&fixture, taken, 1)?.as_deref(),
            Some("cancelled"),
            "{family}"
        );
        assert_eq!(
            state_at(&fixture, other, 1)?.as_deref(),
            Some("acknowledged"),
            "{family}"
        );
        let pieces: i64 = fixture.db.query_one(
            "SELECT count(*) FROM Format1PublicationPieces WHERE dest_id=?1 AND gen=1",
            [taken],
            |row| row.get(0),
        )?;
        assert_eq!(pieces, 0, "{family}");
        assert_eq!(fs::read(&path)?, b"foreign object", "{family}");
        if family != "heads" {
            assert!(!root.join(head(1)?.to_string()).exists(), "{family}");
        }
        Box::pin(read_rows(
            &fixture,
            DestinationKind::Filesystem,
            &escaped_path(&taken_disk),
            1,
            2,
        ))
        .await?;

        let report = fixture.publish().await?;
        assert_eq!(acknowledged(&report, taken)?.0, 3, "{family}");
        assert_eq!(acknowledged(&report, other)?.0, 3, "{family}");
    }
    Ok(())
}

/// A destination removed while its attempt is pending takes that attempt
/// with it, and its staging goes. The other destination's attempt stays
/// whole and is the one its destination gets.
#[tokio::test]
async fn removing_a_destination_with_a_pending_attempt_leaves_the_others_whole() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (removed, _) = fixture.disk("first")?;
    let (kept, kept_disk) = fixture.disk("second")?;
    fixture.initial_files(2)?;
    fixture.provision(removed).await?;
    fixture.provision(kept).await?;
    stop_after_intents(&fixture).await?;
    let gone = stage_of(&fixture, removed)?;
    let stays = stage_of(&fixture, kept)?;
    let staged = objects(&stays)?;
    let intent = pending_head(&fixture, kept)?.context("No pending attempt")?;

    fixture
        .catalog
        .set_destinations(&[escaped_path(&kept_disk)], &Idents::new())?;
    assert_eq!(pending_head(&fixture, removed)?, None);
    assert_eq!(pending_head(&fixture, kept)?.as_ref(), Some(&intent));
    assert_eq!(objects(&stays)?, staged);

    let report = fixture.publish().await?;
    assert_eq!(report.len(), 1, "{report:?}");
    assert_eq!(acknowledged(&report, kept)?.0, 2);
    assert_eq!(
        fs::read(namespace(&kept_disk)?.join(head(1)?.to_string()))?,
        intent
    );
    assert!(!gone.exists());
    Box::pin(read_rows(
        &fixture,
        DestinationKind::Filesystem,
        &escaped_path(&kept_disk),
        1,
        2,
    ))
    .await
}

/// The staging of an attempt is private also under a umask that lets the
/// group write: the directories are the user's alone, each staged file too.
#[tokio::test]
async fn staged_attempts_are_private_under_a_permissive_umask() -> Result<()> {
    const CHILD: &str = "BACKUP_TEST_FORMAT1_STAGE_UMASK";
    const TEST: &str =
        "engine::format1::tests::resume::staged_attempts_are_private_under_a_permissive_umask";
    if std::env::var_os(CHILD).is_none() {
        let output = Command::new("sh")
            .args(["-c", "umask 0002; exec \"$@\"", "sh"])
            .arg(std::env::current_exe()?)
            .args(["--exact", TEST, "--nocapture"])
            .env(CHILD, "1")
            .output()?;
        ensure!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
        return Ok(());
    }

    let mut fixture = Fixture::new()?;
    let (id, _) = fixture.disk("disk")?;
    fixture.initial_files(1)?;
    fixture.provision(id).await?;
    stop_after_intents(&fixture).await?;
    let stages = super::super::stage::directory(fixture.catalog.db_path())?;
    assert_eq!(mode(&stages)?, 0o700);
    let stage = stage_of(&fixture, id)?;
    assert_eq!(mode(&stage)?, 0o700);
    let mut files = 0;
    for entry in fs::read_dir(&stage)? {
        let path = entry?.path();
        assert!(fs::symlink_metadata(&path)?.is_file());
        assert_eq!(mode(&path)?, 0o600, "{}", escaped_path(&path));
        files += 1;
    }
    // Its baseline, its manifest and at least one piece.
    assert!(files >= 3, "{files} staged files");
    // The private attempt is the one sent: settled, then the next follows.
    assert_eq!(acknowledged(&fixture.publish().await?, id)?.0, 2);
    assert_eq!(state_at(&fixture, id, 1)?.as_deref(), Some("acknowledged"));
    Ok(())
}

/// The sweep of the staging removes only attempts it made and nobody
/// refers to: names of no attempt, and attempts that hold anything it does
/// not stage, stay as they are.
#[tokio::test]
async fn the_sweep_removes_only_attempts_it_made() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (id, _) = fixture.disk("disk")?;
    fixture.initial_files(1)?;
    fixture.provision(id).await?;
    assert_eq!(acknowledged(&fixture.publish().await?, id)?.0, 1);
    let stages = super::super::stage::directory(fixture.catalog.db_path())?;
    let piece = format!("piece-{}", "a".repeat(64));
    for name in ["stage-ABCDEF", "stage-ABCDEG", "stage-ABC123"] {
        let dir = stages.join(name);
        fs::create_dir(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    let foreign = [
        stages.join("notes.txt"),
        stages.join("stage-notes"),
        stages.join("stage-ABCDEF").join("notes.txt"),
        stages.join("stage-ABCDEF").join("manifest"),
        stages
            .join("stage-ABCDEG")
            .join(format!("piece-{}", "A".repeat(64))),
    ];
    for path in &foreign {
        fs::write(path, b"personal notes")?;
    }
    // What a stopped attempt that nobody refers to left.
    let stopped = stages.join("stage-ABC123");
    for name in ["baseline", "manifest", piece.as_str()] {
        fs::write(stopped.join(name), b"short")?;
    }

    fixture.append(2)?;
    assert_eq!(acknowledged(&fixture.publish().await?, id)?.0, 2);
    for path in &foreign {
        assert_eq!(fs::read(path)?, b"personal notes", "{}", escaped_path(path));
    }
    assert!(!stopped.exists());
    fixture.append(3)?;
    assert_eq!(acknowledged(&fixture.publish().await?, id)?.0, 3);
    for path in &foreign {
        assert_eq!(fs::read(path)?, b"personal notes", "{}", escaped_path(path));
    }
    Ok(())
}

/// A pending attempt whose staging is lost or damaged is given up, and the
/// next attempt still inherits from the acknowledged publication: it sends
/// what changed, not everything.
#[tokio::test]
async fn a_lost_pending_stage_still_inherits_from_the_acknowledged_publication() -> Result<()> {
    for damage in ["missing", "damaged"] {
        let mut fixture = Fixture::new()?;
        let (id, disk) = fixture.disk("disk")?;
        fixture.initial_files(2_000)?;
        fixture.provision(id).await?;
        let (_, whole) = acknowledged(&fixture.publish().await?, id)?;
        fixture.append(2)?;
        stop_after_intents(&fixture).await?;
        let stage = stage_of(&fixture, id)?;
        if damage == "missing" {
            fs::remove_dir_all(&stage)?;
        } else {
            fs::write(stage.join("manifest"), b"damaged")?;
        }

        let (generation, sent) = acknowledged(&fixture.publish().await?, id)?;
        assert_eq!(generation, 3, "{damage}");
        assert!(sent < whole / 2, "{damage}: {sent} of {whole}");
        assert_eq!(
            state_at(&fixture, id, 2)?.as_deref(),
            Some("cancelled"),
            "{damage}"
        );
        Box::pin(read_rows(
            &fixture,
            DestinationKind::Filesystem,
            &escaped_path(&disk),
            2,
            2_001,
        ))
        .await?;
    }
    Ok(())
}

/// A pending attempt that cannot be read back as it was pinned (a FIFO or
/// a socket in place of its manifest, a manifest that cannot be read, a
/// head that is not the one on record) is given up without waiting on it,
/// and nothing of it reaches its destination. The other destination's
/// attempt is the one it gets.
#[tokio::test]
async fn a_pending_attempt_that_cannot_be_read_back_is_given_up_alone() -> Result<()> {
    for damage in ["fifo", "socket", "unreadable", "record"] {
        let mut fixture = Fixture::new()?;
        let (bad, bad_disk) = fixture.disk("first")?;
        let (good, good_disk) = fixture.disk("second")?;
        fixture.initial_files(1)?;
        fixture.provision(bad).await?;
        fixture.provision(good).await?;
        stop_after_intents(&fixture).await?;
        let intent = pending_head(&fixture, good)?.context("No pending attempt")?;
        let manifest = stage_of(&fixture, bad)?.join("manifest");
        let listener = match damage {
            "fifo" => {
                fs::remove_file(&manifest)?;
                ensure!(
                    Command::new("mkfifo").arg(&manifest).status()?.success(),
                    "Cannot make a FIFO"
                );
                None
            }
            "socket" => {
                fs::remove_file(&manifest)?;
                // The path of a socket has to be short: reach it through a link.
                let short = tempfile::tempdir_in("/tmp")?;
                let link = short.path().join("stage");
                std::os::unix::fs::symlink(manifest.parent().context("No stage")?, &link)?;
                Some(std::os::unix::net::UnixListener::bind(
                    link.join("manifest"),
                )?)
            }
            "unreadable" => {
                fs::set_permissions(&manifest, fs::Permissions::from_mode(0o000))?;
                // A privileged user reads it all the same.
                if fs::File::open(&manifest).is_ok() {
                    continue;
                }
                None
            }
            _ => {
                fixture.db.execute(
                    "UPDATE Format1PublicationHeads SET head_hash=zeroblob(32)
                     WHERE dest_id=?1 AND state='pending'",
                    [bad],
                )?;
                None
            }
        };

        let report = fixture.publish().await?;
        assert_eq!(acknowledged(&report, bad)?.0, 2, "{damage}");
        assert_eq!(acknowledged(&report, good)?.0, 2, "{damage}");
        assert_eq!(
            state_at(&fixture, bad, 1)?.as_deref(),
            Some("cancelled"),
            "{damage}"
        );
        assert_eq!(
            state_at(&fixture, good, 1)?.as_deref(),
            Some("acknowledged"),
            "{damage}"
        );
        assert!(
            !namespace(&bad_disk)?.join(head(1)?.to_string()).exists(),
            "{damage}"
        );
        assert_eq!(
            fs::read(namespace(&good_disk)?.join(head(1)?.to_string()))?,
            intent,
            "{damage}"
        );
        Box::pin(read_rows(
            &fixture,
            DestinationKind::Filesystem,
            &escaped_path(&bad_disk),
            1,
            1,
        ))
        .await?;
        drop(listener);
    }
    Ok(())
}

/// A head that reached its bucket but whose acknowledgement the catalog
/// refuses (another head of that generation is on record meanwhile) earns
/// nothing there and stays pending; the other destination is acknowledged.
/// The next publication refuses that bucket and publishes at the other.
#[tokio::test]
async fn a_refused_acknowledgement_leaves_the_other_destinations_acknowledged() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (remote, root) = bucket(&fixture)?;
    let (disk, _) = fixture.disk("disk")?;
    fixture.initial_files(1)?;
    fixture.provision(remote).await?;
    fixture.provision(disk).await?;
    let key = format!("{root}/{}", head(1)?);
    let catalog = fixture.base.join("working.db");
    mock::shared().0.add_hook(move |request, _| {
        if request.method == "PUT" && request.key == key {
            let raised = Connection::open(&catalog).and_then(|db| {
                db.execute(
                    "UPDATE Destinations SET floor_gen=1, floor_head=?2 WHERE dest_id=?1",
                    params![remote, [9_u8; 32].as_slice()],
                )
            });
            assert_eq!(raised.ok(), Some(1));
        }
        None
    });

    let report = fixture.publish().await?;
    assert_eq!(acknowledged(&report, disk)?.0, 1);
    assert!(
        report.iter().any(|(id, status)| *id == remote
            && matches!(status, PublicationStatus::Pending(reason)
                if reason.contains("confirmed publication"))),
        "{report:?}"
    );
    let (state, sent): (String, bool) = fixture.db.query_one(
        "SELECT state, sent FROM Format1PublicationHeads WHERE dest_id=?1 AND gen=1",
        [remote],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!((state.as_str(), sent), ("pending", true));
    assert_eq!(fixture.catalog.catalog_code(remote)?, None);

    fixture.append(2)?;
    let report = fixture.publish().await?;
    assert_eq!(acknowledged(&report, disk)?.0, 2);
    assert!(
        report.iter().any(|(id, status)| *id == remote
            && matches!(status, PublicationStatus::Refused(reason)
                if reason.contains("differs from its recorded floor"))),
        "{report:?}"
    );
    assert_eq!(fixture.catalog.catalog_code(remote)?, None);
    Ok(())
}

/// A manifest that could not be created (its directory is in the way) at
/// one destination leaves its attempt pending with the pieces that were
/// sent; the other destination is acknowledged. The next publication sends
/// the same attempt: the pieces already there stay the same files, and the
/// head is the one pinned.
#[tokio::test]
async fn an_unwritten_manifest_is_sent_again_with_the_pieces_already_there() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (blocked, blocked_disk) = fixture.disk("first")?;
    let (other, _) = fixture.disk("second")?;
    fixture.initial_files(2)?;
    fixture.provision(blocked).await?;
    fixture.provision(other).await?;
    let root = namespace(&blocked_disk)?;
    let in_the_way = root.join("catalog-manifests");
    fs::write(&in_the_way, b"blocks directory creation")?;

    let report = fixture.publish().await?;
    assert_eq!(acknowledged(&report, other)?.0, 1);
    assert!(
        report
            .iter()
            .any(|(id, status)| *id == blocked && matches!(status, PublicationStatus::Pending(_))),
        "{report:?}"
    );
    assert_eq!(fixture.floor(blocked)?, 0);
    let intent = pending_head(&fixture, blocked)?.context("No pending attempt")?;
    let mut sent = objects(&root)?;
    sent.remove(&in_the_way);
    assert!(
        sent.keys()
            .any(|path| path.starts_with(root.join("catalog-pieces")))
    );
    assert!(!root.join(head(1)?.to_string()).exists());
    assert_eq!(fs::read(&in_the_way)?, b"blocks directory creation");
    fs::remove_file(&in_the_way)?;

    let report = fixture.publish().await?;
    assert_eq!(acknowledged(&report, blocked)?.0, 2);
    assert_eq!(acknowledged(&report, other)?.0, 2);
    assert_eq!(
        state_at(&fixture, blocked, 1)?.as_deref(),
        Some("acknowledged")
    );
    added(&root, &sent, &objects(&root)?)?;
    assert_eq!(fs::read(root.join(head(1)?.to_string()))?, intent);
    Ok(())
}

/// A pending attempt pinned to what the next publication may no longer
/// inherit is given up before anything else of it is sent: after a fresh
/// publication was asked for there (a piece or manifest found lost), or
/// once the epoch changed. The publication that follows seals everything
/// anew, and its acknowledgement settles the fresh request.
#[tokio::test]
async fn a_pending_attempt_is_given_up_after_a_fresh_request_or_a_new_epoch() -> Result<()> {
    for change in ["fresh", "epoch"] {
        let mut fixture = Fixture::new()?;
        let (id, disk) = fixture.disk("disk")?;
        fixture.initial_files(2_000)?;
        fixture.provision(id).await?;
        let (_, whole) = acknowledged(&fixture.publish().await?, id)?;
        fixture.append(2)?;
        let stopped = Box::pin(with_stop("pieces", fixture.publish())).await?;
        assert!(
            matches!(stopped.as_slice(), [(_, PublicationStatus::Pending(_))]),
            "{stopped:?}"
        );
        let inherited: i64 = fixture.db.query_one(
            "SELECT count(*) FROM Format1PublicationPieces WHERE dest_id=?1 AND gen=2 AND NOT staged",
            [id],
            |row| row.get(0),
        )?;
        assert!(inherited > 0, "{change}: the attempt inherits nothing");
        {
            let lock = CatalogLock::try_acquire(&fixture.base, "working")?;
            let writer = fixture.catalog.format1_writer(&lock)?;
            if change == "fresh" {
                writer.require_fresh(id)?;
            } else {
                let key = Root::from_words(Words::generate()?)?.recipient_key()?;
                let recipient = writer.add_recipient(&key, Role::Reader, Some("reader"), 1)?;
                writer.confirm_recipient(
                    recipient,
                    &crate::db::sqlite::format1::SessionGrant {
                        backup: writer.credential()?.backup(),
                        recipient: &key.fingerprint(),
                        wraps: &[],
                    },
                )?;
            }
        }

        let (generation, sent) = acknowledged(&fixture.publish().await?, id)?;
        assert_eq!(generation, 3, "{change}");
        assert!(sent > whole / 2, "{change}: {sent} of {whole}");
        let (state, was_sent): (String, bool) = fixture.db.query_one(
            "SELECT state, sent FROM Format1PublicationHeads WHERE dest_id=?1 AND gen=2",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!((state.as_str(), was_sent), ("cancelled", false), "{change}");
        assert!(!namespace(&disk)?.join(head(2)?.to_string()).exists());
        let fresh: bool = fixture.db.query_one(
            "SELECT publication_fresh FROM DestinationAttempts WHERE dest_id=?1",
            [id],
            |row| row.get(0),
        )?;
        assert!(!fresh, "{change}");
        Box::pin(read_rows(
            &fixture,
            DestinationKind::Filesystem,
            &escaped_path(&disk),
            2,
            2_001,
        ))
        .await?;
    }
    Ok(())
}

/// A publication of a catalog that did not change sends one manifest, one
/// head and at most a piece of each image, a small part of the whole.
#[tokio::test]
async fn an_unchanged_catalog_sends_one_manifest_one_head_and_few_pieces() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (id, disk) = fixture.disk("disk")?;
    fixture.initial_files(2_000)?;
    fixture.provision(id).await?;
    let (_, whole) = acknowledged(&fixture.publish().await?, id)?;
    let root = namespace(&disk)?;
    let before = objects(&root)?;
    let (generation, sent) = acknowledged(&fixture.publish().await?, id)?;
    assert_eq!(generation, 2);
    let families = added(&root, &before, &objects(&root)?)?;
    let count = |family: &str| families.get(family).copied().unwrap_or(0);
    assert_eq!(
        (count("catalog-manifests"), count("heads")),
        (1, 1),
        "{families:?}"
    );
    assert!(count("catalog-pieces") <= 2, "{families:?}");
    assert_eq!(families.len(), 2 + usize::from(count("catalog-pieces") > 0));
    assert!(sent < whole / 2, "{sent} of {whole}");
    Ok(())
}

/// The objects on record for an acknowledged publication at a destination
/// are every piece its maps name, those it inherited from the publication
/// before as well as those it sealed: a check or a prune that goes by them
/// misses none.
#[tokio::test]
async fn the_record_of_a_publication_names_every_piece_its_maps_inherit() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (id, disk) = fixture.disk("disk")?;
    fixture.initial_files(2_000)?;
    fixture.provision(id).await?;
    assert_eq!(acknowledged(&fixture.publish().await?, id)?.0, 1);
    let (_, _, first) = Box::pin(newest_maps(&fixture, &disk)).await?;
    fixture.append(2)?;
    assert_eq!(acknowledged(&fixture.publish().await?, id)?.0, 2);
    let (name, manifest, second) = Box::pin(newest_maps(&fixture, &disk)).await?;
    assert!(second.iter().any(|piece| first.contains(piece)));
    assert!(second.iter().any(|piece| !first.contains(piece)));
    let mut recorded = BTreeSet::new();
    fixture.catalog.prune_objects(id, name, manifest, |key| {
        if let ObjectKey::CatalogPiece(digest) = key {
            recorded.insert(digest.hash);
        }
        Ok(())
    })?;
    assert_eq!(recorded, second);
    Ok(())
}

/// A publication that a prune waits for reads every piece it takes over
/// before its head is sent. One that is damaged or gone, also when it was lost
/// while the attempt was stopped, gives up the attempt, and a full catalog
/// follows that names nothing sealed earlier.
#[tokio::test]
async fn a_prune_publication_proves_its_inherited_pieces_or_starts_afresh() -> Result<()> {
    for damaged in [true, false] {
        for stopped in [false, true] {
            Box::pin(lose_an_inherited_piece(damaged, stopped)).await?;
        }
    }
    Ok(())
}

async fn lose_an_inherited_piece(damaged: bool, stopped: bool) -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (id, disk) = fixture.disk("disk")?;
    fixture.initial_files(2_000)?;
    fixture.provision(id).await?;
    assert_eq!(acknowledged(&fixture.publish().await?, id)?.0, 1);
    let (_, _, first) = Box::pin(newest_maps(&fixture, &disk)).await?;
    fixture.catalog.advance_prune_barrier(id, 2)?;
    fixture.append(2)?;
    if stopped {
        stop_after_intents(&fixture).await?;
    }
    let root = namespace(&disk)?;
    for hash in &first {
        let path = sharded(&root, "catalog-pieces", hash)?;
        if damaged {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            let mut bytes = fs::read(&path)?;
            *bytes.last_mut().context("Empty piece")? ^= 1;
            fs::write(&path, bytes)?;
        } else {
            fs::remove_file(&path)?;
        }
    }
    assert_eq!(acknowledged(&fixture.publish().await?, id)?.0, 3);
    assert_eq!(state_at(&fixture, id, 2)?.as_deref(), Some("cancelled"));
    assert!(!root.join(head(2)?.to_string()).try_exists()?);
    let (_, _, whole) = Box::pin(newest_maps(&fixture, &disk)).await?;
    assert!(
        whole.is_disjoint(&first),
        "damaged {damaged}, stopped {stopped}"
    );
    Ok(())
}

/// The newest head at `disk`, the digest of its manifest and the pieces its
/// maps name, opened with the founding words.
async fn newest_maps(
    fixture: &Fixture,
    disk: &Path,
) -> Result<(HeadName, BlobDigest, BTreeSet<[u8; 32]>)> {
    let root = founder()?;
    let destination = Box::pin(Destination::from_words(
        DestinationKind::Filesystem,
        &escaped_path(disk),
        &root,
    ))
    .await?;
    let head = destination
        .newest(
            ReadCredential::Founder(&root).authority(),
            Operation::ReadOnly,
        )
        .await?
        .context("Missing head")?;
    let selected = head.selected(destination.marker())?;
    let extent = selected.admitted().manifest_extent();
    let bytes = fs::read(namespace(disk)?.join(extent.name().to_string()))?;
    let maps = Manifest::parse(&bytes, &selected)?.open_as_founder(&root, &fixture.base)?;
    let pieces = [maps.names(), maps.content()]
        .into_iter()
        .flat_map(crate::format1::page_map::PageMap::pieces)
        .map(|piece| *piece.hash().as_bytes())
        .collect();
    Ok((
        HeadName::parse(head.name())?,
        BlobDigest {
            hash: *extent.hash().as_bytes(),
            len: extent.length(),
        },
        pieces,
    ))
}

/// A bucket whose newest head is behind the floor on record is refused
/// before anything is written there: the publication reads, sends no probe,
/// and the pending attempt and the floor stay as they are.
#[tokio::test]
async fn a_bucket_behind_its_floor_is_only_read_and_keeps_its_pending_attempt() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (id, root) = bucket(&fixture)?;
    fixture.initial_files(1)?;
    fixture.provision(id).await?;
    assert_eq!(acknowledged(&fixture.publish().await?, id)?.0, 1);
    fixture.append(2)?;
    stop_after_intents(&fixture).await?;
    let intent = pending_head(&fixture, id)?.context("No pending attempt")?;
    // Generation 2 on record there, as another command could have seen it.
    fixture.db.execute(
        "UPDATE Destinations SET floor_gen=2, floor_head=?2 WHERE dest_id=?1",
        params![id, blake3::hash(&intent).as_bytes().as_slice()],
    )?;

    let start = mock::shared().0.state().log.len();
    let report = fixture.publish().await?;
    assert!(
        matches!(report.as_slice(), [(_, PublicationStatus::Refused(reason))]
            if reason.contains("behind its recorded floor")),
        "{report:?}"
    );
    let sent = requests(&root, start);
    assert_ne!(sent, Vec::<String>::new());
    assert!(
        sent.iter()
            .all(|entry| entry.starts_with("GET ") || entry.starts_with("HEAD ")),
        "{sent:?}"
    );
    assert_eq!(pending_head(&fixture, id)?, Some(intent));
    assert_eq!(fixture.floor(id)?, 2);
    Ok(())
}

/// A bucket that refuses the probe of conditional creation is refused
/// before anything of the backup is written there, and its pending attempt
/// stays as it is; once the bucket takes the probe, that attempt is the one
/// it gets.
#[tokio::test]
async fn a_bucket_that_refuses_the_probe_keeps_its_pending_attempt_until_it_takes_it() -> Result<()>
{
    let mut fixture = Fixture::new()?;
    let (id, root) = bucket(&fixture)?;
    fixture.initial_files(1)?;
    fixture.provision(id).await?;
    assert_eq!(acknowledged(&fixture.publish().await?, id)?.0, 1);
    fixture.append(2)?;
    stop_after_intents(&fixture).await?;
    let intent = pending_head(&fixture, id)?.context("No pending attempt")?;
    let deny = Arc::new(AtomicBool::new(true));
    mock::shared().0.add_hook({
        let deny = Arc::clone(&deny);
        let root = root.clone();
        move |request, _| {
            (deny.load(Ordering::Relaxed)
                && request.method == "PUT"
                && request.key.starts_with(&root)
                && request.key.contains("/.tmp/probe-"))
            .then(|| mock::Answer::Reply(mock::Reply::error(403, "AccessDenied")))
        }
    });

    let start = mock::shared().0.state().log.len();
    let report = fixture.publish().await?;
    assert!(
        matches!(report.as_slice(), [(_, PublicationStatus::Refused(_))]),
        "{report:?}"
    );
    let sent = requests(&root, start);
    assert!(
        sent.iter()
            .any(|entry| entry.starts_with("PUT ") && entry.contains("/.tmp/probe-")),
        "{sent:?}"
    );
    assert!(
        sent.iter().all(|entry| entry.starts_with("GET ")
            || entry.starts_with("HEAD ")
            || entry.contains("/.tmp/probe-")),
        "{sent:?}"
    );
    assert_eq!(pending_head(&fixture, id)?.as_ref(), Some(&intent));
    assert_eq!(fixture.floor(id)?, 1);

    deny.store(false, Ordering::Relaxed);
    assert_eq!(acknowledged(&fixture.publish().await?, id)?.0, 3);
    assert_eq!(state_at(&fixture, id, 2)?.as_deref(), Some("acknowledged"));
    assert_eq!(
        mock::shared()
            .0
            .state()
            .objects
            .get(&format!("{root}/{}", head(2)?)),
        Some(&intent)
    );
    Ok(())
}
