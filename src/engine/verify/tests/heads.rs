//! A check compares the newest head at each destination with what the
//! catalog knows of it, as admission does, and fails for what it refuses.

use super::*;
use crate::{
    engine::testing::namespace_dir,
    format1::{
        head::{HEAD_LEN, HeadDraft, Publication},
        manifest::ManifestMaps,
        marker::Marker,
        object_name::HeadName,
        page_map::{PageMap, PageRun, PieceRecord},
        random::PieceKey,
        tree::Generation,
    },
    storage::s3::mock,
};
use std::sync::atomic::{AtomicUsize, Ordering};

/// What the check tells of the newest head at the destination `index`.
fn head_at(report: &VerifyReport, index: usize) -> Result<&HeadState> {
    report
        .heads
        .get(index)
        .map(|head| &head.state)
        .ok_or_else(|| anyhow!("no head report {index}: {:?}", report.heads))
}

/// The summary of a refused head, or an error naming what was told.
fn refused(state: &HeadState) -> Result<(&str, &str)> {
    match state {
        HeadState::Refused {
            summary, advice, ..
        } => Ok((summary, advice)),
        other => Err(anyhow!("not refused: {other:?}")),
    }
}

/// A head of this backup's writer for the destination whose marker is
/// `marker`, at `generation`, naming a catalog this catalog never made: a
/// head of another catalog of the backup (a second host with the same writer
/// file), with its place in the namespace.
fn signed_head(cfg: &Path, marker: &[u8], generation: u64) -> Result<(HeadName, Vec<u8>)> {
    let writer = KeyFile::load(&cfg.join("t.writer"))?.into_current();
    let (_, epoch) = SqliteCatalog::open_to_read(&cfg.join("t.db"))?.certificate()?;
    let marker = Marker::parse(marker, writer.backup())?;
    let generation = Generation::new(generation)?;
    let scratch = tempfile::tempdir()?;
    let map = |byte: u8, content| -> Result<PageMap> {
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
    let manifest = writer.seal_manifest(&marker, generation, epoch, &[], &maps, scratch.path())?;
    let commitment = writer.browse_credential(epoch)?.commit(
        generation,
        &maps.names().digest(),
        &maps.content().digest(),
    )?;
    let head = HeadDraft::new(
        &writer,
        &marker,
        &manifest,
        Publication {
            version: 1,
            commitment,
            parent: None,
        },
    )?
    .sign()?;
    Ok((head.name(), head.as_bytes().to_vec()))
}

/// [`signed_head`] for the disk `dest`, put in its place there.
fn put_signed_head(fx: &Fixture, dest: &Path, generation: u64) -> Result<PathBuf> {
    let namespace = namespace_dir(dest)?;
    let (name, bytes) = signed_head(
        &fx.cfg,
        &fs::read(namespace.join("destination"))?,
        generation,
    )?;
    let path = namespace.join(name.to_string());
    fs::create_dir_all(path.parent().context("a head directory")?)?;
    put(&path, &bytes)?;
    Ok(path)
}

/// The latest version of the catalog.
fn latest(fx: &Fixture) -> Result<u64> {
    Ok(u64::try_from(
        fx.catalog()?.latest_version()?.context("no version")?,
    )?)
}

/// The head of a healthy backup is the one on record at every destination,
/// with the latest version of its catalog, and the check passes. Without the
/// writer file the heads are checked by their certificates and signatures,
/// with the same outcome.
#[tokio::test]
async fn verify_tells_the_generation_on_record() -> Result<()> {
    let fx = setup(2).await?;
    run_again(&fx).await?;
    let report = verify(&fx.cfg, "t", None).await?;
    assert_eq!(report.writer_file, WriterFile::Used);
    for index in 0..2 {
        let (generation, _) = newest(fx.dests.get(index).context("a destination")?)?;
        assert_eq!(
            head_at(&report, index)?,
            &HeadState::Current {
                generation,
                version: Some(latest(&fx)?),
                ahead: false
            }
        );
        assert!(
            report
                .heads
                .get(index)
                .is_some_and(|head| head.signature_warning.is_none())
        );
    }
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);

    let writer = fx.cfg.join("t.writer");
    let kept = fs::read(&writer)?;
    fs::remove_file(&writer)?;
    let report = verify(&fx.cfg, "t", None).await?;
    assert_eq!(report.writer_file, WriterFile::Missing);
    assert!(matches!(
        head_at(&report, 0)?,
        HeadState::Current { ahead: false, .. }
    ));
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    put(&writer, &kept)?;
    Ok(())
}

/// An older genuine head served in the place of the newest one (the heads
/// above it taken away) is a destination rolled back, and so is one with no
/// head at all: the check reports it and fails. The other destination is
/// not held up by it, and a check lowers no floor.
#[tokio::test]
async fn verify_reports_a_rolled_back_head() -> Result<()> {
    let fx = setup(2).await?;
    run_again(&fx).await?;
    let [one, _] = fx.dests.as_slice() else {
        return Err(anyhow!("two destinations"));
    };
    let all = heads(one)?;
    let ((top, newest_path), (below, _)) = match all.as_slice() {
        [.., older, newer] => (newer.clone(), older.clone()),
        _ => anyhow::bail!("two heads expected: {all:?}"),
    };
    fs::remove_file(&newest_path)?;
    let report = verify(&fx.cfg, "t", None).await?;
    let (summary, advice) = refused(head_at(&report, 0)?)?;
    assert!(
        summary.contains(&format!(
            "ROLLED BACK: its newest head is generation {below}, below generation {top}"
        )),
        "{summary}"
    );
    assert!(
        advice.contains("Never run two hosts on one backup"),
        "{advice}"
    );
    assert!(matches!(
        head_at(&report, 1)?,
        HeadState::Current { generation, .. } if *generation == top
    ));
    assert!(!report.troubles.is_empty() || !report.lost_catalogs.is_empty());

    for (_, path) in heads(one)? {
        fs::remove_file(path)?;
    }
    let report = verify(&fx.cfg, "t", None).await?;
    let (summary, _) = refused(head_at(&report, 0)?)?;
    assert!(summary.contains("it holds no head"), "{summary}");
    let floors = fx.catalog()?.published_floors()?;
    assert!(
        floors
            .first()
            .is_some_and(|floor| floor.generation.get() == top),
        "{floors:?}"
    );
    Ok(())
}

/// Another head of this backup at the generation on record, of the same
/// length (a second host with the writer file published a catalog of its
/// own under that name), is a destination replaced: the fence tells it, and
/// the head on record, which is always compared by its bytes, is damaged.
#[tokio::test]
async fn verify_reports_a_replaced_head_of_equal_length() -> Result<()> {
    let fx = setup(2).await?;
    let one = fx.dests.first().context("a destination")?;
    let (top, path) = newest(one)?;
    let replaced = put_signed_head(&fx, one, top)?;
    assert_eq!(replaced, path);
    assert_eq!(fs::read(&path)?.len(), HEAD_LEN);
    let report = verify(&fx.cfg, "t", None).await?;
    let (summary, advice) = refused(head_at(&report, 0)?)?;
    assert!(
        summary.starts_with(&format!("REPLACED: head {top}")),
        "{summary}"
    );
    assert!(advice.contains("Never run two hosts"), "{advice}");
    assert!(
        report
            .lost_catalogs
            .iter()
            .any(|lost| lost.ends_with(&format!("head of generation {top} is damaged"))),
        "{:?}",
        report.lost_catalogs
    );
    assert!(matches!(
        head_at(&report, 1)?,
        HeadState::Current { ahead: false, .. }
    ));
    Ok(())
}

/// An authenticated head above the floor that this catalog did not publish
/// is one of another catalog of the backup, or of whoever holds its keys:
/// the check says so. Without a writer file the head is judged by its
/// certificate and signature, with the same outcome; a writer file that is
/// there and damaged fails the check once, and the heads are judged all the
/// same. An object of a head's length that is no head, at a newer name,
/// is not taken: the newest acceptable head decides.
#[tokio::test]
async fn verify_reports_an_unknown_newer_head() -> Result<()> {
    let fx = setup(2).await?;
    let one = fx.dests.first().context("a destination")?;
    let (top, path) = newest(one)?;
    put_signed_head(&fx, one, top + 1)?;
    let newer = format!("NEWER: generation {}", top + 1);
    let report = verify(&fx.cfg, "t", None).await?;
    let (summary, advice) = refused(head_at(&report, 0)?)?;
    assert!(summary.starts_with(&newer), "{summary}");
    assert!(advice.contains("before writing"), "{advice}");

    let writer = fx.cfg.join("t.writer");
    let kept = fs::read(&writer)?;
    fs::remove_file(&writer)?;
    let report = verify(&fx.cfg, "t", None).await?;
    assert_eq!(report.writer_file, WriterFile::Missing);
    assert!(refused(head_at(&report, 0)?)?.0.starts_with(&newer));
    assert!(matches!(
        head_at(&report, 1)?,
        HeadState::Current { ahead: false, .. }
    ));
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);

    fs::write(&writer, b"not a writer file\n")?;
    let report = verify(&fx.cfg, "t", None).await?;
    assert!(matches!(report.writer_file, WriterFile::Unusable(_)));
    assert!(refused(head_at(&report, 0)?)?.0.starts_with(&newer));
    assert_eq!(
        report
            .troubles
            .iter()
            .filter(|trouble| trouble.contains("writer file"))
            .count(),
        1,
        "{:?}",
        report.troubles
    );
    put(&writer, &kept)?;
    fs::set_permissions(&writer, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;

    put(
        &path.with_file_name(format!("{:020}", top + 2)),
        &[7; HEAD_LEN],
    )?;
    let report = verify(&fx.cfg, "t", None).await?;
    assert!(refused(head_at(&report, 0)?)?.0.starts_with(&newer));
    Ok(())
}

/// An object of another length than a head, at the generation on record or
/// above it, is never taken for a head, also without `--deep`: at the floor
/// the head on record is replaced and damaged, above it nothing changes. The
/// head of the other destination in its place is no head of this one.
#[tokio::test]
async fn verify_reports_heads_of_another_length() -> Result<()> {
    for junk in [false, true] {
        let fx = setup(2).await?;
        run_again(&fx).await?;
        let [one, two] = fx.dests.as_slice() else {
            return Err(anyhow!("two destinations"));
        };
        let (top, path) = newest(one)?;
        let bytes = if junk {
            vec![1; 100]
        } else {
            fs::read(newest(two)?.1)?
        };
        put(&path, &bytes)?;
        let report = verify(&fx.cfg, "t", None).await?;
        let (summary, _) = refused(head_at(&report, 0)?)?;
        assert_eq!(
            summary,
            format!("REPLACED: head {top} there is not the one on record")
        );
        assert!(
            report
                .lost_catalogs
                .iter()
                .any(|lost| lost.ends_with(&format!("head of generation {top} is damaged"))),
            "{:?}",
            report.lost_catalogs
        );
    }

    let fx = setup(1).await?;
    let one = fx.dests.first().context("a destination")?;
    let (top, path) = newest(one)?;
    put(&path.with_file_name(format!("{:020}", top + 1)), &[1; 200])?;
    let report = verify(&fx.cfg, "t", None).await?;
    assert!(matches!(
        head_at(&report, 0)?,
        HeadState::Current { generation, ahead: false, .. } if *generation == top
    ));
    Ok(())
}

/// A head this catalog put above the one on record, whose publication was
/// not acknowledged there, is its own: no trouble.
#[tokio::test]
async fn verify_takes_a_head_of_this_catalog_not_yet_confirmed() -> Result<()> {
    let fx = setup(1).await?;
    // Stopped once the head is there and before it is acknowledged.
    Box::pin(crate::engine::format1::with_stop("head", run_again(&fx))).await?;
    let one = fx.dests.first().ok_or_else(|| anyhow!("a destination"))?;
    let all = heads(one)?;
    let ((top, _), (below, _)) = match all.as_slice() {
        [.., older, newer] => (newer.clone(), older.clone()),
        _ => anyhow::bail!("two heads expected: {all:?}"),
    };
    let floors = fx.catalog()?.published_floors()?;
    assert!(
        matches!(floors.as_slice(), [floor] if floor.generation.get() == below),
        "{floors:?}"
    );
    let report = verify(&fx.cfg, "t", None).await?;
    assert_eq!(
        head_at(&report, 0)?,
        &HeadState::Current {
            generation: top,
            version: Some(latest(&fx)?),
            ahead: true
        }
    );
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    Ok(())
}

/// A floor raised while the heads are looked at makes the check look again;
/// one that keeps changing makes it inconclusive, which fails it.
#[tokio::test]
async fn a_floor_raised_while_heads_are_looked_at_is_looked_at_again() -> Result<()> {
    // Each call raises the floor by a generation that no head there has.
    let raise = |fx: &Fixture, times: usize| {
        let looked = Arc::new(AtomicUsize::new(0));
        let seen = looked.clone();
        let db = fx.cfg.join("t.db");
        let hook = move |_: i64| -> Result<()> {
            if seen.fetch_add(1, Ordering::Relaxed) < times {
                rusqlite::Connection::open(&db)?.execute(
                    "UPDATE Destinations SET floor_gen = floor_gen + 1, floor_head = zeroblob(32)",
                    [],
                )?;
            }
            Ok(())
        };
        let hook: Arc<dyn Fn(i64) -> Result<()> + Send + Sync> = Arc::new(hook);
        (looked, hook)
    };

    // Once: from the head there to one above it, which the next look takes
    // as it is.
    let fx = setup(1).await?;
    let (top, _) = newest(fx.dests.first().context("a destination")?)?;
    let (looked, hook) = raise(&fx, 1);
    let report = crate::engine::verify::heads::LOOKED
        .scope(hook, verify(&fx.cfg, "t", None))
        .await?;
    assert_eq!(looked.load(Ordering::Relaxed), 2);
    let (summary, _) = refused(head_at(&report, 0)?)?;
    assert!(
        summary.contains(&format!("below generation {}", top + 1)),
        "{summary}"
    );

    let fx = setup(1).await?;
    let (looked, hook) = raise(&fx, usize::MAX);
    let report = crate::engine::verify::heads::LOOKED
        .scope(hook, verify(&fx.cfg, "t", None))
        .await?;
    assert_eq!(looked.load(Ordering::Relaxed), PUBLISHED_TRIES);
    assert!(matches!(head_at(&report, 0)?, HeadState::Unknown(_)));
    assert!(
        report
            .troubles
            .iter()
            .any(|trouble| trouble.contains("changed while the heads there were looked at")),
        "{:?}",
        report.troubles
    );
    Ok(())
}

/// The published catalogs are looked at again when a publication changed the
/// floors meanwhile, and what counts is the look at the floors on record;
/// while they keep changing the check ends without an answer, and fails.
#[tokio::test]
async fn published_catalogs_are_looked_at_again_when_a_floor_was_raised() -> Result<()> {
    for (times, looks) in [(1, 2), (usize::MAX, PUBLISHED_TRIES)] {
        let fx = setup(1).await?;
        let looked = Arc::new(AtomicUsize::new(0));
        let (seen, db) = (looked.clone(), fx.cfg.join("t.db"));
        let hook: Arc<dyn Fn() -> Result<()> + Send + Sync> = Arc::new(move || {
            if seen.fetch_add(1, Ordering::Relaxed) < times {
                rusqlite::Connection::open(&db)?.execute(
                    "UPDATE Destinations SET floor_gen = floor_gen + 1, floor_head = zeroblob(32)",
                    [],
                )?;
            }
            Ok(())
        });
        let report = crate::engine::verify::published::CHECKED
            .scope(hook, verify(&fx.cfg, "t", None))
            .await?;
        assert_eq!(looked.load(Ordering::Relaxed), looks);
        let unsettled = report
            .troubles
            .iter()
            .any(|told| told.contains("catalog publications changed while they were looked at"));
        assert_eq!(unsettled, times > 1, "{:?}", report.troubles);
        assert_eq!(
            report
                .check_reasons
                .contains(&"Catalog publications changed during the check"),
            times > 1
        );
        // The first look was at a floor that is there: only the second one,
        // at the raised floor, can miss its catalog.
        assert!(
            times > 1 || !report.troubles.is_empty() || !report.lost_catalogs.is_empty(),
            "the look at the raised floor did not count"
        );
    }
    Ok(())
}

/// A destination whose marker is another destination's of the backup (two
/// disks swapped, or one copied over the other) is not the one on record,
/// as admission judges it: the check tells it, does not compare its heads,
/// and fails; so does one whose marker is gone. The other destination is
/// checked as usual.
#[tokio::test]
async fn verify_judges_the_marker_as_admission_does() -> Result<()> {
    let fx = setup(2).await?;
    let [one, two] = fx.dests.as_slice() else {
        return Err(anyhow!("two destinations"));
    };
    let marker = namespace_dir(one)?.join("destination");
    put(&marker, &fs::read(namespace_dir(two)?.join("destination"))?)?;
    let report = verify(&fx.cfg, "t", None).await?;
    let HeadState::NotThisDestination(why) = head_at(&report, 0)? else {
        return Err(anyhow!("not refused: {:?}", head_at(&report, 0)?));
    };
    assert!(why.contains("another destination"), "{why}");
    assert!(matches!(
        head_at(&report, 1)?,
        HeadState::Current { ahead: false, .. }
    ));

    fs::remove_file(&marker)?;
    let report = verify(&fx.cfg, "t", None).await?;
    let HeadState::NotThisDestination(why) = head_at(&report, 0)? else {
        return Err(anyhow!("not refused: {:?}", head_at(&report, 0)?));
    };
    assert!(why.contains("holds no marker of this backup"), "{why}");
    Ok(())
}

/// A backup `t` at a destination of its own in the loopback bucket, run
/// twice: its configuration directory and the prefix.
async fn s3_backup_run_twice() -> Result<(TempRoot, PathBuf, String)> {
    let tmp = TempRoot::new()?;
    let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
    crate::engine::create::make_config_dir(&cfg)?;
    fs::create_dir_all(&src)?;
    fs::write(src.join("a.txt"), b"in a bucket")?;
    let prefix = format!("t{:016x}", rand::random::<u64>());
    create(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        destinations: vec![format!("s3://mock/bucket/{prefix}")],
    })?;
    for change in ["first", "second"] {
        fs::write(src.join("a.txt"), change)?;
        run(RunBackupRequest {
            label: None,
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            lock: CatalogLock::try_acquire(&cfg, "t")?,
        })
        .await?;
    }
    Ok((tmp, cfg, prefix))
}

/// At an S3 destination, a head taken away, one replaced by other bytes and
/// an authenticated one this catalog did not publish are each reported.
#[tokio::test]
async fn verify_reports_heads_at_an_s3_destination() -> Result<()> {
    let (_tmp, cfg, prefix) = s3_backup_run_twice().await?;
    let named = || -> Vec<String> {
        let mut names: Vec<String> = mock::shared()
            .0
            .state()
            .objects
            .keys()
            .filter(|name| name.starts_with(&format!("{prefix}/")) && name.contains("/heads/"))
            .cloned()
            .collect();
        names.sort();
        names
    };
    let put = |name: String, bytes| mock::shared().0.state().objects.insert(name, bytes);
    let check = || verify(&cfg, "t", None);
    assert!(matches!(
        head_at(&check().await?, 0)?,
        HeadState::Current { ahead: false, .. }
    ));

    let newest = named().pop().context("no head in the bucket")?;
    let kept = mock::shared()
        .0
        .state()
        .objects
        .get(&newest)
        .cloned()
        .context("no newest head")?;
    mock::shared().0.state().objects.remove(&newest);
    let checked = check().await?;
    let (summary, _) = refused(head_at(&checked, 0)?)?;
    assert!(summary.starts_with("ROLLED BACK"), "{summary}");

    // Other bytes at its start make it no head at all, and yet something lies
    // in its place. Under a damaged signature its tag still admits it to a
    // check, with a warning. Both are another head than the one on record.
    for at in [0, kept.len() - 1] {
        let mut other = kept.clone();
        *other.get_mut(at).context("a head")? ^= 1;
        put(newest.clone(), other);
        let report = check().await?;
        let (summary, _) = refused(head_at(&report, 0)?)?;
        assert!(summary.starts_with("REPLACED: head"), "{summary}");
        assert_eq!(
            report
                .heads
                .first()
                .is_some_and(|head| head.signature_warning.is_some()),
            at > 0
        );
        assert!(
            report
                .lost_catalogs
                .iter()
                .any(|lost| lost.ends_with("is damaged")),
            "{:?}",
            report.lost_catalogs
        );
    }

    put(newest.clone(), kept);
    assert!(matches!(
        head_at(&check().await?, 0)?,
        HeadState::Current { ahead: false, .. }
    ));

    // A head of another catalog of the backup above the one on record.
    let marker_name = mock::shared()
        .0
        .state()
        .objects
        .keys()
        .find(|name| name.starts_with(&format!("{prefix}/")) && name.ends_with("/destination"))
        .cloned()
        .context("no marker in the bucket")?;
    let marker = mock::shared()
        .0
        .state()
        .objects
        .get(&marker_name)
        .cloned()
        .context("no marker")?;
    let namespace = marker_name
        .strip_suffix("destination")
        .context("a marker name")?
        .to_owned();
    let generation = newest
        .rsplit('/')
        .next()
        .context("a head name")?
        .parse::<u64>()?;
    let (name, bytes) = signed_head(&cfg, &marker, generation + 1)?;
    put(format!("{namespace}{name}"), bytes);
    let checked = check().await?;
    let (summary, _) = refused(head_at(&checked, 0)?)?;
    assert!(
        summary.starts_with(&format!("NEWER: generation {}", generation + 1)),
        "{summary}"
    );
    Ok(())
}
