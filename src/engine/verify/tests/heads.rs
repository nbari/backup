//! A check compares the newest head at each destination with what the
//! catalog knows of it, as admission does, and fails for what it refuses.

use super::*;
use crate::{
    engine::{
        catalog_pages::head::Head,
        publish::paged_testing::{Event, with_hook},
        testing::namespace_dir,
    },
    storage::s3::mock,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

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

/// The summary of the refused head at the first destination.
fn summary_at(report: &VerifyReport) -> Result<String> {
    Ok(refused(head_at(report, 0)?)?.0.to_string())
}

/// The path of head `generation` at the disk `dest`.
fn head_path(dest: &Path, generation: u64) -> Result<PathBuf> {
    Ok(namespace_dir(dest)?
        .join("heads")
        .join(generation.to_string()))
}

/// Write `bytes` at `path`, in the place of what is there.
fn put(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if path.exists() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    fs::write(path, bytes)?;
    Ok(())
}

/// A head of this backup for the destination `ident`, tagged with its
/// catalog key, of a catalog this one did not publish.
fn foreign_head(fx: &Fixture, generation: u64, ident: [u8; 16]) -> Result<Vec<u8>> {
    Head {
        generation: Generation::new(generation)?,
        version: 9,
        destination: ident,
        manifest: BlobDigest {
            len: 4096,
            hash: [5; 32],
        },
        image_commitment: [6; 32],
    }
    .encode(&fx.keys.catalog_key, &[])
}

fn ident_of(fx: &Fixture, index: usize) -> Result<[u8; 16]> {
    fx.catalog()?
        .destinations()?
        .get(index)
        .and_then(|dest| dest.ident)
        .ok_or_else(|| anyhow!("destination {index} is not enrolled"))
}

/// The head of a healthy backup is the one on record at every destination,
/// with the latest version of its catalog, and the check passes.
#[tokio::test]
async fn verify_tells_the_generation_on_record() -> Result<()> {
    let fx = setup(2).await?;
    run_again(&fx).await?;
    let report = verify(&fx.cfg, "t", None, None).await?;
    for index in 0..2 {
        assert_eq!(
            head_at(&report, index)?,
            &HeadState::Current {
                generation: 2,
                version: Some(2),
                ahead: false
            }
        );
    }
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    Ok(())
}

/// An older genuine head served in the place of the newest one (the heads
/// above it taken away) is a destination rolled back, and so is one with no
/// head at all: the check reports it and fails. The other destination is
/// not held up by it.
#[tokio::test]
async fn verify_reports_a_rolled_back_head() -> Result<()> {
    let fx = setup(2).await?;
    run_again(&fx).await?;
    let [one, _] = fx.dests.as_slice() else {
        return Err(anyhow!("two destinations"));
    };
    fs::remove_file(head_path(one, 2)?)?;
    let report = verify(&fx.cfg, "t", None, None).await?;
    let (summary, advice) = refused(head_at(&report, 0)?)?;
    assert!(
        summary.contains("ROLLED BACK: its newest head is generation 1, below generation 2"),
        "{summary}"
    );
    assert!(advice.contains("rolled back"), "{advice}");
    assert!(matches!(
        head_at(&report, 1)?,
        HeadState::Current { generation: 2, .. }
    ));

    fs::remove_file(head_path(one, 1)?)?;
    let report = verify(&fx.cfg, "t", None, None).await?;
    let (summary, _) = refused(head_at(&report, 0)?)?;
    assert!(summary.contains("it holds no head"), "{summary}");
    // The floor is not lowered by a check.
    assert_eq!(
        fx.catalog()?
            .destinations()?
            .first()
            .and_then(|dest| dest.heads.floor)
            .map(|(generation, _)| generation),
        Some(2)
    );
    Ok(())
}

/// Another head of the same length at the generation on record is a
/// destination replaced: the fence tells it, and the credited head, which is
/// always compared by its digest, is damaged.
#[tokio::test]
async fn verify_reports_a_replaced_head_of_equal_length() -> Result<()> {
    let fx = setup(2).await?;
    let [one, two] = fx.dests.as_slice() else {
        return Err(anyhow!("two destinations"));
    };
    put(&head_path(one, 1)?, &fs::read(head_path(two, 1)?)?)?;
    let report = verify(&fx.cfg, "t", None, None).await?;
    let (summary, _) = refused(head_at(&report, 0)?)?;
    assert!(summary.contains("REPLACED: head 1"), "{summary}");
    assert!(
        report
            .lost_catalogs
            .iter()
            .any(|lost| lost.ends_with("head 1 is damaged")),
        "{:?}",
        report.lost_catalogs
    );
    Ok(())
}

/// An authenticated head above the floor that this catalog did not publish
/// is one of another catalog of the backup, or of whoever holds its keys:
/// the check says so. Without the key cache the destination is not checked
/// (its marker cannot be), which fails the check too; what is in the place
/// of a head and does not authenticate is no head.
#[tokio::test]
async fn verify_reports_an_unknown_newer_head() -> Result<()> {
    let fx = setup(2).await?;
    let one = fx.dests.first().ok_or_else(|| anyhow!("a destination"))?;
    put(
        &head_path(one, 2)?,
        &foreign_head(&fx, 2, ident_of(&fx, 0)?)?,
    )?;
    let report = verify(&fx.cfg, "t", None, None).await?;
    let (summary, advice) = refused(head_at(&report, 0)?)?;
    assert!(summary.starts_with("NEWER: generation 2"), "{summary}");
    assert!(advice.contains("Either this catalog is stale"), "{advice}");

    let cache = wkey::wkey_path(&fx.cfg, "t");
    let cached = fs::read(&cache)?;
    fs::remove_file(&cache)?;
    let report = verify(&fx.cfg, "t", None, None).await?;
    assert_eq!(head_at(&report, 0)?, &HeadState::NoKeyCache(None));
    assert_eq!(head_at(&report, 1)?, &HeadState::NoKeyCache(None));
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    put(&cache, &cached)?;
    fs::set_permissions(&cache, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    let report = verify(&fx.cfg, "t", None, None).await?;
    let HeadState::NoKeyCache(Some(why)) = head_at(&report, 0)? else {
        return Err(anyhow!(
            "a cache others can read was used: {:?}",
            report.heads
        ));
    };
    assert!(why.contains("mode 644"), "{why}");
    fs::set_permissions(&cache, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;

    put(
        &head_path(one, 3)?,
        &[7; crate::engine::catalog_pages::head::head_len(0)],
    )?;
    let report = verify(&fx.cfg, "t", None, None).await?;
    let (summary, _) = refused(head_at(&report, 0)?)?;
    assert!(summary.starts_with("NOT A HEAD"), "{summary}");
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
    let report = verify(&fx.cfg, "t", None, None).await?;
    let HeadState::NotThisDestination(why) = head_at(&report, 0)? else {
        return Err(anyhow!("not refused: {:?}", head_at(&report, 0)?));
    };
    assert!(
        why.contains("its marker is that of another destination of this backup"),
        "{why}"
    );
    assert_eq!(
        head_at(&report, 1)?,
        &HeadState::Current {
            generation: 1,
            version: Some(1),
            ahead: false
        }
    );

    fs::remove_file(&marker)?;
    let report = verify(&fx.cfg, "t", None, None).await?;
    let HeadState::NotThisDestination(why) = head_at(&report, 0)? else {
        return Err(anyhow!("not refused: {:?}", head_at(&report, 0)?));
    };
    assert!(why.contains("holds no marker of this backup"), "{why}");
    Ok(())
}

/// An object of another length than a head, at the generation on record or
/// above it, is never taken for the head on record, also without `--deep`:
/// at the floor it is a head replaced (and the credited head is damaged),
/// above it no head.
#[tokio::test]
async fn verify_reports_heads_of_another_length() -> Result<()> {
    let fx = setup(1).await?;
    let one = fx.dests.first().ok_or_else(|| anyhow!("a destination"))?;
    put(&head_path(one, 1)?, &[1; 100])?;
    let report = verify(&fx.cfg, "t", None, None).await?;
    let summary = summary_at(&report)?;
    assert!(summary.starts_with("REPLACED: head 1"), "{summary}");
    assert!(
        report
            .lost_catalogs
            .iter()
            .any(|lost| lost.ends_with("head 1 is damaged")),
        "{:?}",
        report.lost_catalogs
    );

    put(&head_path(one, 2)?, &[1; 200])?;
    let report = verify(&fx.cfg, "t", None, None).await?;
    let summary = summary_at(&report)?;
    assert!(summary.starts_with("NOT A HEAD"), "{summary}");
    Ok(())
}

/// A head this catalog put above the one on record, whose publication was
/// not confirmed there, is its own: no trouble.
#[tokio::test]
async fn verify_takes_a_head_of_this_catalog_not_yet_confirmed() -> Result<()> {
    let fx = setup(1).await?;
    let id = ident_of(&fx, 0)?;
    let stopped = with_hook(
        move |event| {
            anyhow::ensure!(
                !matches!(event, Event::Head(_)),
                "stopped before acknowledgment of {id:?}"
            );
            Ok(())
        },
        run_again(&fx),
    )
    .await;
    assert!(stopped.is_err());
    let report = verify(&fx.cfg, "t", None, None).await?;
    assert_eq!(
        head_at(&report, 0)?,
        &HeadState::Current {
            generation: 2,
            version: Some(2),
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
    let fx = setup(1).await?;
    let db = fx.cfg.join("t.db");
    let toggle = |times: usize| {
        let looked = Arc::new(AtomicUsize::new(0));
        let seen = looked.clone();
        let db = db.clone();
        let hook = move |event| {
            if matches!(event, Event::CheckedHead(_))
                && seen.fetch_add(1, Ordering::Relaxed) < times
            {
                rusqlite::Connection::open(&db)?
                    .execute("UPDATE Destinations SET floor_gen = 3 - floor_gen", [])?;
            }
            Ok(())
        };
        (looked, hook)
    };

    // Once: from generation 1 to 2, which the next look takes as it is.
    let (looked, hook) = toggle(1);
    let report = with_hook(hook, verify(&fx.cfg, "t", None, None)).await?;
    assert_eq!(looked.load(Ordering::Relaxed), 2);
    let (summary, _) = refused(head_at(&report, 0)?)?;
    assert!(summary.contains("below generation 2"), "{summary}");

    let (looked, hook) = toggle(usize::MAX);
    let report = with_hook(hook, verify(&fx.cfg, "t", None, None)).await?;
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

/// A backup `t` at a destination of its own in the loopback bucket, run
/// twice: its configuration directory, the prefix and its keys.
async fn s3_backup_run_twice() -> Result<(TempRoot, PathBuf, String, Keys)> {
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
    let keys = wkey::cached_keys(&cfg, "t")?;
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
            naming_key: keys.naming_key.clone(),
            catalog_key: keys.catalog_key.clone(),
            lock: CatalogLock::try_acquire(&cfg, "t")?,
        })
        .await?;
    }
    Ok((tmp, cfg, prefix, keys))
}

/// At an S3 destination, a head taken away, one replaced by another of the
/// same length, and an authenticated one this catalog did not publish are
/// each reported.
#[tokio::test]
async fn verify_reports_heads_at_an_s3_destination() -> Result<()> {
    let (_tmp, cfg, prefix, keys) = s3_backup_run_twice().await?;
    let named = |generation: u64| -> Result<String> {
        let suffix = format!("/heads/{generation}");
        mock::shared()
            .0
            .state()
            .objects
            .keys()
            .find(|name| name.starts_with(&format!("{prefix}/")) && name.ends_with(&suffix))
            .cloned()
            .ok_or_else(|| anyhow!("no head {generation} in the bucket"))
    };
    let (first, second) = (named(1)?, named(2)?);
    let check = || verify(&cfg, "t", None, None);
    assert!(matches!(
        head_at(&check().await?, 0)?,
        HeadState::Current { generation: 2, .. }
    ));

    let kept = mock::shared()
        .0
        .state()
        .objects
        .get(&second)
        .cloned()
        .ok_or_else(|| anyhow!("no head 2"))?;
    mock::shared().0.state().objects.remove(&second);
    let summary = summary_at(&check().await?)?;
    assert!(
        summary.contains("generation 1, below generation 2"),
        "{summary}"
    );

    let older = mock::shared()
        .0
        .state()
        .objects
        .get(&first)
        .cloned()
        .ok_or_else(|| anyhow!("no head 1"))?;
    mock::shared()
        .0
        .state()
        .objects
        .insert(second.clone(), older);
    let summary = summary_at(&check().await?)?;
    assert!(summary.contains("REPLACED: head 2"), "{summary}");

    mock::shared()
        .0
        .state()
        .objects
        .insert(second.clone(), kept);
    let ident = SqliteCatalog::open_to_read(&cfg.join("t.db"))?
        .destinations()?
        .first()
        .and_then(|dest| dest.ident)
        .ok_or_else(|| anyhow!("not enrolled"))?;
    let newer = Head {
        generation: Generation::new(3)?,
        version: 9,
        destination: ident,
        manifest: BlobDigest {
            len: 4096,
            hash: [5; 32],
        },
        image_commitment: [6; 32],
    }
    .encode(&keys.catalog_key, &[])?;
    let third = second.replace("/heads/2", "/heads/3");
    mock::shared().0.state().objects.insert(third, newer);
    let summary = summary_at(&check().await?)?;
    assert!(summary.starts_with("NEWER: generation 3"), "{summary}");
    Ok(())
}
