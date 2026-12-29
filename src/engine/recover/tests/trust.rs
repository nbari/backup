//! What a recovery is about to trust: it is told before anything is
//! installed, installed only when confirmed, refused below the generation it
//! must reach, and checked against the other destinations on record.

use super::*;
use crate::engine::verify::{HeadState, verify};
use std::sync::{Arc, Mutex};

impl Fixture {
    /// Recover `t` into `cfg` from `from` by `selection`, with `confirm`.
    async fn recover_with(
        &self,
        cfg: &Path,
        from: &Path,
        selection: Selection,
        confirm: impl FnOnce(&Trusted) -> Result<bool>,
    ) -> Result<Recovered> {
        let phrase = Zeroizing::new(self.phrase.clone());
        Recovery::begin(cfg, "t")?
            .recover(
                &from.to_string_lossy(),
                selection,
                move || Ok(phrase),
                confirm,
            )
            .await
    }
}

/// What a confirmation was shown.
type Shown = Arc<Mutex<Option<Trusted>>>;

/// A confirmation that keeps what it was shown, and answers `answer`.
fn kept(answer: bool) -> (Shown, impl FnOnce(&Trusted) -> Result<bool>) {
    let shown = Arc::new(Mutex::new(None));
    let keep = shown.clone();
    let confirm = move |trusted: &Trusted| {
        *keep.lock().map_err(|_| anyhow!("poisoned"))? = Some(trusted.clone());
        Ok(answer)
    };
    (shown, confirm)
}

fn shown(kept: &Shown) -> Result<Trusted> {
    kept.lock()
        .map_err(|_| anyhow!("poisoned"))?
        .clone()
        .ok_or_else(|| anyhow!("nothing was shown"))
}

/// When the latest version of the backup in `cfg` was completed.
fn completed_at(cfg: &Path) -> Result<Option<i64>> {
    Ok(rusqlite::Connection::open(cfg.join("t.db"))?.query_row(
        "SELECT completed_at FROM Versions ORDER BY version_id DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?)
}

#[tokio::test]
async fn exactly_rejects_a_different_authenticated_head_before_fetching_the_manifest() -> Result<()>
{
    let fx = fixture_of(1).await?;
    let from = fx.dest(0)?;
    let namespace = namespace_dir(from)?;
    let keys = crate::engine::catalog_pages::testing::keys(&fx.phrase)?;
    let ident = read_marker(&keys.catalog_key, &fs::read(namespace.join("destination"))?)?;
    let head_path = namespace.join("heads/1");
    let generation = Generation::new(1)?;
    let head = Head::decode(&keys.catalog_key, &fs::read(&head_path)?, generation, ident)?;
    let selection = Selection {
        exactly: Some(CatalogCode::of(generation, &head.image_commitment)),
        ..Selection::default()
    };
    let other = Head {
        image_commitment: Head::commit_image(&keys.catalog_key, generation, &[0; 32]),
        ..head
    };
    overwrite(&head_path, &other.encode(&keys.catalog_key, &[])?)?;
    fs::rename(
        namespace.join("catalog-manifests"),
        fx.tmp.path().join("manifests-away"),
    )?;

    let cfg = fx.other_host("exact-before-manifest")?;
    let err = fx
        .recover_with(&cfg, from, selection, |_| anyhow::bail!("asked"))
        .await
        .err()
        .context("recovery accepted another catalog")?;
    let told = format!("{err:#}");
    assert!(told.contains("different from the one you noted"), "{told}");
    nothing_in(&cfg)
}

#[tokio::test]
async fn exactly_pins_the_noted_catalog_before_and_after_staging() -> Result<()> {
    let fx = fixture_of(1).await?;
    let snapshot = fx.tmp.path().join("other-image");
    crate::engine::catalog_pages::testing::snapshot(&fx.cfg, &snapshot)?;
    fs::write(fx.src.join("a.txt"), b"another version")?;
    run_in(&fx.cfg).await?;
    let checked = verify(&fx.cfg, "t", None, None).await?;
    let code = checked
        .heads
        .first()
        .and_then(|head| head.catalog_code)
        .context("no confirmed code")?;
    let exact = Selection {
        exactly: Some(code),
        ..Selection::default()
    };
    let minimum = Selection {
        at_least: Some(code.generation().get()),
        ..Selection::default()
    };

    // Both alternatives are complete publications authenticated by the same key.
    run_in(&fx.cfg).await?;
    let from = fx.dest(0)?;
    let heads = namespace_dir(from)?.join("heads");
    let noted = fx.tmp.path().join("noted-head");
    let higher = fx.tmp.path().join("higher-head");
    let other = fx.tmp.path().join("other-head");

    let cfg = fx.other_host("older-exact")?;
    let result = fx
        .recover_with(&cfg, from, exact, |trusted| {
            assert!(!trusted.ask);
            Ok(true)
        })
        .await?;
    assert_eq!(
        (result.generation, result.version, result.newer),
        (2, 2, Some(3))
    );
    fs::rename(heads.join("2"), &noted)?;
    let cfg = fx.other_host("higher-exact")?;
    let error = fx
        .recover_with(&cfg, from, exact, |_| anyhow::bail!("asked"))
        .await
        .err()
        .context("a newer catalog was used in place of the missing one")?;
    let told = format!("{error:#}");
    assert!(
        told.contains("Catalog generation 2 is not at this destination: it was pruned, or never published there"),
        "{told}"
    );
    assert!(told.contains("Nothing was installed"), "{told}");
    nothing_in(&cfg)?;
    assert_eq!(
        fx.recover_with(&cfg, from, minimum, CONFIRMED)
            .await?
            .generation,
        3
    );
    fs::rename(heads.join("3"), &higher)?;

    super::paged::publish_snapshot(&fx, &snapshot, 2, 1).await?;
    let cfg = fx.other_host("same-generation")?;
    let (seen, confirm) = kept(true);
    let error = fx
        .recover_with(&cfg, from, exact, confirm)
        .await
        .err()
        .context("the other catalog at the same generation was used")?;
    let told = format!("{error:#}");
    assert!(told.contains("different from the one you noted"), "{told}");
    assert!(
        told.contains("Nothing was installed") && told.contains("Try another destination"),
        "{told}"
    );
    assert!(seen.lock().map_err(|_| anyhow!("poisoned"))?.is_none());
    nothing_in(&cfg)?;
    assert_eq!(
        fx.recover_with(&cfg, from, minimum, CONFIRMED)
            .await?
            .version,
        1
    );

    fs::rename(heads.join("2"), &other)?;
    fs::rename(&noted, heads.join("2"))?;
    let cfg = fx.other_host("changed-after-staging")?;
    let error = fx
        .recover_with(&cfg, from, exact, |_| {
            fs::rename(&other, heads.join("2"))?;
            Ok(true)
        })
        .await
        .err()
        .context("recovery installed after the exact catalog was replaced")?;
    let told = format!("{error:#}");
    assert!(told.contains("different from the one you noted"), "{told}");
    assert!(told.contains("Nothing was installed"), "{told}");
    nothing_in(&cfg)?;
    Ok(())
}

/// A fresh recovery tells what it is about to trust (the generation, the
/// latest version, when that version was completed, how many versions are
/// kept, and what the other destination shows) and asks; an answer that is
/// not a confirmation installs nothing and leaves no staging behind.
#[tokio::test]
async fn recovery_shows_what_it_trusts_and_installs_only_when_confirmed() -> Result<()> {
    let fx = fixture().await?;
    fs::write(fx.src.join("a.txt"), b"the first file, changed")?;
    run_in(&fx.cfg).await?;
    let cfg = fx.other_host("new-host")?;

    let (seen, declined) = kept(false);
    let Err(err) = fx
        .recover_with(&cfg, fx.dest(0)?, Selection::default(), declined)
        .await
    else {
        return Err(anyhow!("a catalog that was not confirmed was installed"));
    };
    assert!(
        format!("{err:#}").contains("Nothing was installed"),
        "{err:#}"
    );
    nothing_in(&cfg)?;
    let trusted = shown(&seen)?;
    assert_eq!(
        (
            trusted.generation,
            trusted.version,
            trusted.completed_versions
        ),
        (2, 2, 2)
    );
    assert_eq!(trusted.completed_at, completed_at(&fx.cfg)?);
    assert!(trusted.completed_at.is_some());
    assert!(trusted.ask);
    assert_eq!(Path::new(&trusted.at), fx.dest(0)?.as_path());
    assert_eq!(
        trusted.witnesses,
        vec![Witness {
            name: fx.dest(1)?.to_string_lossy().into_owned(),
            seen: Witnessed::Same,
        }]
    );

    let (_, accepted) = kept(true);
    let recovered = fx
        .recover_with(&cfg, fx.dest(0)?, Selection::default(), accepted)
        .await?;
    assert_eq!((recovered.generation, recovered.version), (2, 2));
    assert!(cfg.join("t.db").is_file());
    Ok(())
}

/// The issue's check: a destination whose newest head is replaced by an
/// older genuine one (the newer heads taken away) is reported by `verify` on
/// the host that has the catalog, and a recovery on a fresh host that was
/// given the generation it must reach refuses it before anything is staged.
/// The generation reached is installed without asking.
#[tokio::test]
async fn an_older_genuine_head_is_found_by_verify_and_refused_by_recovery_at_least() -> Result<()> {
    let fx = fixture().await?;
    fs::write(fx.src.join("a.txt"), b"the first file, changed")?;
    run_in(&fx.cfg).await?;
    fs::remove_file(namespace_dir(fx.dest(0)?)?.join("heads").join("2"))?;

    let report = verify(&fx.cfg, "t", None, None).await?;
    let first = report
        .heads
        .first()
        .ok_or_else(|| anyhow!("no head report"))?;
    assert!(
        matches!(&first.state, HeadState::Refused { summary, .. }
            if summary.contains("generation 1, below generation 2")),
        "{:?}",
        first.state
    );

    let cfg = fx.other_host("new-host")?;
    let at_least = Selection {
        generation: None,
        at_least: Some(2),
        exactly: None,
    };
    let (seen, confirm) = kept(true);
    let Err(err) = fx.recover_with(&cfg, fx.dest(0)?, at_least, confirm).await else {
        return Err(anyhow!("a catalog below --at-least was installed"));
    };
    let told = format!("{err:#}");
    assert!(
        told.contains("generation 1, below generation 2 given with --at-least"),
        "{told}"
    );
    nothing_in(&cfg)?;
    assert!(seen.lock().map_err(|_| anyhow!("poisoned"))?.is_none());

    // An explicit generation below it is refused before the phrase is used.
    let explicit = Selection {
        generation: Some(1),
        at_least: Some(2),
        exactly: None,
    };
    let Err(err) = fx
        .recover_with(&cfg, fx.dest(1)?, explicit, CONFIRMED)
        .await
    else {
        return Err(anyhow!("a generation below --at-least was installed"));
    };
    assert!(
        format!("{err:#}").contains("generation 1 was asked for, below generation 2"),
        "{err:#}"
    );
    nothing_in(&cfg)?;

    // The other destination has it: no question is asked.
    let (seen, confirm) = kept(false);
    let recovered = fx
        .recover_with(&cfg, fx.dest(1)?, at_least, |trusted| {
            confirm(trusted)?;
            Ok(!trusted.ask)
        })
        .await?;
    assert_eq!(recovered.generation, 2);
    assert!(!shown(&seen)?.ask);
    Ok(())
}

/// Another destination on record that holds a newer catalog refuses a
/// recovery of the latest one, and names what to do; with the generation
/// asked for, it is only told.
#[tokio::test]
async fn recovery_refuses_when_a_witness_is_newer() -> Result<()> {
    let fx = fixture().await?;
    // The first disk is away while the backup runs again: only the second
    // gets generation 2.
    let away = fx.tmp.path().join("away");
    fs::rename(fx.dest(0)?, &away)?;
    fs::write(fx.src.join("a.txt"), b"the first file, changed")?;
    run_in(&fx.cfg).await?;
    fs::rename(&away, fx.dest(0)?)?;

    let cfg = fx.other_host("new-host")?;
    let Err(err) = fx
        .recover_with(&cfg, fx.dest(0)?, Selection::default(), CONFIRMED)
        .await
    else {
        return Err(anyhow!("an older catalog was installed beside a newer one"));
    };
    let told = format!("{err:#}");
    assert!(
        told.contains("holds generation 2 of the catalog, newer than generation 1"),
        "{told}"
    );
    assert!(told.contains("--generation 1"), "{told}");
    nothing_in(&cfg)?;

    let (seen, confirm) = kept(true);
    let recovered = fx
        .recover_with(&cfg, fx.dest(0)?, Some(1).into(), confirm)
        .await?;
    assert_eq!(recovered.generation, 1);
    let witnesses = shown(&seen)?.witnesses;
    assert_eq!(
        witnesses.iter().map(|w| &w.seen).collect::<Vec<_>>(),
        vec![&Witnessed::Newer(2)]
    );
    Ok(())
}

/// A destination that cannot be reached from here, or holds no namespace
/// of the backup, is told as not checked, and does not stop the recovery.
#[tokio::test]
async fn an_unreachable_witness_is_reported_not_fatal() -> Result<()> {
    let fx = fixture().await?;
    fs::remove_dir_all(fx.dest(1)?)?;
    let cfg = fx.other_host("new-host")?;
    let (seen, confirm) = kept(true);
    fx.recover_with(&cfg, fx.dest(0)?, Selection::default(), confirm)
        .await?;
    let witnesses = shown(&seen)?.witnesses;
    assert!(
        matches!(
            witnesses.as_slice(),
            [Witness {
                seen: Witnessed::NotChecked(_),
                ..
            }]
        ),
        "{witnesses:?}"
    );

    // An empty directory in its place is no namespace of the backup.
    fs::create_dir_all(fx.dest(1)?)?;
    let cfg = fx.other_host("another-host")?;
    let (seen, confirm) = kept(true);
    fx.recover_with(&cfg, fx.dest(0)?, Selection::default(), confirm)
        .await?;
    assert!(matches!(
        shown(&seen)?.witnesses.as_slice(),
        [Witness {
            seen: Witnessed::NotChecked(_),
            ..
        }]
    ));
    assert_eq!(fs::read_dir(fx.dest(1)?)?.count(), 0);
    Ok(())
}

/// A destination whose heads went below what the recovered catalog knows of
/// it is told as rolled back, and an older one that is not below it as
/// older; neither stops the recovery.
#[tokio::test]
async fn a_witness_below_its_floor_is_told_rolled_back() -> Result<()> {
    let fx = fixture().await?;
    for change in ["second", "third"] {
        fs::write(fx.src.join("a.txt"), change)?;
        run_in(&fx.cfg).await?;
    }
    let heads = namespace_dir(fx.dest(1)?)?.join("heads");
    fs::remove_file(heads.join("3"))?;
    let cfg = fx.other_host("older-host")?;
    let (seen, confirm) = kept(true);
    fx.recover_with(&cfg, fx.dest(0)?, Selection::default(), confirm)
        .await?;
    assert_eq!(
        shown(&seen)?
            .witnesses
            .iter()
            .map(|w| &w.seen)
            .collect::<Vec<_>>(),
        vec![&Witnessed::Older(2)]
    );

    fs::remove_file(heads.join("2"))?;
    let cfg = fx.other_host("rolled-back-host")?;
    let (seen, confirm) = kept(true);
    fx.recover_with(&cfg, fx.dest(0)?, Selection::default(), confirm)
        .await?;
    assert_eq!(
        shown(&seen)?
            .witnesses
            .iter()
            .map(|w| &w.seen)
            .collect::<Vec<_>>(),
        vec![&Witnessed::RolledBack {
            found: Some(1),
            floor: 2
        }]
    );
    Ok(())
}

/// Two catalogs of the backup both published generation 2 (a copy of the
/// configuration directory ran while the first disk was away, and the
/// original while the second was): a recovery from the first disk sees the
/// other one's generation 2 as another catalog, and refuses, also when
/// --at-least is met, naming the destination and `--generation`; with the
/// generation asked for it installs, and tells it.
#[tokio::test]
async fn a_fork_at_the_same_generation_refuses_a_recovery() -> Result<()> {
    let fx = fixture().await?;
    let fork = fx.tmp.path().join("fork");
    let copied = std::process::Command::new("cp")
        .arg("-a")
        .arg(&fx.cfg)
        .arg(&fork)
        .status()?;
    anyhow::ensure!(copied.success(), "cp -a failed");
    let away = fx.tmp.path().join("away");
    fs::rename(fx.dest(1)?, &away)?;
    fs::write(fx.src.join("a.txt"), b"catalog A")?;
    run_in(&fx.cfg).await?;
    fs::rename(&away, fx.dest(1)?)?;
    fs::rename(fx.dest(0)?, &away)?;
    fs::write(fx.src.join("a.txt"), b"catalog B, of the fork")?;
    run_in(&fork).await?;
    fs::rename(&away, fx.dest(0)?)?;

    let cfg = fx.other_host("new-host")?;
    for at_least in [None, Some(2)] {
        let selection = Selection {
            generation: None,
            at_least,
            exactly: None,
        };
        let (seen, confirm) = kept(true);
        let Err(err) = fx.recover_with(&cfg, fx.dest(0)?, selection, confirm).await else {
            return Err(anyhow!("one side of a fork was installed"));
        };
        let told = format!("{err:#}");
        assert!(
            told.starts_with(&format!(
                "{} holds another catalog of this backup at generation 2",
                fx.dest(1)?.to_string_lossy()
            )),
            "{told}"
        );
        assert!(told.contains("`--generation 2`"), "{told}");
        assert!(seen.lock().map_err(|_| anyhow!("poisoned"))?.is_none());
        nothing_in(&cfg)?;
    }

    let (seen, confirm) = kept(true);
    fx.recover_with(&cfg, fx.dest(0)?, Some(2).into(), confirm)
        .await?;
    assert_eq!(
        shown(&seen)?
            .witnesses
            .iter()
            .map(|w| &w.seen)
            .collect::<Vec<_>>(),
        vec![&Witnessed::Other]
    );
    assert!(cfg.join("t.db").is_file());
    Ok(())
}

/// Another authentic head in the place of the one the recovered catalog
/// knows at a destination is told as replaced, and does not stop the
/// recovery.
#[tokio::test]
async fn a_replaced_witness_head_is_told() -> Result<()> {
    let fx = fixture().await?;
    fs::write(fx.src.join("a.txt"), b"the first file, changed")?;
    run_in(&fx.cfg).await?;
    // The catalog of generation 2 knows generation 1 at the second disk.
    let second = fx.dest(1)?.to_string_lossy().into_owned();
    let ident = SqliteCatalog::open(&fx.cfg.join("t.db"))?
        .destinations()?
        .into_iter()
        .find(|dest| dest.target == second)
        .and_then(|dest| dest.ident)
        .ok_or_else(|| anyhow!("the second disk is not enrolled"))?;
    let heads = namespace_dir(fx.dest(1)?)?.join("heads");
    fs::remove_file(heads.join("2"))?;
    let other = Head {
        generation: Generation::new(1)?,
        version: 9,
        destination: ident,
        manifest: BlobDigest {
            len: 4096,
            hash: [5; 32],
        },
        image_commitment: [6; 32],
    }
    .encode(&wkey::cached_keys(&fx.cfg, "t")?.catalog_key, &[])?;
    overwrite(&heads.join("1"), &other)?;

    let cfg = fx.other_host("new-host")?;
    let (seen, confirm) = kept(true);
    fx.recover_with(&cfg, fx.dest(0)?, Selection::default(), confirm)
        .await?;
    assert_eq!(
        shown(&seen)?
            .witnesses
            .iter()
            .map(|w| &w.seen)
            .collect::<Vec<_>>(),
        vec![&Witnessed::Replaced(1)]
    );
    Ok(())
}

/// A recorded path that holds another destination of the backup (its
/// marker is another one's) is not checked, and does not stop the recovery.
#[tokio::test]
async fn a_witness_with_another_destinations_marker_is_not_checked() -> Result<()> {
    let fx = fixture().await?;
    fs::remove_dir_all(fx.dest(1)?)?;
    let copied = std::process::Command::new("cp")
        .arg("-a")
        .arg(fx.dest(0)?)
        .arg(fx.dest(1)?)
        .status()?;
    anyhow::ensure!(copied.success(), "cp -a failed");

    let cfg = fx.other_host("new-host")?;
    let (seen, confirm) = kept(true);
    fx.recover_with(&cfg, fx.dest(0)?, Selection::default(), confirm)
        .await?;
    assert_eq!(
        shown(&seen)?
            .witnesses
            .iter()
            .map(|w| &w.seen)
            .collect::<Vec<_>>(),
        vec![&Witnessed::NotChecked(
            "its marker is another destination's".to_string()
        )]
    );
    Ok(())
}

/// A newer catalog at another destination refuses a recovery also when the
/// generation given with --at-least is reached.
#[tokio::test]
async fn a_newer_witness_refuses_also_when_at_least_is_met() -> Result<()> {
    let fx = fixture().await?;
    let away = fx.tmp.path().join("away");
    fs::rename(fx.dest(0)?, &away)?;
    fs::write(fx.src.join("a.txt"), b"the first file, changed")?;
    run_in(&fx.cfg).await?;
    fs::rename(&away, fx.dest(0)?)?;

    let cfg = fx.other_host("new-host")?;
    let at_least = Selection {
        generation: None,
        at_least: Some(1),
        exactly: None,
    };
    let Err(err) = fx
        .recover_with(&cfg, fx.dest(0)?, at_least, CONFIRMED)
        .await
    else {
        return Err(anyhow!("an older catalog was installed beside a newer one"));
    };
    let told = format!("{err:#}");
    assert!(
        told.contains("holds generation 2 of the catalog, newer than generation 1"),
        "{told}"
    );
    nothing_in(&cfg)?;
    Ok(())
}

/// A newer head that appears at the destination while the operator answers
/// is found before anything is installed: nothing is, and the recovery is
/// to be run again.
#[tokio::test]
async fn a_head_that_moves_during_the_answer_installs_nothing() -> Result<()> {
    let fx = fixture().await?;
    fs::write(fx.src.join("a.txt"), b"the first file, changed")?;
    run_in(&fx.cfg).await?;
    // The second disk is away (it would be a newer witness), and the newest
    // head of the first is put aside, to come back during the answer.
    fs::rename(fx.dest(1)?, fx.tmp.path().join("away"))?;
    let heads = namespace_dir(fx.dest(0)?)?.join("heads");
    let aside = fx.tmp.path().join("head-2");
    fs::rename(heads.join("2"), &aside)?;

    let cfg = fx.other_host("new-host")?;
    let Err(err) = fx
        .recover_with(&cfg, fx.dest(0)?, Selection::default(), |trusted| {
            assert_eq!(trusted.generation, 1);
            fs::rename(&aside, heads.join("2"))?;
            Ok(true)
        })
        .await
    else {
        return Err(anyhow!("a catalog was installed past a newer head"));
    };
    let told = format!("{err:#}");
    assert!(
        told.contains("changed while the recovery waited for its answer"),
        "{told}"
    );
    assert!(told.starts_with("Nothing was installed"), "{told}");
    assert!(told.contains("Run the recovery again"), "{told}");
    nothing_in(&cfg)?;
    Ok(())
}

/// A requested generation whose head is taken away while the operator
/// answers installs nothing, and the refusal keeps its reason with what to
/// do: nothing was installed, and the recovery is to be run again.
#[tokio::test]
async fn a_head_removed_during_the_answer_says_nothing_was_installed() -> Result<()> {
    let fx = fixture().await?;
    fs::write(fx.src.join("a.txt"), b"the first file, changed")?;
    run_in(&fx.cfg).await?;
    let head = namespace_dir(fx.dest(0)?)?.join("heads").join("1");

    let cfg = fx.other_host("new-host")?;
    let Err(err) = fx
        .recover_with(&cfg, fx.dest(0)?, Some(1).into(), |_| {
            fs::remove_file(&head)?;
            Ok(true)
        })
        .await
    else {
        return Err(anyhow!("a catalog whose head was taken away was installed"));
    };
    let told = format!("{err:#}");
    assert!(told.starts_with("Nothing was installed"), "{told}");
    assert!(told.contains("Run the recovery again"), "{told}");
    assert!(
        told.contains("the selected head was retired during recovery"),
        "{told}"
    );
    nothing_in(&cfg)?;
    Ok(())
}

/// Another destination whose newest head becomes newer while the operator
/// answers (it was the same catalog when it was told) refuses the recovery
/// once the answer is given: nothing is installed, and the refusal names
/// that destination.
#[tokio::test]
async fn a_witness_that_advances_during_the_answer_installs_nothing() -> Result<()> {
    let fx = fixture().await?;
    fs::write(fx.src.join("a.txt"), b"the first file, changed")?;
    run_in(&fx.cfg).await?;
    // Both disks show generation 1 at the question: their heads 2 are put
    // aside, and the second disk's comes back during the answer.
    fs::remove_file(namespace_dir(fx.dest(0)?)?.join("heads").join("2"))?;
    let heads = namespace_dir(fx.dest(1)?)?.join("heads");
    let aside = fx.tmp.path().join("head-2");
    fs::rename(heads.join("2"), &aside)?;

    let cfg = fx.other_host("new-host")?;
    let Err(err) = fx
        .recover_with(&cfg, fx.dest(0)?, Selection::default(), |trusted| {
            assert_eq!(trusted.generation, 1);
            assert_eq!(
                trusted
                    .witnesses
                    .iter()
                    .map(|w| &w.seen)
                    .collect::<Vec<_>>(),
                vec![&Witnessed::Same]
            );
            fs::rename(&aside, heads.join("2"))?;
            Ok(true)
        })
        .await
    else {
        return Err(anyhow!("a catalog was installed beside a newer one"));
    };
    let told = format!("{err:#}");
    assert!(told.starts_with("Nothing was installed"), "{told}");
    assert!(
        told.contains(&format!(
            "{} holds generation 2 of the catalog, newer than generation 1",
            fx.dest(1)?.to_string_lossy()
        )),
        "{told}"
    );
    let refused = err
        .downcast_ref::<Contradicted>()
        .ok_or_else(|| anyhow!("not refused by another destination: {told}"))?;
    assert_eq!(refused.damaged, Vec::new());
    nothing_in(&cfg)?;
    Ok(())
}

/// Of three destinations, one newer and one rolled back: the recovery from
/// the third is refused for the newer one, and the refusal carries the
/// rolled-back one, to be told before it.
#[tokio::test]
async fn a_refused_recovery_carries_the_damaged_witnesses() -> Result<()> {
    let fx = fixture_of(3).await?;
    fs::write(fx.src.join("a.txt"), b"second")?;
    run_in(&fx.cfg).await?;
    // Generation 3 is published at the second and third disks only.
    let away = fx.tmp.path().join("away");
    fs::rename(fx.dest(0)?, &away)?;
    fs::write(fx.src.join("a.txt"), b"third")?;
    run_in(&fx.cfg).await?;
    fs::rename(&away, fx.dest(0)?)?;
    // The third disk goes below what generation 2 knows of it (generation
    // 1, the head on record when that catalog was sealed): no head at all.
    let heads = namespace_dir(fx.dest(2)?)?.join("heads");
    for generation in ["3", "2", "1"] {
        fs::remove_file(heads.join(generation))?;
    }

    let cfg = fx.other_host("new-host")?;
    let (seen, confirm) = kept(true);
    let Err(err) = fx
        .recover_with(&cfg, fx.dest(0)?, Selection::default(), confirm)
        .await
    else {
        return Err(anyhow!("an older catalog was installed beside a newer one"));
    };
    assert!(seen.lock().map_err(|_| anyhow!("poisoned"))?.is_none());
    let refused = err
        .downcast_ref::<Contradicted>()
        .ok_or_else(|| anyhow!("not refused by another destination: {err:#}"))?;
    assert!(
        format!("{err:#}").starts_with(&format!(
            "{} holds generation 3 of the catalog",
            fx.dest(1)?.to_string_lossy()
        )),
        "{err:#}"
    );
    assert_eq!(refused.generation, 2);
    assert_eq!(
        refused.damaged,
        vec![Witness {
            name: fx.dest(2)?.to_string_lossy().into_owned(),
            seen: Witnessed::RolledBack {
                found: None,
                floor: 1
            },
        }]
    );
    nothing_in(&cfg)?;
    Ok(())
}

/// Another genuine destination's marker put on the source disk while the
/// operator answers (its directory and heads stay as they were) is found
/// once the answer is given: the marker read again is not the one the
/// staging authenticated, and nothing is installed.
#[tokio::test]
async fn a_source_marker_changed_during_the_answer_installs_nothing() -> Result<()> {
    let fx = fixture().await?;
    let marker =
        |at: usize| -> Result<PathBuf> { Ok(namespace_dir(fx.dest(at)?)?.join("destination")) };
    let (theirs, ours) = (marker(1)?, marker(0)?);
    anyhow::ensure!(
        fs::read(&theirs)? != fs::read(&ours)?,
        "one marker for two disks"
    );

    let cfg = fx.other_host("new-host")?;
    let Err(err) = fx
        .recover_with(&cfg, fx.dest(0)?, Selection::default(), |_| {
            fs::copy(&theirs, &ours)?;
            Ok(true)
        })
        .await
    else {
        return Err(anyhow!(
            "a catalog was installed from a disk whose marker changed"
        ));
    };
    let told = format!("{err:#}");
    assert!(told.starts_with("Nothing was installed"), "{told}");
    assert!(told.contains("Run the recovery again"), "{told}");
    assert!(
        told.contains("is not the one the recovery read there"),
        "{told}"
    );
    assert!(
        told.contains("its marker is that of another destination"),
        "{told}"
    );
    nothing_in(&cfg)?;
    Ok(())
}

/// A destination found rolled back only in the look after the answer is
/// given with the recovered catalog, to be told; one that was told so
/// before the answer, and is as it was, is not given again.
#[tokio::test]
async fn a_witness_rolled_back_during_the_answer_is_told_when_installed() -> Result<()> {
    let fx = fixture().await?;
    fs::write(fx.src.join("a.txt"), b"the first file, changed")?;
    run_in(&fx.cfg).await?;
    let heads = namespace_dir(fx.dest(1)?)?.join("heads");
    let remove_heads = || -> Result<()> {
        for head in fs::read_dir(&heads)? {
            fs::remove_file(head?.path())?;
        }
        Ok(())
    };
    // The catalog of generation 2 knows generation 1 at the second disk.
    let rolled_back = Witness {
        name: fx.dest(1)?.to_string_lossy().into_owned(),
        seen: Witnessed::RolledBack {
            found: None,
            floor: 1,
        },
    };

    let cfg = fx.other_host("new-host")?;
    let recovered = fx
        .recover_with(&cfg, fx.dest(0)?, Selection::default(), |trusted| {
            assert_eq!(
                trusted
                    .witnesses
                    .iter()
                    .map(|w| &w.seen)
                    .collect::<Vec<_>>(),
                vec![&Witnessed::Same]
            );
            remove_heads()?;
            Ok(true)
        })
        .await?;
    assert_eq!(recovered.damaged, vec![rolled_back.clone()]);
    assert!(cfg.join("t.db").is_file());

    let cfg = fx.other_host("another-host")?;
    let (seen, confirm) = kept(true);
    let recovered = fx
        .recover_with(&cfg, fx.dest(0)?, Selection::default(), confirm)
        .await?;
    assert_eq!(shown(&seen)?.witnesses, vec![rolled_back]);
    assert_eq!(recovered.damaged, Vec::new());
    Ok(())
}

/// Of three destinations that showed the same catalog at the question, one
/// becomes newer and one is rolled back while the operator answers: the
/// recovery is refused for the newer one, and the refusal carries the
/// rolled-back one, found only after the answer, to be told before it.
#[tokio::test]
async fn a_witness_rolled_back_during_the_answer_is_told_when_refused() -> Result<()> {
    let fx = fixture_of(3).await?;
    fs::write(fx.src.join("a.txt"), b"second")?;
    run_in(&fx.cfg).await?;
    // Generation 3 is published at the second and third disks only, and
    // put aside there: all three show generation 2 at the question.
    let away = fx.tmp.path().join("away");
    fs::rename(fx.dest(0)?, &away)?;
    fs::write(fx.src.join("a.txt"), b"third")?;
    run_in(&fx.cfg).await?;
    fs::rename(&away, fx.dest(0)?)?;
    let (second, third) = (
        namespace_dir(fx.dest(1)?)?.join("heads"),
        namespace_dir(fx.dest(2)?)?.join("heads"),
    );
    let aside = fx.tmp.path().join("head-3");
    fs::rename(second.join("3"), &aside)?;
    fs::remove_file(third.join("3"))?;

    let cfg = fx.other_host("new-host")?;
    let Err(err) = fx
        .recover_with(&cfg, fx.dest(0)?, Selection::default(), |trusted| {
            assert_eq!(
                trusted
                    .witnesses
                    .iter()
                    .map(|w| &w.seen)
                    .collect::<Vec<_>>(),
                vec![&Witnessed::Same, &Witnessed::Same]
            );
            fs::rename(&aside, second.join("3"))?;
            for head in fs::read_dir(&third)? {
                fs::remove_file(head?.path())?;
            }
            Ok(true)
        })
        .await
    else {
        return Err(anyhow!("an older catalog was installed beside a newer one"));
    };
    let told = format!("{err:#}");
    assert!(told.starts_with("Nothing was installed"), "{told}");
    let after = err
        .downcast_ref::<AfterAnswer>()
        .ok_or_else(|| anyhow!("not refused after the answer: {told}"))?;
    assert_eq!(after.generation, 2);
    assert_eq!(
        after.damaged,
        vec![Witness {
            name: fx.dest(2)?.to_string_lossy().into_owned(),
            seen: Witnessed::RolledBack {
                found: None,
                floor: 1
            },
        }]
    );
    let refused = err
        .downcast_ref::<Contradicted>()
        .ok_or_else(|| anyhow!("not refused by another destination: {told}"))?;
    assert_eq!(refused.damaged, Vec::new());
    nothing_in(&cfg)?;
    Ok(())
}

/// Copy the tree at `from` to `to`, which is not there yet.
fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    fs::create_dir(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let (from, to) = (entry.path(), to.join(entry.file_name()));
        if entry.file_type()?.is_dir() {
            copy_tree(&from, &to)?;
        } else {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// The source's namespace moved aside while the operator answers, and a
/// copy of it put in its place, its parent directory left as it was: the
/// look after the answer opens the source afresh and finds another
/// namespace, and installs nothing, whether the copy holds the source's own
/// marker (only the directory tells it) or another disk's (as a disk
/// swapped in would).
#[tokio::test]
async fn a_source_namespace_replaced_during_the_answer_installs_nothing() -> Result<()> {
    let fx = fixture().await?;
    let namespace = namespace_dir(fx.dest(0)?)?;
    let theirs = namespace_dir(fx.dest(1)?)?.join("destination");
    let aside = fx.tmp.path().join("namespace-aside");
    for (case, other_marker) in [("own-marker", false), ("other-marker", true)] {
        let cfg = fx.other_host(case)?;
        let Err(err) = fx
            .recover_with(&cfg, fx.dest(0)?, Selection::default(), |_| {
                fs::rename(&namespace, &aside)?;
                copy_tree(&aside, &namespace)?;
                if other_marker {
                    fs::copy(&theirs, namespace.join("destination"))?;
                }
                Ok(true)
            })
            .await
        else {
            return Err(anyhow!(
                "{case}: a catalog was installed from a replaced namespace"
            ));
        };
        let told = format!("{err:#}");
        assert!(told.starts_with("Nothing was installed"), "{case}: {told}");
        assert!(told.contains("Run the recovery again"), "{case}: {told}");
        assert!(
            told.contains("is not the one the recovery read there: it is another directory"),
            "{case}: {told}"
        );
        assert!(!told.contains("backup edit"), "{case}: {told}");
        nothing_in(&cfg)?;
        fs::remove_dir_all(&namespace)?;
        fs::rename(&aside, &namespace)?;
    }
    Ok(())
}

/// The source's marker taken away while the operator answers: the source
/// could not be read, which is told apart from one that is another, in a
/// recovery's words (no catalog is installed to edit), and nothing is
/// installed.
#[tokio::test]
async fn a_source_marker_removed_during_the_answer_is_told_unread() -> Result<()> {
    let fx = fixture().await?;
    let marker = namespace_dir(fx.dest(0)?)?.join("destination");
    let cfg = fx.other_host("new-host")?;
    let Err(err) = fx
        .recover_with(&cfg, fx.dest(0)?, Selection::default(), |_| {
            fs::remove_file(&marker)?;
            Ok(true)
        })
        .await
    else {
        return Err(anyhow!(
            "a catalog was installed from a disk without its marker"
        ));
    };
    let told = format!("{err:#}");
    assert!(told.starts_with("Nothing was installed"), "{told}");
    assert!(
        told.contains("Check that it is that destination and that its marker can be read"),
        "{told}"
    );
    assert!(told.contains("could not be read: its marker"), "{told}");
    assert!(!told.contains("is not the one the recovery read"), "{told}");
    assert!(!told.contains("backup edit"), "{told}");
    nothing_in(&cfg)?;
    Ok(())
}

/// Give the tree at `path` the modes of a copy this user can only read
/// (directories 0555, files 0444), or back those of one it can write.
fn read_only(path: &Path, only: bool) -> Result<()> {
    for entry in fs::read_dir(path)? {
        let path = entry?.path();
        if path.is_dir() {
            read_only(&path, only)?;
        } else {
            let mode = if only { 0o444 } else { 0o644 };
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        }
    }
    let mode = if only { 0o555 } else { 0o755 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// A source given with a trailing slash, through a link to the disk, or in
/// a tree this user can only read is opened afresh as it was read, and
/// recovered.
#[tokio::test]
async fn a_source_spelled_otherwise_or_read_only_is_recovered() -> Result<()> {
    let fx = fixture().await?;
    let dest = fx.dest(0)?;
    let alias = fx.tmp.path().join("alias");
    std::os::unix::fs::symlink(dest, &alias)?;
    let slash = PathBuf::from(format!("{}/", dest.to_string_lossy()));
    let linked = PathBuf::from(format!("{}/./", alias.to_string_lossy()));
    for (case, from) in [("slash", &slash), ("via-alias", &linked)] {
        let cfg = fx.other_host(case)?;
        fx.recover(&cfg, from, None, &fx.phrase).await?;
        assert!(cfg.join("t.db").is_file(), "{case}");
    }

    read_only(dest, true)?;
    let cfg = fx.other_host("read-only")?;
    let recovered = fx.recover(&cfg, dest, None, &fx.phrase).await;
    read_only(dest, false)?;
    recovered?;
    assert!(cfg.join("t.db").is_file());
    Ok(())
}

/// A destination found rolled back only in the look after the answer is
/// carried with an installation that then fails (the name of the catalog
/// taken in the configuration directory), to be told before it; the error
/// is the installation's, as it is, and nothing is installed.
#[tokio::test]
async fn a_witness_rolled_back_during_the_answer_is_told_when_installing_fails() -> Result<()> {
    let fx = fixture().await?;
    fs::write(fx.src.join("a.txt"), b"the first file, changed")?;
    run_in(&fx.cfg).await?;
    let heads = namespace_dir(fx.dest(1)?)?.join("heads");
    let cfg = fx.other_host("new-host")?;
    let Err(err) = fx
        .recover_with(&cfg, fx.dest(0)?, Selection::default(), |_| {
            for head in fs::read_dir(&heads)? {
                fs::remove_file(head?.path())?;
            }
            fs::create_dir(cfg.join("t.db"))?;
            Ok(true)
        })
        .await
    else {
        return Err(anyhow!("a catalog was installed over a name taken"));
    };
    let failed = err
        .downcast_ref::<InstallFailed>()
        .ok_or_else(|| anyhow!("the damaged witness was not carried: {err:#}"))?;
    assert_eq!(failed.generation, 2);
    assert_eq!(
        failed.damaged,
        vec![Witness {
            name: fx.dest(1)?.to_string_lossy().into_owned(),
            seen: Witnessed::RolledBack {
                found: None,
                floor: 1
            },
        }]
    );
    // What is told is the installation's error, cause by cause.
    let told: Vec<String> = err.chain().map(ToString::to_string).collect();
    let placed: Vec<String> = failed.error.chain().map(ToString::to_string).collect();
    assert_eq!(told, placed);
    assert!(
        format!("{err:#}").contains("A backup with the name 't' already exists"),
        "{err:#}"
    );
    assert!(cfg.join("t.db").is_dir());
    assert!(!cfg.join("t.wkey").exists());
    Ok(())
}
