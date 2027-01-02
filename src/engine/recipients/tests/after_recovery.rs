//! Going on after a recovery with two destinations: the catalog comes from
//! one, and the head of the other is of the same publication line.

use super::*;
use crate::engine::{
    recover::{Onward, Selection},
    verify::{HeadState, VerifyReport, verify},
};
use std::collections::BTreeSet;

/// Whose words recover the backup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Who {
    Founder,
    CoOwner,
}

/// A backup with a co-owner, published at least twice at both disks.
async fn shared() -> Result<(Fixture, String)> {
    let fx = Fixture::new().await?;
    let reference = fx.add(PHRASE_B, &fx.phrase)?.reference;
    fx.run().await?;
    Ok((fx, reference))
}

async fn recover_at(
    fx: &Fixture,
    who: Who,
    reference: &str,
    from: usize,
    generation: Option<u64>,
) -> Result<(PathBuf, Recovered)> {
    let cfg = fx
        .tmp
        .path()
        .join(format!("host-{who:?}-{from}-{generation:?}"));
    crate::engine::create::make_config_dir(&cfg)?;
    let recovery = Recovery::begin(&cfg, "t")?;
    let from = fx.dest(from)?.to_string_lossy();
    let selection = Selection {
        generation,
        ..Selection::default()
    };
    let confirm = crate::engine::recover::CONFIRMED;
    let recovered = match who {
        Who::Founder => {
            let words = Zeroizing::new(fx.phrase.clone());
            Box::pin(recovery.recover(&from, selection, || Ok(words), confirm)).await?
        }
        Who::CoOwner => {
            let words = Zeroizing::new(PHRASE_B.to_string());
            Box::pin(recovery.recover_recipient(&from, reference, selection, || Ok(words), confirm))
                .await?
        }
    };
    Ok((cfg, recovered))
}

/// The generations of every head at disk `index`, in all term directories.
fn generations(fx: &Fixture, index: usize) -> Result<BTreeSet<u64>> {
    let mut found = BTreeSet::new();
    for term in fs::read_dir(namespace_dir(fx.dest(index)?)?.join("heads"))? {
        for head in fs::read_dir(term?.path())? {
            let name = head?.file_name();
            found.insert(name.to_str().context("head name")?.parse()?);
        }
    }
    Ok(found)
}

type OnRecord = (i64, i64, Vec<(i64, String)>);

/// The floor, the acknowledged generation and the head states at `target`.
fn on_record(cfg: &Path, target: &Path) -> Result<OnRecord> {
    let db = Connection::open(cfg.join("t.db"))?;
    let target = target.to_str().context("target")?;
    let (id, floor, acked): (i64, i64, i64) = db.query_one(
        "SELECT dest_id,floor_gen,acked_gen FROM DestinationState WHERE target=?1",
        [target],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let heads = db
        .prepare("SELECT gen,state FROM Format1PublicationHeads WHERE dest_id=?1 ORDER BY gen")?
        .query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    Ok((floor, acked, heads))
}

fn all_current(report: &VerifyReport, generation: u64) {
    assert_eq!(report.heads.len(), 2);
    for head in &report.heads {
        assert!(
            matches!(head.state, HeadState::Current { generation: at, .. } if at == generation),
            "{head:?}"
        );
    }
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(report.lost_catalogs, Vec::<String>::new());
    assert_eq!(report.unsettled_catalogs, Vec::<String>::new());
}

async fn goes_on_everywhere(who: Who, from: usize) -> Result<()> {
    let (fx, reference) = shared().await?;
    let newest = *generations(&fx, 0)?.last().context("no head")?;
    assert!(newest > 1);
    let (cfg, recovered) = recover_at(&fx, who, &reference, from, None).await?;
    assert_eq!(recovered.generation, newest);
    let sibling = fx.dest(1 - from)?;
    let (floor, ..) = on_record(&cfg, sibling)?;
    assert_eq!(u64::try_from(floor)?, newest - 1);

    // The head of the sibling is of this catalog, before anything is written.
    let report = verify(&cfg, "t", None).await?;
    all_current(&report, newest);
    let own_line = format!("the newest head there, generation {newest}, is one of its own line");
    let source = format!("recovered from generation {newest} and has published nothing");
    assert!(
        matches!(report.unpublished_since_recovery.as_slice(), [one, two]
            if [one, two].iter().any(|told| told.contains(&own_line))
                && [one, two].iter().any(|told| told.contains(&source))),
        "{:?}",
        report.unpublished_since_recovery
    );
    assert_eq!(on_record(&cfg, sibling)?.0, floor);

    for next in [newest + 1, newest + 2] {
        fs::write(fx.src.join("a.txt"), format!("changed for {next}"))?;
        run_in(&cfg).await?;
        for index in 0..2 {
            assert!(generations(&fx, index)?.contains(&next));
        }
        let report = verify(&cfg, "t", None).await?;
        all_current(&report, next);
        assert_eq!(report.unpublished_since_recovery, Vec::<String>::new());
        assert_eq!((report.missing, report.damaged), (0, 0));
    }
    Ok(())
}

#[tokio::test]
async fn a_co_owner_goes_on_at_both_destinations_after_a_recovery() -> Result<()> {
    for from in [0, 1] {
        Box::pin(goes_on_everywhere(Who::CoOwner, from)).await?;
    }
    Ok(())
}

#[tokio::test]
async fn the_founder_goes_on_at_both_destinations_after_a_recovery() -> Result<()> {
    for from in [0, 1] {
        Box::pin(goes_on_everywhere(Who::Founder, from)).await?;
    }
    Ok(())
}

/// The term directories under the heads of disk `index`.
fn terms(fx: &Fixture, index: usize) -> Result<usize> {
    Ok(fs::read_dir(namespace_dir(fx.dest(index)?)?.join("heads"))?.count())
}

/// The founder goes on from an older generation in a new term: the newer
/// head stays, is reached only by its number, and stops a prune there.
#[tokio::test]
async fn the_founder_goes_on_from_an_older_generation_in_a_new_term() -> Result<()> {
    let (fx, reference) = shared().await?;
    let before = generations(&fx, 0)?;
    let newest = *before.last().context("no head")?;
    let (cfg, recovered) = recover_at(&fx, Who::Founder, &reference, 0, Some(newest - 1)).await?;
    assert_eq!(recovered.newer.map(|at| at.generation), Some(newest));
    assert_eq!(recovered.onward, Onward::NewTerm);
    let old_terms = terms(&fx, 0)?;
    let checked = verify(&cfg, "t", None).await?;
    assert!(
        checked
            .heads
            .iter()
            .all(|head| matches!(head.state, HeadState::Refused { .. })),
        "{:?}",
        checked.heads
    );
    fs::write(fx.src.join("a.txt"), "went on from the older one")?;
    run_in(&cfg).await?;
    let published = *generations(&fx, 0)?.last().context("no head")?;
    all_current(&verify(&cfg, "t", None).await?, published);
    for index in 0..2 {
        let now = generations(&fx, index)?;
        assert!(now.is_superset(&before), "{now:?}");
        assert!(now.last() > Some(&newest), "{now:?}");
        assert_eq!(terms(&fx, index)?, old_terms + 1);
    }
    // Only the number reaches the newer one of the earlier term.
    let (_, latest) = recover_at(&fx, Who::Founder, &reference, 1, None).await?;
    assert!(latest.generation > newest);
    let (_, asked) = recover_at(&fx, Who::Founder, &reference, 0, Some(newest)).await?;
    assert_eq!(asked.generation, newest);
    let newer = asked.newer.context("the newer catalog was not told")?;
    assert!(newer.later_term && newer.generation > newest);

    fs::write(fx.src.join("a.txt"), "and once more")?;
    run_in(&cfg).await?;
    let words = Zeroizing::new(fx.phrase.clone());
    let kept = [0, 1].map(|index| (generations(&fx, index), fx.packs(index)));
    let told = super::writer_file::prune_with(&cfg, || Ok(words))
        .await
        .err()
        .context("pruned beside a head of another line")?;
    assert!(format!("{told:#}").contains("line"), "{told:#}");
    for (index, (heads, packs)) in kept.into_iter().enumerate() {
        // Whatever the prune published itself, it deleted no head and no pack.
        assert!(generations(&fx, index)?.is_superset(&heads?));
        let now = fx.packs(index)?;
        assert!(packs?.iter().all(|pack| now.contains(pack)), "a pack went");
    }
    Ok(())
}

/// A co-owner stays in the term, where the newer head is ahead: the run is
/// refused and writes no head.
#[tokio::test]
async fn a_co_owner_does_not_go_on_from_an_older_generation() -> Result<()> {
    let (fx, reference) = shared().await?;
    let before = generations(&fx, 0)?;
    let newest = *before.last().context("no head")?;
    let (cfg, recovered) = recover_at(&fx, Who::CoOwner, &reference, 0, Some(newest - 1)).await?;
    assert_eq!(recovered.newer.map(|at| at.generation), Some(newest));
    assert_eq!(recovered.onward, Onward::SameTerm);
    let told = run_in(&cfg).await.err().context("the run went on")?;
    assert!(
        format!("{told:#}").contains("this catalog did not publish"),
        "{told:#}"
    );
    for index in 0..2 {
        assert_eq!(generations(&fx, index)?, before);
    }
    Ok(())
}

/// The source shows a newer term than the generation a co-owner asks for:
/// that is refused before the question, which would tell of a next run.
#[tokio::test]
async fn a_co_owner_is_refused_an_earlier_term_before_the_question() -> Result<()> {
    let (fx, reference) = shared().await?;
    let older = *generations(&fx, 0)?.last().context("no head")?;
    let added = fx.add(PHRASE_C, &fx.phrase)?;
    remove((&fx.cfg, "t"), &added.string, given(&fx.phrase))?;
    fx.run().await?;
    assert_eq!(terms(&fx, 0)?, 2);

    let cfg = fx.tmp.path().join("earlier-term");
    crate::engine::create::make_config_dir(&cfg)?;
    let asked = std::cell::Cell::new(false);
    let selection = Selection {
        generation: Some(older),
        ..Selection::default()
    };
    let told = Box::pin(Recovery::begin(&cfg, "t")?.recover_recipient(
        &fx.dest(0)?.to_string_lossy(),
        &reference,
        selection,
        || Ok(Zeroizing::new(PHRASE_B.to_string())),
        |_| {
            asked.set(true);
            Ok(true)
        },
    ))
    .await
    .err()
    .context("an earlier term was installed")?;
    assert!(
        format!("{told:#}").contains("ask the founder to recover"),
        "{told:#}"
    );
    assert!(!asked.get(), "asked about what is refused anyway");
    assert!(!cfg.join("t.db").exists());
    Ok(())
}

/// The first runs after a recovery leave a prune everything it needs: it
/// keeps the last version, readable from each disk.
#[tokio::test]
async fn a_prune_after_a_recovery_keeps_both_destinations_whole() -> Result<()> {
    for who in [Who::CoOwner, Who::Founder] {
        let (fx, reference) = shared().await?;
        let (cfg, _) = recover_at(&fx, who, &reference, 0, None).await?;
        for text in ["after the recovery", "and once more"] {
            fs::write(fx.src.join("a.txt"), text)?;
            run_in(&cfg).await?;
        }
        let words = Zeroizing::new(match who {
            Who::Founder => fx.phrase.clone(),
            Who::CoOwner => PHRASE_B.to_string(),
        });
        super::writer_file::prune_with(&cfg, || Ok(words)).await?;
        let newest = *generations(&fx, 0)?.last().context("no head")?;
        let report = verify(&cfg, "t", None).await?;
        all_current(&report, newest);
        assert_eq!((report.missing, report.damaged), (0, 0));
        let other = match who {
            Who::Founder => Who::CoOwner,
            Who::CoOwner => Who::Founder,
        };
        for from in [0, 1] {
            recover_at(&fx, other, &reference, from, None).await?;
        }
    }
    Ok(())
}

/// The other side of a fork has the generation of the recovered catalog and
/// the same writer term, but not its images: it stays refused, by the check
/// and by the run, and nothing is adopted or written there.
#[tokio::test]
async fn a_sibling_head_of_another_catalog_stays_refused_after_a_recovery() -> Result<()> {
    let (fx, reference) = shared().await?;
    let fork = fx.tmp.path().join("fork");
    let copied = std::process::Command::new("cp")
        .arg("-a")
        .arg(&fx.cfg)
        .arg(&fork)
        .status()?;
    ensure!(copied.success(), "cp -a failed");
    let away = fx.tmp.path().join("away");
    for (cfg, absent, text) in [(&fx.cfg, 1, "one side"), (&fork, 0, "the other side")] {
        fs::rename(fx.dest(absent)?, &away)?;
        fs::write(fx.src.join("a.txt"), text)?;
        run_in(cfg).await?;
        fs::rename(&away, fx.dest(absent)?)?;
    }
    let forked = *generations(&fx, 0)?.last().context("no head")?;
    assert_eq!(generations(&fx, 1)?.last(), Some(&forked));

    let (cfg, _) = recover_at(&fx, Who::CoOwner, &reference, 0, Some(forked)).await?;
    let sibling = fx.dest(1)?;
    let before = on_record(&cfg, sibling)?;
    let refused = |report: &VerifyReport| {
        report.heads.iter().any(|head| {
            matches!(&head.state, HeadState::Refused { summary, .. } if summary.starts_with("NEWER"))
        })
    };
    assert!(refused(&verify(&cfg, "t", None).await?));
    let told = run_in(&cfg).await.err().context("the fork was taken")?;
    assert!(
        format!("{told:#}").contains("this catalog did not publish"),
        "{told:#}"
    );
    assert_eq!(on_record(&cfg, sibling)?, before);
    assert_eq!(generations(&fx, 1)?.last(), Some(&forked));
    assert!(generations(&fx, 0)?.contains(&(forked + 1)));
    assert!(refused(&verify(&cfg, "t", None).await?));
    Ok(())
}
