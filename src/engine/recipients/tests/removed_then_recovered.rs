//! Recovering from the very publication that removed a person. Its image still
//! names them as being removed; the record of the epoch that did it is only in
//! the catalog that was lost.

use super::*;
use crate::engine::{
    recover::{ReadFrom, Selection},
    verify::verify,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Who {
    Founder,
    CoOwner,
}

/// Grant `phrase` read access: the command line adds co-owners only.
pub(super) fn add_reader(fx: &Fixture, phrase: &str) -> Result<String> {
    let (lock, catalog) = locked(&fx.cfg, "t")?;
    let unlocked = unlock(&catalog, parse_phrase(&fx.phrase)?, "t")?;
    let writer = catalog.format1_writer(&lock)?;
    let reader = key(phrase)?;
    let id = writer.add_recipient(&reader, Role::Reader, Some("reader"), 1)?;
    rewrap(&writer, &unlocked, &reader, id, &|_| {})?;
    let credential = writer.credential()?;
    writer.confirm_recipient(
        id,
        &SessionGrant {
            backup: credential.backup(),
            recipient: &reader.fingerprint(),
            wraps: &[],
        },
    )?;
    string_of(phrase)
}

async fn recovered(fx: &Fixture, who: Who, reference: &str) -> Result<PathBuf> {
    let cfg = fx.tmp.path().join("new-host");
    crate::engine::create::make_config_dir(&cfg)?;
    let (phrase, reference) = match who {
        Who::Founder => (fx.phrase.as_str(), None),
        Who::CoOwner => (PHRASE_B, Some(reference)),
    };
    recover_as(&cfg, fx.dest(0)?, reference, phrase, &Asked::default()).await?;
    Ok(cfg)
}

/// The state and the number of wraps and slots of `phrase` in the catalog of
/// `cfg`.
fn standing(cfg: &Path, phrase: &str) -> Result<Option<(String, i64, bool)>> {
    use rusqlite::OptionalExtension as _;
    Ok(Connection::open(cfg.join("t.db"))?
        .query_row(
            "SELECT state,(SELECT count(*) FROM SessionWraps w WHERE w.recipient_id=r.recipient_id),
                 slot IS NOT NULL
             FROM Recipients r WHERE public_key=?1",
            [key(phrase)?.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?)
}

fn being_removed() -> (String, i64, bool) {
    ("removing".to_string(), 0, false)
}

/// Nothing of the removed person is at any disk's newest head, and the
/// co-owner keeps the one slot.
fn only_the_co_owner(fx: &Fixture, reference: &str) -> Result<()> {
    for index in 0..fx.dests.len() {
        let head = fx.newest_head(index)?;
        assert!(has_slot_for(&head, PHRASE_B, reference)?);
        assert!(!has_slot_for(&head, PHRASE_C, reference)?);
        assert!(manifest_at(&head, reference, |m, _, _| Ok(m
            .slots()
            .len()
            == 1))?);
    }
    Ok(())
}

async fn goes_on(who: Who, disks: usize, removed: Role) -> Result<()> {
    let fx = Fixture::with_disks(disks).await?;
    let reference = fx.add(PHRASE_B, &fx.phrase)?.reference;
    let string = match removed {
        Role::Reader => add_reader(&fx, PHRASE_C)?,
        Role::CoOwner => fx.add(PHRASE_C, &fx.phrase)?.string,
    };
    fx.run().await?;
    remove((&fx.cfg, "t"), &string, given(&fx.phrase))?;

    let cfg = recovered(&fx, who, &reference).await?;
    assert!(
        standing(&cfg, PHRASE_C)?.is_none_or(|at| at == being_removed()),
        "{who:?} {disks}"
    );
    fs::write(fx.src.join("a.txt"), b"written after the recovery")?;
    run_in(&cfg)
        .await
        .with_context(|| format!("{who:?} at {disks} disk(s), {removed:?} removed"))?;
    assert_eq!(standing(&cfg, PHRASE_C)?, None);
    only_the_co_owner(&fx, &reference)?;
    let report = verify(&cfg, "t", None).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!((report.missing, report.damaged), (0, 0));
    Ok(())
}

#[tokio::test]
async fn a_co_owner_goes_on_from_the_publication_that_removed_a_reader() -> Result<()> {
    for disks in [1, 2] {
        Box::pin(goes_on(Who::CoOwner, disks, Role::Reader)).await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_co_owner_goes_on_from_the_publication_that_removed_a_co_owner() -> Result<()> {
    for disks in [1, 2] {
        Box::pin(goes_on(Who::CoOwner, disks, Role::CoOwner)).await?;
    }
    Ok(())
}

#[tokio::test]
async fn the_founder_goes_on_from_the_publication_that_removed_a_reader() -> Result<()> {
    for disks in [1, 2] {
        Box::pin(goes_on(Who::Founder, disks, Role::Reader)).await?;
    }
    Ok(())
}

/// A reader opens that publication from a destination, and installs nothing.
#[tokio::test]
async fn a_reader_reads_the_publication_that_removed_another() -> Result<()> {
    for disks in [1, 2] {
        let fx = Fixture::with_disks(disks).await?;
        let reference = fx.catalog()?.backup_id()?.to_reference_text()?;
        add_reader(&fx, PHRASE_B)?;
        let string = add_reader(&fx, PHRASE_C)?;
        fx.run().await?;
        remove((&fx.cfg, "t"), &string, given(&fx.phrase))?;
        let scratch = fx.tmp.path().join("scratch");
        fs::create_dir(&scratch)?;
        let absent = fx.tmp.path().join("absent");
        for (phrase, opens) in [(PHRASE_B, true), (PHRASE_C, false)] {
            let from = ReadFrom {
                destination: fx.dest(0)?.to_str().context("disk")?.to_owned(),
                selection: Selection::default(),
                reference: Some(reference.clone()),
            };
            let words = Zeroizing::new(phrase.to_string());
            let read = Box::pin(from.read(
                &absent,
                Some(&scratch),
                None,
                || Ok(words),
                async |_| Ok(true),
                |_| {},
            ))
            .await;
            assert_eq!(read.is_ok(), opens, "{disks}: {:?}", read.as_ref().err());
            if let Ok(backup) = read {
                backup.finish(Ok(()))?;
            }
        }
        assert!(!absent.exists());
    }
    Ok(())
}

/// Where `status` says a publication is owed, and where a check says that the
/// catalog there is from before a removal.
async fn owed_at(fx: &Fixture) -> Result<(Vec<bool>, Vec<bool>)> {
    let status = crate::engine::status::status(&fx.cfg, "t", 1_800_000_000, None, None)?;
    let doc: serde_json::Value = serde_json::from_str(&status.json()?)?;
    let report = verify(&fx.cfg, "t", None).await?;
    let told = |index: usize| {
        let name = fx.dests.get(index).map(|dest| dest.display().to_string());
        report.troubles.iter().any(|told| {
            name.as_ref().is_some_and(|name| told.contains(name)) && told.contains("was removed")
        })
    };
    let owed = |index: usize| {
        doc.pointer(&format!("/destinations/{index}/catalog/publication_owed"))
            == Some(&serde_json::Value::Bool(true))
    };
    let all = 0..fx.dests.len();
    Ok((all.clone().map(owed).collect(), all.map(told).collect()))
}

/// A newest head of the older epoch may still open for the removed person, as
/// it does here. That is owed, though no version and no copy is: `status` and a check tell it,
/// and a repair publishes.
#[tokio::test]
async fn a_head_of_the_epoch_before_a_removal_is_owed_a_publication() -> Result<()> {
    for role in [Role::Reader, Role::CoOwner] {
        for stopped in [false, true] {
            let case = format!("{role:?}, stopped {stopped}");
            let fx = Fixture::new().await?;
            let reference = fx.catalog()?.backup_id()?.to_reference_text()?;
            let string = match role {
                Role::Reader => add_reader(&fx, PHRASE_C)?,
                Role::CoOwner => fx.add(PHRASE_C, &fx.phrase)?.string,
            };
            fx.run().await?;
            assert_eq!(owed_at(&fx).await?, (vec![false; 2], vec![false; 2]));
            let owed = if stopped {
                STOP_AT.set(Some(Stop::Removing));
                refused(
                    remove((&fx.cfg, "t"), &string, given(&fx.phrase)),
                    "stopped at Removing",
                )?;
                vec![true, true]
            } else {
                let away = fx.tmp.path().join("away");
                fs::rename(fx.dest(1)?, &away)?;
                remove((&fx.cfg, "t"), &string, given(&fx.phrase))?;
                fs::rename(&away, fx.dest(1)?)?;
                vec![false, true]
            };
            assert!(has_slot_for(&fx.newest_head(1)?, PHRASE_C, &reference)?);
            assert_eq!(owed_at(&fx).await?, (owed.clone(), owed), "{case}");

            let lock = CatalogLock::try_acquire(&fx.cfg, "t")?;
            verify(&fx.cfg, "t", Some(lock)).await?;
            for index in 0..2 {
                let head = fx.newest_head(index)?;
                assert!(!has_slot_for(&head, PHRASE_C, &reference)?, "{case}");
            }
            assert_eq!(standing(&fx.cfg, PHRASE_C)?, None, "{case}");
            assert_eq!(owed_at(&fx).await?, (vec![false; 2], vec![false; 2]));
        }
    }
    Ok(())
}

/// A disk that was away during the removal still has only the older epoch:
/// the removal stays open until that disk has a publication of the new one.
#[tokio::test]
async fn a_recovered_removal_stays_open_for_a_disk_with_the_older_epoch() -> Result<()> {
    let fx = Fixture::new().await?;
    let reference = fx.add(PHRASE_B, &fx.phrase)?.reference;
    let string = add_reader(&fx, PHRASE_C)?;
    fx.run().await?;
    let away = fx.tmp.path().join("away");
    fs::rename(fx.dest(1)?, &away)?;
    remove((&fx.cfg, "t"), &string, given(&fx.phrase))?;

    let cfg = recovered(&fx, Who::CoOwner, &reference).await?;
    let before = fx.newest_head(0)?;
    fs::write(fx.src.join("a.txt"), b"with one disk away")?;
    let told = run_in(&cfg).await;
    assert_ne!(fx.newest_head(0)?, before, "nothing published: {told:?}");
    assert!(!has_slot_for(&fx.newest_head(0)?, PHRASE_C, &reference)?);
    assert_eq!(standing(&cfg, PHRASE_C)?, Some(being_removed()));

    fs::rename(away, fx.dest(1)?)?;
    assert!(has_slot_for(&fx.newest_head(1)?, PHRASE_C, &reference)?);
    run_in(&cfg).await?;
    assert_eq!(standing(&cfg, PHRASE_C)?, None);
    only_the_co_owner(&fx, &reference)?;
    let report = verify(&cfg, "t", None).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    Ok(())
}
