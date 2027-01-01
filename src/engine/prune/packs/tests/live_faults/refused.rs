//! What one destination that is refused, or a writer in dispute, keeps from
//! being deleted at the others.

use super::*;
use crate::{
    engine::format1::WriterBlocked,
    format1::{
        head::{HeadDraft, Publication},
        manifest::ManifestMaps,
        marker::Marker,
        page_map::{PageMap, PageRun, PieceRecord},
        random::PieceKey,
        tree::{DestinationId, FounderRoot, Generation, Term, TermSalt},
    },
};

fn target(backup: &Backup, index: usize) -> Result<&Path> {
    Ok(Path::new(backup.targets.get(index).context("destination")?))
}

/// The older of the two heads a prune keeps at disk `index`.
fn older_head(backup: &Backup, index: usize) -> Result<PathBuf> {
    let catalog = backup.catalog()?;
    let at = catalog.destinations()?.into_iter().nth(index);
    let older = testing::witnesses(&catalog, at.context("destination")?.id)?
        .into_iter()
        .min_by_key(|witness| witness.generation)
        .context("older head")?;
    Ok(namespace_dir(target(backup, index)?)?.join(older.name.to_string()))
}

/// Prune while the older head at the second disk cannot be read, and count
/// the pack deletes that were on their way.
async fn refused_at_the_second(backup: &Backup, original: PackHash) -> Result<PathBuf> {
    let head = older_head(backup, 1)?;
    let away = backup.root.path().join("older-head");
    fs::rename(&head, &away)?;
    fs::create_dir(&head)?;
    let sent = Arc::new(AtomicUsize::new(0));
    let count = sent.clone();
    let (result, summary) = HOOK
        .scope(
            Box::new(move |at| {
                if matches!(at, Point::BeforePackRequest | Point::AfterPackRequest) {
                    count.fetch_add(1, Relaxed);
                }
                Ok(())
            }),
            backup.prune(None, 0),
        )
        .await;
    let error = result.err().context("prune passed a refused destination")?;
    assert_eq!(exit::status(&error), 1);
    let second = target(backup, 1)?.to_str().context("text")?;
    let told = format!("{error:#} {summary:?}");
    assert!(told.contains(second), "{told}");
    assert_eq!(sent.load(Relaxed), 0, "a pack delete was sent: {told}");
    for index in [0, 1] {
        assert!(
            pack_path(target(backup, index)?, original)?.is_file(),
            "{index}: {told}"
        );
    }
    fs::remove_dir(&head)?;
    fs::rename(&away, &head)?;
    Ok(head)
}

fn pending_at_the_first(backup: &Backup) -> Result<u64> {
    let catalog = backup.catalog()?;
    let ident = dest(&catalog)?.ident.context("marker")?;
    catalog.pending_pack_deletes(ident)
}

async fn goes_after_the_repair(backup: &Backup, original: PackHash) -> Result<()> {
    backup.prune(None, 0).await.0?;
    for index in [0, 1] {
        assert!(!pack_path(target(backup, index)?, original)?.exists());
    }
    Box::pin(backup.each_alone()).await
}

/// Both disks acknowledged the head that lets the pack go. That credit is not
/// used while the second one cannot be judged.
#[tokio::test]
async fn saved_credit_deletes_no_pack_while_another_destination_is_refused() -> Result<()> {
    let backup = Backup::new(&[false, false])?;
    let original = backup.history_with_mixed_pack().await?;
    backup.stopped(None, 2, Point::AfterHeads).await?;
    refused_at_the_second(&backup, original).await?;
    assert_eq!(pending_at_the_first(&backup)?, 0);
    goes_after_the_repair(&backup, original).await
}

/// The same with the delete already on record at the first disk.
#[tokio::test]
async fn a_recorded_pack_delete_waits_while_another_destination_is_refused() -> Result<()> {
    let backup = Backup::new(&[false, false])?;
    let original = backup.history_with_mixed_pack().await?;
    backup.stopped(None, 2, Point::BeforePackRequest).await?;
    let recorded = pending_at_the_first(&backup)?;
    assert!(recorded > 0);
    refused_at_the_second(&backup, original).await?;
    assert_eq!(pending_at_the_first(&backup)?, recorded);
    goes_after_the_repair(&backup, original).await
}

/// A destination that was good at the start and cannot be judged any more once
/// a barrier is acknowledged.
#[tokio::test]
async fn a_destination_set_aside_during_a_prune_keeps_every_pack() -> Result<()> {
    let backup = Backup::new(&[false, false])?;
    let original = backup.history_with_mixed_pack().await?;
    backup.stopped(None, 2, Point::AfterMark).await?;
    let odd = namespace_dir(target(&backup, 1)?)?
        .join("heads")
        .join("unreadable");
    let (made, sent) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (appeared, count, name) = (made.clone(), sent.clone(), odd.clone());
    let (result, summary) = HOOK
        .scope(
            Box::new(move |at| {
                match at {
                    Point::BarrierAcknowledged if appeared.fetch_add(1, Relaxed) == 0 => {
                        fs::create_dir(&name)?;
                    }
                    Point::BeforePackRequest | Point::AfterPackRequest => {
                        count.fetch_add(1, Relaxed);
                    }
                    _ => {}
                }
                Ok(())
            }),
            backup.prune(None, 0),
        )
        .await;
    let told = format!("{result:?} {summary:?}");
    assert!(made.load(Relaxed) > 0, "{told}");
    assert_eq!(exit::status(&result.err().context("prune passed")?), 1);
    assert!(told.contains("Cannot judge head directory"), "{told}");
    assert_eq!(sent.load(Relaxed), 0, "a pack delete was sent: {told}");
    for index in [0, 1] {
        assert!(pack_path(target(&backup, index)?, original)?.is_file());
    }
    fs::remove_dir(&odd)?;
    goes_after_the_repair(&backup, original).await
}

/// A head of term 2 at the first disk, certified by the words.
fn later_head(backup: &Backup) -> Result<PathBuf> {
    let catalog = backup.catalog()?;
    let at = dest(&catalog)?;
    let words = crate::engine::recipients::parse_phrase(&backup.mnemonic)?;
    let founder = FounderRoot::from_words(words)?;
    let generation = Generation::new(at.heads.floor.context("floor")?.0 + 50)?;
    let writer = founder.issue_writer(Term::new(2)?, TermSalt::parse(&[91; 32])?, generation)?;
    let ident = DestinationId::parse(&at.ident.context("marker")?)?;
    let marker = Marker::new(ident, founder.identity()?);
    let (_, epoch) = catalog.certificate()?;
    let map = |byte: u8, content| -> Result<PageMap> {
        let digest = blake3::hash(&[byte]);
        let piece = PieceRecord::new(digest, 64, 1, PieceKey::parse(&[byte; 32])?)?;
        let run = PageRun {
            piece: 0,
            first_slot: 0,
            pages: 1,
        };
        Ok(PageMap::new(1, digest, content, vec![piece], vec![run])?)
    };
    let content = map(1, None)?;
    let maps = ManifestMaps::new(map(2, Some(content.digest()))?, content)?;
    let manifest =
        writer.seal_manifest(&marker, generation, epoch, &[], &maps, backup.root.path())?;
    let head = HeadDraft::new(
        &writer,
        &marker,
        &manifest,
        Publication {
            version: 1,
            commitment: blake3::hash(b"images"),
            parent: None,
        },
    )?
    .sign()?;
    let path = namespace_dir(backup.disk()?)?.join(head.name().to_string());
    fs::create_dir(path.parent().context("term directory")?)?;
    fs::write(&path, head.as_bytes())?;
    Ok(path)
}

#[tokio::test]
async fn give_up_saves_maximum_with_block() -> Result<()> {
    for stray in [false, true] {
        check_block(stray).await?;
    }
    Ok(())
}

async fn check_block(stray: bool) -> Result<()> {
    let backup = Backup::new(&[false])?;
    backup.history().await?;
    let db = backup.catalog()?;
    let floor = dest(&db)?.heads.floor.context("floor")?.0;
    let expected = if stray { floor } else { floor + 50 };
    let later = later_head(&backup)?;
    if stray {
        let current = namespace_dir(backup.disk()?)?.join(testing::name(&db, 1)?.to_string());
        fs::rename(later, current.with_file_name(".old"))?;
    }
    let lock = Arc::new(CatalogLock::try_acquire(&backup.cfg, "t")?);
    let result = Box::pin(crate::engine::prune::give_up_head::execute(
        &db,
        lock,
        &backup.mnemonic,
        &dest(&db)?.target,
        testing::name(&db, 1)?,
        &mut Vec::new(),
        || anyhow::bail!("unexpected consent"),
    ))
    .await;
    assert!(result.is_err());
    let state = rusqlite::Connection::open(db.db_path())?.query_one(
        "SELECT seen_gen,outranked,term_seen FROM Format1State CROSS JOIN Destinations",
        [],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, bool>(1)?,
                r.get::<_, i64>(2)?,
            ))
        },
    )?;
    assert_eq!(state, (i64::try_from(expected)?, true, 2), "{result:?}");
    Ok(())
}

#[derive(Clone, Copy, Debug)]
enum Newest {
    Overwritten,
    Missing,
    /// It is not listed, and a read of its name is denied.
    Uncertain,
    /// It is gone, and the catalog has its floor but not its name.
    Unnamed,
}

/// Do that to the newest head at the first destination.
fn spoil(backup: &Backup, remote: bool, how: Newest) -> Result<()> {
    let high = newest_pair(backup)?.into_iter().max().context("tip")?;
    if !remote {
        let name = testing::name(&backup.catalog()?, high)?.to_string();
        let path = namespace_dir(backup.disk()?)?.join(name);
        fs::remove_file(&path)?;
        match how {
            Newest::Overwritten => fs::write(&path, b"junk")?,
            Newest::Unnamed => {
                let unnamed = backup.db()?.execute(
                    "UPDATE Format1Publications SET term_salt=NULL WHERE gen=?1",
                    [i64::try_from(high)?],
                )?;
                anyhow::ensure!(unnamed == 1, "no publication of the floor");
            }
            Newest::Missing | Newest::Uncertain => {}
        }
        return Ok(());
    }
    let name = backup.remote_object(0, &format!("heads/{high}"))?;
    let mock = &mock::shared().0;
    mock.state().objects.remove(&name);
    match how {
        Newest::Overwritten => {
            mock.state().objects.insert(name, b"junk".to_vec());
        }
        Newest::Missing | Newest::Unnamed => {}
        Newest::Uncertain => mock.add_hook(move |req, _| {
            (req.key == name && matches!(req.method.as_str(), "GET" | "HEAD"))
                .then(|| Reply::error(403, "AccessDenied").into())
        }),
    }
    Ok(())
}

/// All that a refused repair tells: its error and the troubles before it.
async fn repair_told(backup: &Backup) -> Result<String> {
    let mut report = verify::VerifyReport::of(0);
    let error = Box::pin(verify::verify_reporting(
        &backup.cfg,
        "t",
        Some(CatalogLock::try_acquire(&backup.cfg, "t")?),
        verify::Depth::Size,
        None,
        verify::Reporting {
            report: Some(&mut report),
            ..verify::Reporting::default()
        },
    ))
    .await
    .err()
    .context("the repair passed")?;
    Ok(format!("{error:#} {:?}", report.troubles))
}

/// A newest head with other bytes, one that is gone, one nobody can tell of
/// and one without a name on record are four reasons, the same in a run, a
/// repair and a prune. All refuse.
#[tokio::test]
async fn run_repair_and_prune_tell_a_replaced_head_from_a_rolled_back_one() -> Result<()> {
    const REPLACED: &str = "head differs from its recorded floor";
    const BEHIND: &str = "is behind its recorded floor";
    const UNCERTAIN: &str = "Cannot tell whether the head on record is gone or replaced";
    const UNNAMED: &str = "whether it is gone or replaced is unknown";
    for (remote, how, reason, shown) in [
        (false, Newest::Overwritten, REPLACED, "REPLACED: head"),
        (false, Newest::Missing, BEHIND, "ROLLED BACK"),
        (true, Newest::Overwritten, REPLACED, "REPLACED: head"),
        (true, Newest::Missing, BEHIND, "ROLLED BACK"),
        (true, Newest::Uncertain, UNCERTAIN, UNCERTAIN),
        (false, Newest::Unnamed, UNNAMED, "UNKNOWN: its newest head"),
    ] {
        let backup = Backup::new(&[remote, false])?;
        let original = backup.history_with_mixed_pack().await?;
        let admin = remote.then(|| backup.admin()).transpose()?;
        spoil(&backup, remote, how)?;
        let run = match backup.run_told().await {
            Ok(result) => format!("{:?}", result.destinations),
            Err(error) => format!("{error:#}"),
        };
        let repair = repair_told(&backup).await?;
        let check = Box::pin(verify::verify(&backup.cfg, "t", None)).await?;
        let head = format!("{:?}", check.heads.first().context("head")?.state);
        assert!(head.contains(shown), "{remote} {how:?}: {head}");
        let (result, _) = backup.prune(admin.as_deref(), 2).await;
        let prune = result.err().context("prune passed")?;
        for (who, told) in [
            ("run", run),
            ("repair", repair),
            ("prune", format!("{prune:#}")),
        ] {
            assert!(told.contains(reason), "{remote} {how:?}, {who}: {told}");
            for other in [REPLACED, BEHIND, UNCERTAIN, UNNAMED] {
                assert!(
                    other == reason || !told.contains(other),
                    "{remote} {how:?}, {who}: {told}"
                );
            }
        }
        assert!(pack_exists(&backup, remote, original)?);
    }
    Ok(())
}

/// What a listing gives before the later term: names go from high to low.
#[derive(Clone, Copy, Debug)]
enum Before {
    /// A directory that is none of a term.
    OddName,
    /// The directory of a term with something in it that is no file.
    OddHead,
    /// The directory of a term that cannot be opened.
    Closed,
}

/// A later term stops the whole prune, also when a name listed before it at
/// the same disk would stop that disk alone.
#[tokio::test]
async fn a_later_term_behind_an_unreadable_directory_stops_every_destination() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    for before in [Before::OddName, Before::OddHead, Before::Closed] {
        if matches!(before, Before::Closed) && rustix::process::geteuid().is_root() {
            continue;
        }
        let backup = Backup::new(&[false, false])?;
        backup.history_with_mixed_pack().await?;
        let heads = namespace_dir(backup.disk()?)?.join("heads");
        let odd = heads.join(match before {
            Before::OddName => "unreadable",
            Before::OddHead | Before::Closed => "0000000009-0000000000000000",
        });
        fs::create_dir(&odd)?;
        match before {
            Before::OddName => {}
            Before::OddHead => fs::create_dir(odd.join(format!("{:020}", 1)))?,
            Before::Closed => fs::set_permissions(&odd, fs::Permissions::from_mode(0o000))?,
        }
        later_head(&backup)?;
        let there = tree(target(&backup, 1)?)?;
        let (result, summary) = backup.prune(None, 2).await;
        let error = result.err().context("prune passed a later term")?;
        // The dispute itself is told, unless nothing below the closed
        // directory could be listed.
        let told = format!("{error:#}");
        assert!(
            error.is::<WriterBlocked>()
                || told.contains("Head outside the adopted line: heads/0000000002-")
                || matches!(before, Before::Closed),
            "{before:?}: {told}"
        );
        assert!(summary.is_none(), "{before:?} went on: {told}");
        assert_eq!(tree(target(&backup, 1)?)?, there, "{before:?}: {told}");
        assert!(select(&backup.cfg, "t", None, Some(1)).is_ok());
    }
    Ok(())
}
