//! Whole restores from a destination where a head is not what the writer made:
//! with a broken signature, made by a reader, or of a term that has ended.

use super::{removed_then_recovered::add_reader, *};
use crate::{
    engine::{
        recover::{ReadFrom, Selection},
        restore::{restore_from_publication, select_in},
        view::Reading,
    },
    format1::{
        head::{Authority, HEAD_LEN, Operation, SignatureWarning, forged, inspect},
        sign::SIGNATURE_LEN,
        tree::Generation,
    },
};

struct Restored {
    generation: u64,
    warning: Option<SignatureWarning>,
    told: Vec<String>,
    /// Whether it has the file that only the newest publication has.
    new: bool,
}

/// Whether the restore told of the generation it did not take.
fn lists(restored: &Restored, generation: u64) -> bool {
    let told =
        format!("lists catalog generation {generation}, which is damaged or not of this backup");
    restored.told.iter().any(|line| line.contains(&told))
}

/// Restore everything with `phrase` from the first disk alone and compare it.
async fn restore_as(fx: &Fixture, phrase: &str, reference: Option<&str>) -> Result<Restored> {
    let work = tempfile::tempdir_in(fx.tmp.path())?;
    let (scratch, into) = (work.path().join("scratch"), work.path().join("into"));
    fs::create_dir(&scratch)?;
    let absent = fx.tmp.path().join("absent");
    let from = ReadFrom {
        destination: fx.dest(0)?.to_str().context("disk")?.to_owned(),
        selection: Selection::default(),
        reference: reference.map(str::to_owned),
    };
    let words = Zeroizing::new(phrase.to_string());
    let mut told = Vec::new();
    let backup = Box::pin(from.read(
        &absent,
        Some(&scratch),
        None,
        || Ok(words),
        async |_| Ok(true),
        |warning| told.push(warning),
    ))
    .await?;
    let result = async {
        let selection = select_in(
            backup.catalog.clone(),
            &absent,
            "t",
            None,
            None,
            Reading::default(),
        )?
        .context("no version")?;
        let options = RestoreOptions {
            temp_dir: None,
            into: into.clone(),
            overwrite: false,
            wider_modes: false,
        };
        Box::pin(restore_from_publication(&backup, selection, &options, None)).await
    }
    .await;
    let mut restored = Restored {
        generation: backup.generation,
        warning: backup.signature_warning,
        told,
        new: false,
    };
    backup.finish(result.map(drop))?;
    restored.new = into
        .join(fx.src.strip_prefix("/")?)
        .join("new.txt")
        .exists();
    for name in ["a.txt", "dir/b.bin"] {
        let source = fx.src.join(name);
        let copy = into.join(source.strip_prefix("/")?);
        assert!(fs::read(&source)? == fs::read(copy)?, "{name} differs");
    }
    assert!(!absent.exists());
    Ok(restored)
}

/// Each half of the signature is needed. The founding words still restore, as
/// the tag proves the head, and say so; a reader has no such proof, and gets
/// the publication before it with a warning, or nothing.
#[tokio::test]
async fn either_broken_half_of_a_signature_warns_the_founder_and_stops_a_reader() -> Result<()> {
    let fx = Fixture::with_disks(1).await?;
    let reference = fx.catalog()?.backup_id()?.to_reference_text()?;
    add_reader(&fx, PHRASE_B)?;
    fx.run().await?;
    let before = fx.newest_head(0)?;
    fs::write(fx.src.join("new.txt"), b"makes another publication")?;
    fx.run().await?;
    let head = fx.newest_head(0)?;
    assert!(head > before);
    let genuine = fs::read(&head)?;
    let mut generation = 0;
    for (phrase, reference) in [(fx.phrase.as_str(), None), (PHRASE_B, Some(&reference))] {
        let restored = restore_as(&fx, phrase, reference.map(String::as_str)).await?;
        assert_eq!(restored.warning, None);
        generation = restored.generation;
    }
    // The ML-DSA-65 half comes first, the Ed25519 half last.
    for at in [HEAD_LEN - SIGNATURE_LEN + 100, HEAD_LEN - 1] {
        let mut broken = genuine.clone();
        *broken.get_mut(at).context("no signature")? ^= 1;
        fs::write(&head, broken)?;
        let restored = restore_as(&fx, &fx.phrase, None).await?;
        assert_eq!(restored.warning, Some(SignatureWarning::Head), "{at}");
        assert_eq!((restored.generation, restored.new), (generation, true));
        let older = restore_as(&fx, PHRASE_B, Some(&reference)).await?;
        assert_eq!((older.generation, older.warning), (generation - 1, None));
        assert!(!older.new, "a file of the publication that was passed over");
        assert!(lists(&older, generation), "{:?}", older.told);
    }
    // With no publication before it, a reader gets nothing.
    for entry in fs::read_dir(head.parent().context("no directory")?)? {
        let path = entry?.path();
        if path != head {
            fs::remove_file(path)?;
        }
    }
    let refused = restore_as(&fx, PHRASE_B, Some(&reference)).await;
    let why = format!("{:#}", refused.err().context("a reader took the head")?);
    assert!(why.contains("No acceptable head"), "{why}");
    assert!(restore_as(&fx, &fx.phrase, None).await?.new);
    Ok(())
}

/// A reader holds every key that opens the backup and none that writes it. A
/// newer head made with a key of their own is no publication, whether it names
/// the writer's key or theirs: nobody restores from it.
#[tokio::test]
async fn nobody_restores_from_a_head_a_reader_made() -> Result<()> {
    for own_key in [false, true] {
        let fx = Fixture::with_disks(1).await?;
        let reference = fx.catalog()?.backup_id()?.to_reference_text()?;
        add_reader(&fx, PHRASE_B)?;
        add_reader(&fx, PHRASE_C)?;
        fx.run().await?;
        let genuine = restore_as(&fx, &fx.phrase, None).await?.generation;
        let head = fx.newest_head(0)?;
        let reader = FounderRoot::from_words(parse_phrase(PHRASE_B)?)?;
        let made = forged(&fs::read(&head)?, Generation::new(1000)?, &reader, own_key)?;
        fs::write(head.with_file_name(format!("{:020}", 1000)), made)?;
        for (phrase, reference) in [(fx.phrase.as_str(), None), (PHRASE_C, Some(&reference))] {
            let restored = restore_as(&fx, phrase, reference.map(String::as_str)).await?;
            assert_eq!((restored.generation, restored.warning), (genuine, None));
            assert!(lists(&restored, 1000), "{:?}", restored.told);
        }
    }
    Ok(())
}

/// A removed co-owner still has the key of the term that the removal ended.
/// A newer head of that term is no publication any more.
#[tokio::test]
async fn nobody_restores_from_a_head_of_an_ended_term() -> Result<()> {
    let fx = Fixture::with_disks(1).await?;
    let reference = fx.catalog()?.backup_id()?.to_reference_text()?;
    add_reader(&fx, PHRASE_B)?;
    let string = fx.add(PHRASE_C, &fx.phrase)?.string;
    fx.run().await?;
    let ended = fx.newest_head(0)?;
    let founder = FounderRoot::from_words(parse_phrase(&fx.phrase)?)?;
    let made = forged(&fs::read(&ended)?, Generation::new(1000)?, &founder, false)?;
    // It is a head that the writer of that term could have made.
    let at = ended.with_file_name(format!("{:020}", 1000));
    let inspected = {
        let namespace = ended.ancestors().nth(3).context("no namespace")?;
        let marker = Marker::parse(
            &fs::read(namespace.join("destination"))?,
            &fx.catalog()?.backup_id()?,
        )?;
        let name = at.strip_prefix(namespace)?.to_str().context("a name")?;
        inspect(
            &made,
            name,
            &marker,
            Authority::Founder(&founder),
            Operation::Strict,
        )
        .admission
        .map(|admission| admission.require_clean().is_ok())
    };
    assert!(matches!(inspected, Ok(true)));
    remove((&fx.cfg, "t"), &string, given(&fx.phrase))?;
    assert_ne!(fx.newest_head(0)?.parent(), ended.parent(), "a new term");
    let genuine = restore_as(&fx, &fx.phrase, None).await?.generation;
    fs::write(at, made)?;
    for (phrase, reference) in [(fx.phrase.as_str(), None), (PHRASE_B, Some(&reference))] {
        let restored = restore_as(&fx, phrase, reference.map(String::as_str)).await?;
        assert_eq!((restored.generation, restored.warning), (genuine, None));
    }
    Ok(())
}
