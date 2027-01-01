//! Prune and the removal of a recipient without a usable writer file, and a
//! prune that needs the words after a change of the writer term.

use super::*;
use crate::{engine::prune, utils::format::escaped_path};
use std::os::unix::fs::PermissionsExt as _;

/// Prune `cfg` to its last version, with `ask` for the words.
pub(super) async fn prune_with(
    cfg: &Path,
    ask: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<()> {
    prune_last(cfg, 1, ask).await
}

async fn prune_last(
    cfg: &Path,
    last: u64,
    ask: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<()> {
    // What the summary tells of each destination is part of a refusal.
    let mut told = String::new();
    let done = Box::pin(prune::run(
        &prune::Request {
            config: cfg,
            name: "t",
            admin: None,
            policy: &prune::Retention {
                last,
                ..prune::Retention::default()
            },
            limits: prune::RepackLimits::default(),
            deep: false,
            allow_large: None,
        },
        Arc::new(CatalogLock::try_acquire(cfg, "t")?),
        ask,
        |event| {
            if let prune::Event::Summary(summary) = event {
                told = format!("{summary:?}");
            }
            Ok(())
        },
    ))
    .await;
    done.context(told)
}

pub(super) fn nobody() -> Result<Zeroizing<String>> {
    bail!("no terminal")
}

/// The refusal without a terminal names the file, says that nothing is lost
/// and how to get it back.
fn told_missing(result: Result<()>, path: &Path) -> Result<()> {
    let told = format!("{:#}", result.err().context("went on without a writer")?);
    for part in [
        &escaped_path(path),
        "is missing",
        "Nothing is lost",
        "backup run t",
        "no terminal",
    ] {
        ensure!(told.contains(part), "{part:?} is not in: {told}");
    }
    ensure!(!path.exists(), "a refused command made a writer file");
    Ok(())
}

/// A file that is there with another mode, or with other content, is not a
/// missing one: nobody is asked for words, and the file stays.
fn told_apart(result: Result<()>, told: &str) -> Result<()> {
    let error = format!("{:#}", result.err().context("used a refused writer")?);
    ensure!(
        error.contains(told) && !error.contains("is missing") && !error.contains("no terminal"),
        "{error}"
    );
    Ok(())
}

#[tokio::test]
async fn prune_restores_a_missing_writer_from_the_words() -> Result<()> {
    let fx = Fixture::new().await?;
    fs::write(fx.src.join("a.txt"), b"the second version")?;
    fx.run().await?;
    let path = fx.catalog()?.format1_key_path();
    let kept = fs::read(&path)?;

    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    told_apart(prune_with(&fx.cfg, nobody).await, "has mode 0644")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    fs::write(&path, b"not a writer")?;
    told_apart(prune_with(&fx.cfg, nobody).await, "is damaged")?;
    assert_eq!(fs::read(&path)?, b"not a writer");

    fs::remove_file(&path)?;
    told_missing(prune_with(&fx.cfg, nobody).await, &path)?;
    assert_eq!(fx.catalog()?.latest_version()?, Some(2));
    let words = Zeroizing::new(fx.phrase.clone());
    prune_with(&fx.cfg, || Ok(words)).await?;
    assert!(fs::read(&path)? == kept, "another writer was restored");
    let left: i64 = fx
        .raw()?
        .query_one("SELECT count(*) FROM Versions", [], |r| r.get(0))?;
    assert_eq!(left, 1);
    Ok(())
}

#[tokio::test]
async fn a_removal_restores_a_missing_writer_and_asks_once() -> Result<()> {
    let fx = Fixture::new().await?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    let path = fx.catalog()?.format1_key_path();
    let removal = |ask: AskPhrase| remove((&fx.cfg, "t"), &added.string, ask).map(drop);

    fs::set_permissions(&path, fs::Permissions::from_mode(0o640))?;
    told_apart(removal(Box::new(nobody)), "has mode 0640")?;
    fs::remove_file(&path)?;
    told_missing(removal(Box::new(nobody)), &path)?;
    assert_eq!(fx.state(PHRASE_B)?, Some(RecipientState::Active));
    // The founding words restore the file and authorize the new term.
    removal(given(&fx.phrase))?;
    assert!(path.exists());
    assert_ne!(fx.state(PHRASE_B)?, Some(RecipientState::Active));
    fx.run().await
}

/// The removal of a co-owner stopped before the writer of its new term was
/// saved, and the file is lost as well: repeating it cannot help, and every
/// command that needs the file names what does.
#[tokio::test]
async fn a_lost_writer_in_a_stopped_removal_names_the_recovery_of_the_founder() -> Result<()> {
    let fx = Fixture::new().await?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    fx.run().await?;
    fx.raw()?.execute(
        "UPDATE Format1State SET changing_recipient=?1,changing_certificate=?2 WHERE one=1",
        params![fx.recipient_id(PHRASE_B)?, [7_u8; 32]],
    )?;
    let path = fx.catalog()?.format1_key_path();
    fs::remove_file(&path)?;
    let words = || Ok(Zeroizing::new(fx.phrase.clone()));
    let removed = remove((&fx.cfg, "t"), &added.string, given(&fx.phrase)).map(drop);
    let pruned = prune_with(&fx.cfg, words).await;
    let lock = CatalogLock::try_acquire(&fx.cfg, "t")?;
    let restored = wkey::restore_missing_writer(&fx.catalog()?, &lock, "t", words);
    drop(lock);
    for result in [removed, pruned, restored] {
        let told = format!("{:#}", result.err().context("went on without a writer")?);
        for part in ["backup recover", "founding words", "new, empty directory"] {
            assert!(told.contains(part), "{part:?} is not in: {told}");
        }
        assert!(!told.contains("Repeat the removal"), "{told}");
        assert!(!path.exists());
    }

    let cfg = fx.tmp.path().join("recovered");
    crate::engine::create::make_config_dir(&cfg)?;
    Box::pin(Recovery::begin(&cfg, "t")?.recover(
        &fx.dest(0)?.to_string_lossy(),
        None,
        words,
        crate::engine::recover::CONFIRMED,
    ))
    .await?;
    run_in(&cfg).await
}

/// After a co-owner was removed the older of the two retained publications
/// is of the earlier term: prune needs the words, and says until when.
#[tokio::test]
async fn an_unattended_prune_waits_for_two_publications_of_a_new_term() -> Result<()> {
    for at_a_terminal in [true, false] {
        let fx = Fixture::new().await?;
        let added = fx.add(PHRASE_B, &fx.phrase)?;
        fx.run().await?;
        remove((&fx.cfg, "t"), &added.string, given(&fx.phrase))?;
        // A policy that removes nothing: no publication of the prune's own.
        let refused = prune_last(&fx.cfg, 10, nobody)
            .await
            .err()
            .context("pruned without the words")?;
        assert!(
            format!("{refused:#}").contains("run the backup twice, or prune once at a terminal"),
            "{refused:#}"
        );
        if at_a_terminal {
            let words = Zeroizing::new(fx.phrase.clone());
            prune_last(&fx.cfg, 10, || Ok(words)).await?;
        } else {
            for text in ["one more version", "and another"] {
                fs::write(fx.src.join("a.txt"), text)?;
                fx.run().await?;
            }
        }
        prune_last(&fx.cfg, 10, nobody).await?;
    }
    Ok(())
}

/// The images are checked before anything is installed: a published catalog
/// whose session lacks the wrap of an active recipient is refused.
#[tokio::test]
async fn a_recovery_checks_the_live_wraps_before_installing() -> Result<()> {
    let fx = Fixture::new().await?;
    fx.add(PHRASE_B, &fx.phrase)?;
    fx.run().await?;
    let recover = |name: &str| {
        let cfg = fx.tmp.path().join(name);
        let from = fx.dest(0).map(|at| at.to_string_lossy().into_owned());
        let words = Zeroizing::new(fx.phrase.clone());
        async move {
            crate::engine::create::make_config_dir(&cfg)?;
            let done = Box::pin(Recovery::begin(&cfg, "t")?.recover(
                &from?,
                None,
                || Ok(words),
                crate::engine::recover::CONFIRMED,
            ))
            .await;
            anyhow::Ok((cfg, done))
        }
    };
    let (cfg, refused) = crate::engine::format1::WRITTEN_AS
        .scope(
            (
                "content",
                "DELETE FROM SessionWraps WHERE recipient_id != 0",
            ),
            recover("without-wraps"),
        )
        .await?;
    let refused = refused.err().context("installed without a live wrap")?;
    assert!(
        format!("{refused:#}").contains("active recipient missing wrap"),
        "{refused:#}"
    );
    assert!(!cfg.join("t.db").exists() && !wkey::writer_path(&cfg, "t").exists());
    recover("with-wraps").await?.1?;
    Ok(())
}
