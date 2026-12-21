use super::{
    STEP,
    admission::{RECOGNIZED, supported_reason},
    interrupt, seed,
};
use crate::{
    cli::{actions, actions::Action, commands, dispatch, exit, globals::GlobalArgs},
    db::sqlite::{self, SqliteCatalog, migrate::tests::refusal},
    engine::{catalog_pages::testing::FOUNDING_PHRASE, lock::reader_lock, recover, testing, wkey},
};
use anyhow::{Result, anyhow};
use std::{fs, path::Path};

pub(super) async fn command(dir: &Path, args: &str) -> Result<()> {
    let globals = GlobalArgs::new(dir, true);
    let matches = commands::new(dir.to_owned())
        .try_get_matches_from(std::iter::once("backup").chain(args.split_whitespace()))?;
    let action = dispatch::handler(&matches)?;
    match action {
        Action::Show => actions::show::handle(&globals),
        Action::Status { .. } => actions::status::handle(action, &globals),
        Action::Verify { .. } => actions::verify::handle(action, &globals).await,
        Action::View { .. } => actions::view::handle(action, &globals),
        Action::Restore { .. } => actions::restore::handle(action, &globals).await,
        Action::Export { .. } => actions::export::handle(action, &globals),
        Action::Edit { .. } => actions::edit::handle(action, &globals),
        Action::Prune { .. } => actions::prune::handle(action, &globals).await,
        Action::Run { .. } => actions::run::handle(action, globals).await,
        _ => Err(anyhow!("unexpected command {args}")),
    }
}

fn preservation_advice(err: &anyhow::Error, case: &str) -> String {
    assert_eq!(exit::status(err), 1, "{case}: {err:#}");
    assert!(sqlite::needs_rollback(err), "{case}: {err:#}");
    let message = format!("{err:#}");
    for part in [
        "needs rollback processing",
        "sidecars together",
        "rollback journal",
    ] {
        assert!(message.contains(part), "{case}: {message}");
    }
    assert!(!message.contains("separately"), "{case}: {message}");
    message
}

fn owner_advice(err: &anyhow::Error, case: &str) {
    let message = preservation_advice(err, case);
    for part in ["`backup run t`", "writable configuration"] {
        assert!(message.contains(part), "{case}: {message}");
    }
}

fn advised(err: &anyhow::Error, case: &str) {
    owner_advice(err, case);
    assert!(!format!("{err:#}").contains(RECOGNIZED), "{case}: {err:#}");
}

fn recognized(err: &anyhow::Error, case: &str) {
    owner_advice(err, case);
    let message = format!("{err:#}");
    assert!(message.contains(RECOGNIZED), "{case}: {message}");
    // The pair rolls back to the oldest format, which is supported but not applied.
    assert!(
        message.contains(&supported_reason(STEP.oldest)),
        "{case}: {message}"
    );
}

async fn discover_hot_peer(dir: &Path) -> Result<anyhow::Error> {
    let from = dir.to_str().ok_or_else(|| anyhow!("invalid test path"))?;
    let result = recover::Recovery::begin(dir, "other")?
        .recover(
            from,
            None,
            || Ok(zeroize::Zeroizing::new(FOUNDING_PHRASE.to_owned())),
            recover::CONFIRMED,
        )
        .await;
    assert!(!dir.join("other.db").try_exists()?);
    refusal(result)
}

#[tokio::test]
async fn hot_journal_discovery_only_suggests_runnable_names() -> Result<()> {
    let home = testing::temp_config()?;
    let dir = home.path();
    interrupt(dir, "delete", "spill").await?;
    advised(&discover_hot_peer(dir).await?, "recovery of a legal peer");
    for suffix in [".db", ".db-journal"] {
        fs::rename(
            dir.join(format!("t{suffix}")),
            dir.join(format!("old copy{suffix}")),
        )?;
    }
    let show = refusal(command(dir, "show").await)?;
    let peer = discover_hot_peer(dir).await?;
    for (case, err) in [("show", show), ("recovery peer", peer)] {
        let message = preservation_advice(&err, case);
        assert!(message.contains("old copy"), "{case}: {message}");
        assert!(!message.contains("backup run"), "{case}: {message}");
    }
    Ok(())
}

#[tokio::test]
async fn hot_journal_stops_readers_and_writers_without_changing_either_file() -> Result<()> {
    let home = testing::temp_config()?;
    let dir = home.path();
    interrupt(dir, "delete", "spill").await?;
    let path = dir.join("t.db");
    let journal = dir.join("t.db-journal");
    let original = fs::read(&path)?;
    let hot = fs::read(&journal)?;
    assert!(original.windows(8).any(|bytes| bytes == b":applied"));
    let unchanged = |case: &str| -> Result<()> {
        assert!(fs::read(&path)? == original, "{case}: catalog changed");
        assert!(fs::read(&journal)? == hot, "{case}: journal changed");
        Ok(())
    };
    let _formats = sqlite::migrate::test_formats(STEP);
    let held = reader_lock(&path, false)?;
    assert_eq!(exit::status(&refusal(command(dir, "run t").await)?), 75);
    let mut waiting = std::pin::pin!(command(dir, "run t --wait"));
    assert!(futures::poll!(waiting.as_mut()).is_pending());
    assert_eq!(
        exit::status(&refusal(super::CatalogLock::try_acquire_existing(
            dir, "t"
        ))?),
        75
    );
    drop(held);
    recognized(
        &refusal(tokio::time::timeout(super::LIMIT, waiting).await?)?,
        "--wait after reader released",
    );
    unchanged("reader contention")?;
    recognized(&refusal(command(dir, "run t").await)?, "with valid copy");
    unchanged("with valid copy")?;
    let copy = dir.join(format!("t.db.format-{}", STEP.oldest));
    fs::write(&copy, "conflict")?;
    recognized(&refusal(command(dir, "run t").await)?, "with invalid copy");
    unchanged("with invalid copy")?;
    assert_eq!(fs::read(&copy)?, b"conflict");
    fs::remove_file(copy)?;
    for args in [
        "status t",
        "verify t",
        "show",
        "restore t --into out",
        "export t history",
        "prune t --dry-run",
        "view t",
        "run t --dry-run",
        "edit t",
    ] {
        let err = refusal(command(dir, args).await)?;
        unchanged(args)?;
        advised(&err, args);
    }
    let recipient =
        crate::utils::recipient::recipient_string(&x25519_dalek::PublicKey::from([5; 32]));
    for args in [
        "run t",
        "verify t --repair",
        "prune t",
        "edit t -d /",
        &format!("edit t --add-recipient {recipient}"),
        &format!("edit t --rm-recipient {recipient}"),
    ] {
        let err = refusal(command(dir, args).await)?;
        unchanged(args)?;
        recognized(&err, args);
    }
    let private = refusal(sqlite::migrate::bring_forward_private(&path))?;
    assert!(sqlite::needs_rollback(&private), "{private:#}");
    assert!(!format!("{private:#}").contains(RECOGNIZED));
    let ask = || Err(anyhow!("unexpected phrase request"));
    advised(&refusal(wkey::unlock(dir, "t", ask))?, "unlock");
    advised(&refusal(wkey::preview_keys(dir, "t", ask))?, "preview");
    advised(&refusal(SqliteCatalog::open(&path))?, "pool probe");
    advised(&refusal(sqlite::get_public_key(&path))?, "get_public_key");
    advised(
        &refusal(sqlite::recovery_public_key(&path))?,
        "recovery peer",
    );
    let _unwritable = testing::Unwritable::new(dir)?;
    advised(&refusal(SqliteCatalog::open_to_read(&path))?, "unwritable");
    advised(
        &refusal(sqlite::recovery_public_key(&path))?,
        "unwritable peer",
    );
    unchanged("key and unwritable reads")
}

#[tokio::test]
async fn busy_and_unsupported_are_not_rollback_refusals() -> Result<()> {
    let home = testing::temp_config()?;
    let dir = home.path();
    seed(dir, "delete")?;
    let gate = reader_lock(&dir.join("t.db"), true)?;
    let busy = refusal(command(dir, "status t").await)?;
    assert_eq!(exit::status(&busy), 75);
    assert!(!format!("{busy:#}").contains("rollback processing"));
    drop(gate);
    let err = refusal(command(dir, "status t").await)?;
    assert!(err.is::<sqlite::UnsupportedFormat>(), "{err:#}");
    assert!(!format!("{err:#}").contains("rollback processing"));
    Ok(())
}
