use super::{WRITER, interrupt, interrupt_test, seed};
use crate::{
    cli::{actions, actions::Action, commands, dispatch, exit, globals::GlobalArgs},
    db::sqlite::{self, SqliteCatalog, admission::tests::refusal},
    engine::{lock::reader_lock, recover, testing},
};
use anyhow::{Result, anyhow};
use std::{fs, path::Path};

/// The founding words a refused recovery is given: never read.
const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon abandon abandon abandon art";

/// A valid recipient string for the edits that are refused before using it.
fn recipient() -> Result<String> {
    use crate::format1::{text::SecretText, tree::Root, words::Words};
    Ok(
        Root::from_words(Words::parse(SecretText::new(WORDS.to_owned()))?)?
            .recipient_key()?
            .to_recipient_text()?,
    )
}

pub(super) async fn command(dir: &Path, args: &str) -> Result<()> {
    let globals = GlobalArgs::new(dir, true);
    let matches = commands::new(dir.to_owned())
        .try_get_matches_from(std::iter::once("backup").chain(args.split_whitespace()))?;
    let action = dispatch::handler(&matches)?;
    match action {
        Action::New { .. } => actions::new::handle(action, &globals),
        Action::Show { name } => actions::show::handle(&globals, name.as_deref()),
        Action::Status { .. } => actions::status::handle(action, &globals),
        Action::Verify { .. } => actions::verify::handle(action, &globals).await,
        Action::View { .. } => actions::view::handle(action, &globals).await,
        Action::Restore { .. } => Box::pin(actions::restore::handle(action, &globals)).await,
        Action::Recover { .. } => actions::recover::handle(action, &globals).await,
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

fn unsupported_format(err: &anyhow::Error, case: &str) {
    let message = format!("{err:#}");
    assert_eq!(exit::status(err), 1, "{case}: {message}");
    assert_eq!(
        message, "Catalog format 31 is not supported by this release of backup.",
        "{case}"
    );
}

#[tokio::test]
async fn commands_refuse_unsupported_catalogs_without_changes() -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let recipient = recipient()?;
    let original = testing::temp_config()?;
    seed(original.path(), "delete")?;
    let original_path = original.path().join("t.db");
    let writer = rusqlite::Connection::open(&original_path)?;
    writer.pragma_update(None, "user_version", 97)?;
    let delete = fs::read(&original_path)?;
    writer.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
         CREATE TABLE pending (value INTEGER);",
    )?;
    let wal_main = fs::read(&original_path)?;
    let wal = fs::read(original.path().join("t.db-wal"))?;
    assert!(wal.len() > 32, "Fixture WAL has no frames");
    let unsupported = "Catalog format 97 is not supported by this release of backup.";
    for (case, main, with_wal, message) in [
        ("clean WAL", wal_main.as_slice(), false, unsupported),
        ("clean DELETE", &delete, false, unsupported),
        ("WAL with frames", &wal_main, true, "cannot be told"),
        ("DELETE with leftover WAL", &delete, true, unsupported),
        (
            "empty main with WAL",
            &[],
            true,
            "empty beside a non-empty write-ahead log",
        ),
    ] {
        let home = testing::temp_config()?;
        let dir = home.path();
        fs::write(dir.join("t.db"), main)?;
        if with_wal {
            fs::write(dir.join("t.db-wal"), &wal)?;
        }
        if case == "DELETE with leftover WAL" {
            fs::write(dir.join("t.db-journal"), [])?;
        }
        let image = || -> Result<_> {
            let mut metadata = std::collections::BTreeMap::new();
            let mut record = |path: &Path| -> Result<()> {
                let stat = fs::symlink_metadata(path)?;
                metadata.insert(
                    path.strip_prefix(dir)?.to_owned(),
                    (
                        stat.mode(),
                        stat.mtime(),
                        stat.mtime_nsec(),
                        stat.ctime(),
                        stat.ctime_nsec(),
                    ),
                );
                Ok(())
            };
            record(dir)?;
            for entry in fs::read_dir(dir)? {
                record(&entry?.path())?;
            }
            Ok((testing::tree(dir)?, metadata))
        };
        let before = image()?;
        let listed = Box::pin(command(dir, "show")).await;
        assert_eq!(listed.is_ok(), message == unsupported, "{case}, show");
        assert_eq!(image()?, before, "{case}, show");
        for args in [
            "run t",
            "prune t --yes",
            "verify t --repair",
            "edit t -d /",
            &format!("edit t --add-recipient {recipient}"),
            &format!("edit t --rm-recipient {recipient}"),
            "status t",
            "show t",
            "export t history",
            "view t",
            "verify t",
            "restore t --into out",
            "run t --dry-run",
            "prune t --dry-run",
            "edit t",
            "new t",
            "recover t --from /unused",
        ] {
            let err = refusal(Box::pin(command(dir, args)).await)?;
            assert_eq!(exit::status(&err), 1, "{case}, {args}");
            let occupied = args.starts_with("new ") || args.starts_with("recover ");
            assert_eq!(
                err.is::<sqlite::UnsupportedFormat>(),
                !occupied && message == unsupported,
                "{case}, {args}: {err:#}"
            );
            let message = if occupied { "already exists" } else { message };
            assert!(
                format!("{err:#}").contains(message),
                "{case}, {args}: {err:#}"
            );
            assert_eq!(image()?, before, "{case}, {args}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn hot_writer_fails_closed_when_the_reader_lock_cannot_be_opened() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let home = testing::temp_config()?;
    let dir = home.path();
    interrupt(dir, "delete", "spill").await?;
    let path = dir.join("t.db");
    let journal = dir.join("t.db-journal");
    let gate = dir.join("t.read");
    fs::create_dir(&gate)?;
    let image = |path: &Path| -> Result<_> {
        Ok((fs::metadata(path)?.permissions().mode(), fs::read(path)?))
    };
    let before = (image(&path)?, image(&journal)?);
    let lock = super::CatalogLock::try_acquire_existing(dir, "t")?;
    let error = refusal(super::admit_writer(&path, &lock))?;
    assert!(format!("{error:#}").contains("t.read"), "{error:#}");
    assert_eq!((image(&path)?, image(&journal)?), before);
    assert!(gate.is_dir());
    Ok(())
}

async fn discover_hot_peer(dir: &Path) -> Result<anyhow::Error> {
    let from = dir.to_str().ok_or_else(|| anyhow!("invalid test path"))?;
    let result = recover::Recovery::begin(dir, "other")?
        .recover(
            from,
            None,
            || Ok(zeroize::Zeroizing::new(WORDS.to_owned())),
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
    owner_advice(&discover_hot_peer(dir).await?, "recovery of a legal peer");
    for suffix in [".db", ".db-journal"] {
        fs::rename(
            dir.join(format!("t{suffix}")),
            dir.join(format!("old copy{suffix}")),
        )?;
    }
    let show = refusal(crate::engine::show::list(dir))?;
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
    interrupt_test(WRITER, dir, "delete", "spill", Some("below")).await?;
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
    let held = reader_lock(&path, false)?;
    assert_eq!(
        exit::status(&refusal(Box::pin(command(dir, "run t")).await)?),
        75
    );
    let mut waiting = std::pin::pin!(command(dir, "run t --wait"));
    assert!(futures::poll!(waiting.as_mut()).is_pending());
    assert_eq!(
        exit::status(&refusal(super::CatalogLock::try_acquire_existing(
            dir, "t"
        ))?),
        75
    );
    drop(held);
    unsupported_format(
        &refusal(tokio::time::timeout(super::LIMIT, waiting).await?)?,
        "--wait after reader released",
    );
    unchanged("reader contention")?;
    let decoy = dir.join("independent.db");
    sqlite::create_metadata_schema(&decoy)?;
    unsupported_format(
        &refusal(Box::pin(command(dir, "run t")).await)?,
        "with another catalog",
    );
    unchanged("with another catalog")?;
    for args in [
        "status t",
        "verify t",
        "show t",
        "restore t --into out",
        "export t history",
        "prune t --dry-run",
        "view t",
        "run t --dry-run",
        "edit t",
    ] {
        let err = refusal(Box::pin(command(dir, args)).await)?;
        unchanged(args)?;
        owner_advice(&err, args);
    }
    let recipient = recipient()?;
    for args in [
        "run t",
        "verify t --repair",
        "prune t --yes",
        "edit t -d /",
        &format!("edit t --add-recipient {recipient}"),
        &format!("edit t --rm-recipient {recipient}"),
    ] {
        let err = refusal(Box::pin(command(dir, args)).await)?;
        unchanged(args)?;
        unsupported_format(&err, args);
    }
    let private = refusal(SqliteCatalog::open_private_writable(&path))?;
    assert!(sqlite::needs_rollback(&private), "{private:#}");
    owner_advice(&refusal(SqliteCatalog::open(&path))?, "pool probe");
    owner_advice(&refusal(sqlite::get_backup_id(&path))?, "get_backup_id");
    owner_advice(
        &refusal(sqlite::recovery_backup_id(&path))?,
        "recovery peer",
    );
    let _unwritable = testing::Unwritable::new(dir)?;
    owner_advice(&refusal(SqliteCatalog::open_to_read(&path))?, "unwritable");
    owner_advice(
        &refusal(sqlite::recovery_backup_id(&path))?,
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
    let busy = refusal(Box::pin(command(dir, "status t")).await)?;
    assert_eq!(exit::status(&busy), 75);
    assert!(!format!("{busy:#}").contains("rollback processing"));
    drop(gate);
    rusqlite::Connection::open(dir.join("t.db"))?.pragma_update(None, "user_version", 31)?;
    let err = refusal(Box::pin(command(dir, "status t")).await)?;
    assert!(err.is::<sqlite::UnsupportedFormat>(), "{err:#}");
    assert!(!format!("{err:#}").contains("rollback processing"));
    Ok(())
}

#[tokio::test]
async fn waiting_writer_retries_the_reader_gate_and_completes_rollback() -> Result<()> {
    let home = testing::temp_config()?;
    let dir = home.path();
    interrupt(dir, "delete", "spill").await?;
    let path = dir.join("t.db");
    let lock = super::CatalogLock::try_acquire_existing(dir, "t")?;
    let held = reader_lock(&path, false)?;
    let globals = GlobalArgs::new(dir, true);
    let mut pending = std::pin::pin!(actions::admit_backup_writer(&globals, "t", true, &lock));
    assert!(futures::poll!(pending.as_mut()).is_pending());
    assert!(path.with_file_name("t.db-journal").exists());
    drop(held);
    tokio::time::timeout(super::LIMIT, pending).await??;
    assert!(!path.with_file_name("t.db-journal").exists());
    assert_eq!(lock.read_catalog()?.format()?, super::CATALOG_FORMAT);
    Ok(())
}
