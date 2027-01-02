pub mod accept_loss;
pub mod edit;
pub mod export;
pub mod give_up_head;
pub mod new;
mod output;
pub(crate) mod progress;
pub mod prune;
pub mod recipient;
pub mod recover;
pub mod restore;
pub mod run;
pub mod show;
pub mod status;
mod terminal;
pub mod unseal;
pub mod verify;
pub mod view;

use crate::{cli::globals::GlobalArgs, engine::lock::CatalogLock, storage::retention::Retention};
use anyhow::Result;
use std::{ffi::OsString, io::Write, path::PathBuf};

fn print_catalog_codes<'a>(
    out: &mut output::Output,
    destinations: impl Iterator<Item = (&'a str, &'a str)>,
) {
    let mut by_code = std::collections::BTreeMap::<_, Vec<_>>::new();
    for (label, code) in destinations {
        by_code
            .entry(code)
            .or_default()
            .push(crate::utils::format::escaped_text(label));
    }
    for (code, labels) in by_code {
        out.line(format_args!("Catalog code {code} ({})", labels.join(", ")));
    }
}

fn warn_missing_catalog_code(label: &str) {
    let label = crate::utils::format::escaped_text(label);
    let _ = writeln!(
        std::io::stderr(),
        "Warning: {label}: no confirmed catalog code. Keep the last code you recorded and run the backup again."
    );
}

/// Take the lock of backup `name` for a command that writes to it.
///
/// Called before the command does anything else, so one that finds another
/// command at work on the backup fails without having asked for anything or
/// changed anything. With `wait` it waits instead, and says so once on standard
/// error (unless `-q`), where the line is seen whether or not output is a terminal.
///
/// # Errors
/// Returns an error if the backup does not exist or the lock cannot be taken;
/// [`CatalogBusy`](crate::engine::lock::CatalogBusy) if it is held and `wait` is
/// not set.
pub(crate) async fn lock_backup(
    globals: &GlobalArgs,
    name: &str,
    wait: bool,
) -> Result<CatalogLock> {
    crate::engine::ownership::writer(&globals.home, name)?;
    crate::db::sqlite::admission::refuse_unsupported_if_known(
        &globals.home.join(format!("{name}.db")),
    )?;
    let lock = CatalogLock::acquire(&globals.home, name, wait, |busy| {
        if !globals.quiet {
            let holder = busy
                .holder()
                .map_or_else(String::new, |holder| format!(" (process {holder})"));
            // A notice: the wait goes on whether or not it can be written.
            let _ = writeln!(
                std::io::stderr(),
                "Waiting for another backup command to finish with \"{name}\"{holder}..."
            );
        }
    })
    .await?;
    lock.outage_warning
        .get_or_init(|| outage_warning(globals.quiet));
    Ok(lock)
}

pub(crate) async fn admit_backup_writer(
    globals: &GlobalArgs,
    name: &str,
    wait: bool,
    lock: &CatalogLock,
) -> Result<()> {
    use crate::{
        db::sqlite::admission,
        engine::lock::{CatalogBusy, WAIT_INTERVAL},
    };
    let path = globals.home.join(format!("{name}.db"));
    let mut told = false;
    loop {
        match admission::admit_writer(&path, lock) {
            Err(err) if wait && err.is::<CatalogBusy>() => {
                if !told && !globals.quiet {
                    let _ = writeln!(
                        std::io::stderr(),
                        "Waiting for readers of \"{name}\" before opening the catalog to write..."
                    );
                    told = true;
                }
                tokio::time::sleep(WAIT_INTERVAL).await;
            }
            result => return result,
        }
    }
}

#[derive(Debug)]
pub enum Action {
    GiveUpHead {
        s3_admin_config: Option<PathBuf>,
        name: String,
        destination: String,
        key: crate::format1::object_name::HeadName,
    },
    AcceptLoss {
        name: String,
        left_out: Vec<String>,
    },
    New {
        name: String,
        directory: Option<Vec<PathBuf>>,
        file: Option<Vec<PathBuf>>,
        destination: Vec<String>,
        retention: Vec<(String, Retention)>,
        config: PathBuf,
    },
    Show {
        name: Option<String>,
    },
    Status {
        name: String,
        losses: bool,
        s3_limits: Vec<(i64, u64)>,
        /// Print one JSON object instead of text.
        json: bool,
        /// A latest version older than this is not ok.
        max_age: Option<std::time::Duration>,
        max_read_age: Option<std::time::Duration>,
        /// A destination may lag the latest version while the newest version
        /// it seals is no older than this.
        allow_behind: Option<std::time::Duration>,
    },
    Prune {
        name: String,
        yes: bool,
        abandon: Option<[i64; 2]>,
        json: bool,
        policy: crate::engine::prune::Retention,
        min_dead_percent: u8,
        max_repack: u64,
        s3_admin_config: Option<PathBuf>,
        deep: bool,
        allow_large: Option<u64>,
        wait: bool,
        dry_run: bool,
    },
    Run {
        name: String,
        strict: bool,
        s3_limits: Vec<(i64, u64)>,
        json: bool,
        gitignore: bool,
        no_ignore: bool,
        exclude_caches: bool,
        dry_run: bool,
        metadata_only: bool,
        /// Read every file, also one that is as the last scan saw it.
        rehash: bool,
        label: Option<String>,
        /// Do not compare the inode number with the stat cache.
        ignore_inode: bool,
        /// Do not compare the change time with the stat cache.
        ignore_ctime: bool,
        /// Mount points whose volumes are gone for good.
        accept_unmounted: Vec<PathBuf>,
        carry_unmounted: bool,
        /// A disk destination that is not there is absent, not failed.
        allow_absent: bool,
        /// Where a pack that is too long for memory is kept while it is
        /// stored: the configuration directory when there is none.
        temp_dir: Option<PathBuf>,
        /// Wait for another command that is changing the backup instead of failing.
        wait: bool,
    },
    View {
        from: Option<crate::engine::recover::ReadFrom>,
        temp_dir: Option<PathBuf>,
        name: String,
        depth: usize,
        version: crate::db::sqlite::history::VersionRequest,
        target: Option<OsString>,
        /// The path of `target` as its bytes alone.
        literal: bool,
    },
    Edit {
        name: String,
        add_directories: Vec<PathBuf>,
        add_files: Vec<PathBuf>,
        add_destinations: Vec<String>,
        remove_directories: Vec<PathBuf>,
        remove_files: Vec<PathBuf>,
        remove_destinations: Vec<String>,
        remove_destination_ids: Vec<i64>,
        size_limits: Vec<(i64, Option<u64>)>,
        version_edits: Vec<crate::db::sqlite::history::VersionEdit>,
        /// The retention to set (`Some`) or clear (`None`) at S3 destinations.
        retention: Vec<(String, Option<Retention>)>,
        /// A recipient to add, by its recipient string.
        add_recipient: Option<String>,
        /// A recipient to remove, by its recipient string.
        remove_recipient: Option<String>,
    },
    Export {
        name: String,
        file: PathBuf,
        version: Option<i64>,
        /// Write the export without sealing it.
        plain: bool,
        /// Seal to the key in this file, made when it is missing.
        key_file: Option<PathBuf>,
        /// Where the export is made: the configuration directory when there
        /// is none.
        temp_dir: Option<PathBuf>,
    },
    Restore {
        from: Option<crate::engine::recover::ReadFrom>,
        temp_dir: Option<PathBuf>,
        name: String,
        target: Option<OsString>,
        /// The path of `target` as its bytes alone.
        literal: bool,
        version: crate::db::sqlite::history::VersionRequest,
        into: Option<PathBuf>,
        overwrite: bool,
        /// Restore onto a volume that gives entries more access than asked.
        wider_modes: bool,
    },
    Recover {
        name: String,
        /// The destination to recover from.
        from: String,
        selection: crate::engine::recover::Selection,
        /// The backup reference a recipient is given with their phrase.
        reference: Option<String>,
    },
    Recipient {
        /// Make a new phrase instead of asking for one.
        new: bool,
    },
    Unseal {
        /// The sealed export to read.
        sealed: PathBuf,
        file: PathBuf,
        /// Read the view key from this file instead of asking for it.
        key_file: Option<PathBuf>,
    },
    Verify {
        name: String,
        json: bool,
        repair: bool,
        /// Where a repair keeps a pack that is too long for memory while it is
        /// stored: the configuration directory when there is none.
        temp_dir: Option<PathBuf>,
        depth: crate::engine::verify::Depth,
        /// Wait for another command that is changing the backup instead of failing.
        wait: bool,
        /// Report what the keys of each S3 destination may do there instead.
        protection: bool,
    },
}

use crate::utils::format::{JsonPaths, json_paths};

fn write_json(document: &impl serde::Serialize, result: &anyhow::Result<()>) -> anyhow::Result<()> {
    use std::io::Write as _;
    let mut output = std::io::stdout().lock();
    let written = serde_json::to_writer(&mut output, document)
        .map_err(anyhow::Error::from)
        .and_then(|()| {
            writeln!(output)?;
            Ok(output.flush()?)
        });
    // Keep the exit status of the command itself if it already failed.
    if result.is_ok() {
        written?;
    }
    Ok(())
}

fn outage_warning(quiet: bool) -> Option<crate::storage::s3::OutageWarning> {
    (!quiet).then_some(|label| {
        let _ = progress::stderr_message(format_args!(
            "Warning: {label}: connection lost; the command keeps trying for up to 3 minutes"
        ));
    })
}

#[cfg(test)]
#[test]
fn quiet_commands_do_not_install_an_outage_warning() {
    assert!(outage_warning(true).is_none());
    assert!(outage_warning(false).is_some());
}

fn ask_for_mnemonic(name: &str) -> Result<zeroize::Zeroizing<String>> {
    // A test must not wait at the terminal of the person who started it.
    #[cfg(test)]
    let answer = Err(std::io::Error::other(format!("no terminal for {name}")));
    #[cfg(not(test))]
    let answer = rpassword::prompt_password(format!(
        "Enter the 24 recovery words for \"{name}\" to unlock: "
    ));
    answer.map(zeroize::Zeroizing::new).map_err(|err| {
        unanswered(&err, || {
            anyhow::anyhow!("Cannot ask for the 24 recovery words ({err}); use a terminal.")
        })
    })
}

/// Why a secret was not typed: Ctrl-C at the prompt is not a missing terminal.
fn unanswered(err: &std::io::Error, no_terminal: impl FnOnce() -> anyhow::Error) -> anyhow::Error {
    if err.kind() == std::io::ErrorKind::Interrupted {
        anyhow::anyhow!("Interrupted")
    } else {
        no_terminal()
    }
}

/// Tell what the selected version records, even when progress is quiet.
pub(super) fn warn_torn_selection(
    version: i64,
    paths: &crate::engine::verify::Sample<std::path::PathBuf>,
    stderr: &mut impl std::io::Write,
) -> std::io::Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    writeln!(
        stderr,
        "Warning: {} selected file(s) in version {version} changed while being read. Their saved bytes may mix different states.",
        paths.len()
    )?;
    for path in paths {
        writeln!(stderr, "  {}", crate::utils::format::escaped_path(path))?;
    }
    if paths.more() != 0 {
        writeln!(stderr, "  and {} more", paths.more())?;
    }
    Ok(())
}
