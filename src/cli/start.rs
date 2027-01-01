use crate::{
    cli::{actions::Action, commands, dispatch::handler, globals::GlobalArgs, telemetry},
    storage::DestinationKind,
    utils::format::escaped_path,
};
use anyhow::{Context, Result};
use std::{ffi::OsString, io::Write as _, os::unix::ffi::OsStrExt, path::PathBuf};

/// Default configuration directory: `~/.backup` (or `/tmp/.backup` if the home
/// directory cannot be determined).
///
/// This only *computes* the path — it does not create it. The directory is
/// created later by [`resolve_config_dir`], once the effective path is known
/// (the user may override it with `-c/--config`), so we never create `~/.backup`
/// when a different config dir was requested.
#[must_use]
pub fn default_config_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join(".backup")
}

/// Resolve the effective config directory and create it for commands that
/// expect it to exist.
///
/// `-c/--config` is a **global** flag (it works before or after the subcommand)
/// whose default is [`default_config_dir`]. Every command reads the config
/// directory from here via [`GlobalArgs::home`], so honoring the flag in one
/// place keeps `new`/`run`/`view`/`edit`/`verify` consistent.
fn resolve_config_dir(matches: &clap::ArgMatches) -> Result<PathBuf> {
    let config_dir = matches
        .get_one::<String>("config")
        .map_or_else(default_config_dir, PathBuf::from);

    if matches!(matches.subcommand_name(), Some("new" | "recover"))
        && config_dir
            .symlink_metadata()
            .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
    {
        crate::engine::create::make_config_dir(&config_dir).with_context(|| {
            format!(
                "failed to create config directory {}",
                escaped_path(&config_dir)
            )
        })?;
    }

    Ok(config_dir)
}

/// Start the CLI
/// # Errors
/// Returns an error if configuration, telemetry setup, or command dispatch fails.
pub fn start() -> Result<(Action, GlobalArgs)> {
    // The default is only used to populate clap's `--config` default value; the
    // *effective* directory (after `-c/--config`) is resolved from the matches.
    let args: Vec<OsString> = std::env::args_os().collect();
    let matches = match commands::new(default_config_dir()).try_get_matches_from(&args) {
        Ok(matches) => matches,
        Err(err) => match hidden(&err, &args) {
            Some(message) => {
                let _ = writeln!(std::io::stderr(), "{message}");
                std::process::exit(err.exit_code());
            }
            None => err.exit(),
        },
    };
    if let Some(message) = s3_in_a_path(&matches) {
        let _ = writeln!(std::io::stderr(), "{message}");
        std::process::exit(2);
    }
    if let Some(err) = commands::cmd_recover::conflict(&matches) {
        err.exit();
    }
    let quiet = matches.get_flag("quiet");

    let config_dir = resolve_config_dir(&matches)?;
    let global_args = GlobalArgs::new(&config_dir, quiet);

    let action = handler(&matches).map_err(|err| match err.downcast::<clap::Error>() {
        Ok(usage) => usage.exit(),
        Err(err) => err,
    })?;
    telemetry::init_for_output(matches!(
        action,
        Action::Restore { into: None, .. }
            | Action::Run { json: true, .. }
            | Action::Verify { json: true, .. }
    ))?;

    Ok((action, global_args))
}

/// What to print in place of clap's error when the command line has a value
/// that may name an S3 target: clap's error can quote it (an unknown argument,
/// a value it refused), and it may carry keys. `None` when clap's error is
/// printed as it is: help, the version, or a command line without such a
/// value.
fn hidden(err: &clap::Error, args: &[OsString]) -> Option<String> {
    if !err.use_stderr()
        || !args
            .iter()
            .skip(1)
            .any(|arg| DestinationKind::may_name_s3(arg.as_bytes()))
    {
        return None;
    }
    let kind = err.kind().as_str().unwrap_or("invalid arguments");
    let advice = if err.kind() == clap::error::ErrorKind::ValueValidation {
        ". Check source paths, access and types, and other option values before rerunning the command"
    } else {
        ""
    };
    Some(format!(
        "error: the command line is not valid ({kind}); it has what may be an S3 target, which \
         is not shown{advice}.\n\nFor more information, try '--help'."
    ))
}

/// The arguments of each command that take a path, the global `--config`
/// included: a destination (`--to`, `--rm-to`) is not one of them.
const PATH_ARGUMENTS: &[(&str, &[&str])] = &[
    ("", &["config"]),
    ("new", &["config", "directory", "file"]),
    (
        "edit",
        &["config", "directory", "file", "rm-dir", "rm-file"],
    ),
    ("export", &["config", "file", "key-file", "temp-dir"]),
    ("recover", &["config"]),
    ("restore", &["config", "target", "into", "temp-dir"]),
    ("run", &["config", "temp-dir"]),
    ("prune", &["config", "s3-admin-config"]),
    ("give-up-head", &["config", "s3-admin-config"]),
    ("recipient", &["config"]),
    ("unseal", &["config", "sealed", "file", "key-file"]),
    ("verify", &["config", "temp-dir"]),
    ("view", &["config", "target", "temp-dir"]),
    ("show", &["config"]),
    ("status", &["config"]),
];

/// What to say of a command line that gives a path that may name an S3
/// target (`://`, or `s3:` in any case), read as it was given, before any
/// value parser made something else of it: such a path is refused, and not
/// shown (it may carry keys). `None` when every path is a path.
fn s3_in_a_path(matches: &clap::ArgMatches) -> Option<String> {
    let (command, chosen) = matches.subcommand().unwrap_or(("", matches));
    let arguments = PATH_ARGUMENTS
        .iter()
        .find(|(name, _)| *name == command)
        .map_or(&[][..], |(_, arguments)| *arguments);
    let given = |id: &str| {
        chosen
            .try_get_raw(id)
            .ok()
            .flatten()
            .is_some_and(|mut values| {
                values.any(|value| DestinationKind::may_name_s3(value.as_bytes()))
            })
    };
    arguments.iter().find(|id| given(id)).map(|id| {
        format!(
            "error: the value of '{id}' may name an S3 target, which is not shown: it takes a \
             local path, which cannot have '://' or 's3:' in it\n\nFor more information, try \
             '--help'."
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// A value that may name S3 where a path is taken is refused, whether
    /// clap takes it (then it is told at start) or not (then clap's error is
    /// not shown), and it is never shown; a destination may be one.
    #[test]
    fn an_s3_target_in_a_path_is_refused_and_not_shown() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        // Made, so a value parser that wants a directory takes it.
        let shaped = tmp.path().join("s3:CANARY");
        fs::create_dir_all(&shaped)?;
        let shaped = shaped.to_string_lossy().into_owned();
        let url = "s3://key:CANARY@host/bucket".to_string();
        let lines: Vec<Vec<String>> = [
            vec!["-c", &shaped, "show"],
            vec!["new", "n", "-d", &shaped, "--to", "/mnt/a"],
            vec!["new", "n", "-d", &url, "--to", "/mnt/a"],
            vec!["edit", "n", "--rm-dir", &shaped],
            vec!["edit", "n", "--rm-file", &url],
            vec!["restore", "n", &shaped, "--into", "/tmp/x"],
            vec!["restore", "n", "/a", "--into", &url],
            vec!["restore", "n", "--into", "/tmp/x", "--temp-dir", &url],
            vec!["run", "n", "--temp-dir", &shaped],
            vec!["verify", "n", "--temp-dir", &url],
            vec!["view", "n", &url],
            vec!["export", "n", &url],
            vec!["export", "n", "/tmp/x", "--key-file", &shaped],
            vec!["export", "n", "/tmp/x", "--temp-dir", &url],
            vec!["unseal", &url, "/tmp/x"],
            vec!["unseal", "/tmp/x", &shaped],
            vec!["unseal", "/tmp/x", "/tmp/y", "--key-file", &url],
        ]
        .iter()
        .map(|line| {
            std::iter::once("backup")
                .chain(line.iter().copied())
                .map(String::from)
                .collect()
        })
        .collect();
        for line in lines {
            let args: Vec<OsString> = line.iter().map(OsString::from).collect();
            let told = match commands::new(default_config_dir()).try_get_matches_from(&args) {
                Ok(matches) => s3_in_a_path(&matches),
                Err(err) => hidden(&err, &args),
            };
            let Some(told) = told else {
                return Err(anyhow::anyhow!("{line:?} was taken"));
            };
            assert!(!told.contains("CANARY"), "{line:?}: {told}");
        }

        // A destination may be an S3 target.
        let matches = commands::new(default_config_dir()).try_get_matches_from([
            "backup",
            "new",
            "n",
            "-d",
            "/tmp",
            "--to",
            "s3://host/bucket",
        ])?;
        assert_eq!(s3_in_a_path(&matches), None);

        let missing = tmp.path().join("missing");
        let args = [
            OsString::from("backup"),
            "new".into(),
            "n".into(),
            "-d".into(),
            missing.into_os_string(),
            "--to".into(),
            url.into(),
        ];
        let Err(err) = commands::new(default_config_dir()).try_get_matches_from(&args) else {
            anyhow::bail!("a missing source was accepted");
        };
        let told = hidden(&err, &args).context("an S3 target was not hidden")?;
        assert!(!told.contains("CANARY"), "{told}");
        assert!(
            told.lines().next().is_some_and(|line| {
                line.contains("Check source paths, access and types")
                    && line.contains("rerunning the command")
            }),
            "{told}"
        );
        Ok(())
    }

    /// Under the umask 022 and under 077 alike, the configuration directory
    /// the tool makes is 0700, and every directory and file a `new` and a
    /// `run` make in it is the owner's alone (0700, 0600): the catalog and
    /// its journal files, the writer file, the locks, the publication state,
    /// the log of skipped files. One readable by others is told, once
    /// someone made it so. Each umask runs in a process of its own, as the
    /// umask is the process's.
    #[tokio::test]
    async fn what_the_tool_makes_in_its_directory_is_private() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        const CHILD: &str = "BACKUP_TEST_PRIVATE_MODES_UMASK";
        if std::env::var_os(CHILD).is_none() {
            let thread = std::thread::current();
            let test = thread.name().context("missing test name")?;
            for umask in ["022", "077"] {
                let output = std::process::Command::new("sh")
                    .args(["-c", &format!("umask {umask}; exec \"$@\""), "sh"])
                    .arg(std::env::current_exe()?)
                    .args(["--exact", test, "--nocapture"])
                    .env(CHILD, umask)
                    .output()?;
                anyhow::ensure!(
                    output.status.success()
                        && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                    "umask {umask}: {output:?}"
                );
            }
            return Ok(());
        }

        let tmp = crate::engine::testing::TempRoot::new()?;
        let cfg = tmp.path().join("home").join("cfg");
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        fs::create_dir(&src)?;
        fs::write(src.join("a.txt"), b"private")?;
        let root = rustix::process::geteuid().is_root();
        if !root {
            // Skipped, so that the run keeps its log of skipped files.
            fs::write(src.join("closed.txt"), b"closed")?;
            fs::set_permissions(src.join("closed.txt"), fs::Permissions::from_mode(0o000))?;
        }
        let cfg_str = cfg.to_str().context("non-UTF-8 temp path")?;
        let matches = commands::new(default_config_dir())
            .try_get_matches_from(["backup", "-c", cfg_str, "new", "t"])?;
        assert_eq!(resolve_config_dir(&matches)?, cfg);
        crate::engine::create::created(crate::engine::create::CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: vec![dest.to_str().context("non-UTF-8 temp path")?.to_string()],
        })?;
        crate::engine::run::run(crate::engine::run::RunBackupRequest {
            label: None,
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: crate::engine::run::IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            lock: crate::engine::lock::CatalogLock::try_acquire(&cfg, "t")?,
        })
        .await?;
        if !root {
            fs::set_permissions(src.join("closed.txt"), fs::Permissions::from_mode(0o600))?;
        }

        let made = private_tree(&cfg)?;
        let mut expected = vec![
            "t.db",
            "t.writer",
            "t.lock",
            ".format1-publication-t.db",
            "t.images/names.db",
            "t.images/content.db",
        ];
        if !root {
            expected.push("t-skipped_files.log");
        }
        for name in expected {
            assert!(made.contains(&PathBuf::from(name)), "{name}: {made:?}");
        }
        assert!(
            made.iter()
                .any(|made| made.starts_with(".format1-publication-t.db")
                    && made.ends_with("baseline")),
            "{made:?}"
        );

        // Made by the tool, the catalog is not told; made readable, it is.
        assert_eq!(crate::engine::create::exposed_catalog(&cfg, "t"), None);
        fs::set_permissions(cfg.join("t.db"), fs::Permissions::from_mode(0o644))?;
        assert_eq!(
            crate::engine::create::exposed_catalog(&cfg, "t").as_deref(),
            Some(
                "t.db is readable by other users (mode 0644) and holds every path in plain text: \
                 chmod 600 it, and chmod 700 its directory."
            )
        );
        fs::set_permissions(cfg.join("t.db"), fs::Permissions::from_mode(0o640))?;
        assert!(
            crate::engine::create::exposed_catalog(&cfg, "t")
                .is_some_and(|told| told.contains("(mode 0640)"))
        );
        Ok(())
    }

    /// What is below `root`, which, with every directory in it, is 0700,
    /// and whose every other entry is 0600; each path relative to `root`.
    fn private_tree(root: &std::path::Path) -> Result<Vec<PathBuf>> {
        use std::os::unix::fs::PermissionsExt as _;
        let mut found = Vec::new();
        let mut below = vec![root.to_path_buf()];
        while let Some(directory) = below.pop() {
            let bits = fs::symlink_metadata(&directory)?.permissions().mode() & 0o7777;
            assert_eq!(bits, 0o700, "{}", escaped_path(&directory));
            for entry in fs::read_dir(&directory)? {
                let path = entry?.path();
                let metadata = fs::symlink_metadata(&path)?;
                if metadata.is_dir() {
                    below.push(path.clone());
                } else {
                    let bits = metadata.permissions().mode() & 0o7777;
                    assert_eq!(bits, 0o600, "{}", escaped_path(&path));
                }
                found.push(path.strip_prefix(root)?.to_path_buf());
            }
        }
        Ok(found)
    }

    #[test]
    fn default_config_dir_is_dot_backup_under_home() -> Result<()> {
        let home_dir = dirs::home_dir().context("home directory not found")?;
        assert_eq!(default_config_dir(), home_dir.join(".backup"));
        Ok(())
    }

    /// Regression: `-c/--config` must be honored for *every* command, not just
    /// `new`. Previously `globals.home` was hardcoded to the default, so
    /// `run`/`view`/`edit`/`verify` silently ignored the flag.
    #[test]
    fn config_flag_overrides_default_dir_and_is_created() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let custom = tmp.path().join("nested").join("cfg");
        let custom_str = custom.to_str().context("non-utf8 temp path")?;

        // `-c` placed before the subcommand (it is a global flag).
        let matches = commands::new(default_config_dir())
            .try_get_matches_from(vec!["backup", "-c", custom_str, "new", "t"])?;

        let resolved = resolve_config_dir(&matches)?;
        assert_eq!(resolved, custom);
        assert!(custom.is_dir(), "resolve_config_dir should create the dir");
        Ok(())
    }

    #[test]
    fn config_flag_works_after_subcommand() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let custom = tmp.path().join("cfg");
        let custom_str = custom.to_str().context("non-utf8 temp path")?;

        // Global flags also parse when given after the subcommand name.
        let matches = commands::new(default_config_dir())
            .try_get_matches_from(vec!["backup", "show", "-c", custom_str])?;

        assert_eq!(resolve_config_dir(&matches)?, custom);
        Ok(())
    }

    #[test]
    fn prune_and_unseal_leave_a_missing_config_directory_missing() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let missing = tmp.path().join("missing");
        let path = missing.to_str().context("non-utf8 temp path")?;
        for args in [
            vec!["backup", "-c", path, "show"],
            vec!["backup", "-c", path, "prune", "t"],
            vec!["backup", "-c", path, "prune", "t", "--dry-run"],
            vec!["backup", "-c", path, "status", "t"],
            vec!["backup", "-c", path, "export", "t", "out.bkv"],
            vec!["backup", "-c", path, "unseal", "in.bkv", "out.db"],
            vec!["backup", "-c", path, "recipient"],
        ] {
            let matches = commands::new(default_config_dir()).try_get_matches_from(args)?;
            assert_eq!(resolve_config_dir(&matches)?, missing);
            assert!(!missing.exists());
        }
        Ok(())
    }

    #[test]
    fn config_defaults_when_flag_absent() -> Result<()> {
        let matches =
            commands::new(default_config_dir()).try_get_matches_from(vec!["backup", "show"])?;

        // The parsed value falls back to the default.
        let parsed = matches.get_one::<String>("config").map(PathBuf::from);
        assert_eq!(parsed, Some(default_config_dir()));
        Ok(())
    }

    /// clap quotes what it refused; a command line with what may be an S3
    /// target gets a message that quotes nothing of it, and the others clap's
    /// own error.
    #[test]
    fn a_refused_command_line_with_an_s3_target_is_not_quoted() -> Result<()> {
        let secret = "SECRET-SENTINEL";
        let target = format!("s3://key:{secret}@host/bucket");
        let refused = [
            // A stray value.
            vec!["backup".to_string(), "show".to_string(), target.clone()],
            // A value clap takes for an option.
            vec![
                "backup".to_string(),
                "recover".to_string(),
                "b".to_string(),
                "--from".to_string(),
                format!("-{target}"),
            ],
            // An unknown option spelled with the value.
            vec![
                "backup".to_string(),
                "show".to_string(),
                format!("--to={target}"),
            ],
            // Another case of the scheme, without slashes.
            vec![
                "backup".to_string(),
                "show".to_string(),
                format!("S3:key:{secret}"),
            ],
        ];
        let mut quoted = 0;
        for args in refused {
            let args: Vec<OsString> = args.into_iter().map(OsString::from).collect();
            let err = commands::new(default_config_dir())
                .try_get_matches_from(&args)
                .err()
                .context("the command line was taken")?;
            // clap quotes all of it, or a part (`-s` of `-s3://…`).
            if err.render().to_string().contains(secret) {
                quoted += 1;
            }
            let message = hidden(&err, &args).context("clap's error is printed")?;
            assert!(!message.contains(secret), "{message}");
            assert!(message.contains("is not shown"), "{message}");
        }
        assert!(quoted >= 2, "clap quoted the secret {quoted} times");

        // Without such a value, help, or the version: clap's own.
        for args in [
            vec!["backup", "show", "--no-such-option"],
            vec!["backup", "--help"],
            vec!["backup", "--version"],
        ] {
            let args: Vec<OsString> = args.into_iter().map(OsString::from).collect();
            let err = commands::new(default_config_dir())
                .try_get_matches_from(&args)
                .err()
                .context("the command line was taken")?;
            assert_eq!(hidden(&err, &args), None, "{args:?}");
        }
        Ok(())
    }
}
