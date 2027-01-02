use super::{incompressible, packs_under, prefix, run_request};
use crate::{
    cli::{actions, globals::GlobalArgs},
    db::sqlite::SqliteCatalog,
    engine::{
        create::{CreateBackupRequest, created},
        run::{DestinationOutcome, run_reported},
        testing::TempRoot,
    },
    storage::s3::mock::{self, Answer, RETRY_TIME, Reply, RetryTime},
};
use anyhow::{Context, Result};
use std::{
    fs,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Clone, Copy)]
enum Fault {
    Recovers,
    Ordinary,
    Dead,
    Refused,
    BeforeAdmission,
    /// The connection is lost only once the catalog is published.
    Catalog,
}

static WARNINGS: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn warn(label: &str) {
    if let Ok(mut warnings) = WARNINGS.lock() {
        warnings.push(label.to_owned());
    }
}

fn put(request: &mock::Request) -> bool {
    request.method == "PUT" && request.key.contains("/packs/")
}

fn disconnect(fault: Fault, prefix: &str, time: &std::sync::Arc<RetryTime>) {
    let (server, _) = mock::shared();
    let under = format!("{prefix}/");
    let time = time.clone();
    let mut first = true;
    server.add_hook(move |request, state| {
        if !request.key.starts_with(&under) {
            return None;
        }
        let elapsed = time.elapsed();
        match fault {
            Fault::Recovers if put(request) && elapsed < Duration::from_secs(30) => {
                if std::mem::take(&mut first) {
                    state.answer(request);
                }
                Some(Answer::Disconnect)
            }
            Fault::Ordinary if put(request) && std::mem::take(&mut first) => {
                Some(Answer::Disconnect)
            }
            Fault::BeforeAdmission => Some(Answer::Disconnect),
            Fault::Dead => {
                // The first failed pack marks the beginning of this outage.
                if put(request) {
                    first = false;
                }
                (!first).then_some(Answer::Disconnect)
            }
            Fault::Refused if put(request) && elapsed < Duration::from_secs(10) => {
                Some(Answer::Disconnect)
            }
            Fault::Catalog
                if request.method == "PUT"
                    && !request.key.contains("/packs/")
                    && state
                        .objects
                        .keys()
                        .any(|key| key.starts_with(&under) && key.contains("/packs/"))
                    && elapsed < Duration::from_secs(30) =>
            {
                Some(Answer::Disconnect)
            }
            Fault::Refused if put(request) => Some(Reply::error(403, "AccessDenied").into()),
            _ => None,
        }
    });
}

#[tokio::test]
async fn admitted_outages_share_a_bound_and_keep_the_lost_answer_rules() -> Result<()> {
    for fault in [
        Fault::Recovers,
        Fault::Dead,
        Fault::Refused,
        Fault::BeforeAdmission,
        Fault::Catalog,
    ] {
        exercise(fault, None).await?;
    }
    Ok(())
}

async fn exercise(fault: Fault, cli: Option<bool>) -> Result<()> {
    let tmp = TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    let disk = tmp.path().join("disk");
    crate::engine::create::make_config_dir(&cfg)?;
    fs::create_dir(&src)?;
    let prefix = prefix();
    let label = format!("s3://mock/bucket/{prefix}");
    created(CreateBackupRequest {
        name: "t".into(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        destinations: vec![
            label.clone(),
            disk.to_str().context("test disk path")?.into(),
        ],
        retention: Vec::new(),
    })?;
    let bytes = if matches!(fault, Fault::Dead) {
        // A pack closes once it is over 32 MiB and its last chunk can have up to
        // 4 MiB. The cut points differ for each backup, so less than this can
        // land in a single pack.
        incompressible(b"several packs", 40 << 20)
    } else {
        b"a conditional PUT that can land even if its answer is lost".to_vec()
    };
    fs::write(src.join("file"), bytes)?;
    let time = RetryTime::new();
    disconnect(fault, &prefix, &time);
    if let Some(quiet) = cli {
        return run_cli(&cfg, &prefix, time, fault, quiet).await;
    }
    let result = run_during_outage(&cfg, &time).await?;
    assert_eq!(
        result.publication_refusal.is_some(),
        matches!(fault, Fault::BeforeAdmission | Fault::Dead)
    );
    let remote = result
        .destinations
        .iter()
        .find(|dest| dest.target == label)
        .context("remote result")?;
    let local = result
        .destinations
        .iter()
        .find(|dest| dest.target != label)
        .context("disk result")?;
    assert!(local.sealed && local.held);
    let warnings = WARNINGS
        .lock()
        .map_err(|_| anyhow::anyhow!("warning recorder poisoned"))?
        .iter()
        .filter(|at| **at == label)
        .count();
    assert_eq!(
        warnings,
        usize::from(!matches!(fault, Fault::BeforeAdmission))
    );
    let elapsed = time.elapsed().as_secs();
    let pack_requests: Vec<_> = mock::shared()
        .0
        .state()
        .log
        .iter()
        .filter(|line| line.contains(&prefix) && line.contains("/packs/"))
        .cloned()
        .collect();
    match fault {
        Fault::Recovers | Fault::Catalog => {
            assert!((30..=45).contains(&elapsed), "{elapsed}s");
            assert!(remote.held && remote.sealed);
            assert_eq!(packs_under(&prefix).len(), 1);
            let read_back = pack_requests.iter().any(|line| line.starts_with("GET "));
            assert_eq!(read_back, matches!(fault, Fault::Recovers));
        }
        Fault::Dead => {
            assert!((180..195).contains(&elapsed), "{elapsed}s");
            assert!(local.stored >= 2, "expected multiple packs");
            assert!(matches!(remote.outcome, DestinationOutcome::Failed(_)) && !remote.sealed);
        }
        Fault::Refused => {
            assert!((10..25).contains(&elapsed), "{elapsed}s");
            assert!(
                matches!(&remote.outcome, DestinationOutcome::Failed(error) if error.contains("access denied"))
            );
            assert!(pack_requests.iter().all(|line| line.starts_with("PUT ")));
        }
        Fault::BeforeAdmission => {
            assert!(elapsed <= 3, "{elapsed}s");
            assert!(matches!(remote.outcome, DestinationOutcome::Failed(_)));
            assert_eq!(pack_requests, Vec::<String>::new());
        }
        Fault::Ordinary => anyhow::bail!("ordinary retry is covered through the command"),
    }
    if matches!(fault, Fault::Recovers) {
        quiet_repeat(&cfg, &src, &prefix, result.version).await?;
    }
    Ok(())
}

async fn run_during_outage(
    cfg: &Path,
    time: &Arc<RetryTime>,
) -> Result<crate::engine::run::RunBackupResult> {
    let mut probes = Vec::new();
    let mut result = None;
    RETRY_TIME
        .scope(time.clone(), async {
            run_reported(
                run_request(cfg)?,
                &mut probes,
                Some(warn),
                None,
                (true, false),
                None,
                &mut result,
            )
            .await
        })
        .await?;
    result.context("missing run report")
}

async fn run_cli(
    cfg: &Path,
    prefix: &str,
    time: Arc<RetryTime>,
    fault: Fault,
    quiet: bool,
) -> Result<()> {
    let mut args = vec!["backup", "--config", cfg.to_str().context("config path")?];
    if quiet {
        args.push("-q");
    }
    args.extend(["run", "t"]);
    let matches = crate::cli::commands::new(cfg.to_path_buf()).try_get_matches_from(args)?;
    let globals = GlobalArgs::new(cfg, matches.get_flag("quiet"));
    let command = actions::run::handle(crate::cli::dispatch::handler(&matches)?, globals);
    RETRY_TIME.scope(time.clone(), command).await?;
    assert_eq!(
        SqliteCatalog::open(&cfg.join("t.db"))?.latest_version()?,
        Some(1)
    );
    assert_eq!(packs_under(prefix).len(), 1);
    assert_eq!(
        time.elapsed() >= Duration::from_secs(30),
        !matches!(fault, Fault::Ordinary)
    );
    Ok(())
}

#[tokio::test]
async fn the_run_command_warns_only_for_extended_retries_and_only_without_quiet() -> Result<()> {
    const CASE: &str = "BACKUP_TEST_OUTAGE_STDERR";
    if let Some(case) = std::env::var_os(CASE) {
        let fault = if case == "ordinary" {
            Fault::Ordinary
        } else {
            Fault::Recovers
        };
        return exercise(fault, Some(case == "quiet")).await;
    }
    let test = format!(
        "{}::the_run_command_warns_only_for_extended_retries_and_only_without_quiet",
        module_path!()
    );
    let test = test.split_once("::").context("test module path")?.1;
    for (case, expected) in [("extended", 1), ("quiet", 0), ("ordinary", 0)] {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", test, "--nocapture"])
            .env(CASE, case)
            .output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{case}:\n{stdout}\n{stderr}"
        );
        assert_eq!(
            stderr
                .matches("connection lost; the command keeps trying")
                .count(),
            expected,
            "{case}: {stderr}"
        );
    }
    Ok(())
}

async fn quiet_repeat(cfg: &Path, src: &Path, prefix: &str, previous: i64) -> Result<()> {
    fs::write(src.join("file"), b"another pack for the quiet command")?;
    let time = RetryTime::new();
    disconnect(Fault::Recovers, prefix, &time);
    let run = actions::run::handle(
        actions::Action::Run {
            label: None,
            strict: false,
            s3_limits: Vec::new(),
            json: false,
            name: "t".into(),
            gitignore: false,
            no_ignore: false,
            exclude_caches: false,
            dry_run: false,
            metadata_only: false,
            rehash: false,
            ignore_inode: false,
            ignore_ctime: false,
            accept_unmounted: Vec::new(),
            carry_unmounted: false,
            allow_absent: false,
            temp_dir: None,
            wait: false,
        },
        GlobalArgs::new(cfg, true),
    );
    RETRY_TIME.scope(time.clone(), run).await?;
    assert!(time.elapsed() >= Duration::from_secs(30));
    assert_eq!(
        SqliteCatalog::open(&cfg.join("t.db"))?.latest_version()?,
        Some(previous + 1)
    );
    Ok(())
}
