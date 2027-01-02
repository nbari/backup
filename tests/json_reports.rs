#[path = "common/secret.rs"]
mod secret;

use anyhow::{Context, Result, ensure};
use backup::{
    db::sqlite::SqliteCatalog,
    engine::lock::CatalogLock,
    format1::text::{CatalogCode, KeyFile},
    storage::DestinationKind,
    utils::format::escaped_path,
};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    fs,
    os::{
        fd::OwnedFd,
        unix::{ffi::OsStringExt as _, fs::PermissionsExt as _, net::UnixStream},
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

mod common;
use common::without_disk_space_warning;

const FILE: &[u8] = b"one file in the backup";
const CACHE_TAG: &str = "CACHEDIR.TAG";
const CACHE_SIGNATURE: &str = "Signature: 8a477f597d28d172789f06886806bc55";

#[test]
fn low_space_filter_checks_the_warning_after_the_destination() -> Result<()> {
    let disk = PathBuf::from("/disk/object did not fit");
    let prefix = "Warning: /disk/object did not fit is running low on space (filesystem: 1 GiB used, 1 MiB left).";
    let rest = " Quota availability is unknown. Run `backup prune t --dry-run` and a keep rule.\n";
    let shortage =
        format!("{prefix} A 2 MiB object did not fit. At least 1 MiB more needed.{rest}");
    let stderr = format!("{prefix}{rest}{shortage}other warning\n");
    assert_eq!(
        without_disk_space_warning(stderr.as_bytes(), &[disk])?,
        format!("{shortage}other warning\n")
    );
    Ok(())
}

struct Backup {
    tmp: tempfile::TempDir,
    config: PathBuf,
    source: PathBuf,
    disks: Vec<PathBuf>,
}

impl Backup {
    fn new(name: OsString, count: usize) -> Result<Self> {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        fs::create_dir_all(&base)?;
        let tmp = tempfile::tempdir_in(base)?;
        let root = tmp.path().canonicalize()?;
        let config = root.join("config");
        let source = root.join("source").join(name);
        fs::create_dir(source.parent().context("parent directory")?)?;
        fs::write(&source, FILE)?;
        let disks: Vec<_> = (1..=count)
            .map(|i| root.join(format!("disk-{i}")))
            .collect();
        let backup = Self {
            tmp,
            config,
            source,
            disks,
        };
        let mut new = backup.command();
        new.args(["new", "t", "-f"]).arg(&backup.source);
        for disk in &backup.disks {
            new.arg("--to").arg(disk);
        }
        status(&new.output()?, 0)?;
        Ok(backup)
    }

    fn command(&self) -> Command {
        command(&self.config)
    }

    fn run(&self, args: &[&str]) -> Result<Output> {
        Ok(self.command().args(args).output()?)
    }
}

fn command(config: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_backup"));
    // CI turns backtraces on, and they would follow the one line of an error.
    command
        .arg("-c")
        .arg(config)
        .env_remove("RUST_LOG")
        .env_remove("RUST_BACKTRACE")
        .env_remove("RUST_LIB_BACKTRACE");
    command
}

fn status(output: &Output, code: i32) -> Result<()> {
    ensure!(
        output.status.code() == Some(code),
        "{}",
        secret::shown(output)
    );
    Ok(())
}

fn object(output: &Output, code: i32) -> Result<Value> {
    status(output, code)?;
    let document: Value = serde_json::from_slice(&output.stdout)
        .with_context(|| format!("expected one JSON object, got {}", secret::shown(output)))?;
    ensure!(document.is_object(), "{document}");
    let reasons = field(&document, "/reasons")?
        .as_array()
        .context("reasons array")?;
    assert_eq!(field(&document, "/ok")?, code == 0);
    assert_eq!(reasons.is_empty(), code == 0, "{document}");
    assert!(
        reasons
            .iter()
            .all(|why| why.as_str().is_some_and(|why| !why.is_empty()))
    );

    Ok(document)
}

fn field<'a>(value: &'a Value, pointer: &str) -> Result<&'a Value> {
    value
        .pointer(pointer)
        .with_context(|| format!("{pointer} missing in {value}"))
}

fn catalog_code(report: &Value, destination: usize) -> Result<CatalogCode> {
    Ok(CatalogCode::parse(
        field(report, &format!("/destinations/{destination}/catalog_code"))?
            .as_str()
            .context("expected a catalog code")?,
    )?)
}

fn only_entry(directory: &Path) -> Result<PathBuf> {
    let mut entries = fs::read_dir(directory)?;
    let entry = entries.next().context("expected one entry")??;
    ensure!(
        entries.next().is_none(),
        "expected only one entry in {}",
        escaped_path(directory)
    );
    Ok(entry.path())
}

fn only_pack(disk: &Path) -> Result<PathBuf> {
    only_entry(&only_entry(&only_entry(disk)?.join("packs"))?)
}

/// Every file below `directory`, with its bytes.
fn contents(directory: &Path) -> Result<std::collections::BTreeMap<PathBuf, Vec<u8>>> {
    let mut found = std::collections::BTreeMap::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            found.extend(contents(&entry.path())?);
        } else {
            found.insert(entry.path(), fs::read(entry.path())?);
        }
    }
    Ok(found)
}

fn file_count(directory: &Path) -> Result<usize> {
    let mut count = 0;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        count += if entry.file_type()?.is_dir() {
            file_count(&entry.path())?
        } else {
            1
        };
    }
    Ok(count)
}

fn sample(paths: &[Value]) -> Value {
    json!({"count": paths.len(), "paths": paths, "truncated": false})
}

fn no_issues() -> Value {
    json!({"missing": sample(&[]), "damaged": sample(&[]), "unreadable": sample(&[])})
}

fn check_run_history(report: &mut Value) -> Result<()> {
    let history = report
        .as_object_mut()
        .context("run object")?
        .remove("history")
        .context("completed version history")?;
    let timestamp = |key| -> Result<i64> {
        history
            .get(key)
            .and_then(Value::as_i64)
            .context("Unix seconds in version history")
    };
    let started = timestamp("started_at")?;
    let scanned = timestamp("scanned_at")?;
    let completed = timestamp("completed_at")?;
    assert!(started <= scanned && scanned <= completed);
    let shown_completion: jiff::Timestamp = field(report, "/completed_at")?
        .as_str()
        .context("completion time")?
        .parse()?;
    assert_eq!(shown_completion.as_second(), completed);
    let omitted = timestamp("meta_omitted")?;
    // The file system of the test decides whether it has flags.
    assert!((0..=1).contains(&omitted));
    assert_eq!(
        history,
        json!({
            "started_at": started, "scanned_at": scanned, "completed_at": completed,
            "as_of": null, "label": null, "pinned": false, "system": std::env::consts::OS,
            "files_read": 1, "files_carried": 0, "files_unread": 0, "files_torn": 0,
            "meta_omitted": omitted,
        })
    );
    Ok(())
}

#[test]
fn a_full_read_journal_reports_omitted_dates_without_failing_verify() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let journal = fx.config.join("t.reads");
    status(&fx.run(&["verify", "t", "--deep"])?, 0)?;
    let mut full = fs::read(&journal)?;
    full.resize(1024 * 1024, b'x');
    fs::write(&journal, &full)?;
    let output = fx.run(&["verify", "t", "--deep", "--json"])?;
    let report = object(&output, 0)?;
    assert_eq!(field(&report, "/unqueued_pack_reads")?, 1);
    assert!(
        String::from_utf8(output.stderr)?.contains("1 full pack read date(s) could not be queued")
    );
    assert_eq!(fs::read(journal)?, full);
    Ok(())
}

#[test]
fn version_settings_and_read_dates_use_the_normal_commands() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    let first = object(&fx.run(&["run", "t", "--json", "--label", "first"])?, 0)?;
    assert_eq!(field(&first, "/history/label")?, "first");
    assert_eq!(field(&first, "/history/pinned")?, false);

    status(&fx.run(&["verify", "t", "--deep"])?, 0)?;
    let pending = fs::read(fx.config.join("t.reads"))?;
    let header_end = pending
        .iter()
        .position(|&byte| byte == b'\n')
        .context("journal header")?
        + 1;
    assert!(pending.len() > header_end);
    status(
        &fx.run(&["edit", "t", "--pin", "1", "--label", "1", "keep this"])?,
        0,
    )?;
    assert_eq!(
        fs::read(fx.config.join("t.reads"))?,
        pending.get(..header_end).context("journal header")?
    );
    let view = fx.run(&["view", "t"])?;
    status(&view, 0)?;
    let view = String::from_utf8(view.stdout)?;
    assert!(view.contains("Label: keep this") && view.lines().any(|line| line == "Pinned"));
    let after = object(&fx.run(&["status", "t", "--json"])?, 0)?;
    assert_eq!(field(&after, "/destinations/0/sealed_latest")?, true);
    assert_eq!(field(&after, "/history/label")?, "keep this");
    assert_eq!(field(&after, "/history/pinned")?, true);
    assert!(field(&after, "/destinations/0/oldest_full_read_unix")?.is_i64());
    assert_eq!(field(&after, "/destinations/0/packs_never_read")?, 0);

    status(&fx.run(&["run", "t", "--label", "second"])?, 0)?;
    let prune = fx.run(&["prune", "t", "--dry-run", "--keep-last", "1"])?;
    status(&prune, 0)?;
    assert!(String::from_utf8(prune.stdout)?.contains("Would keep version 1 because it is pinned"));
    Ok(())
}

#[test]
fn run_json_golden_and_exit_parity() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    let [disk] = fx.disks.as_slice() else {
        anyhow::bail!("one disk expected")
    };
    let mut report = object(
        &fx.command()
            .args(["-q", "run", "t", "--json"])
            .env("RUST_LOG", "backup=debug")
            .output()?,
        0,
    )?;
    check_run_history(&mut report)?;
    for key in ["started_at", "finished_at", "completed_at"] {
        let time = report.get_mut(key).context("timestamp")?;
        let iso = time.as_str().context("UTC timestamp string")?;
        let parsed: jiff::Timestamp = iso.parse()?;
        assert_eq!(parsed.to_string(), iso);
        *time = json!("timestamp");
    }
    let code = catalog_code(&report, 0)?;
    assert_eq!(code.generation.get(), 1);
    let capacity = report
        .pointer_mut("/destinations/0/capacity")
        .context("capacity")?;
    assert_eq!(field(capacity, "/growth_bytes")?, &Value::Null);
    assert!(
        capacity
            .as_object()
            .is_some_and(|fields| fields.contains_key("available_bytes"))
    );
    *capacity = json!("live measurement");
    assert_eq!(
        report,
        json!({
            "schema": 1, "name": "t", "ok": true, "finished": true, "reasons": [], "version": 1,
            "changed": true, "started_at": "timestamp", "finished_at": "timestamp",
            "completed_at": "timestamp",
            "files": {"seen": 1, "read": 1, "new": 1, "changed": 0, "deleted": 0,
                "skipped": 0, "unreadable": 0, "carried": 0, "torn": 0, "excluded_caches": 0,
                "excluded_destination_dirs": 0},
            "bytes": {"seen": FILE.len(), "read": FILE.len()},
            "unreadable_paths": sample(&[]), "torn_paths": sample(&[]),
            "excluded_cache_paths": sample(&[]), "packs_stored": 1,
            "destinations": [{
                "id": 1, "label": disk, "kind": "filesystem", "state": "stored", "packs_stored": 1,
                "holds_latest": true, "sealed_latest": true, "floor_generation": 1,
                "latest_sealed_version": 1, "reason": null, "catalog_code": code.to_text()?,
                "capacity": "live measurement",
            }],
        })
    );
    status(&fx.run(&["run", "t"])?, 0)?;
    let unchanged = object(&fx.run(&["run", "t", "--json"])?, 0)?;
    assert_eq!(field(&unchanged, "/changed")?, false);
    assert_eq!(field(&unchanged, "/files/changed")?, 0);
    fs::write(&fx.source, b"new bytes")?;
    let terminal = fx.run(&["run", "t", "--dry-run"])?;
    status(&terminal, 0)?;
    assert!(String::from_utf8(terminal.stdout)?.contains("Scanned 1 files (1 read,"));
    let changed = object(&fx.run(&["run", "t", "--json"])?, 0)?;
    assert_eq!(field(&changed, "/files/changed")?, 1);
    assert_eq!(field(&changed, "/files/seen")?, 1);
    assert_eq!(field(&changed, "/files/read")?, 1);
    assert_eq!(field(&changed, "/bytes")?, &json!({"seen": 9, "read": 9}));
    fs::remove_file(&fx.source)?;
    let deleted = object(&fx.run(&["run", "t", "--json"])?, 0)?;
    assert_eq!(field(&deleted, "/files/deleted")?, 1);
    Ok(())
}

#[test]
fn run_excludes_caches_and_preserves_earlier_versions() -> Result<()> {
    let fx = Backup::new("explicit".into(), 1)?;
    fs::write(fx.source.with_file_name(CACHE_TAG), CACHE_SIGNATURE)?;
    let root = fx.config.with_file_name("tree");
    let cache = root.join("cache\\one");
    let nested = cache.join("nested");
    fs::create_dir_all(&nested)?;
    let tag = cache.join(CACHE_TAG);
    fs::write(&tag, format!("{CACHE_SIGNATURE}\ntrailing text\n"))?;
    fs::write(nested.join(CACHE_TAG), CACHE_SIGNATURE)?;
    fs::write(nested.join("nested-payload"), b"nested payload")?;
    let payload = cache.join("payload");
    fs::write(&payload, b"cached payload")?;
    fs::write(root.join(".gitignore"), "git-only\n")?;
    fs::write(root.join("git-only"), b"ignored by git")?;
    status(
        &fx.command().args(["edit", "t", "-d"]).arg(&root).output()?,
        0,
    )?;
    let catalog = || SqliteCatalog::open_to_read(&fx.config.join("t.db"));

    let original = object(&fx.run(&["run", "t", "--json", "--gitignore"])?, 0)?;
    assert_eq!(field(&original, "/files/seen")?, 6);
    assert_eq!(field(&original, "/files/excluded_caches")?, 0);
    let [disk] = fx.disks.as_slice() else {
        anyhow::bail!("one disk expected")
    };
    let packs = only_entry(disk)?.join("packs");
    let original_packs = file_count(&packs)?;
    fs::write(root.join(".gitignore"), "git-only\nCACHEDIR.TAG\n")?;

    let dry = fx.run(&["run", "t", "--dry-run", "--gitignore", "--exclude-caches"])?;
    status(&dry, 0)?;
    let text = String::from_utf8(dry.stdout)?;
    assert!(text.contains("Cache directories excluded: 1."), "{text}");
    assert!(text.contains(&escaped_path(&cache)), "{text}");
    assert!(text.contains("Scanned 3 files"), "{text}");
    assert_eq!(catalog()?.latest_version()?, Some(1));

    let cut = object(
        &fx.run(&[
            "run",
            "t",
            "--json",
            "--gitignore",
            "--exclude-caches",
            "--rehash",
        ])?,
        0,
    )?;
    assert_eq!(field(&cut, "/files/excluded_caches")?, 1);
    assert_eq!(
        field(&cut, "/excluded_cache_paths")?,
        &sample(&[json!({
            "path": escaped_path(&cache),
            "bytes": hex::encode(cache.as_os_str().as_encoded_bytes()),
        })])
    );
    assert_eq!(field(&cut, "/files/deleted")?, 3);
    assert_eq!(field(&cut, "/files/torn")?, 0);
    let before = catalog()?.restore_entries(1)?;
    let after = catalog()?.restore_entries(2)?;
    assert_eq!(after.len(), 3);
    assert!(after.iter().any(|entry| entry.path == fx.source));
    assert!(before.iter().any(|entry| entry.path == payload));
    assert!(!after.iter().any(|entry| entry.path == payload));
    let retained_tag = after
        .iter()
        .find(|entry| entry.path == tag)
        .context("retained tag")?;
    assert!(before.iter().any(|entry| entry == retained_tag));
    let other = catalog()?.other_entries(2)?;
    assert!(other.iter().any(|entry| entry.path == cache));
    assert!(!other.iter().any(|entry| entry.path == nested));
    assert!(file_count(&packs)? >= original_packs);

    let live = fx.run(&["run", "t", "--gitignore", "--exclude-caches"])?;
    status(&live, 0)?;
    let text = String::from_utf8(live.stdout)?;
    assert!(text.contains("Cache directories excluded: 1."), "{text}");
    assert!(!text.contains(&escaped_path(&cache)), "{text}");
    let stderr = String::from_utf8(live.stderr)?;
    assert!(!stderr.contains("has a valid CACHEDIR.TAG"), "{stderr}");
    let back = object(&fx.run(&["run", "t", "--json", "--gitignore"])?, 0)?;
    assert_eq!(field(&back, "/files/excluded_caches")?, 0);
    assert!(
        catalog()?
            .restore_entries(4)?
            .iter()
            .any(|entry| entry.path == payload)
    );
    Ok(())
}

#[test]
fn run_keeps_a_named_file_in_a_tagged_cache_and_its_outside_hard_link() -> Result<()> {
    let fx = Backup::new("outside-link".into(), 1)?;
    let root = fx.config.with_file_name("tree");
    let cache = root.join("cache");
    let inside_link = cache.join("inside-link");
    let tag = cache.join(CACHE_TAG);
    let payload = cache.join("payload");
    fs::create_dir_all(&cache)?;
    fs::hard_link(&fx.source, &inside_link)?;
    fs::write(&tag, CACHE_SIGNATURE)?;
    fs::write(&payload, b"ordinary cache content")?;
    status(
        &fx.command()
            .args(["edit", "t", "-d"])
            .arg(&root)
            .arg("-f")
            .arg(&inside_link)
            .output()?,
        0,
    )?;
    status(&fx.run(&["run", "t"])?, 0)?;
    status(&fx.run(&["run", "t", "--exclude-caches"])?, 0)?;

    let catalog = SqliteCatalog::open_to_read(&fx.config.join("t.db"))?;
    assert_eq!(
        catalog.configured_files()?,
        [fx.source.clone(), inside_link.clone()]
    );
    let before = catalog.restore_entries(1)?;
    let inside = before
        .iter()
        .find(|entry| entry.path == inside_link)
        .context("inside name")?;
    let outside = before
        .iter()
        .find(|entry| entry.path == fx.source)
        .context("outside name")?;
    assert!(inside.link_group.is_some());
    assert_eq!(outside.link_group, inside.link_group);
    assert!(before.iter().any(|entry| entry.path == payload));

    let after = catalog.restore_entries(2)?;
    assert_eq!(after.len(), 3);
    assert!(after.iter().any(|entry| entry.path == tag));
    assert!(!after.iter().any(|entry| entry.path == payload));
    assert!(after.contains(inside) && after.contains(outside));
    let writer = KeyFile::load(&fx.config.join("t.writer"))?;
    let chunk = writer
        .current()
        .backup_keys()
        .chunk_id_key()?
        .identify(FILE);
    assert_eq!(inside.hash.to_hex(), chunk.to_hex().as_str());
    assert_eq!(inside.size, u64::try_from(FILE.len())?);
    assert_eq!(outside.hash, inside.hash);
    Ok(())
}

#[test]
fn run_excludes_a_tagged_source_root_with_no_ignore() -> Result<()> {
    let fx = Backup::new("explicit".into(), 1)?;
    let root = fx.config.with_file_name("tagged-source");
    let plain = fx.config.with_file_name("plain-source");
    fs::create_dir(&root)?;
    fs::create_dir(&plain)?;
    fs::write(fx.config.with_file_name(CACHE_TAG), CACHE_SIGNATURE)?;
    fs::write(root.join(CACHE_TAG), CACHE_SIGNATURE)?;
    fs::write(root.join("left-out"), b"left out")?;
    fs::write(plain.join(".backupignore"), "kept\n")?;
    fs::write(plain.join("kept"), b"kept")?;
    status(
        &fx.command()
            .args(["edit", "t", "-d"])
            .arg(&root)
            .arg("-d")
            .arg(&plain)
            .output()?,
        0,
    )?;
    let warning = format!(
        "Warning: Source directory {} has a valid CACHEDIR.TAG. Its contents are excluded \
         except for the tag and any separately named sources.",
        escaped_path(&root)
    );
    let dry = fx.run(&["run", "t", "--dry-run", "--no-ignore", "--exclude-caches"])?;
    status(&dry, 0)?;
    let stderr = String::from_utf8(dry.stderr)?;
    assert_eq!(stderr.matches(&warning).count(), 1, "{stderr}");
    let live = fx.run(&["run", "t", "--json", "--no-ignore", "--exclude-caches"])?;
    let report = object(&live, 0)?;
    let stderr = String::from_utf8(live.stderr)?;
    assert_eq!(stderr.matches(&warning).count(), 1, "{stderr}");
    assert_eq!(field(&report, "/files/excluded_caches")?, 1);
    let catalog = SqliteCatalog::open_to_read(&fx.config.join("t.db"))?;
    let files = catalog.restore_entries(1)?;
    assert_eq!(files.len(), 4);
    assert!(files.iter().any(|entry| entry.path == root.join(CACHE_TAG)));
    assert!(files.iter().any(|entry| entry.path == plain.join("kept")));
    assert!(
        catalog
            .other_entries(1)?
            .iter()
            .any(|entry| entry.path == root)
    );
    Ok(())
}

#[test]
fn run_limits_the_excluded_cache_path_sample() -> Result<()> {
    let fx = Backup::new("explicit".into(), 1)?;
    let root = fx.config.with_file_name("tree");
    let paths: Vec<_> = (0..102)
        .map(|n| root.join(format!("cache-{n:03}")))
        .collect();
    for path in paths.iter().rev() {
        fs::create_dir_all(path)?;
        fs::write(path.join(CACHE_TAG), CACHE_SIGNATURE)?;
    }
    status(
        &fx.command().args(["edit", "t", "-d"]).arg(&root).output()?,
        0,
    )?;
    let (kept, _) = paths.split_at(100);
    let dry = fx.run(&["run", "t", "--dry-run", "--exclude-caches"])?;
    status(&dry, 0)?;
    let text = String::from_utf8(dry.stdout)?;
    let lines: Vec<_> = text
        .lines()
        .skip_while(|line| *line != "Cache directories excluded: 102.")
        .skip(1)
        .take_while(|line| line.starts_with("  "))
        .collect();
    let expected: Vec<_> = kept
        .iter()
        .map(|path| format!("  {}", escaped_path(path)))
        .chain(["  and 2 more".to_owned()])
        .collect();
    assert_eq!(lines, expected);

    let report = object(&fx.run(&["run", "t", "--json", "--exclude-caches"])?, 0)?;
    let paths: Vec<_> = kept
        .iter()
        .map(|path| json!({"path": escaped_path(path)}))
        .collect();
    assert_eq!(field(&report, "/files/excluded_caches")?, 102);
    assert_eq!(
        field(&report, "/excluded_cache_paths")?,
        &json!({"count": 102, "paths": paths, "truncated": true})
    );
    Ok(())
}

#[test]
fn run_warns_once_and_scans_a_directory_with_an_unreadable_cache_tag() -> Result<()> {
    if rustix::process::geteuid().is_root() {
        eprintln!("Cache tag permission test requires an unprivileged user");
        return Ok(());
    }
    let fx = Backup::new("explicit".into(), 1)?;
    let root = fx.config.with_file_name("unreadable-tag");
    fs::create_dir(&root)?;
    fs::write(root.join("payload"), b"keep")?;
    let tag = root.join(CACHE_TAG);
    fs::write(&tag, CACHE_SIGNATURE)?;
    fs::set_permissions(&tag, fs::Permissions::from_mode(0o000))?;
    status(
        &fx.command().args(["edit", "t", "-d"]).arg(&root).output()?,
        0,
    )?;
    let output = fx.run(&["run", "t", "--json", "--exclude-caches"])?;
    let report = object(&output, 0)?;
    assert_eq!(field(&report, "/files/excluded_caches")?, 0);
    assert_eq!(field(&report, "/files/seen")?, 2);
    assert_eq!(field(&report, "/files/unreadable")?, 1);
    let stderr = String::from_utf8(output.stderr)?;
    assert_eq!(
        stderr.matches("Cannot check cache tag").count(),
        1,
        "{stderr}"
    );
    assert!(stderr.contains(&escaped_path(&tag)), "{stderr}");
    Ok(())
}

#[test]
fn run_warns_and_keeps_backing_up_with_inapplicable_s3_limits() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    let output = fx.run(&[
        "-q",
        "run",
        "t",
        "--json",
        "--s3-limit",
        "1",
        "2G",
        "--s3-limit",
        "99",
        "1T",
    ])?;
    let report = object(&output, 0)?;
    assert_eq!(field(&report, "/version")?, 1);
    assert_eq!(field(&report, "/destinations/0/sealed_latest")?, true);
    let stderr = String::from_utf8(output.stderr)?;
    for id in [1, 99] {
        let warning = format!("Destination {id} is not a configured S3 destination");
        assert!(stderr.contains(&warning), "{stderr}");
        assert!(
            field(&report, "/warnings")?
                .as_array()
                .context("warnings")?
                .contains(&json!(warning))
        );
        let result = fx.run(&["status", "t", "--json", "--s3-limit", &id.to_string(), "8M"])?;
        status(&result, 1)?;
        assert_eq!(result.stdout.as_slice(), b"");
    }
    for command in ["run", "status"] {
        for (id, bytes) in [
            ("1K", "10"),
            ("1", "3P"),
            ("1", "0G"),
            ("1", "16777216T"),
            ("1", "1.5G"),
        ] {
            let output = fx.run(&[command, "t", "--s3-limit", id, bytes])?;
            status(&output, 2)?;
            assert!(output.stderr.ends_with(b"\n"), "{output:?}");
        }
        let output = fx.run(&[
            command,
            "t",
            "--s3-limit",
            "1",
            "2G",
            "--s3-limit",
            "1",
            "3G",
        ])?;
        status(&output, 2)?;
        assert!(output.stderr.ends_with(b"\n"), "{output:?}");
    }
    Ok(())
}

#[test]
fn strict_a_missing_named_file_is_a_deletion_and_succeeds() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    status(&fx.run(&["run", "t", "--strict"])?, 0)?;
    fs::remove_file(&fx.source)?;
    let report = object(&fx.run(&["run", "t", "--strict", "--json"])?, 0)?;
    assert_eq!(field(&report, "/files/deleted")?, 1);
    assert_eq!(field(&report, "/files/unreadable")?, 0);
    assert_eq!(field(&report, "/destinations/0/sealed_latest")?, true);
    let help = String::from_utf8(fx.run(&["run", "--help"])?.stdout)?;
    assert!(
        help.contains("confirmed missing counts as deleted"),
        "{help}"
    );
    Ok(())
}

#[test]
fn strict_reports_unreadable_paths_alongside_a_failed_destination() -> Result<()> {
    let fx = Backup::new("file".into(), 2)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let away = fx.disks.first().context("first disk")?;
    fs::rename(away, fx.tmp.path().join("away"))?;
    fs::remove_file(&fx.source)?;
    fs::create_dir(&fx.source)?;
    let report = object(&fx.run(&["run", "t", "--strict", "--json"])?, 1)?;
    let reasons = field(&report, "/reasons")?.as_array().context("reasons")?;
    for why in [
        "Strict run found unreadable paths",
        "Disk destination is absent",
    ] {
        assert!(reasons.contains(&json!(why)), "{report}");
    }
    assert_eq!(
        field(&report, "/unreadable_paths")?,
        &sample(&[json!({"path": escaped_path(&fx.source)})])
    );
    Ok(())
}

#[test]
fn first_fill_of_an_added_disk_is_not_growth() -> Result<()> {
    for fill in [&["run", "t"][..], &["verify", "t", "--repair"]] {
        let fx = Backup::new("file".into(), 1)?;
        status(&fx.run(&["run", "t"])?, 0)?;
        let added = fx.config.with_file_name("added");
        status(
            &fx.command()
                .args(["edit", "t", "--to"])
                .arg(added)
                .output()?,
            0,
        )?;
        let output = fx.command().args(fill).arg("--json").output()?;
        let filled = object(&output, 0)?;
        if fill.first() == Some(&"run") {
            assert_eq!(
                field(&filled, "/destinations/1/capacity/growth_bytes")?,
                &Value::Null
            );
        }
        let report = object(&fx.run(&["status", "t", "--json"])?, 0)?;
        assert_eq!(field(&report, "/destinations/1/sealed_latest")?, true);
        assert_eq!(field(&report, "/destinations/1/packs/count")?, 1);
        assert_eq!(
            field(&report, "/destinations/1/capacity/growth_bytes")?,
            &Value::Null
        );
    }
    Ok(())
}

#[test]
fn new_explains_space_growth_and_run_and_status_warn_on_stderr() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    let disk = fx.disks.first().context("disk")?;
    let output = fx
        .command()
        .args(["new", "space", "-f"])
        .arg(&fx.source)
        .arg("--to")
        .arg(disk)
        .output()?;
    status(&output, 0)?;
    assert!(
        String::from_utf8(output.stdout)?
            .lines()
            .any(|line| line == "Every version is kept and storage grows with each run.")
    );
    status(&fx.run(&["run", "space"])?, 0)?;

    // Record a disk shortage without filling the test filesystem.
    let db = rusqlite::Connection::open(fx.config.join("space.db"))?;
    let marker: String = db.query_row("SELECT lower(hex(ident)) FROM Destinations", [], |row| {
        row.get(0)
    })?;
    fs::write(
        fx.config.join(".space.shortage"),
        serde_json::to_vec(&json!({
            marker: {"quota": false, "object_bytes": u64::MAX, "missing_bytes": null},
        }))?,
    )?;
    let warning = format!("Warning: {} is running low on space", escaped_path(disk));
    for command in ["run", "status"] {
        for quiet in [false, true] {
            let mut cli = fx.command();
            if quiet {
                cli.arg("-q");
            }
            let output = cli.args([command, "space"]).output()?;
            status(&output, 0)?;
            let stderr = String::from_utf8(output.stderr)?;
            assert!(
                stderr.contains(&warning) && stderr.contains("object did not fit"),
                "{stderr}"
            );
            assert!(!String::from_utf8(output.stdout)?.contains(&warning));
        }
    }
    Ok(())
}

#[test]
fn run_names_its_destination_directory_exclusion() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    let source = fx.source.parent().context("source directory")?;
    status(
        &fx.command()
            .args(["new", "nested", "--dir"])
            .arg(source)
            .arg("--to")
            .arg(source.join("disk"))
            .output()?,
        0,
    )?;
    let output = fx.run(&["run", "nested"])?;
    status(&output, 0)?;
    assert!(
        String::from_utf8(output.stdout)?
            .lines()
            .any(|line| line == "Backup destination directories excluded: 1.")
    );
    Ok(())
}

fn without_terminal(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: setsid is async-signal-safe and leaves the child without a
    // controlling terminal, regardless of how the test was launched.
    unsafe {
        command.pre_exec(|| {
            rustix::process::setsid()
                .map(|_| ())
                .map_err(std::io::Error::from)
        });
    }
}

#[test]
fn prune_with_work_requires_a_terminal_before_reading_packs() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    status(&fx.run(&["verify", "t", "--deep"])?, 0)?;
    let reads = fx.config.join("t.reads");
    let pending = fs::read(&reads)?;
    assert_ne!(pending.as_slice(), b"");
    let catalog = fx.config.join("t.db");
    let before = fs::read(&catalog)?;
    let pack = only_pack(fx.disks.first().context("disk")?)?;
    let mut bytes = fs::read(&pack)?;
    *bytes.last_mut().context("empty pack")? ^= 1;
    fs::write(&pack, bytes)?;

    for flags in [&[][..], &["--json"], &["-q"], &["-q", "--json"]] {
        let mut command = fx.command();
        command.args(["prune", "t", "--keep-last", "1"]).args(flags);
        without_terminal(&mut command);
        let output = command.output()?;
        status(&output, 1)?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("Cannot ask for prune confirmation"),
            "{stderr}"
        );
        if flags.contains(&"--json") {
            let report = serde_json::from_slice(&output.stdout)?;
            assert_eq!(field(&report, "/summary")?, &Value::Null);
        }
    }

    let output = fx.run(&["prune", "t", "--keep-last", "1", "--yes", "--json"])?;
    status(&output, 1)?;
    let report = serde_json::from_slice(&output.stdout)?;
    assert_eq!(field(&report, "/summary/content/planned_reads/0/packs")?, 1);
    assert_eq!(
        field(&report, "/summary/content/kept_content_verified")?,
        false
    );
    assert_eq!(fs::read(catalog)?, before);
    assert_eq!(fs::read(reads)?, pending);
    Ok(())
}

#[test]
fn prune_with_no_work_needs_no_terminal() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let mut command = fx.command();
    command.args(["prune", "t", "--keep-last", "1", "--json"]);
    without_terminal(&mut command);
    let output = command.output()?;
    status(&output, 0)?;
    assert_eq!(
        field(
            &serde_json::from_slice(&output.stdout)?,
            "/selection/removed_versions"
        )?,
        0
    );
    assert!(!String::from_utf8(output.stderr)?.contains("confirmation"));
    Ok(())
}

#[test]
fn prune_warns_once_per_path_when_every_whole_reading_would_go() -> Result<()> {
    let fx = Backup::new("a\n".into(), 1)?;
    let source = fx.source.parent().context("source directory")?;
    status(
        &fx.command()
            .args(["edit", "t", "--rm-file"])
            .arg(&fx.source)
            .arg("--dir")
            .arg(source)
            .output()?,
        0,
    )?;
    let names = ["a\n", "b", "c", "d", "e", "f", "kept-whole"];
    for name in names.into_iter().chain(["removed"]) {
        fs::write(source.join(name), b"whole bytes")?;
    }
    status(&fx.run(&["run", "t"])?, 0)?;
    fs::remove_file(source.join("removed"))?;
    for bytes in [b"second".as_slice(), b"third reading"] {
        for name in names.into_iter().chain(["never-whole"]) {
            fs::write(source.join(name), bytes)?;
        }
        status(&fx.run(&["run", "t"])?, 0)?;
    }
    let db = rusqlite::Connection::open(fx.config.join("t.db"))?;
    db.execute(
        "UPDATE Entries SET state = 1 WHERE kind = 'file' AND
           (first_version = 2 OR (first_version = 3 AND name != ?1))",
        [b"kept-whole".as_slice()],
    )?;
    drop(db);

    let path = escaped_path(&fx.source);
    let warning = "last whole reading of 6 file(s)";
    let args = ["prune", "t", "--keep-last", "2"];
    let preview = fx.command().args(args).arg("--dry-run").output()?;
    status(&preview, 0)?;
    let preview = String::from_utf8(preview.stdout)?;
    assert!(preview.contains(warning), "{preview}");
    assert!(preview.contains(&format!("{path}: keep version 1 with --keep-version 1")));
    assert!(!preview.contains("kept-whole: keep"));
    assert!(!preview.contains("never-whole: keep"));
    let quiet = fx.command().args(args).args(["-q", "--dry-run"]).output()?;
    status(&quiet, 0)?;
    assert_eq!(quiet.stdout, [] as [u8; 0]);
    assert!(String::from_utf8(quiet.stderr)?.contains(warning));
    let pinned = fx
        .command()
        .args([
            "prune",
            "t",
            "--keep-last",
            "1",
            "--keep-version",
            "1",
            "--dry-run",
        ])
        .output()?;
    status(&pinned, 0)?;
    let pinned = String::from_utf8(pinned.stdout)?;
    assert!(pinned.contains("Would remove version 2"));
    assert!(!pinned.contains("last whole reading"));

    let output = fx.command().args(args).args(["--yes", "--json"]).output()?;
    status(&output, 0)?;
    assert!(String::from_utf8(output.stderr)?.contains(warning));
    let report = serde_json::from_slice(&output.stdout)?;
    let expected: Vec<_> = names
        .iter()
        .take(5)
        .map(|name| json!({"path": escaped_path(&source.join(name)), "version": 1}))
        .collect();
    assert_eq!(
        field(&report, "/selection/last_whole_readings")?,
        &json!({"count": 6, "examples": expected})
    );
    assert_eq!(field(&report, "/summary/versions")?, 1);
    Ok(())
}

#[test]
fn a_failed_destination_and_an_absent_disk_have_different_results() -> Result<()> {
    let fx = Backup::new("file".into(), 2)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let [away, remaining] = fx.disks.as_slice() else {
        anyhow::bail!("two disks expected")
    };
    fs::rename(away, fx.tmp.path().join("away"))?;
    status(&fx.run(&["run", "t"])?, 1)?;
    let failed = object(&fx.run(&["run", "t", "--json"])?, 1)?;
    assert_eq!(field(&failed, "/ok")?, false);
    assert_eq!(field(&failed, "/finished")?, true);
    assert_eq!(field(&failed, "/version")?, 3);
    assert_eq!(
        field(&failed, "/destinations/0")?,
        &json!({
            "id": 1, "label": away, "kind": "filesystem",
            "state": "failed", "packs_stored": null, "holds_latest": null, "sealed_latest": null, "floor_generation": 1, "latest_sealed_version": 1,
            "reason": "Disk destination is absent", "catalog_code": null,
            "capacity": {
                "used_bytes": null, "available_bytes": null, "total_bytes": null, "threshold_bytes": null,
                "growth_bytes": null, "estimated_runs_left": null, "pressure": "unknown", "shortage": null,
            },
        })
    );
    status(&fx.run(&["run", "t", "--allow-absent"])?, 0)?;
    let absent = object(&fx.run(&["run", "t", "--allow-absent", "--json"])?, 0)?;
    assert_eq!(field(&absent, "/destinations/0/state")?, "absent");
    assert_eq!(field(&absent, "/destinations/0/latest_sealed_version")?, 1);
    assert_eq!(field(&absent, "/destinations/1/sealed_latest")?, true);
    for args in [
        &["verify", "t"][..],
        &["verify", "t", "--deep"],
        &["verify", "t", "--repair"],
    ] {
        status(&fx.run(args)?, 1)?;
        let report = object(&fx.command().args(args).arg("--json").output()?, 1)?;
        assert_unexamined(&report, 0, "Disk destination is absent", None)?;
        assert_eq!(field(&report, "/destinations/1/packs/checked")?, 1);
    }

    fs::rename(remaining, fx.tmp.path().join("remaining-away"))?;
    let report = object(&fx.run(&["verify", "t", "--deep", "--json"])?, 1)?;
    assert_unexamined(&report, 0, "Disk destination is absent", None)?;
    assert_unexamined(&report, 1, "Disk destination is absent", None)?;
    let report = object(&fx.run(&["run", "t", "--allow-absent", "--json"])?, 1)?;
    assert_eq!(
        field(&report, "/reasons")?,
        &json!(["No destination seals the recorded version"])
    );
    Ok(())
}

#[test]
fn unreadable_paths_keep_their_bytes_and_their_files_are_carried() -> Result<()> {
    let byte_name = OsString::from_vec(b"file\xff".to_vec());
    let fx = match Backup::new(byte_name, 1) {
        Err(error)
            if error.downcast_ref::<std::io::Error>().is_some_and(|err| {
                err.raw_os_error() == Some(rustix::io::Errno::ILSEQ.raw_os_error())
            }) =>
        {
            eprintln!("This filesystem refuses non-UTF-8 names");
            Backup::new("file\\escaped".into(), 1)?
        }
        other => other?,
    };
    status(&fx.run(&["run", "t"])?, 0)?;
    if rustix::process::geteuid().is_root() {
        fs::rename(
            fx.source.parent().context("parent directory")?,
            fx.tmp.path().join("away"),
        )?;
    } else {
        fs::set_permissions(&fx.source, fs::Permissions::from_mode(0o000))?;
    }
    status(&fx.run(&["run", "t", "--rehash"])?, 0)?;
    let report = object(&fx.run(&["run", "t", "--rehash", "--json"])?, 0)?;
    assert_eq!(field(&report, "/files/unreadable")?, 1);
    assert_eq!(field(&report, "/files/carried")?, 1);
    assert_eq!(
        field(&report, "/unreadable_paths")?,
        &sample(&[json!({
            "path": escaped_path(&fx.source),
            "bytes": hex::encode(fx.source.as_os_str().as_encoded_bytes()),
        })])
    );
    Ok(())
}

#[test]
fn unreadable_directory_warns_and_keeps_status_unhealthy_until_read_again() -> Result<()> {
    if rustix::process::geteuid().is_root() {
        return Ok(());
    }
    for missing_mount in [false, true] {
        check_unreadable_directory(missing_mount)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn run_with_unreadable_directory_writes_json_when_stderr_is_full() -> Result<()> {
    if rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let fx = Backup::new("file".into(), 1)?;
    let tree = fx.source.parent().context("source parent")?;
    let locked = tree.join("locked");
    fs::create_dir(&locked)?;
    status(
        &fx.command().args(["edit", "t", "-d"]).arg(tree).output()?,
        0,
    )?;
    for (strict, exit, version) in [(false, 0, 1), (true, 3, 2)] {
        let mut command = fx.command();
        command
            .args(["run", "t", "--json"])
            .args(strict.then_some("--strict"))
            .stderr(fs::OpenOptions::new().write(true).open("/dev/full")?);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000))?;
        let output = command.output();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700))?;
        let report = object(&output?, exit)?;
        assert_eq!(field(&report, "/finished")?, true);
        assert_eq!(field(&report, "/version")?, version);
        assert_eq!(field(&report, "/destinations/0/sealed_latest")?, true);
        assert_eq!(
            field(&report, "/unreadable_paths")?,
            &sample(&[json!({"path": escaped_path(&locked)})])
        );
    }
    let mut command = fx.command();
    command
        .args(["run", "t", "--strict"])
        .stdout(closed_stream()?);
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000))?;
    let output = command.output();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700))?;
    let output = output?;
    status(&output, 3)?;
    let stderr = String::from_utf8(output.stderr)?;
    assert!(
        stderr.contains("the strict run found unreadable paths"),
        "{stderr}"
    );
    assert!(SqliteCatalog::open_to_read(&fx.config.join("t.db"))?.is_completed_version(3)?);
    Ok(())
}

fn check_unreadable_directory(missing_mount: bool) -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    let tree = fx.tmp.path().canonicalize()?.join("tree");
    fs::create_dir(&tree)?;
    let raw = tree.join(OsString::from_vec(b"locked\xff".to_vec()));
    let locked = match fs::create_dir(&raw) {
        Ok(()) => raw,
        Err(err) if err.raw_os_error() == Some(rustix::io::Errno::ILSEQ.raw_os_error()) => {
            eprintln!("This filesystem refuses non-UTF-8 names");
            let escaped = tree.join("locked\\name");
            fs::create_dir(&escaped)?;
            escaped
        }
        Err(err) => return Err(err.into()),
    };
    let old = locked.join("old");
    let new = locked.join("new");
    let mount = tree.join("mount");
    fs::create_dir(&mount)?;
    fs::write(&old, b"previous")?;
    fs::write(mount.join("data"), b"mounted data")?;
    status(
        &fx.command().args(["edit", "t", "-d"]).arg(&tree).output()?,
        0,
    )?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let db = fx.config.join("t.db");
    if missing_mount {
        rusqlite::Connection::open(&db)?.execute(
            "INSERT INTO MountPoints (version_id, path, dev, ino) VALUES (1, ?1, 7, 2)",
            [mount.as_os_str().as_encoded_bytes()],
        )?;
    }
    fs::write(&old, b"changed while inaccessible")?;
    fs::write(&new, b"added while inaccessible")?;
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000))?;
    let run = || -> Result<_> {
        let quiet = fx.run(&["-q", "run", "t"])?;
        let json = fx.run(&["-q", "run", "t", "--json"])?;
        let log = fx.config.join("t-skipped_files.log");
        let real_log = fs::read(&log)?;
        let dry = fx.run(&["run", "t", "--dry-run"])?;
        status(&dry, 0)?;
        assert_eq!(fs::read(&log)?, real_log);
        Ok((quiet, json, log, real_log))
    };
    let outputs = run();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700))?;
    let (quiet, json_run, log, real_log) = outputs?;
    status(&quiet, 0)?;
    assert_eq!(quiet.stdout, [] as [u8; 0]);
    assert_unreadable_report(
        &fx,
        &quiet,
        &json_run,
        &locked,
        missing_mount.then_some(&mount),
    )?;

    let catalog = SqliteCatalog::open_to_read(&db)?;
    let old_hash = |version| -> Result<_> {
        Ok(catalog
            .restore_entries(version)?
            .into_iter()
            .find(|entry| entry.path == old)
            .context("old file missing from version")?
            .hash)
    };
    assert_eq!(old_hash(1)?, old_hash(3)?);
    assert!(
        !catalog
            .restore_entries(3)?
            .iter()
            .any(|entry| entry.path == new)
    );
    // A clean preview also leaves the previous log and status in place.
    let mut preview = fx.command();
    preview.args(["run", "t", "--dry-run"]);
    if missing_mount {
        preview.arg("--accept-unmounted").arg(&mount);
    }
    status(&preview.output()?, 0)?;
    assert_eq!(fs::read(&log)?, real_log);
    status(&fx.run(&["-q", "status", "t"])?, 1)?;
    drop(catalog);

    let mut recovered = fx.command();
    recovered.args(["run", "t"]);
    if missing_mount {
        recovered.arg("--accept-unmounted").arg(&mount);
    }
    status(&recovered.output()?, 0)?;
    let report = object(&fx.run(&["status", "t", "--json", "--max-age", "1h"])?, 0)?;
    assert_eq!(field(&report, "/unreadable_paths")?, &sample(&[]));
    assert_eq!(field(&report, "/latest/version")?, 4);
    assert!(
        SqliteCatalog::open_to_read(&db)?
            .restore_entries(4)?
            .iter()
            .any(|entry| entry.path == new)
    );

    assert_known_skip_is_quiet(&fx, &log)
}

fn assert_known_skip_is_quiet(fx: &Backup, log: &Path) -> Result<()> {
    fs::remove_file(&fx.source)?;
    let skipped = fx.run(&["-q", "run", "t"])?;
    status(&skipped, 0)?;
    assert!(
        skipped.stdout.is_empty()
            && without_disk_space_warning(&skipped.stderr, &fx.disks)?.is_empty(),
        "{skipped:?}"
    );
    assert!(log.is_file());
    Ok(())
}

fn assert_unreadable_report(
    fx: &Backup,
    quiet: &Output,
    json_run: &Output,
    locked: &Path,
    mount: Option<&Path>,
) -> Result<()> {
    let mut paths = vec![json!({
        "path": escaped_path(locked),
        "bytes": hex::encode(locked.as_os_str().as_encoded_bytes()),
    })];
    if let Some(mount) = mount {
        paths.push(json!({"path": escaped_path(mount)}));
    }
    for output in [quiet, json_run] {
        let warning = without_disk_space_warning(&output.stderr, &fx.disks)?;
        assert_eq!(warning.matches("Warning:").count(), 1, "{warning}");
        assert!(
            warning.contains(&format!("Could not read {}", paths.len())),
            "{warning}"
        );
        assert!(warning.contains(&escaped_path(locked)), "{warning}");
        assert!(warning.contains("backed up before is kept"), "{warning}");
        assert!(warning.contains("new files there are missing"), "{warning}");
        assert!(
            warning.contains(".backupignore") && warning.contains("--rm-file"),
            "{warning}"
        );
        assert!(
            warning.contains(&escaped_path(&fx.config.join("t-skipped_files.log"))),
            "{warning}"
        );
    }
    let paths = sample(&paths);
    assert_eq!(field(&object(json_run, 0)?, "/unreadable_paths")?, &paths);
    let report = object(&fx.run(&["status", "t", "--json", "--max-age", "1h"])?, 1)?;
    assert_eq!(field(&report, "/schema")?, 3);
    assert_eq!(
        report.pointer("/destinations/0/catalog/credit_withdrawn"),
        None
    );
    assert_eq!(field(&report, "/given_up_paths")?, &sample(&[]));
    assert_eq!(field(&report, "/unreadable_paths")?, &paths);
    let reasons = field(&report, "/reasons")?.as_array().context("reasons")?;
    assert_eq!(reasons.len(), 1 + usize::from(mount.is_some()));
    assert!(reasons.iter().any(|reason| {
        reason.as_str().is_some_and(|reason| {
            reason.contains("could not read 1 path")
                && reason.contains(&escaped_path(locked))
                && reason.contains(".backupignore")
                && reason.contains("--rm-file")
        })
    }));
    let text = fx.run(&["status", "t", "--max-age", "1h"])?;
    status(&text, 1)?;
    let text = String::from_utf8(text.stdout)?;
    assert_eq!(text.matches(&escaped_path(locked)).count(), 1, "{text}");
    if let Some(mount) = mount {
        assert_eq!(text.matches(&escaped_path(mount)).count(), 1, "{text}");
        assert!(reasons.contains(&json!(format!(
            "Latest version carried entries for missing mounts at or around: {}",
            escaped_path(mount)
        ))));
    }
    assert_eq!(text.contains("missing mounts"), mount.is_some(), "{text}");

    Ok(())
}

#[test]
fn only_an_explicit_metadata_run_records_a_version_without_a_destination() -> Result<()> {
    for disks in [0, 1] {
        let fx = Backup::new("file".into(), disks)?;
        let db = fx.config.join("t.db");
        if disks == 1 {
            status(&fx.run(&["run", "t"])?, 0)?;
            let connection = rusqlite::Connection::open(&db)?;
            let ident: [u8; 16] = connection.query_row(
                "SELECT ident FROM Destinations WHERE dest_id = 1",
                [],
                |row| row.get(0),
            )?;
            connection.execute(
                "UPDATE Destinations SET kind = 'detached', target = ?1 WHERE dest_id = 1",
                [DestinationKind::detached_target_of(
                    DestinationKind::Filesystem,
                    &ident,
                )],
            )?;
        }
        let version = || SqliteCatalog::open_to_read(&db)?.latest_version();
        let before = version()?;
        let log = fx.config.join("t-skipped_files.log");
        fs::write(&log, b"previous log")?;
        let declined = fx.run(&["-q", "run", "t"])?;
        status(&declined, 1)?;
        assert_eq!(declined.stdout, [] as [u8; 0]);
        assert!(String::from_utf8(declined.stderr)?.contains("backup edit t --to PATH"));
        let report = object(&fx.run(&["run", "t", "--json", "--allow-absent"])?, 1)?;
        assert_eq!(field(&report, "/version")?, &Value::Null);
        assert_eq!(field(&report, "/files")?, &Value::Null);
        assert_eq!(field(&report, "/finished")?, false);
        assert!(
            field(&report, "/reasons/0")?
                .as_str()
                .context("reason")?
                .contains("No destination")
        );
        status(&fx.run(&["run", "t", "--dry-run"])?, 0)?;
        assert_eq!(version()?, before);
        assert_eq!(fs::read(&log)?, b"previous log");

        if disks == 0 {
            let blocked = object(&fx.run(&["run", "t", "--metadata-only", "--json"])?, 1)?;
            assert_eq!(field(&blocked, "/version")?, &Value::Null);
            assert!(
                !field(&blocked, "/finished")?
                    .as_bool()
                    .context("finished flag")?
            );
            assert_eq!(version()?, before);
            fs::write(&fx.source, b"")?;
        }
        let kept = object(&fx.run(&["run", "t", "--metadata-only", "--json"])?, 0)?;
        assert_eq!(field(&kept, "/packs_stored")?, 0);
        let latest = before.unwrap_or(0) + 1;
        assert_eq!(version()?, Some(latest));

        status(
            &fx.command()
                .args(["edit", "t", "--to"])
                .arg(fx.tmp.path().canonicalize()?.join("added"))
                .output()?,
            0,
        )?;
        let output = fx.run(&["run", "t", "--metadata-only", "--json"])?;
        let refused = object(&output, 1)?;
        assert_eq!(field(&refused, "/version")?, &Value::Null);
        assert_eq!(field(&refused, "/destinations")?, &json!([]));
        assert!(
            field(&refused, "/reasons/0")?
                .as_str()
                .context("reason")?
                .contains("Run without --metadata-only")
        );
        assert!(String::from_utf8(output.stderr)?.contains("Run without --metadata-only"));
        assert_eq!(version()?, Some(latest));
        status(&fx.run(&["run", "t"])?, 0)?;
        assert_eq!(version()?, Some(latest + 1));
    }
    Ok(())
}

#[test]
fn verify_json_golden() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    let run = object(&fx.run(&["run", "t", "--json"])?, 0)?;
    let code = catalog_code(&run, 0)?;
    status(&fx.run(&["verify", "t"])?, 0)?;
    let [disk] = fx.disks.as_slice() else {
        anyhow::bail!("one disk expected")
    };
    let bytes = fs::metadata(only_pack(disk)?)?.len();
    let namespace = only_entry(disk)?;
    let checked = 1
        + file_count(&namespace.join("catalog-pieces"))?
        + file_count(&namespace.join("catalog-manifests"))?;
    let report = object(
        &fx.command()
            .args(["-q", "verify", "t", "--json"])
            .env("RUST_LOG", "backup=debug")
            .output()?,
        0,
    )?;
    assert_eq!(
        report,
        json!({
            "schema": 1, "name": "t", "ok": true, "finished": true, "reasons": [], "depth": "size",
            "part": null, "partial": false, "repair": false, "writer_file": "used", "given_up": [],
            "troubles": 0, "unqueued_pack_reads": 0, "unrecoverable_contents": null, "unreadable_sources": null,
            "destinations": [{
                "id": 1, "label": disk, "kind": "filesystem", "refused": false,
                "state": "stored", "latest_sealed_version": 1,
                "reason": null, "owed_chunks": 0, "catalog_code": code.to_text()?, "signature_warning": null,
                "packs": {"checked": 1, "size_only": {"copies": 1, "bytes": bytes},
                    "read": {"copies": 0, "bytes": 0}, "issues": no_issues(), "repaired": null},
                "catalog": {"head": "current", "generation": 1, "checked": checked,
                    "issues": no_issues(), "republished": null, "gap": null},
            }],
        })
    );
    Ok(())
}

#[test]
fn verify_deep_part_damage_and_repair_have_matching_exit_statuses() -> Result<()> {
    let fx = Backup::new("file".into(), 2)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let [disk, other] = fx.disks.as_slice() else {
        anyhow::bail!("two disks expected")
    };
    let pack = only_pack(disk)?;
    let other = only_pack(other)?;
    let intact = fs::read(&pack)?;
    let mut damaged = intact.clone();
    *damaged.last_mut().context("a nonempty pack")? ^= 1;
    fs::write(&pack, &damaged)?;
    status(&fx.run(&["verify", "t", "--deep"])?, 1)?;
    let report = object(&fx.run(&["verify", "t", "--deep", "--json"])?, 1)?;
    assert_eq!(field(&report, "/ok")?, false);
    assert_eq!(field(&report, "/destinations/0/state")?, "failed");
    assert_eq!(field(&report, "/destinations/0/latest_sealed_version")?, 1);
    assert_eq!(field(&report, "/destinations/1/state")?, "stored");
    assert_eq!(
        field(&report, "/destinations/0/packs/issues/damaged")?,
        &sample(&[json!({"path": escaped_path(&pack)})])
    );
    let name = pack
        .file_name()
        .and_then(|name| name.to_str())
        .context("pack name")?;
    let hash = backup::storage::PackHash::from_name(name).context("pack hash")?;
    let low = hash.as_bytes().get(7).context("eighth byte")? & 1;
    for (part, code) in [(1 + low, 1), (2 - low, 0)] {
        let fraction = format!("{part}/2");
        status(
            &fx.run(&["verify", "t", "--deep", "--part", &fraction])?,
            code,
        )?;
        let report = object(
            &fx.run(&["verify", "t", "--deep", "--part", &fraction, "--json"])?,
            code,
        )?;
        assert_eq!(field(&report, "/part")?, &json!({"part": part, "of": 2}));
        assert_eq!(field(&report, "/partial")?, true);
        assert_eq!(field(&report, "/destinations/0/packs/read/copies")?, code);
        assert_eq!(
            field(&report, "/destinations/0/state")?,
            if code == 0 { "stored" } else { "failed" }
        );
    }
    fs::write(&pack, &intact)?;
    fs::remove_file(&other)?;
    // The text repair and JSON repair each encounter a missing recorded copy.
    status(&fx.run(&["verify", "t", "--repair"])?, 0)?;
    fs::remove_file(&pack)?;
    let report = object(&fx.run(&["verify", "t", "--repair", "--json"])?, 0)?;
    assert_eq!(field(&report, "/repair")?, true);
    assert_eq!(field(&report, "/destinations/0/state")?, "stored");
    assert_eq!(field(&report, "/destinations/0/latest_sealed_version")?, 1);
    assert_eq!(field(&report, "/destinations/0/packs/repaired")?, 1);
    assert_eq!(
        field(&report, "/destinations/0/packs/issues/missing/count")?,
        1
    );
    assert_eq!(field(&report, "/destinations/0/owed_chunks")?, 0);
    Ok(())
}

#[test]
fn verify_reports_a_lost_publication_and_its_repair() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let [disk] = fx.disks.as_slice() else {
        anyhow::bail!("one disk expected")
    };
    let manifest = only_entry(&only_entry(&only_entry(disk)?.join("catalog-manifests"))?)?;
    fs::remove_file(&manifest)?;
    status(&fx.run(&["verify", "t", "--deep"])?, 1)?;
    let report = object(&fx.run(&["verify", "t", "--deep", "--json"])?, 1)?;
    assert_eq!(field(&report, "/destinations/0/catalog/gap")?, "lost");
    assert_eq!(
        field(&report, "/destinations/0/catalog/issues/missing")?,
        &sample(&[json!({"path": escaped_path(&manifest)})])
    );
    let repaired = object(
        &fx.run(&["verify", "t", "--repair", "--deep", "--json"])?,
        0,
    )?;
    assert_eq!(
        field(&repaired, "/destinations/0/catalog/republished")?,
        true
    );
    status(&fx.run(&["verify", "t", "--deep"])?, 0)?;
    Ok(())
}

/// The newest head is gone from a disk: the repair refuses to write there and
/// still tells all it did, `status` is not ok from then on, prune deletes
/// nothing, and with the head put back the next run sets everything right.
#[test]
fn a_lost_head_is_told_by_the_repair_and_by_status_until_it_is_settled() -> Result<()> {
    for disks in [1, 2] {
        let fx = Backup::new(OsString::from("one file"), disks)?;
        status(&fx.run(&["run", "t"])?, 0)?;
        fs::write(&fx.source, b"other content")?;
        status(&fx.run(&["run", "t"])?, 0)?;
        let lost = fx.disks.first().context("a disk")?;
        let term = only_entry(&only_entry(lost)?.join("heads"))?;
        let mut heads: Vec<_> = fs::read_dir(term)?
            .map(|entry| Ok(entry?.path()))
            .collect::<Result<_>>()?;
        heads.sort();
        let head = heads.pop().context("a head")?;
        assert_eq!(heads.len(), 1);
        let away = fx.tmp.path().join("away");
        fs::rename(&head, &away)?;

        // A check records nothing.
        status(&fx.run(&["verify", "t"])?, 1)?;
        status(&fx.run(&["status", "t"])?, 0)?;

        let repair = fx.run(&["verify", "t", "--repair"])?;
        status(&repair, 1)?;
        let told = String::from_utf8(repair.stdout)?;
        assert!(
            told.contains(&format!("across {disks} destination(s)"))
                && told.contains("head of generation 2 is gone")
                && told.contains(": not admitted (see below)"),
            "{told}"
        );
        assert_eq!(told.contains("generation 3 (version 2)"), disks == 2);
        assert_eq!(told.contains("Catalog code backup-catalog-3-"), disks == 2);

        let why = String::from_utf8(repair.stderr)?;
        assert!(
            why.contains("Destination is behind its recorded floor"),
            "{why}"
        );

        let report = object(&fx.run(&["status", "t", "--json"])?, 1)?;
        for (index, sealed) in [false, true].into_iter().enumerate().take(disks) {
            let latest = field(
                &report,
                &format!("/destinations/{index}/latest_sealed_version"),
            )?;
            let expected = if sealed { json!(2) } else { Value::Null };
            assert_eq!(*latest, expected, "{report}");
            let catalog = field(&report, &format!("/destinations/{index}/catalog"))?;
            assert_eq!(
                *field(catalog, "/fresh_publication_required")?,
                json!(!sealed)
            );
            let floor = if sealed { 3 } else { 2 };
            assert_eq!(*field(catalog, "/floor_generation")?, json!(floor));
        }
        let stored = || -> Result<Vec<_>> { fx.disks.iter().map(|disk| contents(disk)).collect() };
        let before = stored()?;
        status(&fx.run(&["prune", "t", "--keep-last", "1", "--yes"])?, 1)?;
        assert!(before == stored()?, "the refused prune changed a disk");
        status(&fx.run(&["view", "t", "--version", "1"])?, 0)?;

        fs::rename(&away, &head)?;
        status(&fx.run(&["run", "t"])?, 0)?;
        status(&fx.run(&["status", "t"])?, 0)?;
        status(&fx.run(&["verify", "t", "--deep"])?, 0)?;
    }
    Ok(())
}

/// A repair that a destination refuses tells why, and what else is wrong; one
/// that stops before its work is done prints no report that looks complete.
#[test]
fn a_repair_tells_every_reason_and_reports_only_finished_work() -> Result<()> {
    let fx = Backup::new(OsString::from("one file"), 2)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let [first, second] = fx.disks.as_slice() else {
        anyhow::bail!("two disks");
    };
    // The marker of one is gone, and a pack of the other.
    fs::remove_file(only_entry(first)?.join("destination"))?;
    fs::remove_file(only_pack(second)?)?;
    fs::remove_file(&fx.source)?;
    let repair = fx.run(&["verify", "t", "--repair"])?;
    status(&repair, 1)?;
    let (told, why) = (
        String::from_utf8(repair.stdout)?,
        String::from_utf8(repair.stderr)?,
    );
    assert!(told.contains("Gone or damaged pack copies: 1."), "{told}");
    assert!(told.contains(": not admitted (see below)"), "{told}");
    assert!(
        why.contains("marker") && why.contains(&escaped_path(first)),
        "{why}"
    );

    // JSON tells the same: the work is done, and why it failed is told.
    let fx = Backup::new(OsString::from("one file"), 2)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let first = fx.disks.first().context("a disk")?;
    fs::remove_file(only_entry(first)?.join("destination"))?;
    let repair = fx.run(&["verify", "t", "--repair", "--json"])?;
    let report = object(&repair, 1)?;
    assert_eq!(*field(&report, "/finished")?, json!(true));
    assert_eq!(*field(&report, "/destinations/0/refused")?, json!(true));
    assert_eq!(*field(&report, "/destinations/1/state")?, json!("stored"));
    let why = String::from_utf8(repair.stderr)?;
    assert!(
        why.contains("marker") && why.contains(&escaped_path(first)),
        "{why}"
    );

    // Nothing can be staged: the repair stops before it publishes.
    let fx = Backup::new(OsString::from("one file"), 1)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let disk = fx.disks.first().context("a disk")?;
    let mut manifests = only_entry(disk)?.join("catalog-manifests");
    while manifests.is_dir() {
        manifests = only_entry(&manifests)?;
    }
    fs::remove_file(manifests)?;
    let images = fx.config.join("t.images");
    fs::remove_dir_all(&images)?;
    fs::write(&images, b"in the way")?;
    let repair = fx.run(&["verify", "t", "--repair"])?;
    status(&repair, 1)?;
    assert_eq!(String::from_utf8(repair.stdout)?, "");
    let why = String::from_utf8(repair.stderr)?;
    assert!(
        why.contains("objects of the published catalog: 1 gone") && why.contains("t.images"),
        "{why}"
    );
    status(&fx.run(&["status", "t"])?, 1)?;
    Ok(())
}

/// A repair that an error stops early still tells what it had found at every
/// destination, marked as incomplete, as its JSON report does.
#[test]
fn a_stopped_repair_tells_what_it_had_found() -> Result<()> {
    let fx = Backup::new(OsString::from("one file"), 2)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let [first, second] = fx.disks.as_slice() else {
        anyhow::bail!("two disks");
    };
    fs::remove_file(only_entry(first)?.join("destination"))?;
    let mut manifest = only_entry(second)?.join("catalog-manifests");
    while manifest.is_dir() {
        manifest = only_entry(&manifest)?;
    }
    fs::remove_file(manifest)?;
    let images = fx.config.join("t.images");
    fs::remove_dir_all(&images)?;
    fs::write(&images, b"in the way")?;

    for quiet in [false, true] {
        let mut cli = fx.command();
        if quiet {
            cli.arg("-q");
        }
        let repair = cli.args(["verify", "t", "--repair"]).output()?;
        status(&repair, 1)?;
        assert_eq!(String::from_utf8(repair.stdout)?, "");
        let why = String::from_utf8(repair.stderr)?;
        for part in [
            "The repair stopped before its end. It had not looked at everything",
            "marker",
            &escaped_path(first),
            "objects of the published catalog: 1 gone",
            "t.images",
        ] {
            assert!(why.contains(part), "{part} is not in {why}");
        }
        assert!(!why.contains("Catalog code"), "{why}");
    }
    let report = object(&fx.run(&["verify", "t", "--repair", "--json"])?, 1)?;
    assert_eq!(*field(&report, "/finished")?, json!(false));
    Ok(())
}

/// What nothing can supply is told as well when the repair stops after it.
#[test]
fn a_stopped_repair_tells_what_is_lost_for_good() -> Result<()> {
    let fx = Backup::new(OsString::from("one file"), 1)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    fs::remove_file(only_pack(fx.disks.first().context("a disk")?)?)?;
    fs::remove_file(&fx.source)?;
    let images = fx.config.join("t.images");
    fs::remove_dir_all(&images)?;
    fs::write(&images, b"in the way")?;
    let repair = fx.run(&["verify", "t", "--repair"])?;
    status(&repair, 1)?;
    let why = String::from_utf8(repair.stderr)?;
    for part in [
        "recorded pack copies: 1 gone",
        "1 chunk(s) missing",
        "1 content(s) no copy can supply",
        "1 source file(s) that could not be read",
        "t.images",
    ] {
        assert!(why.contains(part), "{part} is not in {why}");
    }
    Ok(())
}

/// A saved limit that is exceeded is told by `run` and `status` alike, also
/// quietly and in the JSON reports, and fails neither.
#[test]
fn a_saved_size_limit_is_told_by_every_way_to_ask() -> Result<()> {
    let fx = Backup::new(OsString::from("one file"), 1)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    for (limit, told) in [("1", true), ("1T", false)] {
        status(&fx.run(&["edit", "t", "--size-limit", "1", limit])?, 0)?;
        for command in ["run", "status"] {
            for options in [&[][..], &["-q"], &["--json"], &["-q", "--json"]] {
                let output = fx.run(&[&[command, "t"], options].concat())?;
                status(&output, 0)?;
                let stderr = String::from_utf8(output.stderr.clone())?;
                let warnings = stderr.matches("size limit on record").count();
                assert_eq!(
                    warnings,
                    usize::from(told),
                    "{command} {options:?}: {stderr}"
                );
                if options.contains(&"--json") {
                    let report = object(&output, 0)?;
                    let warnings = report.get("size_limit_warnings");
                    assert_eq!(warnings.is_some(), told, "{report}");
                }
            }
        }
    }
    Ok(())
}

#[test]
fn verify_counts_paths_it_cannot_read() -> Result<()> {
    if rustix::process::geteuid().is_root() {
        eprintln!("Run unprivileged to test pack read denials");
        return Ok(());
    }
    let fx = Backup::new("file".into(), 1)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let [disk] = fx.disks.as_slice() else {
        anyhow::bail!("one disk expected")
    };
    let pack = only_pack(disk)?;
    fs::set_permissions(&pack, fs::Permissions::from_mode(0o000))?;
    status(&fx.run(&["verify", "t", "--deep"])?, 1)?;
    let report = object(&fx.run(&["verify", "t", "--deep", "--json"])?, 1)?;
    assert_eq!(
        field(&report, "/destinations/0/packs/issues/unreadable")?,
        &sample(&[json!({"path": escaped_path(&pack)})])
    );
    assert_eq!(field(&report, "/destinations/0/owed_chunks")?, &Value::Null);
    Ok(())
}

#[test]
fn a_run_stopped_after_admission_reports_no_version() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    fs::create_dir(fx.config.join("t-skipped_files.log"))?;
    status(&fx.run(&["run", "t"])?, 1)?;
    let report = object(&fx.run(&["run", "t", "--json"])?, 1)?;
    assert_eq!(field(&report, "/version")?, &Value::Null);
    assert_eq!(field(&report, "/changed")?, &Value::Null);
    assert_eq!(field(&report, "/completed_at")?, &Value::Null);
    assert_eq!(field(&report, "/finished")?, false);
    assert_eq!(field(&report, "/ok")?, false);
    assert_eq!(
        field(&report, "/destinations/0/packs_stored")?,
        &Value::Null
    );
    assert_eq!(field(&report, "/files")?, &Value::Null);
    assert_eq!(field(&report, "/excluded_cache_paths")?, &Value::Null);
    assert_eq!(
        field(&report, "/reasons")?,
        &json!(["Scan could not be prepared"])
    );
    Ok(())
}

#[test]
fn json_preflight_failures_match_text_and_produce_no_document() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    for args in [&["run", "missing"][..], &["verify", "missing"]] {
        status(&fx.run(args)?, 1)?;
        let output = fx.command().args(args).arg("--json").output()?;
        status(&output, 1)?;
        assert!(output.stdout.is_empty(), "{output:?}");
    }
    let lock = CatalogLock::try_acquire(&fx.config, "t")?;
    for args in [&["run", "t"][..], &["verify", "t", "--repair"]] {
        status(&fx.run(args)?, 75)?;
        let output = fx.command().args(args).arg("--json").output()?;
        status(&output, 75)?;
        assert!(output.stdout.is_empty(), "{output:?}");
    }
    drop(lock);
    fs::write(fx.config.join("t.writer"), b"invalid writer file")?;
    for args in [&["run", "t"][..], &["verify", "t", "--repair"]] {
        status(&fx.run(args)?, 1)?;
        let output = fx.command().args(args).arg("--json").output()?;
        status(&output, 1)?;
        assert!(output.stdout.is_empty(), "{output:?}");
    }
    for args in [
        &["run", "t", "--json", "--dry-run"][..],
        &["verify", "t", "--json", "--protection"],
        &["verify", "t", "--json", "--version", "1"],
    ] {
        let output = fx.run(args)?;
        status(&output, 2)?;
        assert!(output.stdout.is_empty(), "{output:?}");
    }
    Ok(())
}

fn assert_unexamined(document: &Value, id: usize, reason: &str, head: Option<&str>) -> Result<()> {
    let site = field(document, &format!("/destinations/{id}"))?;
    assert_eq!(field(site, "/reason")?, reason);
    let catalog = head.map(|head| {
        json!({
            "head": head, "generation": null, "checked": null, "issues": null,
            "republished": null, "gap": null,
        })
    });
    assert_eq!(field(site, "/catalog")?, &json!(catalog));
    for pointer in [
        "/packs",
        "/owed_chunks",
        "/catalog_code",
        "/signature_warning",
    ] {
        assert_eq!(field(site, pointer)?, &Value::Null, "{site}");
    }
    Ok(())
}

#[test]
fn a_missing_source_directory_explains_why_the_run_stopped() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    let source = fx.source.parent().context("source directory")?;
    status(
        &fx.command()
            .args(["edit", "t", "-d"])
            .arg(source)
            .output()?,
        0,
    )?;
    fs::rename(source, fx.tmp.path().join("source-away"))?;
    status(&fx.run(&["run", "t"])?, 1)?;
    let report = object(&fx.run(&["run", "t", "--json"])?, 1)?;
    assert_eq!(
        field(&report, "/reasons")?,
        &json!(["Source directory is missing"])
    );
    assert_eq!(field(&report, "/version")?, &Value::Null);
    assert_eq!(field(&report, "/finished")?, false);
    Ok(())
}

#[test]
fn publication_failure_reports_the_already_committed_version() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    let connection = rusqlite::Connection::open(fx.config.join("t.db"))?;
    connection.execute_batch(
        "CREATE TRIGGER reject_publication BEFORE INSERT ON Format1Publications
         BEGIN SELECT RAISE(ABORT, 'injected publication error'); END;",
    )?;
    drop(connection);
    status(&fx.run(&["run", "t"])?, 1)?;
    let output = fx.run(&["run", "t", "--json"])?;
    let report = object(&output, 1)?;
    assert_eq!(
        field(&report, "/reasons")?,
        &json!(["Catalog publication did not finish"])
    );
    assert_eq!(field(&report, "/version")?, 2);
    assert_eq!(field(&report, "/finished")?, false);
    assert!(field(&report, "/completed_at")?.is_string());
    assert_eq!(field(&report, "/destinations/0/holds_latest")?, true);
    assert_eq!(field(&report, "/destinations/0/sealed_latest")?, false);
    assert_eq!(field(&report, "/destinations/0/state")?, "behind");
    assert!(!String::from_utf8(output.stdout)?.contains("injected publication error"));
    let status_report: Value = serde_json::from_slice(&fx.run(&["status", "t", "--json"])?.stdout)?;
    assert_eq!(field(&status_report, "/latest/version")?, 2);
    Ok(())
}

#[test]
fn detached_destination_has_no_observations() -> Result<()> {
    let fx = Backup::new("file".into(), 2)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let connection = rusqlite::Connection::open(fx.config.join("t.db"))?;
    let ident: [u8; 16] = connection.query_row(
        "SELECT ident FROM Destinations WHERE dest_id = 1",
        [],
        |row| row.get(0),
    )?;
    let target = DestinationKind::detached_target_of(DestinationKind::Filesystem, &ident);
    connection.execute(
        "UPDATE Destinations SET kind = 'detached', target = ?1 WHERE dest_id = 1",
        [target],
    )?;
    drop(connection);
    let status_report: Value = serde_json::from_slice(&fx.run(&["status", "t", "--json"])?.stdout)?;
    let run = object(&fx.run(&["run", "t", "--json"])?, 0)?;
    assert_eq!(field(&run, "/destinations/0/state")?, "detached");
    for pointer in ["/id", "/label", "/kind"] {
        let pointer = format!("/destinations/0{pointer}");
        assert_eq!(field(&run, &pointer)?, field(&status_report, &pointer)?);
    }
    assert_eq!(field(&run, "/destinations/0/packs_stored")?, &Value::Null);
    assert_eq!(field(&run, "/destinations/0/holds_latest")?, &Value::Null);
    assert_eq!(field(&run, "/destinations/0/sealed_latest")?, &Value::Null);
    let verify = object(&fx.run(&["verify", "t", "--json"])?, 0)?;
    assert_unexamined(&verify, 0, "Destination is detached", None)?;
    assert_eq!(field(&verify, "/destinations/0/refused")?, false);
    assert_eq!(field(&verify, "/destinations/0/kind")?, "detached");
    assert_eq!(field(&verify, "/destinations/0/state")?, "detached");
    assert_eq!(
        field(&verify, "/destinations/0/latest_sealed_version")?,
        &Value::Null
    );
    Ok(())
}

#[test]
fn verify_explains_publication_gaps_at_a_behind_destination() -> Result<()> {
    let fx = Backup::new("file".into(), 2)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let [disk, other] = fx.disks.as_slice() else {
        anyhow::bail!("two disks expected")
    };
    let away = fx.tmp.path().join("away");
    fs::rename(disk, &away)?;
    status(&fx.run(&["run", "t", "--allow-absent"])?, 0)?;
    let away_report = object(&fx.run(&["verify", "t", "--json"])?, 1)?;
    assert_eq!(field(&away_report, "/destinations/0/state")?, "absent");
    assert_eq!(
        field(&away_report, "/destinations/0/latest_sealed_version")?,
        1
    );
    fs::rename(away, disk)?;

    let report = object(&fx.run(&["verify", "t", "--json"])?, 1)?;
    assert_eq!(field(&report, "/destinations/0/catalog/gap")?, "unsealed");
    assert_eq!(field(&report, "/destinations/0/state")?, "behind");
    assert_eq!(field(&report, "/destinations/0/latest_sealed_version")?, 1);
    assert_eq!(field(&report, "/destinations/1/state")?, "stored");
    assert_eq!(field(&report, "/destinations/1/latest_sealed_version")?, 2);
    let key = fx.config.join("t.writer");
    let held_key = fx.config.join("saved.writer");
    fs::rename(&key, &held_key)?;
    let report = object(&fx.run(&["verify", "t", "--json"])?, 1)?;
    assert_eq!(field(&report, "/writer_file")?, "missing");
    assert_eq!(field(&report, "/destinations/0/catalog/gap")?, "unsealed");
    assert_eq!(field(&report, "/destinations/0/state")?, "behind");
    assert_eq!(field(&report, "/destinations/0/latest_sealed_version")?, 1);
    fs::rename(held_key, key)?;

    let marker = only_entry(disk)?.join("destination");
    fs::copy(only_entry(other)?.join("destination"), &marker)?;
    status(&fx.run(&["verify", "t"])?, 1)?;
    let report = object(&fx.run(&["verify", "t", "--json"])?, 1)?;
    assert_eq!(field(&report, "/destinations/0/catalog/gap")?, "unsettled");
    assert_eq!(
        field(&report, "/destinations/0/catalog/head")?,
        "not_this_destination"
    );
    assert_eq!(
        field(&report, "/destinations/0/reason")?,
        "Destination marker does not match the catalog"
    );
    let repaired = object(&fx.run(&["verify", "t", "--repair", "--json"])?, 1)?;
    assert_eq!(field(&repaired, "/destinations/0/refused")?, true);
    assert_unexamined(
        &repaired,
        0,
        "Destination marker does not match the catalog",
        Some("not_admitted"),
    )?;
    fs::remove_file(marker)?;
    let repaired = object(&fx.run(&["verify", "t", "--repair", "--json"])?, 1)?;
    assert_unexamined(
        &repaired,
        0,
        "Destination marker is missing",
        Some("not_admitted"),
    )?;
    Ok(())
}

#[test]
fn stale_catalog_refuses_a_known_destination_with_a_newer_head() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let stale = fx.tmp.path().join("stale");
    fs::create_dir(&stale)?;
    fs::set_permissions(&stale, fs::Permissions::from_mode(0o700))?;
    let db = stale.join("t.db");
    let catalog = rusqlite::Connection::open(fx.config.join("t.db"))?;
    catalog.execute(
        "VACUUM INTO ?1",
        [db.to_str().context("fixture catalog path")?],
    )?;
    drop(catalog);
    fs::set_permissions(db, fs::Permissions::from_mode(0o600))?;
    fs::copy(fx.config.join("t.writer"), stale.join("t.writer"))?;
    status(&fx.run(&["run", "t"])?, 0)?;

    status(&command(&stale).args(["verify", "t"]).output()?, 1)?;
    let report = object(
        &command(&stale).args(["verify", "t", "--json"]).output()?,
        1,
    )?;
    assert_eq!(
        field(&report, "/destinations/0/catalog/head")?,
        "unknown_head"
    );
    assert_eq!(
        field(&report, "/destinations/0/catalog_code")?,
        &Value::Null
    );
    assert_eq!(
        field(&report, "/destinations/0/reason")?,
        "Destination holds a newer catalog"
    );
    let report = object(&command(&stale).args(["run", "t", "--json"]).output()?, 1)?;
    assert_eq!(field(&report, "/finished")?, false);
    assert_eq!(field(&report, "/version")?, &Value::Null);
    assert_eq!(
        field(&report, "/destinations/0/reason")?,
        "Destination holds a newer catalog"
    );
    Ok(())
}

#[test]
fn catalog_codes_are_grouped_by_publication_in_text() -> Result<()> {
    let fx = Backup::new("file".into(), 2)?;
    let [one, two] = fx.disks.as_slice() else {
        anyhow::bail!("expected two disks");
    };
    let run = fx.run(&["run", "t"])?;
    status(&run, 0)?;
    let verify = fx.run(&["verify", "t"])?;
    status(&verify, 0)?;
    let json = object(&fx.run(&["verify", "t", "--json"])?, 0)?;
    let first = catalog_code(&json, 0)?.to_text()?;
    assert_eq!(catalog_code(&json, 1)?.to_text()?, first);
    let line = format!(
        "Catalog code {first} ({}, {})",
        escaped_path(one),
        escaped_path(two)
    );
    for output in [run, verify] {
        let stdout = String::from_utf8(output.stdout)?;
        assert_eq!(
            stdout
                .lines()
                .filter(|line| line.starts_with("Catalog code "))
                .collect::<Vec<_>>(),
            [line.as_str()]
        );
    }
    let quiet = fx.run(&["-q", "verify", "t"])?;
    status(&quiet, 0)?;
    assert_eq!(quiet.stdout, [] as [u8; 0]);

    let away = fx.tmp.path().join("away");
    fs::rename(two, &away)?;
    status(&fx.run(&["run", "t", "--allow-absent"])?, 0)?;
    fs::rename(away, two)?;
    let json = object(&fx.run(&["verify", "t", "--json"])?, 1)?;
    let second = catalog_code(&json, 0)?;
    assert_eq!(second.generation.get(), 2);
    let second = second.to_text()?;
    assert_eq!(catalog_code(&json, 1)?.to_text()?, first);
    let text = fx.run(&["verify", "t"])?;
    status(&text, 1)?;
    let text = String::from_utf8(text.stdout)?;
    assert!(text.contains(&format!("Catalog code {second} ({})", escaped_path(one))));
    assert!(text.contains(&format!("Catalog code {first} ({})", escaped_path(two))));
    Ok(())
}

#[test]
fn verify_omits_the_code_of_an_unconfirmed_head() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    let run = object(&fx.run(&["run", "t", "--json"])?, 0)?;
    let code = catalog_code(&run, 0)?.to_text()?;
    // Simulate admission having recorded the tip, before the pending
    // publication was acknowledged and granted credit.
    let catalog = rusqlite::Connection::open(fx.config.join("t.db"))?;
    catalog.execute_batch(
        "UPDATE Format1PublicationHeads SET state = 'pending';
         UPDATE Format1Publications SET acknowledged = 0;",
    )?;
    drop(catalog);
    let report = fx.run(&["verify", "t", "--json"])?;
    let warning =
        "no confirmed catalog code. Keep the last code you recorded and run the backup again.";
    assert_eq!(
        String::from_utf8_lossy(&report.stderr)
            .lines()
            .filter(|line| line.contains(warning))
            .count(),
        1
    );
    let report = object(&report, 1)?;
    assert_eq!(field(&report, "/destinations/0/catalog/head")?, "current");
    assert_eq!(
        field(&report, "/destinations/0/catalog_code")?,
        &Value::Null
    );
    let text = fx.run(&["verify", "t"])?;
    status(&text, 1)?;
    assert!(!String::from_utf8(text.stdout)?.contains(&code));
    assert!(String::from_utf8(text.stderr)?.contains(warning));
    let quiet = fx.run(&["-q", "verify", "t", "--json"])?;
    assert!(!String::from_utf8_lossy(&quiet.stderr).contains(warning));
    assert_eq!(
        field(&object(&quiet, 1)?, "/destinations/0/catalog_code")?,
        &Value::Null
    );
    Ok(())
}

#[test]
fn a_retained_head_without_manifest_coverage_refuses_before_reporting() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let db = rusqlite::Connection::open(fx.config.join("t.db"))?;
    assert_eq!(
        db.execute("DELETE FROM CatalogObjects WHERE kind='manifest'", [])?,
        1
    );
    drop(db);
    for flags in [&[][..], &["--json"][..]] {
        let output = fx.command().args(["verify", "t"]).args(flags).output()?;
        status(&output, 1)?;
        assert!(output.stdout.is_empty(), "verification never started");
        let error = String::from_utf8(output.stderr)?;
        assert!(error.contains("Catalog check failed"), "{error}");
        assert!(
            error.contains("A retained head lacks matching catalog manifest coverage"),
            "{error}"
        );
    }
    Ok(())
}

#[test]
fn repair_clears_the_reason_where_publication_succeeds() -> Result<()> {
    let fx = Backup::new("file".into(), 2)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let [disk, _] = fx.disks.as_slice() else {
        anyhow::bail!("two disks expected")
    };
    let lose_manifests = || -> Result<()> {
        let db = rusqlite::Connection::open(fx.config.join("t.db"))?;
        for target in &fx.disks {
            let hash: String = db.query_one(
                "SELECT lower(hex(o.hash)) FROM CatalogObjects o JOIN Destinations d USING(dest_id)
                 WHERE d.target=?1 AND o.kind='manifest' AND o.first_gen=d.floor_gen",
                [target.to_str().context("disk destination")?],
                |row| row.get(0),
            )?;
            fs::remove_file(
                only_entry(target)?
                    .join("catalog-manifests")
                    .join(hash.get(..2).context("manifest shard")?)
                    .join(hash),
            )?;
        }
        Ok(())
    };
    lose_manifests()?;
    let report = object(&fx.run(&["verify", "t", "--repair", "--json"])?, 0)?;
    for index in 0..2 {
        let site = field(&report, &format!("/destinations/{index}"))?;
        assert_eq!(field(site, "/catalog/generation")?, 2);
        assert_eq!(field(site, "/reason")?, &Value::Null);
    }

    lose_manifests()?;
    fs::rename(disk, fx.tmp.path().join("away"))?;
    let report = object(&fx.run(&["verify", "t", "--repair", "--json"])?, 1)?;
    assert_unexamined(&report, 0, "Disk destination is absent", None)?;
    assert_eq!(field(&report, "/destinations/1/catalog/generation")?, 3);
    assert_eq!(field(&report, "/destinations/1/reason")?, &Value::Null);
    assert_eq!(
        field(&report, "/reasons")?,
        &json!([
            "Disk destination is absent",
            "Some checks or writes could not be completed"
        ])
    );
    Ok(())
}

#[test]
fn repair_without_an_admitted_destination_has_no_source_counts() -> Result<()> {
    let fx = Backup::new("file".into(), 2)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let [first, second] = fx.disks.as_slice() else {
        anyhow::bail!("two disks expected")
    };
    let away = fx.tmp.path().join("away");
    fs::rename(first, &away)?;
    fs::rename(second, first)?;
    fs::rename(away, second)?;

    status(&fx.run(&["verify", "t", "--repair"])?, 1)?;
    let report = object(&fx.run(&["verify", "t", "--repair", "--json"])?, 1)?;
    for index in 0..2 {
        let site = field(&report, &format!("/destinations/{index}"))?;
        assert_eq!(field(site, "/refused")?, true);
        assert_unexamined(
            &report,
            index,
            "Destination marker does not match the catalog",
            Some("not_admitted"),
        )?;
    }
    assert_eq!(field(&report, "/unrecoverable_contents")?, &Value::Null);
    assert_eq!(field(&report, "/unreadable_sources")?, &Value::Null);
    Ok(())
}

#[test]
fn closed_stdout_returns_an_error_without_a_panic() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    for args in [["run", "t", "--json"], ["verify", "t", "--json"]] {
        let (output, reader) = UnixStream::pair()?;
        drop(reader);
        let output = fx
            .command()
            .args(args)
            .stdout(Stdio::from(OwnedFd::from(output)))
            .output()?;
        status(&output, 1)?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(stderr.contains("Broken pipe"), "{stderr}");
        assert!(!stderr.contains("panicked"), "{stderr}");
    }
    status(&fx.run(&["verify", "t"])?, 0)?;
    Ok(())
}

fn closed_stream() -> Result<Stdio> {
    let (writer, reader) = UnixStream::pair()?;
    drop(reader);
    Ok(Stdio::from(OwnedFd::from(writer)))
}

#[test]
fn unwritable_text_output_fails_after_the_command_finishes() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    let catalog = || SqliteCatalog::open_to_read(&fx.config.join("t.db"));
    let failed_report = |output: Output| -> Result<String> {
        status(&output, 1)?;
        let stderr = without_disk_space_warning(&output.stderr, &fx.disks)?;
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
        assert!(
            stderr.contains("The output could not be written"),
            "{stderr}"
        );
        Ok(stderr)
    };
    let run = fx
        .command()
        .args(["run", "t"])
        .stdout(closed_stream()?)
        .output()?;
    assert!(failed_report(run)?.contains("Version 1 is stored"));
    assert!(catalog()?.is_completed_version(1)?);
    assert!(catalog()?.version_seals(1)?.iter().all(|site| site.sealed));

    for args in [["verify", "t"], ["show", "t"], ["status", "t"]] {
        let output = fx.command().args(args).stdout(closed_stream()?).output()?;
        assert!(failed_report(output)?.contains("Broken pipe"));
    }

    fs::write(&fx.source, b"different version")?;
    #[cfg(target_os = "linux")]
    {
        let run = fx
            .command()
            .args(["run", "t"])
            .stdout(fs::OpenOptions::new().write(true).open("/dev/full")?)
            .output()?;
        let stderr = failed_report(run)?;
        assert!(stderr.contains("No space left on device"), "{stderr}");
        assert!(stderr.contains("Version 2 is stored"), "{stderr}");
    }
    #[cfg(not(target_os = "linux"))]
    status(&fx.run(&["run", "t"])?, 0)?;

    let prune = fx
        .command()
        .args(["prune", "t", "--keep-last", "1", "--yes"])
        .stdout(closed_stream()?)
        .output()?;
    failed_report(prune)?;
    assert!(!catalog()?.is_completed_version(1)?);
    assert!(catalog()?.is_completed_version(2)?);
    Ok(())
}

#[test]
fn closed_stderr_keeps_the_usage_error_status() -> Result<()> {
    let output = Command::new(env!("CARGO_BIN_EXE_backup"))
        .args(["show", "--config", "s3://host/bucket"])
        .stderr(closed_stream()?)
        .output()?;
    status(&output, 2)
}

#[cfg(target_os = "linux")]
#[test]
fn wal_shared_memory_resize_failure_names_the_configuration_directory() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    for action in ["run", "status"] {
        // A small file size limit makes SQLite's attempt to grow a new
        // -shm file fail with EFBIG, another cause of SQLITE_IOERR_SHMSIZE.
        let output = Command::new("sh")
            .args([
                "-c",
                "trap '' XFSZ; ulimit -f 1 || exit 99; exec \"$@\"",
                "sh",
            ])
            .arg(env!("CARGO_BIN_EXE_backup"))
            .arg("-c")
            .arg(&fx.config)
            .args([action, "t"])
            .env_remove("RUST_LOG")
            .output()?;
        status(&output, 1)?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(stderr.contains("4874"), "{stderr}");
        assert!(
            stderr.contains(&format!(
                "SQLite could not extend its shared memory file in the configuration directory {}. \
                 The disk or quota on this machine may be out of space",
                escaped_path(&fx.config)
            )),
            "{stderr}"
        );
        assert!(!stderr.contains("once there is space"), "{stderr}");
    }
    assert!(SqliteCatalog::open_to_read(&fx.config.join("t.db"))?.is_completed_version(1)?);
    Ok(())
}

#[test]
fn repair_counts_each_failed_source_read_across_versions() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let [disk] = fx.disks.as_slice() else {
        anyhow::bail!("one disk expected")
    };
    let first_pack = only_pack(disk)?;
    fs::write(&fx.source, b"different contents")?;
    status(&fx.run(&["run", "t"])?, 0)?;
    let packs = only_entry(disk)?.join("packs");
    assert_eq!(file_count(&packs)?, 2);
    for shard in fs::read_dir(packs)? {
        for pack in fs::read_dir(shard?.path())? {
            fs::remove_file(pack?.path())?;
        }
    }
    assert!(!first_pack.exists());
    fs::remove_file(&fx.source)?;
    let report = object(&fx.run(&["verify", "t", "--repair", "--json"])?, 1)?;
    assert_eq!(field(&report, "/unrecoverable_contents")?, 2);
    let path = json!({"path": escaped_path(&fx.source)});
    assert_eq!(
        field(&report, "/unreadable_sources")?,
        &sample(&[path.clone(), path])
    );
    // Lost data is owed and reported. It does not stop the catalog.
    assert_eq!(
        field(&report, "/destinations/0/reason")?,
        "Destination is owed chunks"
    );
    assert_eq!(field(&report, "/destinations/0/owed_chunks")?, 2);
    assert_eq!(
        field(&report, "/reasons")?,
        &json!(["Destinations are owed chunks",])
    );
    Ok(())
}

#[test]
fn repair_limits_the_unreadable_source_sample() -> Result<()> {
    let fx = Backup::new("file".into(), 1)?;
    let [disk] = fx.disks.as_slice() else {
        anyhow::bail!("one disk expected")
    };
    let source = fx.source.parent().context("source directory")?;
    for index in (0..100).rev() {
        fs::write(source.join(format!("{index:03}")), format!("file {index}"))?;
    }
    status(
        &fx.command()
            .args(["edit", "t", "--rm-file"])
            .arg(&fx.source)
            .arg("--dir")
            .arg(source)
            .output()?,
        0,
    )?;
    status(&fx.run(&["run", "t"])?, 0)?;
    fs::remove_dir_all(only_entry(disk)?.join("packs"))?;
    fs::remove_dir_all(source)?;

    let report = object(&fx.run(&["verify", "t", "--repair", "--json"])?, 1)?;
    let paths: Vec<_> = (0..100)
        .map(|index| json!({"path": escaped_path(&source.join(format!("{index:03}")))}))
        .collect();
    assert_eq!(field(&report, "/unrecoverable_contents")?, 101);
    assert_eq!(
        field(&report, "/unreadable_sources")?,
        &json!({"count": 101, "paths": paths, "truncated": true})
    );
    Ok(())
}

#[tokio::test]
async fn verify_distinguishes_recovery_and_retention_gaps() -> Result<()> {
    use backup::engine::{
        create::{CreateBackupRequest, create},
        recover::{Recovery, Selection},
    };

    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    let tmp = tempfile::tempdir_in(base)?;
    let base = tmp.path().canonicalize()?;
    let original = base.join("original");
    let recovered = base.join("recovered");
    let source = base.join("file");
    let disk = base.join("disk");
    let address = disk.to_str().context("disk path")?;
    fs::write(&source, FILE)?;
    for dir in [&original, &recovered] {
        fs::create_dir(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let created = create(CreateBackupRequest {
        name: "t".into(),
        config_dir: original.clone(),
        directories: Vec::new(),
        files: vec![source],
        destinations: vec![address.into()],
        retention: Vec::new(),
    })?
    .finish()?;
    status(&command(&original).args(["run", "t"]).output()?, 0)?;
    Recovery::begin(&recovered, "t")?
        .recover(
            address,
            Selection::default(),
            || Ok(created.recovery_phrase.into()),
            |_| Ok(true),
        )
        .await?;
    let report = object(
        &command(&recovered)
            .args(["verify", "t", "--json"])
            .output()?,
        1,
    )?;
    assert_eq!(
        field(&report, "/destinations/0/catalog/gap")?,
        "unpublished_since_recovery"
    );
    assert_eq!(field(&report, "/destinations/0/catalog/head")?, "current");
    let namespace = only_entry(&disk)?;
    let checked = 1
        + file_count(&namespace.join("catalog-pieces"))?
        + file_count(&namespace.join("catalog-manifests"))?;
    assert_eq!(field(&report, "/destinations/0/catalog/checked")?, checked);

    let connection = rusqlite::Connection::open(original.join("t.db"))?;
    connection.execute(
        "UPDATE DestinationAttempts SET prune_barrier_gen = (SELECT floor_gen + 1 FROM Destinations AS d WHERE d.dest_id = DestinationAttempts.dest_id)",
        [],
    )?;
    drop(connection);
    let report = object(
        &command(&original)
            .args(["verify", "t", "--json"])
            .output()?,
        1,
    )?;
    assert_eq!(
        field(&report, "/destinations/0/catalog/gap")?,
        "retention_pending"
    );
    assert_eq!(
        field(&report, "/destinations/0/reason")?,
        "Retention publication is pending"
    );
    Ok(())
}
