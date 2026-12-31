//! Disks attached in turn (issue #55): what each one holds and restores on
//! its own, a disk removed and added again, the same chunk sealed under two
//! encodings, and what operators do with rotated disks (prune while one is
//! away, an S3 destination that is always there, a disk that comes back
//! older, a disk mounted at another path).
//!
//! A disk that is "away" is its destination directory renamed: to a run that
//! is a disk that is not mounted.
use crate::{
    db::sqlite::{LatestVersion, SqliteCatalog},
    engine::{
        create::{CreateBackupRequest, created},
        lock::CatalogLock,
        recover::{CONFIRMED, Recovery},
        restore::{RestoreOptions, RestoreReport, restore, select},
        run::{
            DestinationOutcome, DestinationReport, IgnoreRules, RunBackupRequest, RunBackupResult,
            run, run_reported,
        },
        testing::{TempRoot, set_destinations},
        verify::{Depth, VerifyReport, verify_to},
    },
};
use anyhow::{Result, anyhow};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

/// The files of a source, by their path below it, with their bytes.
type Snapshot = BTreeMap<PathBuf, Vec<u8>>;

/// Every object below a destination, by its path there: its file number and
/// the BLAKE3 of its bytes.
type Objects = BTreeMap<PathBuf, (u64, [u8; 32])>;

/// A backup `t` of `src` whose destinations are disks below `tmp`.
struct Rig {
    tmp: TempRoot,
    cfg: PathBuf,
    src: PathBuf,
    phrase: String,
}

impl Rig {
    /// A backup with the disks `disks` (names below the temporary root) and
    /// the other targets `others` (S3) as its destinations.
    fn new(disks: &[&str], others: &[String]) -> Result<Self> {
        let tmp = TempRoot::new()?;
        let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(&src)?;
        let mut destinations: Vec<String> = disks
            .iter()
            .map(|disk| tmp.path().join(disk).to_string_lossy().into_owned())
            .collect();
        destinations.extend(others.iter().cloned());
        let phrase = created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations,
        })?
        .recovery_phrase;
        Ok(Self {
            tmp,
            cfg,
            src,
            phrase,
        })
    }

    fn disk(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> Result<()> {
        Ok(fs::write(self.src.join(name), bytes)?)
    }

    fn remove(&self, name: &str) -> Result<()> {
        Ok(fs::remove_file(self.src.join(name))?)
    }

    fn snapshot(&self) -> Result<Snapshot> {
        crate::engine::testing::tree(&self.src)
    }

    /// Take the disk `name` off: its path leads nowhere.
    fn away(&self, name: &str) -> Result<()> {
        Ok(fs::rename(
            self.disk(name),
            self.disk(&format!("{name}.away")),
        )?)
    }

    /// Put the disk `name` back where it was.
    fn back(&self, name: &str) -> Result<()> {
        Ok(fs::rename(
            self.disk(&format!("{name}.away")),
            self.disk(name),
        )?)
    }

    fn request(cfg: &Path, allow_absent: bool) -> Result<RunBackupRequest> {
        Ok(RunBackupRequest {
            label: None,
            name: "t".to_string(),
            config_dir: cfg.to_path_buf(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent,
            temp_dir: None,
            progress: None,
            lock: CatalogLock::try_acquire(cfg, "t")?,
        })
    }

    async fn run_in(cfg: &Path, allow_absent: bool) -> Result<RunBackupResult> {
        Box::pin(run(Self::request(cfg, allow_absent)?)).await
    }

    /// Run the backup, and give its version with what it did at each disk
    /// by name.
    async fn run(&self) -> Result<(i64, BTreeMap<String, DestinationReport>)> {
        self.run_with(false).await
    }

    /// [`Rig::run`], with `--allow-absent` when `allow_absent`.
    async fn run_with(
        &self,
        allow_absent: bool,
    ) -> Result<(i64, BTreeMap<String, DestinationReport>)> {
        Ok(Self::reports(Self::run_in(&self.cfg, allow_absent).await?))
    }

    /// A refused publication fails the command but still reports the healthy disks.
    async fn refused(
        &self,
        allow_absent: bool,
    ) -> Result<(i64, BTreeMap<String, DestinationReport>)> {
        let mut result = None;
        Box::pin(run_reported(
            Self::request(&self.cfg, allow_absent)?,
            &mut Vec::new(),
            None,
            None,
            (false, false),
            None,
            &mut result,
        ))
        .await?;
        let result = result.ok_or_else(|| anyhow!("Missing report after refusal"))?;
        assert!(
            result
                .publication_refusal
                .as_deref()
                .is_some_and(|why| why.contains("publication refused"))
        );
        Ok(Self::reports(result))
    }

    fn reports(result: RunBackupResult) -> (i64, BTreeMap<String, DestinationReport>) {
        let mut reports = BTreeMap::new();
        for report in result.destinations {
            let name = Path::new(&report.target).file_name().map_or_else(
                || report.target.clone(),
                |n| n.to_string_lossy().into_owned(),
            );
            reports.insert(name, report);
        }
        (result.version, reports)
    }

    /// `verify` (a repair with the lock and keys when `repair`).
    async fn verify(&self, repair: bool, depth: Depth) -> Result<VerifyReport> {
        let lock = repair
            .then(|| CatalogLock::try_acquire(&self.cfg, "t"))
            .transpose()?;
        Box::pin(verify_to(&self.cfg, "t", lock, depth, None)).await
    }

    /// The dest id of the destination at `path` in the catalog of `cfg`.
    fn dest_id(cfg: &Path, path: &Path) -> Result<i64> {
        let target = path.to_string_lossy();
        SqliteCatalog::open_to_read(&cfg.join("t.db"))?
            .destinations()?
            .into_iter()
            .find(|destination| destination.target == target)
            .map(|destination| destination.id)
            .ok_or_else(|| anyhow!("{target} is not on record"))
    }

    /// The versions `HeldVersions` (or `VersionSeals` with `sealed`) has at
    /// the disk `name`.
    fn versions_at(&self, name: &str, sealed: bool) -> Result<BTreeSet<i64>> {
        let dest = Self::dest_id(&self.cfg, &self.disk(name))?;
        let table = if sealed {
            "VersionSeals"
        } else {
            "HeldVersions"
        };
        let conn = rusqlite::Connection::open_with_flags(
            self.cfg.join("t.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let mut stmt = conn.prepare(&format!(
            "SELECT version_id FROM {table} WHERE dest_id = ?1"
        ))?;
        let rows = stmt.query_map([dest], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn held(&self, name: &str) -> Result<BTreeSet<i64>> {
        self.versions_at(name, false)
    }

    fn sealed(&self, name: &str) -> Result<BTreeSet<i64>> {
        self.versions_at(name, true)
    }

    /// One row per query result of `sql` on the catalog, as one value.
    fn count(&self, sql: &str) -> Result<i64> {
        let conn = rusqlite::Connection::open_with_flags(
            self.cfg.join("t.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        Ok(conn.query_row(sql, [], |row| row.get(0))?)
    }

    /// A configuration directory of a host with nothing of the backup.
    fn host(&self, name: &str) -> Result<PathBuf> {
        let cfg = self.tmp.path().join(name);
        crate::engine::create::make_config_dir(&cfg)?;
        Ok(cfg)
    }

    /// Recover the backup into the new host `host` from the disk `from` alone.
    async fn recover(&self, host: &str, from: &Path) -> Result<PathBuf> {
        let cfg = self.host(host)?;
        let phrase = Zeroizing::new(self.phrase.clone());
        let recovered = Box::pin(Recovery::begin(&cfg, "t")?.recover(
            &from.to_string_lossy(),
            None,
            move || Ok(phrase),
            CONFIRMED,
        ))
        .await?;
        eprintln!(
            "recovered from {}: generation {}, version {}",
            from.display(),
            recovered.generation,
            recovered.version
        );
        Ok(cfg)
    }

    /// Restore `version` of the backup in `cfg` into a fresh directory.
    async fn restore(&self, cfg: &Path, version: i64) -> Result<(RestoreReport, Snapshot)> {
        let out = self
            .tmp
            .path()
            .join(format!("out-{:016x}", rand::random::<u64>()));
        fs::create_dir_all(&out)?;
        let selection =
            select(cfg, "t", None, Some(version))?.ok_or_else(|| anyhow!("no version"))?;
        let words = crate::engine::recipients::parse_phrase(&self.phrase)?;
        let report = Box::pin(restore(
            selection,
            words,
            &RestoreOptions {
                temp_dir: None,
                into: out.clone(),
                overwrite: false,
                wider_modes: false,
            },
        ))
        .await?;
        let at = out.join(self.src.strip_prefix("/")?);
        let files = if at.exists() {
            crate::engine::testing::tree(&at)?
        } else {
            Snapshot::new()
        };
        Ok((report, files))
    }

    /// Restore each of `versions` from the backup in `cfg`, with every disk
    /// in `hidden` away meanwhile, and compare each with what the source was.
    async fn restores_alone(
        &self,
        cfg: &Path,
        hidden: &[&str],
        versions: &[(i64, Snapshot)],
    ) -> Result<()> {
        for disk in hidden {
            self.away(disk)?;
        }
        let mut outcome = Ok(());
        for (version, expected) in versions {
            match self.restore(cfg, *version).await {
                Ok((report, files)) => {
                    if !report.failed.is_empty() || files != *expected {
                        outcome = Err(anyhow!(
                            "version {version}: failed {:?}, files {:?}, expected {:?}",
                            report.failed,
                            files.keys().collect::<Vec<_>>(),
                            expected.keys().collect::<Vec<_>>()
                        ));
                        break;
                    }
                }
                Err(err) => {
                    outcome = Err(err.context(format!("version {version}")));
                    break;
                }
            }
        }
        for disk in hidden {
            self.back(disk)?;
        }
        outcome
    }
}

/// `n` random bytes: a chunk that does not compress.
fn noise(n: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(n + 8);
    while bytes.len() < n {
        bytes.extend_from_slice(&rand::random::<u64>().to_le_bytes());
    }
    bytes.truncate(n);
    bytes
}

/// What a run did at the disk `name`.
fn report<'a>(
    reports: &'a BTreeMap<String, DestinationReport>,
    name: &str,
) -> Result<&'a DestinationReport> {
    reports
        .get(name)
        .ok_or_else(|| anyhow!("no report for {name}: {reports:?}"))
}

fn failed(reports: &BTreeMap<String, DestinationReport>, name: &str) -> Result<String> {
    match &report(reports, name)?.outcome {
        DestinationOutcome::Failed(reason) => Ok(reason.clone()),
        other => Err(anyhow!("{name} did not fail: {other:?}")),
    }
}

/// Every object below `root` with its file number and digest.
fn objects(root: &Path) -> Result<Objects> {
    let mut found = Objects::new();
    let mut waiting = vec![root.to_path_buf()];
    while let Some(directory) = waiting.pop() {
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                waiting.push(path);
            } else {
                let ino = fs::symlink_metadata(&path)?.ino();
                found.insert(
                    path.strip_prefix(root)?.to_path_buf(),
                    (ino, *blake3::hash(&fs::read(&path)?).as_bytes()),
                );
            }
        }
    }
    Ok(found)
}

/// The objects of `before` that are not at `after` as they were (gone, or
/// another file, or other bytes).
fn changed(before: &Objects, after: &Objects) -> Vec<PathBuf> {
    before
        .iter()
        .filter(|(path, object)| after.get(*path) != Some(*object))
        .map(|(path, _)| path.clone())
        .collect()
}

fn set(versions: &[i64]) -> BTreeSet<i64> {
    versions.iter().copied().collect()
}

/// Acceptance check 1 of #55. Disk A is attached for runs 1 and 3, disk B for
/// runs 2 and 4, both for run 5. Each run adds, changes and deletes files;
/// `tN.bin` exists only in version N; a content that only the absent disk
/// holds is used again in a new file (runs 3 and 4).
///
/// A run with a disk away records its version, supplies the other disk and
/// reports the away disk as failed (the CLI exits 1). Each run fills the
/// attached disk with the version it records, sealing from source what only
/// the other disk holds. After run 5 each disk holds (`HeldVersions`) and
/// seals (`VersionSeals`) the versions recorded while it was attached, plus
/// the absent versions whose contents all reached it later; `verify --repair`
/// with both attached gives each one the rest. Then each disk alone recovers
/// the backup and restores every version, byte for byte.
#[tokio::test]
async fn two_disks_rotated_over_five_runs_each_restore_on_their_own() -> Result<()> {
    let rig = Rig::new(&["a", "b"], &[])?;
    let versions = five_rotated_runs(&rig).await?;
    eprintln!(
        "after run 5: A holds {:?} seals {:?}; B holds {:?} seals {:?}",
        rig.held("a")?,
        rig.sealed("a")?,
        rig.held("b")?,
        rig.sealed("b")?
    );
    // Run 5 copies B's pack of run 4 to A whole: A's debt counts t4.bin of
    // version 4, which is most of that pack. B needs nothing of A for
    // version 5, so it gets nothing of versions 1 and 3.
    assert_eq!(rig.held("a")?, set(&[1, 3, 4, 5]));
    assert_eq!(rig.sealed("a")?, set(&[1, 3, 4, 5]));
    assert_eq!(rig.held("b")?, set(&[2, 4, 5]));
    assert_eq!(rig.sealed("b")?, set(&[2, 4, 5]));
    Box::pin(each_disk_restores_alone(&rig, &versions)).await
}

/// The five runs of [`two_disks_rotated_over_five_runs_each_restore_on_their_own`],
/// with what the source was at each version.
async fn five_rotated_runs(rig: &Rig) -> Result<Vec<(i64, Snapshot)>> {
    let pattern: Vec<u8> = (0..300_000_u32).map(|n| (n % 251) as u8).collect();
    let mut versions: Vec<(i64, Snapshot)> = Vec::new();

    // Run 1: A.
    rig.write("a.txt", b"alpha, as of run 1")?;
    rig.write("keep.bin", &pattern)?;
    rig.write("del.txt", b"deleted in run 3")?;
    rig.write("t1.bin", &noise(64 * 1024))?;
    rig.away("b")?;
    let (v1, reports) = rig.run().await?;
    rig.back("b")?;
    let reason = failed(&reports, "b")?;
    eprintln!("run 1, B away: {reason}");
    assert!(report(&reports, "a")?.sealed, "{reports:?}");
    versions.push((v1, rig.snapshot()?));

    // Run 2: B.
    rig.write("a.txt", b"alpha, as of run 2, longer")?;
    rig.write("n2.txt", b"new in run 2")?;
    rig.write("x2.txt", b"only B gets this in run 2; run 3 moves it")?;
    rig.remove("t1.bin")?;
    rig.write("t2.bin", &noise(64 * 1024))?;
    rig.away("a")?;
    let (v2, reports) = rig.run().await?;
    rig.back("a")?;
    eprintln!("run 2, A away: {}", failed(&reports, "a")?);
    let b2 = report(&reports, "b")?;
    assert!(b2.held && b2.sealed, "{reports:?}");
    versions.push((v2, rig.snapshot()?));

    // Run 3: A. x2.txt is moved: its content is on B alone.
    rig.remove("del.txt")?;
    rig.write("n3.txt", b"new in run 3, moved in run 4")?;
    let x2 = fs::read(rig.src.join("x2.txt"))?;
    rig.remove("x2.txt")?;
    rig.write("reuse3.txt", &x2)?;
    rig.remove("t2.bin")?;
    rig.write("t3.bin", &noise(64 * 1024))?;
    rig.away("b")?;
    let (v3, reports) = rig.run().await?;
    rig.back("b")?;
    failed(&reports, "b")?;
    let a3 = report(&reports, "a")?;
    assert!(a3.held && a3.sealed, "{reports:?}");
    versions.push((v3, rig.snapshot()?));

    // Run 4: B. n3.txt is moved: its content is on A alone.
    rig.write("a.txt", b"alpha, as of run 4, longer still")?;
    rig.write("n4.txt", b"new in run 4")?;
    let n3 = fs::read(rig.src.join("n3.txt"))?;
    rig.remove("n3.txt")?;
    rig.write("reuse4.txt", &n3)?;
    rig.remove("t3.bin")?;
    rig.write("t4.bin", &noise(64 * 1024))?;
    rig.away("a")?;
    let (v4, reports) = rig.run().await?;
    rig.back("a")?;
    failed(&reports, "a")?;
    let b4 = report(&reports, "b")?;
    assert!(b4.held && b4.sealed, "{reports:?}");
    versions.push((v4, rig.snapshot()?));

    // Run 5: both.
    rig.write("n5.txt", b"new in run 5")?;
    rig.remove("t4.bin")?;
    rig.write("t5.bin", &noise(64 * 1024))?;
    let (v5, reports) = rig.run().await?;
    for disk in ["a", "b"] {
        let at = report(&reports, disk)?;
        assert_eq!(at.outcome, DestinationOutcome::Supplied, "{reports:?}");
        assert!(at.held && at.sealed, "{reports:?}");
    }
    versions.push((v5, rig.snapshot()?));
    assert_eq!((v1, v2, v3, v4, v5), (1, 2, 3, 4, 5));
    Ok(versions)
}

/// After the five rotated runs: each disk alone restores what it holds and
/// not a version it lacks; a repair with both attached completes both; then
/// each disk alone recovers the backup and restores every version.
async fn each_disk_restores_alone(rig: &Rig, versions: &[(i64, Snapshot)]) -> Result<()> {
    // The content of x2.txt and of n3.txt was sealed again for the disk that
    // lacked it: some chunks have two encodings now.
    let doubled = rig.count(
        "SELECT count(*) FROM (SELECT chunk_id FROM Encodings GROUP BY chunk_id \
         HAVING count(DISTINCT key_id) > 1)",
    )?;
    eprintln!("chunks with two encodings: {doubled}");
    assert!(doubled > 0);

    // Each disk alone, before any repair: what it holds restores; a version
    // it does not hold does not.
    let held_a: Vec<(i64, Snapshot)> = versions
        .iter()
        .filter(|(version, _)| [1, 3, 4, 5].contains(version))
        .cloned()
        .collect();
    let from_a = rig.recover("host-a", &rig.disk("a")).await?;
    rig.restores_alone(&from_a, &["b"], &held_a).await?;
    rig.away("b")?;
    let (missing, _) = rig.restore(&from_a, 2).await?;
    rig.back("b")?;
    eprintln!(
        "version 2 from A alone, before repair: failed {:?}",
        missing.failed
    );
    assert!(
        missing
            .failed
            .iter()
            .any(|(path, _)| path.ends_with("t2.bin"))
    );

    // A repair with both attached gives each disk what it lacks.
    let repaired = rig.verify(true, Depth::Size).await?;
    eprintln!(
        "repair: missing {}, by copy {}, by reseal {}, troubles {:?}",
        repaired.missing, repaired.repaired_by_copy, repaired.repaired_by_reseal, repaired.troubles
    );
    assert!(repaired.troubles.is_empty(), "{:?}", repaired.troubles);
    assert!(repaired.unrecoverable.is_empty());
    let all = set(&[1, 2, 3, 4, 5]);
    assert_eq!(rig.held("a")?, all);
    assert_eq!(rig.held("b")?, all);
    assert_eq!(rig.sealed("a")?, all);
    assert_eq!(rig.sealed("b")?, all);
    let checked = rig.verify(false, Depth::Bytes).await?;
    assert!(checked.troubles.is_empty(), "{:?}", checked.troubles);
    assert_eq!((checked.missing, checked.damaged), (0, 0));

    // Each disk alone recovers the backup and restores every version.
    let from_a = rig.recover("host-a-repaired", &rig.disk("a")).await?;
    rig.restores_alone(&from_a, &["b"], versions).await?;
    let from_b = rig.recover("host-b-repaired", &rig.disk("b")).await?;
    rig.restores_alone(&from_b, &["a"], versions).await?;
    Ok(())
}

/// Acceptance check 2 of #55. Disk A is removed from the backup (`edit`),
/// the content is sealed again for disk B, and A is added again with its
/// marker. The catalog published on A before it was removed still recovers
/// and restores. After `edit` and `run` (and `verify --repair` for the
/// versions recorded while it was away) A holds every version, and no object
/// that was on A is written over or deleted.
#[tokio::test]
async fn a_disk_removed_and_added_again_keeps_its_objects_and_is_completed() -> Result<()> {
    let rig = Rig::new(&["a"], &[])?;
    let (a, b) = (rig.disk("a"), rig.disk("b"));
    let pattern: Vec<u8> = (0..300_000_u32).map(|n| (n % 241) as u8).collect();
    rig.write("keep.bin", &pattern)?;
    rig.write("a.txt", b"first")?;
    let (v1, reports) = rig.run().await?;
    assert!(report(&reports, "a")?.sealed);
    let mut versions = vec![(v1, rig.snapshot()?)];
    let on_a = objects(&a)?;

    // A goes, B comes: B is filled from source, under new encodings.
    set_destinations(&rig.cfg, "t", &[&b])?;
    let encodings_before = rig.count("SELECT count(*) FROM Encodings")?;
    rig.write("a.txt", b"second, longer")?;
    rig.write("only-b.bin", &noise(64 * 1024))?;
    let (v2, reports) = rig.run().await?;
    assert!(report(&reports, "b")?.sealed);
    versions.push((v2, rig.snapshot()?));
    eprintln!(
        "encodings: {encodings_before} after A was removed, {} after run 2; \
         chunks with two encodings {}",
        rig.count("SELECT count(*) FROM Encodings")?,
        rig.count(
            "SELECT count(*) FROM (SELECT chunk_id FROM Encodings GROUP BY chunk_id \
             HAVING count(DISTINCT key_id) > 1)"
        )?
    );

    // The catalog on A, published before it was removed, recovers alone.
    let old = rig.recover("host-old", &a).await?;
    rig.restores_alone(&old, &["b"], versions.get(..1).unwrap_or_default())
        .await?;
    assert_eq!(changed(&on_a, &objects(&a)?), Vec::<PathBuf>::new());

    // A is added again: its marker is kept, and the run admits it.
    set_destinations(&rig.cfg, "t", &[&b, &a])?;
    assert_eq!(changed(&on_a, &objects(&a)?), Vec::<PathBuf>::new());
    rig.write("a.txt", b"third, longer still")?;
    let (v3, reports) = rig.run().await?;
    versions.push((v3, rig.snapshot()?));
    let at_a = report(&reports, "a")?;
    eprintln!("run 3 at A again: {at_a:?}; A holds {:?}", rig.held("a")?);
    assert_eq!(at_a.outcome, DestinationOutcome::Supplied);
    assert!(at_a.held && at_a.sealed);

    // The run supplies the version it records; the repair the others.
    let repaired = rig.verify(true, Depth::Size).await?;
    eprintln!(
        "repair: from unrecorded {}, by copy {}, by reseal {}, troubles {:?}; A holds {:?}",
        repaired.from_unrecorded,
        repaired.repaired_by_copy,
        repaired.repaired_by_reseal,
        repaired.troubles,
        rig.held("a")?
    );
    assert!(repaired.troubles.is_empty(), "{:?}", repaired.troubles);
    assert_eq!(rig.held("a")?, set(&[v1, v2, v3]));
    assert_eq!(rig.sealed("a")?, set(&[v1, v2, v3]));

    // Nothing that was on A was written over or deleted.
    let now = objects(&a)?;
    assert_eq!(changed(&on_a, &now), Vec::<PathBuf>::new());
    let old_packs = on_a
        .keys()
        .filter(|path| path.components().any(|part| part.as_os_str() == "packs"))
        .count();
    let counted = rig.count(&format!(
        "SELECT count(*) FROM PackCopies WHERE dest_id = {} AND state IN ('uploaded', 'verified')",
        Rig::dest_id(&rig.cfg, &a)?
    ))?;
    eprintln!(
        "A: {old_packs} pack object(s) from before, {} pack object(s) now, {counted} counted",
        now.keys()
            .filter(|path| path.components().any(|part| part.as_os_str() == "packs"))
            .count()
    );

    // The old head still recovers; the new one restores every version alone.
    let again = rig.recover("host-new", &a).await?;
    rig.restores_alone(&again, &["b"], &versions).await?;
    Ok(())
}

/// Check 2 with a repair while the removed disk is off the backup: the
/// repair finds the removed disk's packs at no configured destination and
/// drops their maps (`reclaim_orphan_pack`). When the disk is added again
/// its old packs are kept, but nothing can read them for the catalog any
/// more; it is filled anew from the other disk.
#[tokio::test]
async fn a_disk_added_again_after_a_repair_elsewhere_is_filled_anew() -> Result<()> {
    let rig = Rig::new(&["a"], &[])?;
    let (a, b) = (rig.disk("a"), rig.disk("b"));
    rig.write("keep.bin", &noise(200 * 1024))?;
    let (v1, _) = rig.run().await?;
    let on_a = objects(&a)?;
    set_destinations(&rig.cfg, "t", &[&b])?;
    let (v2, _) = rig.run().await?;
    let orphans = rig.count("SELECT count(*) FROM Packs WHERE orphaned = 1")?;
    let repaired = rig.verify(true, Depth::Size).await?;
    eprintln!(
        "orphaned maps before the repair {orphans}, after {}; troubles {:?}",
        rig.count("SELECT count(*) FROM Packs WHERE orphaned = 1")?,
        repaired.troubles
    );
    set_destinations(&rig.cfg, "t", &[&b, &a])?;
    let (v3, reports) = rig.run().await?;
    let repaired = rig.verify(true, Depth::Size).await?;
    let now = objects(&a)?;
    eprintln!(
        "A again: {:?}; repair from unrecorded {}, by copy {}; A holds {:?}; \
         {} object(s) before, {} now",
        report(&reports, "a")?,
        repaired.from_unrecorded,
        repaired.repaired_by_copy,
        rig.held("a")?,
        on_a.len(),
        now.len()
    );
    assert!(repaired.troubles.is_empty(), "{:?}", repaired.troubles);
    assert_eq!(repaired.from_unrecorded, 0);
    assert_eq!(rig.held("a")?, set(&[v1, v2, v3]));
    assert_eq!(changed(&on_a, &now), Vec::<PathBuf>::new());
    Ok(())
}

#[tokio::test]
async fn replacing_a_disk_keeps_the_old_map_without_blocking_new_seals() -> Result<()> {
    let rig = Rig::new(&["a"], &[])?;
    let (a, b) = (rig.disk("a"), rig.disk("b"));
    rig.write("file", b"version one on the original disk")?;
    let original = rig.snapshot()?;
    let (first, _) = rig.run().await?;
    assert!(rig.sealed("a")?.contains(&first));

    set_destinations(&rig.cfg, "t", &[&b])?;
    rig.write("file", b"version two on the replacement disk")?;
    rig.run().await?;
    let checked = rig.verify(true, Depth::Bytes).await?;
    assert_eq!(checked.unrecoverable.len(), 1);
    rig.write("file", b"version three must seal")?;
    let (latest, _) = rig.run().await?;
    assert!(rig.sealed("b")?.contains(&latest));

    let recovered = rig.recover("replacement-host", &b).await?;
    rig.restores_alone(&recovered, &[], &[(latest, rig.snapshot()?)])
        .await?;
    set_destinations(&rig.cfg, "t", &[&b, &a])?;
    rig.restores_alone(&rig.cfg, &["b"], &[(first, original)])
        .await?;
    rig.write(
        "file",
        b"the recovered catalog can record and seal a new version",
    )?;
    let run = Rig::run_in(&recovered, false).await?;
    assert_eq!(run.version, latest + 1);
    assert!(matches!(run.destinations.as_slice(), [destination] if destination.sealed));
    Ok(())
}

#[tokio::test]
async fn a_failed_reseal_keeps_the_original_disk_map_for_restore() -> Result<()> {
    use crate::engine::run::pack_testing::{HOOKS, Hooks};

    let rig = Rig::new(&["a"], &[])?;
    let (a, b) = (rig.disk("a"), rig.disk("b"));
    rig.write("file", b"version one on the original disk")?;
    let original = rig.snapshot()?;
    let (first, _) = rig.run().await?;
    assert_eq!(first, 1);
    set_destinations(&rig.cfg, "t", &[&b])?;

    let target = b.clone();
    let repair = HOOKS
        .scope(
            Hooks {
                before_write: Some(std::sync::Arc::new(move |_, hash| {
                    let path = crate::engine::testing::pack_path(&target, hash)?;
                    crate::storage::local::fail_space_write_at(path, rustix::io::Errno::NOSPC);
                    Ok(())
                })),
                ..Hooks::default()
            },
            rig.verify(true, Depth::Bytes),
        )
        .await?;
    assert_eq!(repair.repaired_by_reseal, 0);
    assert_eq!(rig.count("SELECT count(*) FROM WriteIntents")?, 1);
    assert_eq!(rig.count("SELECT count(*) FROM PackCopies")?, 0);

    rig.write("file", b"new bytes cannot supply version one")?;
    assert_eq!(rig.verify(true, Depth::Bytes).await?.unrecoverable.len(), 1);
    set_destinations(&rig.cfg, "t", &[&b, &a])?;
    rig.restores_alone(&rig.cfg, &["b"], &[(first, original)])
        .await
}

#[tokio::test]
async fn removing_the_first_disk_after_backfill_keeps_the_deleted_files_map() -> Result<()> {
    let rig = Rig::new(&["a"], &[])?;
    let (a, b) = (rig.disk("a"), rig.disk("b"));
    rig.write("gone", b"only in the first version")?;
    let original = rig.snapshot()?;
    let (first, _) = rig.run().await?;
    assert!(rig.sealed("a")?.contains(&first));

    rig.remove("gone")?;
    rig.write("current", b"first replacement")?;
    rig.run().await?;
    set_destinations(&rig.cfg, "t", &[&a, &b])?;
    let (backfilled, _) = rig.run().await?;
    assert_eq!(rig.held("b")?, set(&[backfilled - 1, backfilled]));
    set_destinations(&rig.cfg, "t", &[&b])?;
    assert_eq!(rig.verify(true, Depth::Bytes).await?.unrecoverable.len(), 1);
    rig.write("current", b"second replacement must seal")?;
    let (latest, _) = rig.run().await?;
    assert!(rig.sealed("b")?.contains(&latest));
    set_destinations(&rig.cfg, "t", &[&b, &a])?;
    rig.restores_alone(&rig.cfg, &["b"], &[(first, original)])
        .await
}

#[tokio::test]
async fn a_missing_pack_on_the_only_disk_does_not_block_later_seals() -> Result<()> {
    let rig = Rig::new(&["a"], &[])?;
    let (a, b) = (rig.disk("a"), rig.disk("b"));
    rig.write("file", b"only bytes in the lost pack")?;
    let original = rig.snapshot()?;
    let (first, _) = rig.run().await?;
    assert!(rig.sealed("a")?.contains(&first));
    let pack = objects(&a)?
        .into_keys()
        .find(|path| path.components().any(|part| part.as_os_str() == "packs"))
        .ok_or_else(|| anyhow!("missing original pack"))?;
    let path = a.join(pack);
    let elsewhere = rig.tmp.path().join("missing-pack");
    fs::rename(&path, &elsewhere)?;

    rig.write("file", b"the old data cannot be resealed from this")?;
    rig.run().await?;
    let repair = rig.verify(true, Depth::Bytes).await?;
    assert_eq!(repair.unrecoverable.len(), 1);
    rig.write("file", b"another change must seal")?;
    let (latest, _) = rig.run().await?;
    assert!(rig.sealed("a")?.contains(&latest));
    assert!(!rig.sealed("a")?.contains(&first));

    fs::rename(elsewhere, path)?;
    set_destinations(&rig.cfg, "t", &[&b])?;
    set_destinations(&rig.cfg, "t", &[&b, &a])?;
    rig.restores_alone(&rig.cfg, &["b"], &[(first, original)])
        .await
}

#[tokio::test]
async fn pruning_the_last_version_of_an_orphan_releases_the_map_on_repair() -> Result<()> {
    let rig = Rig::new(&["a"], &[])?;
    let (a, b) = (rig.disk("a"), rig.disk("b"));
    rig.write("file", b"kept only in version one")?;
    rig.run().await?;
    set_destinations(&rig.cfg, "t", &[&b])?;
    rig.write("file", b"kept on the replacement disk")?;
    rig.run().await?;
    rig.verify(true, Depth::Bytes).await?;
    assert_eq!(
        rig.count("SELECT count(*) FROM Packs WHERE orphaned = 1")?,
        1
    );

    crate::engine::prune::run(
        &crate::engine::prune::Request {
            config: &rig.cfg,
            name: "t",
            admin: None,
            policy: &crate::engine::prune::Retention {
                last: 1,
                ..Default::default()
            },
            limits: crate::engine::prune::RepackLimits::default(),
            deep: false,
            allow_large: None,
        },
        std::sync::Arc::new(CatalogLock::try_acquire(&rig.cfg, "t")?),
        || Err(anyhow!("no phrase needed")),
        |_| Ok(()),
    )
    .await?;
    assert_eq!(rig.count("SELECT count(*) FROM PrunedVersions")?, 1);
    rig.verify(true, Depth::Bytes).await?;
    assert_eq!(
        rig.count("SELECT count(*) FROM Packs WHERE orphaned = 1")?,
        0
    );
    assert!(
        objects(&a)?
            .keys()
            .any(|path| path.components().any(|part| part.as_os_str() == "packs"))
    );
    rig.write("file", b"new after pruning and sweeping")?;
    let (latest, _) = rig.run().await?;
    assert!(rig.sealed("b")?.contains(&latest));
    Ok(())
}

/// The check before a disk goes off site, with the other disk away: the disk
/// that is attached is checked in full, and the one that is away is a
/// trouble (the command fails), its records left as they are.
#[tokio::test]
async fn a_check_with_the_other_disk_away_names_it() -> Result<()> {
    let rig = Rig::new(&["a", "b"], &[])?;
    rig.write("a.txt", b"one")?;
    rig.run().await?;
    rig.away("b")?;
    let checked = rig.verify(false, Depth::Bytes).await?;
    rig.back("b")?;
    eprintln!(
        "verify --deep with B away: checked {}, missing {}, damaged {}, troubles {:?}",
        checked.pack_copies.checked, checked.missing, checked.damaged, checked.troubles
    );
    assert_eq!((checked.missing, checked.damaged), (0, 0));
    assert_eq!(checked.pack_copies.checked, 1);
    // One for the destination, and one for each object of the catalog
    // published there (head, manifest, pieces).
    let b = rig.disk("b").to_string_lossy().into_owned();
    assert!(!checked.troubles.is_empty());
    assert!(
        checked
            .troubles
            .iter()
            .all(|trouble| trouble.contains(&b) && trouble.contains("is not there")),
        "{:?}",
        checked.troubles
    );
    assert_eq!(rig.held("b")?, set(&[1]));
    Ok(())
}

/// Acceptance check 3 of #55. The same chunk is sealed twice, once for each
/// disk, under different pack keys: A gets it in run 1 while B is away, B in
/// run 2 from source while A is away. `verify --deep` reads both copies, and
/// each disk alone restores the file with the key of its own encoding.
#[tokio::test]
async fn one_chunk_under_two_encodings_restores_from_each_disk() -> Result<()> {
    let rig = Rig::new(&["a", "b"], &[])?;
    let bytes = noise(200 * 1024);
    rig.write("same.bin", &bytes)?;
    rig.away("b")?;
    rig.run().await?;
    rig.back("b")?;
    rig.away("a")?;
    let (_, reports) = rig.run().await?;
    rig.back("a")?;
    assert!(report(&reports, "b")?.sealed, "{reports:?}");
    let (version, reports) = rig.run().await?;
    for disk in ["a", "b"] {
        assert!(report(&reports, disk)?.sealed, "{reports:?}");
    }

    // One content, its chunks each under two keys, each disk holding one.
    let keys = rig.count(
        "SELECT min(n) FROM (SELECT count(DISTINCT key_id) AS n FROM Encodings GROUP BY chunk_id)",
    )?;
    assert_eq!(keys, 2);
    let (a, b) = (
        Rig::dest_id(&rig.cfg, &rig.disk("a"))?,
        Rig::dest_id(&rig.cfg, &rig.disk("b"))?,
    );
    let shared = rig.count(&format!(
        "SELECT count(*) FROM PackCopies x JOIN PackCopies y USING (pack_id) \
         WHERE x.dest_id = {a} AND y.dest_id = {b}"
    ))?;
    assert_eq!(shared, 0, "the disks hold the same pack");
    let copies = rig.count("SELECT count(*) FROM PackCopies")?;

    let deep = rig.verify(false, Depth::Bytes).await?;
    eprintln!(
        "verify --deep: {} pack copies checked of {copies}, missing {}, damaged {}",
        deep.pack_copies.checked, deep.missing, deep.damaged
    );
    assert!(deep.troubles.is_empty(), "{:?}", deep.troubles);
    assert_eq!((deep.missing, deep.damaged), (0, 0));
    assert_eq!(i64::try_from(deep.pack_copies.checked)?, copies);

    let expected = vec![(version, rig.snapshot()?)];
    // From this host's catalog, with one disk away at a time.
    rig.restores_alone(&rig.cfg, &["b"], &expected).await?;
    rig.restores_alone(&rig.cfg, &["a"], &expected).await?;
    // From each disk alone.
    let from_a = rig.recover("host-a", &rig.disk("a")).await?;
    rig.restores_alone(&from_a, &["b"], &expected).await?;
    let from_b = rig.recover("host-b", &rig.disk("b")).await?;
    rig.restores_alone(&from_b, &["a"], &expected).await?;
    Ok(())
}

/// Probe: a prune while a rotated disk is away. Prune admits every
/// configured destination, so it refuses while a disk is away; with both
/// attached it refuses again until each disk holds the kept versions
/// ("Run verify --deep --repair"). After the repair it prunes, and the rotation
/// goes on.
#[tokio::test]
async fn a_prune_while_a_rotated_disk_is_away() -> Result<()> {
    let rig = Rig::new(&["a", "b"], &[])?;
    rig.write("a.txt", b"one")?;
    rig.write("t1.bin", &noise(64 * 1024))?;
    rig.run().await?;
    rig.write("a.txt", b"two, longer")?;
    rig.remove("t1.bin")?;
    rig.write("t2.bin", &noise(64 * 1024))?;
    rig.away("a")?;
    rig.run().await?;
    rig.back("a")?;
    rig.write("a.txt", b"three, longer still")?;
    rig.remove("t2.bin")?;
    rig.away("b")?;
    rig.run().await?;
    // B is away: it holds versions 1 and 2, A holds 1 and 3.
    let prune = || async {
        crate::engine::prune::run(
            &crate::engine::prune::Request {
                config: &rig.cfg,
                name: "t",
                admin: None,
                policy: &crate::engine::prune::Retention {
                    last: 1,
                    ..crate::engine::prune::Retention::default()
                },
                limits: crate::engine::prune::RepackLimits::default(),
                deep: false,
                allow_large: None,
            },
            std::sync::Arc::new(CatalogLock::try_acquire(&rig.cfg, "t")?),
            || Err(anyhow!("no phrase")),
            |event| {
                if let crate::engine::prune::Event::Summary(summary) = event {
                    eprintln!("  prune summary: {summary:?}");
                }
                Ok(())
            },
        )
        .await
    };
    let away = prune().await;
    rig.back("b")?;
    eprintln!(
        "prune with B away: {:?}",
        away.as_ref().map_err(|err| format!("{err:#}"))
    );
    eprintln!(
        "versions pruned: {}",
        rig.count("SELECT count(*) FROM PrunedVersions")?
    );
    let Err(refused) = away else {
        return Err(anyhow!("a prune with B away went on"));
    };
    assert!(
        format!("{refused:#}").contains("is not there"),
        "{refused:#}"
    );
    let both = prune().await.map_err(|err| format!("{err:#}"));
    eprintln!(
        "prune with both, before a repair: {both:?}; A holds {:?}, B holds {:?}",
        rig.held("a")?,
        rig.held("b")?
    );
    assert_eq!(both, Err("Prune has work pending.".to_string()));
    assert_eq!(rig.count("SELECT count(*) FROM PrunedVersions")?, 0);
    let repaired = rig.verify(true, Depth::Size).await?;
    assert!(repaired.troubles.is_empty(), "{:?}", repaired.troubles);
    prune().await?;
    eprintln!(
        "prune after the repair: pruned {}; A holds {:?}, B holds {:?}",
        rig.count("SELECT count(*) FROM PrunedVersions")?,
        rig.held("a")?,
        rig.held("b")?
    );
    assert_eq!(rig.count("SELECT count(*) FROM PrunedVersions")?, 2);
    rig.write("a.txt", b"four, after the prune")?;
    rig.away("a")?;
    let (_, reports) = rig.run().await?;
    rig.back("a")?;
    assert!(report(&reports, "b")?.sealed);
    let (_, reports) = rig.run().await?;
    eprintln!("run with both after the prune: {reports:?}");
    let checked = rig.verify(false, Depth::Bytes).await?;
    eprintln!(
        "verify: missing {}, damaged {}, troubles {:?}; A holds {:?}, B holds {:?}",
        checked.missing,
        checked.damaged,
        checked.troubles,
        rig.held("a")?,
        rig.held("b")?
    );
    assert!(checked.troubles.is_empty());
    assert_eq!((checked.missing, checked.damaged), (0, 0));
    Ok(())
}

/// Probe: two rotated disks and an S3 destination that is always there. What
/// a disk lacks is copied from S3 (the encodings kept, nothing sealed again),
/// and `verify --repair` with the other disk away completes the disk that is
/// attached, while reporting the one that is away.
#[tokio::test]
async fn two_rotated_disks_and_an_s3_destination_that_is_always_there() -> Result<()> {
    let s3 = format!("s3://mock/bucket/t{:016x}", rand::random::<u64>());
    let rig = Rig::new(&["a", "b"], std::slice::from_ref(&s3))?;
    let pattern: Vec<u8> = (0..300_000_u32).map(|n| (n % 239) as u8).collect();
    rig.write("keep.bin", &pattern)?;
    rig.write("t1.bin", &noise(64 * 1024))?;
    rig.away("b")?;
    let (v1, reports) = rig.run().await?;
    rig.back("b")?;
    eprintln!("run 1 (A + S3): {reports:?}");
    let mut versions = vec![(v1, rig.snapshot()?)];

    rig.remove("t1.bin")?;
    rig.write("t2.bin", &noise(64 * 1024))?;
    rig.away("a")?;
    let (v2, reports) = rig.run().await?;
    rig.back("a")?;
    eprintln!("run 2 (B + S3): {reports:?}");
    assert!(report(&reports, "b")?.sealed);
    versions.push((v2, rig.snapshot()?));
    let doubled = rig.count(
        "SELECT count(*) FROM (SELECT chunk_id FROM Encodings GROUP BY chunk_id \
         HAVING count(DISTINCT key_id) > 1)",
    )?;
    eprintln!("chunks with two encodings after run 2: {doubled}");
    assert_eq!(doubled, 0, "B was sealed from source although S3 holds it");

    rig.remove("t2.bin")?;
    rig.write("t3.bin", &noise(64 * 1024))?;
    rig.away("b")?;
    let (v3, reports) = rig.run().await?;
    versions.push((v3, rig.snapshot()?));
    assert!(report(&reports, "a")?.sealed);
    eprintln!("after run 3: A holds {:?}", rig.held("a")?);
    let repaired = rig.verify(true, Depth::Size).await?;
    rig.back("b")?;
    eprintln!(
        "repair with B away: by copy {}, troubles {:?}; A holds {:?}, B holds {:?}",
        repaired.repaired_by_copy,
        repaired.troubles,
        rig.held("a")?,
        rig.held("b")?
    );
    assert_eq!(rig.held("a")?, set(&[v1, v2, v3]));
    assert!(!repaired.troubles.is_empty(), "B away is a trouble");

    // A alone (B away) restores every version; S3 is there but A is read first.
    let from_a = rig.recover("host-a", &rig.disk("a")).await?;
    rig.restores_alone(&from_a, &["b"], &versions).await?;
    Ok(())
}

/// Probe: a disk that comes back with its marker and an older catalog than
/// the one on record (a copy of it taken before the last run, or a disk
/// rolled back). The run refuses it with a message that says what to do,
/// and doing that makes it a destination again, completed.
#[tokio::test]
async fn a_disk_that_comes_back_older_is_refused_with_advice() -> Result<()> {
    let rig = Rig::new(&["a", "b"], &[])?;
    let a = rig.disk("a");
    rig.write("a.txt", b"one")?;
    rig.run().await?;
    let copy = std::process::Command::new("cp")
        .arg("-a")
        .arg(&a)
        .arg(rig.disk("a.old"))
        .status()?;
    assert!(copy.success());
    rig.write("a.txt", b"two, longer")?;
    let (v2, _) = rig.run().await?;
    fs::rename(&a, rig.disk("a.newer"))?;
    fs::rename(rig.disk("a.old"), &a)?;
    let before = objects(&a)?;
    let (_, reports) = rig.refused(false).await?;
    let reason = failed(&reports, "a")?;
    eprintln!("an older A comes back: {reason}");
    assert!(
        reason.contains("floor") && reason.contains("backup verify"),
        "{reason}"
    );
    assert_eq!(changed(&before, &objects(&a)?), Vec::<PathBuf>::new());
    assert!(report(&reports, "b")?.sealed);

    // Reconnect the original rather than erase evidence by lowering the floor.
    fs::rename(&a, rig.disk("a.old"))?;
    fs::rename(rig.disk("a.newer"), &a)?;
    let (v4, reports) = rig.run().await?;
    eprintln!(
        "after reconnecting the original: {:?}",
        report(&reports, "a")?
    );
    assert!(report(&reports, "a")?.sealed);
    let repaired = rig.verify(true, Depth::Size).await?;
    eprintln!(
        "repair: from unrecorded {}, troubles {:?}; A holds {:?}",
        repaired.from_unrecorded,
        repaired.troubles,
        rig.held("a")?
    );
    assert!(repaired.troubles.is_empty(), "{:?}", repaired.troubles);
    assert!(rig.held("a")?.is_superset(&set(&[v2, v4])));
    Ok(())
}

/// Probe: the same disk mounted at another path. A run takes it for a disk
/// that is not mounted; adding the new path alone is refused (its marker is
/// that of a destination on record); one edit that gives up the old path and
/// adds the new one moves the destination with its records.
#[tokio::test]
async fn the_same_disk_at_another_path_moves_with_its_records() -> Result<()> {
    let rig = Rig::new(&["a", "b"], &[])?;
    let (a, a2, b) = (rig.disk("a"), rig.disk("a2"), rig.disk("b"));
    rig.write("a.txt", b"one")?;
    let (v1, _) = rig.run().await?;
    let id = Rig::dest_id(&rig.cfg, &a)?;
    fs::rename(&a, &a2)?;
    rig.write("a.txt", b"two, longer")?;
    let (v2, reports) = rig.run().await?;
    eprintln!("A at another path, run: {}", failed(&reports, "a")?);

    let added = set_destinations(&rig.cfg, "t", &[&a, &b, &a2]);
    let added = added.map_err(|err| format!("{err:#}"));
    eprintln!("adding the new path alone: {added:?}");
    // The refusal says how to move it in one edit.
    let moved = format!(
        "`backup edit t --rm-to {} --to {}`",
        a.to_string_lossy(),
        a2.to_string_lossy()
    );
    assert!(
        added.as_ref().is_err_and(|err| err.contains(&moved)),
        "{added:?}"
    );

    set_destinations(&rig.cfg, "t", &[&a2, &b])?;
    assert_eq!(Rig::dest_id(&rig.cfg, &a2)?, id);
    let (v3, reports) = rig.run().await?;
    let at = report(&reports, "a2")?;
    eprintln!("after the move: {at:?}; it holds {:?}", rig.held("a2")?);
    assert!(at.sealed);
    assert!(rig.held("a2")?.is_superset(&set(&[v1, v2, v3])));
    Ok(())
}

/// The command a refused move suggests quotes its paths for a shell: given
/// to `sh`, it gives back the exact paths, also with a space or a single
/// quote in them.
#[tokio::test]
async fn the_move_a_refusal_suggests_is_quoted_for_a_shell() -> Result<()> {
    for (old, new) in [("disk 0", "new disk"), ("bob's disk", "bob's new disk")] {
        let rig = Rig::new(&[old, "b"], &[])?;
        let (from, to, b) = (rig.disk(old), rig.disk(new), rig.disk("b"));
        rig.write("a.txt", b"one")?;
        rig.run().await?;
        fs::rename(&from, &to)?;
        let err = set_destinations(&rig.cfg, "t", &[&from, &b, &to])
            .err()
            .ok_or_else(|| anyhow!("the same disk was added twice"))?;
        let told = format!("{err:#}");
        let command = told
            .split('`')
            .find(|part| part.starts_with("backup edit t --rm-to "))
            .ok_or_else(|| anyhow!("no command: {told}"))?;
        let words = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("printf '%s\\n' {command}"))
            .output()?;
        assert!(words.status.success(), "{command}");
        let expected = [
            "backup",
            "edit",
            "t",
            "--rm-to",
            from.to_str().ok_or_else(|| anyhow!("path"))?,
            "--to",
            to.to_str().ok_or_else(|| anyhow!("path"))?,
        ]
        .map(|word| format!("{word}\n"))
        .concat();
        assert_eq!(String::from_utf8(words.stdout)?, expected, "{command}");
    }
    Ok(())
}

/// `run --allow-absent` with a disk away. Without the flag the disk fails
/// the run as before; with it, the same refusal is told as absent, with the
/// newest version sealed there and when it was completed, the disk gets
/// nothing, and it is marked for the history check as a failed one is. The
/// disk that is there holds and seals the version. When the disk comes back,
/// the run supplies it with the version it records; a version whose
/// contents ended while the disk was away comes only with
/// `verify --repair`.
#[tokio::test]
async fn an_absent_disk_is_told_apart_and_completed_when_it_comes_back() -> Result<()> {
    let rig = Rig::new(&["a", "b"], &[])?;
    rig.write("a.txt", b"one")?;
    let (v1, reports) = rig.run().await?;
    assert!(report(&reports, "b")?.sealed, "{reports:?}");
    let b = Rig::dest_id(&rig.cfg, &rig.disk("b"))?;
    let dirty = || {
        rig.count(&format!(
            "SELECT pack_hold_dirty FROM DestinationState WHERE dest_id = {b}"
        ))
    };
    assert_eq!(dirty()?, 0);
    let completed = rig.count(&format!(
        "SELECT completed_at FROM Versions WHERE version_id = {v1}"
    ))?;

    // Without the flag: a failed destination, as before.
    rig.write("a.txt", b"two, longer")?;
    rig.write("t2.bin", &noise(64 * 1024))?;
    rig.away("b")?;
    let (v2, reports) = rig.run().await?;
    let reason = failed(&reports, "b")?;
    assert!(
        reason
            .contains("is not there. Check its path; if it is on a disk, mount the original disk."),
        "{reason}"
    );
    assert_eq!(dirty()?, 1);

    // With it: the same refusal, told as absent.
    rig.write("a.txt", b"three, longer still")?;
    rig.remove("t2.bin")?;
    rig.write("t3.bin", &noise(64 * 1024))?;
    let (v3, reports) = rig.run_with(true).await?;
    rig.back("b")?;
    let at_b = report(&reports, "b")?;
    assert_eq!(
        at_b.outcome,
        DestinationOutcome::Absent {
            reason,
            last_sealed: Some(LatestVersion {
                version: v1,
                completed_at: completed,
            }),
        }
    );
    assert_eq!((at_b.stored, at_b.held, at_b.sealed), (0, false, false));
    let at_a = report(&reports, "a")?;
    assert_eq!(at_a.outcome, DestinationOutcome::Supplied);
    assert!(at_a.held && at_a.sealed, "{reports:?}");
    assert_eq!(dirty()?, 1);
    assert_eq!(rig.held("b")?, set(&[v1]));

    // Back: the run supplies its own version, and checks the history there.
    rig.write("a.txt", b"four, the longest of all")?;
    rig.remove("t3.bin")?;
    let (v4, reports) = rig.run_with(true).await?;
    let at_b = report(&reports, "b")?;
    assert_eq!(at_b.outcome, DestinationOutcome::Supplied);
    assert!(at_b.held && at_b.sealed, "{reports:?}");
    assert_eq!(dirty()?, 0);
    let held = rig.held("b")?;
    assert!(held.contains(&v4) && !held.contains(&v2), "{held:?}");

    // The repair gives it the versions recorded while it was away.
    let repaired = rig.verify(true, Depth::Size).await?;
    assert!(repaired.troubles.is_empty(), "{:?}", repaired.troubles);
    let all = set(&[v1, v2, v3, v4]);
    assert_eq!(rig.held("b")?, all);
    assert_eq!(rig.sealed("b")?, all);
    Ok(())
}

/// With `--allow-absent`, only a disk that is not mounted is absent: two
/// disks mounted at each other's path (each holds the marker of the other)
/// and a disk rolled back to an older copy still fail, and are not marked
/// absent.
#[tokio::test]
async fn with_allow_absent_a_disk_that_is_there_and_refused_still_fails() -> Result<()> {
    let rig = Rig::new(&["a", "b", "c"], &[])?;
    let (a, b, c) = (rig.disk("a"), rig.disk("b"), rig.disk("c"));
    rig.write("a.txt", b"one")?;
    rig.run().await?;

    let swap = rig.disk("swap");
    fs::rename(&a, &swap)?;
    fs::rename(&b, &a)?;
    fs::rename(&swap, &b)?;
    rig.write("a.txt", b"two, longer")?;
    let (_, reports) = rig.refused(true).await?;
    fs::rename(&a, &swap)?;
    fs::rename(&b, &a)?;
    fs::rename(&swap, &b)?;
    for disk in ["a", "b"] {
        let why = failed(&reports, disk)?;
        assert!(why.contains("are two disks swapped?"), "{why}");
    }
    assert!(report(&reports, "c")?.sealed, "{reports:?}");

    let copy = std::process::Command::new("cp")
        .arg("-a")
        .arg(&c)
        .arg(rig.disk("c.old"))
        .status()?;
    assert!(copy.success());
    rig.write("a.txt", b"three, longer still")?;
    rig.run().await?;
    fs::rename(&c, rig.disk("c.newer"))?;
    fs::rename(rig.disk("c.old"), &c)?;
    rig.write("a.txt", b"four, the longest of all")?;
    let (_, reports) = rig.refused(true).await?;
    let why = failed(&reports, "c")?;
    assert!(why.contains("behind its recorded floor"), "{why}");
    assert!(report(&reports, "a")?.sealed, "{reports:?}");
    Ok(())
}

/// What a case puts at a disk's path.
type Put<'a> = Box<dyn Fn() -> std::io::Result<()> + 'a>;

/// What a run with `--allow-absent` makes of a disk in one case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    Absent,
    Failed,
    Admitted,
}

/// With `--allow-absent`, a disk is absent only when nothing is at its path
/// or its directory is an empty mount point (nothing mounted on it, no entry
/// of the backup's directory): a file, a link that leads nowhere or a link
/// to a directory without the backup's directory at its path, and a file or
/// a link at the backup's directory, fail the run. A link at its path that
/// leads to the disk's own directory is the disk.
#[tokio::test]
async fn with_allow_absent_only_nothing_or_an_empty_mount_point_is_absent() -> Result<()> {
    let rig = Rig::new(&["a", "b"], &[])?;
    let b = rig.disk("b");
    rig.write("a.txt", b"one")?;
    rig.run().await?;
    let namespace = fs::read_dir(&b)?
        .next()
        .ok_or_else(|| anyhow!("no namespace at b"))??
        .file_name();
    let (away, blank) = (rig.disk("b.away"), rig.disk("blank"));
    fs::create_dir(&blank)?;
    let cases: [(&str, Expect, Put<'_>); 8] = [
        ("nothing", Expect::Absent, Box::new(|| Ok(()))),
        (
            "an empty directory",
            Expect::Absent,
            Box::new(|| fs::create_dir(&b)),
        ),
        ("a file", Expect::Failed, Box::new(|| fs::write(&b, b"x"))),
        (
            "a link that leads nowhere",
            Expect::Failed,
            Box::new(|| std::os::unix::fs::symlink(rig.disk("none"), &b)),
        ),
        (
            "a link to an empty directory",
            Expect::Failed,
            Box::new(|| std::os::unix::fs::symlink(&blank, &b)),
        ),
        (
            "a link to the disk's directory",
            Expect::Admitted,
            Box::new(|| std::os::unix::fs::symlink(&away, &b)),
        ),
        (
            "a file at the backup's directory",
            Expect::Failed,
            Box::new(|| {
                fs::create_dir(&b)?;
                fs::write(b.join(&namespace), b"x")
            }),
        ),
        (
            "a link at the backup's directory",
            Expect::Failed,
            Box::new(|| {
                fs::create_dir(&b)?;
                std::os::unix::fs::symlink(away.join(&namespace), b.join(&namespace))
            }),
        ),
    ];
    for (round, (what, expect, put)) in cases.iter().enumerate() {
        fs::rename(&b, &away)?;
        put()?;
        rig.write("a.txt", format!("round {round}").as_bytes())?;
        let (_, reports) = if *expect == Expect::Failed {
            rig.refused(true).await?
        } else {
            rig.run_with(true).await?
        };
        let outcome = &report(&reports, "b")?.outcome;
        let found = match outcome {
            DestinationOutcome::Absent { .. } => Expect::Absent,
            DestinationOutcome::Failed(_) => Expect::Failed,
            _ => Expect::Admitted,
        };
        assert_eq!(found, *expect, "{what}: {outcome:?}");
        if *what == "a link to an empty directory" {
            assert!(
                matches!(outcome, DestinationOutcome::Failed(why) if why.contains("is a link")),
                "{what}: {outcome:?}"
            );
        }
        assert!(report(&reports, "a")?.sealed, "{what}: {reports:?}");
        if fs::symlink_metadata(&b).is_ok_and(|seen| seen.is_dir()) {
            fs::remove_dir_all(&b)?;
        } else if fs::symlink_metadata(&b).is_ok() {
            fs::remove_file(&b)?;
        }
        fs::rename(&away, &b)?;
    }
    Ok(())
}

/// With `--allow-absent`, a disk on record with a trailing slash (set in the
/// catalog: the command line leaves it out) is told as one without: a link
/// that leads nowhere at its path fails the run, never a disk that is away,
/// and a link to the disk's own directory is the disk, with the slash and
/// without it.
#[tokio::test]
async fn with_allow_absent_a_trailing_slash_changes_nothing_of_a_link() -> Result<()> {
    let rig = Rig::new(&["a", "b"], &[])?;
    let (b, away) = (rig.disk("b"), rig.disk("b.away"));
    rig.write("a.txt", b"one")?;
    rig.run().await?;
    let mut round = 0;
    for slash in [false, true] {
        if slash {
            let target = b.to_string_lossy().into_owned();
            let changed = rusqlite::Connection::open(rig.cfg.join("t.db"))?.execute(
                "UPDATE Destinations SET target = ?1 WHERE target = ?2",
                [format!("{target}/"), target],
            )?;
            assert_eq!(changed, 1);
        }
        for (leads_to, expect) in [
            (rig.disk("none"), Expect::Failed),
            (away.clone(), Expect::Admitted),
        ] {
            round += 1;
            fs::rename(&b, &away)?;
            std::os::unix::fs::symlink(&leads_to, &b)?;
            rig.write("a.txt", format!("round {round}").as_bytes())?;
            let (_, reports) = if expect == Expect::Failed {
                rig.refused(true).await?
            } else {
                rig.run_with(true).await?
            };
            fs::remove_file(&b)?;
            fs::rename(&away, &b)?;
            let outcome = &report(&reports, "b")?.outcome;
            let found = match outcome {
                DestinationOutcome::Absent { .. } => Expect::Absent,
                DestinationOutcome::Failed(why) => {
                    assert!(why.contains("a link that leads to nothing"), "{why}");
                    Expect::Failed
                }
                _ => Expect::Admitted,
            };
            assert_eq!(found, expect, "slash {slash}, {leads_to:?}: {outcome:?}");
            assert!(report(&reports, "a")?.sealed, "{reports:?}");
        }
    }
    Ok(())
}

/// With `--allow-absent`, an S3 destination is never absent: one whose host
/// is not in the configuration fails the run as without the flag.
#[tokio::test]
async fn with_allow_absent_an_s3_destination_is_never_absent() -> Result<()> {
    let s3 = format!("s3://mock/bucket/t{:016x}", rand::random::<u64>());
    let rig = Rig::new(&["a"], std::slice::from_ref(&s3))?;
    rig.write("a.txt", b"one")?;
    rig.run().await?;
    let conn = rusqlite::Connection::open(rig.cfg.join("t.db"))?;
    conn.execute(
        "UPDATE Destinations SET target = ?1 WHERE kind = 's3'",
        [s3.replacen("s3://mock/", "s3://nohost/", 1)],
    )?;
    drop(conn);
    rig.write("a.txt", b"two, longer")?;
    for allow_absent in [false, true] {
        let (_, reports) = rig.refused(allow_absent).await?;
        let remote = reports
            .values()
            .find(|destination| destination.target.starts_with("s3://"))
            .ok_or_else(|| anyhow!("no S3 report: {reports:?}"))?;
        assert!(
            matches!(&remote.outcome, DestinationOutcome::Failed(why) if why.contains("nohost")),
            "{remote:?}"
        );
    }
    Ok(())
}
