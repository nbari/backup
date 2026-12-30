use super::{CatalogLock, Mounts, SqliteCatalog, let_go, unmounted_above};
use crate::{
    engine::walk::{DiskNamespaces, MissingMount, UnreadReason, volume_gone},
    utils::format::escaped_path,
};
use anyhow::Result;
use std::{
    collections::{BTreeSet, HashMap},
    fmt,
    path::{Path, PathBuf},
};

#[derive(Default)]
pub(super) struct CarriedMounts {
    pub(super) points: BTreeSet<PathBuf>,
    pub(super) whole: BTreeSet<(PathBuf, PathBuf)>,
}

impl CarriedMounts {
    pub(super) fn source(&mut self, source: &Path, gone: &[(PathBuf, u64, u64)]) {
        for (mount, ..) in gone {
            self.whole.insert((source.to_path_buf(), mount.clone()));
            self.points.insert(mount.clone());
        }
    }

    pub(super) fn walked(&mut self, source: &Path, found_file: bool, points: BTreeSet<PathBuf>) {
        if !found_file {
            self.whole.extend(
                points
                    .iter()
                    .map(|mount| (source.to_path_buf(), mount.clone())),
            );
        }
        self.points.extend(points);
    }

    pub(super) fn warnings(&self) -> impl Iterator<Item = String> + '_ {
        self.points.iter().map(|path| {
            let path = escaped_path(path);
            format!(
                "Carrying entries on record for {path}: cannot confirm it is mounted. \
                 Mount the volume, or use --accept-unmounted {path} only if it is gone for good."
            )
        })
    }
}

/// The missing mounts a source is on. A configured file is on that of the
/// directory it is in: a mount once recorded at the file's own path is not
/// what holds it.
pub(super) fn gone_above(
    mounts: &Mounts,
    source: &Path,
    directory: bool,
) -> Vec<(PathBuf, u64, u64)> {
    let on = if directory {
        source
    } else {
        source.parent().unwrap_or(source)
    };
    unmounted_above(mounts, on)
}

pub(super) fn missing_below<'a>(
    mounts: &'a Mounts,
    path: &'a Path,
) -> impl Iterator<Item = &'a PathBuf> {
    mounts.before.iter().filter_map(move |(mount, &recorded)| {
        (mount != path
            && mount.starts_with(path)
            && mounts.held(mount)
            && volume_gone(mount, recorded) != Some(false))
        .then_some(mount)
    })
}

pub(super) fn walk_unread(
    points: &mut BTreeSet<PathBuf>,
    mounts: &Mounts,
    path: &Path,
    reason: &UnreadReason,
) {
    match reason {
        UnreadReason::MissingMount(MissingMount::Here, _) => {
            points.insert(path.to_path_buf());
            points.extend(missing_below(mounts, path).cloned());
        }
        // The walk found no directory at this path. It cannot reach any
        // of the held mount points here or below it.
        UnreadReason::MissingMount(MissingMount::Below, _) => points.extend(
            mounts
                .before
                .keys()
                .filter(|mount| mount.starts_with(path) && mounts.held(mount))
                .cloned(),
        ),
        _ => {}
    }
}

/// The check before the command line can create or tidy the key cache.
pub(crate) fn check_before_keys(lock: &CatalogLock, accept: &[PathBuf], carry: bool) -> Result<()> {
    if !carry {
        let catalog = lock.read_catalog()?;
        if catalog.before_first_recovered_version()? {
            let (accepted, _) = let_go(&catalog, accept)?;
            let dirs = catalog.configured_directories()?;
            let files = catalog.configured_files()?;
            let excluded = DiskNamespaces::configured(&catalog)?;
            Check::new(&catalog, &accepted, (&dirs, &files), &excluded)?.refuse(BTreeSet::new())?;
        }
    }
    Ok(())
}

/// A mount inside the backup's own archival tree is outside the scan. Check
/// where the path leads now, since it may have lost its recorded directory.
pub(super) fn source_mounts(
    catalog: &SqliteCatalog,
    excluded: &DiskNamespaces,
) -> Result<HashMap<PathBuf, (u64, u64)>> {
    let mut mounts = catalog.mount_points()?;
    mounts.retain(|path, _| excluded.containing(path).is_none());
    Ok(mounts)
}

/// The recorded mounts and configured sources for this run's two checks.
pub(super) struct Check<'a> {
    mounts: Mounts,
    dirs: Vec<&'a PathBuf>,
    files: Vec<&'a PathBuf>,
}

impl<'a> Check<'a> {
    pub(super) fn at_start(
        catalog: &SqliteCatalog,
        accepted: &[PathBuf],
        sources: (&'a [PathBuf], &'a [PathBuf]),
        excluded: &DiskNamespaces,
        (carry, dry_run): (bool, bool),
    ) -> Result<Option<Self>> {
        if carry || !catalog.before_first_recovered_version()? {
            return Ok(None);
        }
        let check = Self::new(catalog, accepted, sources, excluded)?;
        if !dry_run {
            check.refuse(BTreeSet::new())?;
        }
        Ok(Some(check))
    }

    fn new(
        catalog: &SqliteCatalog,
        accepted: &[PathBuf],
        (dirs, files): (&'a [PathBuf], &'a [PathBuf]),
        excluded: &DiskNamespaces,
    ) -> Result<Self> {
        let included = |path: &&PathBuf| path.is_absolute() && excluded.containing(path).is_none();
        Ok(Self {
            mounts: Mounts {
                before: source_mounts(catalog, excluded)?,
                accepted: accepted.iter().cloned().collect(),
                ..Mounts::default()
            },
            dirs: dirs.iter().filter(included).collect(),
            files: files.iter().filter(included).collect(),
        })
    }

    pub(super) fn refuse(&self, mut whole: BTreeSet<(PathBuf, PathBuf)>) -> Result<()> {
        for (sources, directory) in [(&self.dirs, true), (&self.files, false)] {
            for &source in sources {
                let gone = gone_above(&self.mounts, source, directory);
                if directory && !gone.is_empty() {
                    whole.extend(
                        missing_below(&self.mounts, source)
                            .map(|mount| (source.clone(), mount.clone())),
                    );
                }
                whole.extend(gone.into_iter().map(|(mount, ..)| (source.clone(), mount)));
            }
        }
        if whole.is_empty() {
            Ok(())
        } else {
            Err(Refusal(whole).into())
        }
    }
}

#[derive(Debug)]
struct Refusal(BTreeSet<(PathBuf, PathBuf)>);

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "No version was recorded. Before the first completed run after recovery, a run \
             refuses a source on a missing recorded mount, or a source directory with a \
             missing recorded mount below it and no file found to scan:"
        )?;
        for (source, mount) in &self.0 {
            writeln!(
                f,
                "  {}: recorded mount {} is not mounted or cannot be checked",
                escaped_path(source),
                escaped_path(mount)
            )?;
        }
        write!(
            f,
            "Mount each volume at its recorded point. Use --accept-unmounted PATH only if \
            the old mount is gone for good and the data is in place, or use --carry-unmounted to \
            carry the old content on purpose."
        )
    }
}

impl std::error::Error for Refusal {}
