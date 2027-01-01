//! Edit an existing backup's configured directories and files.
//!
//! Applies additions and removals to the requested sources.
//!
//! An edit that changes something works under the backup's lock: a run at work
//! reads the sources when it starts and the destinations when it stores, and an
//! edit in between would have it store the old sources in the new destinations.
//! An edit with nothing to add or remove shares the reader lock.

use crate::{
    db::sqlite::{DefinitionSettings, SqliteCatalog, history::VersionEdit, validate_source},
    engine::{
        create::{
            ensure_absolute_destinations, make_destination_directories, open_s3_destinations,
            source_destination_warnings, stored_retention, stored_targets,
        },
        destination,
        format1::{self, PublicationStatus},
        lock::CatalogLock,
        recipients, wkey,
    },
    storage::{DestinationKind, Namespace, retention::Retention},
    utils::format::{escaped_path, shell_word},
};
use anyhow::{Context as _, Result, anyhow, bail};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroizing;

/// Asks for the recovery phrase of a backup.
pub type AskPhrase = Box<dyn FnOnce() -> Result<Zeroizing<String>>>;

pub struct EditBackupRequest {
    pub name: String,
    pub config_dir: PathBuf,
    /// Source directories to add, as absolute paths (canonical from the CLI).
    pub add_directories: Vec<PathBuf>,
    /// Source files to add, as absolute paths (canonical from the CLI).
    pub add_files: Vec<PathBuf>,
    pub add_destinations: Vec<String>,
    pub remove_directories: Vec<PathBuf>,
    pub remove_files: Vec<PathBuf>,
    pub remove_destinations: Vec<String>,
    /// Destinations to remove by their number, as a label shows one whose
    /// target is not shown ("S3 destination #3").
    pub remove_destination_ids: Vec<i64>,
    /// The explicit retention to set (`Some`) or to clear (`None`, back to the
    /// bucket default) at S3 destinations of the result, by target.
    pub retention: Vec<(String, Option<Retention>)>,
    pub size_limits: Vec<(i64, Option<u64>)>,
    pub version_edits: Vec<VersionEdit>,
    /// Asks for the recovery phrase when enrollment or a retention change
    /// needs a writer and its file is missing. `None` for unattended edits.
    pub ask_phrase: Option<AskPhrase>,
}

pub struct EditBackupResult {
    pub warnings: Vec<String>,
    pub directories: Vec<PathBuf>,
    pub files: Vec<PathBuf>,
    pub destinations: Vec<String>,
    /// Removals that named nothing in the backup, as they were given.
    pub unmatched_removals: Vec<String>,
    /// The recipients, by number.
    pub recipients: Vec<recipients::Listed>,
    /// The backup reference, from the catalog. An error explains why
    /// it is unavailable and does not change the outcome of the edit.
    pub reference: Result<Option<String>>,
}

fn lock_for_edit(request: &EditBackupRequest, db_path: &Path) -> Result<Option<CatalogLock>> {
    let changes = !(request.add_directories.is_empty()
        && request.add_files.is_empty()
        && request.add_destinations.is_empty()
        && request.remove_directories.is_empty()
        && request.remove_files.is_empty()
        && request.remove_destinations.is_empty()
        && request.remove_destination_ids.is_empty()
        && request.retention.is_empty()
        && request.size_limits.is_empty()
        && request.version_edits.is_empty());
    if changes {
        super::ownership::writer(&request.config_dir, &request.name)?;
        crate::db::sqlite::admission::refuse_unsupported_if_known(db_path)?;
        let lock = CatalogLock::try_acquire_existing(&request.config_dir, &request.name)?;
        crate::db::sqlite::admission::admit_writer(db_path, &lock)?;
        crate::db::sqlite::pack_reads::ingest(db_path);
        Ok(Some(lock))
    } else {
        super::ownership::writer(&request.config_dir, &request.name)?;
        anyhow::ensure!(
            db_path.try_exists()?,
            "No backup named \"{}\" found. Create a new backup first.",
            request.name
        );
        Ok(None)
    }
}

/// Apply edits to a backup's configuration and return the resulting sets.
///
/// # Errors
/// Returns an error if an added source path is invalid, if the backup database
/// is missing or cannot be updated, or
/// [`CatalogBusy`](crate::engine::lock::CatalogBusy) if the request changes
/// something while another command is at work on the backup.
#[expect(
    clippy::too_many_lines,
    reason = "Validate and apply the edit in one ordered operation"
)]
pub fn edit(mut request: EditBackupRequest) -> Result<EditBackupResult> {
    for path in request.add_directories.iter().chain(&request.add_files) {
        validate_source(path)?;
    }
    request.add_destinations = stored_targets(std::mem::take(&mut request.add_destinations))?;
    ensure_absolute_destinations(&request.add_destinations)?;
    request.retention = stored_retention(std::mem::take(&mut request.retention))?;
    // Resolved once: the lock and the catalog are in one directory, wherever the
    // working directory goes meanwhile.
    request.config_dir = std::path::absolute(&request.config_dir)?;

    let db_path = request.config_dir.join(format!("{}.db", request.name));

    let lock = lock_for_edit(&request, &db_path)?.map(Arc::new);
    // Without a change the configuration is only read.
    let catalog = if lock.is_some() {
        SqliteCatalog::open(&db_path)?
    } else {
        SqliteCatalog::open_to_read(&db_path)?
    };

    let mut unmatched_removals = Vec::new();

    let existing = catalog.configured_directories()?;
    let remove = removal_targets(
        &existing,
        &request.add_directories,
        request.remove_directories,
        &mut unmatched_removals,
    );
    let directories = merge(existing, request.add_directories, &remove);

    let existing = catalog.configured_files()?;
    let remove = removal_targets(
        &existing,
        &request.add_files,
        request.remove_files,
        &mut unmatched_removals,
    );
    let files = merge(existing, request.add_files, &remove);

    request.remove_destinations = destination_removals(
        &catalog,
        std::mem::take(&mut request.remove_destinations),
        &request.remove_destination_ids,
        &mut request.add_destinations,
        &mut unmatched_removals,
    )?;

    // Destinations are independent targets (no parent/child collapsing).
    let existing = catalog.configured_destinations()?;
    unmatched_removals.extend(
        request
            .remove_destinations
            .iter()
            .filter(|target| {
                !existing.contains(target) && !request.add_destinations.contains(target)
            })
            .map(|target| shown_removal(target)),
    );
    no_move_onto_a_destination(
        &catalog.destinations()?,
        &request.add_destinations,
        &request.remove_destinations,
    )?;
    let destinations = merge_strings(
        existing.clone(),
        request.add_destinations,
        &request.remove_destinations,
    );
    // Made for what is in the new set and was not in the old one: a
    // destination that is added and removed at once is not made, and one that
    // is configured already is not made again. Its copies are on record: a
    // new disk in its place is a destination that is removed and added again,
    // which forgets them.
    let added: Vec<&String> = destinations
        .iter()
        .filter(|target| !existing.contains(target))
        .collect();
    ensure_retention_targets(&request.retention, &destinations)?;
    if !request.size_limits.is_empty() {
        let configured = catalog.destinations()?;
        for &(id, _) in &request.size_limits {
            anyhow::ensure!(
                configured.iter().any(|destination| destination.id == id
                    && destinations.contains(&destination.target)),
                "No configured destination {id}"
            );
        }
    }

    // Keep the lock through both publication and the final read of the labels.
    let mut warnings = Vec::new();
    if let Some(lock) = &lock {
        let publish = !destinations.is_empty() && catalog.latest_version()?.is_some();
        let enrolled = enroll_added(
            (&request.config_dir, &request.name),
            &mut request.ask_phrase,
            lock,
            &catalog,
            &added,
            &destinations,
            &request.retention,
        )?;
        if publish {
            ensure_writer(&catalog, lock, &request.name, &mut request.ask_phrase)?;
        }
        catalog.set_definition(
            &directories,
            &files,
            &destinations,
            &enrolled.idents,
            DefinitionSettings {
                retention: &request.retention,
                size_limits: &request.size_limits,
                versions: &request.version_edits,
            },
        )?;
        warnings = enrolled.warnings;
        warnings.extend(source_destination_warnings(
            &directories,
            catalog
                .destinations()?
                .iter()
                .map(|dest| (dest.kind, dest.target.as_str())),
        ));
        if publish {
            warnings.extend(publish_edit(&catalog, lock, false)?);
        }
    }

    Ok(EditBackupResult {
        warnings,
        directories,
        files,
        destinations: labels(&catalog)?,
        unmatched_removals,
        recipients: recipients::listing(&catalog)?,
        reference: recipients::reference(&request.config_dir, &request.name, &catalog),
    })
}

/// Report each outcome even when another destination refused the publication.
pub(super) fn publish_edit(
    catalog: &SqliteCatalog,
    lock: &Arc<CatalogLock>,
    report_success: bool,
) -> Result<Vec<String>> {
    let report = destination::on_a_thread(format1::publish(catalog, lock.clone(), false))
        .context("Edit saved locally; catalog publication failed")?;
    let mut notices = report
        .notices
        .iter()
        .map(|(id, n)| format!("Destination {id}: {n}"))
        .collect::<Vec<_>>();
    let destinations = catalog.destinations()?;
    let refused = report.ensure_not_refused().is_err();
    if report_success && report.destinations.is_empty() {
        notices.push("No destination received this catalog.".to_owned());
    }
    for (id, status) in &report.destinations {
        let row = destinations
            .iter()
            .find(|d| d.id == *id)
            .context("Destination no longer configured")?;
        let label = escaped_path(Path::new(&row.label()));
        match status {
            PublicationStatus::Away => notices.push(format!("Destination {id} ({label}) is away and still holds the earlier catalog; run the backup when it is connected.")),
            PublicationStatus::Pending(reason) => {
                notices.push(format!("Destination {id} ({label}): publication pending: {reason}"));
            }
            PublicationStatus::Acknowledged { generation, .. } if report_success || refused => {
                notices.push(format!("Destination {id} ({label}): published generation {}", generation.get()));
            }
            PublicationStatus::Acknowledged { .. } => {}
            PublicationStatus::Refused(reason) => {
                notices.push(format!("Destination {id} ({label}): publication refused: {reason}"));
            }
        }
    }
    if refused {
        notices.insert(
            0,
            "Edit saved locally. Catalog publication refused.".to_owned(),
        );
        bail!("{}", notices.join("; "));
    }
    Ok(notices)
}

fn ensure_writer<'a>(
    catalog: &'a SqliteCatalog,
    lock: &'a CatalogLock,
    name: &str,
    ask: &mut Option<AskPhrase>,
) -> Result<crate::db::sqlite::format1::Format1Writer<'a>> {
    wkey::ensure_writer(catalog, lock, name, || {
        ask.take().ok_or_else(|| {
            anyhow!("Writer file is missing and the recovery phrase cannot be asked for here")
        })?()
    })
}

/// Make and enroll the local and S3 destinations among `added` (see
/// [`destination::enroll`]), which go with those on record into
/// `destinations`: their identities. One that is in the way of a destination
/// on record (of the kind on record) is refused.
///
/// Obtain the certified writer before making a directory or contacting a bucket.
fn enroll_added(
    (config_dir, name): (&Path, &str),
    ask_phrase: &mut Option<AskPhrase>,
    lock: &Arc<CatalogLock>,
    catalog: &SqliteCatalog,
    added: &[&String],
    destinations: &[String],
    retention: &[(String, Option<Retention>)],
) -> Result<destination::Enrollment> {
    let enrolled = |target: &&String| {
        matches!(
            DestinationKind::of_target(target),
            DestinationKind::Filesystem | DestinationKind::S3
        )
    };
    let on_record = catalog.destinations()?;
    // A clear changes the policy just as a set does. Moves are resolved by
    // the marker at the new target during enrollment below.
    let changed: Vec<_> = on_record
        .iter()
        .filter(|row| row.kind == DestinationKind::S3 && destinations.contains(&row.target))
        .filter_map(|row| {
            let (_, wanted) = retention.iter().find(|(target, _)| *target == row.target)?;
            (row.retention != *wanted).then_some((row, *wanted))
        })
        .collect();
    if !added.iter().any(enrolled) && changed.is_empty() {
        return Ok(destination::Enrollment::default());
    }
    // Hold the matching reader gate before opening the writer credential or
    // touching a destination. After rollback this shares the retained gate.
    let reader = lock.read_catalog()?;
    let writer = ensure_writer(catalog, lock, name, ask_phrase)?;
    let identity = writer.credential()?.certificate().identity();
    let namespace = Namespace::format1(identity.backup());
    // Nothing is sent to open them: before a directory is made.
    // The destinations on record, by the kind on record. An S3 destination
    // that is given up is in nobody's way (one whose host is gone is given
    // up so); a disk is, even given up (a disk that is not mounted leaves
    // its mount point), unless its path cannot be used: it can only move,
    // with its records, to where its marker is.
    let stays = |kept: &&crate::db::sqlite::Destination| destinations.contains(&kept.target);
    let remote: Vec<_> = on_record.iter().filter(stays).cloned().collect();
    let local: Vec<_> = on_record
        .iter()
        .filter(|kept| stays(kept) || !DestinationKind::may_name_s3(kept.target.as_bytes()))
        .cloned()
        .collect();
    destination::check_retention(catalog, lock, changed)?;
    let remote = open_s3_destinations(added.iter().copied(), &remote, &namespace)?;
    let mut made =
        make_destination_directories(config_dir, added.iter().copied(), &local, &namespace)?;
    made.extend(remote);
    // A detached destination is not at a disk: the disk with its marker is
    // it, at its disk again (see `SqliteCatalog::set_destinations`).
    let active: Vec<destination::Kept> = reader
        .destinations()?
        .into_iter()
        .filter(|kept| kept.kind != DestinationKind::Detached)
        .filter(|kept| destinations.contains(&kept.target))
        // By their labels: they are only named, in an error. A disk shown
        // by its path is given up by it, any other by its number.
        .filter_map(|kept| {
            let label = kept.label();
            // A command to copy into a shell: each word quoted where it needs.
            let backup = shell_word(name);
            let give_up = if kept.kind == DestinationKind::Filesystem && label == kept.target {
                format!("backup edit {backup} --rm-to {}", shell_word(&label))
            } else {
                format!("backup edit {backup} --rm-id {}", kept.id)
            };
            kept.ident.map(|ident| destination::Kept {
                label,
                give_up,
                ident,
            })
        })
        .collect();
    destination::enroll(
        made,
        identity,
        &active,
        &destination::Retentions {
            by_target: retention
                .iter()
                .filter(|(target, _)| added.contains(&target))
                .cloned()
                .collect(),
            by_marker: on_record
                .iter()
                .filter(|row| match row.kind {
                    DestinationKind::Detached => destinations.contains(&row.target),
                    DestinationKind::S3 | DestinationKind::Filesystem => {
                        !destinations.contains(&row.target)
                    }
                })
                .filter_map(|row| Some((row.ident?, (catalog, lock, row))))
                .collect(),
        },
        destination::OnFailure::Keep,
    )
}

/// Refuse a retention for a target that is not a destination of the result.
fn ensure_retention_targets(
    retention: &[(String, Option<Retention>)],
    destinations: &[String],
) -> Result<()> {
    match retention
        .iter()
        .find(|(target, _)| !destinations.contains(target))
    {
        Some((target, _)) => bail!(
            "The retention of {} is set, and it is not a destination of this backup after this \
             edit",
            crate::storage::label(DestinationKind::S3, 0, target)
        ),
        None => Ok(()),
    }
}

/// The destinations of `catalog` by their labels: a stored target is never
/// printed.
fn labels(catalog: &SqliteCatalog) -> Result<Vec<String>> {
    #[cfg(test)]
    if let Some(check) = tests::BEFORE_LABELS.take() {
        check();
    }
    Ok(catalog
        .destinations()?
        .iter()
        .map(crate::db::sqlite::Destination::label)
        .collect())
}

/// An S3 target given up and added in one edit is not added, in any
/// spelling of it: the removal wins, as for any destination. Returns the
/// canonical spellings of the additions it took out.
fn not_added_if_given_up(add: &mut Vec<String>, remove: &[String]) -> Vec<String> {
    let given_up: Vec<String> = remove
        .iter()
        .filter_map(|value| canonical_s3(value))
        .collect();
    let mut cancelled = Vec::new();
    // `stored_targets` has already normalized the additions.
    add.retain(|target| {
        if given_up.contains(target) {
            cancelled.push(target.clone());
            return false;
        }
        true
    });
    cancelled
}

/// The stored targets the removals of destinations name, and only those
/// (an S3 target given up is first taken out of `add`,
/// [`not_added_if_given_up`]):
/// a target exactly as recorded, and, for an S3 target, every S3 destination
/// on record in any spelling of it; a value that is to be added
/// too (in `add`) goes as it is, which takes it out of the additions; and a
/// number by the target on record with it. A value that names nothing, and
/// was not an addition taken out (`cancelled`), and a number that names
/// none, are among `unmatched`. A number is taken only for a destination
/// shown by number because its target may contain credentials. A visible
/// target must be removed by target.
fn destination_removals(
    catalog: &SqliteCatalog,
    given: Vec<String>,
    ids: &[i64],
    add: &mut Vec<String>,
    unmatched: &mut Vec<String>,
) -> Result<Vec<String>> {
    let cancelled = not_added_if_given_up(add, &given);
    let on_record = catalog.destinations()?;
    let mut removals = Vec::new();
    for value in given {
        // An image can supply a different spelling. Match the displayed
        // target only for S3; a disk must match byte for byte.
        let canonical = canonical_s3(&value);
        let before = removals.len();
        for destination in &on_record {
            if destination.target == value
                || (destination.kind == DestinationKind::S3
                    && canonical.is_some()
                    && canonical_s3(&destination.target) == canonical)
            {
                removals.push(destination.target.clone());
            }
        }
        if removals.len() != before {
            continue;
        }
        if add.contains(&value) {
            removals.push(value);
        } else if !canonical.is_some_and(|it| cancelled.contains(&it)) {
            unmatched.push(shown_removal(&value));
        }
    }
    for id in ids {
        match on_record.iter().find(|destination| destination.id == *id) {
            Some(destination) if shown_by_number(destination) => {
                removals.push(destination.target.clone());
            }
            Some(destination) => bail!(
                "destination #{id} is {}: remove it by its target (--rm-to), not by its \
                 number",
                destination.display_label()
            ),
            None => unmatched.push(format!("destination #{id}")),
        }
    }
    Ok(removals)
}

/// Whether a destination is shown by its number, not by its target
/// ([`crate::storage::label`]).
pub(super) fn shown_by_number(destination: &crate::db::sqlite::Destination) -> bool {
    let label = destination.label();
    label == format!("destination #{}", destination.id)
        || label == format!("S3 destination #{}", destination.id)
}

/// The canonical spelling of `value` when it is an S3 target.
fn canonical_s3(value: &str) -> Option<String> {
    DestinationKind::may_name_s3(value.as_bytes())
        .then(|| crate::storage::s3::target::S3Target::parse(value).ok())
        .flatten()
        .map(|target| target.to_string())
}

/// A destination given up in an edit that adds one may be moving there (a
/// disk out of a path that cannot be used): a path that is a destination
/// already is not where it moves, and taking it as added would let the one
/// given up go with its records.
fn no_move_onto_a_destination(
    on_record: &[crate::db::sqlite::Destination],
    add: &[String],
    remove: &[String],
) -> Result<()> {
    let removed = |target: &String| remove.contains(target);
    if !on_record.iter().any(|row| removed(&row.target)) {
        return Ok(());
    }
    let taken = on_record
        .iter()
        .find(|row| add.contains(&row.target) && !removed(&row.target));
    match taken {
        // Named as a message names it: its spelling on record may not be shown.
        Some(taken) => Err(anyhow!(
            "{} is a destination already: a destination given up in the same edit is not \
             moved there. Give it up in an edit of its own, or add a path that is not one",
            taken.display_label()
        )),
        None => Ok(()),
    }
}

/// How a removal that named nothing is shown: a value that may name S3 and
/// is not an S3 target is not (it may carry keys).
fn shown_removal(value: &str) -> String {
    if DestinationKind::may_name_s3(value.as_bytes()) {
        canonical_s3(value)
            .unwrap_or_else(|| "a value that may name an S3 target (not shown)".to_string())
    } else {
        value.to_string()
    }
}

/// Resolve the paths to remove against what the backup holds (or is about to).
///
/// A removal names a stored path exactly as stored, so an entry can be dropped
/// after it is gone from disk. Sources are stored in canonical form, so a path
/// that matches nothing as typed but still exists is also tried in that form
/// (`--rm-dir ./src`, or the symlink that was given to `-d`). A removal that
/// matches neither way is added to `unmatched`.
fn removal_targets(
    existing: &[PathBuf],
    added: &[PathBuf],
    remove: Vec<PathBuf>,
    unmatched: &mut Vec<String>,
) -> Vec<PathBuf> {
    let is_known = |path: &PathBuf| existing.contains(path) || added.contains(path);

    remove
        .into_iter()
        .filter_map(|path| {
            if is_known(&path) {
                return Some(path);
            }
            if let Ok(canonical) = fs::canonicalize(&path)
                && is_known(&canonical)
            {
                return Some(canonical);
            }
            unmatched.push(escaped_path(&path));
            None
        })
        .collect()
}

/// Combine `existing` with `add`, drop anything in `remove`, and de-duplicate
/// while preserving a stable (sorted) order.
fn merge(existing: Vec<PathBuf>, add: Vec<PathBuf>, remove: &[PathBuf]) -> Vec<PathBuf> {
    let mut result: Vec<PathBuf> = existing
        .into_iter()
        .chain(add)
        .filter(|path| !remove.contains(path))
        .collect();

    result.sort();
    result.dedup();
    result
}

/// String variant of [`merge`] for destinations (which may be paths or S3 targets).
fn merge_strings(existing: Vec<String>, add: Vec<String>, remove: &[String]) -> Vec<String> {
    let mut result: Vec<String> = existing
        .into_iter()
        .chain(add)
        .filter(|target| !remove.contains(target))
        .collect();

    result.sort();
    result.dedup();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::create::{CreateBackupRequest, created as create};
    use anyhow::Context as _;
    use std::os::unix::fs::PermissionsExt;

    fn setup(dirs: &[&str], files: &[&str]) -> Result<(tempfile::TempDir, String)> {
        let temp_dir = crate::engine::testing::temp_config()?;
        let name = "demo".to_string();

        create(CreateBackupRequest {
            retention: Vec::new(),
            name: name.clone(),
            config_dir: temp_dir.path().to_path_buf(),
            directories: dirs.iter().map(PathBuf::from).collect(),
            files: files.iter().map(PathBuf::from).collect(),
            destinations: Vec::new(),
        })?;

        Ok((temp_dir, name))
    }

    fn request(
        dir: &std::path::Path,
        name: &str,
        add_dirs: &[&str],
        add_files: &[&str],
        rm_dirs: &[&str],
        rm_files: &[&str],
    ) -> EditBackupRequest {
        EditBackupRequest {
            retention: Vec::new(),
            name: name.to_string(),
            config_dir: dir.to_path_buf(),
            add_directories: add_dirs.iter().map(PathBuf::from).collect(),
            add_files: add_files.iter().map(PathBuf::from).collect(),
            add_destinations: Vec::new(),
            remove_directories: rm_dirs.iter().map(PathBuf::from).collect(),
            remove_files: rm_files.iter().map(PathBuf::from).collect(),
            remove_destinations: Vec::new(),
            remove_destination_ids: Vec::new(),
            size_limits: Vec::new(),
            version_edits: Vec::new(),
            ask_phrase: None,
        }
    }

    #[test]
    fn add_and_remove_destinations() -> Result<()> {
        let (temp_dir, name) = setup(&[], &[])?;

        let disk = temp_dir.path().join("mnt").join("a");
        let disk_target = disk.to_string_lossy().into_owned();
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec![disk_target.clone(), "s3://mock/bucket/x".to_string()];
        let result = edit(req)?;
        assert_eq!(
            result.destinations,
            vec![disk_target.clone(), "s3://mock/bucket/x".to_string()]
        );
        // The directory of an added destination is made, with the backup's
        // namespace in it: a run does not make it.
        let catalog = SqliteCatalog::open(&temp_dir.path().join(format!("{name}.db")))?;
        let namespace = crate::storage::Namespace::format1(&catalog.backup_id()?);
        assert!(disk.join(namespace.as_str()).is_dir());

        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.remove_destinations = vec![disk_target];
        let result = edit(req)?;
        assert_eq!(result.destinations, vec!["s3://mock/bucket/x".to_string()]);
        // Removing it leaves what is there alone.
        assert!(disk.is_dir());

        Ok(())
    }

    #[test]
    fn a_size_limit_is_set_and_cleared_without_changing_the_destination() -> Result<()> {
        let (config, name) = setup(&[], &[])?;
        let root = config.path();
        let disk = root.join("storage");
        let mut req = request(root, &name, &[], &[], &[], &[]);
        req.add_destinations = vec![
            disk.to_str()
                .ok_or_else(|| anyhow!("Test path is not UTF-8"))?
                .to_owned(),
        ];
        edit(req)?;
        let catalog = SqliteCatalog::open(&root.join(format!("{name}.db")))?;
        let before = catalog.destinations()?;
        let [destination] = before.as_slice() else {
            bail!("Expected one test destination");
        };

        let mut req = request(root, &name, &[], &[], &[], &[]);
        req.size_limits = vec![(destination.id, Some(1024))];
        edit(req)?;
        assert_eq!(catalog.size_limits()?, [(destination.id, 1024)]);
        assert_eq!(catalog.destinations()?, before);

        let mut req = request(root, &name, &[], &[], &[], &[]);
        req.size_limits = vec![(destination.id, None)];
        edit(req)?;
        assert_eq!(catalog.size_limits()?, [] as [(i64, u64); 0]);
        assert_eq!(catalog.destinations()?, before);
        Ok(())
    }

    #[test]
    fn labels_and_pins_are_saved_as_one_edit() -> Result<()> {
        let (config, name) = setup(&[], &[])?;
        let root = config.path();
        let path = root.join(format!("{name}.db"));
        let catalog = SqliteCatalog::open(&path)?;
        let (one, two) = (catalog.create_version()?, catalog.create_version()?);
        rusqlite::Connection::open(path)?
            .execute("UPDATE Versions SET scanned_at = 10, completed_at = 10", [])?;
        let mut req = request(root, &name, &[], &[], &[], &[]);
        req.version_edits = vec![
            VersionEdit::Label(one, "First run".to_owned()),
            VersionEdit::Pin(one, true),
        ];
        edit(req)?;
        let first = catalog
            .version_details(one)?
            .ok_or_else(|| anyhow!("Missing first version"))?;
        assert_eq!(first.label.as_deref(), Some("First run"));
        assert!(first.pinned);

        let mut req = request(root, &name, &[], &[], &[], &[]);
        req.version_edits = vec![
            VersionEdit::Pin(one, false),
            VersionEdit::Label(two, "First run".to_owned()),
        ];
        assert!(edit(req).is_err());
        assert_eq!(catalog.version_details(one)?, Some(first));

        let mut req = request(root, &name, &[], &[], &[], &[]);
        req.version_edits = vec![
            VersionEdit::Label(one, String::new()),
            VersionEdit::Pin(one, false),
        ];
        edit(req)?;
        let first = catalog
            .version_details(one)?
            .ok_or_else(|| anyhow!("Missing first version"))?;
        assert_eq!(first.label, None);
        assert!(!first.pinned);
        Ok(())
    }

    /// An edit can publish to one destination while refusing the other. Its
    /// error neither hides the success nor rolls back the committed edit.
    #[test]
    fn a_refusal_does_not_hide_the_edit_published_elsewhere() -> Result<()> {
        let (config, name) = setup(&[], &[])?;
        let root = config.path();
        let (first, second) = (root.join("first"), root.join("second"));
        let mut req = request(root, &name, &[], &[], &[], &[]);
        req.add_destinations = vec![
            first.to_str().context("test path")?.to_owned(),
            second.to_str().context("test path")?.to_owned(),
        ];
        edit(req)?;
        let path = root.join(format!("{name}.db"));
        let catalog = SqliteCatalog::open(&path)?;
        let version = catalog.create_version()?;
        rusqlite::Connection::open(path)?.execute("UPDATE Versions SET scanned_at=started_at, completed_at=started_at WHERE version_id=?1", [version])?;
        let namespace = Namespace::format1(&catalog.backup_id()?);
        fs::copy(
            first.join(namespace.as_str()).join("destination"),
            second.join(namespace.as_str()).join("destination"),
        )?;
        let mut req = request(root, &name, &[], &[], &[], &[]);
        req.version_edits
            .push(VersionEdit::Label(version, "kept".into()));
        let error = edit(req).err().context("refusal did not fail the edit")?;
        let text = format!("{error:#}");
        assert!(
            text.contains("Edit saved locally")
                && text.contains("marker changed")
                && text.contains("published generation"),
            "{text}"
        );
        let rows = catalog.destinations()?;
        let [good, bad] = rows.as_slice() else {
            bail!("expected two destinations")
        };
        assert!(good.heads.acked_gen > 0);
        assert_eq!(bad.heads.acked_gen, 0);
        assert_eq!(
            catalog
                .version_details(version)?
                .context("missing version")?
                .label
                .as_deref(),
            Some("kept")
        );
        Ok(())
    }

    /// No destination is added where the configuration directory keeps the
    /// files of a backup (this one or another), however it leads there.
    #[test]
    fn a_destination_at_the_files_of_a_backup_is_refused() -> Result<()> {
        let (temp_dir, name) = setup(&[], &[])?;
        let cfg = temp_dir.path();
        // What the directory holds, but for the files SQLite keeps next to a
        // catalog while it is open, which come and go with its connections.
        let held = || -> Result<Vec<std::ffi::OsString>> {
            let mut names = fs::read_dir(cfg)?
                .map(|entry| Ok(entry?.file_name()))
                .collect::<Result<Vec<_>>>()?;
            names.retain(|name| {
                let name = name.as_encoded_bytes();
                ![&b"-wal"[..], b"-shm", b"-journal"]
                    .iter()
                    .any(|side| name.ends_with(side))
            });
            names.sort();
            Ok(names)
        };
        let before = held()?;
        for target in [
            cfg.join("demo-skipped_files.log"),
            cfg.join("..")
                .join(cfg.file_name().unwrap_or_default())
                .join("other.db"),
        ] {
            let mut req = request(cfg, &name, &[], &[], &[], &[]);
            req.add_destinations = vec![target.to_string_lossy().into_owned()];
            let Err(err) = edit(req) else {
                return Err(anyhow!("a destination at the files of a backup was added"));
            };
            assert!(
                err.to_string().contains("keeps the files of a backup"),
                "{err:#}"
            );
        }
        assert_eq!(held()?, before);
        Ok(())
    }

    /// A destination that is configured already is not made again when it is
    /// added again: its copies are on record, and an empty disk in its place
    /// must not take them over. Removed and added again, it is a destination
    /// with nothing on record, and is made.
    #[test]
    fn a_configured_destination_is_not_made_again() -> Result<()> {
        let (temp_dir, name) = setup(&[], &[])?;
        let disk = temp_dir.path().join("disk");
        let target = disk.to_string_lossy().into_owned();
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec![target.clone()];
        edit(req)?;
        std::fs::remove_dir_all(&disk)?;
        std::fs::create_dir(&disk)?;

        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec![target.clone()];
        let result = edit(req)?;
        assert_eq!(result.destinations, vec![target.clone()]);
        assert_eq!(std::fs::read_dir(&disk)?.count(), 0);

        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.remove_destinations = vec![target.clone()];
        edit(req)?;
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec![target.clone()];
        let result = edit(req)?;
        assert_eq!(result.destinations, vec![target]);
        let catalog = SqliteCatalog::open(&temp_dir.path().join(format!("{name}.db")))?;
        let namespace = crate::storage::Namespace::format1(&catalog.backup_id()?);
        assert!(disk.join(namespace.as_str()).is_dir());

        Ok(())
    }

    /// A link to a configured destination is not another destination: its
    /// directory is the same, and the backup's directory made through it
    /// would sit under the records of the configured one (on the empty mount
    /// point of a disk that is not mounted). It is refused, also when the
    /// configured one is removed by the same edit, and nothing is made.
    #[test]
    fn a_link_to_a_configured_destination_is_refused() -> Result<()> {
        let (temp_dir, name) = setup(&[], &[])?;
        let disk = temp_dir.path().join("disk");
        let target = disk.to_string_lossy().into_owned();
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec![target.clone()];
        edit(req)?;
        // The disk is not mounted: its mount point is left, empty.
        std::fs::remove_dir_all(&disk)?;
        std::fs::create_dir(&disk)?;
        let alias = temp_dir.path().join("alias");
        std::os::unix::fs::symlink(&disk, &alias)?;
        let alias = alias.to_string_lossy().into_owned();

        for remove in [Vec::new(), vec![target.clone()]] {
            let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
            req.add_destinations = vec![alias.clone()];
            req.remove_destinations = remove;
            let err = edit(req)
                .err()
                .ok_or_else(|| anyhow!("a link to a destination was added"))?;
            assert!(
                format!("{err:#}").contains("is the directory of the destination"),
                "{err:#}"
            );
            assert_eq!(std::fs::read_dir(&disk)?.count(), 0);
        }
        let shown = edit(request(temp_dir.path(), &name, &[], &[], &[], &[]))?;
        assert_eq!(shown.destinations, vec![target]);

        Ok(())
    }

    /// Add `target` to the backup, and give back the error.
    fn refused(dir: &std::path::Path, name: &str, target: &std::path::Path) -> Result<String> {
        let mut req = request(dir, name, &[], &[], &[], &[]);
        req.add_destinations = vec![target.to_string_lossy().into_owned()];
        let err = edit(req)
            .err()
            .ok_or_else(|| anyhow!("{} was added", target.display()))?;
        Ok(format!("{err:#}"))
    }

    /// A destination that is in the way of a configured one is refused, also
    /// when the configured one is not there at all (no mount point) and the
    /// new one reaches its place through a link, or lies inside it, and when
    /// whether it is in the way cannot be told. Nothing is made.
    #[test]
    fn a_destination_in_the_way_of_another_is_refused() -> Result<()> {
        let (temp_dir, name) = setup(&[], &[])?;
        let mount = temp_dir.path().join("mount");
        let disk = mount.join("disk");
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec![disk.to_string_lossy().into_owned()];
        edit(req)?;
        let catalog = SqliteCatalog::open(&temp_dir.path().join(format!("{name}.db")))?;
        let namespace = crate::storage::Namespace::format1(&catalog.backup_id()?);
        drop(catalog);

        // The disk and its mount point are gone; `via` leads to `mount`.
        std::fs::remove_dir_all(&disk)?;
        let via = temp_dir.path().join("via");
        std::os::unix::fs::symlink(&mount, &via)?;
        let err = refused(temp_dir.path(), &name, &via.join("disk"))?;
        assert!(err.contains("is the directory of the destination"), "{err}");

        // Inside it, by another way: its namespace would be made with it.
        std::fs::create_dir(&disk)?;
        let nested = disk.join(namespace.as_str()).join("other");
        let err = refused(temp_dir.path(), &name, &nested)?;
        assert!(err.contains("inside a directory of this backup"), "{err}");
        // Also by another way to it (another mount of the disk is like a link
        // to it): the backup's directory is told by its name.
        std::fs::create_dir(disk.join(namespace.as_str()))?;
        let other_way = temp_dir.path().join("other-way");
        std::os::unix::fs::symlink(&disk, &other_way)?;
        let err = refused(
            temp_dir.path(),
            &name,
            &other_way.join(namespace.as_str()).join("heads"),
        )?;
        assert!(err.contains("inside a directory of this backup"), "{err}");
        assert_eq!(std::fs::read_dir(disk.join(namespace.as_str()))?.count(), 0);
        std::fs::remove_dir(disk.join(namespace.as_str()))?;
        // Around it.
        let err = refused(temp_dir.path(), &name, &mount)?;
        assert!(err.contains("holds the destination"), "{err}");
        assert_eq!(std::fs::read_dir(&disk)?.count(), 0);

        // What cannot be looked at cannot be told apart.
        std::fs::set_permissions(&mount, std::fs::Permissions::from_mode(0o000))?;
        let looked = std::fs::metadata(&disk).is_ok();
        let other = refused(temp_dir.path(), &name, &temp_dir.path().join("other"));
        std::fs::set_permissions(&mount, std::fs::Permissions::from_mode(0o700))?;
        if !looked {
            let err = other?;
            assert!(err.contains("Cannot look at the destination"), "{err}");
            assert!(!temp_dir.path().join("other").exists());
        }

        Ok(())
    }

    /// Nothing is made inside a configured destination by a path that goes
    /// up from a name that is not there (its heads stay what they are), nor
    /// through a configured link whose disk is gone (where it leads cannot be
    /// told). An edit that adds no destination does not need to tell: a disk
    /// that cannot be looked at can be removed.
    #[test]
    fn a_destination_that_cannot_be_placed_is_refused() -> Result<()> {
        let (temp_dir, name) = setup(&[], &[])?;
        let disk = temp_dir.path().join("disk");
        let link = temp_dir.path().join("link");
        std::fs::create_dir(&disk)?;
        std::os::unix::fs::symlink(&disk, &link)?;
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec![link.to_string_lossy().into_owned()];
        edit(req)?;
        let catalog = SqliteCatalog::open(&temp_dir.path().join(format!("{name}.db")))?;
        let namespace = crate::storage::Namespace::format1(&catalog.backup_id()?);
        drop(catalog);
        let heads = disk.join(namespace.as_str()).join("heads");
        std::fs::create_dir(&heads)?;
        std::fs::write(heads.join("1"), b"head")?;

        let up = heads
            .join("unused")
            .join("..")
            .join("..")
            .join("..")
            .join("..")
            .join("other");
        let err = refused(temp_dir.path(), &name, &up)?;
        assert!(err.contains("goes up"), "{err}");
        let names: Vec<_> = std::fs::read_dir(&heads)?
            .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("1")]);

        // The disk is away: the link leads nowhere, and the place it led to
        // cannot be told apart from a new one.
        let away = temp_dir.path().join("away");
        std::fs::rename(&disk, &away)?;
        let err = refused(temp_dir.path(), &name, &disk)?;
        assert!(err.contains("a link to what is not there"), "{err}");
        assert!(!disk.exists());

        // Removed, all the same.
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.remove_destinations = vec![link.to_string_lossy().into_owned()];
        assert_eq!(edit(req)?.destinations, Vec::<String>::new());

        Ok(())
    }

    /// A destination that is added and removed by one edit is not configured,
    /// and nothing is made for it.
    #[test]
    fn a_destination_added_and_removed_at_once_is_not_made() -> Result<()> {
        let (temp_dir, name) = setup(&[], &[])?;
        let disk = temp_dir.path().join("fresh").join("deep").join("dest");
        let target = disk.to_string_lossy().into_owned();

        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec![target.clone()];
        req.remove_destinations = vec![target];
        let result = edit(req)?;
        assert_eq!(result.destinations, Vec::<String>::new());
        assert!(!temp_dir.path().join("fresh").exists());

        Ok(())
    }

    /// While a run or a repair holds the lock, an edit changes nothing; looking at
    /// the configuration still works.
    #[test]
    fn edit_is_refused_while_the_backup_is_locked() -> Result<()> {
        use crate::engine::lock::CatalogBusy;

        let (temp_dir, name) = setup(&["/a/b"], &[])?;
        let lock = CatalogLock::try_acquire(temp_dir.path(), &name)?;

        let mut req = request(temp_dir.path(), &name, &["/c"], &[], &["/a/b"], &[]);
        req.add_destinations = vec!["/mnt/a".to_string()];
        let Err(err) = edit(req) else {
            return Err(anyhow!("edited a backup that is locked"));
        };
        assert!(err.downcast_ref::<CatalogBusy>().is_some(), "{err:#}");

        let shown = edit(request(temp_dir.path(), &name, &[], &[], &[], &[]))?;
        assert_eq!(shown.directories, vec![PathBuf::from("/a/b")]);
        assert_eq!(shown.destinations, Vec::<String>::new());

        drop(lock);
        let result = edit(request(
            temp_dir.path(),
            &name,
            &["/c"],
            &[],
            &["/a/b"],
            &[],
        ))?;
        assert_eq!(result.directories, vec![PathBuf::from("/c")]);

        Ok(())
    }

    thread_local! {
        pub(super) static BEFORE_LABELS: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::Cell::new(None) };
    }

    #[test]
    fn edit_keeps_the_lock_while_reading_result_labels() -> Result<()> {
        use crate::engine::lock::CatalogBusy;

        let (temp_dir, name) = setup(&[], &[])?;
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        let disk = temp_dir.path().join("disk");
        let target = disk.to_string_lossy().into_owned();
        req.add_destinations.push(target.clone());

        let config = temp_dir.path().to_path_buf();
        let backup = name.clone();
        BEFORE_LABELS.set(Some(Box::new(move || {
            let attempt = CatalogLock::try_acquire(&config, &backup);
            assert!(attempt.is_err_and(|err| err.is::<CatalogBusy>()));
        })));

        let result = edit(req)?;
        assert!(BEFORE_LABELS.take().is_none());
        assert_eq!(result.destinations, [target]);
        let _free = CatalogLock::try_acquire(temp_dir.path(), &name)?;
        Ok(())
    }

    #[test]
    fn add_and_remove_directories() -> Result<()> {
        let (temp_dir, name) = setup(&["/a/b"], &[])?;

        let result = edit(request(temp_dir.path(), &name, &["/c"], &[], &[], &[]))?;
        assert!(result.directories.contains(&PathBuf::from("/a/b")));
        assert!(result.directories.contains(&PathBuf::from("/c")));

        let result = edit(request(temp_dir.path(), &name, &[], &[], &["/a/b"], &[]))?;
        assert_eq!(result.directories, vec![PathBuf::from("/c")]);

        Ok(())
    }

    #[test]
    fn adding_and_removing_parent_keeps_existing_child() -> Result<()> {
        let (temp_dir, name) = setup(&["/home/user/docs"], &[])?;

        let result = edit(request(
            temp_dir.path(),
            &name,
            &["/home/user"],
            &[],
            &[],
            &[],
        ))?;
        assert_eq!(
            result.directories,
            [
                PathBuf::from("/home/user"),
                PathBuf::from("/home/user/docs")
            ]
        );
        let result = edit(request(
            temp_dir.path(),
            &name,
            &[],
            &[],
            &["/home/user"],
            &[],
        ))?;
        assert_eq!(result.directories, [PathBuf::from("/home/user/docs")]);

        Ok(())
    }

    #[test]
    fn adding_and_removing_directory_keeps_existing_file() -> Result<()> {
        let (temp_dir, name) = setup(&[], &["/data/notes.txt"])?;

        let result = edit(request(temp_dir.path(), &name, &["/data"], &[], &[], &[]))?;
        assert_eq!(result.directories, vec![PathBuf::from("/data")]);
        assert_eq!(result.files, [PathBuf::from("/data/notes.txt")]);
        let result = edit(request(temp_dir.path(), &name, &[], &[], &["/data"], &[]))?;
        assert_eq!(result.directories, [] as [PathBuf; 0]);
        assert_eq!(result.files, [PathBuf::from("/data/notes.txt")]);

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn removal_matches_the_canonical_form_of_a_path_that_exists() -> Result<()> {
        let sources = tempfile::tempdir()?;
        let root = fs::canonicalize(sources.path())?;
        let real = root.join("real");
        let file = root.join("file.txt");
        fs::create_dir(&real)?;
        fs::write(&file, b"x")?;
        std::os::unix::fs::symlink(&real, root.join("link"))?;

        // Stored in canonical form, as `new` and `edit` do.
        let stored_dir = real.to_string_lossy().into_owned();
        let stored_file = file.to_string_lossy().into_owned();
        let (temp_dir, name) = setup(&[&stored_dir], &[&stored_file])?;

        // Removed through the symlink and through a `..` spelling.
        let typed_dir = root.join("link").to_string_lossy().into_owned();
        let typed_file = real
            .join("..")
            .join("file.txt")
            .to_string_lossy()
            .into_owned();
        let result = edit(request(
            temp_dir.path(),
            &name,
            &[],
            &[],
            &[&typed_dir],
            &[&typed_file],
        ))?;

        assert_eq!(result.directories, Vec::<PathBuf>::new());
        assert_eq!(result.files, Vec::<PathBuf>::new());
        assert_eq!(result.unmatched_removals, Vec::<String>::new());

        Ok(())
    }

    #[test]
    fn removal_that_matches_nothing_is_reported() -> Result<()> {
        let (temp_dir, name) = setup(&["/data"], &["/etc/hosts"])?;

        let mut req = request(
            temp_dir.path(),
            &name,
            &[],
            &[],
            &["/gone/dir"],
            &["/gone/file"],
        );
        req.remove_destinations = vec!["/nowhere".to_string()];
        let result = edit(req)?;

        assert_eq!(result.directories, vec![PathBuf::from("/data")]);
        assert_eq!(result.files, vec![PathBuf::from("/etc/hosts")]);
        assert_eq!(
            result.unmatched_removals,
            vec![
                "/gone/dir".to_string(),
                "/gone/file".to_string(),
                "/nowhere".to_string()
            ]
        );

        // A stored entry that is gone from disk is still removed by its stored form.
        let result = edit(request(
            temp_dir.path(),
            &name,
            &[],
            &[],
            &["/data"],
            &["/etc/hosts"],
        ))?;
        assert_eq!(result.directories, Vec::<PathBuf>::new());
        assert_eq!(result.files, Vec::<PathBuf>::new());
        assert_eq!(result.unmatched_removals, Vec::<String>::new());

        Ok(())
    }

    #[test]
    fn a_relative_destination_is_refused() -> Result<()> {
        let (temp_dir, name) = setup(&["/data/a"], &[])?;

        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec!["store".to_string()];
        let error = edit(req)
            .err()
            .ok_or_else(|| anyhow!("a relative destination was accepted"))?;
        assert!(error.to_string().contains("must be absolute"), "{error}");

        // Only a recovery detaches a destination, with nothing else changed.
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec![DestinationKind::detached_target(&[1; 16])];
        req.add_directories = vec![PathBuf::from("/data/b")];
        let error = edit(req)
            .err()
            .ok_or_else(|| anyhow!("a detached destination was added"))?;
        assert!(error.to_string().contains("detached only by"), "{error}");
        let req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        assert_eq!(edit(req)?.directories, vec![PathBuf::from("/data/a")]);

        // A bucket is not a path.
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec!["s3://mock/bucket/prefix".to_string()];
        assert_eq!(
            edit(req)?.destinations,
            vec!["s3://mock/bucket/prefix".to_string()]
        );

        Ok(())
    }

    /// A disk whose path looks like an S3 target moves with its records to
    /// a path added in the same edit where its marker is.
    #[test]
    fn a_disk_moves_with_its_records_to_where_its_marker_is() -> Result<()> {
        let temp_dir = crate::engine::testing::temp_config()?;
        let disk = temp_dir.path().join("disk");
        let disk_target = disk.to_string_lossy().into_owned();
        // A second one after it: a row made again would not have its id.
        let other = temp_dir.path().join("other").to_string_lossy().into_owned();
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: "demo".to_string(),
            config_dir: temp_dir.path().to_path_buf(),
            directories: vec![PathBuf::from("/data")],
            files: Vec::new(),
            destinations: vec![disk_target.clone(), other.clone()],
        })?;
        let alias = temp_dir.path().join("S3:CANARY");
        std::os::unix::fs::symlink(&disk, &alias)?;
        let db = temp_dir.path().join("demo.db");
        rusqlite::Connection::open(&db)?.execute(
            "UPDATE Destinations SET target = ?1 WHERE target = ?2",
            [alias.to_str().context("disk alias")?, disk_target.as_str()],
        )?;
        let before = SqliteCatalog::open_to_read(&db)?.destinations()?;
        let [was, _] = before.as_slice() else {
            return Err(anyhow!("{before:?}"));
        };

        let mut req = request(temp_dir.path(), "demo", &[], &[], &[], &[]);
        req.remove_destination_ids = vec![was.id];
        req.add_destinations = vec![disk_target.clone()];
        let result = edit(req)?;
        assert_eq!(result.destinations, vec![disk_target.clone(), other]);
        let after = SqliteCatalog::open_to_read(&db)?.destinations()?;
        let [now, _] = after.as_slice() else {
            return Err(anyhow!("{after:?}"));
        };
        assert_eq!(
            (now.id, now.ident, &now.target),
            (was.id, was.ident, &disk_target)
        );
        Ok(())
    }

    /// A disk on record at a path that cannot be used, which holds records,
    /// is not given up in the edit that adds a disk without its marker: that
    /// disk is not where it is. Given up alone, it goes with its records.
    #[test]
    fn a_disk_with_records_is_not_moved_to_a_disk_without_its_marker() -> Result<()> {
        refuse_moving_a_disk_with_records(false)
    }

    #[test]
    fn a_disk_with_a_pack_copy_is_not_moved_to_a_disk_without_its_marker() -> Result<()> {
        refuse_moving_a_disk_with_records(true)
    }

    fn refuse_moving_a_disk_with_records(pack_copy: bool) -> Result<()> {
        let temp_dir = crate::engine::testing::temp_config()?;
        let disk = temp_dir.path().join("disk");
        let disk_target = disk.to_string_lossy().into_owned();
        let other = temp_dir.path().join("other").to_string_lossy().into_owned();
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: "demo".to_string(),
            config_dir: temp_dir.path().to_path_buf(),
            directories: vec![PathBuf::from("/data")],
            files: Vec::new(),
            destinations: vec![disk_target.clone(), other.clone()],
        })?;
        let alias = temp_dir.path().join("S3:CANARY");
        std::os::unix::fs::symlink(&disk, &alias)?;
        let alias = alias.to_str().context("disk alias")?;
        let db = temp_dir.path().join("demo.db");
        let raw = rusqlite::Connection::open(&db)?;
        raw.execute(
            "UPDATE Destinations SET target = ?1 WHERE target = ?2",
            [alias, disk_target.as_str()],
        )?;
        if pack_copy {
            raw.execute_batch(
                "INSERT INTO Packs (hash, len, body_len) VALUES (zeroblob(32), 33, 33)",
            )?;
            raw.execute(
                "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen)
                 SELECT pack_id, dest_id, 'uploaded', 1 FROM Packs CROSS JOIN Destinations
                 WHERE target = ?1",
                [alias],
            )?;
        } else {
            raw.execute(
                "UPDATE Destinations SET floor_gen = 1, floor_head = zeroblob(32)
                 WHERE target = ?1",
                [alias],
            )?;
        }
        drop(raw);
        let before = SqliteCatalog::open_to_read(&db)?.destinations()?;
        let was = before
            .iter()
            .find(|destination| destination.target != other)
            .ok_or_else(|| anyhow!("{before:?}"))?;

        let empty = temp_dir.path().join("empty").to_string_lossy().into_owned();
        let mut req = request(temp_dir.path(), "demo", &[], &[], &[], &[]);
        req.remove_destination_ids = vec![was.id];
        req.add_destinations = vec![empty];
        let error = edit(req)
            .err()
            .ok_or_else(|| anyhow!("a disk with records was replaced"))?;
        let shown = format!("{error:#}");
        assert!(shown.contains("its records would be lost"), "{shown}");
        assert!(!shown.contains("CANARY"), "{shown}");
        assert_eq!(SqliteCatalog::open_to_read(&db)?.destinations()?, before);

        // Nor to a path that is a destination already.
        let mut req = request(temp_dir.path(), "demo", &[], &[], &[], &[]);
        req.remove_destination_ids = vec![was.id];
        req.add_destinations = vec![other.clone()];
        let error = edit(req)
            .err()
            .ok_or_else(|| anyhow!("a disk with records was moved onto another"))?;
        assert!(
            format!("{error:#}").contains("is a destination already"),
            "{error:#}"
        );
        assert_eq!(SqliteCatalog::open_to_read(&db)?.destinations()?, before);

        // The one in the way is named as a message names it: an S3 row whose
        // spelling looks local is not shown by it.
        let set_kind = |kind: &str| {
            let raw = rusqlite::Connection::open(&db)?;
            raw.execute(
                "UPDATE Destinations SET kind = ?1 WHERE target = ?2",
                [kind, other.as_str()],
            )
        };
        set_kind("s3")?;
        let mut req = request(temp_dir.path(), "demo", &[], &[], &[], &[]);
        req.remove_destination_ids = vec![was.id];
        req.add_destinations = vec![other.clone()];
        let shown = edit(req)
            .err()
            .map(|error| format!("{error:#}"))
            .ok_or_else(|| anyhow!("a disk was moved onto another"))?;
        set_kind("filesystem")?;
        assert!(shown.contains("is a destination already"), "{shown}");
        assert!(!shown.contains(&other), "{shown}");
        assert_eq!(SqliteCatalog::open_to_read(&db)?.destinations()?, before);

        // A removal that names nothing on record gives nothing up.
        let mut req = request(temp_dir.path(), "demo", &["/more"], &[], &[], &[]);
        req.remove_destinations = vec![temp_dir.path().join("none").to_string_lossy().into_owned()];
        req.add_destinations = vec![other.clone()];
        assert!(edit(req)?.directories.contains(&PathBuf::from("/more")));
        assert_eq!(SqliteCatalog::open_to_read(&db)?.destinations()?, before);

        let mut req = request(temp_dir.path(), "demo", &[], &[], &[], &[]);
        req.remove_destination_ids = vec![was.id];
        assert_eq!(edit(req)?.destinations, vec![other]);
        Ok(())
    }

    /// A destination given up and added in the same edit is not one the
    /// edit moves onto (no refusal): the removal wins, as in any edit.
    #[test]
    fn a_destination_given_up_and_added_in_one_edit_is_given_up() -> Result<()> {
        let (temp_dir, name) = setup(&["/data/a"], &[])?;
        let disk = temp_dir.path().join("disk");
        std::fs::create_dir_all(&disk)?;
        let disk = disk.to_string_lossy().into_owned();
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec![disk.clone()];
        edit(req)?;
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec![disk.clone()];
        req.remove_destinations = vec![disk.clone()];
        let result = edit(req)?;
        assert_eq!(result.unmatched_removals, Vec::<String>::new());
        assert_eq!(result.destinations, Vec::<String>::new());

        // One that is not on record is not added, nor made.
        let other = temp_dir.path().join("other");
        let other_target = other.to_string_lossy().into_owned();
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec![other_target.clone()];
        req.remove_destinations = vec![other_target];
        let result = edit(req)?;
        assert_eq!(result.unmatched_removals, Vec::<String>::new());
        assert_eq!(result.destinations, Vec::<String>::new());
        assert!(!other.exists());
        Ok(())
    }

    /// A target can be removed by its stored spelling or its displayed label.
    #[test]
    fn a_target_is_removed_as_it_is_on_record() -> Result<()> {
        let (temp_dir, name) = setup(&["/data/a"], &[])?;
        let db = temp_dir.path().join(format!("{name}.db"));
        let stored = "s3://foo/bucket/".to_string();
        crate::db::sqlite::SqliteCatalog::open(&db)?.set_destinations(
            std::slice::from_ref(&stored),
            &crate::db::sqlite::Idents::new(),
        )?;
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.remove_destinations = vec![stored.clone()];
        let result = edit(req)?;
        assert_eq!(result.destinations, Vec::<String>::new());
        assert_eq!(result.unmatched_removals, Vec::<String>::new());

        // And by the spelling its label shows.
        crate::db::sqlite::SqliteCatalog::open(&db)?.set_destinations(
            std::slice::from_ref(&stored),
            &crate::db::sqlite::Idents::new(),
        )?;
        let shown = crate::db::sqlite::SqliteCatalog::open(&db)?
            .destinations()?
            .first()
            .map(crate::db::sqlite::Destination::label);
        assert_eq!(shown.as_deref(), Some("s3://foo/bucket"));
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.remove_destinations = vec!["s3://foo/bucket".to_string()];
        let result = edit(req)?;
        assert_eq!(result.destinations, Vec::<String>::new());
        assert_eq!(result.unmatched_removals, Vec::<String>::new());
        Ok(())
    }

    /// An S3 target given up names every S3 destination on record in any
    /// spelling of it, and only those: a row of another kind at such a
    /// spelling stays. Given up and added at once, it is given up and nothing
    /// is added, as for any destination.
    #[test]
    fn an_s3_target_given_up_names_every_s3_row_of_it() -> Result<()> {
        use crate::db::sqlite::{Idents, SqliteCatalog};
        let shown = |db: &std::path::Path| -> Result<Vec<(String, String)>> {
            Ok(SqliteCatalog::open(db)?
                .destinations()?
                .into_iter()
                .map(|row| (row.kind.tag().to_string(), row.target))
                .collect())
        };
        let (temp_dir, name) = setup(&["/data/a"], &[])?;
        let db = temp_dir.path().join(format!("{name}.db"));
        let spellings = [
            "s3://foo/bucket".to_string(),
            "s3://foo/bucket/".to_string(),
        ];

        // Both spellings on record: either removes both.
        for given in &spellings {
            SqliteCatalog::open(&db)?.set_destinations(&spellings, &Idents::new())?;
            let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
            req.remove_destinations = vec![given.clone()];
            let result = edit(req)?;
            assert_eq!(result.unmatched_removals, Vec::<String>::new(), "{given}");
            assert_eq!(shown(&db)?, Vec::<(String, String)>::new(), "{given}");
        }

        // Given up and added at once, in another spelling: nothing is added
        // (and nothing is enrolled: the host is not configured).
        SqliteCatalog::open(&db)?
            .set_destinations(std::slice::from_ref(&spellings[1]), &Idents::new())?;
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.remove_destinations = vec![spellings[0].clone()];
        req.add_destinations = vec![spellings[0].clone()];
        let result = edit(req)?;
        assert_eq!(result.unmatched_removals, Vec::<String>::new());
        assert_eq!(shown(&db)?, Vec::<(String, String)>::new());

        // A row of another kind at a spelling of it is not named by it.
        let raw = rusqlite::Connection::open(&db)?;
        raw.execute(
            "INSERT INTO Destinations (kind, target, ident) VALUES ('filesystem', ?1, ?2)",
            rusqlite::params![&spellings[1], [1_u8; 16].as_slice()],
        )?;
        drop(raw);
        let before = shown(&db)?;
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.remove_destinations = vec![spellings[0].clone()];
        let result = edit(req)?;
        assert_eq!(result.unmatched_removals.len(), 1);
        assert_eq!(shown(&db)?, before);

        // Nor in the other direction, with its records: a removal that names
        // no row goes to no row, whatever its canonical spelling is.
        SqliteCatalog::open(&db)?.set_destinations(&[], &Idents::new())?;
        let raw = rusqlite::Connection::open(&db)?;
        raw.pragma_update(None, "foreign_keys", false)?;
        raw.execute(
            "INSERT INTO Destinations (kind, target, ident) VALUES ('filesystem', ?1, ?2)",
            rusqlite::params![&spellings[0], [2_u8; 16].as_slice()],
        )?;
        raw.execute(
            "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen) VALUES (1, ?1, 'verified', 1)",
            [raw.last_insert_rowid()],
        )?;
        let copies = |raw: &rusqlite::Connection| -> Result<i64> {
            Ok(raw.query_row("SELECT COUNT(*) FROM PackCopies", [], |row| row.get(0))?)
        };
        let before = shown(&db)?;
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.remove_destinations = vec![spellings[1].clone()];
        let result = edit(req)?;
        assert_eq!(result.unmatched_removals.len(), 1);
        assert_eq!(shown(&db)?, before);
        assert_eq!(copies(&raw)?, 1);

        // An addition given up in another spelling is a removal that named
        // something: nothing is said of it, and nothing is added.
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec!["s3://foo/other".to_string()];
        req.remove_destinations = vec!["s3://foo/other/".to_string()];
        let result = edit(req)?;
        assert_eq!(result.unmatched_removals, Vec::<String>::new());
        assert_eq!(shown(&db)?, before);
        assert_eq!(copies(&raw)?, 1);
        Ok(())
    }

    /// A disk at a path that may name S3 is not shown when a disk added
    /// is in its way. The refused edit leaves the sources as they were.
    #[test]
    fn a_refused_edit_changes_nothing_and_shows_no_stored_target() -> Result<()> {
        let (temp_dir, name) = setup(&["/data/a"], &[])?;
        let disk = temp_dir.path().join("disk");
        std::fs::create_dir_all(&disk)?;
        let alias = temp_dir.path().join("S3:CANARY");
        std::os::unix::fs::symlink(&disk, &alias)?;
        let alias = alias.to_str().context("disk alias")?.to_owned();
        let db = temp_dir.path().join(format!("{name}.db"));
        crate::db::sqlite::SqliteCatalog::open(&db)?.set_destinations(
            std::slice::from_ref(&alias),
            &crate::db::sqlite::Idents::from([(alias.clone(), [3; 16])]),
        )?;

        let mut req = request(temp_dir.path(), &name, &["/data/b"], &[], &["/data/a"], &[]);
        req.add_destinations = vec![disk.to_string_lossy().into_owned()];
        let Err(err) = edit(req) else {
            return Err(anyhow!("a disk in the way of another was added"));
        };
        let shown = format!("{err:#}");
        assert!(!shown.contains("CANARY"), "{shown}");
        assert!(shown.contains("destination #"), "{shown}");
        let catalog = crate::db::sqlite::SqliteCatalog::open(&db)?;
        assert_eq!(
            catalog.configured_directories()?,
            vec![PathBuf::from("/data/a")]
        );
        Ok(())
    }

    /// A destination whose target is not shown is removed by its number; a
    /// number that names none is told as one.
    #[test]
    fn a_destination_is_removed_by_its_number() -> Result<()> {
        let (temp_dir, name) = setup(&["/data/a"], &[])?;
        let db = temp_dir.path().join(format!("{name}.db"));
        let sensitive = "s3://key:CANARY@host/bucket".to_string();
        crate::db::sqlite::SqliteCatalog::open(&db)?.set_destinations(
            std::slice::from_ref(&sensitive),
            &crate::db::sqlite::Idents::new(),
        )?;
        let req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        let shown = edit(req)?.destinations;
        let [label] = shown.as_slice() else {
            return Err(anyhow!("{shown:?}"));
        };
        let id: i64 = label
            .strip_prefix("S3 destination #")
            .ok_or_else(|| anyhow!("{label}"))?
            .parse()?;

        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.remove_destination_ids = vec![id, id + 40];
        let result = edit(req)?;
        assert_eq!(result.destinations, Vec::<String>::new());
        assert_eq!(
            result.unmatched_removals,
            vec![format!("destination #{}", id + 40)]
        );

        // A disk shown by its path is removed by that path alone.
        let disk = temp_dir.path().join("disk");
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec![disk.to_str().ok_or_else(|| anyhow!("path"))?.to_owned()];
        edit(req)?;
        let disk_ids = crate::db::sqlite::SqliteCatalog::open(&db)?
            .destinations()?
            .into_iter()
            .map(|destination| destination.id)
            .collect::<Vec<_>>();
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.remove_destination_ids = disk_ids;
        let error = edit(req)
            .err()
            .ok_or_else(|| anyhow!("a disk was removed by its number"))?
            .to_string();
        assert!(error.contains("remove it by its target"), "{error}");
        let kept = edit(request(temp_dir.path(), &name, &[], &[], &[], &[]))?.destinations;
        assert_eq!(kept.len(), 1, "{kept:?}");
        Ok(())
    }

    #[test]
    fn relative_sources_are_refused() -> Result<()> {
        let (temp_dir, name) = setup(&["/data"], &[])?;

        for (dirs, files) in [(vec!["relative/dir"], vec![]), (vec![], vec!["file.txt"])] {
            let error = edit(request(temp_dir.path(), &name, &dirs, &files, &[], &[]))
                .err()
                .ok_or_else(|| anyhow!("a relative source was accepted"))?;
            assert!(
                error
                    .to_string()
                    .starts_with("Source path must be absolute: ")
            );
        }
        assert!(setup(&["relative/dir"], &[]).is_err());
        assert!(setup(&[], &["file.txt"]).is_err());

        // Nothing was stored.
        let result = edit(request(temp_dir.path(), &name, &[], &[], &[], &[]))?;
        assert_eq!(result.directories, vec![PathBuf::from("/data")]);
        assert_eq!(result.files, Vec::<PathBuf>::new());

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn noncanonical_source_bytes_are_refused_on_creation_and_edit() -> Result<()> {
        let (temp_dir, name) = setup(&["/data"], &[])?;
        for invalid in [
            "/data/",
            "//extra",
            "/new/./child",
            "/new/../child",
            "/a\0b",
        ] {
            let error = edit(request(
                temp_dir.path(),
                &name,
                &["/valid", invalid],
                &[],
                &[],
                &[],
            ))
            .err()
            .ok_or_else(|| anyhow!("Accepted invalid source bytes"))?;
            assert!(error.to_string().contains("Source path"), "{error:#}");
            assert!(setup(&[invalid], &[]).is_err(), "accepted {invalid:?}");
        }
        let result = edit(request(temp_dir.path(), &name, &[], &[], &[], &[]))?;
        assert_eq!(result.directories, [PathBuf::from("/data")]);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn sources_that_are_not_utf8_are_added_and_removed_by_their_bytes() -> Result<()> {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

        let (temp_dir, name) = setup(&["/data"], &[])?;
        let raw = |bytes: &[u8]| PathBuf::from(OsStr::from_bytes(bytes));

        let mut add = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        add.add_directories = vec![raw(b"/srv/d\xFE"), raw(b"/srv/d\xFF")];
        add.add_files = vec![raw(b"/etc/caf\xE9.conf")];
        let added = edit(add)?;
        assert_eq!(
            added.directories,
            vec![
                PathBuf::from("/data"),
                raw(b"/srv/d\xFE"),
                raw(b"/srv/d\xFF")
            ]
        );
        assert_eq!(added.files, vec![raw(b"/etc/caf\xE9.conf")]);

        // Removing one leaves the name that differs in a single byte, and a
        // removal that matches nothing is reported with its bytes spelled out.
        let mut remove = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        remove.remove_directories = vec![raw(b"/srv/d\xFE"), raw(b"/srv/d\xFD")];
        remove.remove_files = vec![raw(b"/etc/caf\xE9.conf")];
        let removed = edit(remove)?;
        assert_eq!(
            removed.directories,
            vec![PathBuf::from("/data"), raw(b"/srv/d\xFF")]
        );
        assert_eq!(removed.files, Vec::<PathBuf>::new());
        assert_eq!(removed.unmatched_removals, vec!["/srv/d\\xFD".to_string()]);

        Ok(())
    }

    #[test]
    fn editing_missing_backup_errors() -> Result<()> {
        let temp_dir = crate::engine::testing::temp_config()?;
        let result = edit(request(temp_dir.path(), "nope", &["/a"], &[], &[], &[]));
        assert!(result.is_err());
        Ok(())
    }
}
