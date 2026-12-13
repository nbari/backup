//! Fill output files in pack order, keeping only a bounded number open.

use super::{
    ContentOutcome, Context, RestoreReport, Stage, Staged, check_content, discarded, packs,
    place_of,
    plan::{FileState, Plan},
    read_staged, restore_content, unavailable, write_sparse,
};
use crate::{db::sqlite::RestoreEntry, storage::spool::Scratch};
use anyhow::{Context as _, Result, ensure};
use std::{collections::VecDeque, fs::File, os::unix::fs::FileExt, sync::Arc};

/// Each open stage holds its file and the directories needed to publish it.
pub(super) const STAGED_FILE_BUDGET: usize = 16;

pub(super) async fn restore_files(
    context: &Context<'_>,
    mut files: Vec<RestoreEntry>,
    report: &mut RestoreReport,
) -> Result<()> {
    if files.is_empty() {
        return Ok(());
    }
    // Keep the original selection in place, with the names of each hard-link
    // set together within its content group.
    files.sort_unstable_by(|a, b| {
        (a.hash, a.link_group, &a.path).cmp(&(b.hash, b.link_group, &b.path))
    });
    let temp = tempfile::Builder::new()
        .prefix("backup-restore-")
        .tempdir()?;
    let scratch = Scratch::new(temp.path());
    let plan = Arc::new(Plan::new(&context.catalog, temp.path())?);
    context.output.register_plan(&plan);
    let mut index = 0;
    for names in files.chunk_by(|a, b| a.hash == b.hash) {
        if let Some(entry) = names.first() {
            if names.iter().any(|name| {
                matches!(
                    place_of(context, &name.path).and_then(|names| context.output.is_taken(&names)),
                    Ok(false)
                )
            }) {
                plan.add(i64::try_from(index)?, entry.hash)?;
            } else {
                merge(
                    report,
                    unavailable(context, names, "no file could take this content").await,
                );
            }
        }
        index += names.len();
    }
    plan.build()?;
    let mut execution = Execution {
        context,
        files: &files,
        plan,
        open: FileCache::default(),
    };
    execution.run(&scratch, report).await
}

fn merge(report: &mut RestoreReport, outcome: ContentOutcome) {
    report.restored += outcome.restored;
    report.linked += outcome.linked;
    report.bytes += outcome.bytes;
    report.not_owned.extend(outcome.not_owned);
    report.wider.extend(outcome.wider);
    report.existing.extend(outcome.existing);
    report.failed.extend(outcome.failed);
    report.unrecorded += usize::from(outcome.unrecorded);
}

struct Execution<'a, 'b> {
    context: &'a Context<'b>,
    files: &'a [RestoreEntry],
    plan: Arc<Plan>,
    open: FileCache,
}

#[derive(Default)]
struct FileCache(VecDeque<(i64, Staged)>);

impl FileCache {
    fn take(&mut self, id: i64) -> Option<Staged> {
        let at = self.0.iter().position(|(file, _)| *file == id)?;
        self.0.remove(at).map(|(_, staged)| staged)
    }

    fn make_room(&mut self, held: usize) {
        if self.0.len() + held >= STAGED_FILE_BUDGET
            && let Some((_, oldest)) = self.0.pop_front()
        {
            oldest.park();
        }
    }

    fn put(&mut self, id: i64, staged: Staged) {
        self.0.push_back((id, staged));
    }
}

impl Execution<'_, '_> {
    async fn run(&mut self, scratch: &Scratch, report: &mut RestoreReport) -> Result<()> {
        self.publish_ready(report).await?;
        while let Some(pack) = self.plan.next_pack()? {
            // The callback only changes file progress and staging. Pack reads
            // and the callback share the same disk-backed plan.
            let mut output = Stages {
                context: self.context,
                files: self.files,
                plan: &self.plan,
                open: &mut self.open,
            };
            packs::read_pack(
                self.context,
                &self.plan,
                scratch,
                &pack,
                |chunk, bytes, unrecorded| output.write(chunk, bytes, unrecorded, report),
            )
            .await?;
            self.publish_ready(report).await?;
        }
        while let Some(file) = self.plan.pending()? {
            let id = file.id;
            self.fail(file, report).await?;
            self.plan.forget(id)?;
        }
        Ok(())
    }

    async fn publish_ready(&mut self, report: &mut RestoreReport) -> Result<()> {
        while let Some(file) = self.plan.ready()? {
            let id = file.id;
            self.publish(file, report).await?;
            self.plan.forget(id)?;
        }
        Ok(())
    }

    async fn publish(&mut self, file: FileState, report: &mut RestoreReport) -> Result<()> {
        let paths = content(self.files, file.id)?;
        let hash = &paths.first().context("missing content")?.hash;
        let mut output = Stages {
            context: self.context,
            files: self.files,
            plan: &self.plan,
            open: &mut self.open,
        };
        let (staged, from) = match output.open(&file, paths, report) {
            Ok(Some(found)) => found,
            Ok(None) => return Ok(()),
            Err(err) => {
                self.fail(
                    FileState {
                        error: Some(format!("{err:#}")),
                        ..file
                    },
                    report,
                )
                .await?;
                return Ok(());
            }
        };
        self.plan.take_seed(file.id)?;
        let (handle, key, hash_to_check, size) = (
            staged.file(),
            self.context.naming_key.clone(),
            *hash,
            file.size,
        );
        let checked = tokio::task::spawn_blocking(move || {
            check_content(&handle, None, size, &hash_to_check, &key)
        })
        .await?;
        let paths = paths.get(from..).context("missing staged file path")?;
        if paths.len() > 1 {
            // Leave a slot for a twin while the verified file is still open.
            self.open.make_room(1);
        }
        let outcome = match checked {
            Ok(true) => {
                restore_content(self.context, hash, paths, staged, size, file.unrecorded).await
            }
            result => {
                let reason = result.err().map_or_else(
                    || "what is in the packs is not the content on record".to_owned(),
                    |err| format!("{err:#}"),
                );
                let reason = discarded(staged, reason).await;
                unavailable(self.context, paths, &reason).await
            }
        };
        merge(report, outcome);
        Ok(())
    }

    async fn fail(&mut self, file: FileState, report: &mut RestoreReport) -> Result<()> {
        let paths = content(self.files, file.id)?;
        let reason = if let Some(error) = file.error {
            error
        } else {
            self.plan.missing(file.id)?
        };
        let reason = if let Some(staged) = self.open.take(file.id) {
            self.plan.take_seed(file.id)?;
            discarded(staged, reason).await
        } else if let Err(err) =
            discard_closed(self.context, paths, file.parked.as_ref(), file.path_index)
        {
            format!("{reason} (and the temporary file could not be removed: {err:#})")
        } else {
            reason
        };
        let pending = paths
            .get(file.path_index.unwrap_or(0)..)
            .context("missing staged file path")?;
        merge(report, unavailable(self.context, pending, &reason).await);
        Ok(())
    }
}

impl Drop for Execution<'_, '_> {
    fn drop(&mut self) {
        // Cleanup also runs when a plan read fails or the restore is cancelled.
        let mut cursor = -1;
        while let Ok(Some(file)) = self.plan.parked(cursor) {
            cursor = file.id;
            if self.open.take(file.id).is_some() {
                continue;
            }
            if let Ok(paths) = content(self.files, file.id)
                && let Err(err) =
                    discard_closed(self.context, paths, file.parked.as_ref(), file.path_index)
                && let Some(entry) = file.path_index.and_then(|index| paths.get(index))
            {
                self.context
                    .output
                    .note_left_behind(&entry.path, format!("{err:#}"));
            }
        }
    }
}

fn discard_closed(
    context: &Context<'_>,
    paths: &[RestoreEntry],
    parked: Option<&super::output::Parked>,
    index: Option<usize>,
) -> Result<()> {
    if let Some(parked) = parked {
        let entry = index
            .and_then(|index| paths.get(index))
            .context("missing staged file path")?;
        context
            .output
            .discard_parked(&place_of(context, &entry.path)?, parked)?;
    }
    Ok(())
}

struct Stages<'a, 'b> {
    context: &'a Context<'b>,
    files: &'a [RestoreEntry],
    plan: &'a Plan,
    open: &'a mut FileCache,
}

impl Stages<'_, '_> {
    fn write(
        &mut self,
        chunk: i64,
        bytes: &[u8],
        unrecorded: bool,
        report: &mut RestoreReport,
    ) -> Result<()> {
        let mut cursor = (-1, -1);
        let hole = bytes.iter().all(|byte| *byte == 0);
        while let Some(occurrence) = self.plan.occurrence(chunk, cursor)? {
            let file = occurrence.file;
            cursor = (file, occurrence.seq);
            let result = self.write_one(file, occurrence.offset, bytes, hole, report);
            match result {
                Ok(true) => self.plan.wrote(file, unrecorded)?,
                Ok(false) => self
                    .plan
                    .file_error(file, "no file could take this content")?,
                Err(err) => self
                    .plan
                    .file_error(file, &format!("cannot write it: {err:#}"))?,
            }
        }
        Ok(())
    }

    fn write_one(
        &mut self,
        id: i64,
        offset: u64,
        bytes: &[u8],
        hole: bool,
        report: &mut RestoreReport,
    ) -> Result<bool> {
        let staged = if let Some(staged) = self.open.take(id) {
            staged
        } else {
            let file = self.plan.file(id)?;
            let paths = content(self.files, file.id)?;
            let Some((staged, _)) = self.open(&file, paths, report)? else {
                return Ok(false);
            };
            staged
        };
        if !hole && let Err(err) = staged.file().write_all_at(bytes, offset) {
            return self.retry_write(id, staged, (offset, bytes), &err, report);
        }
        self.open.put(id, staged);
        Ok(true)
    }

    // A write failure at one path need not prevent a twin on another volume
    // from using the chunks already fetched.
    fn retry_write(
        &mut self,
        id: i64,
        staged: Staged,
        (offset, bytes): (u64, &[u8]),
        error: &std::io::Error,
        report: &mut RestoreReport,
    ) -> Result<bool> {
        let file = self.plan.file(id)?;
        let paths = content(self.files, id)?;
        let index = file.path_index.context("missing staged file path")?;
        let entry = paths.get(index).context("missing staged file path")?;
        let original = staged.file();
        self.open.make_room(1);
        let next = self.create(&file, paths, index + 1, report, |to| {
            ensure!(
                read_staged(&original, file.size, |at, part| write_sparse(to, at, part))?,
                "the partial staged file changed during the restore"
            );
            to.write_all_at(bytes, offset)?;
            Ok(())
        });
        drop(original);
        let parked = staged.parked();
        let reason = match staged.discard() {
            Ok(()) => format!("cannot write it: {error}"),
            Err(left) => format!("cannot write it: {error} (and {left:#})"),
        };
        report.failed.push((entry.path.clone(), reason));
        self.plan.release_identities(&parked)?;
        let Some((staged, _)) = next? else {
            return Ok(false);
        };
        self.open.put(id, staged);
        Ok(true)
    }

    fn open(
        &mut self,
        file: &FileState,
        paths: &[RestoreEntry],
        report: &mut RestoreReport,
    ) -> Result<Option<(Staged, usize)>> {
        if let Some(staged) = self.open.take(file.id) {
            return Ok(Some((
                staged,
                file.path_index.context("missing staged file path")?,
            )));
        }
        self.open.make_room(0);
        if let Some(parked) = &file.parked {
            let index = file.path_index.context("missing staged file path")?;
            let entry = paths.get(index).context("missing staged file path")?;
            let staged = self
                .context
                .output
                .reopen(&place_of(self.context, &entry.path)?, parked)?;
            return Ok(Some((staged, index)));
        }
        self.create(file, paths, 0, report, |_| Ok(()))
    }

    fn create(
        &self,
        file: &FileState,
        paths: &[RestoreEntry],
        start: usize,
        report: &mut RestoreReport,
        mut initialize: impl FnMut(&File) -> Result<()>,
    ) -> Result<Option<(Staged, usize)>> {
        for (index, RestoreEntry { path, .. }) in paths.iter().enumerate().skip(start) {
            let stage = place_of(self.context, path)
                .and_then(|names| self.context.output.stage_parkable(&names));
            match stage {
                Ok(Stage::At(staged)) => {
                    let handle = staged.file();
                    let initialized = handle
                        .set_len(file.size)
                        .context("cannot set its length")
                        .and_then(|()| initialize(&handle));
                    if let Err(err) = initialized {
                        report.failed.push((path.clone(), format!("{err:#}")));
                        continue;
                    }
                    let parked = staged.parked();
                    self.plan.seed(file.id, index, &parked)?;
                    self.context.output.staged_in_plan(&parked);
                    return Ok(Some((staged, index)));
                }
                Ok(Stage::Exists) => report.existing.push(path.clone()),
                Err(err) => report.failed.push((path.clone(), format!("{err:#}"))),
            }
        }
        self.plan.skip(file.id, paths.len())?;
        Ok(None)
    }
}

fn content(files: &[RestoreEntry], id: i64) -> Result<&[RestoreEntry]> {
    let files = files
        .get(usize::try_from(id)?..)
        .context("unknown file in restore plan")?;
    let first = files.first().context("missing content")?;
    let end = files.partition_point(|file| file.hash == first.hash);
    files.get(..end).context("missing content group")
}
