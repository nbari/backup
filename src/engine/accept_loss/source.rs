use super::Session;
use crate::{
    db::sqlite::accept_loss::Cut,
    engine::{
        pack::PackBuilder,
        seal::SealKeys,
        walk::open_plainly,
        write::{Place, try_save_recovered},
    },
    utils::{attributes, chunk::MAX_CHUNK_LEN, format::escaped_path, hash::open_plain_at},
};
use anyhow::{Context, Result, ensure};
use std::{
    fs::File,
    io::{self, Read},
    os::{fd::AsFd, unix::fs::FileExt},
};
use zeroize::Zeroizing;

fn missing_or_link(error: &io::Error) -> bool {
    rustix::io::Errno::from_io_error(error).is_some_and(crate::storage::local::not_a_directory)
}

/// Links in the way of affected files: each is named once, and not more than
/// a person can read.
#[derive(Default)]
struct Links {
    named: std::collections::BTreeSet<std::path::PathBuf>,
    more: u64,
}

impl Links {
    const NAMED: usize = 20;

    fn note(&mut self, path: &std::path::Path) {
        if self.named.contains(path) {
            return;
        }
        if self.named.len() < Self::NAMED {
            self.named.insert(path.to_path_buf());
        } else {
            self.more += 1;
        }
    }

    fn tell(&self, out: &mut impl io::Write) -> Result<()> {
        for path in &self.named {
            writeln!(
                out,
                "There is a link at {}. The files may be behind it. Put them back first if you still have them.",
                escaped_path(path)
            )?;
        }
        if self.more > 0 {
            writeln!(
                out,
                "{} more affected paths are behind other links.",
                self.more
            )?;
        }
        Ok(())
    }
}

// A no-follow open can say "not a directory" for a link anywhere above
// the file. Check the failed component itself without following it.
fn warn_path(mut path: &std::path::Path, links: &mut Links) -> Result<bool> {
    use rustix::fs::{AtFlags, FileType, statat};
    let mut blocked = false;
    while let Some((parent, name)) = path.parent().zip(path.file_name()) {
        let dir = match open_plainly(parent, false) {
            Ok(dir) => dir,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(err) if missing_or_link(&err) => {
                blocked = true;
                path = parent;
                continue;
            }
            Err(err) => return Err(err.into()),
        };
        match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink => {
                links.note(path);
                return Ok(false);
            }
            Ok(_) => return Ok(blocked),
            Err(rustix::io::Errno::NOENT) => return Ok(true),
            Err(err) => return Err(err.into()),
        }
    }
    Ok(false)
}

fn open(cut: &Cut) -> io::Result<Option<File>> {
    if cut.attribute.as_ref().is_some_and(|a| a.directory) {
        return open_plainly(&cut.path, true).map(|fd| Some(File::from(fd)));
    }
    let Some((parent, name)) = cut.path.parent().zip(cut.path.file_name()) else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let dir = open_plainly(parent, false)?;
    open_plain_at(dir.as_fd(), name)
}

impl Session<'_> {
    pub(super) fn source_warning(&self, out: &mut impl io::Write) -> Result<()> {
        let mut mounts = self.catalog.mount_points()?;
        let mut absent = 0_u64;
        let mut missing = false;
        let mut links = Links::default();
        self.plan.affected_paths(|path| {
            for ancestor in path.ancestors() {
                if let Some(identity) = mounts.remove(ancestor)
                    && crate::engine::walk::volume_gone(ancestor, identity).unwrap_or(true)
                {
                    writeln!(out, "Source volume not mounted: {}", escaped_path(ancestor))?;
                    missing = true;
                }
            }
            absent +=
                u64::from(warn_path(&path, &mut links).with_context(|| source_problem(&path))?);
            Ok(())
        })?;
        links.tell(out)?;
        if missing || absent > 0 {
            let noun = if absent == 1 { "path is" } else { "paths are" };
            writeln!(
                out,
                "{absent} affected {noun} not at the source. A source disk may be missing. Mount it first if you still have it."
            )?;
        }
        Ok(())
    }

    fn read_cut(&self, cut: &Cut, bytes: &mut [u8]) -> Result<bool> {
        let file = match open(cut) {
            Ok(Some(file)) => file,
            Ok(None) => return Ok(false),
            Err(err) if missing_or_link(&err) => return Ok(false),
            Err(err) => return Err(err.into()),
        };
        let offset = u64::try_from(cut.offset)?;
        #[cfg(test)]
        if let Ok(hooks) = crate::engine::run::pack_testing::HOOKS.try_with(Clone::clone) {
            if cut.attribute.is_some() {
                if let Some(open) = hooks.attribute_open {
                    open(&cut.path)?;
                }
            } else if let Some(read) = hooks.source_read {
                read(&cut.path)?;
            }
        }
        let read = if let Some(at) = &cut.attribute {
            let (name, _) = self
                .catalog
                .repair_attribute_item(at)?
                .context("Cannot read this kind of attribute on this system")?;
            let Some(mut value) = attributes::current_value(file.as_fd(), &name)? else {
                return Ok(false);
            };
            if io::copy(&mut value.by_ref().take(offset), &mut io::sink())? != offset {
                return Ok(false);
            }
            value.read_exact(bytes)
        } else {
            file.read_exact_at(bytes, offset)
        };
        match read {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    pub(super) async fn source(&self, places: &[Place<'_>]) -> Result<u64> {
        self.plan.cuts()?;
        let mut next = self.plan.next_cut(0)?;
        let keys = SealKeys::new(self.unlocked.backup_keys())?;
        let mut bytes = Zeroizing::new(Vec::new());
        let mut pack = None;
        let mut saved = 0;
        let mut problem = None;
        while let Some(first) = &next {
            let chunk = first.chunk;
            let accepted = first.accepted;
            let mut unread = None;
            let mut found = false;
            while let Some(cut) = next.take_if(|c| c.chunk == chunk) {
                next = self.plan.next_cut(cut.row)?;
                if found {
                    continue;
                }
                let size = usize::try_from(cut.size)?;
                ensure!(size <= MAX_CHUNK_LEN, "Invalid chunk size");
                bytes.resize(size, 0);
                match self.read_cut(&cut, &mut bytes) {
                    Ok(true) if keys.chunk(&bytes) == cut.hash => (),
                    Ok(_) => continue,
                    Err(err) => {
                        unread = Some(err.context(source_problem(&cut.path)));
                        continue;
                    }
                }
                found = true;
                let builder = if let Some(existing) = pack.as_mut() {
                    existing
                } else {
                    let sessions = self
                        .catalog
                        .format1_writer(&self.lock)?
                        .session_sealer(&self.lock, jiff::Timestamp::now().as_second())?;
                    pack.insert(PackBuilder::new(&self.scratch, sessions.pack_key()?)?)
                };
                if builder.push(&bytes, cut.hash)? {
                    try_save_recovered(
                        &self.recorder,
                        places,
                        &self.scratch,
                        pack.take().context("Missing pack")?,
                    )
                    .await?
                    .map_err(anyhow::Error::msg)?;
                }
                saved += 1;
            }
            if !accepted && !found && problem.is_none() {
                problem = unread;
            }
        }
        if let Some(pack) = pack {
            try_save_recovered(&self.recorder, places, &self.scratch, pack)
                .await?
                .map_err(anyhow::Error::msg)?;
        }
        if let Some(err) = problem {
            return Err(err);
        }
        Ok(saved)
    }
}

fn source_problem(path: &std::path::Path) -> String {
    format!(
        "Cannot read {}. Check source access. If it cannot be fixed, save what you can read, then move the file out of the source and try again.",
        escaped_path(path)
    )
}
