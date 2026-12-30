//! Pin the inputs to an isolated rollback; authorize live playback by private trial.

mod scratch;
mod trial;
pub(super) use trial::finish;

#[cfg(test)]
mod tests;

use anyhow::{Context, Result};
use rustix::{
    fd::OwnedFd,
    fs::{self, AtFlags, FileType, Mode, OFlags, Stat},
    io::Errno,
};
use std::{fs::File, os::unix::fs::FileExt as _, path::Path};

pub(super) struct Inputs {
    main: Input,
    journal: Input,
    original_bytes: u64,
}

pub(super) fn inspect(path: &Path, directory: &OwnedFd) -> Result<Inputs> {
    let parent = path.parent().context("Missing configuration directory")?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("Invalid catalog name")?;
    let base = fs::fstat(directory)?;
    let uid = rustix::process::geteuid().as_raw();
    let main = Input::open(directory, name, uid)?;
    let journal_name = format!("{name}-journal");
    let journal = Input::open(directory, &journal_name, uid)?;
    anyhow::ensure!(main.before.st_size > 0, "Empty catalog");
    anyhow::ensure!(
        !same_file(&main.before, &journal.before),
        "Journal aliases catalog"
    );
    anyhow::ensure!(main.before.st_nlink == 1, "Catalog has another hard link");
    let original_bytes = check_journal(
        &journal.file,
        u64::try_from(journal.before.st_size)?,
        u64::try_from(main.before.st_size)?,
    )?;
    // The locks cover cooperating commands; a descriptor alone does not
    // establish that its original name still refers to the file we read.
    anyhow::ensure!(
        same_file(&base, &fs::lstat(parent)?),
        "Configuration directory changed during rollback checks"
    );
    main.check(directory)?;
    journal.check(directory)?;
    for suffix in ["-wal", "-shm"] {
        exclude(directory, &format!("{name}{suffix}"), suffix)?;
    }
    anyhow::ensure!(
        base.st_dev == main.before.st_dev && base.st_dev == journal.before.st_dev,
        "Catalog or journal is on another filesystem"
    );
    Ok(Inputs {
        main,
        journal,
        original_bytes,
    })
}

fn exclude(directory: &OwnedFd, name: &str, suffix: &str) -> Result<()> {
    match fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => Ok(()),
        Err(err) => Err(err).with_context(|| format!("Cannot inspect {suffix} beside journal")),
        Ok(_) => anyhow::bail!("Unexpected {suffix} beside rollback journal"),
    }
}

fn same_file(a: &Stat, b: &Stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

struct Input {
    file: File,
    name: String,
    before: Stat,
}

impl Input {
    fn open(directory: &OwnedFd, name: &str, uid: u32) -> Result<Self> {
        let file = File::from(
            fs::openat(
                directory,
                name,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .with_context(|| format!("Cannot open {name} without following links"))?,
        );
        let before = fs::fstat(&file)?;
        anyhow::ensure!(
            FileType::from_raw_mode(before.st_mode) == FileType::RegularFile,
            "{name} is not a regular file"
        );
        anyhow::ensure!(before.st_uid == uid, "Wrong owner of {name}");
        Ok(Self {
            file,
            name: name.to_owned(),
            before,
        })
    }

    fn check(&self, directory: &OwnedFd) -> Result<()> {
        let after = fs::fstat(&self.file)?;
        let named = fs::statat(directory, &self.name, AtFlags::SYMLINK_NOFOLLOW)
            .with_context(|| format!("Cannot recheck {}", self.name))?;
        anyhow::ensure!(
            same_file(&after, &named),
            "{} changed at its name during rollback checks",
            self.name
        );
        let before = &self.before;
        anyhow::ensure!(
            [&after, &named]
                .into_iter()
                .all(|after| same_file(before, after)
                    && before.st_gid == after.st_gid
                    && before.st_uid == after.st_uid
                    && before.st_mode == after.st_mode
                    && before.st_nlink == after.st_nlink
                    && before.st_size == after.st_size
                    && before.st_mtime == after.st_mtime
                    && before.st_mtime_nsec == after.st_mtime_nsec
                    && before.st_ctime == after.st_ctime
                    && before.st_ctime_nsec == after.st_ctime_nsec),
            "{} changed during rollback checks",
            self.name
        );
        Ok(())
    }
}

// Bundled SQLite 3.54.1, readJournalHdr/setSectorSize: the initial
// header uses 512 (Unix VFS with POWERSAFE_OVERWRITE); only then does
// the pager read the recorded geometry. We require a recognizable first
// batch, not a complete last batch. Only the pager interprets records.
fn check_journal(file: &File, len: u64, main: u64) -> Result<u64> {
    const MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
    anyhow::ensure!(len >= 512, "Short initial journal header");
    let mut magic = [0; 8];
    file.read_exact_at(&mut magic, 0)?;
    anyhow::ensure!(magic == MAGIC, "Invalid rollback journal magic");
    // readSuperJournal requires this suffix. Refuse even an incidental
    // match without reading or looking up the external pathname.
    file.read_exact_at(&mut magic, len - 8)?;
    anyhow::ensure!(magic != MAGIC, "Possible super-journal reference");
    let field = |offset| -> Result<u64> {
        let mut word = [0; 4];
        file.read_exact_at(&mut word, offset)?;
        Ok(u32::from_be_bytes(word).into())
    };
    let records = field(8)?;
    let pages = field(16)?;
    let sector = field(20)?;
    let page = field(24)?;
    anyhow::ensure!(
        (32..=65536).contains(&sector) && sector.is_power_of_two(),
        "Invalid journal sector size"
    );
    anyhow::ensure!(
        (512..=65536).contains(&page) && page.is_power_of_two(),
        "Invalid journal page size"
    );
    let body = len
        .checked_sub(sector)
        .context("Short recorded journal header")?;
    let capacity = body / (page + 8);
    anyhow::ensure!(
        records != 0 && capacity != 0 && (records <= capacity || records == u64::from(u32::MAX)),
        "Incomplete first journal batch"
    );
    // SQLite's maximum page count is 0xfffffffe. The transaction may
    // have shortened the main file: missing pages must fit in the journal,
    // but the journal's length itself is not bounded by the main's.
    anyhow::ensure!(
        (1..u64::from(u32::MAX)).contains(&pages) && pages <= main / page + capacity,
        "Implausible original catalog size"
    );
    Ok(pages * page)
}
