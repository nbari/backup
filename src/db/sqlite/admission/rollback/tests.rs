mod copying;
use super::*;
use crate::db::sqlite::admission::tests::refusal;
pub(super) use copying::{begin_journal, fault, sink, source};
use std::{
    fs::{self, OpenOptions},
    os::unix::fs::symlink,
    path::PathBuf,
};

const MAIN: &str = "t.db";
const JOURNAL: &str = "t.db-journal";
const MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];

struct Pair {
    home: tempfile::TempDir,
    directory: OwnedFd,
}

impl Pair {
    fn new() -> Result<Self> {
        let home = crate::engine::testing::temp_config()?;
        fs::write(home.path().join(MAIN), [7; 512])?;
        let directory = crate::engine::ownership::writer(home.path(), "t")?;
        let pair = Self { home, directory };
        pair.header(1, 2, 512, 512, 512 + 520)?;
        Ok(pair)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.home.path().join(name)
    }

    fn header(&self, records: u32, pages: u32, sector: u32, page: u32, len: u64) -> Result<()> {
        let file = File::create(self.path(JOURNAL))?;
        file.write_all_at(&MAGIC, 0)?;
        for (offset, word) in [(8, records), (16, pages), (20, sector), (24, page)] {
            file.write_all_at(&word.to_be_bytes(), offset)?;
        }
        file.set_len(len)?;
        Ok(())
    }

    // Compare exact bytes, including the unusual lengths and pending tails.
    fn check(&self, error: Option<&str>) -> Result<()> {
        let main = self.path(MAIN);
        let journal = self.path(JOURNAL);
        let before = (fs::read(&main)?, fs::read(&journal)?);
        let result = inspect(&main, &self.directory).map(drop);
        assert_eq!((fs::read(main)?, fs::read(journal)?), before);
        if let Some(expected) = error {
            refused(result, expected)
        } else {
            result
        }
    }
}

fn refused(result: Result<impl Sized>, expected: &str) -> Result<()> {
    let err = refusal(result).with_context(|| format!("accepted: {expected}"))?;
    assert!(format!("{err:#}").contains(expected), "{expected}: {err:#}");
    Ok(())
}

#[test]
fn header_geometry_and_initial_sector() -> Result<()> {
    let pair = Pair::new()?;
    for (sector, page) in [(32, 512), (4096, 4096), (65536, 65536)] {
        pair.header(1, 1, sector, page, u64::from(sector + page + 8))?;
        pair.check(None)?;
    }
    pair.header(1, 1, 32, 512, 511)?;
    pair.check(Some("Short initial journal header"))?;
    pair.header(1, 1, 4096, 512, 4095)?;
    pair.check(Some("Short recorded journal header"))?;
    for sector in [16, 33, 131_072] {
        pair.header(1, 1, sector, 512, u64::from(sector + 520))?;
        pair.check(Some("Invalid journal sector size"))?;
    }
    for page in [0, 256, 513, 131_072] {
        pair.header(1, 1, 512, page, u64::from(512 + page + 8))?;
        pair.check(Some("Invalid journal page size"))?;
    }
    Ok(())
}

#[test]
fn first_batch_count_original_size_and_pending_tail() -> Result<()> {
    let pair = Pair::new()?;
    // The current main has only one page. The original second page
    // fits in the journal, along with the start of a later header.
    pair.header(1, 2, 512, 512, 1540)?;
    let file = OpenOptions::new().write(true).open(pair.path(JOURNAL))?;
    file.write_all_at(&[0xd9, 0xd5, 0x05, 0xf9], 1536)?;
    pair.check(None)?;
    pair.header(u32::MAX, 2, 512, 512, 1032)?;
    pair.check(None)?;
    for (records, len) in [(0, 1032), (2, 1032), (u32::MAX, 1031)] {
        pair.header(records, 1, 512, 512, len)?;
        pair.check(Some("Incomplete first journal batch"))?;
    }
    for pages in [0, 3] {
        pair.header(1, pages, 512, 512, 1032)?;
        pair.check(Some("Implausible original catalog size"))?;
    }
    // Exercise the reserved page count independently of the capacity
    // bound, without creating or reading a multi-terabyte test file.
    let big = u64::from(u32::MAX) * 512;
    for pages in [u32::MAX - 1, u32::MAX] {
        pair.header(1, pages, 512, 512, 1032)?;
        let result = check_journal(&File::open(pair.path(JOURNAL))?, 1032, big);
        if pages == u32::MAX {
            refused(result, "Implausible original catalog size")?;
        } else {
            result?;
        }
    }
    Ok(())
}

#[test]
fn journal_magic_and_super_journal_suffix() -> Result<()> {
    let pair = Pair::new()?;
    let file = OpenOptions::new().write(true).open(pair.path(JOURNAL))?;
    file.write_all_at(b"\x01broken!", 0)?; // Nonzero, enough for hasHotJournal.
    pair.check(Some("Invalid rollback journal magic"))?;
    file.write_all_at(&MAGIC, 0)?;
    // A possible reference suffices, even without a valid name preceding it.
    file.write_all_at(&MAGIC, 1032)?;
    pair.check(Some("Possible super-journal reference"))
}

#[test]
fn exclude_both_sidecars_and_lookup_errors() -> Result<()> {
    let pair = Pair::new()?;
    for suffix in ["-wal", "-shm"] {
        let expected = format!("Unexpected {suffix}");
        let name = format!("{MAIN}{suffix}");
        let sidecar = pair.path(&name);
        fs::write(&sidecar, [])?;
        pair.check(Some(&expected))?;
        fs::remove_file(&sidecar)?;
        symlink("absent", &sidecar)?;
        pair.check(Some(&expected))?;
        assert_eq!(fs::read_link(&sidecar)?, Path::new("absent"));
        fs::remove_file(sidecar)?;
        // ENOTDIR, not ENOENT. Does not require root or a permission trick.
        let not_directory = File::open(pair.path(MAIN))?.into();
        refused(exclude(&not_directory, &name, suffix), "Cannot inspect")?;
    }
    Ok(())
}

#[test]
fn main_size_links_and_distinct_files() -> Result<()> {
    let pair = Pair::new()?;
    fs::write(pair.path(MAIN), [])?;
    pair.check(Some("Empty catalog"))?;
    fs::write(pair.path(MAIN), [7; 512])?;
    let copy = pair.path("catalog-alias");
    fs::hard_link(pair.path(MAIN), &copy)?;
    pair.check(Some("Catalog has another hard link"))?;
    assert_eq!(fs::read(&copy)?, [7; 512]);
    fs::remove_file(copy)?;
    fs::remove_file(pair.path(MAIN))?;
    fs::hard_link(pair.path(JOURNAL), pair.path(MAIN))?;
    pair.check(Some("Journal aliases catalog"))
}

#[test]
fn both_inputs_nofollow_nonblocking_regular_and_owned() -> Result<()> {
    let pair = Pair::new()?;
    let directory = &pair.directory;
    let uid = rustix::process::geteuid().as_raw();
    for name in [MAIN, JOURNAL] {
        let input = Input::open(directory, name, uid)?;
        let flags = rustix::fs::fcntl_getfl(&input.file)?;
        assert!(flags.contains(OFlags::NONBLOCK), "{name} can block");
        assert!(!flags.intersects(OFlags::WRONLY | OFlags::RDWR));
        drop(input);
        // Supply a different uid instead of requiring a privileged chown.
        refused(Input::open(directory, name, uid ^ 1), "Wrong owner")?;
        let old = pair.path("old");
        let at = pair.path(name);
        fs::rename(&at, &old)?;
        symlink(&old, &at)?;
        pair.check(Some("without following links"))?;
        fs::remove_file(&at)?;
        fs::create_dir(&at)?;
        refused(inspect(&pair.path(MAIN), directory), "not a regular file")?;
        fs::remove_dir(&at)?;
        fs::rename(old, at)?;
    }
    Ok(())
}

#[test]
fn pinned_directory_must_still_be_named() -> Result<()> {
    let pair = Pair::new()?;
    let other = Pair::new()?;
    refused(
        inspect(&other.path(MAIN), &pair.directory),
        "Configuration directory changed",
    )?;
    // Even a symlink to the original directory is not the pinned binding.
    let link = other.path("link");
    symlink(pair.home.path(), &link)?;
    refused(
        inspect(&link.join(MAIN), &pair.directory),
        "Configuration directory changed",
    )
}

#[test]
fn recheck_each_name_and_held_descriptor() -> Result<()> {
    let pair = Pair::new()?;
    let directory = &pair.directory;
    let uid = rustix::process::geteuid().as_raw();
    for name in [MAIN, JOURNAL] {
        let input = Input::open(directory, name, uid)?;
        let old = pair.path("old");
        let at = pair.path(name);
        fs::rename(&at, &old)?;
        fs::copy(&old, &at)?;
        refused(input.check(directory), "changed at its name")?;
        fs::remove_file(&at)?;
        symlink(&old, &at)?;
        refused(input.check(directory), "changed at its name")?;
        fs::remove_file(&at)?;
        fs::rename(&old, &at)?;
        let input = Input::open(directory, name, uid)?;
        OpenOptions::new().write(true).open(&at)?.set_len(111)?;
        refused(input.check(directory), "changed during rollback checks")?;
    }
    Ok(())
}
