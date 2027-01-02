//! A restore run again over what an earlier one left: what is in place, as
//! a restore leaves it, is left as it is and nothing is fetched for it;
//! anything else that is there is left alone and told; and the tree is the
//! one on record.

use super::*;
use crate::engine::restore::{
    packs::{Event, Hook, WATCH},
    stop::{Point, STOP, Stop},
};
use anyhow::Context as _;
use std::{
    collections::{BTreeSet, HashSet},
    os::unix::fs::{MetadataExt, symlink},
    sync::PoisonError,
};

/// Every entry below `root` and `root` itself (no link followed), by its
/// path from `root`: what [`look`] tells of it, and a file's bytes.
type Snapshot = BTreeMap<PathBuf, ((String, u32, i64, u32), Vec<u8>)>;

fn snapshot(root: &Path) -> Result<Snapshot> {
    let mut entries = BTreeMap::from([(PathBuf::new(), (look(root)?, Vec::new()))]);
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(&directory)? {
            let path = entry?.path();
            let seen = look(&path)?;
            let bytes = if seen.0 == "file" {
                fs::read(&path)?
            } else {
                Vec::new()
            };
            if seen.0 == "directory" {
                directories.push(path.clone());
            }
            entries.insert(path.strip_prefix(root)?.to_path_buf(), (seen, bytes));
        }
    }
    Ok(entries)
}

/// The names below `root` of each file that has more than one.
fn link_sets(root: &Path) -> Result<BTreeSet<BTreeSet<PathBuf>>> {
    let mut sets: BTreeMap<(u64, u64), BTreeSet<PathBuf>> = BTreeMap::new();
    for (path, ((kind, ..), _)) in snapshot(root)? {
        let metadata = fs::symlink_metadata(root.join(&path))?;
        if kind == "file" && metadata.nlink() > 1 {
            sets.entry((metadata.dev(), metadata.ino()))
                .or_default()
                .insert(path);
        }
    }
    Ok(sets.into_values().collect())
}

/// The temporary directories of a restore below `root`, each with the
/// number of files in it (a file that was being written).
fn stagings(root: &Path) -> Result<BTreeMap<PathBuf, usize>> {
    let mut stagings = BTreeMap::new();
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            if entry
                .file_name()
                .as_encoded_bytes()
                .starts_with(b".backup-restore.")
            {
                stagings.insert(entry.path(), fs::read_dir(entry.path())?.count());
            } else {
                directories.push(entry.path());
            }
        }
    }
    Ok(stagings)
}

/// Give the owner of every directory below `root` the right to write in
/// it, so that it can be removed.
fn writable(root: &Path) -> Result<()> {
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        let mode = fs::symlink_metadata(&directory)?.mode();
        fs::set_permissions(&directory, fs::Permissions::from_mode(mode | 0o700))?;
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                directories.push(entry.path());
            }
        }
    }
    Ok(())
}

/// How many descriptors of this process are open on an entry below `root`
/// (by device and file number, as `/dev/fd` tells them): those of other
/// tests, which run in this process too, are not counted.
fn open_below(root: &Path) -> Result<usize> {
    let mut below = HashSet::new();
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(&directory).with_context(|| escaped_path(&directory))? {
            let metadata = entry?.metadata()?;
            below.insert((metadata.dev(), metadata.ino()));
        }
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                directories.push(entry.path());
            }
        }
    }
    let mut open = 0;
    for entry in fs::read_dir("/dev/fd")? {
        // The descriptor of the listing itself is closed by now.
        if let Ok(metadata) = fs::metadata(entry?.path()) {
            open += usize::from(below.contains(&(metadata.dev(), metadata.ino())));
        }
    }
    Ok(open)
}

/// The packs a restore reads, by their hashes, as they are fetched.
type Fetched = Arc<std::sync::Mutex<BTreeSet<[u8; 32]>>>;

fn fetches() -> (Hook, Fetched) {
    let fetched = Fetched::default();
    let seen = fetched.clone();
    let hook: Hook = Arc::new(move |event, hash| {
        if event == Event::Fetching {
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(*hash.as_bytes());
        }
    });
    (hook, fetched)
}

fn fetched(fetched: &Fetched) -> BTreeSet<[u8; 32]> {
    fetched
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

/// The packs that hold a chunk of one of `contents`.
fn packs_of(fx: &Fixture, contents: &[&[u8]]) -> Result<BTreeSet<[u8; 32]>> {
    let conn = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
    let mut statement = conn.prepare(
        "SELECT DISTINCT Packs.hash FROM ContentIdentities
         JOIN ContentMap USING (content_id)
         JOIN Encodings USING (chunk_id)
         JOIN PackEntries USING (enc_id)
         JOIN Packs USING (pack_id)
         WHERE ContentIdentities.identity = ?1",
    )?;
    let mut packs = BTreeSet::new();
    for content in contents {
        for hash in statement.query_map([fx.id(content)], |row| row.get::<_, Vec<u8>>(0))? {
            packs.insert(<[u8; 32]>::try_from(hash?.as_slice())?);
        }
    }
    Ok(packs)
}

/// The names of the files of [`stoppable`] below the source, with their
/// content.
type Names = Vec<(&'static str, Vec<u8>)>;

/// A backup of a tree with directories of their own modes and times, one
/// read-only, a link, a pipe, two names of one file, and a large file whose
/// chunks are in two packs (its first ones are those of another file): each
/// file is backed up by a run of its own, in packs of its own.
async fn stoppable() -> Result<(Fixture, Names)> {
    use rand::Rng;

    let fx = backup(1)?;
    let mut big = vec![0; 5 << 20];
    rand::rng().fill_bytes(&mut big);
    let mut longer = big.clone();
    let mut tail = vec![0; 1 << 20];
    rand::rng().fill_bytes(&mut tail);
    longer.extend(tail);
    let names: Names = vec![
        ("a/b/c.txt", b"in a directory of its own mode".to_vec()),
        ("a/d.txt", b"what a link leads to".to_vec()),
        ("e/f.txt", b"next to a link and a pipe".to_vec()),
        ("locked/inside.txt", b"in a read-only directory".to_vec()),
        ("big", big),
        ("longer", longer),
        ("one", b"two names of one file".to_vec()),
    ];
    for (name, content) in &names {
        fx.put(name, content)?;
        fx.run().await?;
    }
    fs::hard_link(fx.src.join("one"), fx.src.join("a/two"))?;
    symlink("../a/d.txt", fx.src.join("e/link"))?;
    assert!(
        std::process::Command::new("mkfifo")
            .arg(fx.src.join("e/pipe"))
            .status()?
            .success()
    );
    for (name, mode) in [
        ("a", 0o750),
        ("a/b", 0o705),
        ("e", 0o711),
        ("locked", 0o555),
        ("", 0o751),
    ] {
        fs::set_permissions(fx.src.join(name), fs::Permissions::from_mode(mode))?;
    }
    // Deepest first: dating an entry does not date its directory.
    let dated = [
        "a/b/c.txt",
        "a/b",
        "a/d.txt",
        "a/two",
        "a",
        "e/f.txt",
        "e/link",
        "e/pipe",
        "e",
        "locked/inside.txt",
        "locked",
        "big",
        "longer",
        "",
    ];
    for (n, name) in dated.iter().enumerate() {
        date(
            &fx.src.join(name),
            1_600_000_000 + i64::try_from(n)?,
            100 + i64::try_from(n)?,
        )?;
    }
    fx.run().await?;
    let longer = names
        .iter()
        .find(|(name, _)| *name == "longer")
        .map_or_default(|(_, content)| content.as_slice());
    assert!(packs_of(&fx, &[longer])?.len() > 1, "one pack for a file");
    let mut all = names;
    all.push(("a/two", b"two names of one file".to_vec()));
    Ok((fx, all))
}

/// Restore everything into `out`, and stop at `point` as a kill would: the
/// restore is dropped where it stopped, and what it removes when it is
/// dropped otherwise is left (see [`Stop`]). Whether a file was being
/// written then.
pub(super) async fn stopped(fx: &Fixture, out: &Path, point: Point) -> Result<bool> {
    let stop = Stop::at(point);
    let mut restoring = Box::pin(STOP.scope(stop.clone(), fx.restore_all(out)));
    tokio::select! {
        biased;
        () = stop.reached.notified() => {}
        finished = &mut restoring => {
            return Err(anyhow!("the restore did not stop at {point:?}: {finished:?}"));
        }
    }
    drop(restoring);
    Ok(stagings(out)?.values().any(|files| *files > 0))
}

/// The contents of `names` that are not in place below `out`, and those of
/// them that no name has in place (which a restore run again fetches).
fn not_in_place<'a>(fx: &Fixture, out: &Path, names: &'a Names) -> (usize, Vec<&'a [u8]>) {
    let in_place = |name: &str, content: &Vec<u8>| {
        fs::read(fx.restored(out, name)).ok().as_ref() == Some(content)
    };
    let missing = names
        .iter()
        .filter(|(name, content)| !in_place(name, content))
        .count();
    let owed = names
        .iter()
        .filter(|(_, content)| {
            names
                .iter()
                .filter(|(_, other)| other == content)
                .all(|(name, other)| !in_place(name, other))
        })
        .map(|(_, content)| content.as_slice())
        .collect();
    (missing, owed)
}

/// A restore killed anywhere (after its directories were made, after some
/// files, in the middle of a file whose chunks are in two packs, once a
/// file is in place and before its other name is, before and while its
/// directories are settled) and run again is complete, reads no pack for
/// the files already in place, and tells the temporary directories the
/// kill left, leaving them as they are. Once they are removed, as the
/// summary says, and it is run once more (reading nothing), the tree is the
/// one a restore that was never stopped gives: the same bytes, modes and
/// times to the nanosecond, names of one file as one file, links with their
/// bytes. A stopped restore keeps no descriptor open, as a killed one keeps
/// none.
#[tokio::test]
async fn restore_syncs_names_and_then_final_directory_metadata() -> Result<()> {
    use crate::engine::restore::durability::{SYNC, SyncHook};

    let fx = backup(1)?;
    fx.put("files/left", b"shared inode")?;
    fx.put("files/plain", b"separate file")?;
    fs::hard_link(fx.src.join("files/left"), fx.src.join("files/right"))?;
    symlink("left", fx.src.join("files/link"))?;
    fs::create_dir(fx.src.join("empty"))?;
    fx.run().await?;

    let parent = fx.out("missing");
    let out = parent.join("out");
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sync: SyncHook = Arc::new({
        let calls = calls.clone();
        let files = fx.restored(&out, "files");
        let empty = fx.restored(&out, "empty");
        move |path| {
            if path == files {
                assert_eq!(
                    fs::read(files.join("plain")).ok().as_deref(),
                    Some(b"separate file".as_slice())
                );
                assert_eq!(
                    fs::read(files.join("left")).ok().as_deref(),
                    Some(b"shared inode".as_slice())
                );
                assert_eq!(
                    fs::read_link(files.join("link")).ok().as_deref(),
                    Some(Path::new("left"))
                );
                assert_eq!(
                    fs::metadata(files.join("left")).ok().map(|m| m.ino()),
                    fs::metadata(files.join("right")).ok().map(|m| m.ino())
                );
                assert!(stagings(&files).is_ok_and(|stages| stages.is_empty()));
            }
            if path == empty {
                assert!(fs::read_dir(&empty).is_ok_and(|mut entries| entries.next().is_none()));
            }
            calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(path.to_path_buf());
            Ok(())
        }
    });

    let report = SYNC.scope(sync.clone(), fx.restore_all(&out)).await?;
    assert!(report.is_complete(), "{report:?}");
    let mut wanted: Vec<_> = fx
        .restored(&out, "")
        .ancestors()
        .take_while(|path| path.starts_with(&out))
        .map(Path::to_path_buf)
        .collect();
    wanted.splice(
        0..0,
        [fx.restored(&out, "files"), fx.restored(&out, "empty")],
    );
    let mut inside = wanted.clone();
    let metadata = [
        fx.restored(&out, "files"),
        fx.restored(&out, "empty"),
        fx.restored(&out, ""),
    ];
    wanted.extend([parent.clone(), fx.tmp.path().to_path_buf()]);
    wanted.extend(metadata.clone());
    inside.push(parent);
    inside.extend(metadata);
    assert_eq!(
        *calls.lock().unwrap_or_else(PoisonError::into_inner),
        wanted
    );

    calls.lock().unwrap_or_else(PoisonError::into_inner).clear();
    fs::write(fx.restored(&out, "files/left"), b"wrong")?;
    fs::remove_file(fx.restored(&out, "files/link"))?;
    symlink("wrong", fx.restored(&out, "files/link"))?;
    let report = SYNC.scope(sync, fx.restore(&out, None, None, true)).await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(
        *calls.lock().unwrap_or_else(PoisonError::into_inner),
        inside
    );
    Ok(())
}

#[tokio::test]
async fn directory_sync_errors_name_the_directory_and_unsupported_syncs_are_accepted() -> Result<()>
{
    use crate::engine::restore::durability::{SYNC, SyncHook};
    use rustix::io::Errno;

    let fx = backed_up(&[("child/file", b"file")], 1).await?;
    let out = fx.out("out");
    let child = fx.restored(&out, "child");
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let fail: SyncHook = Arc::new({
        let child = child.clone();
        let calls = calls.clone();
        move |path| {
            calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(path.to_path_buf());
            if path == child {
                Err(Errno::IO)
            } else {
                Ok(())
            }
        }
    });
    let result = SYNC.scope(fail, fx.restore_all(&out)).await;
    let Err(err) = result else {
        anyhow::bail!("directory sync failure was accepted");
    };
    assert!(
        err.to_string()
            .contains(&format!("Cannot sync directory {}", escaped_path(&child)))
    );

    assert!(
        calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&out)
    );
    assert!(
        calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&fx.tmp.path().to_path_buf())
    );

    for error in [Errno::INVAL, Errno::NOTSUP, Errno::OPNOTSUPP] {
        let unsupported: SyncHook = Arc::new(move |_| Err(error));
        let report = SYNC.scope(unsupported, fx.restore_all(&out)).await?;
        assert!(report.is_complete(), "{report:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_parent_that_cannot_be_opened_for_sync_allows_new_and_repeat_restores() -> Result<()> {
    if rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let fx = backed_up(&[("file", b"file")], 1).await?;
    let parent = fx.out("write-and-search-only");
    fs::create_dir(&parent)?;
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o300))?;
    let out = parent.join("out");
    let first = fx.restore_all(&out).await;
    let second = fx.restore_all(&out).await;
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
    assert!(first?.is_complete());
    assert!(second?.is_complete());
    assert_eq!(fs::read(fx.restored(&out, "file"))?, b"file");
    Ok(())
}

#[tokio::test]
async fn interrupted_restore_syncs_names_when_it_completes_on_retry() -> Result<()> {
    use crate::engine::restore::durability::{SYNC, SyncHook};

    let fx = backed_up(&[("child/file", b"file")], 1).await?;
    let out = fx.out("out");
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sync: SyncHook = Arc::new({
        let calls = calls.clone();
        move |path| {
            calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(path.to_path_buf());
            Ok(())
        }
    });
    SYNC.scope(sync.clone(), stopped(&fx, &out, Point::Settle))
        .await?;
    assert!(
        calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    );
    assert_eq!(fs::read(fx.restored(&out, "child/file"))?, b"file");

    let report = SYNC.scope(sync, fx.restore_all(&out)).await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(report.already, 1);
    let mut want: Vec<_> = fx
        .restored(&out, "child")
        .ancestors()
        .take_while(|path| path.starts_with(&out))
        .map(Path::to_path_buf)
        .collect();
    want.extend([
        fx.tmp.path().to_path_buf(),
        fx.restored(&out, "child"),
        fx.restored(&out, ""),
    ]);
    assert_eq!(*calls.lock().unwrap_or_else(PoisonError::into_inner), want);
    Ok(())
}

/// The change time of a restored file can move by itself while the next restore
/// compares it. One that goes on changing is left alone.
#[tokio::test]
async fn a_file_whose_change_time_moves_while_it_is_compared_is_looked_at_again() -> Result<()> {
    use crate::engine::restore::existing::AFTER_READ;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    let fx = backed_up(&[("file", b"file")], 1).await?;
    let out = fx.out("out");
    assert!(fx.restore_all(&out).await?.is_complete());
    let file = fx.restored(&out, "file");
    for (moves, looks) in [(0, 1), (1, 2), (2, 3), (usize::MAX, 3)] {
        let reads = Arc::new(AtomicUsize::new(0));
        let (count, file) = (reads.clone(), file.clone());
        let hook = move || -> Result<()> {
            if count.fetch_add(1, SeqCst) < moves {
                let before = fs::metadata(&file)?;
                // Of the clock of the filesystem, which has its own steps.
                while (before.ctime(), before.ctime_nsec())
                    == fs::metadata(&file).map(|m| (m.ctime(), m.ctime_nsec()))?
                {
                    fs::set_permissions(&file, before.permissions())?;
                }
            }
            Ok(())
        };
        let report = AFTER_READ
            .scope(Box::new(hook), fx.restore_all(&out))
            .await?;
        assert_eq!(reads.load(SeqCst), looks, "{moves}");
        assert_eq!(report.is_complete(), moves < 3, "{moves}: {report:?}");
        assert_eq!(report.already, usize::from(moves < 3), "{moves}");
    }
    // Other bytes with the same length, mode and time are not the file.
    let reads = Arc::new(AtomicUsize::new(0));
    let (count, there) = (reads.clone(), file.clone());
    let hook = move || -> Result<()> {
        if count.fetch_add(1, SeqCst) == 0 {
            let time = fs::metadata(&there)?.modified()?;
            fs::write(&there, b"diff")?;
            fs::File::open(&there)?.set_modified(time)?;
        }
        Ok(())
    };
    let report = AFTER_READ
        .scope(Box::new(hook), fx.restore_all(&out))
        .await?;
    assert_eq!(report.existing, [fx.src.join("file")], "{report:?}");
    assert_eq!(fs::read(&file)?, b"diff");
    Ok(())
}

/// A name of a set moved away while the file is compared: the file now has a
/// name that is not of the backup, and the set must not be linked to it.
#[tokio::test]
async fn a_name_moved_away_while_its_file_is_compared_is_not_linked_again() -> Result<()> {
    use crate::engine::restore::existing::AFTER_READ;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    let fx = backup(1)?;
    fx.put("one", b"two names of one file")?;
    fs::hard_link(fx.src.join("one"), fx.src.join("two"))?;
    fx.run().await?;
    let out = fx.out("out");
    assert!(fx.restore_all(&out).await?.is_complete());
    let (one, two) = (fx.restored(&out, "one"), fx.restored(&out, "two"));
    let outside = fx.out("outside");
    let reads = Arc::new(AtomicUsize::new(0));
    let (count, from, to) = (reads.clone(), two.clone(), outside.clone());
    let hook = move || -> Result<()> {
        if count.fetch_add(1, SeqCst) == 0 {
            fs::rename(&from, &to)?;
        }
        Ok(())
    };
    let report = AFTER_READ
        .scope(Box::new(hook), fx.restore_all(&out))
        .await?;
    assert!(reads.load(SeqCst) >= 1);
    assert_eq!(report.existing, [fx.src.join("one")], "{report:?}");
    let inode = |path: &Path| fs::metadata(path).map(|m| m.ino());
    assert_eq!(inode(&one)?, inode(&outside)?);
    assert_ne!(inode(&two)?, inode(&outside)?, "{report:?}");
    Ok(())
}

/// The same while another name of the set is compared: the names counted for
/// that one do not stand for a later one.
#[tokio::test]
async fn a_name_moved_away_while_another_of_its_set_is_compared_is_not_linked_again() -> Result<()>
{
    use crate::engine::restore::existing::AFTER_READ;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    let fx = backup(1)?;
    fx.put("a", b"three names")?;
    for name in ["b", "c"] {
        fs::hard_link(fx.src.join("a"), fx.src.join(name))?;
    }
    fx.run().await?;
    let out = fx.out("out");
    assert!(fx.restore_all(&out).await?.is_complete());
    let [a, b, c] = ["a", "b", "c"].map(|name| fx.restored(&out, name));
    // Other bytes, which only a read tells from the file.
    let before = fs::metadata(&a)?;
    fs::remove_file(&a)?;
    fs::write(&a, b"other bytes")?;
    fs::set_permissions(&a, before.permissions())?;
    fs::File::open(&a)?.set_modified(before.modified()?)?;
    let outside = fx.out("outside");
    let reads = Arc::new(AtomicUsize::new(0));
    let (count, from, to) = (reads.clone(), c.clone(), outside.clone());
    let hook = move || -> Result<()> {
        if count.fetch_add(1, SeqCst) == 0 {
            fs::rename(&from, &to)?;
        }
        Ok(())
    };
    let report = AFTER_READ
        .scope(Box::new(hook), fx.restore_all(&out))
        .await?;
    assert_eq!(reads.load(SeqCst), 1, "{report:?}");
    assert_eq!(
        report.existing,
        [fx.src.join("a"), fx.src.join("b")],
        "{report:?}"
    );
    let inode = |path: &Path| fs::metadata(path).map(|m| m.ino());
    assert_eq!(inode(&b)?, inode(&outside)?);
    assert_ne!(inode(&c)?, inode(&outside)?, "{report:?}");
    assert_eq!(fs::read(&c)?, b"three names");
    Ok(())
}

/// A name of the set made while the file is compared is found by the next look.
#[tokio::test]
async fn a_name_made_while_its_file_is_compared_is_counted() -> Result<()> {
    use crate::engine::restore::existing::AFTER_READ;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    let fx = backup(1)?;
    fx.put("one", b"two names of one file")?;
    fs::hard_link(fx.src.join("one"), fx.src.join("two"))?;
    fx.run().await?;
    let out = fx.out("out");
    assert!(fx.restore_all(&out).await?.is_complete());
    let (one, two) = (fx.restored(&out, "one"), fx.restored(&out, "two"));
    fs::remove_file(&two)?;
    let reads = Arc::new(AtomicUsize::new(0));
    let count = reads.clone();
    let hook = move || -> Result<()> {
        if count.fetch_add(1, SeqCst) == 0 {
            fs::hard_link(&one, &two)?;
        }
        Ok(())
    };
    let report = AFTER_READ
        .scope(Box::new(hook), fx.restore_all(&out))
        .await?;
    assert_eq!(reads.load(SeqCst), 2, "{report:?}");
    assert!(report.is_complete(), "{report:?}");
    Ok(())
}

/// A set of many names is read once at most, and its names are not looked up
/// again for each of them, also when it is not as restored.
#[tokio::test]
async fn a_set_that_is_left_alone_is_looked_up_once() -> Result<()> {
    use crate::engine::restore::existing::{AFTER_READ, LOOKED_UP};
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    const NAMES: usize = 20;
    let fx = backup(1)?;
    fx.put("00", b"many names")?;
    for name in 1..NAMES {
        fs::hard_link(fx.src.join("00"), fx.src.join(format!("{name:02}")))?;
    }
    fx.run().await?;
    let out = fx.out("out");
    assert!(fx.restore_all(&out).await?.is_complete());
    let first = fx.restored(&out, "00");
    // As restored (looked up again once it was read), then with other bytes,
    // then with a name of another place.
    for (case, left, read, looked_up) in [
        ("whole", 0, 1, 2 * NAMES),
        ("bytes", NAMES, 1, NAMES),
        ("names", NAMES, 0, NAMES),
    ] {
        match case {
            "bytes" => {
                let time = fs::metadata(&first)?.modified()?;
                fs::write(&first, b"other byte")?;
                fs::File::open(&first)?.set_modified(time)?;
            }
            "names" => fs::hard_link(&first, fx.out("outside"))?,
            _ => {}
        }
        let reads = Arc::new(AtomicUsize::new(0));
        let count = reads.clone();
        let hook = move || -> Result<()> {
            count.fetch_add(1, SeqCst);
            Ok(())
        };
        LOOKED_UP.set(0);
        let report = AFTER_READ
            .scope(Box::new(hook), fx.restore_all(&out))
            .await?;
        assert_eq!(report.existing.len(), left, "{case}: {report:?}");
        assert_eq!(reads.load(SeqCst), read, "{case}");
        assert_eq!(LOOKED_UP.get(), looked_up, "{case}");
    }
    Ok(())
}

#[tokio::test]
async fn a_restore_stopped_anywhere_and_run_again_is_one_never_stopped() -> Result<()> {
    let (fx, names) = stoppable().await?;
    let reference = fx.out("reference");
    let report = fx.restore_all(&reference).await?;
    assert!(report.is_complete(), "{report:?}");
    let placed = report.restored - report.linked;
    let reference = fx.restored(&reference, "");
    let expected = (snapshot(&reference)?, link_sets(&reference)?);
    if !cfg!(target_vendor = "apple") {
        assert_eq!(expected.0, snapshot(&fx.src)?);
    }
    assert_eq!(expected.1.len(), 1);
    let directories = expected
        .0
        .values()
        .filter(|((kind, ..), _)| kind == "directory")
        .count();
    let open = open_below(fx.tmp.path())?;

    let packs = usize::try_from(fx.catalog()?.count_rows("Packs")?)?;
    let (mut in_the_middle, mut left_any) = (false, false);
    let points = (0..packs)
        .map(Point::Pack)
        .chain((0..placed).map(Point::Placed))
        .chain([Point::Settle])
        .chain((0..directories).map(Point::Settled));
    for (n, point) in points.enumerate() {
        let out = fx.out(&format!("stopped-{n}"));
        in_the_middle |= stopped(&fx, &out, point).await?;
        let (missing, owed) = not_in_place(&fx, &out, &names);
        let owed = packs_of(&fx, &owed)?;

        let (hook, reads) = fetches();
        let report = WATCH.scope(hook, fx.restore_all(&out)).await?;
        assert!(report.is_complete(), "{point:?}: {report:?}");
        assert_eq!(
            (report.restored, report.already),
            (names.len(), names.len() - missing),
            "{point:?}"
        );
        let reads = fetched(&reads);
        assert!(reads.is_subset(&owed), "{point:?}: read {reads:?}");
        assert_eq!(reads.is_empty(), owed.is_empty(), "{point:?}");
        let left: Vec<PathBuf> = stagings(&out)?.into_keys().collect();
        assert_eq!(report.stale, left, "{point:?}");
        left_any |= !left.is_empty();
        if !left.is_empty() {
            for staging in &left {
                // One in a directory restored read-only is removed as a user
                // would: once that directory may be written in again.
                let parent = staging.parent().context("a staging at the top")?;
                let mode = fs::metadata(parent)?.mode();
                fs::set_permissions(parent, fs::Permissions::from_mode(mode | 0o200))?;
                fs::remove_dir_all(staging)?;
            }
            let (hook, reads) = fetches();
            let report = WATCH.scope(hook, fx.restore_all(&out)).await?;
            assert!(report.is_complete(), "{point:?}: {report:?}");
            assert_eq!(report.stale, Vec::<PathBuf>::new(), "{point:?}");
            assert_eq!(fetched(&reads), BTreeSet::new(), "{point:?}");
        }
        let restored = fx.restored(&out, "");
        assert_eq!(
            (snapshot(&restored)?, link_sets(&restored)?),
            expected,
            "{point:?}"
        );
    }
    assert!(in_the_middle, "no stop was in the middle of a file");
    assert!(left_any, "no kill left a temporary directory");
    let now = open_below(fx.tmp.path())?;
    assert!(now <= open + 2, "{now} descriptors open, {open} before");
    writable(fx.tmp.path())?;
    Ok(())
}

/// A file removed after a restore comes back when it is run again, from
/// its own pack alone, and the directory it is in gets its time back: the
/// tree is the one on record, and the restore is complete. Run once more,
/// it reads no pack, writes nothing and gives no directory anything.
#[tokio::test]
async fn a_file_removed_after_a_restore_comes_back_with_its_tree() -> Result<()> {
    let (fx, names) = stoppable().await?;
    let out = fx.out("out");
    assert!(fx.restore_all(&out).await?.is_complete());
    let removed = b"in a directory of its own mode";
    fs::remove_file(fx.restored(&out, "a/b/c.txt"))?;

    let (hook, reads) = fetches();
    let report = WATCH.scope(hook, fx.restore_all(&out)).await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(
        (report.restored, report.already),
        (names.len(), names.len() - 1)
    );
    assert_eq!(report.existing, Vec::<PathBuf>::new());
    assert!(report.others_given > 0, "{report:?}");
    assert_eq!(fetched(&reads), packs_of(&fx, &[removed])?);
    let restored = fx.restored(&out, "");
    for directory in ["", "a", "a/b", "e", "locked"] {
        assert_eq!(
            look(&restored.join(directory))?,
            look(&fx.src.join(directory))?,
            "{directory:?}"
        );
    }

    let (hook, reads) = fetches();
    let report = WATCH.scope(hook, fx.restore_all(&out)).await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(
        (report.restored, report.already, report.bytes),
        (names.len(), names.len(), 0)
    );
    assert_eq!(
        (report.others_already, report.others_given),
        (report.others_selected - report.left_out.len(), 0)
    );
    assert_eq!(fetched(&reads), BTreeSet::new());
    if !cfg!(target_vendor = "apple") {
        assert_eq!(snapshot(&restored)?, snapshot(&fx.src)?);
    }
    writable(fx.tmp.path())?;
    Ok(())
}

/// A restore stopped after it made its directories (each its owner's
/// alone, with the time it was made) and some files leaves them so; run
/// again, it gives each directory its mode and time on record and is
/// complete.
#[tokio::test]
async fn directories_left_by_a_stopped_restore_are_settled_when_it_is_run_again() -> Result<()> {
    let (fx, _) = stoppable().await?;
    let out = fx.out("out");
    stopped(&fx, &out, Point::Pack(1)).await?;
    let restored = fx.restored(&out, "");
    let directories = ["", "a", "a/b", "e", "locked"];
    for directory in directories {
        assert_eq!(look(&restored.join(directory))?.1, 0o700, "{directory:?}");
    }

    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:?}");
    assert!(report.already > 0, "{report:?}");
    assert_eq!(report.others_given, directories.len(), "{report:?}");
    for directory in directories {
        assert_eq!(
            look(&restored.join(directory))?,
            look(&fx.src.join(directory))?,
            "{directory:?}"
        );
    }
    writable(fx.tmp.path())?;
    Ok(())
}

/// A directory of the restorer's own that is there with another mode is
/// given its mode and time on record again, and told; the restore is
/// complete.
#[tokio::test]
async fn a_directory_of_your_own_is_given_its_attributes_again() -> Result<()> {
    let fx = backed_up(&[("d/in.txt", b"below a directory")], 1).await?;
    fs::set_permissions(fx.src.join("d"), fs::Permissions::from_mode(0o755))?;
    date(&fx.src.join("d"), 1_500_000_000, 9)?;
    fx.run().await?;
    let out = fx.out("out");
    assert!(fx.restore_all(&out).await?.is_complete());
    let d = fx.restored(&out, "d");
    fs::set_permissions(&d, fs::Permissions::from_mode(0o700))?;

    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(report.others_given, 1, "{report:?}");
    assert_eq!(look(&d)?, look(&fx.src.join("d"))?);
    Ok(())
}

/// A file of the length on record, with the attributes a restore gives it,
/// but other bytes, is left alone (its bytes, mode, time and file number as
/// they were) and told, and the restore is not complete; nothing is fetched
/// for it. `--overwrite` replaces it, as before.
#[tokio::test]
async fn a_file_of_its_length_with_other_bytes_is_left_alone() -> Result<()> {
    let fx = backed_up(&[("a.txt", b"from the backup"), ("b.txt", b"second")], 1).await?;
    let out = fx.out("out");
    assert!(fx.restore_all(&out).await?.is_complete());
    let a = fx.restored(&out, "a.txt");
    let (_, _, seconds, nanoseconds) = look(&a)?;
    fs::write(&a, b"FROM THE BACKUP")?;
    date(&a, seconds, i64::from(nanoseconds))?;
    let before = (fs::read(&a)?, look(&a)?, fs::metadata(&a)?.ino());
    assert_eq!(look(&a)?, look(&fx.src.join("a.txt"))?);

    let (hook, reads) = fetches();
    let report = WATCH.scope(hook, fx.restore_all(&out)).await?;
    assert!(!report.is_complete());
    assert_eq!(report.existing, vec![fx.src.join("a.txt")]);
    assert_eq!((report.restored, report.already), (1, 1));
    assert_eq!(fetched(&reads), BTreeSet::new());
    assert_eq!((fs::read(&a)?, look(&a)?, fs::metadata(&a)?.ino()), before);

    let report = fx.restore(&out, None, None, true).await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!((report.restored, report.already), (2, 0));
    assert_eq!(fs::read(&a)?, b"from the backup");
    assert_ne!(fs::metadata(&a)?.ino(), before.2);
    Ok(())
}

/// A file with the content on record and another mode, or another time, is
/// not what a restore leaves: it is left alone (not read, nothing of it
/// changed) and told, and the restore is not complete. `--overwrite`
/// replaces it with the file on record. A temporary directory of another
/// restore in a directory restored is told and left as it is.
#[tokio::test]
async fn a_file_with_its_content_and_other_attributes_is_left_alone() -> Result<()> {
    let fx = backed_up(&[("a.txt", b"from the backup"), ("b.txt", b"second")], 1).await?;
    fs::set_permissions(fx.src.join("a.txt"), fs::Permissions::from_mode(0o604))?;
    date(&fx.src.join("a.txt"), 1_500_000_000, 7)?;
    fx.run().await?;
    let out = fx.out("out");
    assert!(fx.restore_all(&out).await?.is_complete());
    let a = fx.restored(&out, "a.txt");
    let inode = fs::metadata(&a)?.ino();
    let stale = fx
        .restored(&out, "")
        .join(format!(".backup-restore.{:032x}.0.tmp", 5));
    fs::create_dir(&stale)?;
    fs::write(stale.join("left"), b"a file being written")?;

    for change in ["mode", "time"] {
        if change == "mode" {
            fs::set_permissions(&a, fs::Permissions::from_mode(0o600))?;
        } else {
            fs::set_permissions(&a, fs::Permissions::from_mode(0o604))?;
            date(&a, 1_234_567_890, 42)?;
        }
        let before = look(&a)?;
        let (hook, reads) = fetches();
        let report = WATCH.scope(hook, fx.restore_all(&out)).await?;
        assert!(!report.is_complete(), "{change}: {report:?}");
        assert_eq!(report.existing, vec![fx.src.join("a.txt")], "{change}");
        assert_eq!((report.already, report.checked), (1, 6), "{change}");
        assert_eq!(report.stale, vec![stale.clone()], "{change}");
        assert_eq!(fetched(&reads), BTreeSet::new(), "{change}");
        assert_eq!((look(&a)?, fs::metadata(&a)?.ino()), (before, inode));
    }
    assert_eq!(fs::read(stale.join("left"))?, b"a file being written");

    let report = fx.restore(&out, None, None, true).await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(look(&a)?, look(&fx.src.join("a.txt"))?);
    assert_ne!(fs::metadata(&a)?.ino(), inode);
    Ok(())
}

/// A name in the place of a file that is another name of a file outside
/// the tree (a hard link), even with the content and the attributes a
/// restore gives: not what a restore makes, so it is left alone and told,
/// and the file outside keeps its mode and time.
#[tokio::test]
async fn a_found_hard_link_to_a_file_outside_is_left_alone() -> Result<()> {
    let fx = backed_up(&[("a.txt", b"from the backup")], 1).await?;
    let out = fx.out("out");
    assert!(fx.restore_all(&out).await?.is_complete());
    let a = fx.restored(&out, "a.txt");
    let outside = fx.out("outside");
    fs::rename(&a, &outside)?;
    fs::hard_link(&outside, &a)?;

    for mode in [None, Some(0o600)] {
        if let Some(mode) = mode {
            fs::set_permissions(&outside, fs::Permissions::from_mode(mode))?;
        }
        let before = look(&outside)?;
        let report = fx.restore_all(&out).await?;
        assert!(!report.is_complete(), "{mode:?}: {report:?}");
        assert_eq!(report.existing, vec![fx.src.join("a.txt")], "{mode:?}");
        assert_eq!(report.already, 0, "{mode:?}");
        assert_eq!(look(&outside)?, before, "{mode:?}");
    }
    Ok(())
}

/// Two files of their own on record with one content, found as one file
/// under both names: neither is what a restore makes, and both are told.
#[tokio::test]
async fn one_file_under_the_names_of_two_files_is_told() -> Result<()> {
    let fx = backed_up(&[("a.txt", b"same"), ("b.txt", b"same")], 1).await?;
    let out = fx.out("out");
    assert!(fx.restore_all(&out).await?.is_complete());
    fs::remove_file(fx.restored(&out, "b.txt"))?;
    fs::hard_link(fx.restored(&out, "a.txt"), fx.restored(&out, "b.txt"))?;
    let report = fx.restore_all(&out).await?;
    assert!(!report.is_complete(), "{report:?}");
    assert_eq!(
        report.existing,
        vec![fx.src.join("a.txt"), fx.src.join("b.txt")]
    );
    Ok(())
}

/// The names of one file (a set) found as two files of their own, each as
/// a restore leaves it, are in place as content and told apart; one with
/// another time is told as existing. A missing name of a set is linked to
/// the file of the set that is found.
#[tokio::test]
async fn names_of_one_file_found_apart_or_missing() -> Result<()> {
    let fx = backup(1)?;
    fx.put("one", b"two names of one file")?;
    fs::hard_link(fx.src.join("one"), fx.src.join("two"))?;
    fx.run().await?;
    let out = fx.out("out");
    assert!(fx.restore_all(&out).await?.is_complete());
    let (one, two) = (fx.restored(&out, "one"), fx.restored(&out, "two"));
    let bytes = fs::read(&two)?;
    let (_, mode, seconds, nanoseconds) = look(&two)?;
    fs::remove_file(&two)?;
    fs::write(&two, &bytes)?;
    fs::set_permissions(&two, fs::Permissions::from_mode(mode))?;
    date(&two, seconds, i64::from(nanoseconds))?;
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!((report.already, report.apart, report.linked), (2, 1, 0));
    assert_ne!(fs::metadata(&one)?.ino(), fs::metadata(&two)?.ino());

    date(&two, seconds + 1, i64::from(nanoseconds))?;
    let report = fx.restore_all(&out).await?;
    assert!(!report.is_complete(), "{report:?}");
    assert_eq!(report.existing, vec![fx.src.join("two")]);

    fs::remove_file(&two)?;
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!((report.already, report.linked), (1, 1));
    assert_eq!(fs::metadata(&one)?.ino(), fs::metadata(&two)?.ino());
    Ok(())
}

/// Where a file is put in place by a hard link (no rename that does not
/// replace on the system or the filesystem), a restore killed after that
/// step and before it took the file's temporary name away leaves that name,
/// a second name of the file, in its temporary directory: the file has a
/// name more than a restore gives it, so it is told as existing, and the
/// temporary directory is told. Once that directory is removed, as the
/// summary says, the file is in place.
#[tokio::test]
async fn a_name_left_in_a_temporary_directory_holds_its_file_back() -> Result<()> {
    let fx = backed_up(&[("a.txt", b"from the backup")], 1).await?;
    let out = fx.out("out");
    assert!(fx.restore_all(&out).await?.is_complete());
    let stale = fx
        .restored(&out, "")
        .join(format!(".backup-restore.{:032x}.1.tmp", 7));
    fs::create_dir(&stale)?;
    fs::hard_link(
        fx.restored(&out, "a.txt"),
        stale.join(format!(".backup-restore.{:032x}.2.tmp", 7)),
    )?;

    let report = fx.restore_all(&out).await?;
    assert!(!report.is_complete(), "{report:?}");
    assert_eq!(report.existing, vec![fx.src.join("a.txt")]);
    assert_eq!(report.stale, vec![stale.clone()]);
    fs::remove_dir_all(&stale)?;
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(report.already, 1);
    Ok(())
}

/// A file that the restorer may not read (its mode gives its owner no read)
/// cannot be compared: it is told as existing and left as it is, not a
/// failure, and the other files are restored.
#[tokio::test]
async fn a_file_that_may_not_be_read_is_left_alone() -> Result<()> {
    if rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let fx = backed_up(&[("a.txt", b"unread"), ("b.txt", b"restored")], 1).await?;
    let out = fx.out("out");
    assert!(fx.restore_all(&out).await?.is_complete());
    let (a, b) = (fx.restored(&out, "a.txt"), fx.restored(&out, "b.txt"));
    fs::set_permissions(&a, fs::Permissions::from_mode(0o200))?;
    fs::remove_file(&b)?;
    let before = look(&a)?;

    let report = fx.restore_all(&out).await?;
    assert!(!report.is_complete(), "{report:?}");
    assert_eq!(report.existing, vec![fx.src.join("a.txt")]);
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert_eq!(look(&a)?, before);
    assert_eq!(fs::read(&b)?, b"restored");
    Ok(())
}

/// As root, who gives what is restored its owner on record: a file with
/// the content on record of another owner (root's own, or another user's
/// who still holds it open to write) is not taken, not given to the owner
/// on record, and told as existing.
#[tokio::test]
async fn a_file_of_another_owner_is_left_alone() -> Result<()> {
    use std::io::Write;

    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let fx = backed_up(&[("a.txt", b"content")], 1).await?;
    std::os::unix::fs::chown(fx.src.join("a.txt"), Some(1500), Some(1500))?;
    fx.run().await?;
    let out = fx.out("out");
    assert!(fx.restore_all(&out).await?.is_complete());
    let a = fx.restored(&out, "a.txt");
    assert_eq!(fs::metadata(&a)?.uid(), 1500);
    assert!(fx.restore_all(&out).await?.is_complete());
    let (_, _, seconds, nanoseconds) = look(&a)?;

    for other in [0, 2000] {
        // Of the group on record: only its owner is not.
        std::os::unix::fs::chown(&a, Some(other), Some(1500))?;
        // Opened while it was theirs, and held.
        let mut held = fs::OpenOptions::new().write(true).open(&a)?;
        let report = fx.restore_all(&out).await?;
        assert!(!report.is_complete(), "{other}: {report:?}");
        assert_eq!(report.existing, vec![fx.src.join("a.txt")], "{other}");
        held.write_all(b"CHANGED")?;
        let metadata = fs::metadata(&a)?;
        assert_eq!((metadata.uid(), metadata.gid()), (other, 1500));
        assert_eq!(fs::read(&a)?, b"CHANGED");
        fs::write(&a, b"content")?;
        date(&a, seconds, i64::from(nanoseconds))?;
    }
    Ok(())
}

#[tokio::test]
async fn overwrite_spares_the_writer_and_its_temporary_file() -> Result<()> {
    let fx = backed_up(
        &[
            ("alias", b"old file"),
            ("pending", b"old staging"),
            ("ordinary", b"restore me"),
        ],
        1,
    )
    .await?;
    let writer = fx.cfg.join("t.writer");
    let alias = fx.src.join("alias");
    let pending = fx.src.join("pending");
    fs::write(&writer, b"current writer")?;
    fs::remove_file(&alias)?;
    fs::hard_link(&writer, &alias)?;
    fs::remove_file(&pending)?;
    symlink(&pending, fx.cfg.join(".t.tmp.writer"))?;
    fs::remove_file(fx.src.join("ordinary"))?;

    let report = fx.restore(Path::new("/"), None, None, true).await?;

    assert_eq!(fs::metadata(&alias)?.ino(), fs::metadata(&writer)?.ino());
    assert_eq!(fs::read(&alias)?, b"current writer");
    assert!(!pending.try_exists()?);
    assert_eq!(fs::read(fx.src.join("ordinary"))?, b"restore me");
    assert_eq!(report.restored, 1);
    assert_eq!(report.failed.len(), 2);
    for path in [alias, pending] {
        assert!(report.failed.iter().any(|(failed, _)| *failed == path));
    }
    Ok(())
}

/// A link where a directory or a file is recorded is not followed: what is
/// below the directory fails, the file is told as existing, and what the
/// links lead to is left as it is, even with the content on record.
#[tokio::test]
async fn a_link_in_the_place_of_a_directory_or_a_file_is_not_followed() -> Result<()> {
    let fx = backed_up(
        &[("d/in.txt", b"below a directory"), ("f.txt", b"a file")],
        1,
    )
    .await?;
    let out = fx.out("out");
    assert!(fx.restore_all(&out).await?.is_complete());
    let outside = fx.out("outside");
    fs::create_dir(&outside)?;
    fs::write(outside.join("in.txt"), b"below a directory")?;
    fs::write(outside.join("f.txt"), b"a file")?;
    for name in ["in.txt", "f.txt", ""] {
        fs::set_permissions(outside.join(name), fs::Permissions::from_mode(0o750))?;
        date(&outside.join(name), 1_234_567_890, 42)?;
    }
    let before = snapshot(&outside)?;
    fs::remove_dir_all(fx.restored(&out, "d"))?;
    symlink(&outside, fx.restored(&out, "d"))?;
    fs::remove_file(fx.restored(&out, "f.txt"))?;
    symlink(outside.join("f.txt"), fx.restored(&out, "f.txt"))?;

    let report = fx.restore_all(&out).await?;
    let failed: Vec<&PathBuf> = report.failed.iter().map(|(path, _)| path).collect();
    assert_eq!(failed, vec![&fx.src.join("d"), &fx.src.join("d/in.txt")]);
    assert!(
        report
            .failed
            .first()
            .is_some_and(|(_, why)| why.contains("a link is not followed")),
        "{report:?}"
    );
    assert_eq!(report.existing, vec![fx.src.join("f.txt")]);
    assert_eq!(snapshot(&outside)?, before);
    assert!(fs::symlink_metadata(fx.restored(&out, "d"))?.is_symlink());
    Ok(())
}
