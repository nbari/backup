//! The bundled Unix VFS routes file opens through its overridable `open` syscall.
//! Install only in the dedicated child: this callback is process-wide, not per connection.

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, ffi};
use std::{
    ffi::{CStr, c_char, c_int},
    os::unix::ffi::OsStrExt as _,
    path::Path,
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};

static MAIN: OnceLock<Vec<u8>> = OnceLock::new();
static READS: AtomicUsize = AtomicUsize::new(0);
static WRITES: AtomicUsize = AtomicUsize::new(0);

type Open = unsafe extern "C" fn(*const c_char, c_int, c_int) -> c_int;

unsafe extern "C" fn count(path: *const c_char, flags: c_int, mode: c_int) -> c_int {
    // SAFETY: the Unix VFS calls posixOpen with a NUL-terminated pathname.
    if MAIN
        .get()
        .is_some_and(|name| name == unsafe { CStr::from_ptr(path) }.to_bytes())
    {
        if flags & libc::O_ACCMODE == libc::O_RDONLY {
            READS.fetch_add(1, Ordering::Relaxed);
        } else {
            WRITES.fetch_add(1, Ordering::Relaxed);
        }
    }
    // The bundled posixOpen is precisely this call with its three original arguments.
    unsafe { libc::open(path, flags, mode) }
}

pub(in crate::db::sqlite::admission::restart) fn take() -> (usize, usize) {
    (
        READS.swap(0, Ordering::Relaxed),
        WRITES.swap(0, Ordering::Relaxed),
    )
}

pub(in crate::db::sqlite::admission::restart) fn install(path: &Path) -> Result<()> {
    ensure!(
        MAIN.set(path.canonicalize()?.as_os_str().as_bytes().to_owned())
            .is_ok()
    );
    // SAFETY: the exact child test is the only SQLite user here; SQLite owns the VFS
    // for the rest of the process. Its xSetSystemCall API erases the function type,
    // but `osOpen` in sqlite3.c calls the hook with exactly the `Open` signature.
    unsafe {
        let vfs = ffi::sqlite3_vfs_find(std::ptr::null());
        let set = vfs
            .as_ref()
            .and_then(|v| v.xSetSystemCall)
            .context("Missing Unix VFS syscall hook")?;
        let hook = std::mem::transmute::<Open, unsafe extern "C" fn()>(count);
        ensure!(set(vfs, c"open".as_ptr(), Some(hook)) == ffi::SQLITE_OK);
    }
    // A bare open is enough to count, but does not fetch page one or roll back.
    drop(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE,
    )?);
    assert_eq!(take(), (0, 1), "counter missed the named writable open");
    Ok(())
}
