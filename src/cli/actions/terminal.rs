use anyhow::{Result, anyhow, ensure};
use rustix::{
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    process::getpgrp,
    termios::{QueueSelector, tcflush, tcgetpgrp},
};
use std::{
    fs::File,
    io::{self, BufRead, Read, Write},
    os::fd::{AsRawFd, RawFd},
    sync::atomic::{AtomicU8, Ordering::SeqCst},
};

const IDLE: u8 = 0;
const ASKING: u8 = 1;
const INTERRUPTED: u8 = 2;
static STATE: AtomicU8 = AtomicU8::new(IDLE);

pub(super) fn require_foreground(tty: &File) -> Result<()> {
    ensure!(
        tcgetpgrp(tty)? == getpgrp(),
        "Cannot ask for confirmation in a background process group"
    );
    Ok(())
}

extern "C" fn interrupt(_: libc::c_int) {
    if STATE.compare_exchange(ASKING, INTERRUPTED, SeqCst, SeqCst) == Err(IDLE) {
        // This handler was entered as the prompt ended. Deliver the signal
        // with the disposition that has since been restored.
        // SAFETY: raise is async-signal-safe.
        unsafe { libc::raise(libc::SIGINT) };
    }
}

/// One CLI confirmation at a time owns the process's SIGINT disposition.
/// On interruption keep it until the command has discarded its staging.
#[derive(Default)]
pub(super) struct PromptInterrupt(Option<libc::sigaction>);

impl PromptInterrupt {
    pub(super) fn ask(&mut self, tty: &mut File, question: &[u8], limit: u64) -> Result<String> {
        require_foreground(tty)?;
        self.install()?;
        let answer = (|| {
            tcflush(&*tty, QueueSelector::IFlush)?;
            tty.write_all(question)?;
            tty.flush()?;
            read_line(tty, limit, || STATE.load(SeqCst) == INTERRUPTED)
        })();
        // Another Ctrl-C can arrive during refusal cleanup. For a normal
        // answer, restore the disposition before authorizing any work.
        if STATE.load(SeqCst) == INTERRUPTED || self.restore()? {
            return Err(anyhow!("Interrupted"));
        }
        Ok(answer?)
    }

    fn install(&mut self) -> io::Result<()> {
        let available = STATE.compare_exchange(IDLE, ASKING, SeqCst, SeqCst);
        if available.is_err() {
            return Err(io::Error::other("Another confirmation prompt is active"));
        }
        // SAFETY: Both actions are valid storage, and the handler only uses
        // a lock-free atomic and an async-signal-safe call.
        let previous = unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            let mut previous = std::mem::zeroed();
            libc::sigemptyset(&raw mut action.sa_mask);
            action.sa_sigaction = interrupt as *const () as libc::sighandler_t;
            if libc::sigaction(libc::SIGINT, &raw const action, &raw mut previous) == -1 {
                STATE.store(IDLE, SeqCst);
                return Err(io::Error::last_os_error());
            }
            previous
        };
        self.0 = Some(previous);
        Ok(())
    }

    fn restore(&mut self) -> io::Result<bool> {
        let Some(previous) = &self.0 else {
            return Ok(false);
        };
        // SAFETY: previous came from sigaction for this signal.
        if unsafe { libc::sigaction(libc::SIGINT, previous, std::ptr::null_mut()) } == -1 {
            return Err(io::Error::last_os_error());
        }
        let interrupted = STATE.swap(IDLE, SeqCst) == INTERRUPTED;
        self.0 = None;
        Ok(interrupted)
    }
}

impl Drop for PromptInterrupt {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

/// Read from a private /dev/tty handle. A signal may reach a different
/// thread, or arrive between checking cancellation and waiting for input.
pub(super) fn read_line(
    tty: &mut File,
    limit: u64,
    cancelled: impl Fn() -> bool,
) -> io::Result<String> {
    let fd = tty.as_raw_fd();
    fcntl_setfl(&*tty, fcntl_getfl(&*tty)? | OFlags::NONBLOCK)?;
    let mut reader = io::BufReader::new(tty.take(limit));
    let mut line = Vec::new();
    while !cancelled() {
        if !ready(fd)? {
            continue;
        }
        match reader.read_until(b'\n', &mut line) {
            Ok(_) => break,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            Err(err) => return Err(err),
        }
    }
    String::from_utf8(line).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

// Darwin supports select on /dev/tty even though poll and kqueue cannot
// watch it. Bound the wait so cancellation also stops an idle reader.
fn ready(fd: RawFd) -> io::Result<bool> {
    if usize::try_from(fd).map_or(true, |fd| fd >= libc::FD_SETSIZE) {
        return Err(io::Error::other(
            "terminal descriptor is out of range for select",
        ));
    }
    let mut timeout = libc::timeval {
        tv_sec: 0,
        tv_usec: 100_000,
    };
    // SAFETY: The descriptor fits fd_set, all arguments are valid for the
    // duration of select, and null sets request neither writes nor exceptions.
    let ready = unsafe {
        let mut read: libc::fd_set = std::mem::zeroed();
        libc::FD_SET(fd, &raw mut read);
        libc::select(
            fd + 1,
            &raw mut read,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut timeout,
        )
    };
    if ready < 0 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
    Ok(ready > 0)
}
