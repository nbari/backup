//! The command's one ephemeral stderr line. Workers only report counts.

mod line;

use super::Action;
use crate::engine::{
    progress::{Phase, Progress},
    verify::Depth,
};
use line::{Rates, line};
use rustix::{
    fs::{Mode, OFlags, fstat, open},
    process::getpgrp,
    termios::{tcgetpgrp, tcgetwinsize, ttyname},
};
use std::{
    io::{self, IsTerminal, Write},
    os::fd::OwnedFd,
    sync::{
        Arc, Mutex, Once,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

const CLEAR: &str = "\r\x1b[2K";
static TTY: Mutex<Option<Terminal>> = Mutex::new(None);
static PANIC_HOOK: Once = Once::new();
static MESSAGES: AtomicUsize = AtomicUsize::new(0);

struct Terminal {
    fd: OwnedFd,
    drawn: bool,
}

impl Terminal {
    fn open() -> Option<Self> {
        let err = io::stderr();
        let name = ttyname(&err, Vec::new()).ok()?;
        // Reopen rather than dup: never set nonblocking on inherited stderr.
        let fd = open(
            name.as_c_str(),
            OFlags::WRONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        let (a, b) = (fstat(&err).ok()?, fstat(&fd).ok()?);
        (a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_rdev == b.st_rdev)
            .then_some(Self { fd, drawn: false })
    }

    fn foreground(&self) -> bool {
        tcgetpgrp(&self.fd) == Ok(getpgrp())
    }

    fn clear(&mut self) {
        if self.drawn && self.foreground() {
            self.drawn = rustix::io::write(&self.fd, CLEAR.as_bytes()) != Ok(CLEAR.len());
        }
    }
}

fn enabled(action: &Action, quiet: bool, terminal: bool) -> bool {
    terminal
        && !quiet
        && matches!(
            action,
            Action::Run { .. }
                | Action::Verify {
                    depth: Depth::Bytes | Depth::Part(_),
                    protection: false,
                    ..
                }
                | Action::Restore { .. }
                | Action::Recover { .. }
                | Action::View { from: Some(_), .. }
        )
}

pub(super) struct Display {
    counts: Arc<Progress>,
    stopped: Arc<AtomicBool>,
    drawing: tokio::task::JoinHandle<()>,
}

impl Display {
    pub(super) fn start(action: &Action, quiet: bool) -> Option<Self> {
        if !enabled(action, quiet, io::stderr().is_terminal())
            || std::env::var_os("TERM").is_some_and(|term| term == "dumb")
        {
            return None;
        }
        let runtime = tokio::runtime::Handle::try_current().ok()?;
        *TTY.try_lock().ok()? = Some(Terminal::open()?);
        PANIC_HOOK.call_once(|| {
            let original = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                if let Ok(mut tty) = TTY.try_lock()
                    && let Some(tty) = tty.as_mut()
                {
                    tty.clear();
                }
                original(info);
            }));
        });
        let counts = Arc::new(if matches!(action, Action::Run { .. }) {
            Progress::with_scan_workers(crate::engine::run::scan_worker_count())
        } else {
            Progress::default()
        });
        let stopped = Arc::new(AtomicBool::new(false));
        let drawing = runtime.spawn(draw(counts.clone(), stopped.clone()));
        Some(Self {
            counts,
            stopped,
            drawing,
        })
    }

    pub(super) fn counts(&self) -> &Arc<Progress> {
        &self.counts
    }

    pub(super) fn stop(&self) {
        self.stopped.store(true, Relaxed);
        self.drawing.abort();
        // Drawing cannot hold this lock across blocking output.
        if let Ok(mut tty) = TTY.lock()
            && let Some(mut tty) = tty.take()
        {
            tty.clear();
        }
    }
}

impl Drop for Display {
    fn drop(&mut self) {
        self.stop();
    }
}

fn clear(tty: &mut Option<Terminal>) {
    if let Some(tty) = tty {
        tty.clear();
    }
}

struct Message;

impl Message {
    fn start() -> Self {
        MESSAGES.fetch_add(1, Relaxed);
        clear(
            &mut TTY
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        Self
    }
}

impl Drop for Message {
    fn drop(&mut self) {
        MESSAGES.fetch_sub(1, Relaxed);
    }
}

pub(super) fn stderr_message(args: std::fmt::Arguments<'_>) -> io::Result<()> {
    without_line(|| writeln!(io::stderr(), "{args}"))
}

pub(super) fn without_line<T>(write: impl FnOnce() -> T) -> T {
    let _message = Message::start();
    write()
}

// The trace formatter writes each event to stdout as before; serialize it with
// the stderr line in case both descriptors lead to the same terminal.
pub(crate) struct TraceWriter(pub(crate) bool);

impl Write for TraceWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut out = io::stdout().lock();
        if self.0 {
            let _message = Message::start();
            out.write(bytes)
        } else {
            out.write(bytes)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        io::stdout().flush()
    }
}

async fn draw(counts: Arc<Progress>, stopped: Arc<AtomicBool>) {
    let mut interval = tokio::time::interval(Duration::from_millis(100));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut rates = Rates::default();
    let (mut last_width, mut last_line) = (0, String::new());
    loop {
        interval.tick().await;
        let now = Instant::now();
        let Some(state) = counts.snapshot() else {
            if let Ok(mut tty) = TTY.try_lock() {
                clear(&mut tty);
            }
            continue;
        };
        let path = if state.phase == Phase::Scan {
            counts.longest_read(now)
        } else {
            None
        };
        let (elapsed, rate) = rates.frame(state, now);
        let Ok(mut tty) = TTY.try_lock() else {
            continue;
        };
        if stopped.load(Relaxed) {
            return;
        }
        if MESSAGES.load(Relaxed) != 0 {
            continue;
        }
        let Some(tty) = tty.as_mut() else {
            continue;
        };
        let width = tcgetwinsize(&tty.fd).map_or(0, |size| size.ws_col);
        let text = line(state, elapsed, rate, path.as_deref(), usize::from(width));
        if text.is_empty() {
            tty.clear();
            continue;
        }
        if tty.drawn && last_width == width && last_line == text {
            continue;
        }
        (last_width, last_line) = (width, text);
        let frame = format!("{CLEAR}{last_line}\r");
        if !tty.foreground() {
            last_width = 0;
            continue;
        }
        if let Ok(written) = rustix::io::write(&tty.fd, frame.as_bytes()) {
            tty.drawn |= written != 0;
            if written != frame.len() {
                last_width = 0;
            }
        } else {
            last_width = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{commands, dispatch};

    fn parse(args: &[&str]) -> anyhow::Result<(Action, bool)> {
        let matches = commands::new("/unused".into()).try_get_matches_from(args)?;
        Ok((dispatch::handler(&matches)?, matches.get_flag("quiet")))
    }

    #[test]
    fn issue_70_progress_requires_terminal_stderr() -> anyhow::Result<()> {
        let (action, quiet) = parse(&["backup", "verify", "test", "--deep"])?;
        assert!(enabled(&action, quiet, true));
        assert!(!enabled(&action, quiet, false));
        Ok(())
    }

    #[test]
    fn issue_70_quiet_disables_progress_even_on_a_terminal() -> anyhow::Result<()> {
        let (action, quiet) = parse(&["backup", "-q", "verify", "test", "--deep"])?;
        assert!(!enabled(&action, quiet, true));
        Ok(())
    }

    #[test]
    fn issue_70_json_commands_never_enable_progress() -> anyhow::Result<()> {
        for command in ["status", "prune"] {
            let (action, quiet) = parse(&["backup", command, "test", "--json"])?;
            assert!(!enabled(&action, quiet, true));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn issue_70_terminal_messages_clear_live_frames() -> anyhow::Result<()> {
        const CHILD: &str = "BACKUP_TEST_PROGRESS_PTY_PROBE";
        if let Ok(mode) = std::env::var(CHILD) {
            let (action, quiet) = parse(&["backup", "run", "test"])?;
            let display =
                Display::start(&action, quiet).ok_or_else(|| anyhow::anyhow!("no display"))?;
            display.counts().start(Phase::Scan, Some(2), None);
            tokio::time::sleep(Duration::from_millis(250)).await;
            if mode == "panic" {
                // Let the worker panic exercise the hook before display teardown.
                return tokio::spawn(async {
                    assert_eq!(0, 1, "probe panic");
                })
                .await
                .map_err(Into::into);
            }
            tokio::task::spawn_blocking(|| io::stdin().read_line(&mut String::new())).await??;
            if mode == "stall" {
                display.counts().advance(1, 4096);
                tokio::time::sleep(Duration::from_millis(250)).await;
                display.stop();
                return Ok(());
            }
            TraceWriter(io::stdout().is_terminal()).write_all(b"trace message\n")?;
            tokio::time::sleep(Duration::from_millis(250)).await;
            stderr_message(format_args!("Warning: probe warning"))?;
            tokio::time::sleep(Duration::from_millis(250)).await;
            display.stop();
            eprintln!("probe prompt");
            return Ok(());
        }
        let test = format!(
            "{}::issue_70_terminal_messages_clear_live_frames",
            module_path!()
                .split_once("::")
                .map_or(module_path!(), |(_, module)| module)
        );
        let output = std::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/progress_terminal.py"
            ))
            .arg("--probe")
            .arg(std::env::current_exe()?)
            .arg(test)
            .output()?;
        anyhow::ensure!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }
}
