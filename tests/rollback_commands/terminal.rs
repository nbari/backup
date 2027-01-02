//! Exercise the same mnemonic prompt a person at a terminal would see.
use anyhow::{Context as _, Result, ensure};
use rustix::{
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    process::{Pid, Signal, kill_process_group},
    termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr},
};
use std::{
    fs::File,
    io::{self, Read as _, Seek as _, Write as _},
    os::{fd::FromRawFd as _, unix::process::CommandExt as _},
    process::{Command, Stdio},
    time::Duration,
};
use tokio::{io::Interest, io::unix::AsyncFd, time::timeout};

const PROMPT: Duration = Duration::from_secs(30);
const LIMIT: Duration = Duration::from_secs(120);
/// Most terminal output accepted up to and including the prompt.
const BEFORE_PROMPT: usize = 1024;
/// The final drain starts no read once the output read so far reaches this.
const KEPT: usize = 1 << 20;

/// FreeBSD's `openpty` takes the name of the terminal from a buffer that all
/// threads share: two tests at once could get the same one.
static OPENING: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn terminal() -> io::Result<(File, File)> {
    let _one = OPENING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (mut main, mut slave) = (-1, -1);
    // SAFETY: openpty initializes both descriptors on success. No terminal
    // name, initial size or termios is requested.
    let (main, slave) = unsafe {
        if libc::openpty(
            &raw mut main,
            &raw mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        (File::from_raw_fd(main), File::from_raw_fd(slave))
    };
    // Other concurrently running test commands must not hold this tty open.
    for file in [&main, &slave] {
        rustix::io::fcntl_setfd(file, rustix::io::FdFlags::CLOEXEC)?;
    }
    fcntl_setfl(&main, fcntl_getfl(&main)? | OFlags::NONBLOCK)?;
    // The mnemonic prompt is printed before the reader turns off echo.
    // Never let a typed-ahead test phrase appear in a timeout diagnostic.
    let mut settings = tcgetattr(&slave)?;
    settings.local_modes.remove(LocalModes::ECHO);
    tcsetattr(&slave, OptionalActions::Now, &settings)?;
    Ok((main, slave))
}

/// Whether the prompt has arrived, refusing more output before it than the
/// prompt tests expect, however the terminal split it into reads.
fn prompt_seen(actual: &[u8], expected: &[u8]) -> Result<bool> {
    ensure!(actual.len() <= BEFORE_PROMPT, "Unexpected terminal output");
    Ok(actual.ends_with(expected))
}

/// Take what the terminal already holds, without waiting for more: never
/// wait for EOF, which a descendant holding the terminal can delay. Only
/// for diagnostics: the exit can be seen before output still queued, a race
/// no test here can force.
fn drain_now(tty: &AsyncFd<File>, actual: &mut Vec<u8>) {
    let mut buf = [0; 4096];
    while actual.len() < KEPT {
        match tty.get_ref().read(&mut buf) {
            Ok(n) if n > 0 => actual.extend(buf.iter().take(n)),
            _ => break,
        }
    }
}

async fn receive(tty: &AsyncFd<File>, actual: &mut Vec<u8>) -> io::Result<bool> {
    let mut buf = [0; 4096];
    match tty
        .async_io(Interest::READABLE, |mut f| f.read(&mut buf))
        .await
    {
        Ok(0) => Ok(false),
        Err(e) if e.raw_os_error() == Some(libc::EIO) => Ok(false),
        Err(e) => Err(e),
        Ok(n) => {
            actual.extend(buf.iter().take(n));
            Ok(true)
        }
    }
}

pub(super) async fn answer(
    cmd: Command,
    expected: &[u8],
    phrase: &str,
    at_prompt: impl Future<Output = Result<()>>,
) -> Result<()> {
    session(cmd, expected, phrase, at_prompt, LIMIT).await
}

fn attach(cmd: &mut Command, interactive: bool) -> Result<AsyncFd<File>> {
    let (tty, slave) = terminal()?;
    // SAFETY: the owned File keeps the same open descriptor until drop.
    let tty = unsafe { AsyncFd::register(tty) }?;
    if interactive {
        cmd.stdout(slave.try_clone()?).stderr(slave.try_clone()?);
    }
    cmd.stdin(slave);
    // SAFETY: only async-signal-safe operations between fork and exec. The
    // slave is now fd 0; make it the controlling terminal for /dev/tty.
    unsafe {
        cmd.pre_exec(|| {
            let request = libc::TIOCSCTTY;
            #[cfg(target_os = "macos")]
            let request = libc::c_ulong::from(request);
            if libc::setsid() == -1 || libc::ioctl(0, request, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(tty)
}

pub(super) async fn interact(
    mut cmd: Command,
    turns: &[(&[u8], &[u8])],
    code: i32,
) -> Result<String> {
    let tty = attach(&mut cmd, true)?;
    let mut child = tokio::process::Command::from(cmd)
        .kill_on_drop(true)
        .spawn()?;
    let mut actual = Vec::new();
    timeout(LIMIT, async {
        for &(prompt, answer) in turns {
            while !actual.ends_with(prompt) {
                ensure!(
                    actual.len() < KEPT && receive(&tty, &mut actual).await?,
                    "Missing prompt: {}",
                    String::from_utf8_lossy(&actual)
                );
            }
            tty.async_io(Interest::WRITABLE, |mut f| f.write_all(answer))
                .await?;
        }
        let status = loop {
            tokio::select! {
                status=child.wait()=>break status?,
                read=receive(&tty,&mut actual)=> {
                    ensure!(actual.len()<KEPT,"Unexpected output");
                    if !read? {break child.wait().await?;}
                }
            }
        };
        drain_now(&tty, &mut actual);
        let output = String::from_utf8(actual)?;
        ensure!(status.code() == Some(code), "{status}: {output}");
        anyhow::Ok(output)
    })
    .await
    .context("terminal dialogue timed out")?
}

async fn session(
    mut cmd: Command,
    expected: &[u8],
    phrase: &str,
    at_prompt: impl Future<Output = Result<()>>,
    exit_limit: Duration,
) -> Result<()> {
    // Capture stderr independently of both PTY readiness and pipe EOF.
    let mut stderr = tempfile::tempfile()?;
    cmd.stdout(Stdio::null()).stderr(stderr.try_clone()?);
    let tty = attach(&mut cmd, false)?;
    let mut child = tokio::process::Command::from(cmd)
        .kill_on_drop(true)
        .spawn()?;
    let mut actual = Vec::new();
    let result: Result<()> = async {
        timeout(PROMPT, async {
            while !prompt_seen(&actual, expected)? {
                ensure!(receive(&tty, &mut actual).await?, "Missing prompt");
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("Timed out waiting for prompt")??;

        let work = async {
            timeout(LIMIT, async {
                at_prompt.await?;
                let line = format!("{phrase}\n");
                let mut bytes = line.as_bytes();
                while !bytes.is_empty() {
                    let n = tty
                        .async_io(Interest::WRITABLE, |mut f| f.write(bytes))
                        .await?;
                    ensure!(n != 0, "Short terminal write");
                    bytes = bytes.split_at(n).1;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await
            .context("Timed out at prompt")??;
            Ok::<_, anyhow::Error>(
                timeout(exit_limit, child.wait())
                    .await
                    .context("Timed out waiting for child exit")??,
            )
        };
        tokio::pin!(work);
        // Darwin waits for the controlling tty's output queue during exit.
        // Wait for the process, not for EOF (a descendant can hold the tty).
        let status = loop {
            tokio::select! {
                status = &mut work => break status?,
                read = receive(&tty, &mut actual) => if !read? { break work.await?; }
            }
        };
        drain_now(&tty, &mut actual);
        ensure!(status.success(), "Child exited with {status}");
        Ok(())
    }
    .await;
    if let Err(error) = result {
        drain_now(&tty, &mut actual);
        drop(tty); // Release even a session leader already waiting in ttywait.
        let cleanup: Result<()> = async {
            if let Some(id) = child.id() {
                let group = Pid::from_raw(id.try_into()?).context("Missing process group")?;
                match kill_process_group(group, Signal::KILL) {
                    Ok(()) | Err(rustix::io::Errno::SRCH) => (),
                    Err(e) => return Err(e.into()),
                }
                timeout(PROMPT, child.wait())
                    .await
                    .context("Reaping child")??;
            }
            Ok(())
        }
        .await;
        stderr.rewind()?;
        let mut errors = Vec::new();
        stderr.read_to_end(&mut errors)?;
        let cleanup = match cleanup {
            Ok(()) => String::new(),
            Err(e) => format!("; cleanup: {e:#}"),
        };
        return Err(error.context(format!(
            "terminal: {}; stderr: {}{cleanup}",
            String::from_utf8_lossy(&actual),
            String::from_utf8_lossy(&errors)
        )));
    }
    Ok(())
}

// A subshell, a descendant, writes 64 KiB to the shell's controlling
// terminal, not stdout. Shell builtins only, so the test does not depend on
// dd: a CI runner exited 1 after the prompt, which a failing dd reproduces.
fn noisy_child(then: &str) -> Command {
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-ec").arg(format!(
        "printf 'answer: ' >/dev/tty; read -r answer; test \"$answer\" = ready; \
         k=z; for _ in 1 2 3 4 5 6 7 8 9 10; do k=$k$k; done; \
         (n=0; while [ $n -lt 64 ]; do printf %s \"$k\"; n=$((n + 1)); done) >/dev/tty; \
         printf terminal-finished >/dev/tty; printf stderr-finished >&2; {then}"
    ));
    cmd
}

#[tokio::test]
async fn drains_output_larger_than_the_terminal_queue() -> Result<()> {
    session(
        noisy_child("exit 0"),
        b"answer: ",
        "ready",
        async { Ok(()) },
        Duration::from_secs(10),
    )
    .await
}

#[test]
fn refuses_too_much_output_before_the_prompt() -> Result<()> {
    let mut burst = vec![b'x'; 1500];
    burst.extend_from_slice(b"answer: ");
    let error = prompt_seen(&burst, b"answer: ")
        .err()
        .context("Accepted 1,500 bytes before the prompt")?;
    ensure!(
        error.to_string() == "Unexpected terminal output",
        "Wrong refusal: {error:#}"
    );
    let mut within = vec![b'x'; BEFORE_PROMPT - 8];
    within.extend_from_slice(b"answer: ");
    ensure!(
        prompt_seen(&within, b"answer: ")?,
        "Refused a prompt within the limit"
    );
    ensure!(
        !prompt_seen(b"answ", b"answer: ")?,
        "Accepted a partial prompt"
    );
    Ok(())
}

#[tokio::test]
async fn reports_a_failing_child_with_its_terminal_output() -> Result<()> {
    let error = session(
        noisy_child("printf final-marker >/dev/tty; exit 3"),
        b"answer: ",
        "ready",
        async { Ok(()) },
        Duration::from_secs(10),
    )
    .await
    .err()
    .context("A failing child succeeded")?;
    let diagnostic = format!("{error:#}");
    ensure!(
        diagnostic.contains("exit status: 3"),
        "Wrong status: {diagnostic}"
    );
    ensure!(
        diagnostic.contains("final-marker"),
        "Missing the terminal output"
    );
    Ok(())
}

#[tokio::test]
async fn reports_stalled_child_with_both_streams() -> Result<()> {
    let stalled = session(
        noisy_child("read -r never"),
        b"answer: ",
        "ready",
        async { Ok(()) },
        Duration::from_secs(3),
    );
    // Independent bound: a regression removing the session's deadline must
    // fail this test, not hang the suite. No second line is ever sent.
    let error = timeout(Duration::from_secs(15), stalled)
        .await
        .context("Session did not enforce its deadline")?
        .err()
        .context("Stalled child succeeded")?;
    ensure!(
        error.is::<tokio::time::error::Elapsed>(),
        "Expected session deadline"
    );
    let diagnostic = error.to_string();
    ensure!(
        diagnostic.contains("terminal-finished"),
        "Missing post-answer terminal bytes"
    );
    ensure!(
        diagnostic.contains("stderr-finished"),
        "Missing post-answer stderr"
    );
    Ok(())
}
