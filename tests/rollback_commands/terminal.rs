//! Exercise the same mnemonic prompt a person at a terminal would see.
use anyhow::Result;
use std::{
    fs::File,
    io::{self, Read as _, Write as _},
    os::{
        fd::{AsRawFd as _, FromRawFd as _},
        unix::process::CommandExt as _,
    },
    process::{Command, Stdio},
};

fn terminal() -> io::Result<(File, File)> {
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
    Ok((main, slave))
}

fn prompt(tty: &mut File, expected: &[u8]) -> Result<()> {
    let mut actual = Vec::new();
    while !actual.ends_with(expected) {
        let mut fd = libc::pollfd {
            fd: tty.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll has one initialized entry and a bounded wait.
        anyhow::ensure!(
            unsafe { libc::poll(&raw mut fd, 1, 30_000) } > 0,
            "No mnemonic prompt"
        );
        let mut buf = [0_u8; 256];
        let n = tty.read(&mut buf)?;
        anyhow::ensure!(n != 0 && actual.len() < 1024, "Unexpected terminal output");
        actual.extend_from_slice(
            buf.get(..n)
                .ok_or_else(|| io::Error::other("Invalid read"))?,
        );
    }
    Ok(())
}

pub(super) fn answer(
    mut cmd: Command,
    expected: &[u8],
    phrase: &str,
    at_prompt: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let (mut tty, slave) = terminal()?;
    cmd.stdin(slave)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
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
    let mut child = cmd.spawn()?;
    drop(cmd);
    let answered = prompt(&mut tty, expected)
        .and_then(|()| at_prompt())
        .and_then(|()| Ok(writeln!(tty, "{phrase}")?));
    if answered.is_err() {
        let _ = child.kill();
    }
    let out = child.wait_with_output()?;
    let errors = String::from_utf8_lossy(&out.stderr);
    answered.map_err(|err| anyhow::anyhow!("{err:#}; command stderr: {errors}"))?;
    anyhow::ensure!(out.status.success(), "{}: {errors}", out.status);
    Ok(())
}
