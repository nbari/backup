// Linux: the harness uses Linux PTY hangup (EIO), session/foreground-group
// setup and VINTR delivery. The renderer's width tests are platform-independent.
#![cfg(target_os = "linux")]

#[test]
fn issue_70_terminal_progress_and_interrupts() -> anyhow::Result<()> {
    let output = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/progress_terminal.py"
        ))
        .arg(env!("CARGO_BIN_EXE_backup"))
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
