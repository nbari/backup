//! Drive the confirmation of a live prune at a controlling terminal.
#![cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]

#[test]
fn a_quiet_prune_warns_at_its_prompt() -> anyhow::Result<()> {
    let output = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/prune_prompt.py"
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
