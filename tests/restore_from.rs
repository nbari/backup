//! Drive the real binary with a controlling terminal and a separate stdout.
#![cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]

#[test]
fn restore_and_view_from_the_published_catalog() -> anyhow::Result<()> {
    let output = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/restore_from.py"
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
