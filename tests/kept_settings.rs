//! What is saved with a backup is there after a recovery: limit, label and pin.
#![cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]

#[test]
fn a_limit_a_label_and_a_pin_survive_a_recovery() -> anyhow::Result<()> {
    let output = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/kept_settings.py"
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
