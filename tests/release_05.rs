#![cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]

#[test]
fn the_binary_refuses_release_05_catalogs_and_publications() -> anyhow::Result<()> {
    let output = std::process::Command::new("python3")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/release_05.py"))
        .arg(env!("CARGO_BIN_EXE_backup"))
        .output()?;
    anyhow::ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
