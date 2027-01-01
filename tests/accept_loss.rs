use anyhow::Result;
use std::process::Command;

#[test]
fn accept_loss_refuses_pipes_before_asking_for_words() -> Result<()> {
    let home = tempfile::tempdir()?;
    let output = Command::new(env!("CARGO_BIN_EXE_backup"))
        .arg("-c")
        .arg(home.path())
        .args(["accept-loss", "t"])
        .output()?;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8(output.stderr)?.contains("terminal"));
    Ok(())
}
