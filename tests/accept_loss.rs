use anyhow::Result;
use std::process::Command;

#[test]
fn give_up_head_requires_a_full_key_and_a_terminal() -> Result<()> {
    let key = "heads/0000000001-0123456789abcdef/00000000000000000001";
    for (value, code) in [
        (key, 1),
        ("1", 2),
        ("heads/0000000001-0123456789abcdef", 2),
        ("heads/*", 2),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_backup"))
            .args([
                "give-up-head",
                "t",
                "--destination",
                "disk",
                "--key",
                value,
                "--s3-admin-config",
                "private",
            ])
            .output()?;
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        if code == 1 {
            assert!(String::from_utf8(output.stderr)?.contains("terminal"));
        }
    }
    for (option, code) in [("-q", 1), ("--json", 2), ("--yes", 2)] {
        let output = Command::new(env!("CARGO_BIN_EXE_backup"))
            .args([
                "give-up-head",
                "t",
                "--destination",
                "disk",
                "--key",
                key,
                option,
            ])
            .output()?;
        assert_eq!(output.status.code(), Some(code), "{output:?}");
    }
    Ok(())
}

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
