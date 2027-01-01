use super::*;
use serde_json::{Value, json};

fn missing() -> Result<Backup> {
    let b = Backup::new()?;
    success(&mut command(&b.cfg, &["run", "t"]))?;
    let packs = first(&b.root.join("disk"))?.join("packs");
    fs::rename(first(&first(&packs)?)?, b.root.join("saved-pack"))?;
    fs::rename(&b.source, b.root.join("aside"))?;
    Ok(b)
}

async fn answer(b: &Backup, early: &str, line: &[u8], code: i32) -> Result<String> {
    let words = format!("{}\n{early}", b.phrase);
    terminal::interact(
        command(&b.cfg, &["accept-loss", "t"]),
        &[
            (b"to unlock: ", words.as_bytes()),
            (b"Type the number of files: ", line),
        ],
        code,
    )
    .await
}

fn losses(b: &Backup) -> Result<i64> {
    Ok(Connection::open(b.cfg.join("t.db"))?.query_one(
        "SELECT count(*) FROM LostChunks",
        [],
        |r| r.get(0),
    )?)
}

#[tokio::test]
async fn early_count_wrong_count_eof_and_interrupt_never_accept() -> Result<()> {
    let b = missing()?;
    for (early, line) in [
        ("1\n", &b"\n"[..]),
        ("", &b"2\n"[..]),
        ("", b"\x04"),
        ("", b"\x03"),
    ] {
        let output = answer(&b, early, line, 1).await?;
        assert!(output.contains("Nothing accepted"), "{output}");
        assert_eq!(losses(&b)?, 0);
    }
    Ok(())
}

#[tokio::test]
async fn accepted_at_terminal_is_reported_preserved_and_healed() -> Result<()> {
    let b = missing()?;
    let output = answer(&b, "", b"1\n", 0).await?;
    assert!(output.contains("24 recovery words"));
    assert_eq!(losses(&b)?, 1);
    let name = backup::utils::format::escaped_path(&b.source);
    let status = command(&b.cfg, &["status", "t", "--losses", "--json"]).output()?;
    assert_eq!(status.status.code(), Some(1));
    let status: Value = serde_json::from_slice(&status.stdout)?;
    assert_eq!(
        status.get("losses"),
        Some(&json!([{"path":name,"version":1}]))
    );
    let verify = command(&b.cfg, &["verify", "t", "--deep", "--json"]).output()?;
    let verify: Value = serde_json::from_slice(&verify.stdout)?;
    assert_eq!(
        verify.pointer("/given_up/0/paths/paths/0/path"),
        Some(&json!(name)),
        "{verify}"
    );
    let into = b.root.join("out");
    let mut restore = command(&b.cfg, &["restore", "t", "--into"]);
    restore.arg(&into);
    let words = format!("{}\n", b.phrase);
    let result = terminal::interact(restore, &[(b"to restore: ", words.as_bytes())], 4).await?;
    assert!(result.contains(&name), "{result}");
    assert!(!into.join(b.source.strip_prefix("/")?).exists());
    // The older head does not carry the answer yet.
    let pending = command(&b.cfg, &["prune", "t", "--yes", "--keep-last", "1"]).output()?;
    assert_eq!(pending.status.code(), Some(1));
    assert!(String::from_utf8(pending.stdout)?.contains("Unaccepted chunk gap"));
    assert_eq!(losses(&b)?, 1);
    fs::write(&b.source, b"second version")?;
    success(&mut command(&b.cfg, &["run", "t"]))?;
    success(&mut command(
        &b.cfg,
        &["prune", "t", "--yes", "--keep-last", "2"],
    ))?;
    assert_eq!(losses(&b)?, 1);
    fs::write(&b.source, b"first version")?;
    success(&mut command(&b.cfg, &["run", "t"]))?;
    assert_eq!(losses(&b)?, 0);
    b.verify_version("1", b"first version").await
}
