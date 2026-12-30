//! Drive the real binary with a controlling terminal and a separate stdout.
#![cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]

#[allow(dead_code)]
#[path = "../src/storage/s3/mock.rs"]
mod s3_mock;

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restores_and_views_every_kept_version_from_disk_and_s3_as_either_recipient()
-> anyhow::Result<()> {
    let bucket = s3_mock::Mock::start().await;
    let s3_config = tempfile::tempdir()?;
    std::fs::write(
        s3_config.path().join("config.yml"),
        format!(
            "hosts:\n  mock:\n    endpoint: {}\n    region: us-east-1\n    \
             access_key: AKIA\n    secret_key: secret\n",
            bucket.endpoint()
        ),
    )?;
    let output = tokio::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/restore_from.py"
        ))
        .arg(env!("CARGO_BIN_EXE_backup"))
        .arg("s3://mock/bucket/kept")
        .env("S3M_HOME", s3_config.path())
        .env_remove("AWS_ACCESS_KEY_ID")
        .env_remove("AWS_SECRET_ACCESS_KEY")
        .env_remove("AWS_SESSION_TOKEN")
        .output()
        .await?;
    anyhow::ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        bucket
            .state()
            .log
            .iter()
            .any(|request| { request.starts_with("GET ") && request.contains("/packs/") })
    );
    Ok(())
}
