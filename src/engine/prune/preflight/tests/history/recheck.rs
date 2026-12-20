use super::*;

async fn refused_after_inspection(change: impl FnOnce(&Fixture, &mut Outlet<'_>)) -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    stopped(&fx, false).await?;
    let debt = retiring(&fx)?;
    ensure!(!debt.is_empty(), "missing retirement");
    let prefix = format!("{}/{}/", fx.prefix, fx.namespace);
    let before = objects(&shared().0, &prefix);

    let summary = resume(&fx, |at| change(&fx, at)).await?;
    let remote = summary
        .destinations
        .iter()
        .find(|at| at.label == fx.target)
        .context("missing S3 report")?;
    assert!(
        remote
            .reasons
            .iter()
            .any(|reason| reason.contains("head history binding changed"))
            && objects(&shared().0, &prefix) == before
            && retiring(&fx)? == debt,
        "{summary:?}"
    );
    Ok(())
}

#[tokio::test]
async fn enabling_versioning_after_key_only_inspection_blocks_cleanup() -> Result<()> {
    refused_after_inspection(|fx, _| {
        bucket(fx, |state, prefix| current(state, prefix));
    })
    .await
}

#[tokio::test]
async fn changing_the_marker_after_inspection_blocks_cleanup() -> Result<()> {
    refused_after_inspection(|_, at| {
        at.ident = at.ident.map(|byte| !byte);
    })
    .await
}
