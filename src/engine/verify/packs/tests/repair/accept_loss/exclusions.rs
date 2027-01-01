use super::*;
use crate::storage::DestinationKind;

#[tokio::test]
async fn all_detached_names_are_reported_even_without_a_question() -> Result<()> {
    let fx = Backup::with_destinations(3, None)?;
    fx.run().await?;
    let mut names = Vec::new();
    for site in fx.catalog()?.destinations()?.iter().skip(1) {
        let name = DestinationKind::detached_target(&site.ident.context("marker")?);
        fx.raw()?.execute(
            "UPDATE Destinations SET target=?1,kind='detached' WHERE dest_id=?2",
            params![name, site.id],
        )?;
        names.push(name);
    }
    let error = fx
        .accept(no_question)
        .await
        .err()
        .context("missing exclusions")?;
    assert!(names.iter().all(|n| format!("{error:#}").contains(n)));
    let report = fx.excluding(&names, no_question).await?;
    assert!(names.iter().all(|n| report.contains(n)));
    Ok(())
}

#[tokio::test]
async fn only_the_exact_detached_name_once_can_be_left_out() -> Result<()> {
    let fx = Backup::new()?;
    fx.run().await?;
    let hash = fx.lose_local_copies().await?;
    fs::remove_file(fx.source.join("a"))?;
    let sites = fx.catalog()?.destinations()?;
    let [here, other] = sites.as_slice() else {
        anyhow::bail!("need two disks")
    };
    let name = DestinationKind::detached_target(&other.ident.context("marker")?);
    fx.catalog()?.record_pack_lost(hash, other.id)?;
    fx.raw()?.execute(
        "UPDATE Destinations SET target=?1,kind='detached' WHERE dest_id=?2",
        params![name, other.id],
    )?;
    for excluded in [
        vec![],
        vec![format!("{name}x")],
        vec![name.clone(), name.clone()],
        vec![here.target.clone(), name.clone()],
    ] {
        let err = fx
            .excluding(&excluded, |_| Ok(true))
            .await
            .err()
            .context("invalid exclusion allowed")?;
        if excluded.contains(&here.target) {
            assert!(format!("{err:#}").contains(&format!("backup edit t --rm-to {}", here.target)));
        }
        assert_eq!(fx.accepted()?, 0);
    }
    let report = fx
        .excluding(std::slice::from_ref(&name), |n| Ok(n == 1))
        .await?;
    assert!(report.contains(&name));
    assert_eq!(fx.accepted()?, 1);
    assert_eq!(fx.catalog()?.owed_publication(&[here.id])?, [] as [i64; 0]);
    Ok(())
}

#[tokio::test]
async fn detached_only_credit_blocks_an_answer_until_removed() -> Result<()> {
    let fx = Backup::new()?;
    fs::hard_link(fx.source.join("a"), fx.source.join("b"))?;
    fx.run().await?;
    fx.lose_local_copies().await?;
    for name in ["a", "b"] {
        fs::remove_file(fx.source.join(name))?;
    }
    let other = fx.catalog()?.destinations()?.pop().context("second disk")?;
    let name = DestinationKind::detached_target(&other.ident.context("marker")?);
    fx.raw()?.execute(
        "UPDATE Destinations SET target=?1,kind='detached' WHERE dest_id=?2",
        params![name, other.id],
    )?;
    let err = fx
        .excluding(std::slice::from_ref(&name), no_question)
        .await
        .err()
        .context("reported no loss")?;
    let why = format!("{err:#}");
    assert!(
        why.contains("2 files") && why.contains(&format!("backup edit t --rm-to {name}")),
        "{why}"
    );
    assert_eq!(fx.copies(other.id)?.len(), 1);
    assert_eq!(fx.accepted()?, 0);
    Ok(())
}

#[tokio::test]
async fn removed_marker_is_named_without_an_exclusion() -> Result<()> {
    let fx = Backup::new()?;
    fx.run().await?;
    let marker = fx
        .catalog()?
        .destinations()?
        .last()
        .context("second")?
        .ident
        .context("marker")?;
    fx.lose_local_copies().await?;
    fs::remove_file(fx.source.join("a"))?;
    set_destinations(fx.root(), "t", &[fx.dest()?])?;
    let report = fx.accept(|n| Ok(n == 1)).await?;
    assert!(report.contains(&hex::encode(marker)));
    assert_eq!(fx.accepted()?, 1);
    Ok(())
}
