//! Use the confirmed publication without installing it.

use super::*;
use crate::engine::{
    restore::{restore_from_publication, restore_to_writer, select_in},
    testing::tree,
    view::{Reading, snapshot_in},
};

fn at(dest: &Path) -> Result<ReadFrom> {
    Ok(ReadFrom {
        destination: dest.to_str().context("disk target")?.to_owned(),
        selection: Selection::default(),
        reference: None,
    })
}

fn empty(dir: &Path) -> Result<()> {
    assert!(fs::read_dir(dir)?.next().is_none(), "scratch is not empty");
    Ok(())
}

/// A read of an older generation goes on when the newest head cannot be
/// looked at, and says that a newer catalog may be there.
#[tokio::test]
async fn a_read_of_a_generation_says_that_newer_heads_could_not_be_read() -> Result<()> {
    let fx = fixture().await?;
    fs::write(fx.src.join("a.txt"), b"the first file, changed")?;
    run_in(&fx.cfg).await?;
    let scratch = fx.other_host("scratch")?;
    let cfg = fx.tmp.path().join("absent");
    let from = ReadFrom {
        selection: Some(1).into(),
        ..at(fx.dest(0)?)?
    };
    let latest = head_dir(&namespace_dir(fx.dest(0)?)?)?.join(format!("{:020}", 2));
    for unreadable in [false, true] {
        if unreadable {
            let aside = fx.tmp.path().join("aside");
            fs::rename(&latest, &aside)?;
            std::os::unix::fs::symlink(&aside, &latest)?;
        }
        let mut warnings = Vec::new();
        let backup = from
            .read(
                &cfg,
                Some(&scratch),
                None,
                || Ok(Zeroizing::new(fx.phrase.clone())),
                async |trusted| {
                    assert_eq!(trusted.generation, 1);
                    assert_eq!(trusted.newer, (!unreadable).then_some(2));
                    Ok(true)
                },
                |warning| warnings.push(warning),
            )
            .await?;
        backup.finish(Ok(()))?;
        let told = warnings.iter().any(|warning| {
            warning.contains("holds a newer catalog than generation 1 could not be told")
                && warning.contains(&format!("{:020}", 2))
        });
        assert_eq!(told, unreadable, "{warnings:?}");
    }
    empty(&scratch)
}

#[tokio::test]
async fn restore_from_one_destination_does_not_install_or_fall_back() -> Result<()> {
    let fx = fixture().await?;
    let scratch = fx.other_host("scratch")?;
    let from = at(fx.dest(0)?)?;
    let cfg = fx.tmp.path().join("absent");
    let a = fx.src.join("a.txt");
    let saved = tree(fx.dest(0)?)?;
    let peer = tree(fx.dest(1)?)?;
    let opts = RestoreOptions {
        into: fx.tmp.path().join("out"),
        overwrite: false,
        wider_modes: false,
        temp_dir: None,
    };
    let backup = from
        .read(
            &cfg,
            Some(&scratch),
            None,
            || Ok(Zeroizing::new(fx.phrase.clone())),
            async |trusted| {
                assert!(trusted.ask);
                assert_eq!((trusted.generation, trusted.version), (1, 1));
                assert!(trusted.completed_at.is_some());
                assert_eq!(
                    trusted.witnesses.first().map(|w| &w.seen),
                    Some(&Witnessed::Same)
                );
                Ok(true)
            },
            |_| {},
        )
        .await?;
    assert_eq!(snapshot_in(&backup.catalog, 1, None)?.entries.len(), 2);
    let selected = select_in(
        backup.catalog.clone(),
        &cfg,
        "t",
        Some(a.as_os_str()),
        None,
        Reading::Literal,
    )?
    .context("missing file")?;
    let report = restore_from_publication(&backup, selected, &opts, None).await;
    assert!(backup.finish(report)?.is_complete());
    assert_eq!(
        fs::read(opts.into.join(a.strip_prefix("/")?))?,
        b"the first file"
    );
    assert!(!cfg.exists());
    assert_eq!(tree(fx.dest(0)?)?, saved);
    assert_eq!(tree(fx.dest(1)?)?, peer);
    empty(&scratch)?;

    let placeholder = fx.other_host("existing")?;
    fs::write(
        placeholder.join("t.db"),
        b"the local catalog is never opened",
    )?;
    let existing = tree(&placeholder)?;
    let packs = namespace_dir(fx.dest(0)?)?.join("packs");
    fs::rename(packs, fx.tmp.path().join("missing-packs"))?;
    let degraded = tree(fx.dest(0)?)?;
    let backup = from
        .read(
            &placeholder,
            Some(&scratch),
            None,
            || Ok(Zeroizing::new(fx.phrase.clone())),
            async |trusted| CONFIRMED(trusted),
            |_| {},
        )
        .await?;
    let selected = select_in(
        backup.catalog.clone(),
        &placeholder,
        "t",
        Some(a.as_os_str()),
        None,
        Reading::Literal,
    )?
    .context("missing file")?;
    let opts = RestoreOptions {
        into: fx.tmp.path().join("missing-out"),
        ..opts
    };
    let report = restore_from_publication(&backup, selected, &opts, None).await;
    let report = backup.finish(report)?;
    assert_eq!(report.failed.len(), 1, "{report:?}");
    assert!(!opts.into.join(a.strip_prefix("/")?).exists());
    assert_eq!(tree(fx.dest(0)?)?, degraded);
    assert_eq!(tree(fx.dest(1)?)?, peer);
    assert_eq!(tree(&placeholder)?, existing);
    empty(&scratch)
}

#[tokio::test]
async fn restore_from_checks_witness_and_generation_before_using_scratch() -> Result<()> {
    let fx = fixture().await?;
    let scratch = fx.other_host("scratch")?;
    let cfg = fx.other_host("empty")?;
    let mut from = at(fx.dest(0)?)?;
    let away = fx.tmp.path().join("away");
    fs::rename(fx.dest(0)?, &away)?;
    fs::write(fx.src.join("a.txt"), b"version two")?;
    run_in(&fx.cfg).await?;
    fs::rename(away, fx.dest(0)?)?;
    let before = tree(fx.dest(0)?)?;
    let peer = tree(fx.dest(1)?)?;
    let other = crate::format1::words::Words::generate()?.to_text()?;
    for (minimum, phrase, reason) in [
        (Some(1), fx.phrase.as_str(), "newer than generation 1"),
        (
            Some(2),
            fx.phrase.as_str(),
            "below generation 2 given with --at-least",
        ),
        (None, other.expose(), "of this recovery phrase"),
    ] {
        from.selection.at_least = minimum;
        let report = from
            .read(
                &cfg,
                Some(&scratch),
                None,
                || Ok(Zeroizing::new(phrase.to_owned())),
                async |_| anyhow::bail!("unexpected confirmation"),
                |_| {},
            )
            .await;
        let err = report.err().context("catalog should have been refused")?;
        assert!(format!("{err:#}").contains(reason), "{err:#}");
        assert_eq!(tree(fx.dest(0)?)?, before);
        assert_eq!(tree(fx.dest(1)?)?, peer);
        empty(&scratch)?;
        empty(&cfg)?;
    }
    from.selection = Some(1).into();
    let refused = from
        .read(
            &cfg,
            Some(&scratch),
            None,
            || Ok(Zeroizing::new(fx.phrase.clone())),
            async |_| Ok(false),
            |_| {},
        )
        .await;
    assert!(
        refused
            .err()
            .is_some_and(|err| format!("{err:#}").contains("not confirmed"))
    );
    empty(&scratch)?;
    empty(&cfg)?;
    assert_eq!(tree(fx.dest(0)?)?, before);
    assert_eq!(tree(fx.dest(1)?)?, peer);
    Ok(())
}

#[tokio::test]
async fn restore_from_reports_the_newest_whole_version() -> Result<()> {
    let fx = fixture().await?;
    let scratch = fx.other_host("scratch")?;
    fs::write(fx.src.join("a.txt"), b"version two")?;
    let packs = namespace_dir(fx.dest(0)?)?.join("packs");
    let aside = fx.tmp.path().join("old-packs");
    fs::rename(&packs, &aside)?;
    fs::write(&packs, b"in the way")?;
    run_in(&fx.cfg).await?;
    fs::remove_file(&packs)?;
    fs::rename(aside, packs)?;
    let cfg = fx.tmp.path().join("absent");
    let from = at(fx.dest(0)?)?;
    let before = tree(fx.dest(0)?)?;
    let backup = from
        .read(
            &cfg,
            Some(&scratch),
            None,
            || Ok(Zeroizing::new(fx.phrase.clone())),
            async |trusted| CONFIRMED(trusted),
            |_| {},
        )
        .await?;
    let warning = backup
        .version_notice(2)?
        .context("partial version should be reported")?;
    assert!(
        warning.contains("version 1") && warning.contains("lacks chunks of version 2"),
        "{warning}"
    );
    assert!(backup.version_notice(1)?.is_none());
    let wanted = fx.src.join("a.txt");
    let selected = select_in(
        backup.catalog.clone(),
        &cfg,
        "t",
        Some(wanted.as_os_str()),
        Some(1),
        Reading::Literal,
    )?
    .context("missing file")?;
    let result = restore_to_writer(&selected, None, Some(&backup), Vec::new()).await;
    drop(selected);
    let output = backup.finish(result)?;
    assert_eq!(output, b"the first file");
    assert_eq!(tree(fx.dest(0)?)?, before);
    assert!(!cfg.exists());
    empty(&scratch)
}

#[tokio::test]
async fn cancelled_restore_from_piece_fetch_removes_scratch() -> Result<()> {
    let fx = fixture().await?;
    let scratch = fx.other_host("scratch")?;
    let cfg = fx.tmp.path().join("absent");
    let from = at(fx.dest(0)?)?;
    let before = tree(fx.dest(0)?)?;
    let pause = std::sync::Arc::new(PiecePause {
        started: tokio::sync::Notify::new(),
        resume: tokio::sync::Notify::new(),
    });
    let mut pending = Box::pin(READER_PIECE_PAUSE.scope(
        pause.clone(),
        from.read(
            &cfg,
            Some(&scratch),
            None,
            || Ok(Zeroizing::new(fx.phrase.clone())),
            async |trusted| CONFIRMED(trusted),
            |_| {},
        ),
    ));
    tokio::select! {
        biased;
        () = pause.started.notified() => {},
        result = &mut pending => anyhow::bail!("restore staging ended early: {:?}", result.err()),
    }
    assert_eq!(fs::read_dir(&scratch)?.count(), 1);
    drop(pending);
    assert!(!cfg.exists());
    assert_eq!(tree(fx.dest(0)?)?, before);
    empty(&scratch)
}
