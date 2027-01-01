use super::*;

#[tokio::test]
async fn unfinished_saved_canaries_probe_before_sending_any_requests_to_the_canary() -> Result<()> {
    for (label, stop) in [
        (
            "created",
            (|p: &Phase| matches!(p, Phase::Created)) as fn(&Phase) -> bool,
        ),
        ("reconcile", |p| matches!(p, Phase::Reconcile)),
        ("challenged", |p| matches!(p, Phase::Challenged)),
        ("started", |p| matches!(p, Phase::Started(_))),
        ("sending", |p| {
            matches!(p, Phase::Sending(Send::Complete(_)))
        }),
    ] {
        let mock = bucket(false).await;
        let (_root, dir, sites) = versioned_sites(&[&mock])?;
        // Only a create without an answer has to be reconciled.
        mock.add_hook(move |r, _| {
            (label == "reconcile" && r.method == "PUT" && r.key.ends_with(".canary"))
                .then_some(Answer::Disconnect)
        });
        let interrupted = STOP
            .scope(
                Box::new(move |phase| {
                    ensure!(!stop(phase), "injected stop");
                    Ok(())
                }),
                pass(&sites, &dir, 0),
            )
            .await;
        assert!(interrupted.is_err_and(|err| format!("{err:#}").contains("injected stop")));
        assert!(stop(&row(&dir)?.phase));
        mock.state().log.clear();
        mock.add_hook(|r, state| {
            (r.method == "POST" && r.query.contains_key("uploadId")).then(|| {
                let mut forwarded = r.clone();
                forwarded.headers.remove("if-none-match");
                state.answer(&forwarded).into()
            })
        });
        let refused = pass(&sites, &dir, 1).await;
        let refused = format!("{:#}", refused.err().context("the pass went on")?);
        assert!(refused.contains("cannot be pruned"), "{label}: {refused}");
        // One that may be there is named.
        assert!(refused.contains(&row(&dir)?.name), "{label}: {refused}");
        let state = mock.state();
        assert!(
            state.log.iter().all(|entry| !entry.contains(".canary")),
            "{label}"
        );
        assert_eq!(
            state
                .log
                .iter()
                .filter(|entry| entry.starts_with("POST ")
                    && entry.contains("/.tmp/probe-")
                    && entry.ends_with("?uploadId"))
                .count(),
            1,
            "{label}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_canary_whose_completion_was_refused_goes_on_without_a_probe() -> Result<()> {
    for stop in [
        (|p: &Phase| matches!(p, Phase::Proved(_))) as fn(&Phase) -> bool,
        |p| matches!(p, Phase::Ready),
    ] {
        let mock = bucket(false).await;
        let (_root, dir, sites) = versioned_sites(&[&mock])?;
        let interrupted = STOP
            .scope(
                Box::new(move |phase| {
                    ensure!(!stop(phase), "injected stop");
                    Ok(())
                }),
                pass(&sites, &dir, 0),
            )
            .await;
        assert!(interrupted.is_err_and(|err| format!("{err:#}").contains("injected stop")));
        assert!(stop(&row(&dir)?.phase));
        mock.state().log.clear();
        assert_eq!(pass(&sites, &dir, 1).await?, vec![Outcome::Proved]);
        assert!(
            mock.state()
                .log
                .iter()
                .all(|entry| !entry.contains("/.tmp/probe-"))
        );
    }
    Ok(())
}

#[tokio::test]
async fn failed_part_is_not_a_completion_in_flight() -> Result<()> {
    let mock = bucket(false).await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    let mut once = true;
    mock.add_hook(move |r, _| {
        if once && r.key.ends_with(".canary") && r.query.contains_key("partNumber") {
            once = false;
            return Some(Reply::error(403, "AccessDenied").into());
        }
        None
    });
    let denied = pass(&sites, &dir, 0).await;
    let retried = pass(&sites, &dir, 1).await?;
    assert_eq!(
        (denied.is_err(), retried, counts(&mock)),
        (true, vec![Outcome::Proved], (2, 1, 1))
    );
    Ok(())
}

#[tokio::test]
async fn only_one_lowercase_false_marker_allows_same_pass_canary_proof() -> Result<()> {
    let mut proved = Vec::new();
    for markers in [
        &["false"][..],
        &["true"],
        &["False"],
        &["FALSE"],
        &["junk"],
        &[""],
        &["false", "false"],
    ] {
        let mock = bucket(false).await;
        let (_root, dir, sites) = versioned_sites(&[&mock])?;
        mock.add_hook(move |r, state| {
            if r.method != "DELETE" || !r.query.contains_key("versionId") {
                return None;
            }
            let mut reply = versioned(r, state)?;
            for marker in markers {
                reply = reply.header("x-amz-delete-marker", *marker);
            }
            Some(reply.into())
        });
        let expected = match pass(&sites, &dir, 0).await {
            Ok(outcomes) => {
                assert_eq!(outcomes, [Outcome::Proved]);
                proved.push(markers);
                (2, 1, 1)
            }
            Err(error) => {
                assert!(format!("{error:#}").contains("unconfirmed version delete (HTTP 204)"));
                let old = row(&dir)?.name;
                let retry = pass(&sites, &dir, 1)
                    .await
                    .err()
                    .context("invalid reply earned a receipt")?;
                assert!(format!("{retry:#}").contains("unconfirmed version delete (HTTP 204)"));
                assert_ne!(row(&dir)?.name, old);
                (4, 2, 2)
            }
        };
        assert_eq!(counts(&mock), expected, "{markers:?}");
    }
    assert_eq!(proved, [&["false"][..]]);
    Ok(())
}

#[tokio::test]
async fn lost_delete_reply_needs_a_confirmed_fresh_send() -> Result<()> {
    let mock = bucket(false).await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    let mut once = true;
    mock.add_hook(move |request, state| {
        if once && request.method == "DELETE" && request.query.contains_key("versionId") {
            once = false;
            versioned(request, state)?;
            return Some(Answer::Disconnect);
        }
        None
    });
    let lost = pass(&sites, &dir, 0).await;
    let bound = row(&dir)?;
    let resumed = pass(&sites, &dir, 1).await?;
    let recorded = matches!(bound.phase, Phase::Bound { id, dispatched: true, .. } if id == ID);
    assert_eq!(
        (lost.is_err(), recorded, resumed, counts(&mock)),
        (true, true, vec![Outcome::Proved], (4, 2, 2))
    );
    Ok(())
}

#[tokio::test]
async fn missing_sent_canary_needs_a_new_challenge() -> Result<()> {
    let mock = bucket(false).await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    STOP.scope(
        Box::new(|phase| {
            ensure!(
                !matches!(
                    phase,
                    Phase::Bound {
                        dispatched: true,
                        ..
                    }
                ),
                "before send"
            );
            Ok(())
        }),
        pass(&sites, &dir, 0),
    )
    .await
    .err()
    .context("missed stop")?;
    let old = row(&dir)?.name;
    assert!(mock.state().objects.remove(&old).is_some());
    assert_eq!(pass(&sites, &dir, 1).await?, [Outcome::Proved]);
    assert_eq!(counts(&mock), (4, 2, 1), "new challenge and actual delete");
    assert_ne!(row(&dir)?.name, old);
    Ok(())
}

#[tokio::test]
async fn absence_before_dispatch_never_earns_a_receipt() -> Result<()> {
    let mock = bucket(true).await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    pass(&sites, &dir, 0).await?;
    let bound = row(&dir)?;
    mock.state().objects.remove(&bound.name);
    let refused = pass(&sites, &dir, 61).await;
    assert_eq!(
        (refused.is_err(), row(&dir)?.valid(at(61)), counts(&mock)),
        (true, false, (2, 1, 0))
    );
    Ok(())
}

#[tokio::test]
async fn lost_challenges_are_repeated_and_their_uploads_are_settled() -> Result<()> {
    for complete in [false, true] {
        let mock = bucket(false).await;
        let (_root, dir, sites) = versioned_sites(&[&mock])?;
        let mut disconnected = false;
        mock.add_hook(move |r, state| {
            let challenge = if complete {
                r.method == "POST" && r.query.contains_key("uploadId")
            } else {
                r.method == "PUT" && r.query.is_empty() && state.objects.contains_key(&r.key)
            };
            if challenge && r.key.ends_with(".canary") && !disconnected {
                disconnected = true;
                return Some(Answer::Disconnect);
            }
            None
        });
        let first = pass(&sites, &dir, 0).await?;
        let retry = pass(&sites, &dir, 1).await?;
        let last = pass(&sites, &dir, DAY).await?;
        let sends = if complete { (2, 2, 1) } else { (3, 1, 1) };
        assert_eq!(
            (
                first,
                retry,
                last,
                counts(&mock),
                mock.state().uploads.len()
            ),
            (
                vec![Outcome::Wait(at(DAY))],
                vec![Outcome::Wait(at(DAY))],
                vec![Outcome::Proved],
                sends,
                0
            )
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_conflict_is_neither_challenge_proof_nor_a_late_create() -> Result<()> {
    let mock = bucket(false).await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    let mut once = true;
    mock.add_hook(move |r, _| {
        if once
            && r.key.ends_with(".canary")
            && r.method == "POST"
            && r.query.contains_key("uploadId")
        {
            once = false;
            return Some(Reply::error(409, "ConditionalRequestConflict").into());
        }
        None
    });
    let conflict = pass(&sites, &dir, 0).await;
    let resumed = pass(&sites, &dir, 1).await?;
    assert_eq!(
        (conflict.is_err(), resumed, counts(&mock)),
        (true, vec![Outcome::Proved], (2, 2, 1))
    );
    Ok(())
}

#[tokio::test]
async fn late_put_matches_the_first_date_but_waits_for_the_last() -> Result<()> {
    let mock = bucket(true).await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut once = Some(tx);
    mock.add_hook(move |request, _| {
        if request.method == "PUT" && request.key.ends_with(".canary") {
            once.take()?.send(request.clone()).ok()?;
            return Some(Answer::Disconnect);
        }
        None
    });
    let initial = pass(&sites, &dir, 0).await?;
    let missing = pass(&sites, &dir, 5).await?;
    let put = rx.await?;
    ensure!(
        mock.state().answer(&put).status == 200,
        "mock refused late create"
    );
    let found = pass(&sites, &dir, 10).await?;
    let first_expiry = pass(&sites, &dir, 60).await?;
    let dates = row(&dir)?.dates;
    let pending = counts(&mock);
    let done = pass(&sites, &dir, 70).await?;
    assert_eq!(
        (
            initial,
            missing,
            found,
            first_expiry,
            dates,
            pending,
            done,
            counts(&mock)
        ),
        (
            vec![Outcome::Wait(at(DAY))],
            vec![Outcome::Wait(at(DAY))],
            vec![Outcome::Wait(at(70))],
            vec![Outcome::Wait(at(70))],
            vec![1_800_000_060, 1_800_000_070],
            (2, 1, 0),
            vec![Outcome::Proved],
            (2, 1, 1)
        )
    );
    Ok(())
}

#[tokio::test]
async fn a_stop_after_each_sync_resumes_the_attempt_without_guessing_success() -> Result<()> {
    for boundary in 0..13 {
        let mock = bucket(false).await;
        let (_root, dir, sites) = versioned_sites(&[&mock])?;
        let stop = move |phase: &Phase| {
            let step = match phase {
                Phase::Intended => 0,
                Phase::Sending(Send::Create) => 1,
                Phase::Created => 2,
                Phase::Sending(Send::Challenge) => 3,
                Phase::Challenged => 4,
                Phase::Sending(Send::Initiate) => 5,
                Phase::Started(_) => 6,
                Phase::Sending(Send::Complete(_)) => 7,
                Phase::Proved(_) => 8,
                Phase::Ready => 9,
                Phase::Bound {
                    dispatched: false, ..
                } => 10,
                Phase::Bound {
                    dispatched: true, ..
                } => 11,
                Phase::Receipt { .. } => 12,
                Phase::Reconcile | Phase::Rejected => bail!("unexpected phase"),
            };
            ensure!(step != boundary, "injected stop");
            Ok(())
        };
        let err = STOP
            .scope(Box::new(stop), pass(&sites, &dir, 0))
            .await
            .err()
            .context("missed durable boundary")?;
        let name = row(&dir)?.name;
        let first = pass(&sites, &dir, 10).await?;
        let last = pass(&sites, &dir, DAY + 10).await?;
        let resumed = if matches!(boundary, 1 | 3 | 5 | 7) {
            Outcome::Wait(at(DAY + 10))
        } else {
            Outcome::Proved
        };
        assert_eq!(
            (
                format!("{err:#}").contains("injected stop"),
                first,
                last,
                counts(&mock),
                mock.state().uploads.len(),
                row(&dir)?.name
            ),
            (
                true,
                vec![resumed],
                vec![Outcome::Proved],
                (2, 1, 1),
                0,
                name
            ),
            "stop {boundary}"
        );
    }
    Ok(())
}
