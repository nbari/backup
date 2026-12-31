use super::{
    Policy, Tries,
    error::{Kind, Op},
    mock::{Answer, RETRY_TIME, Reply, RetryTime},
    tests::{kind, pack_key, store_with, store_with_proof},
};
use crate::storage::{BlobStore, ObjectKey, spool::Spooled};
use anyhow::{Context, Result};
use std::{sync::Arc, time::Duration};

#[tokio::test]
async fn outage_retries_leave_the_ordinary_and_recreate_budgets_intact() -> Result<()> {
    let time = RetryTime::new();
    let (mock, store) = RETRY_TIME
        .scope(time, store_with(Policy::default()))
        .await?;
    store.admitted_for_writes(None);
    let bytes = b"conditional put";
    let key = pack_key(bytes);
    let blob = Spooled::of(bytes.to_vec());
    // A recovered service can still be busy or report a conflict with an
    // object that the subsequent GET, HEAD and list prove is already gone.
    let mut puts = 0;
    mock.hook(move |req, _| {
        if req.method != "PUT" {
            return None;
        }
        puts += 1;
        match puts {
            1..=6 => Some(Answer::Disconnect),
            7 => Some(Reply::new(503).into()),
            8 => Some(Reply::new(412).into()),
            _ => None,
        }
    });
    store.create_spooled(&key, &blob).await?;

    let mut puts = 0;
    mock.hook(move |req, _| {
        if req.method != "PUT" {
            return None;
        }
        puts += 1;
        match puts {
            1..=6 => Some(Answer::Disconnect),
            7..=8 => Some(Reply::new(412).into()),
            _ => None,
        }
    });
    let key = pack_key(b"another object");
    let err = store
        .create_spooled(&key, &Spooled::of(b"another object".to_vec()))
        .await
        .err()
        .context("a second confirmed absence must not grant another recreate")?;
    assert_eq!(kind(&err), Some(Kind::Precondition));

    // Each 503 clears the shared clock, but spends one ordinary failure.
    // Leave a success at the end so an unbounded retry fails, not hangs.
    mock.state().log.clear();
    let mut puts = 0;
    mock.hook(move |req, _| {
        if req.method != "PUT" {
            return None;
        }
        puts += 1;
        if puts > 28 {
            return None;
        }
        Some(if puts % 7 == 0 {
            Reply::new(503).into()
        } else {
            Answer::Disconnect
        })
    });
    let key = pack_key(b"alternating failures");
    let err = store
        .create_spooled(&key, &Spooled::of(b"alternating failures".to_vec()))
        .await
        .err()
        .context("alternating outages and answers ran past the ordinary budget")?;
    assert_eq!(kind(&err), Some(Kind::Server(503)));
    assert_eq!(mock.state().log.len(), 28);
    Ok(())
}

#[tokio::test]
async fn multipart_conflicts_and_ambiguous_completions_keep_their_limits_after_an_outage()
-> Result<()> {
    let (mock, store) = RETRY_TIME
        .scope(
            RetryTime::new(),
            store_with_proof(Policy {
                part: 1000,
                ..Policy::default()
            }),
        )
        .await?;
    store.admitted_for_writes(None);
    for (answer, allowed) in [
        (Reply::error(409, "ConditionalRequestConflict"), 3),
        (Reply::new(200).body("<invalid>"), 4),
    ] {
        for failures in [allowed - 1, allowed] {
            mock.state().log.clear();
            mock.state().objects.clear();
            mock.state().uploads.clear();
            let mut completions = 0;
            let answer = answer.clone();
            mock.hook(move |req, _| {
                if req.method != "POST" || !req.query.contains_key("uploadId") {
                    return None;
                }
                completions += 1;
                if completions <= 6 {
                    Some(Answer::Disconnect)
                } else if completions <= 6 + failures {
                    Some(answer.clone().into())
                } else {
                    None
                }
            });
            let bytes = vec![1; 2500];
            let key = pack_key(&bytes);
            let result = store.create_spooled(&key, &Spooled::of(bytes)).await;
            assert_eq!(result.is_ok(), failures < allowed, "{result:#?}");
            let state = mock.state();
            assert_eq!(
                state.objects.contains_key(&store.name(&key)),
                failures < allowed
            );
            assert_eq!(
                state
                    .log
                    .iter()
                    .filter(|line| line.starts_with("POST ") && line.contains("?uploadId"))
                    .count(),
                6 + allowed
            );
            if allowed == 4 {
                assert!(!state.log.iter().any(|line| line.starts_with("DELETE ")));
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn an_answer_during_the_deadline_pause_leaves_an_ordinary_retry() -> Result<()> {
    let time = RetryTime::new();
    let (mock, store) = RETRY_TIME
        .scope(Arc::clone(&time), store_with(Policy::default()))
        .await?;
    store.admitted_for_writes(None);
    let mut tries = Tries::default();
    for _ in 1..4 {
        assert!(
            store
                .retry_after(Op::Get, Kind::Transport, &mut tries, true)
                .await
        );
    }
    let start = time.now() - time.elapsed();
    time.advance_to(start + Policy::OUTAGE_BOUND - Duration::from_millis(1));
    let (retry, ()) = tokio::join!(
        biased;
        store.retry_after(Op::Get, Kind::Transport, &mut tries, true),
        async {
            assert_eq!(time.elapsed(), Policy::OUTAGE_BOUND);
            // A concurrent request reports its answer while this one's
            // injected sleep is yielding at the old deadline.
            store.observe(None);
        }
    );
    assert!(retry);
    let during_request = Arc::clone(&time);
    let mut puts = 0;
    mock.hook(move |req, _| {
        if req.method != "PUT" {
            return None;
        }
        puts += 1;
        if puts <= 4 {
            Some(Answer::Disconnect)
        } else {
            during_request.advance_to(during_request.now() + Policy::OUTAGE_BOUND);
            None
        }
    });
    let contents = b"the retry that was already under way";
    let key = pack_key(contents);
    store
        .create_spooled(&key, &Spooled::of(contents.to_vec()))
        .await?;
    assert_eq!(
        mock.state()
            .objects
            .get(&store.name(&key))
            .map(Vec::as_slice),
        Some(contents.as_slice())
    );
    Ok(())
}

#[tokio::test]
async fn lost_initiation_answers_keep_the_ordinary_limit() -> Result<()> {
    let time = RetryTime::new();
    let (mock, store) = RETRY_TIME
        .scope(time, store_with(Policy::default()))
        .await?;
    store.admitted_for_writes(None);
    mock.hook(|req, state| {
        if req.method == "POST" && req.query.contains_key("uploads") {
            state.answer(req);
            return Some(Answer::Disconnect);
        }
        None
    });
    let key = pack_key(b"multipart");
    let err = store
        .start(&key, &store.name(&key), false)
        .await
        .err()
        .context("lost answer")?;
    assert_eq!(kind(&err), Some(Kind::Transport));
    let state = mock.state();
    assert_eq!(state.log.len(), 4);
    assert_eq!(state.uploads.len(), 4);
    Ok(())
}

#[tokio::test]
async fn mixed_initiation_failures_count_unsent_attempts_in_the_ordinary_limit() -> Result<()> {
    use s3m_core::s3::Error;
    for (unsent, attempts, sent) in [(1, 4, 3), (6, 7, 1)] {
        let time = RetryTime::new();
        let (mock, store) = RETRY_TIME
            .scope(time, store_with(Policy::default()))
            .await?;
        mock.hook(|req, state| {
            state.answer(req);
            Some(Answer::Disconnect)
        });
        store.admitted_for_writes(None);
        let key = pack_key(b"multipart");
        let name = store.name(&key);
        let request = store.initiation(&name);
        let mut tried = 0;
        let err = store
            .start_retrying(&key, || {
                tried += 1;
                let connect_fails = tried <= unsent;
                let (request, s3) = (&request, store.s3());
                async move {
                    if connect_fails {
                        return Err(Error::ResponseTimeout {
                            endpoint: "loopback".into(),
                            phase: "connect",
                        });
                    }
                    request.request(s3).await
                }
            })
            .await
            .err()
            .context("lost answer")?;
        assert_eq!(kind(&err), Some(Kind::Transport));
        assert_eq!(tried, attempts);
        assert_eq!(mock.state().uploads.len(), sent);
    }
    Ok(())
}

#[tokio::test]
async fn interrupted_range_replays_only_before_a_batch_reaches_the_sink() -> Result<()> {
    interrupted_body(true).await
}

#[tokio::test]
async fn interrupted_range_does_not_replay_at_a_store_not_admitted_for_writes() -> Result<()> {
    interrupted_unadmitted(true).await
}

#[tokio::test]
async fn interrupted_unknown_length_read_does_not_replay_at_a_store_not_admitted_for_writes()
-> Result<()> {
    interrupted_unadmitted(false).await
}

async fn interrupted_unadmitted(range: bool) -> Result<()> {
    let time = RetryTime::new();
    let (mock, store) = RETRY_TIME
        .scope(time, store_with(Policy::default()))
        .await?;
    let data = b"body that will not reach the sink";
    let key = pack_key(data);
    mock.state().objects.insert(store.name(&key), data.to_vec());
    mock.hook(|req, state| Some(Answer::Cut(state.answer(req), 0)));
    let result = if range {
        store
            .get_range_into(&key, 0..data.len() as u64, Vec::new())
            .await
    } else {
        store
            .read_complete_into(&key, Vec::new())
            .await
            .map(|(sink, _)| sink)
    };
    let err = result.err().context("expected an interrupted read")?;
    assert_eq!(kind(&err), Some(Kind::BodyInterrupted));
    assert_eq!(mock.state().log.len(), 1);
    Ok(())
}

#[tokio::test]
async fn interrupted_unknown_length_read_replays_only_before_a_batch_reaches_the_sink() -> Result<()>
{
    interrupted_body(false).await
}

async fn interrupted_body(range: bool) -> Result<()> {
    let time = RetryTime::new();
    let (mock, store) = RETRY_TIME
        .scope(Arc::clone(&time), store_with(Policy::default()))
        .await?;
    store.admitted_for_writes(None);
    let data = vec![23_u8; 2 << 20];
    let key = pack_key(&data);
    mock.state().objects.insert(store.name(&key), data.clone());
    for cut in [0, 1 << 20] {
        let mut gets = 0;
        mock.hook(move |req, state| {
            if req.method != "GET" {
                return None;
            }
            gets += 1;
            (gets <= 6).then(|| Answer::Cut(state.answer(req), cut))
        });
        mock.state().log.clear();
        let result = if range {
            store.get_range_into(&key, 0..2 << 20, Vec::new()).await
        } else {
            store
                .read_complete_into(&key, Vec::new())
                .await
                .map(|(sink, _)| sink)
        };
        let requests = mock.state().log.len();
        if cut == 0 {
            assert_eq!(result?, data);
            assert_eq!(requests, 7);
        } else {
            let err = result
                .err()
                .context("an interrupted delivered batch was replayed")?;
            assert_eq!(kind(&err), Some(Kind::BodyInterrupted));
            assert_eq!(requests, 1);
        }
    }
    assert!(time.elapsed() > Duration::ZERO);
    Ok(())
}

#[tokio::test]
async fn ordinary_head_keeps_status_first_and_probes_only_denials() -> Result<()> {
    let time = RetryTime::new();
    let (mock, store) = RETRY_TIME
        .scope(time, store_with(Policy::default()))
        .await?;
    let key = ObjectKey::Format1Marker;
    let conflicting = |status| {
        Reply::new(status)
            .header("ETag", "one")
            .header("ETag", "two")
    };
    let mut heads = 0;
    mock.hook(move |req, _| {
        if req.method != "HEAD" {
            return None;
        }
        heads += 1;
        Some(conflicting(if heads == 1 { 503 } else { 404 }).into())
    });
    assert!(store.head(&key).await?.is_none());
    {
        let state = mock.state();
        assert_eq!(
            state
                .log
                .iter()
                .filter(|line| line.starts_with("HEAD "))
                .count(),
            2
        );
        assert!(state.log.iter().any(|line| line.contains("list-type")));
    }
    mock.state().log.clear();
    let mut heads = 0;
    mock.hook(move |req, _| {
        if req.method != "HEAD" {
            return None;
        }
        heads += 1;
        Some(if heads == 1 {
            conflicting(403).into()
        } else {
            Answer::Disconnect
        })
    });
    let err = store
        .head(&key)
        .await
        .err()
        .context("expected a denied HEAD")?;
    assert_eq!(kind(&err), Some(Kind::AccessDenied));
    assert!(err.to_string().contains("check the credentials"));
    assert_eq!(mock.state().log.len(), 2);
    Ok(())
}

#[tokio::test]
async fn diagnostic_head_does_not_clear_a_parts_new_outage() -> Result<()> {
    use tokio::sync::oneshot;
    let time = RetryTime::new();
    let (mock, store) = RETRY_TIME
        .scope(time, store_with(Policy::default()))
        .await?;
    store.admitted_for_writes(None);
    let key = pack_key(b"part");
    let name = store.name(&key);
    let upload = store.start(&key, &name, false).await?;
    let (diagnosing, diagnostic_started) = oneshot::channel();
    let (answer_head, diagnostic_answer) = oneshot::channel();
    let (part_waiting, part_retry) = oneshot::channel();
    let (answer_part, part_answer) = oneshot::channel();
    let (mut diagnosing, mut diagnostic_answer) = (Some(diagnosing), Some(diagnostic_answer));
    let (mut part_waiting, mut part_answer) = (Some(part_waiting), Some(part_answer));
    let (mut heads, mut puts) = (0, 0);
    mock.hook(move |req, state| match req.method.as_str() {
        "HEAD" => {
            heads += 1;
            if heads == 1 {
                return Some(Reply::new(403).into());
            }
            diagnosing.take()?.send(()).ok()?;
            diagnostic_answer.take().map(Answer::Await)
        }
        "PUT" => {
            puts += 1;
            if puts == 1 {
                return Some(Answer::Disconnect);
            }
            part_waiting.take()?.send(state.answer(req)).ok()?;
            part_answer.take().map(Answer::Await)
        }
        _ => None,
    });
    let outage = || {
        store.inner.patience.lock().ok().and_then(|state| {
            let state = state.as_ref()?;
            Some((state.since?, state.episode))
        })
    };
    let blob = Spooled::of(b"part".to_vec());
    let send = async {
        diagnostic_started.await?;
        store.send_parts(&key, &name, &upload, &blob, 4).await
    };
    let check = async {
        let head = store.head(&key);
        let release = async {
            let part_reply = part_retry.await?;
            let window = outage().context("the lost part did not start an outage")?;
            answer_head
                .send(Reply::new(503))
                .ok()
                .context("diagnostic ended early")?;
            Ok::<_, anyhow::Error>((window, part_reply))
        };
        let (denied, window) = tokio::join!(head, release);
        let (window, part_reply) = window?;
        let err = denied.err().context("HEAD was not denied")?;
        let after = outage();
        answer_part
            .send(part_reply)
            .ok()
            .context("part ended early")?;
        assert_eq!(kind(&err), Some(Kind::AccessDenied));
        assert_eq!(after, Some(window));
        Ok::<_, anyhow::Error>(())
    };
    let (checked, uploaded) =
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(check, send) }).await?;
    checked?;
    assert_eq!(uploaded?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_stalled_diagnostic_head_returns_the_original_denial() -> Result<()> {
    let (mock, store) = store_with(Policy::default()).await?;
    let (_hold, answer) = tokio::sync::oneshot::channel();
    let mut answer = Some(answer);
    let mut heads = 0;
    mock.hook(move |_, _| {
        heads += 1;
        if heads == 1 {
            return Some(Reply::new(403).into());
        }
        answer.take().map(Answer::Await)
    });
    let err = tokio::time::timeout(
        Duration::from_secs(11),
        store.head(&ObjectKey::Format1Marker),
    )
    .await?
    .err()
    .context("expected the original denial")?;
    assert_eq!(kind(&err), Some(Kind::AccessDenied));
    assert!(err.to_string().contains("check the credentials"));
    assert_eq!(mock.state().log.len(), 2);
    Ok(())
}

#[tokio::test]
async fn a_clock_the_server_refuses_is_named_by_every_read_and_an_upload_start() -> Result<()> {
    let (mock, store) = store_with(Policy::default()).await?;
    let key = pack_key(b"pack");
    for (code, clock) in [("RequestTimeTooSkewed", true), ("AccessDenied", false)] {
        mock.hook(move |_, _| Some(Reply::error(403, code).into()));
        let errors = [
            store.get_range_into(&key, 0..4, Vec::new()).await.err(),
            store.read_complete_into(&key, Vec::new()).await.err(),
            store.get(&key, None).await.err(),
            store.get(&key, Some(0..4)).await.err(),
            store.start(&key, &store.name(&key), false).await.err(),
        ];
        for err in errors {
            let err = err.context("expected a refusal")?;
            let shown = format!("{err:#}");
            assert_eq!(kind(&err), Some(Kind::AccessDenied), "{shown}");
            assert_eq!(shown.contains("set this machine's clock"), clock, "{shown}");
            assert_eq!(shown.contains("check the credentials"), !clock, "{shown}");
        }
    }
    Ok(())
}
