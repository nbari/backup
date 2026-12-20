use super::*;
use crate::cli::{commands, dispatch, exit};
use serde_json::{Value, json};

pub(super) async fn command(fx: &Fixture, delta: u64, args: &[&str]) -> Result<(u8, Value)> {
    let admin = fx.config.join(format!("admin-{}.yml", fx.prefix));
    if !admin.try_exists()? {
        fx.admin()?;
    }
    let matches = commands::new(fx.config.clone()).try_get_matches_from(
        ["backup", "prune", "t", "--json", "--s3-admin-config"]
            .into_iter()
            .map(OsString::from)
            .chain([admin.into_os_string()])
            .chain(args.iter().map(OsString::from)),
    )?;
    let mut output = Vec::new();
    let globals = GlobalArgs::new(&fx.config, true);
    let result = crate::engine::prune::live::CLOCK
        .scope(
            clock(delta),
            actions::prune::live_to(dispatch::handler(&matches)?, &globals, &mut output),
        )
        .await;
    let status = result.as_ref().err().map_or(0, exit::status);
    let doc: Value = serde_json::from_slice(&output)?;
    ensure!(
        doc.get("schema") == Some(&json!(1)) && doc.get("ok") == Some(&json!(status == 0)),
        "{doc}"
    );
    Ok((status, doc))
}

pub(super) fn site(doc: &Value) -> &Value {
    doc.pointer("/summary/destinations/1")
        .unwrap_or(&Value::Null)
}

fn status(fx: &Fixture, delta: i64) -> Result<Value> {
    let report =
        crate::engine::status::status(&fx.config, "t", i64::try_from(NOW)? + delta, None, None)?;
    let doc: Value = serde_json::from_str(&report.json()?)?;
    doc.pointer("/destinations/1/prune")
        .cloned()
        .context("missing status")
}

#[tokio::test]
async fn legal_holds_fail_alone_and_alongside_dated_waits_until_released() -> Result<()> {
    let fx = retired().await?;
    let keys = (0..4)
        .map(|i| piece(&fx, &[i]))
        .collect::<Result<Vec<_>>>()?;
    let names = keys.clone();
    let release = Arc::new(AtomicUsize::new(0));
    let released = release.clone();
    let bad = serve(&fx, move |r, _| {
        let i = names.iter().position(|k| k == &r.key)?;
        if r.query.contains_key("retention") {
            return match i {
                1 => Some(dated(10).into()),
                2 => Some(dated(6).into()),
                3 => Some(dated(0).into()),
                _ => None,
            };
        }
        if r.query.contains_key("legal-hold") && i >= 2 {
            let value = if released.load(Ordering::Relaxed) == 0 {
                "ON"
            } else {
                "OFF"
            };
            return Some(
                Reply::new(200)
                    .body(format!("<LegalHold><Status>{value}</Status></LegalHold>"))
                    .into(),
            );
        }
        None
    });
    let (first, doc) = command(&fx, 1, &["--keep-last", "1"]).await?;
    let observed = status(&fx, 10)?;
    let rows = pending(&fx)?;
    let active = objects(&shared().0, &fx.prefix);
    let (held, only) = command(&fx, 10, &[]).await?;
    release.store(1, Ordering::Relaxed);
    let (last, retry) = command(&fx, 10, &[]).await?;
    let settled = fx.catalog()?.delete_intents_page(
        remote(&fx)?.ident.context("marker")?,
        "settled",
        true,
        0,
        1000,
    )?;
    let after = objects(&shared().0, &fx.prefix);
    assert_eq!((first, held), (1, 1), "{doc}, {only}");
    let first_held = keys.iter().skip(2).min().context("missing held piece")?;
    assert_eq!(
        site(&only)["reasons"],
        json!([format!(
            "legal hold prevents deletion of {first_held} (and 1 more)"
        )])
    );
    let samples = site(&doc)["delete_samples"].to_string();
    assert!(
        doc.pointer("/summary/selection_deferred") == Some(&Value::Bool(true))
            && site(&doc)["timed"] == 1
            && site(&doc)["held"] == 2
            && keys.iter().skip(1).all(|name| samples.contains(name))
            && site(&only)["held"] == 2
            && site(&only)["timed"] == 0
            && site(&only)["earliest_retry"].is_null()
            && site(&doc)["earliest_retry"] == NOW + 10
            && site(&doc)["blockers"] == 0
            && observed
                == json!({"barrier_pending":false,"retiring":{"count":0,"bytes":0},
            "pending_deletes":3,"timed_deletes":1,"held_deletes":2,"overdue_deletes":1,
            "earliest_retry_unix":NOW+10,"other_pending_deletes":0,"refused_deletes":0,"refusals":[]})
            && rows.len() == 3
            && rows.iter().all(|row| !row.started
                && settled
                    .iter()
                    .any(|s| s.receipt == row.receipt && s.confirmed && s.started))
            && keys
                .iter()
                .enumerate()
                .all(|(i, k)| active.contains_key(k) == (i != 0) && !after.contains_key(k))
            && last == 0
            && pending(&fx)?.is_empty()
            && bad.load(Ordering::Relaxed) == 0,
        "{doc}, {observed}, {retry}"
    );
    Ok(())
}

#[tokio::test]
async fn abandon_cancels_a_parked_batch_without_any_remote_mutation() -> Result<()> {
    let fx = retired().await?;
    let dest = remote(&fx)?;
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let ident = dest.ident.context("marker")?;
    let (key, barrier) =
        transitions::retiring_pack(&rusqlite::Connection::open(db.db_path())?, &dest)?;
    let attempt = db.record_archival_deletes(dest.id, ident, &[key], barrier)?;
    db.start_delete_page(&db.delete_attempt_rows(ident, attempt)?)?;
    let bad = serve(&fx, |_, _| None);
    let (blocked, doc) = command(&fx, 0, &[]).await?;
    let parked = db.delete_attempt(ident, attempt)?;
    let traffic = Traffic::watch(&fx);
    let (code, cancelled) = command(
        &fx,
        1,
        &[
            "--abandon-delete",
            &dest.id.to_string(),
            &attempt.to_string(),
        ],
    )
    .await?;
    let writes = traffic.writes.load(Ordering::Relaxed);
    let left = retiring(&fx)?;
    let (retry, last) = command(&fx, 2, &[]).await?;
    // Cancellation has a deterministic summary. Pin the entire schema 1
    // document, including fields that are empty for this command.
    assert_eq!(
        cancelled,
        json!({
            "schema": 1, "ok": true, "error": null,
            "summary": {
                "versions": 0, "retention_pending": null, "selection_deferred": false,
                "orphans": {"without_survivors": 0, "unidentified": 0},
                "destinations": [{
                    "id": dest.id, "label": fx.target,
                    "heads": 0, "witnesses": 0, "foreign_heads": 0, "locked_heads": 0,
                    "catalog": 0, "pinned": 0, "young": 0,
                    "packs": 0, "settled": 0, "given_up": 0, "cancelled": 1, "bytes": 0,
                    "kept_packs": 0, "deferred_packs": 0, "locked": null, "locked_count": 0,
                    "timed": 0, "held": 0, "confirmations": 0, "blockers": 0,
                    "waiting_for_heads": false, "canary": null, "earliest_retry": null,
                    "delete_samples": [], "reasons": []
                }]
            }
        })
    );
    assert!(
        blocked == 1
            && site(&doc)["blockers"] == 1
            && site(&doc)["given_up"] == 0
            && site(&doc)
                .pointer("/delete_samples/0")
                .and_then(Value::as_str)
                .is_some_and(
                    |v| v.contains("--abandon-delete") && v.contains(&format!("attempt {attempt}"))
                )
            && parked.wait == Some(DeleteWait::ModeChanged)
            && parked.mode == DeleteMode::KeyOnly
            && code == 0
            && writes == 0
            && left.len() == 1
            && retry == 0
            && site(&last)["packs"] == 1
            && bad.load(Ordering::Relaxed) == 0,
        "{doc}, {cancelled}, {last}"
    );
    Ok(())
}

#[tokio::test]
async fn waiting_head_blocks_pack_work_but_only_a_failed_proof_fails_the_command() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    stopped(&fx, false).await?;
    let dest = remote(&fx)?;
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let (pack, barrier) =
        transitions::retiring_pack(&rusqlite::Connection::open(db.db_path())?, &dest)?;
    db.record_version_delete(dest.id, dest.ident.context("marker")?, &pack, barrier, ID)?;
    let deny = Arc::new(AtomicUsize::new(0));
    let denial = deny.clone();
    let bad = serve(&fx, move |r, _| {
        if r.key.contains("/heads/") && r.query.contains_key("retention") {
            if denial.load(Ordering::Relaxed) != 0 && !r.key.ends_with('1') {
                return Some(Reply::error(403, "AccessDenied").into());
            }
            return Some(dated(10).into());
        }
        None
    });
    let (wait, first) = command(&fx, 0, &[]).await?;
    let left = retiring(&fx)?;
    deny.store(1, Ordering::Relaxed);
    let (error, mixed) = command(&fx, 1, &[]).await?;
    deny.store(0, Ordering::Relaxed);
    let (done, last) = command(&fx, 10, &[]).await?;
    assert!(
        wait == 0
            && site(&first)["waiting_for_heads"] == true
            && site(&first)["timed"] == 4
            && site(&first)["confirmations"] == 1
            && site(&first)["blockers"] == 0
            && left.len() == 4
            && error == 1
            && site(&mixed)["timed"] == 1
            && site(&mixed)["blockers"] == 3
            && done == 0
            && retiring(&fx)?.is_empty()
            && bad.load(Ordering::Relaxed) == 0,
        "{first}, {left:?}, {mixed}, {last}"
    );
    Ok(())
}

#[tokio::test]
async fn canary_wait_and_hold_are_distinct_and_neither_applies_retention() -> Result<()> {
    use crate::storage::s3::mock::DEFAULT_RETENTION;
    let fx = Fixture::new()?;
    fx.history().await?;
    let bad = serve(&fx, |_, _| None);
    let signer = format!("admin-{}", fx.prefix);
    let hold = Arc::new(AtomicUsize::new(0));
    let locked = hold.clone();
    shared().0.add_hook(move |r, state| {
        if !signed_by(r, &signer) {
            return None;
        }
        if r.query.contains_key("object-lock") {
            return Some(Reply::new(200).body(DEFAULT_RETENTION).into());
        }
        if r.key.ends_with(".canary") {
            if r.query.contains_key("legal-hold") && locked.load(Ordering::Relaxed) != 0 {
                return Some(
                    Reply::new(200)
                        .body("<LegalHold><Status>ON</Status></LegalHold>")
                        .into(),
                );
            }
            let old = state.lock.replace(DEFAULT_RETENTION.into());
            let answer = qualified::tests::versioned(r, state).unwrap_or_else(|| state.answer(r));
            state.lock = old;
            return Some(answer.into());
        }
        None
    });
    let args = ["--keep-last", "2"];
    let (wait, first) = command(&fx, 0, &args).await?;
    let canary = site(&first)["canary"].as_str().context("waiting canary")?;
    hold.store(1, Ordering::Relaxed);
    let (failed, blocked) = command(&fx, 60, &args).await?;
    let versions = fx.catalog()?.status()?.completed;
    hold.store(0, Ordering::Relaxed);
    let (done, last) = command(&fx, 61, &args).await?;
    assert!(
        wait == 0
            && site(&first)["earliest_retry"] == NOW + 60
            && canary.ends_with(".canary")
            && first.pointer("/summary/selection_deferred") == Some(&Value::Bool(true))
            && failed == 1
            && site(&blocked)
                .pointer("/reasons/0")
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains("hold") && s.contains(canary))
            && versions == 3
            && done == 0
            && last.pointer("/summary/versions") == Some(&json!(1))
            && bad.load(Ordering::Relaxed) == 0,
        "{first}, {blocked}, {last}"
    );
    Ok(())
}

#[tokio::test]
async fn routine_key_alone_prunes_by_version_id() -> Result<()> {
    // A dedicated routine signer isolates even the bucket-wide reads.
    let fx = Fixture::with_hosts(&["versioned"])?;
    fx.history().await?;
    let deletes = Arc::new(AtomicUsize::new(0));
    let seen = deletes.clone();
    let bad = serve_signed("VERSIONED".into(), move |r, _| {
        if r.method == "DELETE" && r.key.contains("/packs/") && r.query.contains_key("versionId") {
            seen.fetch_add(1, Ordering::Relaxed);
        }
        None
    });
    fx.live(None).await?;
    assert_eq!(deletes.load(Ordering::Relaxed), 2);
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    assert_eq!(retiring(&fx)?, []);
    let left = pending(&fx)?;
    assert!(left.is_empty(), "{left:?}");
    Ok(())
}

#[tokio::test]
async fn versioned_mark_removes_only_selected_versions_and_restores_both_kept() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let loose = piece(&fx, b"obsolete piece")?;
    let prefix = format!("{}/{}/", fx.prefix, fx.namespace);
    let before = objects(&shared().0, &prefix);
    let sent = Arc::new(Mutex::new(Vec::new()));
    let seen = sent.clone();
    let bad = serve(&fx, move |r, _| {
        if r.method == "PUT" && !r.headers.contains_key("x-amz-checksum-sha256") {
            return Some(Reply::error(400, "BadDigest").into());
        }
        if r.method == "DELETE" {
            seen.lock()
                .ok()?
                .push((r.key.clone(), r.query.get("versionId")?.clone()));
        }
        None
    });
    let (code, doc) = command(&fx, 0, &["--keep-last", "2"]).await?;
    let after = objects(&shared().0, &prefix);
    let dest = remote(&fx)?;
    let store = open_store(&dest, &fx.namespace, None)?;
    let rows = fx.catalog()?.delete_intents_page(
        dest.ident.context("marker")?,
        "settled",
        true,
        0,
        1000,
    )?;
    let selected = rows
        .iter()
        .map(|r| (store.object_name(&r.key), ID.to_owned()))
        .collect::<BTreeSet<_>>();
    let gone = before
        .keys()
        .filter(|name| !after.contains_key(*name))
        .cloned()
        .collect::<BTreeSet<_>>();
    let traffic = Traffic::watch(&fx);
    let (clean, again) = command(&fx, 1, &[]).await?;
    let sends = sent.lock().map_err(|_| anyhow::anyhow!("traffic"))?.clone();
    assert!(
        code == 0
            && doc.pointer("/summary/versions") == Some(&json!(1))
            && site(&doc)["packs"] == 1
            && gone.contains(&loose)
            && gone
                .iter()
                .all(|name| selected.contains(&(name.clone(), ID.to_owned())))
            && gone.iter().filter(|n| n.contains("/packs/")).count() == 1
            && before
                .iter()
                .all(|(k, v)| after.get(k).is_none_or(|b| b == v))
            && sends.len() == selected.len()
            && sends.into_iter().collect::<BTreeSet<_>>() == selected
            && selected.iter().all(|(name, _)| !after.contains_key(name))
            && rows
                .iter()
                .all(|r| r.started && r.confirmed && r.mode.version() == Some(ID))
            && clean == 0
            && traffic.writes.load(Ordering::Relaxed) == 0
            && bad.load(Ordering::Relaxed) == 0,
        "{doc}, {again}, {gone:?}"
    );
    Box::pin(fx.recover_kept(&fx.target, "versioned-only")).await
}
