use super::*;
use crate::cli::{commands, dispatch, exit};
use serde_json::{Value, json};

mod give_up;
mod metadata;
mod notice;
mod retained;
mod schedule;

#[tokio::test]
async fn unreadable_bound_manifest_leaves_siblings_and_policy_free() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let dest = remote(&fx)?;
    let bytes = b"unreachable manifest";
    let key = ObjectKey::CatalogManifest(BlobDigest::of(bytes));
    let name = open_store(&dest, &fx.namespace, None)?.object_name(&key);
    shared()
        .0
        .state()
        .objects
        .insert(name.clone(), bytes.to_vec());
    SqliteCatalog::open(&fx.config.join("t.db"))?.record_version_delete(
        dest.id,
        dest.ident.context("marker")?,
        &key,
        0,
        ID,
    )?;
    let blocked = name.clone();
    let bad = serve(&fx, move |r, _| {
        (r.key == blocked && r.method == "GET" && r.query.contains_key("versionId"))
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    for (day, keep) in [(0, 2), (1, 1)] {
        let sibling = piece(&fx, &[keep])?;
        let (_, doc) = command(&fx, day, &["--keep-last", &keep.to_string()]).await?;
        assert!(doc.to_string().contains(&name), "{doc}");
        assert!(shared().0.state().objects.contains_key(&name));
        assert!(!shared().0.state().objects.contains_key(&sibling), "{doc}");
        assert_eq!(fx.catalog()?.status()?.completed, u64::from(keep), "{doc}");
    }
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn changed_retiring_version_does_not_block_next_mark() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let stop = |point| {
        ensure!(point != Point::AfterMark, "after mark");
        Ok(())
    };
    let bad = serve(&fx, |_, _| None);
    let (code, doc) = HOOK
        .scope(Box::new(stop), command(&fx, 0, &["--keep-last", "2"]))
        .await?;
    assert_eq!(code, 1, "{doc}");
    let dest = remote(&fx)?;
    let db = rusqlite::Connection::open(fx.catalog()?.db_path())?;
    let (key, _) = transitions::retiring_pack(&db, &dest)?;
    let name = open_store(&dest, &fx.namespace, None)?.object_name(&key);
    *shared()
        .0
        .state()
        .objects
        .get_mut(&name)
        .context("retiring pack")?
        .last_mut()
        .context("bytes")? ^= 1;
    for delta in [1, 2] {
        let (_, report) = command(&fx, delta, &["--keep-last", "1"]).await?;
        assert!(report.to_string().contains(&name), "{report}");
        assert!(shared().0.state().objects.contains_key(&name));
    }
    assert_eq!(
        fx.catalog()?.status()?.completed,
        1,
        "versioned target blocked later rule"
    );
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn damaged_version_does_not_block_later_expiry() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let conn = rusqlite::Connection::open(db.db_path())?;
    let (hash, len) = conn.query_one(
        "SELECT hash,len FROM Packs ORDER BY pack_id DESC LIMIT 1",
        [],
        |r| {
            Ok((
                crate::storage::PackHash::from_bytes(r.get(0)?),
                r.get::<_, i64>(1)?,
            ))
        },
    )?;
    let len = u64::try_from(len)?;
    let name =
        open_store(&remote(&fx)?, &fx.namespace, None)?.object_name(&ObjectKey::Pack(hash, len));
    *shared()
        .0
        .state()
        .objects
        .get_mut(&name)
        .context("pack")?
        .last_mut()
        .context("bytes")? ^= 1;
    fs::remove_file(crate::engine::testing::pack_path(&fx.disk, hash)?)?;
    for dest in db.destinations()? {
        db.record_pack_lost(hash, dest.id)?;
    }
    Box::pin(crate::engine::verify::verify(
        &fx.config,
        "t",
        Some(CatalogLock::try_acquire(&fx.config, "t")?),
    ))
    .await?;
    fx.run().await?;
    let bad = serve(&fx, |_, _| None);
    let (_, first) = command(&fx, 1, &["--keep-last", "2"]).await?;
    let (_, second) = command(&fx, 2, &["--keep-last", "1"]).await?;
    assert_eq!(
        db.status()?.completed,
        1,
        "later expiration blocked: {first} {second}"
    );
    assert!(first.to_string().contains(&hash.to_string()), "{first}");
    assert!(shared().0.state().objects.contains_key(&name));
    assert_eq!(
        conn.query_one(
            "SELECT orphaned FROM Packs WHERE hash=?",
            [hash.as_bytes().as_slice()],
            |r| r.get::<_, i64>(0)
        )?,
        1
    );
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

pub(super) async fn command(fx: &Fixture, delta: u64, args: &[&str]) -> Result<(u8, Value)> {
    let admin = fx.config.join(format!("admin-{}.yml", fx.prefix));
    if !admin.try_exists()? {
        fx.admin()?;
    }
    invoke(fx, delta, args, Some(admin)).await
}

async fn invoke(
    fx: &Fixture,
    delta: u64,
    args: &[&str],
    admin: Option<PathBuf>,
) -> Result<(u8, Value)> {
    invoke_at(fx, clock(delta), args, admin).await
}

async fn invoke_at(
    fx: &Fixture,
    now: Clock,
    args: &[&str],
    admin: Option<PathBuf>,
) -> Result<(u8, Value)> {
    let matches = commands::new(fx.config.clone()).try_get_matches_from(
        ["backup", "prune", "t", "--json"]
            .into_iter()
            .map(OsString::from)
            .chain((!args.contains(&"--abandon-delete")).then(|| OsString::from("--yes")))
            .chain(
                admin
                    .into_iter()
                    .flat_map(|path| [OsString::from("--s3-admin-config"), path.into_os_string()]),
            )
            .chain(args.iter().map(OsString::from)),
    )?;
    let mut output = Vec::new();
    let globals = GlobalArgs::new(&fx.config, true);
    let result = crate::engine::prune::live::CLOCK
        .scope(
            now,
            actions::prune::live_to(dispatch::handler(&matches)?, &globals, &mut output),
        )
        .await;
    let status = result.as_ref().err().map_or(0, exit::status);
    let doc: Value = serde_json::from_slice(&output)?;
    ensure!(
        doc.get("schema") == Some(&json!(2)) && doc.get("ok") == Some(&json!(status == 0)),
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

/// Copies found again are published before the canaries. At a versioned bucket
/// that sends no delete without a version ID either, whoever signs it: no
/// sweep of temporary storage, and the probe stays there.
#[tokio::test]
async fn copies_found_again_are_published_without_a_key_only_delete() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let prefix = fx.prefix.clone();
    let leftover = format!("{prefix}.tmp/{}/left-by-another", fx.namespace);
    shared()
        .0
        .state()
        .objects
        .insert(leftover.clone(), b"old".to_vec());
    let bad = serve(&fx, |_, _| None);
    let unnamed = Arc::new(AtomicUsize::new(0));
    let probes = Arc::new(AtomicUsize::new(0));
    let (deletes, puts) = (unnamed.clone(), probes.clone());
    shared().0.add_hook(move |r, _| {
        let q = &r.query;
        let one = r.method == "DELETE"
            && r.key.starts_with(&prefix)
            && !q.contains_key("uploadId")
            && !q.contains_key("versionId");
        let many =
            q.contains_key("delete") && String::from_utf8_lossy(&r.body).contains(prefix.as_str());
        deletes.fetch_add(usize::from(one || many), Ordering::Relaxed);
        let probe = r.method == "PUT" && r.key.starts_with(&prefix) && r.key.contains("/probe-");
        puts.fetch_add(usize::from(probe), Ordering::Relaxed);
        None
    });
    rusqlite::Connection::open(fx.catalog()?.db_path())?.execute(
        "INSERT INTO LostChunks (chunk_id, accepted_at, shown_version)
         SELECT chunk_id, 1,1 FROM PackEntries JOIN Encodings USING (enc_id) LIMIT 1",
        [],
    )?;
    let (status, doc) = command(&fx, 1, &["--keep-last", "1"]).await?;
    assert_eq!(status, 0, "{doc}");
    assert!(!fx.catalog()?.any_prune_loss()?, "nothing was found again");
    assert!(probes.load(Ordering::Relaxed) > 0);
    assert_eq!(unnamed.load(Ordering::Relaxed), 0, "{doc}");
    assert_eq!(bad.load(Ordering::Relaxed), 0, "{doc}");
    assert!(shared().0.state().objects.contains_key(&leftover));
    Ok(())
}

/// A bucket refused at the start of a prune is left out of what the prune
/// publishes too: whether it keeps versions was not looked at, and nothing is
/// written or deleted there. The disk is published.
#[tokio::test]
async fn a_refused_bucket_is_left_out_of_the_publication() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let prefix = fx.prefix.clone();
    let older = shared()
        .0
        .state()
        .objects
        .keys()
        .filter(|key| key.starts_with(&prefix) && key.contains("/heads/"))
        .min()
        .context("older head")?
        .clone();
    let bad = serve(&fx, move |r, _| {
        (r.method == "GET" && r.key == older).then(|| Reply::error(403, "AccessDenied").into())
    });
    let unnamed = Arc::new(AtomicUsize::new(0));
    let writes = Arc::new(AtomicUsize::new(0));
    let (deletes, puts) = (unnamed.clone(), writes.clone());
    shared().0.add_hook(move |r, _| {
        let q = &r.query;
        let one = r.method == "DELETE"
            && r.key.starts_with(&prefix)
            && !q.contains_key("uploadId")
            && !q.contains_key("versionId");
        let many =
            q.contains_key("delete") && String::from_utf8_lossy(&r.body).contains(prefix.as_str());
        deletes.fetch_add(usize::from(one || many), Ordering::Relaxed);
        let put = r.method == "PUT" && r.key.starts_with(&prefix);
        puts.fetch_add(usize::from(put), Ordering::Relaxed);
        None
    });
    rusqlite::Connection::open(fx.catalog()?.db_path())?.execute(
        "INSERT INTO LostChunks (chunk_id, accepted_at, shown_version)
         SELECT chunk_id, 1,1 FROM PackEntries JOIN Encodings USING (enc_id) LIMIT 1",
        [],
    )?;
    let there = objects(&shared().0, &fx.prefix);
    let floor = |index: usize| -> Result<_> {
        let at = fx.catalog()?.destinations()?.into_iter().nth(index);
        Ok(at.context("destination")?.heads.floor)
    };
    let (disk, bucket) = (floor(0)?, floor(1)?);
    let (status, doc) = command(&fx, 1, &["--keep-last", "1"]).await?;
    assert_eq!(status, 1, "{doc}");
    assert!(!fx.catalog()?.any_prune_loss()?, "nothing was found again");
    assert_eq!(unnamed.load(Ordering::Relaxed), 0, "{doc}");
    assert_eq!(writes.load(Ordering::Relaxed), 0, "{doc}");
    assert_eq!(bad.load(Ordering::Relaxed), 0, "{doc}");
    assert!(objects(&shared().0, &fx.prefix) == there, "{doc}");
    assert!(floor(0)? > disk, "the disk was not published: {doc}");
    assert_eq!(floor(1)?, bucket);
    assert!(
        site(&doc)["reasons"].to_string().contains("Cannot read"),
        "{doc}"
    );
    Ok(())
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
    // Another attempt there had no answer: cancelling this one tells it.
    let unanswered = ObjectKey::CatalogPiece(BlobDigest::of(b"no answer"));
    db.record_version_delete(dest.id, ident, &unanswered, 0, ID)?;
    let row = db
        .delete_intents_page(ident, "pending", true, 0, 1000)?
        .into_iter()
        .find(|row| row.key == unanswered)
        .context("second attempt")?;
    db.start_delete_page(std::slice::from_ref(&row))?;
    db.park_delete(&row, DeleteWait::Uncertain, "no answer")?;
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
    // Cancellation has a deterministic summary. Pin the entire schema 2
    // document, including fields that are empty for this command.
    let destination = json!({
        "id": dest.id, "label": fx.target,
        "heads": 0, "witnesses": 0, "foreign_heads": 0, "locked_heads": 0,
        "catalog": 0, "pinned": 0, "young": 0,
        "packs": 0, "settled": 0, "given_up": 0, "cancelled": 1, "bytes": 0,
        "kept_packs": 0, "preserved_packs": 0, "deferred_packs": 0,
        "locked": null, "locked_count": 0,
        "timed": 0, "held": 0, "confirmations": 0, "uncertain": 1, "blockers": 0,
        "waiting_for_heads": false, "canary": null, "earliest_retry": null,
        "delete_samples": [], "reasons": []
    });
    assert_eq!(
        cancelled,
        json!({
            "schema": 2, "ok": true, "error": null,
            "summary": {
                "versions": 0, "retention_pending": null, "retention_warning": null,
                "selection_deferred": false,
                "orphans": {"without_survivors": 0, "unidentified": 0},
                "destinations": [destination]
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
async fn waiting_head_pins_both_disks_and_failed_proof_fails() -> Result<()> {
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
            && left.iter().filter(|(id, _)| *id == dest.id).count() == 2
            && site(&first)["preserved_packs"] == 2
            && first.pointer("/summary/destinations/0/packs") == Some(&json!(0))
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
async fn a_canary_wait_tells_an_unconfirmed_delete_it_did_not_recheck() -> Result<()> {
    use crate::storage::s3::mock::DEFAULT_RETENTION;
    let fx = Fixture::new()?;
    fx.history().await?;
    let bad = serve(&fx, |_, _| None);
    let signer = format!("admin-{}", fx.prefix);
    shared().0.add_hook(move |r, state| {
        if !signed_by(r, &signer) {
            return None;
        }
        if r.query.contains_key("object-lock") {
            return Some(Reply::new(200).body(DEFAULT_RETENTION).into());
        }
        r.key.ends_with(".canary").then(|| {
            let old = state.lock.replace(DEFAULT_RETENTION.into());
            let answer = qualified::tests::versioned(r, state).unwrap_or_else(|| state.answer(r));
            state.lock = old;
            answer.into()
        })
    });
    // An earlier command sent a delete to the disk and got no answer.
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let disk = db.destinations()?.into_iter().next().context("disk")?;
    let ident = disk.ident.context("marker")?;
    let unanswered = ObjectKey::CatalogPiece(BlobDigest::of(b"no answer"));
    let attempt = db.record_archival_deletes(disk.id, ident, &[unanswered], 0)?;
    db.start_delete_page(&db.delete_attempt_rows(ident, attempt)?)?;
    let (wait, first) = command(&fx, 0, &["--keep-last", "2"]).await?;
    assert!(wait == 0 && site(&first)["canary"].is_string(), "{first}");
    // The wait leaves it for later, and the count says that it is there.
    assert_eq!(
        first.pointer("/summary/destinations/0/uncertain"),
        Some(&json!(1)),
        "{first}"
    );
    assert_eq!(bad.load(Ordering::Relaxed), 0);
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
    let (waiting, text) = canary_text(&fx, 1, false).await?;
    let (quiet_wait, quiet) = canary_text(&fx, 2, true).await?;
    hold.store(1, Ordering::Relaxed);
    let (failed, blocked) = command(&fx, 60, &args).await?;
    let (blocked_code, notice) = canary_text(&fx, 60, false).await?;
    let (quiet_hold, silent) = canary_text(&fx, 60, true).await?;
    let versions = fx.catalog()?.status()?.completed;
    hold.store(0, Ordering::Relaxed);
    let (done, last) = command(&fx, 61, &args).await?;
    let (proved, completed) = canary_text(&fx, 62, false).await?;
    let path = escaped_path(&fx.staging());
    assert!(
        waiting == 0
            && text.contains(canary)
            && !text.contains(&path)
            && quiet_wait == 0
            && quiet.is_empty()
            && proved == 0
            && !completed.contains(&path),
        "{text}, {quiet}, {completed}"
    );
    assert!(
        blocked_code == 1
            && notice.contains(&path)
            && notice
                .contains("https://backup.sh/docs/guides/keep-versions/#keep-the-prune-journal")
            && quiet_hold == 1
            && silent.is_empty(),
        "{notice}, {silent}"
    );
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

async fn canary_text(fx: &Fixture, delta: u64, quiet: bool) -> Result<(u8, String)> {
    let admin = fx.config.join(format!("admin-{}.yml", fx.prefix));
    let matches = commands::new(fx.config.clone()).try_get_matches_from([
        OsString::from("backup"),
        "prune".into(),
        "t".into(),
        "--yes".into(),
        "--s3-admin-config".into(),
        admin.into_os_string(),
    ])?;
    let mut output = Vec::new();
    let result = crate::engine::prune::live::CLOCK
        .scope(
            clock(delta),
            actions::prune::live_to(
                dispatch::handler(&matches)?,
                &GlobalArgs::new(&fx.config, quiet),
                &mut output,
            ),
        )
        .await;
    let status = result.as_ref().err().map_or(0, exit::status);
    Ok((status, String::from_utf8(output)?))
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

/// An old head without a readable certificate proves nothing and stays. The listing of
/// versions names it too, and that alone is no head that came meanwhile.
#[tokio::test]
async fn a_damaged_old_head_at_a_versioned_bucket_does_not_hold_the_packs() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let name = fx.head_name(1)?;
    let mut damaged = objects(&shared().0, &name).remove(&name).context("head")?;
    *damaged.get_mut(200).context("writer key of the head")? ^= 1;
    shared()
        .0
        .state()
        .objects
        .insert(name.clone(), damaged.clone());
    let bad = serve(&fx, |_, _| None);
    let (_, doc) = command(&fx, 0, &["--keep-last", "2"]).await?;
    assert_eq!(site(&doc)["packs"], 1, "{doc}");
    assert_eq!(objects(&shared().0, &name).remove(&name), Some(damaged));
    assert_eq!(bad.load(Ordering::Relaxed), 0);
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
