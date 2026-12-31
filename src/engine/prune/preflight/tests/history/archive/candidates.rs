use super::*;

#[tokio::test]
async fn refused_mfa_and_hidden_head_fail_json_even_without_work() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    fx.prune(None, 2).await?.0?;
    let admin = format!("admin-{}", fx.prefix);
    let bad = serve(&fx, |_, _| None);
    let mfa = Arc::new(AtomicUsize::new(1));
    let required = mfa.clone();
    let physical = fx.head_name(1)?;
    let hidden_name = physical.clone();
    shared().0.add_hook(move |r, _| {
        if !signed_by(r, &admin) {
            return None;
        }
        if r.query.contains_key("versioning") {
            let value = if required.load(Ordering::Relaxed) == 1 {
                "Enabled"
            } else {
                "Disabled"
            };
            let body = format!(
                "<VersioningConfiguration><Status>Enabled</Status>\
                <MfaDelete>{value}</MfaDelete></VersioningConfiguration>"
            );
            return Some(Reply::new(200).body(body).into());
        }
        if r.query.contains_key("versions") {
            let prefix = r.query.get("prefix")?;
            return Some(page(prefix, &marker(&hidden_name, "hidden", true)));
        }
        None
    });
    let traffic = Traffic::watch(&fx);
    let (first, refusal) = live::command(&fx, 0, &[]).await?;
    mfa.store(0, Ordering::Relaxed);
    let (second, hidden) = live::command(&fx, 1, &[]).await?;
    assert!(
        first == 1
            && refusal
                .get("error")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| s.contains("MFA Delete enabled"))
            && second == 1
            && hidden
                .get("error")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| s.contains(&physical))
            && !fx.staging().exists()
            && traffic.writes.load(Ordering::Relaxed) == 0
            && bad.load(Ordering::Relaxed) == 0,
        "{refusal}, {hidden}"
    );
    Ok(())
}

#[tokio::test]
async fn markers_and_extra_versions_require_manual_removal_but_read_errors_do_not() -> Result<()> {
    let fx = two_retirements().await?;
    let dest = remote(&fx)?;
    let store = open_store(&dest, &fx.namespace, None)?;
    let names = retiring(&fx)?
        .into_iter()
        .filter(|(id, _)| *id == dest.id)
        .map(|(_, hash)| {
            let bytes: [u8; 32] = hex::decode(hash)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("hash"))?;
            Ok(store.object_name(&ObjectKey::Pack(
                crate::storage::PackHash::from_bytes(bytes),
                0,
            )))
        })
        .collect::<Result<Vec<_>>>()?;
    let [hidden, extra] = names.as_slice() else {
        anyhow::bail!("two retiring packs")
    };
    let stale = hidden.clone();
    let second = extra.clone();
    let lost = shared()
        .0
        .state()
        .objects
        .remove(hidden)
        .context("hidden pack")?;
    let transient = piece(&fx, b"unreadable today")?;
    let unread = transient.clone();
    let phase = Arc::new(AtomicUsize::new(0));
    let cleaned = phase.clone();
    let bad = serve(&fx, move |r, s| {
        if !r.query.contains_key("versions") || cleaned.load(Ordering::Relaxed) != 0 {
            return None;
        }
        let name = r.query.get("prefix")?;
        if name == &stale {
            return Some(page(
                name,
                &(marker(name, "hidden", true) + &data(name, &lost, false)),
            ));
        }
        if name == &second {
            return Some(page(
                name,
                &(current(s, name) + &data(name, b"earlier", false).replace("original", "older")),
            ));
        }
        (name == &unread).then(|| Reply::error(403, "AccessDenied").into())
    });
    let (failed, doc) = live::command(&fx, 0, &[]).await?;
    let left = retiring(&fx)?;
    let report = crate::engine::status::status(&fx.config, "t", i64::try_from(NOW)?, None, None)?;
    let mut text = Vec::new();
    report.write_text(&mut text)?;
    let reasons = live::site(&doc)["reasons"].as_array().context("reasons")?;
    let manual = |name: &String| {
        reasons
            .iter()
            .filter_map(|v| v.as_str())
            .any(|s| s.contains(name) && s.contains("removed by hand") && s.contains("next prune"))
    };
    phase.store(1, Ordering::Relaxed);
    shared()
        .0
        .state()
        .objects
        .remove(extra)
        .context("extra version still present")?;
    let (ok, retry) = live::command(&fx, 1, &[]).await?;
    assert!(
        failed == 1
            && left.len() == 2
            && manual(hidden)
            && manual(extra)
            && String::from_utf8(text)?.contains("holds back new retention")
            && reasons
                .iter()
                .filter_map(|v| v.as_str())
                .any(|s| s.contains(&transient) && !s.contains("manual"))
            && ok == 0
            && live::site(&retry)["settled"] == 2
            && live::site(&retry)["bytes"] == 0
            && retiring(&fx)?.is_empty()
            && bad.load(Ordering::Relaxed) == 0,
        "{doc}, {retry}, {left:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_changed_retirement_cannot_settle_on_an_old_absence_proof() -> Result<()> {
    refuse_changed_retirement(
        "UPDATE PackCopies SET retired_gen=retired_gen+1
         WHERE dest_id=? AND state='retiring'",
    )
    .await
}

#[tokio::test]
async fn a_write_intent_prevents_absence_settlement() -> Result<()> {
    refuse_changed_retirement(
        "INSERT INTO WriteIntents (pack_id, dest_id, state, attempt)
         SELECT pack_id, dest_id, 'intended', 1 FROM PackCopies
         WHERE dest_id=? AND state='retiring'",
    )
    .await
}

// Change the catalog after write reconciliation and the retirement
// snapshot, as the final absence check returns.
async fn refuse_changed_retirement(change: &'static str) -> Result<()> {
    let fx = retired().await?;
    let dest = remote(&fx)?;
    let path = fx.config.join("t.db");
    let (key, _) = transitions::retiring_pack(&rusqlite::Connection::open(&path)?, &dest)?;
    let name = open_store(&dest, &fx.namespace, None)?.object_name(&key);
    shared().0.state().objects.remove(&name).context("pack")?;
    let id = dest.id;
    let bad = serve(&fx, move |r, _| {
        if r.method == "HEAD" && r.key == name {
            let changed = rusqlite::Connection::open(&path).and_then(|db| db.execute(change, [id]));
            if !matches!(changed, Ok(2)) {
                return Some(Reply::error(400, "InvalidRequest").into());
            }
        }
        None
    });
    let (code, doc) = live::command(&fx, 0, &[]).await?;
    assert!(
        code == 1
            && live::site(&doc)["settled"] == 0
            && live::site(&doc)["reasons"]
                .to_string()
                .contains("changed before absence settlement")
            && retiring(&fx)?.len() == 2
            && bad.load(Ordering::Relaxed) == 0,
        "{doc}"
    );
    Ok(())
}

// Two obsolete packs at each destination, with no shared chunks.
async fn two_retirements() -> Result<Fixture> {
    let fx = Fixture::new()?;
    fx.run().await?;
    for bytes in [b"second".as_slice(), b"third"] {
        fs::write(&fx.file, bytes)?;
        fx.run().await?;
    }
    stopped(&fx, true).await?;
    Ok(fx)
}

#[tokio::test]
async fn null_piece_defers_only_its_name_and_allows_pack_cleanup_everywhere() -> Result<()> {
    let fx = two_retirements().await?;
    let mut pieces = [piece(&fx, b"one")?, piece(&fx, b"two")?];
    pieces.sort_unstable();
    let [null_version, ordinary] = pieces;
    let first = null_version.clone();
    let bad = serve(&fx, move |r, state| {
        (r.query.contains_key("versions") && r.query.get("prefix") == Some(&first))
            .then(|| page(&first, &current(state, &first).replace("original", "null")))
    });

    let summary = pass(&fx, |_| {}, ActionAt::Clean, clock(0)).await?;
    let site = summary
        .destinations
        .iter()
        .find(|d| d.label == fx.target)
        .context("S3")?;
    let state = objects(&shared().0, &fx.prefix);
    assert!(
        state.contains_key(&null_version)
            && !state.contains_key(&ordinary)
            && site
                .reasons
                .iter()
                .any(|s| s.contains(&null_version) && s.contains("null"))
            && summary.destinations.iter().all(|d| d.packs == 2)
            && retiring(&fx)?.is_empty()
            && pending(&fx)?.is_empty()
            && bad.load(Ordering::Relaxed) == 0,
        "{summary:?}"
    );
    Ok(())
}

#[tokio::test]
async fn landed_key_only_delete_after_abandon_settles_without_charging_bytes() -> Result<()> {
    let fx = two_retirements().await?;
    let dest = remote(&fx)?;
    let ident = dest.ident.context("marker")?;
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let (key, barrier) =
        transitions::retiring_pack(&rusqlite::Connection::open(db.db_path())?, &dest)?;
    let name = open_store(&dest, &fx.namespace, None)?.object_name(&key);
    let attempt = db.record_archival_deletes(dest.id, ident, &[key], barrier)?;
    db.start_delete_page(&db.delete_attempt_rows(ident, attempt)?)?;
    shared().0.state().objects.remove(&name).context("pack")?;
    let absent = name.clone();
    let bad = serve(&fx, move |r, _| {
        (r.method == "DELETE" && r.key == absent).then(|| Reply::error(403, "AccessDenied").into())
    });
    // Interrupt the mode change before either pack is processed.
    let stop = HOOK
        .scope(
            Box::new(|p| {
                ensure!(p != Point::BeforeSweep, "before sweep");
                Ok(())
            }),
            clean(&fx, 0),
        )
        .await;
    ensure!(stop.is_err_and(|e| e.to_string() == "before sweep"));
    pass(&fx, |_| {}, ActionAt::Abandon(attempt), clock(1)).await?;

    let remaining: u64 = rusqlite::Connection::open(db.db_path())?.query_row(
        "SELECT p.len FROM Packs p JOIN PackCopies c USING(pack_id)
        WHERE c.dest_id = ? AND c.state='retiring' ORDER BY p.hash DESC LIMIT 1",
        [dest.id],
        |r| Ok(u64::from(r.get::<_, u32>(0)?)),
    )?;
    let admin = fx.config.join(format!("admin-{}.yml", fx.prefix));
    let (result, summary) = fx.prune(Some(&admin), 0).await?;
    result?;
    let report = summary
        .destinations
        .iter()
        .find(|d| d.id == dest.id)
        .context("remote")?;
    let retry = clean(&fx, 3).await?;
    let left = retiring(&fx)?;
    assert!(
        report.packs == 1
            && retry.packs == 0
            && report.bytes == remaining
            && report.settled == 1
            && retry.settled == 0
            && [report, &retry]
                .iter()
                .all(|d| d.deferred_packs == 0 && d.reasons.is_empty())
            && left.is_empty()
            && pending(&fx)?.is_empty()
            && bad.load(Ordering::Relaxed) == 0,
        "{report:?}, {retry:?}, {left:?}"
    );
    Ok(())
}
