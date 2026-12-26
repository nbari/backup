use super::*;

#[tokio::test]
async fn an_echoed_id_without_a_complete_listing_never_settles() -> Result<()> {
    let fx = retired().await?;
    let name = piece(&fx, b"lost listing")?;
    let sends = Arc::new(AtomicUsize::new(0));
    let seen = sends.clone();
    let mut incomplete = false;
    let bad = serve(&fx, move |r, s| {
        if r.method == "DELETE" && r.key == name {
            seen.fetch_add(1, Ordering::Relaxed);
            s.objects.remove(&name);
            incomplete = true;
            return Some(Reply::new(204).header("x-amz-version-id", ID).into());
        }
        if incomplete && r.query.contains_key("versions") && r.query.get("prefix") == Some(&name) {
            incomplete = false;
            return Some(
                Reply::new(200)
                    .body(format!(
                        "<ListVersionsResult><Name>bucket</Name><Prefix>{name}</Prefix>\
                 <KeyMarker/><VersionIdMarker/><MaxKeys>1000</MaxKeys>\
                 <IsTruncated>true</IsTruncated></ListVersionsResult>"
                    ))
                    .into(),
            );
        }
        None
    });
    let (code, doc) = live::command(&fx, 0, &[]).await?;
    assert_eq!(code, 1, "{doc}");
    assert_eq!(
        live::site(&doc)["reasons"],
        serde_json::json!(["1 archival delete(s) will be rechecked"])
    );
    assert_eq!(live::site(&doc)["blockers"], 0);
    assert_eq!(
        live::site(&doc).get("uncertain"),
        Some(&serde_json::json!(1))
    );
    let rows = pending(&fx)?;
    let (code, retry) = live::command(&fx, 1, &[]).await?;
    assert_eq!(code, 0, "{retry}");
    assert_eq!(
        live::site(&retry).get("uncertain"),
        Some(&serde_json::json!(0))
    );
    assert!(
        matches!(rows.as_slice(), [r] if r.started && !r.confirmed && r.wait == Some(DeleteWait::Uncertain))
            && live::site(&retry).get("catalog") == Some(&serde_json::json!(1))
            && pending(&fx)?.is_empty()
            && sends.load(Ordering::Relaxed) == 1
            && bad.load(Ordering::Relaxed) == 0,
        "{rows:?}, {retry:?}"
    );
    Ok(())
}

#[tokio::test]
async fn explicit_false_never_settles_a_version_still_listed() -> Result<()> {
    let fx = retired().await?;
    let name = piece(&fx, b"still listed")?;
    let bad = serve(&fx, move |r, _| {
        (r.method == "DELETE" && r.key == name).then(|| {
            Reply::new(204)
                .header("x-amz-version-id", ID)
                .header("x-amz-delete-marker", "false")
                .into()
        })
    });
    let (code, doc) = live::command(&fx, 0, &[]).await?;
    let rows = pending(&fx)?;
    assert!(
        matches!(rows.as_slice(), [r] if r.started && !r.confirmed
            && r.wait == Some(DeleteWait::Uncertain)
            && r.reason.as_deref() == Some("version or replacement remains"))
            && code == 1
            && bad.load(Ordering::Relaxed) == 0,
        "{rows:?}, {doc}"
    );
    Ok(())
}

#[tokio::test]
async fn explicit_false_settles_archive_deletes_in_one_prune() -> Result<()> {
    let fx = retired().await?;
    let bad = serve(&fx, |r, state| {
        (r.method == "DELETE").then(|| {
            state
                .answer(r)
                .header("x-amz-version-id", ID)
                .header("x-amz-delete-marker", "false")
                .into()
        })
    });
    let (code, doc) = live::command(&fx, 0, &[]).await?;
    assert_eq!(
        (
            code,
            live::site(&doc)["packs"].as_u64(),
            pending(&fx)?.len(),
            bad.load(Ordering::Relaxed)
        ),
        (0, Some(2), 0, 0),
        "{doc}"
    );
    Ok(())
}

#[tokio::test]
async fn junk_acknowledgements_need_fresh_absence_even_when_the_delete_landed() -> Result<()> {
    let fx = retired().await?;
    let valid = Reply::new(204).header("x-amz-version-id", ID);
    let mut replies = BTreeMap::new();
    for (n, reply) in [
        Reply::new(204),
        Reply::new(204).header("x-amz-version-id", "another"),
        valid.clone().header("x-amz-version-id", ID),
        valid.clone().header("x-amz-delete-marker", "true"),
        valid.clone().header("x-amz-delete-marker", "False"),
        valid.clone().header("x-amz-delete-marker", "FALSE"),
        valid.clone().header("x-amz-delete-marker", ""),
        valid.clone().header("x-amz-delete-marker", "junk"),
        valid
            .header("x-amz-delete-marker", "false")
            .header("x-amz-delete-marker", "false"),
        Reply::new(200).header("x-amz-version-id", ID),
        Reply::new(404).header("x-amz-version-id", ID),
        Reply::error(403, "AccessDenied"),
    ]
    .into_iter()
    .enumerate()
    {
        replies.insert(piece(&fx, format!("junk-{n}").as_bytes())?, reply);
    }
    let denied = replies
        .iter()
        .find(|(_, v)| v.status == 403)
        .context("denial")?
        .0
        .clone();
    let count = replies.len();
    let sends = Arc::new(AtomicUsize::new(0));
    let seen = sends.clone();
    let bad = serve(&fx, move |r, s| {
        if r.method != "DELETE" {
            return None;
        }
        let answer = replies.get(&r.key)?;
        seen.fetch_add(1, Ordering::Relaxed);
        if answer.status != 403 {
            s.objects.remove(&r.key);
        }
        Some(answer.clone().into())
    });
    let first = clean(&fx, 0).await?;
    assert_eq!(first.uncertain, u64::try_from(count)?);
    let before = pending(&fx)?;
    let store = open_store(&remote(&fx)?, &fx.namespace, None)?;
    let absent = before
        .iter()
        .find(|r| store.object_name(&r.key) != denied)
        .context("missing uncertain row")?;
    pass(&fx, |_| {}, ActionAt::Abandon(absent.attempt), clock(1)).await?;
    let settled = fx
        .catalog()?
        .delete_intents_page(absent.ident, "settled", true, 0, 1000)?;
    let second = clean(&fx, 2).await?;
    let after = pending(&fx)?;
    let refused = after.first().context("missing denial")?;
    pass(&fx, |_| {}, ActionAt::Abandon(refused.attempt), clock(3)).await?;
    assert!(
        before.len() == count
            && before.iter().all(|row| row.started
                && !row.confirmed
                && row.wait == Some(DeleteWait::Uncertain))
            && !first.reasons.is_empty()
            && settled
                .iter()
                .any(|row| row.receipt == absent.receipt && row.confirmed)
            && second.catalog == u64::try_from(count - 2)?
            && after.len() == 1
            && store.object_name(&refused.key) == denied
            && pending(&fx)?.is_empty()
            && shared().0.state().objects.contains_key(&denied)
            && sends.load(Ordering::Relaxed) == count + 1
            && bad.load(Ordering::Relaxed) == 0,
        "{first:?}, {second:?}"
    );
    Ok(())
}

#[tokio::test]
async fn changed_id_before_send_and_replacement_during_delete_never_become_targets() -> Result<()> {
    let fx = retired().await?;
    let early = piece(&fx, b"before")?;
    let late = piece(&fx, b"after")?;
    let (a, b) = (early.clone(), late.clone());
    let mut changed = BTreeSet::new();
    let sends = Arc::new(Mutex::new(Vec::new()));
    let seen = sends.clone();
    let bad = serve(&fx, move |r, s| {
        if r.key == a && r.query.contains_key("legal-hold") {
            changed.insert(a.clone());
        }
        if r.method == "DELETE" && (r.key == a || r.key == b) {
            seen.lock().ok()?.push(r.key.clone());
            changed.insert(r.key.clone());
            s.objects.insert(r.key.clone(), b"replacement".to_vec());
            return Some(Reply::new(204).header("x-amz-version-id", ID).into());
        }
        if r.query.contains_key("versions")
            && let Some(name) = r.query.get("prefix")
            && changed.contains(name)
        {
            return Some(page(name, &current(s, name).replace("original", "next")));
        }
        if r.method == "HEAD" && changed.contains(&r.key) {
            return Some(s.answer(r).header("x-amz-version-id", "next").into());
        }
        None
    });
    clean(&fx, 0).await?;
    let first = pending(&fx)?;
    let sent = first
        .iter()
        .find(|row| row.started)
        .context("missing sent row")?;
    let refused = pass(&fx, |_| {}, ActionAt::Abandon(sent.attempt), clock(1)).await;
    clean(&fx, 2).await?;
    let rows = pending(&fx)?;
    let log = sends.lock().map_err(|_| anyhow::anyhow!("traffic"))?;
    let state = objects(&shared().0, &fx.prefix);
    assert!(
        refused.is_err()
            && rows.len() == 2
            && rows.iter().all(|row| row.mode.version() == Some(ID)
                && row.wait == Some(DeleteWait::Proof)
                && first.iter().any(|r| r.receipt == row.receipt))
            && log.as_slice() == std::slice::from_ref(&late)
            && state.get(&early).map(Vec::as_slice) == Some(b"before")
            && state.get(&late).map(Vec::as_slice) == Some(b"replacement")
            && bad.load(Ordering::Relaxed) == 0,
        "{rows:?}"
    );
    Ok(())
}

#[tokio::test]
async fn exact_history_checks_suffixes_and_never_clears_an_older_version_or_marker() -> Result<()> {
    let mock = Mock::start().await;
    let (_root, _, sites) = versioned_sites(&[&mock])?;
    let store = sites
        .entries
        .iter()
        .find_map(|(_, _, s, _)| match s {
            Store::S3(s) => Some(s),
            Store::Local(_) => None,
        })
        .context("S3")?;
    let key = ObjectKey::CatalogPiece(BlobDigest::of(b"piece"));
    let name = store.name(&key);
    mock.state().objects.insert(name.clone(), b"piece".to_vec());
    let one = data(&name, b"piece", true);
    let neighbour = data(&format!("{name}1"), b"other", true);
    let older = data(&name, b"original", false).replace("original", "older");
    let deleted = marker(&name, "hidden", false);
    for (rows, valid) in [
        (format!("{one}{neighbour}"), true),
        (format!("{one}{older}"), false),
        (format!("{one}{deleted}"), false),
        (one.replace("original", "null"), false),
        (format!("{one}{neighbour}{neighbour}"), false),
        (format!("{one}{}", neighbour.replace(OLD, "bad")), false),
    ] {
        mock.hook(move |r, s| {
            if r.query.contains_key("versions") {
                return Some(page(r.query.get("prefix")?, &rows));
            }
            if r.method == "HEAD" {
                return Some(s.answer(r).header("x-amz-version-id", "original").into());
            }
            aged(r, s)
        });
        let result = store.archive_version(&key).await;
        assert_eq!(matches!(result, Ok(Some(_))), valid, "{result:?}");
    }
    Ok(())
}
