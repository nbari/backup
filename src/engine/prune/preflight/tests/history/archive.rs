use super::*;
use crate::db::sqlite::{DeleteIntent, DeleteMode, DeleteWait};
use crate::engine::prune::live::DestinationSummary;
use std::time::UNIX_EPOCH;

mod abandon;
mod candidates;
mod live;
mod stops;
mod transitions;
mod wire;

const ID: &str = "data+/=1";
const NOW: u64 = 1_800_000_000;
const UNSET: &str = include_str!("../../qualified/tests/aws-unset-lock.xml");

fn clock(delta: u64) -> Clock {
    Arc::new(move || UNIX_EPOCH + Duration::from_secs(NOW + delta))
}

async fn clean(fx: &Fixture, delta: u64) -> Result<DestinationSummary> {
    let summary = pass(fx, |_| {}, ActionAt::Clean, clock(delta)).await?;
    summary
        .destinations
        .into_iter()
        .find(|d| d.label == fx.target)
        .context("no report")
}

fn remote(fx: &Fixture) -> Result<Destination> {
    fx.catalog()?
        .destinations()?
        .into_iter()
        .find(|d| d.target == fx.target)
        .context("no remote")
}

fn pending(fx: &Fixture) -> Result<Vec<DeleteIntent>> {
    fx.catalog()?.delete_intents_page(
        remote(fx)?.ident.context("marker")?,
        "pending",
        true,
        0,
        1000,
    )
}

fn piece(fx: &Fixture, bytes: &[u8]) -> Result<String> {
    let store = open_store(&remote(fx)?, &fx.namespace, None)?;
    let name = store.object_name(&ObjectKey::CatalogPiece(BlobDigest::of(bytes)));
    shared()
        .0
        .state()
        .objects
        .insert(name.clone(), bytes.to_vec());
    Ok(name)
}

// One unique signer per fixture, including for bucket-wide reads. Reject
// every unqualified delete and every lock read without the selected ID.
fn serve(
    fx: &Fixture,
    change: impl FnMut(&Request, &mut State) -> Option<Answer> + Send + 'static,
) -> Arc<AtomicUsize> {
    serve_signed(format!("admin-{}", fx.prefix), change)
}

fn serve_signed(
    signer: String,
    mut change: impl FnMut(&Request, &mut State) -> Option<Answer> + Send + 'static,
) -> Arc<AtomicUsize> {
    let bad = Arc::new(AtomicUsize::new(0));
    let violations = bad.clone();
    shared().0.add_hook(move |r, state| {
        if !signed_by(r, &signer) {
            return None;
        }
        let q = &r.query;
        let locks = q.contains_key("retention") || q.contains_key("legal-hold");
        let canary =
            r.key.ends_with(".canary") || q.get("prefix").is_some_and(|p| p.ends_with(".canary"));
        let qualified = r.method == "DELETE" && !q.contains_key("uploadId")
            || locks
            || q.contains_key("versionId");
        if r.headers.contains_key("x-amz-bypass-governance-retention")
            || q.contains_key("delete")
            || (qualified && q.get("versionId").map(String::as_str) != Some(ID))
        {
            violations.fetch_add(1, Ordering::Relaxed);
            return Some(Reply::error(403, "AccessDenied").into());
        }
        if q.contains_key("object-lock") {
            let body = "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>\
                </ObjectLockConfiguration>";
            return Some(Reply::new(200).body(body).into());
        }
        if canary && locks {
            return Some(Reply::new(404).body(UNSET).into());
        }
        if canary || q.contains_key("versioning") {
            return qualified::tests::versioned(r, state).map(Answer::from);
        }
        if let Some(answer) = change(r, state) {
            return Some(answer);
        }
        if q.contains_key("versions") {
            let prefix = q.get("prefix")?;
            return Some(page(
                prefix,
                &current(state, prefix).replace("original", ID),
            ));
        }
        if locks {
            return Some(Reply::new(404).body(UNSET).into());
        }
        if r.method == "DELETE"
            || ((r.method == "HEAD" || q.contains_key("versionId"))
                && state.objects.contains_key(&r.key))
        {
            return Some(state.answer(r).header("x-amz-version-id", ID).into());
        }
        aged(r, state)
    });
    bad
}

#[tokio::test]
async fn recovered_locked_head_stops_sibling_deletes() -> Result<()> {
    let mut counts = Vec::new();
    for (hold, date, resume) in [
        (true, false, false),
        (false, true, false),
        (true, true, false),
        (true, false, true),
    ] {
        let fx = r2::sweep::recovered_from_the_disk("mock").await?;
        let sends = Arc::new(AtomicUsize::new(0));
        let log = sends.clone();
        let active = Arc::new(AtomicUsize::new(usize::from(!resume)));
        let enabled = active.clone();
        let asked = Arc::new(AtomicUsize::new(0));
        let checks = asked.clone();
        let bad = serve(&fx, move |r, _| {
            if r.method == "DELETE" && r.query.contains_key("versionId") {
                log.fetch_add(1, Ordering::Relaxed);
            }
            if enabled.load(Ordering::Relaxed) != 0 && r.key.ends_with("/00000000000000000003") {
                if r.query.contains_key("legal-hold") {
                    checks.fetch_or(1, Ordering::Relaxed);
                }
                if r.query.contains_key("retention") {
                    checks.fetch_or(2, Ordering::Relaxed);
                }
                if hold && r.query.contains_key("legal-hold") {
                    return Some(
                        Reply::new(200)
                            .body("<LegalHold><Status>ON</Status></LegalHold>")
                            .into(),
                    );
                }
                if date && r.query.contains_key("retention") {
                    return Some(dated(100).into());
                }
            }
            None
        });
        if resume {
            // Resume a receipt from before the missing closure was checked.
            // A new prune without words now stops before creating one.
            let dest = remote(&fx)?;
            let prefix = format!("{}/{}/heads/", fx.prefix, fx.namespace);
            let name = objects(&shared().0, &prefix)
                .into_keys()
                .next()
                .context("head")?;
            let path = name
                .strip_prefix(&format!("{}/{}/", fx.prefix, fx.namespace))
                .context("path")?;
            let key =
                ObjectKey::Format1Head(crate::format1::object_name::HeadName::parse(path)?.into());
            SqliteCatalog::open(fx.catalog()?.db_path())?.record_version_delete(
                dest.id,
                dest.ident.context("marker")?,
                &key,
                4,
                ID,
            )?;
            assert_eq!(pending(&fx)?.len(), 1);
            active.store(1, Ordering::Relaxed);
        }
        clean(&fx, 1).await?;
        assert_eq!(bad.load(Ordering::Relaxed), 0);
        counts.push(sends.load(Ordering::Relaxed));
        asked.store(0, Ordering::Relaxed);
        let admin = fx.config.join(format!("admin-{}.yml", fx.prefix));
        let (result, summary, words) = crate::engine::prune::live::CLOCK
            .scope(clock(2), r2::sweep::prune_with_words(&fx, Some(&admin), 0))
            .await?;
        assert!(words);
        assert_eq!(result.is_err(), hold, "{summary:?}");
        assert_eq!(asked.load(Ordering::Relaxed), 3);
        assert!(
            objects(
                &shared().0,
                &format!("{}/{}/heads/", fx.prefix, fx.namespace)
            )
            .keys()
            .any(|name| name.ends_with("/00000000000000000003"))
        );
        assert_eq!(bad.load(Ordering::Relaxed), 0);
    }
    assert_eq!(counts, [0; 4], "hold, date, both, resumed");
    Ok(())
}

async fn retired() -> Result<Fixture> {
    let fx = Fixture::new()?;
    fx.history().await?;
    stopped(&fx, true).await?;
    Ok(fx)
}

/// Old heads whose manifests are not on record here, after a founder took the
/// catalog back from the disk: prove the missing closure before deleting by ID.
#[tokio::test]
async fn old_heads_from_before_a_recovery_go_at_a_versioned_bucket() -> Result<()> {
    let fx = r2::sweep::recovered_from_the_disk("mock").await?;
    let bad = serve(&fx, |_, _| None);
    let prefix = format!("{}/{}/heads/", fx.prefix, fx.namespace);
    assert_eq!(objects(&shared().0, &prefix).len(), 5);
    let admin = fx.admin()?;
    for round in 0..3 {
        let (result, summary, asked) = crate::engine::prune::live::CLOCK
            .scope(
                clock(round),
                r2::sweep::prune_with_words(&fx, Some(&admin), 0),
            )
            .await?;
        result.with_context(|| format!("{summary:?}"))?;
        assert_eq!(asked, round == 0);
        assert_eq!(objects(&shared().0, &prefix).len(), 2);
        assert!(pending(&fx)?.is_empty());
    }
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

fn dated(seconds: u64) -> Reply {
    let until = jiff::Timestamp::try_from(clock(seconds)()).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    Reply::new(200).body(format!(
        "<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>{until}</RetainUntilDate></Retention>"
    ))
}

#[tokio::test]
async fn per_version_holds_and_dates_survive_rechecks_and_mixed_reports() -> Result<()> {
    let fx = retired().await?;
    let keys = (0..7)
        .map(|i| piece(&fx, &[i]))
        .collect::<Result<Vec<_>>>()?;
    let names = keys.clone();
    let bad = serve(&fx, move |r, _| {
        let i = names.iter().position(|key| key == &r.key)?;
        if r.query.contains_key("retention") {
            return match i {
                1 | 3 | 4 => Some(dated(0).into()),
                5 => Some(dated(10).into()),
                6 => Some(dated(20).into()),
                _ => None,
            };
        }
        if r.query.contains_key("legal-hold") && (2..=6).contains(&i) {
            let hold = if i == 4 { "ON" } else { "OFF" };
            return Some(
                Reply::new(200)
                    .body(format!("<LegalHold><Status>{hold}</Status></LegalHold>"))
                    .into(),
            );
        }
        None
    });
    let first = clean(&fx, 1).await?;
    let before = pending(&fx)?;
    let second = clean(&fx, 10).await?;
    let after = pending(&fx)?;
    let last = clean(&fx, 20).await?;
    let remaining = pending(&fx)?;
    let present = |name: &&String| shared().0.state().objects.contains_key(*name);
    // Exactly one object is held: the reason names it and no count.
    let held = format!(
        "legal hold prevents deletion of {}",
        keys.get(4).context("held")?
    );
    assert_eq!(
        (
            first.timed,
            first.earliest_retry,
            first.delete_samples.len(),
            first.reasons.contains(&held),
            second.timed,
            second.earliest_retry,
            last.timed,
            last.earliest_retry
        ),
        (
            2,
            Some(1_800_000_010),
            3,
            true,
            1,
            Some(1_800_000_020),
            0,
            None
        ),
        "{first:?}"
    );
    assert!(
        matches!(remaining.as_slice(), [row] if row.wait == Some(DeleteWait::Hold))
            && before.len() == 3
            && after.len() == 2
            && after.iter().all(|r| !r.started
                && before.iter().any(|old| old.receipt == r.receipt
                    && old.wait == r.wait
                    && old.attempt == r.attempt))
            && keys.iter().filter(present).collect::<Vec<_>>()
                == vec![keys.get(4).context("held")?]
            && bad.load(Ordering::Relaxed) == 0,
        "{remaining:?}"
    );
    Ok(())
}

#[tokio::test]
async fn neither_metadata_read_accepts_a_lookalike_unset_answer() -> Result<()> {
    let fx = retired().await?;
    let mut replies = BTreeMap::new();
    let mut cases = vec![
        (404, String::new()),
        (200, String::new()),
        (403, UNSET.into()),
        (200, UNSET.into()),
        (404, UNSET.replace("</Error>", "")),
        (404, UNSET.replace("Error", "Result")),
        (404, UNSET.replace("</Error>", "<Other/></Error>")),
        (
            200,
            "<Retention><Mode>GOVERNANCE</Mode><EventHold>ON</EventHold></Retention>".into(),
        ),
        (
            200,
            "<LegalHold><Status>OFF</Status><Status>ON</Status></LegalHold>".into(),
        ),
    ];
    for code in [
        "ObjectLockConfigurationNotFoundError",
        "NoSuchKey",
        "NoSuchVersion",
        "InvalidRequest",
        "AccessDenied",
    ] {
        cases.push((404, UNSET.replace("NoSuchObjectLockConfiguration", code)));
    }
    for tag in ["Code", "RequestId", "HostId", "Message"] {
        cases.push((404, UNSET.replace("</Error>", &format!("<{tag}/></Error>"))));
    }
    for field in ["retention", "legal-hold"] {
        for (i, (status, body)) in cases.iter().enumerate() {
            let name = piece(&fx, format!("{field}-{i}").as_bytes())?;
            replies.insert(name, (field, Reply::new(*status).body(body.clone())));
        }
    }
    let names = replies.keys().cloned().collect::<BTreeSet<_>>();
    let bad = serve(&fx, move |r, _| {
        let (field, reply) = replies.get(&r.key)?;
        r.query.contains_key(*field).then(|| reply.clone().into())
    });
    let report = clean(&fx, 0).await?;
    let rows = pending(&fx)?;
    let store = open_store(&remote(&fx)?, &fx.namespace, None)?;
    let parked = rows
        .iter()
        .filter(|r| {
            !r.started
                && r.wait == Some(DeleteWait::Proof)
                && r.mode == DeleteMode::Version(ID.into())
        })
        .map(|r| store.object_name(&r.key))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        (
            parked,
            report.delete_samples.len(),
            bad.load(Ordering::Relaxed)
        ),
        (names, 20, 0),
        "{report:?}"
    );
    Ok(())
}
