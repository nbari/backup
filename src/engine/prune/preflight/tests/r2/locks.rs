use super::*;

#[tokio::test]
async fn run_and_repair_report_their_own_locked_probe_as_a_warning() -> Result<()> {
    use crate::engine::{
        run::{IgnoreRules, RunBackupRequest, run, run_with_probes},
        verify::verify,
    };
    let _guard = BUCKET.lock().await;
    answers(|request, state| state.r2_rule(request, |_| true));
    let fx = Fixture::with_hosts(&["cloud"])?;
    let prefix = format!("{}.tmp/{}/probe-", fx.prefix, fx.namespace);
    let probes = || matching_uploads(cloud(), &prefix);
    let before = probes();
    let keys = wkey::cached_keys(&fx.config, "t")?;
    let lock = || CatalogLock::try_acquire(&fx.config, "t");
    let request = || -> Result<_> {
        Ok(RunBackupRequest {
            label: None,
            name: "t".into(),
            config_dir: fx.config.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            naming_key: keys.naming_key.clone(),
            catalog_key: keys.catalog_key.clone(),
            lock: lock()?,
        })
    };
    let result = run(request()?).await?;
    let after_run = probes();
    let warning = |previous: &BTreeSet<String>, now: &BTreeSet<String>, warnings: &[String]| {
        let added = now.difference(previous).collect::<Vec<_>>();
        assert!(matches!((added.as_slice(), warnings), ([name], [text])
            if text.contains(&fx.target) && text.contains(name.as_str())));
    };
    warning(&before, &after_run, result.warnings.as_slice());
    let report = verify(&fx.config, "t", Some(lock()?), Some(keys.clone())).await?;
    assert!(report.troubles.is_empty());
    let after_repair = probes();
    warning(&after_run, &after_repair, &report.probe_warnings);

    fs::create_dir(&result.skipped_files_log)?;
    let mut warnings = Vec::new();
    run_with_probes(request()?, &mut warnings, None, None, false)
        .await
        .err()
        .context("run accepted a directory as a log")?;
    warning(&after_repair, &probes(), &warnings);
    Ok(())
}

#[tokio::test]
async fn failed_install_still_reports_the_enrollment_probe() -> Result<()> {
    let _guard = BUCKET.lock().await;
    answers(|request, state| state.r2_rule(request, |_| true));
    let config = crate::engine::testing::temp_config()?;
    let prefix = format!("install-{:016x}", rand::random::<u64>());
    let target = format!("s3://cloud/bucket/{prefix}");
    let mut warnings = Vec::new();
    let created = crate::engine::create::create_with_probes(
        CreateBackupRequest {
            name: "t".into(),
            config_dir: config.path().into(),
            directories: Vec::new(),
            files: Vec::new(),
            destinations: vec![target.clone()],
            retention: Vec::new(),
        },
        |notices| warnings.extend_from_slice(notices),
    )?;
    fs::create_dir(config.path().join("t.db"))?;
    created.finish().err().context("new replaced a directory")?;
    let probes = matching_uploads(cloud(), &format!("{prefix}.tmp/"));
    let name = probes.first().context("leftover probe")?;
    assert!(matches!(warnings.as_slice(), [text] if text.contains(&target) && text.contains(name)));
    Ok(())
}

#[tokio::test]
async fn locked_resends_acknowledge_the_pending_head_after_a_lost_answer() -> Result<()> {
    use crate::storage::s3::mock::{RETRY_TIME, RetryTime};

    let _guard = BUCKET.lock().await;
    answers(|_, _| None);
    let fx = Fixture::with_hosts(&["cloud"])?;
    let prefix = format!("{}/", fx.prefix);
    let rule = move |request: &Request, state: &mut State| {
        state.r2_rule(request, |key| key.starts_with(&prefix))
    };
    let first = rule.clone();
    answers(move |request, state| {
        let reply = first(request, state);
        if request.method == "PUT" && request.key.contains("/heads/") {
            if reply.is_none() {
                state.answer(request);
            }
            return Some(Answer::Disconnect);
        }
        reply
    });
    // The other R2 tests share this bucket while the head PUT keeps losing its answer.
    assert!(RETRY_TIME.scope(RetryTime::new(), fx.run()).await.is_err());
    let pending = fx.catalog()?.pending_paged_publications()?;
    let [attempt] = pending.as_slice() else {
        anyhow::bail!("expected one pending publication: {pending:?}");
    };
    let key = format!(
        "{}/{}/heads/{}",
        fx.prefix, fx.namespace, attempt.generation
    );
    assert!(cloud().state().objects.contains_key(&key));

    answers(rule);
    fx.run().await?;
    let catalog = fx.catalog()?;
    assert_eq!(catalog.pending_paged_publications()?, []);
    let retained = catalog.retained_closures(attempt.publication.dest_id)?;
    assert!(retained.iter().any(|at| at.valid
        && at.publication.generation == attempt.generation
        && at.publication.head == attempt.publication.head));
    Ok(())
}

#[tokio::test]
async fn an_old_pack_canary_journal_cannot_be_settled_at_a_temporary_name() -> Result<()> {
    let _guard = BUCKET.lock().await;
    answers(|_, _| None);
    let fx = Fixture::with_hosts(&["cloud"])?;
    let dest = fx
        .catalog()?
        .destinations()?
        .into_iter()
        .find(|at| at.target == fx.target)
        .context("R2")?;
    let ident = dest.ident.context("marker")?;
    let store = open_store(&dest, &fx.namespace, None)?;
    let staging = fx.staging();
    let dir = private_staging(&staging)?;
    let journal = staging.join(hex::encode(ident));
    Canary {
        hash: [1; 32],
        state: super::super::State::Settled,
        r2: false,
        modified: SystemTime::now(),
    }
    .save(&journal, &dir, true)?;
    let result = prove_delete(&store, &staging, ident, None).await;
    assert!(
        result.is_err_and(|error| error.to_string().contains("incompatible canary journal"))
            && journal.exists()
    );
    Ok(())
}

#[tokio::test]
async fn a_bucket_wide_lock_leaves_probes_and_only_blocks_dependent_work() -> Result<()> {
    let _guard = BUCKET.lock().await;
    answers(|request, state| state.r2_rule(request, |_| true));
    let fx = Fixture::with_hosts(&["cloud"])?;
    fx.history().await?;
    let temporary = format!("{}.tmp/{}/", fx.prefix, fx.namespace);
    let (result, summary) = fx.prune(None, 1).await?;
    let remote = summary
        .destinations
        .iter()
        .find(|at| at.label == fx.target)
        .context("R2")?;
    let name = format!("{temporary}{}.canary", hex::encode(journaled(&fx)?.hash));
    assert!(
        result.is_err()
            && remote
                .reasons
                .iter()
                .any(|why| why.starts_with("head cleanup:")
                    && why.contains("locked canary")
                    && why.contains(&name))
            && objects(cloud(), &temporary).contains_key(&name)
            && matching_uploads(cloud(), &temporary).len() == 4
            && kept_versions(&fx)? == [1, 2, 3]
            && summary
                .destinations
                .iter()
                .any(|at| at.label != fx.target && at.heads == 1),
        "{summary:?}"
    );
    answers(|request, state| state.r2_rule(request, |_| false));
    fx.run().await?;
    fx.prune(None, 0).await?.0?;
    assert!(
        objects(cloud(), &temporary).is_empty()
            && matching_uploads(cloud(), &temporary).is_empty()
            && !fx.staging().exists()
    );
    Ok(())
}

async fn prefix_lock() -> Result<(Fixture, impl Fn() -> usize)> {
    answers(|request, state| state.r2_rule(request, |key| !key.contains(".tmp/")));
    let fx = Fixture::with_hosts(&["cloud"])?;
    fx.run().await?;
    fs::write(&fx.file, b"second")?;
    fx.run().await?;
    let prefix = format!("{}/", fx.prefix);
    let packs = format!("{prefix}{}/packs/", fx.namespace);
    let retiring = objects(cloud(), &packs);
    fs::write(&fx.file, b"third")?;
    fs::write(fx.file.with_file_name("stable"), b"unchanged")?;
    fx.run().await?;
    // The two older files share no bytes with the kept version. Refuse
    // the first pack in dispatch order so the next must still be sent.
    let mut refuse_first = true;
    answers(move |request, state| {
        if deleted_name(request).is_some_and(|name| name.contains("/packs/")) {
            let locked = std::mem::take(&mut refuse_first);
            return state.r2_rule(request, |_| locked);
        }
        state.r2_rule(request, |key| key.starts_with(&prefix))
    });
    let remaining = move || {
        let now = objects(cloud(), &packs);
        retiring
            .keys()
            .filter(|name| now.contains_key(*name))
            .count()
    };
    Ok((fx, remaining))
}

#[tokio::test]
async fn an_unreadable_locked_closure_does_not_hold_back_a_released_pack() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let (fx, remaining) = prefix_lock().await?;
    fx.prune(None, 1).await?.0?;
    assert_eq!(remaining(), 1);
    let catalog = fx.catalog()?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .find(|at| at.target == fx.target)
        .context("R2")?;
    let ident = dest.ident.context("R2 marker")?;
    for intent in catalog.delete_intents_name_page(ident, None, 1000)? {
        if let ObjectKey::Head(generation) = intent.key {
            fs::remove_file(fx.config.join(format!(
                ".t.publish/{}.{}.state",
                generation.get(),
                dest.id
            )))?;
        }
    }
    drop(catalog);

    // Only the old heads remain locked. No phrase is available to read their maps.
    answers(|request, state| state.r2_rule(request, |key| key.contains("/heads/")));
    let (result, summary) = fx.prune(None, 0).await?;
    let remote = summary
        .destinations
        .iter()
        .find(|at| at.label == fx.target)
        .context("R2")?;
    assert_eq!(
        crate::cli::exit::status(&result.err().context("prune succeeded")?),
        1
    );
    assert!(
        remote
            .reasons
            .iter()
            .any(|why| why.starts_with("catalog sweep withheld:")
                && why.contains("closure of locked head 1")
                && why.contains("recovery phrase")),
        "{summary:?}"
    );
    assert_eq!(remaining(), 0, "{summary:?}");
    assert_eq!(
        (remote.catalog, remote.packs, remote.deferred_packs),
        (0, 1, 0)
    );
    // The kept version is still whole after that pack is gone.
    deep_verify_and_restore(&fx, "after-unreadable").await
}

pub(super) async fn deep_verify_and_restore(fx: &Fixture, slot: &str) -> Result<()> {
    actions::verify::handle(
        Action::Verify {
            json: false,
            name: "t".into(),
            repair: false,
            temp_dir: None,
            depth: crate::engine::verify::Depth::Bytes,
            wait: false,
            protection: false,
        },
        &GlobalArgs::new(&fx.config, true),
    )
    .await?;
    fx.recover_since(&fx.target, slot, 3).await
}

#[tokio::test]
async fn a_prefix_lock_defers_only_locked_deletes_then_deep_verify_and_restore_pass() -> Result<()>
{
    let _guard = BUCKET.lock().await;
    let (fx, remaining) = prefix_lock().await?;
    let (result, summary) = fx.prune(None, 1).await?;
    let remote = summary
        .destinations
        .iter()
        .find(|at| at.label == fx.target)
        .context("R2")?;
    let catalog = fx.catalog()?;
    let ident = catalog
        .destinations()?
        .into_iter()
        .find(|at| at.target == fx.target)
        .and_then(|at| at.ident)
        .context("R2 marker")?;
    let locked = catalog.pending_head_deletes(ident)? + 1;
    result?;
    assert!(
        remote.packs == 1
            && remote.deferred_packs == 1
            && catalog.pending_pack_deletes(ident)? == 1
            && remaining() == 1
            && locked > 1
            && remote.locked.as_ref().is_some_and(|why| why
                .contains(&format!("{locked} object(s) still locked"))
                && why.contains("next prune")),
        "{summary:?}"
    );
    drop(catalog);
    // The older heads are still locked on entry to the next cleanup.
    // They pin catalog objects, not the pack whose lock has expired.
    answers(|request, state| state.r2_rule(request, |key| key.contains("/heads/")));
    let (result, summary) = fx.prune(None, 0).await?;
    result?;
    assert!(
        summary
            .destinations
            .iter()
            .any(|at| at.label == fx.target && at.packs == 1)
            && remaining() == 0
            && fx.catalog()?.pending_head_deletes(ident)? == locked - 1,
        "{summary:?}"
    );
    answers(|request, state| state.r2_rule(request, |_| false));
    fx.prune(None, 0).await?.0?;
    assert!(!fx.catalog()?.archival_pending(ident)?);
    deep_verify_and_restore(&fx, "after-retention").await
}
