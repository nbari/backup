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
            lock: lock()?,
        })
    };
    let result = Box::pin(run(request()?)).await?;
    let after_run = probes();
    let warning = |previous: &BTreeSet<String>, now: &BTreeSet<String>, warnings: &[String]| {
        let added = now.difference(previous).collect::<Vec<_>>();
        assert!(matches!((added.as_slice(), warnings), ([name], [text])
            if text.contains(&fx.target) && text.contains(name.as_str())));
    };
    warning(&before, &after_run, result.warnings.as_slice());
    let report = Box::pin(verify(&fx.config, "t", Some(lock()?))).await?;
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
    let catalog = fx.catalog()?;
    let (dest, generation, hash): (i64, i64, [u8; 32]) =
        rusqlite::Connection::open(catalog.db_path())?.query_one(
            "SELECT dest_id,gen,head_hash FROM Format1PublicationHeads WHERE state='pending'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
    let name = crate::engine::prune::testing::name(&catalog, u64::try_from(generation)?)?;
    let path = format!("{}/{}/{name}", fx.prefix, fx.namespace);
    assert!(cloud().state().objects.contains_key(&path));
    answers(rule);
    fx.run().await?;
    assert!(!catalog.has_pending_publication(dest)?);
    assert!(
        catalog
            .prune_witnesses(dest)?
            .contains(&(u64::try_from(generation)?, hash))
    );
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
    // Only the old heads need the first two packs.
    answers(move |request, state| state.r2_rule(request, |key| key.starts_with(&prefix)));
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
async fn an_uncovered_locked_head_stops_even_released_pack_deletes() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let (fx, remaining) = prefix_lock().await?;
    fx.prune(None, 1).await?.0?;
    assert_eq!(remaining(), 2);
    let catalog = fx.catalog()?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .find(|at| at.target == fx.target)
        .context("R2")?;
    let ident = dest.ident.context("R2 marker")?;
    let store = open_store(&dest, &fx.namespace, None)?;
    let mut manifests = Vec::new();
    for intent in catalog.delete_intents_name_page(ident, None, 1000)? {
        if let ObjectKey::Format1Head(path) = intent.key {
            let name = crate::format1::object_name::HeadName::parse(path.as_str())?;
            let (hash, len): ([u8; 32], i64) = rusqlite::Connection::open(catalog.db_path())?
                .query_one(
                    "DELETE FROM CatalogObjects WHERE dest_id=? AND kind='manifest'
                     AND first_gen=? RETURNING hash,len",
                    rusqlite::params![dest.id, i64::try_from(name.generation.get())?],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
            let len = u64::try_from(len)?;
            let name = store.object_name(&ObjectKey::CatalogManifest(BlobDigest { len, hash }));
            let bytes = cloud().state().objects.remove(&name);
            manifests.push((name, bytes.context("manifest")?));
        }
    }
    assert_ne!(manifests.len(), 0);
    drop(catalog);

    // Unlock the packs but withhold the old heads' coverage, on record and there.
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
            .any(|why| why.contains("missing or damaged")),
        "{summary:?}"
    );
    assert_eq!(remaining(), 2, "{summary:?}");
    assert_eq!((remote.catalog, remote.packs), (0, 0));
    cloud().state().objects.extend(manifests);
    // The kept version is still whole.
    deep_verify_and_restore(&fx, "after-unreadable").await
}

pub(super) async fn deep_verify_and_restore(fx: &Fixture, slot: &str) -> Result<()> {
    Box::pin(actions::verify::handle(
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
    ))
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
    let locked = catalog.pending_head_deletes(ident)?;
    result?;
    assert!(
        remote.packs == 0
            && remote.preserved_packs == 2
            && catalog.pending_pack_deletes(ident)? == 0
            && remaining() == 2
            && summary
                .destinations
                .iter()
                .any(|at| at.label != fx.target && at.packs == 0 && at.preserved_packs == 2)
            && locked > 1
            && remote.locked.as_ref().is_some_and(|why| why
                .contains(&format!("{locked} object(s) still locked"))
                && why.contains("next prune")),
        "{summary:?}"
    );
    drop(catalog);
    // Even unlocked packs must remain readable through the old heads.
    answers(|request, state| state.r2_rule(request, |key| key.contains("/heads/")));
    let (result, summary) = fx.prune(None, 0).await?;
    result?;
    assert!(
        summary
            .destinations
            .iter()
            .all(|at| at.packs == 0 && at.preserved_packs == 2)
            && summary.destinations.len() == 2
            && remaining() == 2
            && fx.catalog()?.pending_head_deletes(ident)? == locked,
        "{summary:?}"
    );
    answers(|request, state| state.r2_rule(request, |_| false));
    // Once the heads go, one denied pack must not stop the other delete.
    let mut refuse_first = true;
    answers(move |request, state| {
        let locked = deleted_name(request).is_some_and(|name| name.contains("/packs/"))
            && std::mem::take(&mut refuse_first);
        state.r2_rule(request, |_| locked)
    });
    let (result, summary) = fx.prune(None, 0).await?;
    result?;
    assert!(
        summary
            .destinations
            .iter()
            .any(|at| at.label != fx.target && at.packs == 2)
            && summary.destinations.iter().any(|at| at.label == fx.target
                && at.packs == 1
                && at.deferred_packs == 1
                && at.locked_count == 1),
        "{summary:?}"
    );
    assert_eq!(remaining(), 1);
    assert_eq!(fx.catalog()?.pending_pack_deletes(ident)?, 1);
    answers(|request, state| state.r2_rule(request, |_| false));
    fx.prune(None, 0).await?.0?;
    assert_eq!(remaining(), 0);
    assert!(!fx.catalog()?.archival_pending(ident)?);
    deep_verify_and_restore(&fx, "after-retention").await
}
