use std::{
    os::unix::fs::{PermissionsExt as _, symlink},
    sync::atomic::{AtomicUsize, Ordering},
};

use super::*;
use crate::db::sqlite::images::SEALING_FAILS;
use crate::format1::{
    head::{Authority, HeadDraft, Publication, SealedHead},
    object_name::HeadName,
    text::{CatalogCode, WriterCredential},
    tree::Epoch,
};

fn bucket(fixture: &Fixture) -> Result<(i64, String, String)> {
    let prefix = format!("f1-{:016x}", rand::random::<u64>());
    let target = format!("s3://mock/bucket/{prefix}");
    let id = fixture.configure(DestinationKind::S3, &target)?;
    let key = format!("{prefix}/{}", founder()?.identity()?.backup().namespace());
    Ok((id, target, key))
}

async fn report(fixture: &Fixture) -> Result<PublicationReport> {
    let identity = founder()?.identity()?;
    let meta = metadata(identity.backup().as_bytes().try_into()?);
    Box::pin(request(&fixture.catalog, &fixture.base, &meta)?.run()).await
}

fn head_name(term: u32, salt: u8, generation: u64) -> Result<HeadName> {
    Ok(HeadName::new(
        Term::new(term)?,
        &TermSalt::parse(&[salt; 32])?,
        Generation::new(generation)?,
    ))
}

#[tokio::test]
async fn hostile_generation_names_only_cost_occupied_slots() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (remote, _, root) = bucket(&fixture)?;
    let (disk, _) = fixture.disk("disk")?;
    fixture.initial_files(3)?;
    fixture.provision(remote).await?;
    fixture.provision(disk).await?;
    let high = format!("{root}/{}", head_name(1, 89, 1 << 62)?);
    let collision = head_name(1, 89, 1)?.to_string();
    let taken = format!("{root}/{collision}");
    {
        let mut state = mock::shared().0.state();
        state.objects.insert(high, Vec::new());
        state.objects.insert(taken.clone(), Vec::new());
    }
    let written = report(&fixture).await?;
    assert_eq!(acknowledged(&written.destinations, disk)?.0, 1);
    assert_eq!(acknowledged(&written.destinations, remote)?.0, 2);
    assert!(
        written
            .notices
            .iter()
            .any(|(id, notice)| *id == remote && notice.contains(&collision))
    );
    let state = mock::shared().0.state();
    assert_eq!(state.objects.get(&taken), Some(&Vec::new()));
    let seen: i64 = fixture
        .db
        .query_one("SELECT seen_gen FROM Format1State", [], |row| row.get(0))?;
    assert_eq!(seen, 0);
    Ok(())
}

#[tokio::test]
async fn an_observed_uncredited_head_cannot_disappear_before_the_next_run() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (id, disk) = fixture.disk("first")?;
    fixture.initial_files(1)?;
    fixture.provision(id).await?;
    stop_at(&fixture, "head")?;
    let configured = fixture.catalog.destinations()?.remove(0);
    let lock = Arc::new(CatalogLock::try_acquire(&fixture.base, "working")?);
    let admitted = admit(&fixture.catalog, lock.clone(), &configured).await?;
    assert_eq!(fixture.floor(id)?, 1);
    assert_eq!(fixture.catalog.catalog_code(id)?, None);
    let name = head_name(1, 89, 1)?;
    fs::remove_file(
        disk.join(founder()?.identity()?.backup().namespace())
            .join(name.to_string()),
    )?;
    drop(admitted);
    let refusal = admit(&fixture.catalog, lock, &configured)
        .await
        .err()
        .context("lost head admitted")?;
    assert!(matches!(
        refusal.downcast_ref::<FenceError>(),
        Some(FenceError::Behind)
    ));
    assert_eq!(fixture.floor(id)?, 1);
    Ok(())
}

#[tokio::test]
async fn a_returned_disk_restores_loss_credit_only_for_an_intact_pack() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (id, disk) = fixture.disk("first")?;
    fixture.initial_files(1)?;
    fixture.provision(id).await?;
    add_pack(&fixture, 1).await?;
    let hash = fixture
        .db
        .query_one("SELECT hash FROM Packs", [], |r| r.get::<_, [u8; 32]>(0))?;
    let hash = crate::storage::PackHash::from_bytes(hash);
    fixture.catalog.record_pack_lost(hash, id)?;
    fixture.db.execute(
        "INSERT INTO LostChunks SELECT chunk_id,42,1 FROM Chunks",
        [],
    )?;
    let path = crate::engine::testing::pack_path(&disk, hash)?;
    let bytes = fs::read(&path)?;
    let mut damaged = bytes.clone();
    *damaged.last_mut().context("Empty pack")? ^= 1;
    fs::write(&path, damaged)?;
    let lock = Arc::new(CatalogLock::try_acquire(&fixture.base, "working")?);
    let probe = || crate::engine::write::probe_losses(&fixture.catalog, lock.clone(), &[]);
    assert!(!Box::pin(probe()).await?);
    assert!(fixture.catalog.any_prune_loss()?);
    fs::write(&path, bytes)?;
    assert!(Box::pin(probe()).await?);
    assert!(!fixture.catalog.any_prune_loss()?);
    assert_eq!(
        fixture
            .db
            .query_one("SELECT state FROM PackCopies WHERE dest_id=?1", [id], |r| r
                .get::<_, String>(0))?,
        "verified"
    );
    Ok(())
}

#[tokio::test]
async fn repeated_head_collisions_are_bounded_and_other_destinations_finish() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (remote, _, root) = bucket(&fixture)?;
    let (disk, _) = fixture.disk("disk")?;
    fixture.initial_files(1)?;
    fixture.provision(remote).await?;
    fixture.provision(disk).await?;
    let attempts = Arc::new(AtomicUsize::new(0));
    mock::shared().0.add_hook({
        let attempts = Arc::clone(&attempts);
        let prefix = format!("{root}/heads/");
        move |req, state| {
            if req.method == "PUT" && req.key.starts_with(&prefix) {
                attempts.fetch_add(1, Ordering::Relaxed);
                state.objects.entry(req.key.clone()).or_default();
            }
            None
        }
    });
    let written = report(&fixture).await?;
    assert_eq!(acknowledged(&written.destinations, disk)?.0, 1);
    assert!(written.destinations.iter().any(|(id, status)| *id == remote
        && matches!(status, PublicationStatus::Refused(reason) if reason.contains("4 publication attempts"))));
    let refusal = written
        .ensure_not_refused()
        .err()
        .context("refusal went unreported")?;
    assert!(refusal.to_string().contains("4 publication attempts"));
    assert_eq!(attempts.load(Ordering::Relaxed), 4);
    let (heads, pieces): (i64, i64) = fixture.db.query_one(
        "SELECT (SELECT count(*) FROM Format1PublicationHeads WHERE dest_id=?1 AND state='cancelled' AND head IS NULL),
                (SELECT count(*) FROM Format1PublicationPieces WHERE dest_id=?1)",
        [remote], |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!((heads, pieces), (4, 0));
    Ok(())
}

fn activate(fixture: &Fixture, role: Role) -> Result<i64> {
    let member = Root::from_words(Words::generate()?)?;
    let key = member.recipient_key()?;
    let lock = CatalogLock::try_acquire(&fixture.base, "working")?;
    let writer = fixture.catalog.format1_writer(&lock)?;
    let recipient = writer.add_recipient(&key, role, Some("member"), 1)?;
    writer.confirm_recipient(
        recipient,
        &crate::db::sqlite::format1::SessionGrant {
            backup: writer.credential()?.backup(),
            recipient: &key.fingerprint(),
            wraps: &[],
        },
    )?;
    Ok(recipient)
}

fn former_term_heads(
    fixture: &Fixture,
    marker: &crate::format1::marker::Marker,
    credential: &WriterCredential,
    epoch: Epoch,
    lock: &CatalogLock,
    generations: [u64; 3],
) -> Result<Vec<SealedHead>> {
    use crate::db::sqlite::images::PublicationRequest;

    let request = PublicationRequest {
        marker,
        writer: credential,
        generation: Generation::new(generations[0])?,
        epoch,
        previous: None,
        now: 12,
        compact: false,
    };
    let (_, current) = fixture.catalog.build_image_publication(
        lock,
        &fixture.base.join("images"),
        &metadata(credential.backup().as_bytes().try_into()?),
        &request,
    )?;
    let maps = current.maps();
    generations
        .into_iter()
        .map(|number| {
            let generation = Generation::new(number)?;
            let manifest =
                credential.seal_manifest(marker, generation, epoch, &[], maps, &fixture.base)?;
            let commitment = credential.browse_credential(epoch)?.commit(
                generation,
                &maps.names().digest(),
                &maps.content().digest(),
            )?;
            Ok(HeadDraft::new(
                credential,
                marker,
                &manifest,
                Publication {
                    version: 1,
                    commitment,
                    parent: None,
                },
            )?
            .sign()?)
        })
        .collect()
}

#[tokio::test]
async fn removing_a_coowner_can_publish_past_foreign_old_heads_in_one_bucket() -> Result<()> {
    for foreign in [false, true] {
        let mut fixture = Fixture::new()?;
        let (remote, target, namespace) = bucket(&fixture)?;
        fixture.initial_files(2)?;
        let member = activate(&fixture, Role::CoOwner)?;
        fixture.provision(remote).await?;
        assert_eq!(acknowledged(&fixture.publish().await?, remote)?.0, 1);
        let root = founder()?;
        let identity = root.identity()?;
        let destination =
            Destination::open(DestinationKind::S3, &target, identity.backup()).await?;
        let first = Generation::new(3)?;
        let heads = {
            let lock = CatalogLock::try_acquire(&fixture.base, "working")?;
            let writer = fixture.catalog.format1_writer(&lock)?;
            let heads = if foreign {
                former_term_heads(
                    &fixture,
                    destination.marker(),
                    writer.credential()?,
                    writer.epoch()?,
                    &lock,
                    [2, first.get(), 1 << 62],
                )?
            } else {
                Vec::new()
            };
            let next = root.issue_writer(Term::new(2)?, TermSalt::parse(&[91; 32])?, first)?;
            writer.remove_recipient(member, Some(next))?;
            heads
        };
        {
            let lock = CatalogLock::try_acquire(&fixture.base, "working")?;
            let writer = fixture.catalog.format1_writer(&lock)?;
            let error = destination
                .newest(Authority::Writer(writer.credential()?), Operation::ReadOnly)
                .await
                .err()
                .context("The writer file selected the previous term")?;
            assert!(
                error.to_string().contains("behind the writer file"),
                "{error:#}"
            );
        }
        {
            let mut state = mock::shared().0.state();
            for head in &heads {
                state.objects.insert(
                    format!("{namespace}/{}", head.name()),
                    head.as_bytes().to_vec(),
                );
            }
        }
        fixture.append(2)?;
        let written = report(&fixture).await?;
        assert_eq!(acknowledged(&written.destinations, remote)?.0, first.get());
        assert_eq!(fixture.floor(remote)?, 3);
        for head in heads {
            let key = head.name().to_string();
            assert!(
                written.notices.iter().any(|(id, text)| *id == remote
                    && text.contains(&target)
                    && text.ends_with(&key)),
                "{written:?}"
            );
        }
        let (seen, remaining): (i64, i64) = fixture.db.query_one(
            "SELECT seen_gen,(SELECT count(*) FROM Recipients WHERE recipient_id=?1) FROM Format1State",
            [member], |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!((seen, remaining), (0, 0));
        Box::pin(read_rows(&fixture, DestinationKind::S3, &target, 2, 3)).await?;
    }
    Ok(())
}

fn pending_stage(fixture: &Fixture, id: i64) -> Result<PathBuf> {
    let name: String = fixture.db.query_one(
        "SELECT stage FROM Format1PublicationHeads WHERE dest_id=?1 AND state='pending'",
        [id],
        |row| row.get(0),
    )?;
    Ok(super::super::stage::directory(fixture.catalog.db_path())?.join(name))
}

#[tokio::test]
async fn an_unusable_pending_stage_is_given_up_and_both_disks_get_the_latest_catalog() -> Result<()>
{
    for damage in ["missing", "damaged", "public", "linked"] {
        let mut fixture = Fixture::new()?;
        let (bad, path) = fixture.disk("first")?;
        let (good, _) = fixture.disk("second")?;
        fixture.initial_files(1)?;
        fixture.provision(bad).await?;
        fixture.provision(good).await?;
        stop_at(&fixture, "intents")?;
        let stage = pending_stage(&fixture, bad)?;
        match damage {
            "missing" => fs::remove_dir_all(stage)?,
            "damaged" => fs::write(stage.join("manifest"), b"damaged")?,
            "public" => fs::set_permissions(stage, fs::Permissions::from_mode(0o755))?,
            _ => {
                let manifest = stage.join("manifest");
                fs::hard_link(&manifest, stage.join("linked"))?;
            }
        }
        fixture.append(2)?;
        let written = report(&fixture).await?;
        assert_eq!(acknowledged(&written.destinations, bad)?.0, 2, "{damage}");
        assert_eq!(acknowledged(&written.destinations, good)?.0, 2, "{damage}");
        let intent: String = fixture.db.query_one(
            "SELECT state FROM Format1PublicationHeads WHERE dest_id=?1 AND gen=1",
            [bad],
            |row| row.get(0),
        )?;
        assert_eq!(intent, "cancelled", "{damage}");
        Box::pin(read_rows(
            &fixture,
            DestinationKind::Filesystem,
            &escaped_path(&path),
            2,
            2,
        ))
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn an_old_epoch_head_on_disk_is_confirmed_even_without_its_stage() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (disk, _) = fixture.disk("disk")?;
    fixture.initial_files(1)?;
    fixture.provision(disk).await?;
    stop_at(&fixture, "head")?;
    fs::remove_dir_all(pending_stage(&fixture, disk)?)?;
    activate(&fixture, Role::Reader)?;
    fixture.append(2)?;
    assert_eq!(acknowledged(&fixture.publish().await?, disk)?.0, 2);
    let (state, coverage): (String, bool) = fixture.db.query_one(
        "SELECT state,EXISTS(SELECT 1 FROM CatalogObjects WHERE dest_id=?1 AND kind='manifest' AND first_gen=1)
         FROM Format1PublicationHeads WHERE dest_id=?1 AND gen=1",
        [disk], |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!((state.as_str(), coverage), ("acknowledged", true));
    Ok(())
}

#[tokio::test]
async fn late_first_root_keeps_destination_coverage_without_adding_a_second_root() -> Result<()> {
    for stop_before_newer_ack in [false, true] {
        let mut fixture = Fixture::new()?;
        let (returning, disk) = fixture.disk("returning")?;
        let (other, _) = fixture.disk("other")?;
        fixture.initial_files(1)?;
        fixture.provision(returning).await?;
        fixture.provision(other).await?;
        stop_at(&fixture, "intents")?;
        fs::remove_dir_all(pending_stage(&fixture, other)?)?;
        let away = fixture.base.join("away");
        fs::rename(&disk, &away)?;
        fixture.append(2)?;
        if stop_before_newer_ack {
            stop_at(&fixture, "intents")?;
        } else {
            assert_eq!(acknowledged(&fixture.publish().await?, other)?.0, 2);
        }
        fs::rename(&away, &disk)?;
        assert_eq!(acknowledged(&fixture.publish().await?, returning)?.0, 3);
        let (roots, late, coverage): (Vec<i64>, String, bool) = {
            let mut roots = fixture.db.prepare(
                "SELECT gen FROM Format1Publications WHERE parent=zeroblob(32) AND acknowledged ORDER BY gen",
            )?;
            let roots = roots
                .query_map([], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            let (late, coverage) = fixture.db.query_one(
                "SELECT state, EXISTS(SELECT 1 FROM CatalogObjects WHERE dest_id=?1 AND kind='manifest' AND first_gen=1)
                 FROM Format1PublicationHeads WHERE dest_id=?1 AND gen=1",
                [returning], |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            (roots, late, coverage)
        };
        assert_eq!(roots, [2]);
        assert_eq!((late.as_str(), coverage), ("acknowledged", true));
    }
    Ok(())
}

#[tokio::test]
async fn a_staging_directory_that_lost_its_mode_is_closed_and_used() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (disk, _) = fixture.disk("disk")?;
    fixture.initial_files(1)?;
    fixture.provision(disk).await?;
    stop_at(&fixture, "intents")?;
    let stages = super::super::stage::directory(fixture.catalog.db_path())?;
    fs::set_permissions(&stages, fs::Permissions::from_mode(0o755))?;
    fixture.append(2)?;
    let written = report(&fixture).await?;
    assert_eq!(acknowledged(&written.destinations, disk)?.0, 2);
    assert_eq!(fs::metadata(&stages)?.permissions().mode() & 0o7777, 0o700);

    fs::remove_dir_all(&stages)?;
    let other = fixture.base.join("other");
    fs::create_dir(&other)?;
    fs::set_permissions(&other, fs::Permissions::from_mode(0o755))?;
    symlink(&other, &stages)?;
    let refused = report(&fixture).await?;
    assert!(
        matches!(refused.destinations.as_slice(), [(_, PublicationStatus::Refused(reason))]
            if reason.contains(&escaped_path(&stages))),
        "{:?}",
        refused.destinations
    );
    assert_eq!(fs::metadata(&other)?.permissions().mode() & 0o7777, 0o755);
    Ok(())
}

#[tokio::test]
async fn a_detached_destination_does_not_hold_a_removed_person() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (attached, _) = fixture.disk("attached")?;
    let (other, _) = fixture.disk("other")?;
    fixture.initial_files(1)?;
    fixture.provision(attached).await?;
    fixture.provision(other).await?;
    let person = activate(&fixture, Role::Reader)?;
    let written = report(&fixture).await?;
    assert_eq!(acknowledged(&written.destinations, other)?.0, 1);
    {
        let lock = CatalogLock::try_acquire(&fixture.base, "working")?;
        let writer = fixture.catalog.format1_writer(&lock)?;
        writer.remove_recipient(person, None)?;
    }
    let listed = || {
        fixture.db.query_one(
            "SELECT EXISTS(SELECT 1 FROM Recipients WHERE recipient_id=?1)",
            [person],
            |row| row.get::<_, bool>(0),
        )
    };
    assert!(listed()?);
    fixture.db.execute(
        "UPDATE Destinations SET kind='detached',target='detached:other' WHERE dest_id=?1",
        [other],
    )?;
    let written = report(&fixture).await?;
    assert_eq!(acknowledged(&written.destinations, attached)?.0, 2);
    assert!(!listed()?);
    Ok(())
}

#[tokio::test]
async fn a_proven_generation_counts_when_the_scan_cannot_end() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (disk, path) = fixture.disk("disk")?;
    fixture.initial_files(1)?;
    fixture.provision(disk).await?;
    assert_eq!(
        acknowledged(&report(&fixture).await?.destinations, disk)?.0,
        1
    );
    fixture
        .db
        .execute_batch("UPDATE Format1State SET seen_gen=0")?;
    let namespace = path.join(founder()?.identity()?.backup().namespace());
    symlink("nothing", namespace.join("heads/00"))?;
    let refused = report(&fixture).await?;
    assert!(
        matches!(
            refused.destinations.as_slice(),
            [(_, PublicationStatus::Refused(_))]
        ),
        "{:?}",
        refused.destinations
    );
    let seen: i64 = fixture
        .db
        .query_one("SELECT seen_gen FROM Format1State", [], |row| row.get(0))?;
    assert_eq!(seen, 1);
    Ok(())
}

#[tokio::test]
async fn a_destination_that_cannot_be_sealed_does_not_stop_the_others() -> Result<()> {
    for failing in 0..3 {
        let mut fixture = Fixture::new()?;
        let mut disks = Vec::new();
        for name in ["first", "second", "third"] {
            disks.push(fixture.disk(name)?.0);
        }
        fixture.initial_files(2_000)?;
        for &disk in &disks {
            fixture.provision(disk).await?;
        }
        let written = report(&fixture).await?;
        let mut whole = 0;
        for &disk in &disks {
            whole = acknowledged(&written.destinations, disk)?.1;
        }

        fixture.append(2)?;
        SEALING_FAILS.set(Some(failing));
        let written = report(&fixture).await?;
        assert!(written.ensure_not_refused().is_err());
        assert_eq!(SEALING_FAILS.get(), None);
        for (&disk, at) in disks.iter().zip(0..) {
            if at == failing {
                assert!(
                    written.destinations.iter().any(|(id, status)| *id == disk
                        && matches!(status, PublicationStatus::Refused(_))),
                    "{:?}",
                    written.destinations
                );
            } else {
                let (generation, sent) = acknowledged(&written.destinations, disk)?;
                assert_eq!(generation, 2);
                assert!(sent < whole / 2, "{failing}: {sent} of {whole}");
            }
        }

        fixture.append(3)?;
        let written = report(&fixture).await?;
        written.ensure_not_refused()?;
        for &disk in &disks {
            let (generation, sent) = acknowledged(&written.destinations, disk)?;
            assert_eq!(generation, 3);
            assert!(sent < whole / 2, "{failing}: {sent} of {whole}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn staging_guard_and_sweep_only_remove_unreferenced_private_attempts() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (disk, _) = fixture.disk("disk")?;
    fixture.initial_files(2)?;
    fixture.provision(disk).await?;
    let stages = super::super::stage::directory(fixture.catalog.db_path())?;
    fixture.db.execute_batch(
        "CREATE TRIGGER reject_intent BEFORE INSERT ON Format1PublicationHeads
         BEGIN SELECT RAISE(ABORT, 'intent commit rejected'); END;",
    )?;
    let refused = fixture
        .publish()
        .await
        .err()
        .context("The trigger did not abort the intent")?;
    assert!(format!("{refused:#}").contains("intent commit rejected"));
    assert_eq!(fs::read_dir(&stages)?.count(), 0);
    fixture.db.execute_batch("DROP TRIGGER reject_intent;")?;

    stop_at(&fixture, "intents")?;
    let referenced = pending_stage(&fixture, disk)?;
    stop_at(&fixture, "staging")?;
    let unreferenced: Vec<_> = fs::read_dir(&stages)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<_>>()?;
    assert_eq!(unreferenced.len(), 2);
    let other = fixture.base.join("other");
    fs::create_dir(&other)?;
    fs::write(other.join("keep"), b"untouched")?;
    let link = stages.join("stage-AB1234");
    symlink(&other, &link)?;
    let unrelated = stages.join("stage-unrelated");
    fs::create_dir(&unrelated)?;
    let neighbor = fixture.base.join(".format1-publication-neighbor.db");
    fs::create_dir(&neighbor)?;
    fs::create_dir(neighbor.join("stage-AB1234"))?;
    stop_at(&fixture, "reservation")?;
    assert!(referenced.is_dir());
    assert!(
        unreferenced
            .iter()
            .filter(|dir| **dir != referenced)
            .all(|dir| !dir.exists())
    );
    assert!(link.symlink_metadata()?.is_symlink());
    assert!(unrelated.is_dir());
    assert!(neighbor.join("stage-AB1234").is_dir());
    assert_eq!(fs::read(other.join("keep"))?, b"untouched");
    Ok(())
}

#[tokio::test]
async fn new_bucket_objects_use_conditional_creation_and_folder_markers_can_be_read() -> Result<()>
{
    let mut fixture = Fixture::new()?;
    let (remote, target, root) = bucket(&fixture)?;
    fixture.initial_files(1)?;
    fixture.provision(remote).await?;
    let first = format!("{root}/{}", head_name(1, 89, 1)?);
    let heads = format!("{root}/heads/");
    let term = format!("{}/", first.rsplit_once('/').context("Term directory")?.0);
    {
        let mut state = mock::shared().0.state();
        state.objects.insert(heads.clone(), Vec::new());
        state.objects.insert(term.clone(), Vec::new());
    }
    mock::shared().0.add_hook({
        let prefix = format!("{root}/");
        move |req, _| {
            if req.method == "PUT"
                && req.key.starts_with(&prefix)
                && ["/heads/", "/catalog-manifests/", "/catalog-pieces/"]
                    .iter()
                    .any(|family| req.key.contains(family))
            {
                assert_eq!(
                    req.headers.get("if-none-match").map(String::as_str),
                    Some("*")
                );
            }
            None
        }
    });
    assert_eq!(acknowledged(&fixture.publish().await?, remote)?.0, 1);
    {
        let state = mock::shared().0.state();
        assert!(state.log.contains(&format!("GET {heads}?")));
        assert!(state.log.contains(&format!("GET {term}?")));
        let reads_before_create = |key: &str| {
            state
                .log
                .iter()
                .take_while(|entry| *entry != &format!("PUT {key}?"))
                .any(|entry| entry == &format!("GET {key}?") || entry == &format!("HEAD {key}?"))
        };
        assert!(!reads_before_create(&first));
        for key in state.objects.keys().filter(|key| {
            key.starts_with(&root)
                && (key.contains("/catalog-manifests/") || key.contains("/catalog-pieces/"))
        }) {
            assert!(!reads_before_create(key), "{key}");
        }
    }
    Box::pin(read_rows(&fixture, DestinationKind::S3, &target, 1, 1)).await
}

#[tokio::test]
async fn exact_lookup_names_destination_when_unlisted_target_cannot_be_checked() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (remote, target, root) = bucket(&fixture)?;
    fixture.initial_files(1)?;
    fixture.provision(remote).await?;
    fixture.publish().await?;
    let name = head_name(1, 89, 9)?.to_string();
    let denied = format!("{root}/{name}");
    mock::shared().0.add_hook(move |req, _| {
        (req.method == "HEAD" && req.key == denied)
            .then(|| mock::Answer::Reply(mock::Reply::error(403, "AccessDenied")))
    });
    let identity = founder()?.identity()?;
    let destination = Destination::open(DestinationKind::S3, &target, identity.backup()).await?;
    let mut notices = Vec::new();
    let code = CatalogCode::new(Generation::new(9)?, &[7; 32])?;
    let exact = destination
        .exactly(Authority::Public, &code, |notice| notices.push(notice))
        .await?;
    assert!(exact.head.is_none());
    assert!(
        matches!(notices.as_slice(), [SelectionNotice::Unreadable(message)]
        if message.contains(&target) && message.ends_with(&name)),
        "{notices:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_given_up_bucket_head_keeps_coverage_until_its_late_arrival() -> Result<()> {
    use std::sync::atomic::AtomicBool;

    let mut fixture = Fixture::new()?;
    let (remote, _, root) = bucket(&fixture)?;
    let (disk, _) = fixture.disk("disk")?;
    fixture.initial_files(3)?;
    fixture.provision(remote).await?;
    fixture.provision(disk).await?;
    let first = format!("{root}/{}", head_name(1, 89, 1)?);
    let deny = Arc::new(AtomicBool::new(true));
    let deny_read = Arc::new(AtomicBool::new(false));
    mock::shared().0.add_hook({
        let prefix = format!("{root}/heads/");
        let first = first.clone();
        let deny = Arc::clone(&deny);
        let deny_read = Arc::clone(&deny_read);
        move |req, _| {
            ((req.method == "PUT" && req.key.starts_with(&prefix) && deny.load(Ordering::Relaxed))
                || (req.method == "GET" && req.key == first && deny_read.load(Ordering::Relaxed)))
            .then(|| mock::Answer::Reply(mock::Reply::error(403, "AccessDenied")))
        }
    });
    assert_eq!(acknowledged(&fixture.publish().await?, disk)?.0, 1);
    let bytes: Vec<u8> = fixture.db.query_one(
        "SELECT head FROM Format1PublicationHeads WHERE dest_id=?1 AND gen=1",
        [remote],
        |row| row.get(0),
    )?;
    fs::remove_dir_all(pending_stage(&fixture, remote)?)?;
    fixture.append(2)?;
    deny_read.store(true, Ordering::Relaxed);
    assert_eq!(acknowledged(&fixture.publish().await?, disk)?.0, 2);
    assert_eq!(fixture.floor(remote)?, 0);
    let still_pending: bool = fixture.db.query_one(
        "SELECT state='pending' FROM Format1PublicationHeads WHERE dest_id=?1 AND gen=1",
        [remote],
        |row| row.get(0),
    )?;
    assert!(still_pending, "The pending head's absence is uncertain");

    deny_read.store(false, Ordering::Relaxed);
    fixture.append(3)?;
    assert_eq!(acknowledged(&fixture.publish().await?, disk)?.0, 3);
    let (cancelled, pieces): (bool, i64) = fixture.db.query_one(
        "SELECT state='cancelled' AND sent AND head IS NULL,
                (SELECT count(*) FROM Format1PublicationPieces WHERE dest_id=?1 AND gen=1)
         FROM Format1PublicationHeads WHERE dest_id=?1 AND gen=1",
        [remote],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert!(cancelled && pieces > 0);

    mock::shared().0.state().objects.insert(first, bytes);
    deny.store(false, Ordering::Relaxed);
    let final_report = fixture.publish().await?;
    assert_eq!(acknowledged(&final_report, remote)?.0, 4);
    let (covered, pieces): (bool, i64) = fixture.db.query_one(
        "SELECT EXISTS(SELECT 1 FROM CatalogObjects WHERE dest_id=?1 AND kind='manifest' AND first_gen=1),
                (SELECT count(*) FROM Format1PublicationPieces WHERE dest_id=?1 AND gen=1)",
        [remote], |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!((covered, pieces), (true, 0));
    Ok(())
}
