use super::*;

use std::{
    collections::BTreeMap,
    io::{Seek as _, SeekFrom},
    os::unix::ffi::OsStrExt as _,
};

use crate::format1::{
    head::HEAD_LEN,
    image::{ImageFile, check_writer_images},
    manifest::ManifestMaps,
    marker::Marker,
    page_map::{MapKind, PAGE_SIZE, PageMap, PieceRecord},
    text::{SecretText, WriterCredential},
    tree::{DestinationId, Epoch, FounderRoot, Generation, Term, TermSalt},
    words::Words,
};

use super::super::publication::seal_with;

mod private_expiry;

struct Publisher {
    f: Fixture,
    writer: WriterCredential,
    marker: Marker,
    id: [u8; 32],
}

impl Publisher {
    fn new() -> Result<Self> {
        Self::with_fixture(Fixture::new()?)
    }

    fn with_fixture(mut f: Fixture) -> Result<Self> {
        let root = FounderRoot::from_words(Words::parse(SecretText::new(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art".to_owned(),
        ))?)?;
        let identity = root.identity()?;
        f.rows.founder = identity.recipient_key().as_bytes().to_vec();
        let id = identity.backup().as_bytes().try_into()?;
        let marker = Marker::new(DestinationId::parse(&[17; 16])?, identity);
        let writer = root.issue_writer(
            Term::new(2)?,
            TermSalt::parse(&[18; 32])?,
            Generation::new(1)?,
        )?;
        Ok(Self {
            f,
            writer,
            marker,
            id,
        })
    }

    fn meta(&self) -> Metadata<'_> {
        Metadata {
            backup_id: &self.id,
            ..META
        }
    }

    fn request<'a>(
        &'a self,
        generation: i64,
        previous: Option<&'a Baseline>,
    ) -> Result<PublicationRequest<'a>> {
        Ok(PublicationRequest {
            marker: &self.marker,
            writer: &self.writer,
            generation: Generation::new(u64::try_from(generation)?)?,
            epoch: Epoch::new(3)?,
            previous,
            now: generation,
            compact: false,
        })
    }

    fn publish(&self, request: &PublicationRequest<'_>) -> Result<(BuiltPair, CheckedPublication)> {
        self.f.catalog.build_images_checked(
            &self.f.files,
            &self.meta(),
            (request.now, request.compact),
            |db| stage_fixture(db, &self.f.rows),
            &mut |_, _, _| Ok(()),
            |db, files, fingerprints, revision| {
                super::super::publication::seal(db, files, fingerprints, revision, request)
            },
        )
    }
}

#[test]
fn bad_builder() -> Result<()> {
    let p = Publisher::new()?;
    let version = p.f.version()?;
    p.f.entry(1, b"entry", version, 0)?;
    let (_, previous) = p.publish(&p.request(1, None)?)?;
    p.f.version()?;
    for corrupt_attempts in [1, 2] {
        let request = p.request(2, Some(previous.baseline()))?;
        let mut attempts = 0;
        let mut manifests = Vec::new();
        let result = p.f.catalog.build_images_checked(
            &p.f.files,
            &p.meta(),
            (request.now, false),
            |db| stage_fixture(db, &p.f.rows),
            &mut |_, _, _| Ok(()),
            |db, files, fingerprints, revision| {
                attempts += 1;
                seal_with(
                    db,
                    files,
                    fingerprints,
                    revision,
                    &request,
                    |manifest, maps, slots, scratch| {
                        assert!(!p.f.current()?);
                        let mut wire = Vec::new();
                        manifest.encode(&mut wire)?;
                        manifests.push(manifest_salt(&wire)?);
                        if attempts <= corrupt_attempts {
                            let mut wrong_names = Vec::new();
                            let mut content = Vec::new();
                            maps.names().encode(&mut wrong_names)?;
                            maps.content().encode(&mut content)?;
                            // Produce an authenticated, structurally valid names map for
                            // a different digest. The reader must open the actual bytes.
                            *wrong_names.get_mut(8).context("Missing names digest")? ^= 1;
                            let wrong = ManifestMaps::new(
                                PageMap::decode(&wrong_names, MapKind::Names)?,
                                PageMap::decode(&content, MapKind::Content)?,
                            )?;
                            *manifest = p.writer.seal_manifest(
                                &p.marker,
                                request.generation,
                                request.epoch,
                                slots,
                                &wrong,
                                scratch,
                            )?;
                        }
                        Ok(())
                    },
                )
            },
        );
        assert_eq!(attempts, 2);
        assert_ne!(manifests.first(), manifests.last());
        assert_eq!(p.f.current()?, corrupt_attempts == 1);
        if corrupt_attempts == 1 {
            let (pair, _) = result?;
            assert!(pair.names.rebuilt && pair.content.rebuilt);
        } else {
            assert!(
                result
                    .err()
                    .context("Unexpected publication")?
                    .to_string()
                    .contains("Sealed manifest maps differ")
            );
            assert!(!p.f.files.join("names.db").exists());
        }
    }
    Ok(())
}

fn manifest_salt(encoded: &[u8]) -> Result<[u8; 32]> {
    Ok(encoded
        .get(41..73)
        .context("Missing manifest salt")?
        .try_into()?)
}

#[test]
fn stopped_after_sealing_rebuilds_with_fresh_keys() -> Result<()> {
    let root = tempfile::tempdir()?;
    let status = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "db::sqlite::images::tests::publication::sealed_crash_child",
            "--ignored",
        ])
        .env("BACKUP_SEALED_CRASH_ROOT", root.path())
        .status()?;
    assert_eq!(status.signal(), Some(libc::SIGKILL));
    let dir = fs::read_dir(root.path())?
        .next()
        .context("Missing child catalog")??
        .path();
    let p = Publisher::with_fixture(reopen(&dir)?)?;
    assert!(!p.f.current()?);
    let burned = fs::read(dir.join("burned"))?;
    let v = p.f.version()?;
    p.f.entry(1, b"after crash", v, 0)?;
    let (pair, mut next) = p.publish(&p.request(2, None)?)?;
    assert!(pair.names.rebuilt && pair.content.rebuilt);
    let mut wire = Vec::new();
    next.encode_manifest(&mut wire)?;
    let salt = manifest_salt(&wire)?;
    let keys = piece_key_hashes(next.maps());
    let (old_salt, old_keys) = burned
        .split_first_chunk::<32>()
        .context("Missing burned salt")?;
    assert_ne!(&salt, old_salt);
    assert!(
        old_keys
            .as_chunks::<32>()
            .0
            .iter()
            .all(|old| !keys.contains(old))
    );
    assert_eq!(fs::read_dir(&p.f.files)?.count(), 2);
    Ok(())
}

#[test]
#[ignore = "child process for the sealed publication crash test"]
fn sealed_crash_child() -> Result<()> {
    let root = std::env::var_os("BACKUP_SEALED_CRASH_ROOT").context("Missing crash root")?;
    let mut dir = temp_config_in(Path::new(&root))?;
    dir.disable_cleanup(true);
    let p = Publisher::with_fixture(Fixture::at(dir)?)?;
    let v = p.f.version()?;
    p.f.entry(1, b"before crash", v, 0)?;
    let request = p.request(1, None)?;
    p.f.catalog.build_images_checked(
        &p.f.files,
        &p.meta(),
        (request.now, false),
        |db| stage_fixture(db, &p.f.rows),
        &mut |_, _, _| Ok(()),
        |db, files, fingerprints, revision| {
            seal_with(
                db,
                files,
                fingerprints,
                revision,
                &request,
                |manifest, maps, _, _| {
                    let mut wire = Vec::new();
                    manifest.encode(&mut wire)?;
                    let mut burned = manifest_salt(&wire)?.to_vec();
                    burned.extend(piece_key_hashes(maps).into_iter().flatten());
                    fs::write(p.f.dir.path().join("burned"), burned)?;
                    rustix::process::kill_process(
                        rustix::process::getpid(),
                        rustix::process::Signal::KILL,
                    )?;
                    Ok(())
                },
            )
        },
    )?;
    unreachable!("sealed crash point was not reached")
}

fn piece_key_hashes(maps: &ManifestMaps) -> Vec<[u8; 32]> {
    maps.names()
        .pieces()
        .iter()
        .chain(maps.content().pieces())
        .map(|piece| *blake3::hash(piece.key().expose_secret()).as_bytes())
        .collect()
}

#[test]
fn working_comparison_checks_the_reassembled_rows() -> Result<()> {
    let p = Publisher::new()?;
    let version = p.f.version()?;
    p.f.entry(1, b"entry", version, 0)?;
    p.f.entry(1, b"still here", version, 0)?;
    let request = p.request(1, None)?;
    let result = p.f.catalog.build_images_checked(
        &p.f.files,
        &p.meta(),
        (request.now, false),
        |db| stage_fixture(db, &p.f.rows),
        &mut |_, _, _| Ok(()),
        |db, files, _, revision| {
            let path = files.path(ImageKind::Names);
            Connection::open(&path)?
                .execute("DELETE FROM Entries WHERE name=?", [b"entry".as_slice()])?;
            super::super::publication::seal(db, files, files.fingerprints()?, revision, &request)
        },
    );
    let error = result.err().context("Unexpected publication")?;
    assert!(error.to_string().contains("compare Entries"), "{error:#}");
    assert!(!p.f.current()?);
    Ok(())
}

#[test]
fn compaction_reseals_the_pair_and_encoding_can_be_retried() -> Result<()> {
    let p = Publisher::new()?;
    let old = p.f.version()?;
    let kept = p.f.version()?;
    for name in [b"private-a", b"private-b"] {
        let entry = p.f.entry(1, name, old, 0)?;
        p.f.end(entry, old)?;
    }
    p.f.entry(1, b"kept", kept, 0)?;
    let (_, first) = p.publish(&p.request(1, None)?)?;
    p.f.prune(old, 2)?;
    let request = p.request(2, Some(first.baseline()))?;
    let (pair, mut second) = p.publish(&request)?;
    assert!(pair.names.rebuilt && !pair.content.rebuilt);
    for (a, b) in [
        (first.maps().names(), second.maps().names()),
        (first.maps().content(), second.maps().content()),
    ] {
        for prior in a.pieces() {
            assert!(b.pieces().iter().all(|piece| piece.hash() != prior.hash()
                && piece.key().expose_secret() != prior.key().expose_secret()));
        }
    }
    let mut encoded = Vec::new();
    let mut retry = Vec::new();
    second.encode_manifest(&mut encoded)?;
    second.encode_manifest(&mut retry)?;
    assert_eq!(encoded, retry);
    assert_eq!(blake3::hash(&encoded), second.manifest().extent().hash());
    for piece in second.pieces() {
        encoded.clear();
        retry.clear();
        piece.encode(&mut encoded)?;
        piece.encode(&mut retry)?;
        assert_eq!(encoded, retry);
        assert!(piece.digest().is_of(&retry));
    }
    assert_eq!(fs::read_dir(&p.f.files)?.count(), 2);
    Ok(())
}

const PACK_BYTES: u64 = 43_008;
const REMOVED: &[u8] = b"private name left in an unused piece slot";

fn removed_name(p: &Publisher) -> Result<(i64, CheckedPublication)> {
    let old = p.f.version()?;
    let kept = p.f.version()?;
    let entry = p.f.entry(1, REMOVED, old, 0)?;
    p.f.end(entry, old)?;
    p.f.entry(1, b"kept", kept, 0)?;
    Ok((old, p.publish(&p.request(1, None)?)?.1))
}

fn piece_plain(
    publication: &CheckedPublication,
    piece: &PieceRecord,
    p: &Publisher,
) -> Result<Vec<u8>> {
    let scratch = tempfile::tempdir()?;
    let stored = publication
        .pieces()
        .find(|stored| &stored.digest().hash == piece.hash().as_bytes())
        .context("Missing original piece ciphertext")?;
    let mut wire = Vec::new();
    stored.encode(&mut wire)?;
    let mut plain = Vec::new();
    io::Read::read_to_end(
        &mut piece.open_piece(&wire, p.marker.identity().backup(), scratch.path())?,
        &mut plain,
    )?;
    Ok(plain)
}

fn contains_name(bytes: &[u8]) -> bool {
    bytes.windows(REMOVED.len()).any(|window| window == REMOVED)
}

fn check_unused_slots(
    p: &Publisher,
    pair: &BuiltPair,
    old: &CheckedPublication,
    next: &CheckedPublication,
) -> Result<()> {
    let names = fs::read(&pair.names.path)?;
    assert!(
        !contains_name(&names),
        "Removed name is still in the current image"
    );
    let pages = names.as_chunks::<{ PAGE_SIZE as usize }>().0;
    let mut reusable = false;
    let [old_names, old_content] = [old.maps().names(), old.maps().content()];
    let [names_map, content_map] = [next.maps().names(), next.maps().content()];
    for (prior, current) in [(old_names, names_map), (old_content, content_map)] {
        for piece in prior.pieces() {
            let inherited = current
                .pieces()
                .iter()
                .find(|item| item.hash() == piece.hash());
            let plain = piece_plain(old, inherited.unwrap_or(piece), p)?;
            if inherited.is_some() {
                assert!(
                    !contains_name(&plain),
                    "Removed name is readable in an unused slot of an inherited piece"
                );
            }
            if contains_name(&plain)
                && plain
                    .as_chunks::<{ PAGE_SIZE as usize }>()
                    .0
                    .iter()
                    .any(|page| !contains_name(page) && pages.contains(page))
            {
                reusable = true;
            }
        }
    }
    assert!(
        reusable,
        "The fixture must put a removed name beside a reusable page"
    );
    assert!(
        names_map
            .pieces()
            .iter()
            .chain(content_map.pieces())
            .all(|piece| {
                next.pieces()
                    .any(|stored| &stored.digest().hash == piece.hash().as_bytes())
            }),
        "Both maps must be sealed afresh"
    );
    Ok(())
}

fn check_older_baseline(p: &Publisher, old: &CheckedPublication) -> Result<()> {
    let (pair, next) = p.publish(&p.request(3, Some(old.baseline()))?)?;
    check_unused_slots(p, &pair, old, &next)?;
    assert!(!pair.names.rebuilt && !pair.content.rebuilt);
    Ok(())
}

#[test]
fn dropped_publication_still_invalidates_older_baselines() -> Result<()> {
    let p = Publisher::new()?;
    let (old, first) = removed_name(&p)?;
    p.f.prune(old, 2)?;
    let (pair, dropped) = p.publish(&p.request(2, Some(first.baseline()))?)?;
    assert!(pair.names.rebuilt && !pair.content.rebuilt);
    drop(dropped);
    check_older_baseline(&p, &first)
}

#[test]
fn rebuild_for_one_destination_invalidates_other_destinations() -> Result<()> {
    let p = Publisher::new()?;
    let (old, first) = removed_name(&p)?;
    p.f.prune(old, 2)?;
    let other = Marker::new(
        DestinationId::parse(&[19; 16])?,
        p.marker.identity().clone(),
    );
    let mut request = p.request(2, None)?;
    request.marker = &other;
    let (pair, _) = p.publish(&request)?;
    assert!(pair.names.rebuilt && !pair.content.rebuilt);
    check_older_baseline(&p, &first)
}

fn build_only(p: &Publisher, compact: bool) -> Result<BuiltPair> {
    build_fixture(
        &p.f.catalog,
        &p.f.lock,
        &p.f.files,
        &p.meta(),
        &p.f.rows,
        2,
        compact,
    )
}

#[test]
fn build_images_by_itself_invalidates_older_baselines() -> Result<()> {
    let p = Publisher::new()?;
    let (old, first) = removed_name(&p)?;
    p.f.prune(old, 2)?;
    let pair = build_only(&p, false)?;
    assert!(pair.names.rebuilt && !pair.content.rebuilt);
    check_older_baseline(&p, &first)
}

#[test]
fn lost_or_damaged_mark_invalidates_older_baselines() -> Result<()> {
    for damage in [
        "DELETE FROM ImageMark",
        "UPDATE ImageMark SET revision=1, rebuilt_revision=1",
        "UPDATE ImageMark SET rebuild_id=zeroblob(16)",
        "UPDATE ImageMark SET names_digest=zeroblob(32)",
    ] {
        let p = Publisher::new()?;
        // Publish at revision 2 so that the lost-mark case reuses the number.
        build_only(&p, false)?;
        let (old, first) = removed_name(&p)?;
        p.f.prune(old, 2)?;
        assert!(build_only(&p, true)?.names.rebuilt);
        p.f.db.execute_batch(damage)?;
        let pair = build_only(&p, false)?;
        assert!(pair.names.rebuilt && pair.content.rebuilt, "{damage}");
        build_only(&p, false)?;
        check_older_baseline(&p, &first)?;
    }
    Ok(())
}

#[test]
fn crash_boundaries_preserve_the_rebuild_barrier() -> Result<()> {
    for (index, boundary) in BOUNDARIES.into_iter().enumerate() {
        let root = tempfile::tempdir()?;
        let mut dir = temp_config_in(root.path())?;
        dir.disable_cleanup(true);
        let p = Publisher::with_fixture(Fixture::at(dir)?)?;
        let (old, first) = removed_name(&p)?;
        p.f.prune(old, 2)?;
        let path = p.f.dir.path().to_path_buf();
        drop(p);
        let status = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "db::sqlite::images::tests::publication::compaction_crash_child",
                "--ignored",
            ])
            .env("BACKUP_COMPACTION_CRASH_DIR", &path)
            .env("BACKUP_COMPACTION_CRASH_POINT", index.to_string())
            .status()?;
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{boundary:?}");
        let p = Publisher::with_fixture(reopen(&path)?)?;
        assert_eq!(
            p.f.current()?,
            matches!(boundary, Boundary::BeforeUnchecked | Boundary::Current)
        );
        let (pair, next) = p.publish(&p.request(3, Some(first.baseline()))?)?;
        check_unused_slots(&p, &pair, &first, &next)
            .with_context(|| format!("After crash at {boundary:?}"))?;
        // A repair that committed after the crash must persist the barrier too.
        check_older_baseline(&p, &first)?;
    }
    Ok(())
}

#[test]
#[ignore = "child process for the compaction crash test"]
fn compaction_crash_child() -> Result<()> {
    let path =
        std::env::var_os("BACKUP_COMPACTION_CRASH_DIR").context("Missing compaction directory")?;
    let i = std::env::var("BACKUP_COMPACTION_CRASH_POINT")?.parse::<usize>()?;
    let boundary = *BOUNDARIES.get(i).context("Missing compaction boundary")?;
    let p = Publisher::with_fixture(reopen(Path::new(&path))?)?;
    let request = p.request(2, None)?;
    p.f.catalog.build_images_checked(
        &p.f.files,
        &p.meta(),
        (2, true),
        |db| stage_fixture(db, &p.f.rows),
        &mut |phase, _, _| {
            if phase == boundary {
                rustix::process::kill_process(
                    rustix::process::getpid(),
                    rustix::process::Signal::KILL,
                )?;
            }
            Ok(())
        },
        |db, files, fingerprints, revision| {
            super::super::publication::seal(db, files, fingerprints, revision, &request)
        },
    )?;
    unreachable!("compaction crash point was not reached")
}

#[test]
fn local_sealing_error_keeps_the_pair_unchecked_and_does_not_retry() -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    for first_mismatch in [false, true] {
        let p = Publisher::new()?;
        let (pair, old) = p.publish(&p.request(p.f.version()?, None)?)?;
        let request = p.request(2, Some(old.baseline()))?;
        let paths = [&pair.names.path, &pair.content.path];
        let mut preserved = paths.map(|path| fs::metadata(path).map(|meta| meta.ino()));
        let mut attempts = 0;
        let result = p.f.catalog.build_images_checked(
            &p.f.files,
            &p.meta(),
            (request.now, false),
            |db| stage_fixture(db, &p.f.rows),
            &mut |_, _, _| Ok(()),
            |db, files, fingerprints, revision| {
                attempts += 1;
                seal_with(db, files, fingerprints, revision, &request, |_, _, _, _| {
                    if first_mismatch && attempts == 1 {
                        anyhow::bail!("Injected image mismatch");
                    }
                    if first_mismatch {
                        preserved = paths.map(|path| fs::metadata(path).map(|meta| meta.ino()));
                    }
                    Err(io::Error::from_raw_os_error(libc::ENOSPC).into())
                })
            },
        );
        let error = result.err().context("Disk-full publication succeeded")?;
        assert_eq!(
            error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error),
            Some(libc::ENOSPC)
        );
        assert_eq!(attempts, 1 + usize::from(first_mismatch));
        assert!(!p.f.current()?);
        for (path, inode) in paths.into_iter().zip(preserved) {
            assert_eq!(fs::metadata(path)?.ino(), inode?);
        }
        assert_eq!(fs::read_dir(&p.f.files)?.count(), 2);
    }
    Ok(())
}

#[test]
fn baseline_round_trip_keeps_the_same_upload_size() -> Result<()> {
    let p = Publisher::new()?;
    super::measure::seed_history(&p.f, 10_000)?;
    let old = p.publish(&p.request(1, None)?)?.1;
    super::measure::change_files(&p.f, 2, 10_000)?;
    let same_process = p.publish(&p.request(2, Some(old.baseline()))?)?.1;
    let binding = old.baseline().binding();
    let exported = old.baseline().export()?;
    drop(old);
    let loaded = Baseline::load(binding, exported.commitment(), exported.data())
        .context("Acknowledged baseline did not reload")?;
    let restored = p.publish(&p.request(2, Some(&loaded))?)?.1;
    let same_bytes = publication_bytes(&same_process);
    let restored_bytes = publication_bytes(&restored);
    assert!(
        same_bytes.abs_diff(restored_bytes) <= 1024,
        "{same_bytes} vs {restored_bytes}"
    );
    assert!(restored_bytes + PACK_BYTES < 100_000);
    let [names, content] = [same_process.maps().names(), same_process.maps().content()];
    for (same, map) in [
        (names, restored.maps().names()),
        (content, restored.maps().content()),
    ] {
        assert_eq!(same.digest(), map.digest());
        let inherited: Vec<_> = map
            .pieces()
            .iter()
            .filter(|piece| {
                !restored
                    .pieces()
                    .any(|staged| &staged.digest().hash == piece.hash().as_bytes())
            })
            .collect();
        assert!(!inherited.is_empty());
        assert!(
            inherited
                .iter()
                .all(|piece| same.pieces().iter().any(|prior| prior.same_record(piece)))
        );
    }
    Ok(())
}

#[test]
fn bad_baselines_cost_a_fresh_seal() -> Result<()> {
    let p = Publisher::new()?;
    p.f.version()?;
    let old = p.publish(&p.request(1, None)?)?.1;
    let binding = old.baseline().binding();
    let exported = old.baseline().export()?;
    let data = exported.data();
    let mut wrong_key = zeroize::Zeroizing::new(data.names_map.to_vec());
    *wrong_key
        .get_mut(76 + 32 + 8 + 2)
        .context("Missing piece key")? ^= 1;
    let mut wrong_binding = binding;
    wrong_binding.manifest.destination = DestinationId::parse(&[21; 16])?;
    for (binding, data) in [
        (
            binding,
            BaselineData {
                names_map: &wrong_key,
                ..data
            },
        ),
        (
            binding,
            BaselineData {
                content_map: data.content_map.get(1..).context("Missing content map")?,
                ..data
            },
        ),
        (
            binding,
            BaselineData {
                names_slots: &[],
                ..data
            },
        ),
        (
            binding,
            BaselineData {
                content_slots: data
                    .content_slots
                    .get(1..)
                    .context("Missing content slots")?,
                ..data
            },
        ),
        (
            binding,
            BaselineData {
                revision: data.revision + 1,
                ..data
            },
        ),
        (wrong_binding, data),
    ] {
        let loaded = Baseline::load(binding, exported.commitment(), data);
        assert!(loaded.is_none());
        let (pair, next) = p.publish(&p.request(2, loaded.as_ref())?)?;
        assert!(!pair.names.rebuilt && !pair.content.rebuilt);
        assert_eq!(
            next.pieces().count(),
            next.maps().names().pieces().len() + next.maps().content().pieces().len()
        );
    }
    Ok(())
}

#[test]
fn bounded_history() -> Result<()> {
    let p = Publisher::new()?;
    let mut previous = None;
    let mut inventory = BTreeMap::new();
    let mut snapshots = Vec::new();
    for n in 1_i64..=40 {
        let v = p.f.version()?;
        let mut name = format!("file-{:02}", n % 11).into_bytes();
        name.push(0xff);
        if let Some((old, _)) = inventory.remove(&name) {
            p.f.end(old, v - 1)?;
        }
        if n < 11 || n % 3 != 0 {
            let entry = p.f.entry(1, &name, v, 0)?;
            let hash = *blake3::hash(&n.to_be_bytes()).as_bytes();
            let chunk = single_chunk(&p.f.db, entry, &hash)?;
            let enc = encoding(&p.f.db, chunk, 4096)?;
            pack(&p.f.db, &[(enc, 4112)])?;
            inventory.insert(name, (entry, hash));
        }
        snapshots.push(inventory.clone());
        let (pair, checked) =
            p.publish(&p.request(v, previous.as_ref().map(CheckedPublication::baseline))?)?;
        if previous.is_some() {
            assert!(!pair.names.rebuilt && !pair.content.rebuilt);
        }
        previous = Some(checked);
    }
    let checked = previous.context("Missing last publication")?;
    let scratch = tempfile::tempdir()?;
    let [names, content] = ["names.db", "content.db"].map(|name| scratch.path().join(name));
    for (kind, path) in KINDS.into_iter().zip([&names, &content]) {
        let mut input = checked.checked_image(kind);
        input.seek(SeekFrom::Start(0))?;
        io::copy(&mut input, &mut fs::File::create(path)?)?;
    }
    let pair = check_writer_images(
        ImageFile {
            path: &names,
            digest: *checked.maps().names().digest().as_bytes(),
        },
        ImageFile {
            path: &content,
            digest: *checked.maps().content().digest().as_bytes(),
        },
        scratch.path(),
        p.id,
    )?;
    for (version, expected) in (1..).zip(snapshots) {
        let mut entries = pair.names().entries(version)?;
        let actual: BTreeMap<_, _> = entries
            .rows()
            .map(|entry| {
                let entry = entry?;
                let content = entry.content_id.context("Missing entry content")?;
                let mut chunks = pair.chunks(content)?;
                let mut chunks = chunks.rows();
                let chunk = chunks.next().context("Missing file chunk")??;
                assert_eq!((chunk.offset, chunk.size), (0, 4096));
                assert!(chunks.next().is_none());
                let mut locations = pair.locations(chunk.id)?;
                assert_eq!(locations.rows().collect::<Result<Vec<_>, _>>()?.len(), 1);
                Ok((entry.name.as_bytes().to_vec(), (entry.id, chunk.hash)))
            })
            .collect::<Result<_>>()?;
        assert_eq!(actual, expected, "version {version}");
    }
    Ok(())
}

fn single_chunk(db: &Connection, entry: i64, hash: &[u8; 32]) -> Result<i64> {
    let chunk: i64 = db.query_one(
        "INSERT INTO Chunks(hash,size) VALUES(?,4096) RETURNING chunk_id",
        [hash],
        |r| r.get(0),
    )?;
    let content: i64 = db.query_one(
        "INSERT INTO Contents(form,chunk_id,size,chunks,profile)
         VALUES(1,?,4096,1,1) RETURNING content_id",
        [chunk],
        |r| r.get(0),
    )?;
    db.execute(
        "UPDATE Entries SET content_id=?,size=4096 WHERE entry_id=?",
        params![content, entry],
    )?;
    Ok(chunk)
}

#[test]
fn publication_refuses_unacknowledged_loss() -> Result<()> {
    let p = Publisher::new()?;
    let version = p.f.version()?;
    let entry = p.f.entry(1, b"entry", version, 0)?;
    let chunk = single_chunk(&p.f.db, entry, &[23; 32])?;
    let error = p
        .publish(&p.request(1, None)?)
        .err()
        .context("Unexpected publication")?;
    assert!(
        error.to_string().contains("no location or accepted loss"),
        "{error:#}"
    );
    assert!(!p.f.current()?);
    p.f.db
        .execute("INSERT INTO LostChunks VALUES (?,42)", [chunk])?;
    let (pair, _) = p.publish(&p.request(2, None)?)?;
    assert_eq!(
        number(&pair.content, "SELECT accepted_at FROM LostChunks")?,
        42
    );
    Ok(())
}

fn publication_bytes(publication: &CheckedPublication) -> u64 {
    publication
        .pieces()
        .map(|piece| piece.digest().len)
        .sum::<u64>()
        + publication.manifest().extent().length()
        + HEAD_LEN as u64
}

#[derive(Default)]
struct Measurement {
    samples: Vec<u64>,
    pieces: usize,
    slots: usize,
    evictions: usize,
    piece_evictions: usize,
    slot_evictions: usize,
}

impl Measurement {
    fn record(&mut self, next: &CheckedPublication) {
        for evictions in next.evictions {
            self.evictions += evictions.total;
            self.piece_evictions += evictions.pieces;
            self.slot_evictions += evictions.slots;
        }
        self.pieces = 0;
        self.slots = 0;
        for map in [next.maps().names(), next.maps().content()] {
            self.pieces += map.pieces().len();
            self.slots += map
                .pieces()
                .iter()
                .map(|piece| usize::from(piece.pages()))
                .sum::<usize>();
        }
    }

    fn print(&self, version: i64) {
        println!(
            "version {version}, pieces {}, slots {}, evictions {} (piece bound {}, slot bound {})",
            self.pieces, self.slots, self.evictions, self.piece_evictions, self.slot_evictions
        );
    }
}

#[test]
#[ignore = "measure continuous sealed uploads through both eviction bounds"]
fn measure_history() -> Result<()> {
    const FILES: i64 = 10_000;
    const SAMPLES: usize = 31;
    let p = Publisher::new()?;
    super::measure::seed_history(&p.f, FILES)?;
    let (_, mut old) = p.publish(&p.request(1, None)?)?;
    println!(
        "version 1, {FILES} files, dense seal {} bytes",
        publication_bytes(&old)
    );
    let mut measurement = Measurement::default();
    let mut steady_from = None;
    for v in 2..=3650 {
        super::measure::change_files(&p.f, v, FILES)?;
        let export = old.baseline().export()?;
        let baseline = Baseline::load(old.baseline().binding(), export.commitment(), export.data())
            .context("Measurement baseline did not reload")?;
        let (pair, next) = p.publish(&p.request(v, Some(&baseline))?)?;
        assert!(!pair.names.rebuilt && !pair.content.rebuilt);
        measurement.record(&next);
        if steady_from.is_some() {
            measurement.samples.push(publication_bytes(&next));
        } else if measurement.piece_evictions > 0 && measurement.slot_evictions > 0 {
            steady_from = Some(v);
            measurement.print(v);
        } else if v % 25 == 0 {
            measurement.print(v);
        }
        if measurement.samples.len() == SAMPLES {
            measurement.print(v);
            let dense = p.publish(&p.request(v + 1, None)?)?.1;
            println!(
                "dense seal of version {v}, {} bytes",
                publication_bytes(&dense)
            );
            measurement.samples.sort_unstable();
            let median = *measurement
                .samples
                .get(SAMPLES / 2)
                .context("Missing median")?;
            let maximum = *measurement.samples.last().context("Missing maximum")?;
            println!(
                "{SAMPLES} appends after version {}, median {median} bytes, highest {maximum} bytes; with pack median {}, highest {}",
                steady_from.context("Both bounds have not forced evictions")?,
                median + PACK_BYTES,
                maximum + PACK_BYTES,
            );
            return Ok(());
        }
        old = next;
    }
    anyhow::bail!("Both bounds and the sampling window were not reached")
}

mod grants;
