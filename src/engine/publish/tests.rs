use super::*;
use crate::{
    db::sqlite::{CreditedPublication, PagedPublication},
    engine::{
        catalog_pages::{
            ManifestAt,
            head::Head as PagedHead,
            manifest::{Image, Run, seal_manifest},
            seal_piece,
            state::{Page, encode},
        },
        create::{CreateBackupRequest, created},
        lock::CatalogLock,
        testing::{TempRoot, set_destinations},
        wkey,
    },
    storage::{BlobStore, Generation, Namespace, ObjectKey, spool::Spooled},
    utils::hash::BlobDigest,
};
use std::os::unix::fs::symlink;

async fn credited_evidence(
    at: (&Path, &str),
    scratch: &Scratch,
    credit: CreditedPublication,
) -> Evidence {
    match state::credited_closure(at, scratch, credit).await {
        Evidence::Valid(_) => Evidence::Valid(()),
        Evidence::Lost => Evidence::Lost,
        Evidence::Unread(err) => Evidence::Unread(err),
    }
}

fn keep_state(
    directory: &PublicationDir,
    dest: i64,
    generation: u64,
    state: &Spooled,
) -> Result<()> {
    let path = state::state_path(directory, dest, generation);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    state.write_to(&mut file)?;
    file.sync_all()?;
    sync_directory(&directory.path)
}

/// Leave a real paged head and its objects, with local state recorded as a
/// pending attempt or as credit. The image itself is only a page fixture.
pub(in crate::engine) async fn stage_paged(
    config: &Path,
    generation: u64,
    acknowledge: bool,
) -> Result<(PagedPublication, PathBuf)> {
    let lock = Arc::new(CatalogLock::try_acquire(config, "t")?);
    let catalog = SqliteCatalog::open(&config.join("t.db"))?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no destination"))?;
    let recipient = catalog.public_key()?;
    let namespace = Namespace::of(&recipient);
    let scratch = Scratch::new(config);
    let version = u64::try_from(
        catalog
            .latest_version()?
            .ok_or_else(|| anyhow!("no version"))?,
    )?;
    let ident = dest.ident.ok_or_else(|| anyhow!("no marker"))?;
    let numbered = Generation::new(generation)?;
    let key = wkey::cached_keys(config, "t")?.catalog_key;
    let image_bytes = vec![5; 4096];
    let image = Image {
        pages: 1,
        digest: *blake3::hash(&image_bytes).as_bytes(),
    };
    let (piece, sealed_piece) = seal_piece(&image_bytes, &[recipient], &namespace, &scratch)?;
    let sealed_manifest = seal_manifest(
        image,
        &[piece],
        1,
        [Ok(Run {
            piece: 0,
            slot: 0,
            count: 1,
        })],
        &[recipient],
        ManifestAt {
            namespace: &namespace,
            destination: ident,
            generation: numbered,
        },
        &scratch,
    )?;
    let manifest = sealed_manifest.digest();
    let image_commitment = PagedHead::commit_image(&key, numbered, &image.digest);
    let head = PagedHead {
        generation: numbered,
        version,
        destination: ident,
        manifest,
        image_commitment,
    }
    .encode(&key, &[])?;
    let bytes = Spooled::of(encode_fixture_state(
        manifest,
        piece,
        image.digest,
        &scratch,
    )?);
    let publication = PagedPublication {
        dest_id: dest.id,
        head: *blake3::hash(&head).as_bytes(),
        manifest,
        state_digest: bytes.digest().hash,
        base: None,
    };
    let directory = PublicationDir::open(config, "t", true)?
        .ok_or_else(|| anyhow!("no publication directory"))?;
    let path = state::state_path(&directory, dest.id, generation);
    let recorder = Recorder::new(catalog, lock);
    recorder
        .call(move |records| {
            records.record_paged_publication(
                reserve(records, generation)?,
                version,
                &image_commitment,
                &[publication],
            )?;
            keep_state(&directory, dest.id, generation, &bytes)
        })
        .await?;
    let store =
        Store::open(dest.kind, &dest.target, &namespace)?.ok_or_else(|| anyhow!("no store"))?;
    store
        .create_spooled(&ObjectKey::CatalogPiece(piece.sealed), &sealed_piece)
        .await?;
    store
        .create_spooled(&ObjectKey::CatalogManifest(manifest), &sealed_manifest)
        .await?;
    store
        .create_spooled(&ObjectKey::Head(numbered), &Spooled::of(head))
        .await?;
    if acknowledge {
        let pieces = [Ok(piece.sealed)].into_iter();
        recorder
            .call(move |db| db.acknowledge(generation, dest.id, &publication.head, pieces))
            .await?;
    }
    Ok((publication, path))
}

fn reserve(
    catalog: &SqliteCatalog,
    generation: u64,
) -> Result<crate::db::sqlite::PublicationReservation> {
    let reservation = catalog
        .reserve_paged_generation(generation - 1)?
        .ok_or_else(|| anyhow!("no generation left"))?;
    assert_eq!(reservation.generation(), generation);
    Ok(reservation)
}

fn encode_fixture_state(
    manifest: BlobDigest,
    piece: crate::engine::catalog_pages::Piece,
    hash: [u8; 32],
    scratch: &Scratch,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    encode(
        &mut bytes,
        manifest,
        1,
        &[piece],
        [Ok(Page {
            hash,
            piece: 0,
            slot: 0,
        })],
        scratch,
    )?;
    Ok(bytes)
}

fn test_publication(dest_id: i64, byte: u8) -> PagedPublication {
    PagedPublication {
        dest_id,
        head: [byte; 32],
        manifest: BlobDigest {
            len: 500,
            hash: [byte; 32],
        },
        state_digest: [byte; 32],
        base: None,
    }
}

#[tokio::test]
async fn publication_state_requires_its_exact_bytes_and_layout() -> Result<()> {
    use crate::engine::catalog_pages::{Piece, state::State};

    let tmp = TempRoot::new()?;
    let scratch = Scratch::new(tmp.path());
    let Some(directory) = PublicationDir::open(tmp.path(), "t", true)? else {
        return Err(anyhow!("no publication directory"));
    };
    let mut a = test_publication(1, 1);
    let mut b = test_publication(2, 2);
    let piece = Piece {
        sealed: BlobDigest {
            len: 512,
            hash: [3; 32],
        },
        pages: 1,
    };
    let page = Page {
        hash: [4; 32],
        piece: 0,
        slot: 0,
    };
    let credit = |publication: PagedPublication| crate::db::sqlite::CreditedPublication {
        dest_id: publication.dest_id,
        generation: 1,
        head: publication.head,
        manifest: publication.manifest,
        state_digest: publication.state_digest,
        fresh_required: false,
    };
    let at = (tmp.path(), "t");
    assert!(matches!(
        credited_evidence(at, &scratch, credit(a)).await,
        Evidence::Lost
    ));
    let state_bytes = |publication: PagedPublication| -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        encode(
            &mut bytes,
            publication.manifest,
            1,
            &[piece],
            [Ok(page)],
            &scratch,
        )?;
        Ok(bytes)
    };
    let a_bytes = state_bytes(a)?;
    let b_bytes = state_bytes(b)?;
    let a_state = Spooled::of(a_bytes.clone());
    a.state_digest = a_state.digest().hash;
    b.state_digest = *blake3::hash(&b_bytes).as_bytes();
    let state = State::open(a_state.clone(), a.state_digest, a.manifest, &scratch)?;
    assert_eq!(state.pieces().collect::<Result<Vec<_>>>()?, &[piece]);
    assert_eq!(state.pages().collect::<Result<Vec<_>>>()?, vec![page]);
    let lock = Arc::new(CatalogLock::try_acquire(tmp.path(), "t")?);
    let catalog = SqliteCatalog::initialize(&tmp.path().join("t.db"))?;
    let recorder = Recorder::new(catalog, lock);
    recorder.call_inline(|_| keep_state(&directory, a.dest_id, 1, &a_state))?;
    assert!(matches!(
        credited_evidence(at, &scratch, credit(a)).await,
        Evidence::Valid(())
    ));
    let a_path = state::state_path(&directory, a.dest_id, 1);
    let b_path = state::state_path(&directory, b.dest_id, 1);
    fs::write(&a_path, b_bytes)?;
    fs::write(&b_path, a_bytes.clone())?;
    for swapped in [a, b] {
        assert!(matches!(
            credited_evidence(at, &scratch, credit(swapped)).await,
            Evidence::Lost
        ));
    }
    // A matching anchor still requires a valid page map.
    let mut malformed = a_bytes;
    malformed.pop();
    malformed.push(1);
    a.state_digest = *blake3::hash(&malformed).as_bytes();
    fs::write(&a_path, malformed)?;
    assert!(matches!(
        credited_evidence(at, &scratch, credit(a)).await,
        Evidence::Lost
    ));
    fs::remove_file(&a_path)?;
    symlink(&b_path, &a_path)?;
    assert!(matches!(
        credited_evidence(at, &scratch, credit(a)).await,
        Evidence::Lost
    ));
    Ok(())
}

#[tokio::test]
async fn publication_state_spill_failure_is_unread() -> Result<()> {
    use crate::{
        db::sqlite::CreditedPublication,
        engine::catalog_pages::{PIECE_PAGES, Piece},
        storage::spool::SPOOL_MEMORY,
    };
    use std::io::Write as _;

    let tmp = TempRoot::new()?;
    let scratch_dir = tmp.path().join("scratch");
    fs::create_dir(&scratch_dir)?;
    let scratch = Scratch::ready(&scratch_dir)?;
    let directory = PublicationDir::open(tmp.path(), "t", true)?
        .ok_or_else(|| anyhow!("no publication directory"))?;
    let publication = test_publication(1, 1);
    let path = state::state_path(&directory, publication.dest_id, 1);
    let pieces: Vec<_> = (0..110_u8)
        .map(|byte| Piece {
            sealed: BlobDigest {
                hash: [byte; 32],
                len: 512,
            },
            pages: PIECE_PAGES,
        })
        .collect();
    let pages = (0..u32::try_from(pieces.len())?).flat_map(|piece| {
        (0..PIECE_PAGES).map(move |slot| {
            Ok(Page {
                hash: [4; 32],
                piece,
                slot,
            })
        })
    });
    let mut bytes = Vec::new();
    encode(
        &mut bytes,
        publication.manifest,
        u32::try_from(pieces.len())? * u32::from(PIECE_PAGES),
        &pieces,
        pages,
        &scratch,
    )?;
    assert!(bytes.len() > SPOOL_MEMORY);
    fs::write(&path, &bytes)?;
    let credit = CreditedPublication {
        dest_id: publication.dest_id,
        generation: 1,
        head: publication.head,
        manifest: publication.manifest,
        state_digest: *blake3::hash(&bytes).as_bytes(),
        fresh_required: false,
    };
    let at = (tmp.path(), "t");
    assert!(matches!(
        credited_evidence(at, &scratch, credit).await,
        Evidence::Valid(())
    ));
    fs::remove_dir(scratch_dir)?;
    assert!(
        matches!(credited_evidence(at, &scratch, credit).await, Evidence::Unread(err)
        if err.downcast_ref::<io::Error>().is_some_and(|err| err.kind() == io::ErrorKind::NotFound))
    );
    // A valid header with the wrong file length is rejected before it can spill.
    fs::OpenOptions::new()
        .append(true)
        .open(path)?
        .write_all(b"x")?;
    assert!(matches!(
        credited_evidence(at, &scratch, credit).await,
        Evidence::Lost
    ));
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "The test checks cleanup before and after successive destination edits"
)]
fn publication_state_follows_its_marker_and_layout_and_cleans_up_per_destination() -> Result<()> {
    let tmp = TempRoot::new()?;
    let [a, b] = ["a", "b"].map(|name| tmp.path().join(name));
    created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".to_string(),
        config_dir: tmp.path().to_path_buf(),
        directories: Vec::new(),
        files: Vec::new(),
        destinations: [&a, &b]
            .map(|path| path.to_string_lossy().into_owned())
            .to_vec(),
    })?;
    let db = tmp.path().join("t.db");
    let catalog = SqliteCatalog::open(&db)?;
    let raw = rusqlite::Connection::open(&db)?;
    raw.execute(
        "INSERT INTO Versions (scanned_at, completed_at, created_gen, needs_gen, system)
         VALUES (1, 1, 1, 1, 'linux')",
        [],
    )?;
    let configured = catalog.destinations()?;
    let [first, second] = configured.as_slice() else {
        return Err(anyhow!("expected two destinations"));
    };
    let (one, two) = (
        test_publication(first.id, 1),
        test_publication(second.id, 2),
    );
    let ident = first.ident.ok_or_else(|| anyhow!("no marker"))?;
    record(&catalog, 1, &[one, two])?;
    catalog.acknowledge(1, first.id, &one.head, std::iter::empty())?;
    let detach_as = |layout| -> Result<()> {
        let target = crate::storage::DestinationKind::detached_target_of(layout, &ident);
        raw.execute(
            "UPDATE Destinations SET kind = 'detached', target = ?1 WHERE dest_id = ?2",
            rusqlite::params![target, first.id],
        )?;
        Ok(())
    };
    let add = || {
        crate::engine::edit::edit(crate::engine::edit::EditBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: tmp.path().to_path_buf(),
            add_directories: Vec::new(),
            add_files: Vec::new(),
            add_destinations: vec![first.target.clone()],
            remove_directories: Vec::new(),
            remove_files: Vec::new(),
            remove_destinations: Vec::new(),
            remove_destination_ids: Vec::new(),
            size_limits: Vec::new(),
            version_edits: Vec::new(),
            ask_phrase: None,
        })
    };
    detach_as(crate::storage::DestinationKind::S3)?;
    let Err(refused) = add() else {
        return Err(anyhow!("wrong layout was admitted"));
    };
    assert!(refused.to_string().contains("which was an S3 destination"));
    detach_as(crate::storage::DestinationKind::Filesystem)?;
    add()?;
    let restored = catalog.destinations()?;
    assert!(restored.iter().any(|row| row.id == first.id
        && row.ident == Some(ident)
        && row.target == first.target
        && row.heads.floor == Some((1, one.head))));
    assert_eq!(
        catalog
            .credited_publications()?
            .first()
            .map(|credit| credit.state_digest),
        Some(one.state_digest)
    );
    let Some(directory) = PublicationDir::open(tmp.path(), "t", true)? else {
        return Err(anyhow!("no publication directory"));
    };
    record(&catalog, 2, &[test_publication(first.id, 3)])?;
    let dropped = state::state_path(&directory, first.id, 1);
    let dropped_pending = state::state_path(&directory, first.id, 2);
    let dropped_manifest = directory.path.join(format!("2.{}.manifest", first.id));
    let kept = state::state_path(&directory, second.id, 1);
    let kept_manifest = directory.path.join(format!("1.{}.manifest", second.id));
    let shared_piece = directory.path.join("shared.piece");
    for path in [
        &dropped,
        &dropped_pending,
        &dropped_manifest,
        &kept,
        &kept_manifest,
        &shared_piece,
    ] {
        fs::write(path, b"kept bytes")?;
    }
    set_destinations(tmp.path(), "t", &[&b])?;
    assert!(!dropped.exists() && !dropped_pending.exists() && !dropped_manifest.exists());
    assert!(kept.exists() && kept_manifest.exists() && shared_piece.exists());
    assert_eq!(catalog.credited_publications()?, []);
    assert_eq!(
        catalog
            .pending_paged_publications()?
            .first()
            .map(|at| at.publication),
        Some(two)
    );
    Ok(())
}

fn record(catalog: &SqliteCatalog, generation: u64, heads: &[PagedPublication]) -> Result<()> {
    catalog.record_paged_publication(reserve(catalog, generation)?, 1, &[8; 32], heads)
}
