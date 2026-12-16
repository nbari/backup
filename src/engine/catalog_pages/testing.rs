//! Put a planned image on a test destination through the real store contract.

use super::{
    ManifestAt, Piece,
    head::Head,
    plan::{Frozen, Plans, SealedPlan},
    state::State,
};
use crate::{
    db::sqlite::SqliteCatalog,
    storage::{
        BlobStore, Generation, Namespace, ObjectKey,
        spool::{Scratch, Spooled},
    },
    utils::crypto::{BackupKeys, backup_keys},
};
use anyhow::{Context as _, Result};
use bip39::{Language, Mnemonic};
use std::{fs::File, io, path::Path};

pub(crate) fn keys(phrase: &str) -> Result<BackupKeys> {
    backup_keys(&Mnemonic::parse_in_normalized(Language::English, phrase)?)
}

pub(crate) fn snapshot(cfg: &Path, path: &Path) -> Result<()> {
    SqliteCatalog::open_to_read(&cfg.join("t.db"))?.paged_snapshot_into(path)
}

pub(crate) async fn publish(
    store: &impl BlobStore,
    snapshot: &Path,
    (keys, destination): (&BackupKeys, [u8; 16]),
    (generation, version): (u64, u64),
    baseline: Option<&State>,
) -> Result<(Head, State)> {
    publish_after_hash(
        store,
        snapshot,
        (keys, destination),
        (generation, version),
        baseline,
        || Ok(()),
    )
    .await
}

pub(crate) async fn publish_after_hash(
    store: &impl BlobStore,
    snapshot: &Path,
    (keys, destination): (&BackupKeys, [u8; 16]),
    (generation, version): (u64, u64),
    baseline: Option<&State>,
    after_hash: impl FnOnce() -> Result<()>,
) -> Result<(Head, State)> {
    let dir = tempfile::tempdir_in(snapshot.parent().context("snapshot has no parent")?)?;
    let scratch = Scratch::ready(dir.path())?;
    let namespace = Namespace::of(&keys.public_key);
    let generation = Generation::new(generation)?;
    let at = ManifestAt {
        namespace: &namespace,
        destination,
        generation,
    };
    let frozen = Frozen::hash(File::open(snapshot)?, &scratch)?;
    after_hash()?;
    let piece_path = |piece: Piece| dir.path().join(hex::encode(piece.sealed.hash));
    let plans = Plans::build(
        &frozen,
        &[baseline],
        &keys.public_key,
        &namespace,
        &scratch,
        |piece, bytes| {
            bytes.write_to(&mut File::create_new(piece_path(piece))?)?;
            Ok(())
        },
    )?;
    let SealedPlan {
        manifest, state, ..
    } = plans.finish(0, &keys.public_key, at, &scratch)?;
    let manifest_digest = manifest.digest();
    let state_digest = state.digest().hash;
    let state = State::open(state, state_digest, manifest_digest)?;
    for piece in state.pieces() {
        match File::open(piece_path(*piece)) {
            Ok(mut file) => {
                let mut bytes = scratch.spool();
                io::copy(&mut file, &mut bytes)?;
                store
                    .create_spooled(&ObjectKey::CatalogPiece(piece.sealed), &bytes.finish())
                    .await?;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }
    let head = Head {
        generation,
        version,
        destination,
        manifest: manifest_digest,
        image_commitment: Head::commit_image(&keys.catalog_key, generation, &plans.image().digest),
    };
    store
        .create_spooled(&ObjectKey::CatalogManifest(manifest_digest), &manifest)
        .await?;
    store
        .create_spooled(
            &ObjectKey::Head(generation),
            &Spooled::of(head.encode(&keys.catalog_key)?),
        )
        .await?;
    Ok((head, state))
}

pub(crate) async fn publish_latest(
    store: &impl BlobStore,
    cfg: &Path,
    phrase: &str,
    generation: u64,
) -> Result<()> {
    let keys = keys(phrase)?;
    let marker = store
        .get_whole(
            &ObjectKey::Marker,
            crate::engine::published::MARKER_LEN as u64,
        )
        .await?;
    let destination = crate::engine::published::read_marker(&keys.catalog_key, &marker)?;
    let catalog = SqliteCatalog::open_to_read(&cfg.join("t.db"))?;
    let version = u64::try_from(catalog.latest_version()?.context("no version")?)?;
    let stage = tempfile::tempdir_in(cfg)?;
    let snapshot = stage.path().join("snapshot");
    catalog.paged_snapshot_into(&snapshot)?;
    publish(
        store,
        &snapshot,
        (&keys, destination),
        (generation, version),
        None,
    )
    .await?;
    Ok(())
}
