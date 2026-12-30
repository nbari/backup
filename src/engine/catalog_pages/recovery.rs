//! Assemble a checked image from a single destination's closure.

use super::{ManifestAt, PAGE_SIZE, Piece, head::Head, manifest::Manifest, open_piece, work::Work};
use crate::{
    engine::progress::{Phase, Progress},
    storage::{
        BlobCopy, BlobStore, Namespace, ObjectKey, SinkFailed, read_object,
        spool::{Scratch, Spooled},
    },
    utils::{
        crypto::Identity,
        hash::{BlobDigest, BlobDigester},
    },
};
use anyhow::{Context as _, Result, anyhow, ensure};
use rusqlite::{Connection, params};
use std::{fs::File, io, os::unix::fs::FileExt as _};
use x25519_dalek::StaticSecret;

const SCHEMA: &str = "
    CREATE TABLE Runs (
        piece INTEGER NOT NULL,
        page INTEGER NOT NULL,
        slot INTEGER NOT NULL,
        count INTEGER NOT NULL,
        PRIMARY KEY (piece, page)
    ) WITHOUT ROWID;";

#[cfg(test)]
pub(in crate::engine) struct PiecePause {
    pub started: tokio::sync::Notify,
    pub resume: tokio::sync::Notify,
}

#[cfg(test)]
tokio::task_local! {
    pub(in crate::engine) static READER_PIECE_PAUSE: std::sync::Arc<PiecePause>;
}

pub(crate) async fn assemble(
    store: &impl BlobStore,
    head: Head,
    identity: &Identity,
    private_key: &StaticSecret,
    scratch: &Scratch,
    file: File,
) -> Result<File> {
    let (file, _) =
        assemble_reporting(store, head, identity, private_key, scratch, file, None).await?;
    Ok(file)
}

pub(crate) async fn assemble_reporting(
    store: &impl BlobStore,
    head: Head,
    identity: &Identity,
    private_key: &StaticSecret,
    scratch: &Scratch,
    mut file: File,
    progress: Option<&Progress>,
) -> Result<(File, Manifest)> {
    if let Some(progress) = progress {
        progress.start(Phase::Recover, None, None);
    }
    let namespace = Namespace::of(&identity.public_key);
    let manifest = open_manifest(store, head, private_key, &namespace, scratch).await?;
    let image = manifest.image();
    let size = u64::from(image.pages) * u64::from(PAGE_SIZE);
    if let Some(progress) = progress {
        progress.totals(Some(manifest.pieces().len() as u64), Some(size));
    }
    let grouped = group_runs(&manifest, scratch)?;
    for (index, piece) in manifest.pieces().enumerate() {
        let piece = piece?;
        let sealed = fetch(
            store,
            ObjectKey::CatalogPiece(piece.sealed),
            piece.sealed,
            scratch,
        )
        .await?;
        let plain = open_piece(&sealed, piece, private_key, &namespace, scratch)?;
        let staged = place(&grouped.db, &file, index, piece, &plain)?;
        if let Some(progress) = progress {
            progress.advance(1, staged);
        }
    }
    if let Some(progress) = progress {
        progress.show(Phase::Idle);
    }
    ensure!(
        file.metadata().map_err(SinkFailed)?.len() == size,
        "recovered catalog image length differs"
    );
    let mut digest = BlobDigester::default();
    io::copy(&mut file, &mut digest).map_err(SinkFailed)?;
    let digest = digest.digest();
    ensure!(
        digest.len == size && digest.hash == image.digest,
        "recovered catalog image digest differs"
    );
    head.verify_image(&identity.catalog_key, &digest.hash)?;
    Ok((file, manifest))
}

pub(in crate::engine) async fn open_manifest(
    store: &impl BlobStore,
    head: Head,
    private_key: &StaticSecret,
    namespace: &Namespace,
    scratch: &Scratch,
) -> Result<Manifest> {
    let at = ManifestAt {
        namespace,
        destination: head.destination,
        generation: head.generation,
    };
    let sealed = fetch(
        store,
        ObjectKey::CatalogManifest(head.manifest),
        head.manifest,
        scratch,
    )
    .await?;
    Manifest::open(&sealed, head.manifest, private_key, at, scratch)
}

async fn fetch(
    store: &impl BlobStore,
    key: ObjectKey,
    digest: BlobDigest,
    scratch: &Scratch,
) -> Result<Spooled> {
    #[cfg(test)]
    if matches!(key, ObjectKey::CatalogPiece(_))
        && let Ok(pause) = READER_PIECE_PAUSE.try_with(Clone::clone)
    {
        pause.started.notify_one();
        pause.resume.notified().await;
    }
    match read_object(store, &key, digest, scratch).await? {
        BlobCopy::Blob(blob) => Ok(blob),
        BlobCopy::Gone => Err(anyhow!("{key} is gone")),
        BlobCopy::Damaged => Err(anyhow!("{key} is damaged: its length or digest differs")),
        BlobCopy::Unread(err) => Err(err.context(format!("cannot read {key}"))),
    }
}

fn group_runs(manifest: &Manifest, scratch: &Scratch) -> Result<Work> {
    let mut plan = Work::new(scratch.directory(), SCHEMA)?;
    let tx = plan.db.transaction()?;
    {
        let mut insert = tx.prepare("INSERT INTO Runs VALUES (?1, ?2, ?3, ?4)")?;
        let mut page = 0_u32;
        for run in manifest.runs() {
            let run = run?;
            insert.execute(params![run.piece, page, run.slot, run.count])?;
            page += u32::from(run.count);
        }
    }
    tx.commit()?;
    Ok(plan)
}

fn place(db: &Connection, file: &File, index: usize, piece: Piece, plain: &Spooled) -> Result<u64> {
    let mut runs =
        db.prepare_cached("SELECT page, slot, count FROM Runs WHERE piece = ?1 ORDER BY page")?;
    let mut rows = runs.query([u32::try_from(index)?])?;
    let mut buffer = vec![0; usize::from(piece.pages.min(16)) * PAGE_SIZE as usize];
    let mut staged = 0;
    while let Some(row) = rows.next()? {
        let page = u64::from(row.get::<_, u32>(0)?);
        let slot = usize::from(row.get::<_, u16>(1)?) * PAGE_SIZE as usize;
        let len = usize::from(row.get::<_, u16>(2)?) * PAGE_SIZE as usize;
        staged += len as u64;
        let mut input = super::Reader {
            blob: plain,
            offset: slot as u64,
        };
        let mut offset = page * u64::from(PAGE_SIZE);
        let mut left = len;
        while left != 0 {
            let n = left.min(buffer.len());
            let bytes = buffer
                .get_mut(..n)
                .context("invalid recovery buffer length")?;
            std::io::Read::read_exact(&mut input, bytes).map_err(SinkFailed)?;
            file.write_all_at(bytes, offset).map_err(SinkFailed)?;
            offset += n as u64;
            left -= n;
        }
    }
    Ok(staged)
}
