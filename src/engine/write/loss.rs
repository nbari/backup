use std::sync::Arc;

use anyhow::{Context as _, Result};

use crate::{
    db::sqlite::{PackSource, SqliteCatalog},
    engine::{format1, lock::CatalogLock},
    storage::{
        BlobCopy, BlobStore, DestinationKind, ObjectKey, Store, check_pack, read_pack,
        spool::Scratch,
    },
};

/// Check returned and newly added destinations before using an accepted
/// loss. A failed probe never removes a location or a delete intent. The
/// destinations `turned_away` were refused by this command before: a pack
/// that is back there gets no credit from it, and nothing is read there.
pub(crate) async fn probe_losses(
    catalog: &SqliteCatalog,
    lock: Arc<CatalogLock>,
    turned_away: &[i64],
) -> Result<bool> {
    if !catalog.any_prune_loss()? {
        return Ok(false);
    }
    catalog.ensure_writer_lock(&lock)?;
    let scratch = Scratch::new(
        catalog
            .db_path()
            .parent()
            .context("Catalog has no directory")?,
    );
    let mut changed = false;
    for dest in catalog.destinations()? {
        if dest.kind == DestinationKind::Detached
            || dest.ident.is_none()
            || turned_away.contains(&dest.id)
        {
            continue;
        }
        let admitted = match Box::pin(format1::admit(catalog, lock.clone(), &dest)).await {
            Ok(admitted) => admitted,
            Err(err) if err.is::<format1::WriterBlocked>() => return Err(err),
            Err(err) => {
                tracing::warn!(dest = dest.id, %err, "Cannot check for returned packs");
                continue;
            }
        };
        let mut after = 0;
        loop {
            let page = catalog.loss_candidates(after)?;
            if page.is_empty() {
                break;
            }
            for pack in page {
                after = pack.id;
                match Box::pin(found(catalog, &pack, dest.id, &admitted.store, &scratch)).await {
                    Ok(confirmed) => changed |= confirmed,
                    Err(err) => {
                        tracing::warn!(dest = dest.id, pack = %pack.hash, %err,
                            "Could not confirm a returned pack");
                    }
                }
            }
        }
    }
    Ok(changed)
}

async fn found(
    catalog: &SqliteCatalog,
    pack: &PackSource,
    dest: i64,
    store: &Store,
    scratch: &Scratch,
) -> Result<bool> {
    // The catalog keeps the expected length, not the last observation at
    // this destination. An object of the right length might have returned.
    let key = ObjectKey::Pack(pack.hash, pack.len);
    if store
        .head(&key)
        .await?
        .is_none_or(|meta| meta.size != pack.len)
    {
        return Ok(false);
    }
    let bytes = match read_pack(store, pack.hash, pack.len, scratch).await? {
        BlobCopy::Blob(bytes) => bytes,
        BlobCopy::Damaged | BlobCopy::Gone => return Ok(false),
        BlobCopy::Unread(error) => return Err(error),
    };
    catalog.intend_found_copy(pack, dest)?;
    match store {
        Store::Local(local) => {
            local.confirm_spooled(&key, &bytes).await?;
        }
        Store::S3(_) => match check_pack(store, pack.hash, pack.len).await? {
            BlobCopy::Blob(()) => {}
            BlobCopy::Damaged | BlobCopy::Gone => return Ok(false),
            BlobCopy::Unread(error) => return Err(error),
        },
    }
    catalog.confirm_found_copy(pack, dest)?;
    Ok(true)
}
