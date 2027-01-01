//! The proof before the first archival delete at a destination: it lists a
//! counted copy, at its exact length, of every live chunk of the kept versions.

use super::{Context as PruneContext, Outlet, content, heads, repack};
use crate::{
    db::sqlite::{PackListing, RepackLimits, SqliteCatalog},
    storage::{BlobCopy, BlobStore, ObjectKey, check_pack},
};
use anyhow::{Context, Result, anyhow};

/// Prove it, or tell why nothing may go at `at`. A listing of this prune is
/// used again. One that falls short is made afresh before it counts against
/// the destination: a pack may have been confirmed there since.
pub(super) async fn prove(
    ctx: &PruneContext<'_>,
    catalog: &SqliteCatalog,
    at: &Outlet<'_>,
    listing: &PackListing,
) -> Result<()> {
    if !listing.needed()? || (listing.complete(at.dest_id)? && listing.covers(at.dest_id)?) {
        return Ok(());
    }
    repack::list(listing, at).await.with_context(|| {
        format!(
            "Checking packs at {}",
            crate::utils::format::escaped_text(at.name)
        )
    })?;
    if listing.covers(at.dest_id)? {
        return Ok(());
    }
    // A disk that is not there lists nothing. That says nothing of its packs.
    heads::fence_at(catalog, ctx, at).await?;
    let told = affected(ctx, catalog, at, listing)?;
    record_losses(ctx, at, listing)
        .await
        .context(told.clone())?;
    Err(anyhow!(told))
}

fn affected(
    ctx: &PruneContext<'_>,
    catalog: &SqliteCatalog,
    at: &Outlet<'_>,
    listing: &PackListing,
) -> Result<String> {
    let file = tempfile::NamedTempFile::new_in(ctx.scratch.directory())?;
    let plan = catalog.plan_prune(file.path(), &RepackLimits::default(), |_, _, _| Ok(true))?;
    plan.use_listing(listing, at.dest_id)?;
    content::unlisted(&plan, at)
}

/// Take the copies off record that the store itself confirms to be gone. A
/// pack of another length stays on record, as does one that cannot be read.
async fn record_losses(
    ctx: &PruneContext<'_>,
    at: &Outlet<'_>,
    listing: &PackListing,
) -> Result<()> {
    let mut after = i64::MIN;
    loop {
        let page = listing.absent(after)?;
        if page.is_empty() {
            return Ok(());
        }
        for pack in page {
            after = pack.id;
            // A pack that is there after all is not read for this.
            if at
                .store
                .head(&ObjectKey::Pack(pack.hash, pack.len))
                .await?
                .is_some()
            {
                continue;
            }
            match check_pack(at.store, pack.hash, pack.len).await? {
                BlobCopy::Gone => {
                    let (hash, id) = (pack.hash, at.dest_id);
                    ctx.recorder
                        .call(move |db| db.record_pack_lost(hash, id))
                        .await?;
                }
                BlobCopy::Blob(()) | BlobCopy::Damaged => {}
                BlobCopy::Unread(error) => return Err(error),
            }
        }
    }
}
