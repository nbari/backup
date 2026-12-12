//! Check the recorded pack copies and count chunks with no copy on record.

use super::{CONTENTS_PAGE, Depth, Dest, PackCopiesChecked, VerifyReport, scan_worker_count};
use crate::{
    db::sqlite::{PackToCheck, SqliteCatalog},
    storage::{BlobCopy, BlobStore, ObjectKey, check_pack},
};
use anyhow::Result;
use futures::{StreamExt, stream};

pub(super) async fn check(
    catalog: &SqliteCatalog,
    depth: Depth,
    stores: &[Dest],
    report: &mut VerifyReport,
) -> Result<()> {
    let mut copies = PackCopiesChecked::default();
    for dest in stores {
        // Even a destination with no counted copies needs to be reachable
        // before it can be reported as lacking all its owed chunks.
        match dest.store.head(&ObjectKey::Marker).await {
            Ok(Some(_)) => {}
            Ok(None) => {
                report
                    .troubles
                    .push(format!("{}: the destination marker is missing", dest.name));
                continue;
            }
            Err(err) => {
                report
                    .troubles
                    .push(format!("cannot look at {}: {err:#}", dest.name));
                continue;
            }
        }
        if check_copies(catalog, depth, dest, report, &mut copies).await? {
            report.missing += missing_chunks(catalog, dest.id)?;
        }
    }
    report.pack_copies = Some(copies);
    Ok(())
}

async fn check_copies(
    catalog: &SqliteCatalog,
    depth: Depth,
    dest: &Dest,
    report: &mut VerifyReport,
    copies: &mut PackCopiesChecked,
) -> Result<bool> {
    let mut readable = true;
    let mut first = i64::MIN;
    loop {
        let page = catalog.packs_page(dest.id, first, CONTENTS_PAGE)?;
        let next = page.last().and_then(|pack| pack.id.checked_add(1));
        // Look by name. A full listing would take memory for every pack and
        // could not confirm absence or damage.
        let mut checked = stream::iter(page)
            .map(|pack| async move { (pack.hash, look(&dest.store, &pack, depth).await) })
            .buffer_unordered(scan_worker_count());
        while let Some((hash, found)) = checked.next().await {
            match found? {
                BlobCopy::Unread(err) => {
                    readable = false;
                    report.troubles.push(format!(
                        "cannot check pack {hash} at {}: {err:#}",
                        dest.name
                    ));
                }
                copy => {
                    copies.checked += 1;
                    copies.missing +=
                        usize::from(matches!(copy, BlobCopy::Gone | BlobCopy::Damaged));
                    report.damaged += usize::from(matches!(copy, BlobCopy::Damaged));
                }
            }
        }
        let Some(next) = next else {
            break;
        };
        first = next;
    }
    Ok(readable)
}

async fn look(store: &impl BlobStore, pack: &PackToCheck, depth: Depth) -> Result<BlobCopy<()>> {
    if depth == Depth::Size {
        match store.head(&ObjectKey::Pack(pack.hash, pack.len)).await {
            Ok(Some(meta)) if meta.size == pack.len => return Ok(BlobCopy::Blob(())),
            Ok(Some(_)) => {}
            Ok(None) => return Ok(BlobCopy::Gone),
            Err(err) => return Ok(BlobCopy::Unread(err)),
        }
    }
    // A size from HEAD alone does not establish damage.
    check_pack(store, pack.hash, pack.len).await
}

fn missing_chunks(catalog: &SqliteCatalog, dest_id: i64) -> Result<usize> {
    let mut count = 0;
    let mut first = i64::MIN;
    loop {
        let page = catalog.missing_chunks_page(dest_id, first, CONTENTS_PAGE)?;
        count += page.len();
        let Some(next) = page.last().and_then(|&id| id.checked_add(1)) else {
            return Ok(count);
        };
        first = next;
    }
}

#[cfg(test)]
mod tests;
