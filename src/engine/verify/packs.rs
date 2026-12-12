//! Check the recorded pack copies and count chunks with no copy on record.

use super::{
    CONTENTS_PAGE, Depth, Dest, PackCopiesChecked, Sample, VerifyReport, scan_worker_count,
};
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
    let mut outcomes = Vec::with_capacity(stores.len());
    for dest in stores {
        outcomes.push(check_destination(catalog, depth, dest).await?);
    }

    // An edit can delete a destination and its copies while the check runs.
    // Leave it out of the counts. The final check still reports the edit.
    let configured = catalog.destinations()?;
    let mut copies = PackCopiesChecked::default();
    for (dest, outcome) in stores.iter().zip(outcomes) {
        if !configured
            .iter()
            .any(|current| current.id == dest.id && current.ident == dest.ident)
        {
            report.destinations -= 1;
            continue;
        }
        copies.checked += outcome.copies.checked;
        copies.missing += outcome.copies.missing;
        report.missing += outcome.missing_chunks;
        report.damaged += outcome.damaged;
        report.troubles.merge(outcome.troubles);
    }
    report.pack_copies = Some(copies);
    Ok(())
}

#[derive(Default)]
struct Outcome {
    copies: PackCopiesChecked,
    damaged: usize,
    missing_chunks: usize,
    troubles: Sample,
}

async fn check_destination(catalog: &SqliteCatalog, depth: Depth, dest: &Dest) -> Result<Outcome> {
    let mut outcome = Outcome::default();
    // Even a destination with no counted copies must be reachable before
    // it can be reported as lacking all its owed chunks.
    match dest.store.head(&ObjectKey::Marker).await {
        Ok(Some(_)) => {
            if check_copies(catalog, depth, dest, &mut outcome).await? {
                outcome.missing_chunks = missing_chunks(catalog, dest.id)?;
            }
        }
        Ok(None) => outcome
            .troubles
            .push(format!("{}: the destination marker is missing", dest.name)),
        Err(err) => outcome
            .troubles
            .push(format!("cannot look at {}: {err:#}", dest.name)),
    }
    Ok(outcome)
}

async fn check_copies(
    catalog: &SqliteCatalog,
    depth: Depth,
    dest: &Dest,
    outcome: &mut Outcome,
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
                    outcome.troubles.push(format!(
                        "cannot check pack {hash} at {}: {err:#}",
                        dest.name
                    ));
                }
                copy => {
                    outcome.copies.checked += 1;
                    outcome.copies.missing +=
                        usize::from(matches!(copy, BlobCopy::Gone | BlobCopy::Damaged));
                    outcome.damaged += usize::from(matches!(copy, BlobCopy::Damaged));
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
