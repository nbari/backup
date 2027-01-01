//! Resume archival deletes from the synced catalog journal.

mod version;
pub(super) use version::{Candidate, Qualified, Reproof};

#[derive(Debug, Default)]
pub(super) struct Unbound {
    pub names: crate::engine::verify::Sample,
    pub blockers: usize,
}

use crate::{
    db::sqlite::{DeleteMode, DeleteWait, Destination, SqliteCatalog},
    engine::prune::Outlet,
    format1::text::WriterCredential,
    storage::{BlobStore, Store},
};
use anyhow::{Result, ensure};

/// Dispatch name-ordered pages, then settle checked results after a fresh
/// fence: the dispatch itself, for its own tests. It checks nothing of what
/// may go, so a command sends a family only through the entry point whose
/// caller proved that ([`resume_heads`], [`resume_family`]). A head is never
/// sent from here.
#[cfg(test)]
pub(crate) async fn resume(
    catalog: &SqliteCatalog,
    dest: &Destination,
    store: &Store,
    key: &WriterCredential,
) -> Result<()> {
    resume_for(catalog, dest, store, key, None, Checks::None).await
}

/// Dispatch the journaled deletes of heads, and of nothing else: every one
/// of a generation below `older`, the older of the two retained catalogs
/// that the caller proved at the destination in this invocation. A delete
/// of another head is refused in the journal, and nothing is sent by the
/// call that finds one.
pub(crate) async fn resume_heads(
    catalog: &SqliteCatalog,
    dest: &Destination,
    store: &Store,
    key: &WriterCredential,
    older: u64,
    locks: Option<&super::heads::LockCheck<'_>>,
) -> Result<()> {
    let ident = dest
        .ident
        .ok_or_else(|| anyhow::anyhow!("destination has no marker"))?;
    let reason = format!(
        "the delete named a head that is not below the older retained catalog \
         (generation {older})"
    );
    let refused = catalog.refuse_head_deletes(ident, older, &reason)?;
    if refused != 0 {
        return Err(anyhow::Error::new(HeadsRefused(refused)).context(format!(
            "{}: {refused} journaled delete(s) named a head that is not below the older \
             retained catalog (generation {older}); nothing was sent",
            dest.display_label()
        )));
    }
    resume_for(
        catalog,
        dest,
        store,
        key,
        Some("head"),
        Checks::Heads(locks),
    )
    .await
}

pub(crate) async fn resume_family(
    catalog: &SqliteCatalog,
    dest: &Destination,
    store: &Store,
    key: &WriterCredential,
    family: &str,
) -> Result<()> {
    ensure!(
        family == "manifest" || family == "piece",
        "not a sweep family"
    );
    resume_for(catalog, dest, store, key, Some(family), Checks::Catalog).await
}

/// Send only pack intents that passed this invocation's pack proof.
pub(super) async fn resume_packs(
    catalog: &SqliteCatalog,
    dest: &Destination,
    store: &Store,
    key: &WriterCredential,
    work: &crate::db::sqlite::PackRetirements,
    listing: Option<&crate::db::sqlite::PackListing>,
) -> Result<()> {
    resume_for(
        catalog,
        dest,
        store,
        key,
        Some("pack"),
        Checks::Packs(work, listing),
    )
    .await
}

enum Checks<'a> {
    #[cfg(test)]
    None,
    Catalog,
    Heads(Option<&'a super::heads::LockCheck<'a>>),
    Packs(
        &'a crate::db::sqlite::PackRetirements,
        Option<&'a crate::db::sqlite::PackListing>,
    ),
}

async fn survivors(
    work: &crate::db::sqlite::PackRetirements,
    store: &Store,
    keys: &[crate::storage::ObjectKey],
) -> Result<()> {
    use crate::storage::{BlobStore, ObjectKey};
    use futures::{StreamExt, stream};
    work.select_batch(keys)?;
    let mut after = 0;
    loop {
        let page = work.sources(after)?;
        let Some(last) = page.last() else {
            return Ok(());
        };
        after = last.id;
        let mut reads = stream::iter(page)
            .map(|pack| async move {
                let key = ObjectKey::Pack(pack.hash, pack.len);
                let found = store.head(&key).await?;
                ensure!(
                    found.is_some_and(|m| m.size == pack.len),
                    "Survivor {key} missing or changed before deletion"
                );
                Ok::<_, anyhow::Error>(())
            })
            .buffer_unordered(crate::engine::run::scan_worker_count());
        while let Some(read) = reads.next().await {
            read?;
        }
    }
}

/// How many journaled deletes of heads [`resume_heads`] refused, sending
/// nothing.
#[derive(Debug)]
pub(crate) struct HeadsRefused(pub u64);

impl std::fmt::Display for HeadsRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} deletes of heads were refused", self.0)
    }
}

impl std::error::Error for HeadsRefused {}

/// Where the journal's name order begins for a dispatch: before the first
/// name of its family, or, for every family but the heads, right after the
/// heads (no kind sorts between `head` and this).
fn start(family: Option<&str>) -> Option<(String, String, i64)> {
    match family {
        Some("head") => None,
        Some(kind) => Some((kind.to_owned(), String::new(), 0)),
        None => Some(("head\0".to_owned(), String::new(), 0)),
    }
}

async fn check_unversioned(
    catalog: &SqliteCatalog,
    dest: &Destination,
    pinned: &Store,
    page: &[crate::db::sqlite::DeleteIntent],
) -> Result<()> {
    if let Store::S3(s3) = pinned
        && !s3.prunes_r2()
    {
        s3.check_prune_bucket(dest.retention).await?;
    }
    for row in page {
        if !matches!(
            (&row.mode, pinned),
            (DeleteMode::Disk, Store::Local(_)) | (DeleteMode::KeyOnly, Store::S3(_))
        ) {
            catalog.park_delete(
                row,
                DeleteWait::ModeChanged,
                "delete mode changed; inspect before --abandon-delete",
            )?;
            anyhow::bail!("delete mode changed at {}", dest.display_label());
        }
        ensure!(
            row.wait.is_none(),
            "delete is parked at {}",
            dest.display_label()
        );
    }
    Ok(())
}

async fn resume_for(
    catalog: &SqliteCatalog,
    dest: &Destination,
    store: &Store,
    key: &WriterCredential,
    family: Option<&str>,
    checks: Checks<'_>,
) -> Result<()> {
    let ident = dest
        .ident
        .ok_or_else(|| anyhow::anyhow!("destination has no marker"))?;
    let held = store.pinned().await?;
    let mut cursor = start(family);
    let mut denied = Vec::new();
    loop {
        let first = name_page(catalog, ident, cursor.as_ref(), family)?;
        if first.is_empty() {
            break;
        }
        let pinned = match dispatch_fence(
            catalog,
            dest,
            &held,
            key,
            family.is_some_and(|kind| kind != "head"),
        )
        .await
        {
            Ok(pinned) => pinned,
            Err(error) => {
                note_all(catalog, ident, &format!("{error:#}"), family)?;
                return Err(error);
            }
        };
        let start = cursor.clone();
        let page = first;
        if let Some(last) = page.last() {
            cursor = Some(cursor_of(last));
            // An absent ancestor may require another full line check. Do
            // that before any sibling goes, as well as at its own send.
            if matches!(checks, Checks::Heads(_)) {
                for row in page.iter().filter(|row| row.started) {
                    super::line::reprove_head(catalog, dest, &pinned, key, row).await?;
                }
            }
            for (request, target) in checks.read_targets(&pinned, dest.id, &page).await? {
                dispatch_page(
                    catalog,
                    dest,
                    &pinned,
                    key,
                    &checks,
                    (request.to_vec(), target),
                    &mut denied,
                )
                .await?;
                if let Checks::Heads(locks) = &checks {
                    after_head(catalog, dest, &pinned, *locks, request, &mut denied).await?;
                }
            }
        }
        if let Err(error) = dispatch_fence(
            catalog,
            dest,
            &pinned,
            key,
            family.is_some_and(|kind| kind != "head"),
        )
        .await
        {
            note_all(catalog, ident, &format!("{error:#}"), family)?;
            return Err(error);
        }
        let end = cursor
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("empty delete phase"))?;
        settle_window(catalog, dest, &pinned, key, family, start, end).await?;
    }
    if !denied.is_empty() {
        anyhow::bail!(
            "{}: one or more deletes remain pending ({})",
            dest.display_label(),
            denied.join("; ")
        );
    }
    Ok(())
}

// The first unexpected refusal ends this pass. On retry the old
// catalog was checked up front. Pin it before doing any other work.
async fn after_head(
    catalog: &SqliteCatalog,
    dest: &Destination,
    pinned: &Store,
    locks: Option<&super::heads::LockCheck<'_>>,
    request: &[crate::db::sqlite::DeleteIntent],
    denied: &mut Vec<String>,
) -> Result<()> {
    if let (Some(locks), [row]) = (locks, request) {
        if matches!(pinned,Store::S3(s) if s.locked(&row.key)?) {
            Box::pin(locks.recheck(dest, &row.key)).await?;
        } else if !denied.is_empty()
            && row.started
            && !matches!(pinned, Store::S3(s) if s.prunes_r2())
        {
            Box::pin(locks.recheck(dest, &row.key)).await?;
            let reason = format!(
                "{REFUSED_HEAD}{} ({}). Retry prune to check the result.",
                pinned.object_name(&row.key),
                denied.join(", ")
            );
            catalog.note_delete_page(request, &reason)?;
            denied.clear();
        }
    }
    ensure!(
        denied.is_empty(),
        "Head deletion refused: {}",
        denied.join(", ")
    );
    Ok(())
}

type Cursor = (String, String, i64);

impl Checks<'_> {
    // Read a bounded journal page concurrently. Keep a batch only if all
    // targets passed and the store will issue exactly one request for it.
    async fn read_targets<'a>(
        &self,
        store: &Store,
        dest: i64,
        page: &'a [crate::db::sqlite::DeleteIntent],
    ) -> Result<Vec<(&'a [crate::db::sqlite::DeleteIntent], Result<bool>)>> {
        use futures::{StreamExt, stream};
        #[cfg(test)]
        if matches!(self, Self::None) {
            return Ok(vec![(page, Ok(true))]);
        }
        let reads = stream::iter(page)
            .map(|row| async move {
                let target = match self {
                    Self::Packs(_, listing) => {
                        target_present(store, dest, &row.key, *listing).await
                    }
                    Self::Catalog => target_present(store, dest, &row.key, None).await,
                    Self::Heads(_) => Ok(true),
                    #[cfg(test)]
                    Self::None => Ok(true),
                };
                (std::slice::from_ref(row), target)
            })
            .buffered(crate::engine::run::scan_worker_count())
            .collect::<Vec<_>>()
            .await;
        if !matches!(self, Self::Heads(_))
            && let Store::S3(s) = store
            && page.len() <= crate::storage::s3::S3Store::delete_width(page.len())
            && reads.iter().all(|(_, result)| matches!(result, Ok(true)))
        {
            // Filtering locked names could turn the batch into several
            // sparse requests. Keep the individual checks in that case.
            for row in page {
                if s.locked(&row.key)? {
                    return Ok(reads);
                }
            }
            return Ok(vec![(page, Ok(true))]);
        }
        Ok(reads)
    }
}

async fn settle_window(
    catalog: &SqliteCatalog,
    dest: &Destination,
    pinned: &Store,
    key: &WriterCredential,
    family: Option<&str>,
    mut settling: Option<Cursor>,
    end: &Cursor,
) -> Result<()> {
    let ident = dest
        .ident
        .ok_or_else(|| anyhow::anyhow!("destination has no marker"))?;
    loop {
        let page: Vec<_> = name_page(catalog, ident, settling.as_ref(), family)?
            .into_iter()
            .take_while(|row| cursor_of(row) <= *end)
            .collect();
        let Some(last) = page.last() else {
            return Ok(());
        };
        settling = Some(cursor_of(last));
        if family == Some("head") {
            for row in page.iter().filter(|r| r.confirmed) {
                super::line::reprove_head(catalog, dest, pinned, key, row).await?;
            }
        }
        let outcomes: Vec<_> = page.iter().map(|intent| intent.confirmed).collect();
        catalog.settle_delete_page(dest.id, &page, &outcomes)?;
    }
}

async fn dispatch_page(
    catalog: &SqliteCatalog,
    dest: &Destination,
    pinned: &Store,
    key: &WriterCredential,
    checks: &Checks<'_>,
    (mut page, target): (Vec<crate::db::sqlite::DeleteIntent>, Result<bool>),
    denied: &mut Vec<String>,
) -> Result<()> {
    if let Store::S3(s) = pinned {
        let mut unlocked = Vec::new();
        for row in page {
            if !s.locked(&row.key)? {
                unlocked.push(row);
            }
        }
        page = unlocked;
    }
    if page.is_empty() {
        return Ok(());
    }
    check_unversioned(catalog, dest, pinned, &page).await?;
    if matches!(checks, Checks::Heads(_)) {
        for intent in &page {
            super::line::reprove_head(catalog, dest, pinned, key, intent).await?;
        }
    }
    #[cfg(test)]
    if matches!(checks, Checks::Packs(..)) {
        super::fault::check(super::fault::Point::BeforePackRequest)?;
    }
    let keys: Vec<_> = page.iter().map(|row| row.key.clone()).collect();
    if matches!(checks, Checks::Packs(..) | Checks::Catalog) {
        let present = match target {
            Ok(present) => present,
            Err(error) => {
                let [row] = page.as_slice() else {
                    anyhow::bail!("expected one failed target")
                };
                let reason = target_issue(pinned, &row.key, &error);
                return catalog.mark_delete_page(&page, &[Some(reason)]);
            }
        };
        if let Checks::Packs(work, _) = checks {
            survivors(work, pinned, &keys).await?;
        }
        dispatch_fence(catalog, dest, pinned, key, true).await?;
        if !present {
            return catalog.mark_delete_page(&page, &[None]);
        }
    }
    if matches!(checks, Checks::Heads(_)) {
        #[cfg(test)]
        super::fault::check(super::fault::Point::BeforeHeadDispatchFence)?;
        dispatch_fence(catalog, dest, pinned, key, false).await?;
    }
    catalog.start_delete_page(&page)?;
    let outcomes = match pinned.delete_batch_reasons(&keys).await {
        Ok(outcomes) => outcomes,
        Err(error)
            if matches!(checks, Checks::Heads(_)) && page.len() == 1 && denied_request(&error) =>
        {
            vec![Some(format!("{error:#}"))]
        }
        Err(error) => {
            catalog.note_delete_page(&page, &format!("{error:#}"))?;
            return Err(error);
        }
    };
    #[cfg(test)]
    if matches!(checks, Checks::Packs(..)) {
        super::fault::check(super::fault::Point::AfterPackRequest)?;
    }
    if outcomes.len() != page.len() {
        catalog.note_delete_page(&page, "store returned the wrong number of delete results")?;
        anyhow::bail!("store returned the wrong number of delete results");
    }
    catalog.mark_delete_page(&page, &outcomes)?;
    // S3 reasons come from a fixed vocabulary. Keep each once so a
    // later denial isn't hidden. Disk errors can vary with every name.
    for (object, reason) in keys.iter().zip(&outcomes) {
        let Some(reason) = reason else { continue };
        if matches!(pinned, Store::S3(s3) if s3.locked(object)?) {
            // Its journal row names the object. Report locks together
            // after dispatch, without hiding other kinds of refusal.
            continue;
        }
        if !denied.is_empty() && matches!(pinned, Store::Local(_)) {
            break;
        }
        if !denied.contains(reason) {
            denied.push(reason.clone());
        }
    }
    Ok(())
}

async fn target_present(
    store: &Store,
    dest: i64,
    key: &crate::storage::ObjectKey,
    listing: Option<&crate::db::sqlite::PackListing>,
) -> Result<bool> {
    use crate::storage::{BlobCopy, BlobStore, ObjectKey};
    let found = match key {
        ObjectKey::Pack(hash, len) => {
            if let Some(index) = listing
                && index.verified_target(dest, *hash, *len)?
            {
                return Ok(true);
            }
            let found = crate::storage::check_pack(store, *hash, *len).await?;
            if matches!(found, BlobCopy::Blob(()))
                && let Some(index) = listing
            {
                index.verify_target(dest, *hash, *len)?;
            }
            found
        }
        ObjectKey::CatalogManifest(d) | ObjectKey::CatalogPiece(d) => {
            crate::storage::check_object(store, key, *d).await?
        }
        _ => anyhow::bail!("unexpected delete target"),
    };
    match found {
        BlobCopy::Blob(()) => Ok(true),
        BlobCopy::Gone => {
            if let Store::Local(disk) = store {
                disk.sync_absent(key).await?;
            }
            ensure!(store.head(key).await?.is_none(), "Target {key} reappeared");
            Ok(false)
        }
        BlobCopy::Damaged => anyhow::bail!(
            "{} kept: bytes differ; inspect the object and run verify --deep --repair",
            store.object_name(key)
        ),
        BlobCopy::Unread(error) => {
            Err(error.context(format!("Cannot verify {}", store.object_name(key))))
        }
    }
}

fn name_page(
    catalog: &SqliteCatalog,
    ident: [u8; 16],
    cursor: Option<&(String, String, i64)>,
    family: Option<&str>,
) -> Result<Vec<crate::db::sqlite::DeleteIntent>> {
    let mut page = catalog.delete_intents_name_page(
        ident,
        cursor.map(|(kind, name, id)| (kind.as_str(), name.as_str(), *id)),
        1000,
    )?;
    if let Some(family) = family {
        page.truncate(
            page.iter()
                .take_while(|at| kind_of(&at.key) == family)
                .count(),
        );
    }
    Ok(page)
}

fn cursor_of(intent: &crate::db::sqlite::DeleteIntent) -> (String, String, i64) {
    (
        kind_of(&intent.key).to_owned(),
        intent.name.clone(),
        intent.id,
    )
}

fn kind_of(key: &crate::storage::ObjectKey) -> &'static str {
    use crate::storage::ObjectKey;
    match key {
        ObjectKey::Pack(..) => "pack",
        ObjectKey::Format1Head(..) => "head",
        ObjectKey::CatalogManifest(..) => "manifest",
        ObjectKey::CatalogPiece(..) => "piece",
        _ => "",
    }
}

fn denied_request(error: &anyhow::Error) -> bool {
    use crate::storage::s3::error::{Kind, S3Error};
    error
        .downcast_ref::<S3Error>()
        .is_some_and(|e| e.kind.refuses_keys() || e.kind == Kind::DestinationDeleteDenied)
}

pub(super) const TARGET: &str = "Target kept: ";
const REFUSED_HEAD: &str = "Head kept after refusal: ";

pub(super) fn refused_head(row: &crate::db::sqlite::DeleteIntent) -> bool {
    kind_of(&row.key) == "head"
        && row.started
        && !row.confirmed
        && (row.wait.is_none() || row.wait == Some(DeleteWait::Proof))
        && row
            .reason
            .as_deref()
            .is_some_and(|reason| reason.starts_with(REFUSED_HEAD))
}

const PINNED: &str = "Retained head needs this pack";

fn target_issue(store: &Store, key: &crate::storage::ObjectKey, error: &anyhow::Error) -> String {
    format!(
        "{TARGET}{}: {error:#}. Inspect the object and its permissions, then retry prune.",
        store.object_name(key)
    )
}

fn isolated(row: &crate::db::sqlite::DeleteIntent) -> bool {
    kind_of(&row.key) != "head" && row.reason.as_deref().is_some_and(|s| s.starts_with(TARGET))
}

pub(super) fn target_issues(catalog: &SqliteCatalog, at: &Outlet<'_>) -> Result<Unbound> {
    let mut issues = Unbound::default();
    let mut cursor = None;
    loop {
        let page = name_page(catalog, at.ident, cursor.as_ref(), None)?;
        let Some(last) = page.last() else {
            return Ok(issues);
        };
        cursor = Some(cursor_of(last));
        for row in page {
            if (isolated(&row) || refused_head(&row))
                && let Some(message) = row.reason
            {
                issues.names.push(message);
            }
        }
    }
}

// Only after a complete cleanup: target failures leave the name on
// record and date and hold waits retain their exact version binding.
pub(super) fn pending_matches_locks(
    catalog: &SqliteCatalog,
    outlets: &[Outlet<'_>],
) -> Result<bool> {
    for at in outlets {
        let mut remaining = match at.store {
            Store::S3(s) => s.locked_count(),
            Store::Local(_) => 0,
        };
        let mut cursor = None;
        loop {
            let page = name_page(catalog, at.ident, cursor.as_ref(), None)?;
            let Some(last) = page.last() else { break };
            for row in &page {
                if row.confirmed {
                    return Ok(false);
                }
                if isolated(row)
                    || refused_head(row)
                    || (!row.started && row.reason.as_deref() == Some(PINNED))
                    || (!row.started
                        && matches!(row.mode, DeleteMode::Version(_))
                        && matches!(row.wait, Some(DeleteWait::Timed(_) | DeleteWait::Hold)))
                {
                    continue;
                }
                if row.wait.is_some()
                    || row.mode != DeleteMode::KeyOnly
                    || !matches!(at.store,Store::S3(s) if s.locked(&row.key)?)
                {
                    return Ok(false);
                }
                let Some(left) = remaining.checked_sub(1) else {
                    return Ok(false);
                };
                remaining = left;
            }
            cursor = Some(cursor_of(last));
        }
        if remaining != 0 {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Work withheld before the per-object proof still owes that proof.
/// Do not replace a more specific wait or a dispatched receipt.
pub(super) fn withhold(
    db: &SqliteCatalog,
    at: &Outlet<'_>,
    family: &str,
    reason: &str,
) -> Result<()> {
    let family = Some(family);
    let mut cursor = start(family);
    loop {
        let page = name_page(db, at.ident, cursor.as_ref(), family)?;
        let Some(last) = page.last() else {
            return Ok(());
        };
        cursor = Some(cursor_of(last));
        for row in page {
            // Key-only receipts were reconciled before the family proof.
            if row.wait.is_none() {
                db.park_delete(&row, DeleteWait::Proof, reason)?;
            }
        }
    }
}

pub(super) fn report(
    db: &SqliteCatalog,
    at: &Outlet<'_>,
    gate: &super::preflight::history::Gate,
    summary: &mut super::live::DestinationSummary,
) -> Result<()> {
    if gate.binding(at.dest_id).is_none() {
        return Ok(());
    }
    summary.timed = 0;
    summary.held = 0;
    summary.confirmations = 0;
    summary.uncertain = 0;
    summary.blockers = 0;
    summary.earliest_retry = None;
    summary.delete_samples.clear();
    let mut first_held = None;
    let mut cursor = None;
    let mut examples = std::collections::BTreeSet::new();
    loop {
        let page = name_page(db, at.ident, cursor.as_ref(), None)?;
        let Some(last) = page.last() else { break };
        cursor = Some(cursor_of(last));
        for row in page {
            let class = match row.wait {
                Some(DeleteWait::Timed(until)) => {
                    summary.timed += 1;
                    summary.earliest_retry =
                        Some(summary.earliest_retry.map_or(until, |old| old.min(until)));
                    "timed"
                }
                Some(DeleteWait::Hold) => {
                    first_held.get_or_insert_with(|| at.store.object_name(&row.key));
                    summary.held += 1;
                    "hold"
                }
                None => {
                    summary.confirmations += 1;
                    "confirmation"
                }
                Some(DeleteWait::Uncertain) => {
                    summary.uncertain += 1;
                    "uncertain"
                }
                Some(DeleteWait::ModeChanged) => {
                    summary.blockers += 1;
                    "mode changed"
                }
                Some(DeleteWait::Proof) if refused_head(&row) => "head kept",
                Some(DeleteWait::Proof) if isolated(&row) => "target kept",
                Some(DeleteWait::Proof) => {
                    summary.blockers += 1;
                    "proof"
                }
            };
            let first = examples.insert(class);
            if first || summary.delete_samples.len() < 20 {
                let reason = row.reason.as_deref().unwrap_or("confirmation outstanding");
                let text = format!(
                    "{} (attempt {}, {class}): {reason}",
                    at.store.object_name(&row.key),
                    row.attempt
                );
                if first {
                    summary.delete_samples.insert(0, text);
                    summary.delete_samples.truncate(20);
                } else {
                    summary.delete_samples.push(text);
                }
            }
        }
    }
    if let Some(name) = first_held {
        let more = summary.held - 1;
        summary.reasons.push(if more == 0 {
            format!("legal hold prevents deletion of {name}")
        } else {
            format!("legal hold prevents deletion of {name} (and {more} more)")
        });
    }
    if summary.uncertain != 0 {
        summary.reasons.push(format!(
            "{} archival delete(s) will be rechecked",
            summary.uncertain
        ));
    }
    if summary.blockers != 0 {
        summary.reasons.push(format!(
            "{} archival delete(s) need attention",
            summary.blockers
        ));
    }
    Ok(())
}

/// Deletes sent and not confirmed, read from the journal alone. At a
/// versioned bucket their wait says so, as `report` tells it.
pub(super) fn count_uncertain(db: &SqliteCatalog, at: &Outlet<'_>, versioned: bool) -> Result<u64> {
    #[cfg(test)]
    super::fault::check(super::fault::Point::BeforeCount)?;
    let mut count = 0;
    let mut cursor = None;
    loop {
        let page = name_page(db, at.ident, cursor.as_ref(), None)?;
        let Some(last) = page.last() else {
            return Ok(count);
        };
        cursor = Some(cursor_of(last));
        for row in page {
            // Disk and key-only dispatches leave no wait kind. A started,
            // unconfirmed receipt still owes proof, unless it was locked.
            if row.wait == Some(DeleteWait::Uncertain)
                || (!versioned
                    && row.wait.is_none()
                    && row.started
                    && !row.confirmed
                    // A failed fence writes over the reason of a lock.
                    && !matches!(at.store, Store::S3(s3) if s3.locked(&row.key)?)
                    && !row.reason.as_deref().is_some_and(|reason| {
                        reason.starts_with(crate::storage::s3::S3Store::LOCK_REASON)
                    }))
            {
                count += 1;
            }
        }
    }
}

fn note_all(
    catalog: &SqliteCatalog,
    ident: [u8; 16],
    reason: &str,
    family: Option<&str>,
) -> Result<()> {
    let mut cursor = start(family);
    loop {
        let page = name_page(catalog, ident, cursor.as_ref(), family)?;
        let Some(last) = page.last() else {
            break;
        };
        cursor = Some(cursor_of(last));
        catalog.note_delete_page(&page, reason)?;
    }
    Ok(())
}

pub(super) async fn fence(
    catalog: &SqliteCatalog,
    dest: &Destination,
    store: &Store,
    key: &WriterCredential,
) -> Result<Store> {
    dispatch_fence(catalog, dest, store, key, false).await
}
async fn dispatch_fence(
    catalog: &SqliteCatalog,
    dest: &Destination,
    store: &Store,
    key: &WriterCredential,
    heads_done: bool,
) -> Result<Store> {
    let current = catalog
        .destinations()?
        .into_iter()
        .find(|at| at.id == dest.id && at.ident == dest.ident)
        .ok_or_else(|| anyhow::anyhow!("Destination identity changed"))?;
    ensure!(
        current.heads.floor == dest.heads.floor,
        "Destination floor changed during cleanup"
    );
    super::line::dispatch(catalog, &current, store, key, heads_done).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{
            create::{CreateBackupRequest, created},
            testing::TempRoot,
        },
        storage::{
            Namespace, ObjectKey,
            s3::mock::{self, Reply},
            spool::Spooled,
        },
        utils::hash::BlobDigest,
    };
    use anyhow::Context;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[tokio::test]
    async fn interleaved_journal_batches_use_contiguous_confirmation_windows() -> Result<()> {
        let root = TempRoot::new()?;
        let cfg = root.path().join("cfg");
        let src = root.path().join("src");
        crate::engine::create::make_config_dir(&cfg)?;
        std::fs::create_dir(&src)?;
        let prefix = format!("delete-cost-{:016x}", rand::random::<u64>());
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![format!("s3://mock/bucket/{prefix}")],
        })?;
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let dest = catalog
            .destinations()?
            .into_iter()
            .next()
            .context("destination")?;
        let ident = dest.ident.context("marker")?;
        for group in 0..6_u32 {
            let keys = (0..1000_u32)
                .map(|slot| -> Result<ObjectKey> {
                    let mut hash = [0; 32];
                    hash.get_mut(..4)
                        .context("hash prefix")?
                        .copy_from_slice(&(slot * 6 + group).to_be_bytes());
                    Ok(ObjectKey::CatalogPiece(BlobDigest { hash, len: 1 }))
                })
                .collect::<Result<Vec<_>>>()?;
            catalog.record_delete_intents(dest.id, ident, &keys, 1, 0)?;
        }
        let namespace = Namespace::format1(&catalog.backup_id()?);
        let store = Store::open(dest.kind, &dest.target, &namespace)?.context("store")?;
        let deletes = Arc::new(AtomicUsize::new(0));
        let lists = Arc::new(AtomicUsize::new(0));
        let (sent, listed) = (deletes.clone(), lists.clone());
        mock::shared().0.add_hook(move |request, _| {
            if request.query.contains_key("delete")
                && request
                    .body
                    .windows(prefix.len())
                    .any(|part| part == prefix.as_bytes())
            {
                sent.fetch_add(1, Ordering::Relaxed);
            }
            // A confirmation window lists under the namespace from the name
            // before its first key.
            if request.query.contains_key("start-after")
                && request
                    .query
                    .get("prefix")
                    .is_some_and(|value| value.contains(&prefix))
            {
                listed.fetch_add(1, Ordering::Relaxed);
            }
            None
        });
        let keys = catalog.prune_writer()?;
        resume(&catalog, &dest, &store, &keys).await?;
        assert_eq!(deletes.load(Ordering::Relaxed), 6);
        assert_eq!(lists.load(Ordering::Relaxed), 6);
        assert!(
            catalog
                .delete_intents_page(ident, "pending", true, 0, 1)?
                .is_empty()
        );
        Ok(())
    }

    /// Put `count` pieces that no delete names at the mock destination
    /// under `prefix`.
    fn live_pieces(prefix: &str, count: u32) -> Result<()> {
        let mut state = mock::shared().0.state();
        let marker = state
            .objects
            .keys()
            .find(|key| key.starts_with(prefix) && key.ends_with("/destination"))
            .cloned()
            .context("the marker")?;
        let base = marker
            .strip_suffix("destination")
            .context("the marker's directory")?;
        for piece in 0..count {
            let mut hash = [0; 32];
            hash.get_mut(..4)
                .context("hash prefix")?
                .copy_from_slice(&piece.to_be_bytes());
            let hex = hex::encode(hash);
            let shard = hex.get(..2).context("shard")?;
            state
                .objects
                .insert(format!("{base}catalog-pieces/{shard}/{hex}"), vec![0]);
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_batch_is_of_one_family_and_lists_only_between_its_own_names() -> Result<()> {
        let root = TempRoot::new()?;
        let cfg = root.path().join("cfg");
        let src = root.path().join("src");
        crate::engine::create::make_config_dir(&cfg)?;
        std::fs::create_dir(&src)?;
        let prefix = format!("delete-family-{:016x}", rand::random::<u64>());
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![format!("s3://mock/bucket/{prefix}")],
        })?;
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let dest = catalog
            .destinations()?
            .into_iter()
            .next()
            .context("destination")?;
        let ident = dest.ident.context("marker")?;
        // Five thousand unrelated pieces sort between the two families.
        let mut keys = Vec::new();
        let writer = catalog.prune_writer()?;
        let journal = rusqlite::Connection::open(catalog.db_path())?;
        for slot in 1..=5_u8 {
            journal.execute("INSERT INTO Format1Publications(gen,term,term_salt,epoch,parent,published_at) VALUES(?,1,?,1,zeroblob(32),0)",rusqlite::params![slot,writer.certificate().salt().as_bytes()])?;
            // Known by name. None is a retained head, which a fence has to see.
            journal.execute("INSERT INTO Format1PublicationHeads(dest_id,gen,state,head_hash) VALUES(?,?,'acknowledged',zeroblob(32))",rusqlite::params![dest.id,slot])?;
            keys.push(ObjectKey::Format1Head(
                crate::engine::prune::testing::name(&catalog, u64::from(slot))?.into(),
            ));
            let mut hash = [0; 32];
            *hash.first_mut().context("hash")? = slot;
            keys.push(ObjectKey::CatalogManifest(BlobDigest { hash, len: 1 }));
        }
        catalog.record_delete_intents(dest.id, ident, &keys, 1, 0)?;
        live_pieces(&prefix, 5000)?;
        let namespace = Namespace::format1(&catalog.backup_id()?);
        let store = Store::open(dest.kind, &dest.target, &namespace)?.context("store")?;
        let deletes = Arc::new(AtomicUsize::new(0));
        let windows = Arc::new(AtomicUsize::new(0));
        let (sent, listed) = (deletes.clone(), windows.clone());
        let ours = prefix.clone();
        mock::shared().0.add_hook(move |request, _| {
            if request.query.contains_key("delete")
                && request
                    .body
                    .windows(ours.len())
                    .any(|part| part == ours.as_bytes())
            {
                sent.fetch_add(1, Ordering::Relaxed);
            }
            if request.query.contains_key("start-after")
                && request
                    .query
                    .get("prefix")
                    .is_some_and(|value| value.contains(&ours))
            {
                listed.fetch_add(1, Ordering::Relaxed);
            }
            None
        });
        let keys = catalog.prune_writer()?;
        // The dispatch of everything else never sends a head, though heads
        // come first in the journal's order.
        resume(&catalog, &dest, &store, &keys).await?;
        assert_eq!(deletes.load(Ordering::Relaxed), 1);
        assert_eq!(windows.load(Ordering::Relaxed), 1);
        assert_eq!(catalog.pending_head_deletes(ident)?, 5);
        assert_eq!(
            catalog
                .delete_intents_page(ident, "pending", true, 0, 10)?
                .len(),
            5
        );
        // The dispatch of heads sends those below the older retained one.
        resume_heads(&catalog, &dest, &store, &keys, 6, None).await?;
        assert!(
            catalog
                .delete_intents_page(ident, "pending", true, 0, 1)?
                .is_empty()
        );
        // The five heads each need a separate refusal check.
        assert_eq!(deletes.load(Ordering::Relaxed), 6);
        assert_eq!(windows.load(Ordering::Relaxed), 6);
        assert_eq!(
            mock::shared()
                .0
                .state()
                .objects
                .keys()
                .filter(|key| key.starts_with(&prefix) && key.contains("/catalog-pieces/"))
                .count(),
            5000
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_post_is_not_retried_after_the_marker_changes() -> Result<()> {
        let root = TempRoot::new()?;
        let cfg = root.path().join("cfg");
        let src = root.path().join("src");
        crate::engine::create::make_config_dir(&cfg)?;
        std::fs::create_dir(&src)?;
        let one = format!("retry-one-{:016x}", rand::random::<u64>());
        let two = format!("retry-two-{:016x}", rand::random::<u64>());
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![
                format!("s3://mock/bucket/{one}"),
                format!("s3://mock/bucket/{two}"),
            ],
        })?;
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let dest = catalog
            .destinations()?
            .into_iter()
            .find(|dest| dest.target.contains(&one))
            .context("first destination")?;
        let ident = dest.ident.context("marker")?;
        let namespace = Namespace::format1(&catalog.backup_id()?);
        let store = Store::open(dest.kind, &dest.target, &namespace)?.context("store")?;
        let piece = ObjectKey::CatalogPiece(BlobDigest::of(b"piece"));
        store
            .create_spooled(&piece, &Spooled::of(b"piece".to_vec()))
            .await?;
        catalog.record_delete_intents(dest.id, ident, std::slice::from_ref(&piece), 1, 0)?;
        let mock = mock::shared().0.clone();
        let (marker_name, foreign, piece_name) = {
            let state = mock.state();
            let marker_name = state
                .objects
                .keys()
                .find(|name| name.starts_with(&one) && name.ends_with("/destination"))
                .context("first marker name")?
                .clone();
            let foreign = state
                .objects
                .iter()
                .find(|(name, _)| name.starts_with(&two) && name.ends_with("/destination"))
                .context("second marker")?
                .1
                .clone();
            let piece_name = state
                .objects
                .keys()
                .find(|name| name.starts_with(&one) && name.contains("catalog-pieces"))
                .context("piece name")?
                .clone();
            (marker_name, foreign, piece_name)
        };
        let posts = Arc::new(AtomicUsize::new(0));
        let seen = posts.clone();
        mock.add_hook(move |request, state| {
            if !request.query.contains_key("delete")
                || !request
                    .body
                    .windows(one.len())
                    .any(|bytes| bytes == one.as_bytes())
            {
                return None;
            }
            let number = seen.fetch_add(1, Ordering::Relaxed);
            if number == 0 {
                state.objects.insert(marker_name.clone(), foreign.clone());
                return Some(Reply::error(503, "ServiceUnavailable").into());
            }
            state.objects.remove(&piece_name);
            Some(Reply::new(200).body("<DeleteResult/>").into())
        });
        let keys = catalog.prune_writer()?;
        assert!(resume(&catalog, &dest, &store, &keys).await.is_err());
        assert_eq!(posts.load(Ordering::Relaxed), 1);
        assert!(store.head(&piece).await?.is_some());
        assert!(resume(&catalog, &dest, &store, &keys).await.is_err());
        assert_eq!(posts.load(Ordering::Relaxed), 1);
        assert_eq!(
            catalog
                .delete_intents_page(ident, "pending", true, 0, 10)?
                .len(),
            1
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_stopped_delete_resumes_from_each_durable_boundary() -> Result<()> {
        for stop in 0..3 {
            let root = TempRoot::new()?;
            let cfg = root.path().join("cfg");
            let src = root.path().join("src");
            let disk = root.path().join("disk");
            crate::engine::create::make_config_dir(&cfg)?;
            std::fs::create_dir(&src)?;
            created(CreateBackupRequest {
                retention: Vec::new(),
                name: "t".into(),
                config_dir: cfg.clone(),
                directories: vec![src],
                files: Vec::new(),
                destinations: vec![disk.to_str().context("disk path")?.into()],
            })?;
            let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
            let dest = catalog
                .destinations()?
                .into_iter()
                .next()
                .context("destination")?;
            let ident = dest.ident.context("marker")?;
            let namespace = Namespace::format1(&catalog.backup_id()?);
            let store = Store::open(dest.kind, &dest.target, &namespace)?.context("store")?;
            let bytes = b"old sealed piece";
            let object = ObjectKey::CatalogPiece(BlobDigest::of(bytes));
            store
                .create_spooled(&object, &Spooled::of(bytes.to_vec()))
                .await?;
            catalog.record_delete_intents(dest.id, ident, std::slice::from_ref(&object), 1, 0)?;
            if stop > 0 {
                store.delete_batch(std::slice::from_ref(&object)).await?;
            }
            if stop > 1 {
                assert!(store.head(&object).await?.is_none());
                assert_eq!(
                    catalog
                        .delete_intents_page(ident, "pending", true, 0, 10)?
                        .len(),
                    1
                );
            }
            let keys = catalog.prune_writer()?;
            resume(&catalog, &dest, &store, &keys).await?;
            assert!(store.head(&object).await?.is_none());
            assert!(
                catalog
                    .delete_intents_page(ident, "pending", true, 0, 10)?
                    .is_empty()
            );
            assert_eq!(
                catalog
                    .delete_intents_page(ident, "settled", true, 0, 10)?
                    .len(),
                1
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_delete_keeps_what_the_store_said_of_it() -> Result<()> {
        let root = TempRoot::new()?;
        let cfg = root.path().join("cfg");
        let src = root.path().join("src");
        let disk = root.path().join("disk");
        crate::engine::create::make_config_dir(&cfg)?;
        std::fs::create_dir(&src)?;
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![disk.to_str().context("disk path")?.into()],
        })?;
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let dest = catalog
            .destinations()?
            .into_iter()
            .next()
            .context("destination")?;
        let ident = dest.ident.context("marker")?;
        let namespace = Namespace::format1(&catalog.backup_id()?);
        let store = Store::open(dest.kind, &dest.target, &namespace)?.context("store")?;
        // One piece is there to delete; a directory has the name of another.
        let bytes = b"old sealed piece";
        let piece = ObjectKey::CatalogPiece(BlobDigest::of(bytes));
        store
            .create_spooled(&piece, &Spooled::of(bytes.to_vec()))
            .await?;
        let blocked = BlobDigest::of(b"a directory has this name");
        let hex = hex::encode(blocked.hash);
        let shard = crate::engine::testing::namespace_dir(&disk)?
            .join("catalog-pieces")
            .join(hex.get(..2).context("shard")?);
        std::fs::create_dir_all(shard.join(&hex))?;
        let blocked = ObjectKey::CatalogPiece(blocked);
        catalog.record_delete_intents(dest.id, ident, &[piece.clone(), blocked], 1, 0)?;
        let keys = catalog.prune_writer()?;
        let at = Outlet {
            dest_id: dest.id,
            name: &dest.target,
            store: &store,
            ident,
            seen: 0,
        };
        // Neither is sent yet.
        assert_eq!(count_uncertain(&catalog, &at, false)?, 0);
        let Err(error) = resume(&catalog, &dest, &store, &keys).await else {
            anyhow::bail!("a delete that was refused is not done")
        };
        // The one that is left was sent and refused. A versioned bucket
        // counts such a row, of an earlier batch, as a confirmation instead.
        assert_eq!(count_uncertain(&catalog, &at, false)?, 1);
        assert_eq!(count_uncertain(&catalog, &at, true)?, 0);
        // Not one a bucket lock held back in an earlier command, nor one
        // confirmed and not settled yet.
        let left = catalog.delete_intents_page(ident, "pending", true, 0, 10)?;
        let said = left
            .first()
            .and_then(|row| row.reason.clone())
            .context("no reason")?;
        let lock = format!("{}until later", crate::storage::s3::S3Store::LOCK_REASON);
        catalog.note_delete_page(&left, &lock)?;
        assert_eq!(count_uncertain(&catalog, &at, false)?, 0);
        catalog.mark_delete_page(&left, &[None])?;
        assert_eq!(count_uncertain(&catalog, &at, false)?, 0);
        catalog.mark_delete_page(&left, &[Some(said)])?;
        assert_eq!(count_uncertain(&catalog, &at, false)?, 1);
        assert!(format!("{error:#}").contains("remain pending"), "{error:#}");
        assert!(store.head(&piece).await?.is_none());
        assert!(shard.join(&hex).is_dir());
        assert_eq!(
            catalog
                .delete_intents_page(ident, "settled", true, 0, 10)?
                .len(),
            1
        );
        let pending = catalog.delete_intents_page(ident, "pending", true, 0, 10)?;
        assert_eq!(pending.len(), 1);
        let reason = pending
            .first()
            .and_then(|intent| intent.reason.as_deref())
            .context("no reason")?;
        assert!(reason.contains("not a regular object"), "{reason}");
        Ok(())
    }
}
