//! A prune walks the entire head namespace, not only the search window in
//! which a reader can find its newest catalog.

use crate::{
    db::sqlite::{DeleteIntent, Destination, SqliteCatalog},
    engine::format1,
    format1::{
        head::{self, Authority, Operation},
        marker::Marker,
        object_name::{HeadName, TermDirectory},
        text::WriterCredential,
    },
    storage::{BlobStore, ObjectKey, OtherLength, Store, format1::HeadPath},
    utils::{format::escaped_text, hash::BlobDigest},
};
use anyhow::{Context, Result, ensure};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Head {
    pub name: HeadName,
    pub digest: [u8; 32],
    pub manifest: BlobDigest,
    pub commitment: blake3::Hash,
    pub certificate: blake3::Hash,
    pub ancestor: bool,
}

/// What stops every deletion at the destination it was found at (format §8),
/// and only there: a head outside the line in use, or a name under `heads/`
/// that cannot be read and judged. It names the object key.
#[derive(Debug)]
pub(super) struct StopsHere(String);

impl std::fmt::Display for StopsHere {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StopsHere {}

impl StopsHere {
    pub(super) fn new(what: &str, path: &str) -> Self {
        Self(format!("{what} {}", escaped_text(path)))
    }
}

/// Authenticated evidence against the writer itself: a later term, or a second
/// certificate of its own. It stops every deletion everywhere, whatever else
/// is wrong at the destination that shows it.
#[derive(Debug)]
struct Disputed(String);

impl std::fmt::Display for Disputed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Disputed {}

pub(super) fn dispute(error: &anyhow::Error) -> bool {
    error.is::<Disputed>() || error.is::<format1::WriterBlocked>()
}

/// A scan that already has to stop goes on to look for a disputed writer,
/// until this many objects could not be read.
const UNREAD: usize = 8;

/// The first reason of a scan to stop this destination.
#[derive(Default)]
struct Stops {
    first: Option<anyhow::Error>,
    unread: usize,
}

impl Stops {
    /// Keep a `StopsHere` for the end of the scan. Every other error ends it.
    fn keep(&mut self, result: Result<()>) -> Result<()> {
        match result {
            Err(error) if error.is::<StopsHere>() => {
                self.first.get_or_insert(error);
                Ok(())
            }
            other => other,
        }
    }

    fn end(self) -> Result<()> {
        self.first.map_or(Ok(()), Err)
    }
}

pub(super) fn judge(
    catalog: Option<&SqliteCatalog>,
    bytes: &[u8],
    path: &str,
    marker: &Marker,
    writer: &WriterCredential,
) -> Result<Option<Head>> {
    let inspected = head::inspect(
        bytes,
        path,
        marker,
        Authority::Writer(writer),
        Operation::Strict,
    );
    let Ok(admitted) = inspected.admission.and_then(head::Admission::require_clean) else {
        // Authenticated term evidence is significant even at a broken name.
        if let Ok(cert) = inspected.certificate {
            ensure!(
                cert.term() < writer.term()
                    || cert.description_digest() == writer.certificate().description_digest(),
                Disputed(format!("Conflicting certificate at {}", escaped_text(path)))
            );
            return Err(StopsHere::new("Certified head does not authenticate at", path).into());
        }
        return Ok(None);
    };
    let name = HeadName::parse(path)?;
    let cert = inspected.certificate?;
    let own = writer.certificate();
    // A later term or a second certificate of this one disputes the writer
    // itself, not only this destination.
    ensure!(
        cert.term() < own.term()
            || (cert.term() == own.term() && cert.description_digest() == own.description_digest()),
        Disputed(format!(
            "Head outside the adopted line: {}",
            escaped_text(path)
        ))
    );
    if cert.term() < own.term() && name.generation >= own.first_generation() {
        return Err(StopsHere(format!(
            "Head outside the adopted line: {} (term {} ended before generation {})",
            escaped_text(path),
            cert.term().get(),
            own.first_generation().get()
        ))
        .into());
    }
    let extent = admitted.manifest_extent();
    Ok(Some(Head {
        name,
        digest: *blake3::hash(bytes).as_bytes(),
        manifest: BlobDigest {
            hash: *extent.hash().as_bytes(),
            len: extent.length(),
        },
        commitment: admitted.publication().commitment,
        certificate: cert.description_digest(),
        ancestor: catalog
            .map(|db| db.on_publication_line(&admitted))
            .transpose()?
            .unwrap_or(false),
    }))
}

async fn read(
    catalog: &SqliteCatalog,
    store: &Store,
    path: &str,
    marker: &Marker,
    writer: &WriterCredential,
) -> Result<Option<Head>> {
    let key = ObjectKey::Format1Head(HeadPath::listed(path.into())?);
    match store
        .get_whole_tagged_into(&key, head::HEAD_LEN as u64, Vec::new())
        .await
    {
        Ok((bytes, tag)) => {
            if let Some(head) = judge(Some(catalog), &bytes, path, marker, writer)? {
                return Ok(Some(head));
            }
            ensure!(
                store
                    .confirms_other(&key, head::HEAD_LEN as u64, tag)
                    .await?,
                StopsHere::new("Cannot confirm the bytes at", path)
            );
            Ok(None)
        }
        // The storage contract reserves OtherLength for a conclusive size mismatch.
        Err(err) if err.is::<OtherLength>() => Ok(None),
        Err(err) => Err(err.context(StopsHere::new("Cannot read", path))),
    }
}

pub(super) async fn reprove_head(
    catalog: &SqliteCatalog,
    dest: &Destination,
    store: &Store,
    writer: &WriterCredential,
    row: &DeleteIntent,
) -> Result<()> {
    let ObjectKey::Format1Head(path) = &row.key else {
        anyhow::bail!("Not a head receipt")
    };
    let name = HeadName::parse(path.as_str())?;
    let site = Box::pin(admitted(dest, store, writer)).await?;
    let bound = catalog.bound_prune_head(row)?;
    let present = store.head(&row.key).await?.is_some();
    let bytes = if present {
        Some(store.get_whole(&row.key, head::HEAD_LEN as u64).await?)
    } else {
        bound.clone()
    };
    if let Some(wire) = bytes {
        let h = judge(Some(catalog), &wire, path.as_str(), site.marker(), writer)?
            .context("Journaled head is no longer authentic")?;
        if present {
            super::heads::check_seen(dest.id, path.as_str(), Some(h.digest))?;
        }
        ensure!(
            bound.as_deref().is_none_or(|old| old == wire)
                && catalog
                    .recorded_prune_head(dest.id, name.generation.get())?
                    .is_none_or(|digest| digest == h.digest),
            "Conflicting head bytes at {name}"
        );
        ensure!(
            h.ancestor
                || catalog.prune_known_name(dest.id, name)?
                || catalog.recorded_prune_head(dest.id, name.generation.get())? == Some(h.digest),
            "Head is not on the adopted publication line: {name}"
        );
        if bound.is_none() {
            catalog.bind_prune_head(row, &wire)?;
        }
    } else {
        ensure!(
            catalog.prune_known_name(dest.id, name)?,
            "No signed evidence for absent head {name}"
        );
    }
    if !present
        && catalog
            .recorded_prune_head(dest.id, name.generation.get())?
            .is_none()
    {
        #[cfg(test)]
        super::fault::check(super::fault::Point::BeforeHeadReproof)?;
        Box::pin(scan(
            catalog,
            dest,
            store,
            site.marker(),
            writer,
            |_, head| {
                ensure!(
                    head.is_none_or(|h| h.name.generation != name.generation),
                    "A retained head still needs generation {}",
                    name.generation.get()
                );
                Ok(())
            },
        ))
        .await?;
    }
    Ok(())
}

/// Read and judge every name under `heads/`: the only way a prune looks at the
/// heads of a destination. Whatever the caller looks for, a head below the
/// floor that is not on the recorded line is refused here. What stops this
/// destination alone is told only at the end, so that it cannot hide a
/// disputed writer.
pub(super) async fn scan(
    catalog: &SqliteCatalog,
    dest: &Destination,
    store: &Store,
    marker: &Marker,
    writer: &WriterCredential,
    mut visit: impl FnMut(&str, Option<Head>) -> Result<()>,
) -> Result<()> {
    #[cfg(test)]
    super::fault::check(super::fault::Point::BeforeHeadScan)?;
    let floor = dest.heads.floor.map_or(0, |(generation, _)| generation);
    let mut look = |path: &str, head: Option<Head>| {
        let checked = head.map(|h| super::heads::check_seen(dest.id, path, Some(h.digest)));
        if let Some(old) = head
            && old.name.generation.get() < floor
        {
            check_recorded(catalog, dest.id, &old)?;
        }
        checked.transpose()?;
        visit(path, head)
    };
    let mut stops = Stops::default();
    let mut before = None;
    loop {
        let directories = store.format1_entries("heads", before.as_ref(), 128).await?;
        for directory in &directories {
            let path = &directory.path;
            if directory.unreadable {
                stops.keep(Err(StopsHere::new("Cannot inspect", path).into()))?;
                continue;
            }
            if !directory.directory {
                let found = Box::pin(read(catalog, store, path, marker, writer)).await;
                stops.unread += usize::from(found.is_err());
                stops.keep(found.and_then(|head| look(path, head)))?;
                if stops.unread == UNREAD {
                    return stops.end();
                }
                continue;
            }
            if TermDirectory::parse(path).is_err() {
                stops.keep(Err(
                    StopsHere::new("Cannot judge head directory", path).into()
                ))?;
                continue;
            }
            let mut cursor = None;
            loop {
                let names = store.format1_entries(path, cursor.as_ref(), 128).await?;
                for entry in &names {
                    if entry.directory || entry.unreadable {
                        stops.keep(Err(StopsHere::new("Cannot judge", &entry.path).into()))?;
                        continue;
                    }
                    let found = Box::pin(read(catalog, store, &entry.path, marker, writer)).await;
                    stops.unread += usize::from(found.is_err());
                    stops.keep(found.and_then(|head| look(&entry.path, head)))?;
                    if stops.unread == UNREAD {
                        return stops.end();
                    }
                }
                if names.len() < 128 {
                    break;
                }
                cursor = names.into_iter().last();
            }
        }
        if directories.len() < 128 {
            return stops.end();
        }
        before = directories.into_iter().last();
    }
}

/// Whether the catalog knows this head: by its place on the publication line,
/// by its name or by its bytes.
pub(super) fn check_recorded(catalog: &SqliteCatalog, dest: i64, head: &Head) -> Result<()> {
    let generation = head.name.generation.get();
    ensure!(
        head.ancestor
            || catalog.prune_known_name(dest, head.name)?
            || catalog.recorded_prune_head(dest, generation)? == Some(head.digest),
        StopsHere::new("Unrecorded head", &head.name.to_string())
    );
    Ok(())
}

pub(super) async fn admitted(
    dest: &Destination,
    store: &Store,
    key: &WriterCredential,
) -> Result<format1::Destination> {
    let site = Box::pin(format1::Destination::from_store(
        store.clone(),
        key.backup(),
        dest.display_label(),
    ))
    .await?;
    ensure!(
        Some(site.marker().destination().as_bytes())
            == dest.ident.as_ref().map(<[u8; 16]>::as_slice),
        "Destination marker does not match {}",
        dest.display_label()
    );
    Ok(site)
}

/// What the tip is checked for.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Check {
    /// The admission: a publication that was sent and not confirmed may be
    /// the tip.
    Admission,
    /// A later look: the tip is the recorded floor.
    Fence,
    /// Around deletes: both retained heads are there as well. With
    /// `heads_done` there is no other head, but for those that a lock keeps.
    Delete { heads_done: bool },
}

pub(super) async fn fence(
    catalog: &SqliteCatalog,
    dest: &Destination,
    store: &Store,
    key: &WriterCredential,
) -> Result<Store> {
    Box::pin(check_tip(catalog, dest, store, key, Check::Fence)).await
}

pub(super) async fn preflight(
    catalog: &SqliteCatalog,
    dest: &Destination,
    store: &Store,
    key: &WriterCredential,
) -> Result<Store> {
    Box::pin(check_tip(catalog, dest, store, key, Check::Admission)).await
}

pub(super) async fn dispatch(
    catalog: &SqliteCatalog,
    dest: &Destination,
    store: &Store,
    key: &WriterCredential,
    heads_done: bool,
) -> Result<Store> {
    let check = Check::Delete { heads_done };
    Box::pin(check_tip(catalog, dest, store, key, check)).await
}

async fn check_tip(
    catalog: &SqliteCatalog,
    dest: &Destination,
    store: &Store,
    key: &WriterCredential,
    check: Check,
) -> Result<Store> {
    let pinned = store.pinned().await?;
    let site = Box::pin(admitted(dest, &pinned, key)).await?;
    let mut tip: Option<Head> = None;
    let mut saw_floor = dest.heads.floor.is_none();
    let pair = match check {
        Check::Delete { .. } => catalog.prune_witnesses(dest.id)?,
        Check::Admission | Check::Fence => Vec::new(),
    };
    let heads_done = check == Check::Delete { heads_done: true };
    let mut seen = std::collections::BTreeSet::new();
    // The reader checks its scan bounds first. Then prune also inspects every
    // other candidate, including old terms a newest-head search can skip.
    let selected = match Box::pin(site.newest(Authority::Writer(key), Operation::Strict)).await {
        Ok(selected) => selected,
        // A disputed writer concerns every destination, whatever else is
        // wrong at this one.
        Err(error) if error.is::<format1::WriterBlocked>() => return Err(error),
        Err(error) => {
            // The search refuses without telling a head that stops only this
            // destination from what concerns the writer. The full scan can.
            let all = scan(catalog, dest, &pinned, site.marker(), key, |_, _| Ok(()));
            let scanned = Box::pin(all).await;
            return Err(match scanned {
                Err(found) if found.is::<StopsHere>() || found.is::<Disputed>() => found,
                _ => error,
            });
        }
    };
    let highest = selected
        .as_ref()
        .map(|h| *blake3::hash(h.bytes()).as_bytes());
    let checked = selected
        .as_ref()
        .map(|h| super::heads::check_seen(dest.id, h.name(), highest));
    #[cfg(test)]
    super::fault::check(super::fault::Point::BeforeHeadNames)?;
    let mut terms = std::collections::BTreeMap::new();
    Box::pin(scan(catalog, dest, &pinned, site.marker(), key, |_, found| {
        if let Some(head) = found {
            let retained = pair.contains(&(head.name.generation.get(), head.digest));
            if retained {
                seen.insert(head.name.generation.get());
                // §8: an uncovered retained head stops every deletion here.
                catalog.check_prune_manifest(dest.id, head.name, head.manifest)?;
            }
            ensure!(
                terms
                    .insert(head.name.directory.term, head.certificate)
                    .is_none_or(|old| old == head.certificate),
                StopsHere::new("Conflicting certificate at", &head.name.to_string())
            );
            saw_floor |= Some((head.name.generation.get(), head.digest)) == dest.heads.floor;
            let order = |h: &Head| (h.name.directory.term, h.name.generation);
            ensure!(
                tip.is_none_or(|old| order(&old) != order(&head) || old == head),
                "Conflicting heads at {}",
                head.name
            );
            if tip.is_none_or(|old| order(&old) < order(&head)) {
                tip = Some(head);
            }
            ensure!(
                !heads_done
                    || retained
                    || matches!(&pinned, Store::S3(s) if s.locked(&ObjectKey::Format1Head(head.name.into()))?)
                    || bound_wait(catalog,dest,&head)?,
                "Unexpected retained head: {}",
                head.name
            );
        }
        Ok(())
    }))
    .await?;
    checked.transpose()?;
    super::heads::check_pass()?;
    ensure!(
        tip.map(|h| h.digest) == highest,
        "Head changed after selecting the highest head"
    );
    let sent = match tip {
        Some(h) if saw_floor && check == Check::Admission => {
            catalog.prune_sent_tip(dest.id, h.name, h.digest)?
        }
        _ => false,
    };
    let found = tip.map(|h| (h.name.generation.get(), h.digest));
    if found == dest.heads.floor || sent {
        check_witnesses(&pair, &seen)?;
        return Ok(pinned);
    }
    Err(Box::pin(other_tip(catalog, dest, &site, found)).await?)
}

// An older locked head cannot stand in for either witness.
fn check_witnesses(pair: &[(u64, [u8; 32])], seen: &std::collections::BTreeSet<u64>) -> Result<()> {
    for (generation, _) in pair {
        ensure!(
            seen.contains(generation),
            StopsHere(format!(
                "Retained head of generation {generation} is missing"
            ))
        );
    }
    Ok(())
}

// Only the exact head pinned during cleanup may stay behind.
// A replacement or an unbound name stops the next dispatch.
fn bound_wait(catalog: &SqliteCatalog, dest: &Destination, head: &Head) -> Result<bool> {
    use crate::db::sqlite::{DeleteMode, DeleteWait};
    let Some(row) = catalog.pending_delete(
        dest.ident.context("missing marker")?,
        "head",
        &head.name.to_string(),
    )?
    else {
        return Ok(false);
    };
    Ok((super::delete::refused_head(&row)
        || (matches!(row.mode, DeleteMode::Version(_))
            && matches!(row.wait, Some(DeleteWait::Timed(_) | DeleteWait::Hold))))
        && catalog
            .bound_prune_head(&row)?
            .is_some_and(|wire| blake3::hash(&wire).as_bytes() == &head.digest))
}

/// Why the tip is refused, as a run and a check tell it.
async fn other_tip(
    catalog: &SqliteCatalog,
    dest: &Destination,
    site: &format1::Destination,
    found: Option<(u64, [u8; 32])>,
) -> Result<anyhow::Error> {
    let refused = format!(
        "{}: the tip does not match the recorded floor",
        dest.display_label()
    );
    if let Some((generation, hash)) = dest.heads.floor
        && found.is_none_or(|(tip, _)| tip < generation)
    {
        let floors = catalog.published_floors()?;
        let name = floors
            .into_iter()
            .find(|floor| floor.dest_id == dest.id && floor.generation.get() == generation)
            .and_then(|floor| floor.name);
        let reason = Box::pin(site.below_floor(name, hash))
            .await
            .context(refused.clone())?;
        return Ok(anyhow::Error::new(reason).context(refused));
    }
    if found
        .zip(dest.heads.floor)
        .is_some_and(|(at, floor)| at.0 == floor.0)
    {
        return Ok(anyhow::Error::new(format1::FenceError::Changed).context(refused));
    }
    Ok(anyhow::anyhow!(refused))
}

#[test]
fn randomized_signatures_on_the_same_term_are_not_a_fork() -> Result<()> {
    use crate::format1::{
        head::{HeadDraft, Publication},
        manifest::ManifestMaps,
        page_map::{PAGE_SIZE, PageMap, PageRun},
        piece,
        tree::{DestinationId, Epoch, FounderRoot, Generation, Term, TermSalt},
        words::Words,
    };
    let founder = FounderRoot::from_words(Words::generate()?)?;
    let issue = |salt| {
        founder.issue_writer(
            Term::new(1)?,
            TermSalt::parse(&[salt; 32])?,
            Generation::new(1)?,
        )
    };
    let writer = issue(1)?;
    let renewed = issue(1)?;
    assert_ne!(
        writer.certificate().signature().as_bytes(),
        renewed.certificate().signature().as_bytes()
    );
    let marker = Marker::new(DestinationId::parse(&[1; 16])?, founder.identity()?);
    let scratch = tempfile::tempdir()?;
    let map = |byte, peer| -> Result<PageMap> {
        let pages = vec![byte; PAGE_SIZE as usize];
        let (part, _) = piece::seal(&pages, writer.backup(), scratch.path())?;
        Ok(PageMap::new(
            1,
            blake3::hash(&pages),
            peer,
            vec![part],
            vec![PageRun {
                piece: 0,
                first_slot: 0,
                pages: 1,
            }],
        )?)
    };
    let content = map(1, None)?;
    let names = map(2, Some(content.digest()))?;
    let manifest = renewed.seal_manifest(
        &marker,
        Generation::new(2)?,
        Epoch::new(1)?,
        &[],
        &ManifestMaps::new(names, content)?,
        scratch.path(),
    )?;
    let head = HeadDraft::new(
        &renewed,
        &marker,
        &manifest,
        Publication {
            version: 1,
            commitment: blake3::hash(b"images"),
            parent: None,
        },
    )?
    .sign()?;
    let path = head.name().to_string();
    assert!(judge(None, head.as_bytes(), &path, &marker, &writer)?.is_some());
    assert!(judge(None, head.as_bytes(), &path, &marker, &issue(2)?).is_err());
    let next = |first| {
        founder.issue_writer(
            Term::new(2)?,
            TermSalt::parse(&[3; 32])?,
            Generation::new(first)?,
        )
    };
    assert!(judge(None, head.as_bytes(), &path, &marker, &next(3)?)?.is_some());
    assert!(judge(None, head.as_bytes(), &path, &marker, &next(2)?).is_err());
    Ok(())
}
