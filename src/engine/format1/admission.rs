use std::{cmp::Ordering, path::Path};

use anyhow::{Context as _, Result, bail, ensure};
use subtle::ConstantTimeEq as _;

use crate::{
    format1::{
        head::{
            self, Admission, Authority, Operation, SelectedHead, SignatureWarning, TagEvidence,
        },
        marker::{MARKER_LEN, Marker},
        object_name::{HeadName, TermDirectory},
        sign::{BackupId, CertifiedTerm},
        text::CatalogCode,
        tree::{FounderRoot, Generation, Term, TermSalt},
    },
    storage::{
        BlobCopy, BlobStore as _, DestinationKind, Namespace, ObjectKey, OtherLength, Store,
        check_object,
        format1::{Entry, HeadPath},
    },
    utils::{format::escaped_path, hash::BlobDigest},
};

const LIMIT: usize = 1024;

/// A destination whose marker matches the requested backup.
pub struct Destination {
    pub(crate) store: Store,
    pub(super) marker: Marker,
    fallback: bool,
    label: String,
}

impl Destination {
    /// Open under a pinned backup identity and check the marker first.
    ///
    /// # Errors
    /// Refuses an unavailable destination or an invalid or mismatched marker.
    pub async fn open(kind: DestinationKind, target: &str, backup: &BackupId) -> Result<Self> {
        let store = open_store(kind, target, &Namespace::format1(backup))?;
        Self::from_store(store, backup, crate::storage::label(kind, 0, target)).await
    }

    pub(crate) async fn from_store(store: Store, backup: &BackupId, label: String) -> Result<Self> {
        let store = store.pinned().await?;
        let bytes = match read_marker(&store).await {
            Ok(bytes) => bytes,
            Err(error) if error.is::<OtherLength>() => {
                return Err(error).context(super::FenceError::Marker);
            }
            Err(error) => {
                if !error.is::<crate::storage::Undecided>()
                    && matches!(store.head(&ObjectKey::Format1Marker).await, Ok(None))
                {
                    return Err(error).context(crate::engine::destination::MissingMarker(label));
                }
                return Err(error);
            }
        };
        let marker = Marker::parse(&bytes, backup).context(super::FenceError::Marker)?;
        Ok(Self {
            store,
            marker,
            fallback: false,
            label,
        })
    }

    /// Find a founding phrase's destination, with the read-only namespace fallback.
    ///
    /// # Errors
    /// Refuses uncertainty about the derived namespace or multiple matches.
    pub async fn from_words(
        kind: DestinationKind,
        target: &str,
        founder: &FounderRoot,
    ) -> Result<Self> {
        let identity = founder.identity()?;
        let namespace = Namespace::format1(identity.backup());
        let origin = open_store(kind, target, &namespace)?;
        let label = crate::storage::label(kind, 0, target);
        let refused = match Box::pin(Self::from_store(
            origin.clone(),
            identity.backup(),
            label.clone(),
        ))
        .await
        {
            Ok(destination) => return Ok(destination),
            Err(err) => err,
        };
        if origin.format1_namespace_exists().await? {
            return Err(refused);
        }
        let mut before = None;
        let mut found = None;
        loop {
            let window = origin.format1_namespaces(before.as_ref(), LIMIT).await?;
            for entry in &window {
                if entry.path == namespace.as_str() {
                    return Err(refused);
                }
                let candidate = Namespace::format1_listed(entry.path.clone())?;
                let unreadable = || format!("Cannot read {label} {}/destination", entry.path);
                let store = open_store(kind, target, &candidate)?
                    .pinned()
                    .await
                    .with_context(unreadable)?;
                let wire = match read_marker(&store).await {
                    Ok(wire) => wire,
                    Err(err) if err.is::<OtherLength>() => continue,
                    // No marker, no backup: anything else here is not known.
                    Err(err) => match store.head(&ObjectKey::Format1Marker).await {
                        Ok(None) => continue,
                        _ => return Err(err).with_context(unreadable),
                    },
                };
                let Ok(marker) = Marker::fallback(&wire, founder) else {
                    continue;
                };
                if marker.identity().backup().namespace() != entry.path {
                    continue;
                }
                let destination = Self {
                    store,
                    marker,
                    fallback: true,
                    label: label.clone(),
                };
                if Box::pin(destination.newest(Authority::Founder(founder), Operation::ReadOnly))
                    .await?
                    .is_some()
                {
                    ensure!(
                        found.is_none(),
                        "The founding words match more than one namespace"
                    );
                    found = Some(destination);
                }
            }
            if window.len() < LIMIT {
                return found.ok_or(refused);
            }
            before = window.into_iter().last();
        }
    }

    #[must_use]
    pub fn marker(&self) -> &Marker {
        &self.marker
    }

    pub(crate) fn store(&self) -> &Store {
        &self.store
    }

    #[must_use]
    pub const fn used_founder_fallback(&self) -> bool {
        self.fallback
    }

    /// Select the newest acceptable head in the highest proven term.
    ///
    /// # Errors
    /// Refuses uncertain listings or reads, exhausted scan bounds and forks.
    pub async fn newest(
        &self,
        authority: Authority<'_>,
        operation: Operation,
    ) -> Result<Option<HeadSelection>> {
        let head = self.scan_newest(authority, operation, None).await?;
        if let (Authority::Writer(writer), Operation::ReadOnly, Some(head)) =
            (authority, operation, &head)
        {
            self.check_writer_head(head, writer)?;
        }
        Ok(head)
    }

    pub(super) fn check_writer_head(
        &self,
        head: &HeadSelection,
        writer: &crate::format1::text::WriterCredential,
    ) -> Result<()> {
        let term = head.description.term;
        ensure!(
            term >= writer.term(),
            "{} is behind the writer file (term {} at {})",
            self.label,
            term.get(),
            head.name(),
        );
        ensure!(
            term == writer.term(),
            "{} has a newer term (term {} at {})",
            self.label,
            term.get(),
            head.name(),
        );
        ensure!(
            head.description == Description::from(writer.certificate()),
            "{} has a conflicting certificate at {}",
            self.label,
            head.name(),
        );
        Ok(())
    }

    /// Find one generation without guessing its term. No unreadable candidate
    /// can be counted as proof that only one matching head exists.
    ///
    /// # Errors
    /// Refuses an uncertain lookup or multiple authenticated matches.
    pub async fn generation(
        &self,
        authority: Authority<'_>,
        generation: Generation,
        operation: Operation,
    ) -> Result<Option<HeadSelection>> {
        self.check_authority(authority, operation)?;
        let mut before = None;
        let mut selected = None;
        loop {
            let window = self
                .store
                .format1_entries("heads", before.as_ref(), LIMIT)
                .await?;
            for entry in &window {
                ensure!(
                    !entry.unreadable,
                    "Cannot read {}",
                    self.location(&entry.path)
                );
                if !entry.directory {
                    continue;
                }
                let Ok(directory) = TermDirectory::parse(&entry.path) else {
                    continue;
                };
                let name = HeadName {
                    directory,
                    generation,
                };
                if self
                    .store
                    .head(&ObjectKey::Format1Head(name.into()))
                    .await?
                    .is_some()
                {
                    let candidate = Entry {
                        path: name.to_string(),
                        directory: false,
                        unreadable: false,
                        stamp: None,
                    };
                    if let Some(head) = self
                        .probe(&candidate, authority, operation)
                        .await?
                        .into_selection()
                    {
                        ensure!(
                            selected.is_none(),
                            "More than one head matches generation {}",
                            generation.get()
                        );
                        selected = Some(head);
                    }
                }
            }
            if window.len() < LIMIT {
                return Ok(selected);
            }
            before = window.into_iter().last();
        }
    }

    pub(super) async fn scan_newest(
        &self,
        authority: Authority<'_>,
        operation: Operation,
        mut writer_heads: Option<&mut WriterHeads>,
    ) -> Result<Option<HeadSelection>> {
        self.check_authority(authority, operation)?;
        let writer = strict_writer(authority, operation);
        let mut scan = Scan {
            minimum: writer_heads
                .as_ref()
                .and(writer.as_ref())
                .map(|writer| writer.term),
            ..Scan::default()
        };
        let mut unproven: Option<String> = None;
        let mut inspected = 0;
        let mut before = None;
        loop {
            let window = self
                .store
                .format1_entries("heads", before.as_ref(), LIMIT + 1)
                .await?;
            for entry in &window {
                if !entry.directory {
                    let found = self.probe(entry, authority, operation).await?;
                    scan.consider(found, &entry.path, None, None, writer.as_ref())?;
                    continue;
                }
                let directory = TermDirectory::parse(&entry.path).ok();
                if let (Some(directory), Some(writer), Some(older)) =
                    (directory, writer.as_ref(), writer_heads.as_deref_mut())
                    && directory.term < writer.term
                {
                    if scan.selected.is_none() {
                        self.scan_older(&entry.path, authority, writer, &mut scan, older)
                            .await?;
                    }
                    continue;
                }
                if directory.is_some_and(|dir| {
                    scan.highest
                        .as_ref()
                        .is_some_and(|term| dir.term < term.term)
                }) {
                    continue;
                }
                if inspected == LIMIT {
                    return Err(bound(
                        "head directory",
                        unproven.as_deref().unwrap_or(&entry.path),
                    ));
                }
                inspected += 1;
                let mut proven = None;
                let names = self
                    .store
                    .format1_entries(&entry.path, None, LIMIT + 1)
                    .await?;
                for name in names {
                    let found = self.probe(&name, authority, operation).await?;
                    let accepted = scan.consider(
                        found,
                        &name.path,
                        directory,
                        Some(&mut proven),
                        writer.as_ref(),
                    )?;
                    if let Some(evidence) = writer_heads.as_deref_mut()
                        && let Some(head) = &scan.selected
                    {
                        evidence.seen = evidence.seen.max(Some(head.admitted.generation));
                    }
                    if accepted && proven.is_some() {
                        break;
                    }
                }
                match proven {
                    Some(term)
                        if scan
                            .selected
                            .as_ref()
                            .is_none_or(|selected| selected.directory() != directory) =>
                    {
                        scan.unusable = scan.unusable.max(Some(term));
                    }
                    None if unproven
                        .as_ref()
                        .is_none_or(|previous| &entry.path < previous) =>
                    {
                        unproven = Some(entry.path.clone());
                    }
                    _ => {}
                }
            }
            if window.len() <= LIMIT {
                break;
            }
            before = window.into_iter().last();
        }
        scan.finish()
    }

    /// Find a catalog code and report unreadable names and bounded evidence scans.
    ///
    /// # Errors
    /// Refuses a failed listing or two matching heads at this destination.
    pub async fn exactly(
        &self,
        authority: Authority<'_>,
        code: &CatalogCode,
        mut notice: impl FnMut(SelectionNotice),
    ) -> Result<ExactSelection> {
        self.check_authority(authority, Operation::ReadOnly)?;
        let generation = format!("/{:020}", code.generation.get());
        let mut before = None;
        let mut selected = None;
        let mut evidence = Scan::default();
        loop {
            let window = self
                .store
                .format1_entries("heads", before.as_ref(), LIMIT)
                .await?;
            for entry in &window {
                if !entry.directory {
                    if let Some(found) = self.exact_probe(entry, authority, &mut notice).await {
                        evidence.record(found.proofs());
                    }
                    continue;
                }
                let target = format!("{}{generation}", entry.path);
                let names = self
                    .store
                    .format1_entries(&entry.path, None, LIMIT + 2)
                    .await?;
                let target_entry = Entry {
                    path: target.clone(),
                    directory: false,
                    unreadable: false,
                    stamp: None,
                };
                let target_listed = self
                    .exact_target_listed(&target_entry, &names, &mut notice)
                    .await;
                let directory = TermDirectory::parse(&entry.path).ok();
                let mut target_proves = false;
                if target_listed
                    && let Some(found) = self
                        .exact_probe(&target_entry, authority, &mut notice)
                        .await
                {
                    target_proves = found.matches_certificate(directory);
                    evidence.record(found.proofs());
                    if let Some((_, head)) = found.accepted.as_ref()
                        && head.generation == code.generation
                        && bool::from(head.commitment.as_bytes().ct_eq(code.commitment()))
                    {
                        ensure!(
                            selected.is_none(),
                            "More than one head matches the catalog code at this destination"
                        );
                        selected = found.into_selection();
                    }
                }
                let mut further = 0;
                for name in names {
                    if name.path == target {
                        if target_proves {
                            break;
                        }
                        continue;
                    }
                    if name.path < target && target_proves {
                        break;
                    }
                    if further == LIMIT {
                        notice(SelectionNotice::EvidenceLimit(self.location(&entry.path)));
                        break;
                    }
                    further += 1;
                    if let Some(found) = self.exact_probe(&name, authority, &mut notice).await {
                        evidence.record(found.proofs());
                        if found.matches_certificate(directory) {
                            break;
                        }
                    }
                }
            }
            if window.len() < LIMIT {
                return Ok(ExactSelection {
                    head: selected,
                    highest_term: evidence.highest.map(|term| term.term),
                });
            }
            before = window.into_iter().last();
        }
    }

    async fn scan_older(
        &self,
        path: &str,
        authority: Authority<'_>,
        writer: &Description,
        scan: &mut Scan,
        older: &mut WriterHeads,
    ) -> Result<()> {
        if older.inspected == LIMIT || older.directories == LIMIT {
            if !older.bounded {
                older.notices.push(format!(
                    "Stopped inspecting older heads at {}",
                    self.location(path)
                ));
                older.bounded = true;
            }
            return Ok(());
        }
        older.directories += 1;
        let names = self
            .store
            .format1_entries(path, None, LIMIT + 1 - older.inspected)
            .await?;
        for name in names {
            if older.inspected == LIMIT {
                older.notices.push(format!(
                    "Stopped inspecting older heads at {}",
                    self.location(&name.path)
                ));
                older.bounded = true;
                break;
            }
            older.inspected += 1;
            match self.probe(&name, authority, Operation::Strict).await {
                Ok(found) => {
                    scan.check_writer(
                        found.proofs().filter(|proof| proof.term >= writer.term),
                        Some(writer),
                    )?;
                    if let Some(head) = found.into_selection()
                        && let Ok(name) = HeadName::parse(head.name())
                        && name.directory.term < writer.term
                    {
                        let selected = head.selected(self.marker())?;
                        let admitted = selected.admitted();
                        older.heads.push((
                            name,
                            blake3::hash(head.bytes()),
                            admitted.binding(),
                            admitted.publication(),
                        ));
                    }
                }
                Err(err) => older.notices.push(err.to_string()),
            }
        }
        Ok(())
    }

    pub(super) fn location(&self, path: &str) -> String {
        format!("{} {}", self.label, printable(path))
    }

    /// Why no good head at or above the recorded one is here, told from the
    /// exact object of the recorded head: other bytes there are a replaced
    /// head, its confirmed absence a destination rolled back. Without its name
    /// there is no object to look at, and neither is told.
    ///
    /// # Errors
    /// An answer that proves neither is an error, never an absence.
    pub(crate) async fn below_floor(
        &self,
        name: Option<HeadName>,
        hash: [u8; 32],
    ) -> Result<super::FenceError> {
        // A recovery can know a floor without the name of its head.
        let Some(name) = name else {
            return Ok(super::FenceError::Unnamed);
        };
        let digest = BlobDigest {
            hash,
            len: HEAD_LEN,
        };
        let key = ObjectKey::Format1Head(name.into());
        let uncertain = || {
            format!(
                "Cannot tell whether the head on record is gone or replaced at {}",
                self.location(&name.to_string())
            )
        };
        match check_object(&self.store, &key, digest)
            .await
            .with_context(uncertain)?
        {
            BlobCopy::Damaged => Ok(super::FenceError::Changed),
            BlobCopy::Gone => Ok(super::FenceError::Behind),
            BlobCopy::Unread(error) => Err(error.context(uncertain())),
            BlobCopy::Blob(()) => {
                bail!("{}: it was not the newest a moment ago", uncertain())
            }
        }
    }

    pub(super) async fn floor_matches(
        &self,
        name: HeadName,
        hash: blake3::Hash,
        authority: Authority<'_>,
    ) -> Result<()> {
        let path = name.to_string();
        let found = self
            .probe(
                &Entry {
                    path: path.clone(),
                    directory: false,
                    unreadable: false,
                    stamp: None,
                },
                authority,
                Operation::Strict,
            )
            .await?;
        ensure!(
            found.accepted.is_some() && blake3::hash(&found.wire) == hash,
            "Destination head differs from its recorded floor at {}",
            self.location(&path),
        );
        Ok(())
    }

    async fn exact_target_listed(
        &self,
        target: &Entry,
        names: &[Entry],
        notice: &mut impl FnMut(SelectionNotice),
    ) -> bool {
        if names.iter().any(|name| name.path == target.path) {
            return true;
        }
        let found = match HeadPath::listed(target.path.clone()) {
            Ok(path) => self
                .store
                .head(&ObjectKey::Format1Head(path))
                .await
                .map(|meta| meta.is_some()),
            Err(err) => Err(err),
        };
        if let Ok(listed) = found {
            listed
        } else {
            notice(SelectionNotice::Unreadable(format!(
                "Cannot read {}",
                self.location(&target.path)
            )));
            false
        }
    }

    async fn exact_probe(
        &self,
        entry: &Entry,
        authority: Authority<'_>,
        notice: &mut impl FnMut(SelectionNotice),
    ) -> Option<Probe> {
        match self.probe(entry, authority, Operation::ReadOnly).await {
            Ok(found) => Some(found),
            Err(error) => {
                notice(SelectionNotice::Unreadable(error.to_string()));
                None
            }
        }
    }

    fn check_authority(&self, authority: Authority<'_>, operation: Operation) -> Result<()> {
        let backup = self.marker.identity().backup();
        match authority {
            Authority::Browse(key) => ensure!(
                key.backup().matches(backup),
                "Browse key belongs to a different backup"
            ),
            Authority::Writer(key) => ensure!(
                key.backup().matches(backup),
                "Writer belongs to a different backup"
            ),
            Authority::Founder(founder) => {
                if self.fallback {
                    ensure!(
                        operation == Operation::ReadOnly,
                        "The founder namespace fallback is read-only"
                    );
                } else {
                    ensure!(
                        founder.identity()?.backup().matches(backup),
                        "The founding words belong to a different backup"
                    );
                }
            }
            Authority::Public => {}
        }
        Ok(())
    }

    /// Prune has already scanned all directories and proved the line.
    /// Read the exact name again without repeating a catalog-code search.
    pub(in crate::engine) async fn retained_head(
        &self,
        name: HeadName,
        digest: [u8; 32],
    ) -> Result<HeadSelection> {
        let entry = Entry {
            path: name.to_string(),
            directory: false,
            unreadable: false,
            stamp: None,
        };
        let head = self
            .probe(&entry, Authority::Public, Operation::Strict)
            .await?
            .into_selection()
            .with_context(|| {
                format!("Cannot authenticate retained head {name}: missing or invalid")
            })?;
        ensure!(
            blake3::hash(head.bytes()).as_bytes() == &digest,
            "Retained head changed: {name}"
        );
        Ok(head)
    }

    async fn probe(
        &self,
        entry: &Entry,
        authority: Authority<'_>,
        operation: Operation,
    ) -> Result<Probe> {
        let path = &entry.path;
        let unreadable = || format!("Cannot read {}", self.location(path));
        ensure!(!entry.unreadable, "{}", unreadable());
        let key = ObjectKey::Format1Head(HeadPath::listed(path.clone()).with_context(unreadable)?);
        let wire = match self.store.get_whole_into(&key, HEAD_LEN, Vec::new()).await {
            Ok(wire) => wire,
            Err(error) if error.is::<OtherLength>() => return Ok(Probe::default()),
            Err(error) => return Err(error.context(unreadable())),
        };
        let inspection = head::inspect(&wire, path, &self.marker, authority, operation);
        let certificate = inspection.certificate.ok().as_ref().map(Description::from);
        let tag = inspection.tag_evidence.as_ref().map(Description::from);
        let accepted = inspection.admission.ok().map(|admitted| {
            let (binding, commitment, warning) = match admitted {
                Admission::Clean(head) => (head.binding(), head.publication().commitment, None),
                Admission::Warned(head) => (
                    head.binding(),
                    head.publication().commitment,
                    Some(head.signature_warning()),
                ),
            };
            (
                *self.marker.identity().backup(),
                Admitted {
                    generation: binding.generation,
                    commitment,
                    warning,
                },
            )
        });
        Ok(Probe {
            wire,
            path: path.to_owned(),
            certificate,
            tag,
            accepted,
        })
    }
}

#[derive(Default)]
pub(super) struct WriterHeads {
    pub(super) seen: Option<Generation>,
    pub(super) heads: Vec<(
        HeadName,
        blake3::Hash,
        crate::format1::manifest::ManifestBinding,
        crate::format1::head::Publication,
    )>,
    pub(super) notices: Vec<String>,
    inspected: usize,
    directories: usize,
    bounded: bool,
}

const HEAD_LEN: u64 = head::HEAD_LEN as u64;

async fn read_marker(store: &Store) -> Result<Vec<u8>> {
    store
        .get_whole_into(&ObjectKey::Format1Marker, MARKER_LEN as u64, Vec::new())
        .await
}

fn strict_writer(authority: Authority<'_>, operation: Operation) -> Option<Description> {
    match (authority, operation) {
        (Authority::Writer(writer), Operation::Strict) => {
            Some(Description::from(writer.certificate()))
        }
        _ => None,
    }
}

fn open_store(kind: DestinationKind, target: &str, namespace: &Namespace) -> Result<Store> {
    Store::open(kind, target, namespace)?.context("Destination is detached")
}

fn printable(path: &str) -> String {
    escaped_path(Path::new(path))
}

fn bound(kind: &str, path: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "Too many {kind} candidates at {}. Use --exactly CODE or remove the named junk.",
        printable(path)
    )
}

/// Find all destinations that can authenticate the requested catalog.
///
/// # Errors
/// A failed listing stops selection. If no candidate matches and a read
/// was uncertain, all such reads have been reported to the notice callback.
pub async fn select_exact<'a>(
    destinations: &'a [Destination],
    authority: Authority<'_>,
    code: &CatalogCode,
    mut notice: impl FnMut(SelectionNotice),
) -> Result<Vec<(&'a Destination, HeadSelection)>> {
    let mut matches = Vec::new();
    let mut unreadable = None;
    for destination in destinations {
        let exact = destination
            .exactly(authority, code, |event| {
                if let SelectionNotice::Unreadable(name) = &event {
                    unreadable.get_or_insert_with(|| name.clone());
                }
                notice(event);
            })
            .await?;
        if let Some(head) = exact.head {
            matches.push((destination, head));
        }
    }
    if matches.is_empty()
        && let Some(unreadable) = unreadable
    {
        bail!("No matching head could be verified. {unreadable}");
    }
    Ok(matches)
}

/// An exact lookup and the highest authenticated term observed during it.
pub struct ExactSelection {
    pub head: Option<HeadSelection>,
    pub highest_term: Option<Term>,
}

/// A report emitted by exact selection.
#[derive(Debug)]
pub enum SelectionNotice {
    Unreadable(String),
    EvidenceLimit(String),
}

#[derive(Debug)]
pub(crate) struct WriterBlocked(pub(super) Term);

impl std::fmt::Display for WriterBlocked {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            out,
            "Term {} supersedes or conflicts with this writer. Ask the founder to recover the backup before writing.",
            self.0.get()
        )
    }
}

impl std::error::Error for WriterBlocked {}

/// The exact bytes and authentication outcome of one selected head.
pub struct HeadSelection {
    /// Listing evidence only, never an authenticated generation or floor.
    pub(crate) skipped: Option<(Term, Generation)>,
    path: String,
    wire: Vec<u8>,
    backup: BackupId,
    admitted: Admitted,
    description: Description,
}

impl HeadSelection {
    pub(crate) fn rank(&self) -> (Option<Term>, Generation) {
        (
            self.directory().map(|dir| dir.term),
            self.admitted.generation,
        )
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.path
    }

    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.wire
    }

    #[must_use]
    pub const fn signature_warning(&self) -> Option<SignatureWarning> {
        self.admitted.warning
    }

    pub(crate) fn selected<'a>(
        &'a self,
        marker: &Marker,
    ) -> Result<SelectedHead<'a, Option<SignatureWarning>>> {
        ensure!(
            self.backup.matches(marker.identity().backup()),
            "Head belongs to a different backup"
        );
        Ok(SelectedHead::from_selected(
            &self.wire,
            &self.path,
            marker,
            self.admitted.warning,
        )?)
    }

    fn directory(&self) -> Option<TermDirectory> {
        HeadName::parse(&self.path).ok().map(|name| name.directory)
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct Description {
    pub(super) term: Term,
    salt: TermSalt,
    first: Generation,
    writer: Box<[u8]>,
}

impl Description {
    pub(super) fn directory(&self) -> TermDirectory {
        TermDirectory::new(self.term, &self.salt)
    }
}

impl From<&CertifiedTerm> for Description {
    fn from(cert: &CertifiedTerm) -> Self {
        Self {
            term: cert.term(),
            salt: *cert.salt(),
            first: cert.first_generation(),
            writer: cert.writer_key().as_bytes().into(),
        }
    }
}

impl From<&TagEvidence<'_>> for Description {
    fn from(tag: &TagEvidence<'_>) -> Self {
        Self {
            term: tag.term,
            salt: tag.salt,
            first: tag.first,
            writer: tag.writer_key.as_slice().into(),
        }
    }
}

struct Admitted {
    generation: Generation,
    commitment: blake3::Hash,
    warning: Option<SignatureWarning>,
}

#[derive(Default)]
struct Probe {
    wire: Vec<u8>,
    path: String,
    certificate: Option<Description>,
    tag: Option<Description>,
    accepted: Option<(BackupId, Admitted)>,
}

impl Probe {
    fn matches_certificate(&self, directory: Option<TermDirectory>) -> bool {
        self.certificate
            .as_ref()
            .is_some_and(|term| Some(term.directory()) == directory)
    }

    fn proofs(&self) -> impl Iterator<Item = &Description> {
        self.certificate.iter().chain(&self.tag)
    }

    fn into_selection(self) -> Option<HeadSelection> {
        let (backup, admitted) = self.accepted?;
        Some(HeadSelection {
            skipped: None,
            wire: self.wire,
            path: self.path,
            backup,
            admitted,
            description: self.tag.or(self.certificate)?,
        })
    }
}

#[derive(Default)]
struct Scan {
    minimum: Option<Term>,
    highest: Option<Description>,
    fork: bool,
    selected: Option<HeadSelection>,
    refused: usize,
    highest_refused: Option<(Term, Generation)>,
    unusable: Option<Term>,
}

impl Scan {
    fn record(&mut self, terms: impl Iterator<Item = impl std::borrow::Borrow<Description>>) {
        for term in terms {
            let term = term.borrow();
            match self
                .highest
                .as_ref()
                .map(|highest| term.term.cmp(&highest.term))
            {
                None | Some(Ordering::Greater) => {
                    self.highest = Some(Description {
                        term: term.term,
                        salt: term.salt,
                        first: term.first,
                        writer: term.writer.clone(),
                    });
                    self.fork = false;
                }
                Some(Ordering::Equal) if self.highest.as_ref() != Some(term) => self.fork = true,
                _ => {}
            }
        }
    }

    fn check_writer<'a>(
        &mut self,
        proofs: impl Iterator<Item = &'a Description>,
        writer: Option<&Description>,
    ) -> Result<()> {
        let minimum = self.minimum;
        self.record(proofs.filter(|proof| minimum.is_none_or(|term| proof.term >= term)));
        if let Some(writer) = writer
            && let Some(proof) = self.highest.as_ref()
            && (proof.term > writer.term
                || (proof.term == writer.term && (proof != writer || self.fork)))
        {
            return Err(WriterBlocked(proof.term).into());
        }
        Ok(())
    }

    fn consider(
        &mut self,
        found: Probe,
        path: &str,
        directory: Option<TermDirectory>,
        proven: Option<&mut Option<Term>>,
        writer: Option<&Description>,
    ) -> Result<bool> {
        self.check_writer(found.proofs(), writer)?;
        if let Some(proven) = proven
            && found
                .proofs()
                .any(|term| Some(term.directory()) == directory)
        {
            *proven = directory.map(|dir| dir.term);
        }
        let Some(head) = found.into_selection() else {
            self.refused += 1;
            if self.refused == LIMIT {
                return Err(bound("refused head", path));
            }
            // A wrong-length probe has no wire or path. Use only the
            // canonical name from the listing, not any of its contents.
            if let Ok(name) = HeadName::parse(path) {
                self.highest_refused = self
                    .highest_refused
                    .max(Some((name.directory.term, name.generation)));
            }
            return Ok(false);
        };
        if self
            .selected
            .as_ref()
            .is_none_or(|selected| head.rank() > selected.rank())
        {
            self.selected = Some(head);
        }
        Ok(true)
    }

    fn finish(mut self) -> Result<Option<HeadSelection>> {
        if let Some(highest) = self.highest {
            ensure!(
                !self.fork,
                "Conflicting certificates for term {}",
                highest.term.get()
            );
            ensure!(
                self.unusable != Some(highest.term)
                    && self.selected.as_ref().and_then(HeadSelection::directory)
                        == Some(highest.directory()),
                "No acceptable head for proven term {}",
                highest.term.get(),
            );
        }
        if let (Some(head), Some((term, generation))) = (&mut self.selected, self.highest_refused)
            && (Some(term), generation) > head.rank()
        {
            head.skipped = Some((term, generation));
        }
        Ok(self.selected)
    }
}
