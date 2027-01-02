use super::{
    AfterAnswer, CatalogStage, MAX_READER_ADVANCES, Onward, READER_IMAGE_FILE, ReaderImage,
    ReaderScratchFailure, ReaderStaging, Selection, StageAt, Trusted, Unconfirmed, WITNESS_WAIT,
    Witness, Witnessed, accepted, adoption, given_up, place_of, uncontradicted, within,
};
use crate::{
    db::sqlite::{Destination, SqliteCatalog, images::rebuild},
    engine::{
        create::directory_of,
        format1::{
            CatalogImages, Destination as Remote, HeadSelection, ReadCredential, SelectionNotice,
        },
        ownership::ReaderBase,
        progress::{Phase, Progress},
        recipients::parse_phrase,
        restore::Reader,
    },
    format1::{
        head::{self, Operation},
        hpke::{BackupKeys, Member},
        sign::BackupId,
        text::{BrowseCredential, WriterCredential},
        tree::{Epoch, FounderRoot, Generation, Root, Term},
    },
    storage::{DestinationKind, Store},
};
use anyhow::{Context as _, Result, anyhow, ensure};

use std::path::Path;
use zeroize::Zeroizing;

pub(super) enum Phrase {
    Founder(FounderRoot),
    Recipient(Root, BackupId),
    Browse(BrowseCredential),
}

impl Phrase {
    pub(super) fn backup(&self) -> Result<BackupId> {
        Ok(match self {
            Self::Founder(words) => *words.identity()?.backup(),
            Self::Recipient(_, id) => *id,
            Self::Browse(key) => *key.backup(),
        })
    }
    fn credential(&self) -> ReadCredential<'_> {
        match self {
            Self::Founder(words) => ReadCredential::Founder(words),
            Self::Recipient(root, _) => ReadCredential::Member(root),
            Self::Browse(key) => ReadCredential::Browse(key),
        }
    }

    async fn open(&self, kind: DestinationKind, at: &str) -> Result<Remote> {
        match self {
            Self::Founder(words) => Remote::from_words(kind, at, words).await,
            Self::Recipient(_, backup) => Remote::open(kind, at, backup).await,
            Self::Browse(key) => Remote::open(kind, at, key.backup()).await,
        }
    }
}

pub(super) enum ReadAccess {
    Founder(FounderRoot, BackupKeys),
    Recipient(Root, Member, i64),
}

impl ReadAccess {
    pub(super) fn new(phrase: Phrase, member: Option<Member>, recipient: i64) -> Result<Self> {
        Ok(match phrase {
            Phrase::Browse(_) => anyhow::bail!("A browse credential opens only the names image"),
            Phrase::Founder(words) => {
                let keys = words.backup_keys()?;
                Self::Founder(words, keys)
            }
            Phrase::Recipient(root, _) => Self::Recipient(
                root,
                member.context("Missing recipient credential")?,
                recipient,
            ),
        })
    }
    pub(super) fn reader(&self) -> Reader<'_> {
        match self {
            Self::Founder(words, keys) => Reader {
                root: words.as_recipient(),
                recipient: 0,
                keys,
                credential: ReadCredential::Founder(words),
            },
            Self::Recipient(root, member, recipient) => Reader {
                root,
                recipient: *recipient,
                keys: match member {
                    Member::Reader(r) => r.backup_keys(),
                    Member::CoOwner(w) => w.backup_keys(),
                },
                credential: ReadCredential::Member(root),
            },
        }
    }
}

pub(super) struct PublicationRead {
    pub place: (DestinationKind, String),
    pub words: Phrase,
    pub keep: adoption::Keep,
    selection: Selection,
    install: bool,
    reference: Option<BackupId>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Binding {
    Local {
        directory: (u64, u64),
        namespace: (u64, u64),
    },
    Remote,
}

impl Binding {
    fn at(kind: DestinationKind, dest: &Remote) -> Result<Self> {
        Ok(if kind == DestinationKind::Filesystem {
            Binding::Local {
                directory: dest
                    .store
                    .held_identity()?
                    .context("Destination is not held")?,
                namespace: dest
                    .store
                    .held_namespace()?
                    .context("Destination namespace is not held")?,
            }
        } else {
            Binding::Remote
        })
    }
}

pub(super) struct Found {
    pub dest: Box<Remote>,
    pub head: HeadSelection,
    pub generation: u64,
    pub version: u64,
    pub ident: [u8; 16],
    pub binding: Binding,
    pub newer: Option<Newer>,
    /// Why the newest head could not be told, for a read of a generation.
    newest_error: Option<String>,
    term: Term,
    epoch: Epoch,
}

/// What to say when a newer head than the selected one could not be used. The
/// term ranks first: after a founder recovery the newer head can have a lower
/// generation.
fn skipped_warning(head: &HeadSelection, at: &str) -> Option<String> {
    let (term, newer) = head.skipped?;
    let at = crate::utils::format::escaped_text(at);
    let (used, generation) = head.rank();
    let (newer, generation) = (newer.get(), generation.get());
    let (later, from) = if let Some(used) = used.filter(|used| term > *used) {
        (
            format!(" of writer term {}", term.get()),
            format!(" of the earlier writer term {}", used.get()),
        )
    } else {
        (String::new(), String::new())
    };
    Some(format!(
        "Warning: {at} lists catalog generation {newer}{later}, which is damaged or not of this \
         backup. Using generation {generation}{from}: newer versions may be missing. Try another \
         destination first."
    ))
}

impl Found {
    fn skipped_warning(&self, at: &str) -> Option<String> {
        skipped_warning(&self.head, at)
    }

    fn source<'a>(&self, rows: &'a [Destination]) -> Result<&'a Destination> {
        rows.iter()
            .find(|d| d.ident == Some(self.ident))
            .context("Catalog does not record this destination")
    }

    /// The warning of a read that could not tell whether the generation it
    /// was asked for is the newest there.
    pub(super) fn newer_unchecked(&self) -> Option<String> {
        self.newest_error.as_ref().map(|why| {
            format!(
                "Warning: whether the destination holds a newer catalog than generation {} \
                 could not be told: {why}",
                self.generation
            )
        })
    }
}

pub(super) struct Staged {
    pub shown: String,
    pub rebound: adoption::Rebound,
    pub unread: Vec<String>,
    pub destinations: Vec<Destination>,
    pub on_record: Vec<Destination>,
    pub losses: u64,
    pub given_up: Vec<(i64, crate::engine::verify::Sample<std::path::PathBuf>)>,
    pub recipient: i64,
    pub member: Option<Member>,
    pub writer: Option<Box<WriterCredential>>,
    pub onward: Onward,
    completed_at: Option<i64>,
    completed_versions: u64,
    target: String,
    aliases: Vec<String>,
}

impl PublicationRead {
    pub(super) fn begin(
        from: &str,
        reference: Option<&str>,
        selection: Selection,
        install: bool,
        ask: impl FnOnce() -> Result<Zeroizing<String>>,
    ) -> Result<Self> {
        selection.asked_within()?;
        let place = place_of(from)?;
        let backup = reference.map(BackupId::from_reference_text).transpose()?;
        let phrase = ask()?;
        let words = parse_phrase(&phrase)?;
        drop(phrase);
        let words = if let Some(backup) = backup {
            // The founding words also work with their explicit reference.
            let backup_words = words.to_text()?;
            let founder = FounderRoot::from_words(words)?;
            if founder.identity()?.backup().matches(&backup) {
                Phrase::Founder(founder)
            } else {
                Phrase::Recipient(
                    Root::from_words(crate::format1::words::Words::parse(backup_words)?)?,
                    backup,
                )
            }
        } else {
            Phrase::Founder(FounderRoot::from_words(words)?)
        };
        Ok(Self {
            place,
            words,
            selection,
            install,
            reference: backup,
            keep: None,
        })
    }

    pub(super) async fn find(&self) -> Result<Found> {
        Box::pin(self.at(&self.place.1)).await
    }

    async fn open(&self, at: &str) -> Result<Remote> {
        if let Some(id) = self.reference {
            Remote::open(self.place.0, at, &id).await
        } else {
            self.words.open(self.place.0, at).await
        }
    }

    async fn at(&self, at: &str) -> Result<Found> {
        let dest = match Box::pin(self.open(at)).await {
            Ok(dest) => dest,
            Err(error) => return Err(self.open_error(at, error).await),
        };
        self.select(dest, at).await
    }

    async fn open_error(&self, at: &str, error: anyhow::Error) -> anyhow::Error {
        use crate::storage::{Absent, Namespace, ObjectKey};
        let shown = crate::utils::format::escaped_path(Path::new(at));
        let absent = error
            .downcast_ref::<Absent>()
            .is_some_and(|a| matches!(a.key, ObjectKey::Format1Marker));
        if absent {
            let backup = self.words.backup().ok();
            if let Some(id) = backup
                && let Ok(Some(store)) = Store::open(self.place.0, at, &Namespace::format1(&id))
            {
                match store.format1_namespace_exists().await {
                    Ok(true)=>return anyhow!("{shown}: the namespace of the backup exists but has no destination marker"),
                    Ok(false) => return anyhow!("{}", self.nothing_at(at)),
                    Err(uncertain)=>return error.context(format!("{shown}: the marker is missing; the backup namespace could not be checked: {uncertain:#}")),
                }
            }
        }
        if self.place.0 == DestinationKind::S3 {
            error.context(format!(
                "{shown}: the marker of the destination could not be checked"
            ))
        } else {
            super::first_open_failed(at, &self.nothing_at(at), &error)
        }
    }

    /// Nothing of the backup is at `at`, by what the caller named it with.
    fn nothing_at(&self, at: &str) -> String {
        let shown = crate::utils::format::escaped_path(Path::new(at));
        match self.words {
            Phrase::Founder(_) if self.reference.is_none() => super::no_backup_of_the_phrase(at),
            Phrase::Browse(_) if self.reference.is_none() => {
                format!("No backup of this browse credential is at {shown}.")
            }
            _ => format!("No backup of this reference is at {shown}."),
        }
    }

    fn no_head_at(&self, at: &str) -> String {
        let at = crate::utils::format::escaped_path(Path::new(at));
        self.selection.generation.map_or_else(
            || format!("{at}: no authenticated head matches the requested publication"),
            |n| {
                format!(
                    "{at}: no catalog of generation {n} that these words can authenticate is there"
                )
            },
        )
    }

    const fn operation(&self) -> Operation {
        if self.install {
            Operation::Strict
        } else {
            Operation::ReadOnly
        }
    }

    async fn select(&self, dest: Remote, at: &str) -> Result<Found> {
        ensure!(
            !self.install || !dest.used_founder_fallback(),
            "A fallback namespace can be read but cannot be installed"
        );
        let authority = self.words.credential().authority();
        let operation = self.operation();
        let mut newest = None;
        let mut newest_error = None;
        let mut highest_term = None;
        let head = if let Some(code) = &self.selection.exactly {
            let exact = dest
                .exactly(authority, code, |n| match n {
                    SelectionNotice::Unreadable(s) | SelectionNotice::EvidenceLimit(s) => {
                        eprintln!("{s}");
                    }
                })
                .await?;
            highest_term = exact.highest_term;
            if exact.head.is_none() {
                let matching = dest
                    .generation(authority, code.generation, operation)
                    .await?;
                let reason = if matching.is_some() {
                    "is different from the one you noted"
                } else {
                    "is not at this destination: it was pruned, or never published there"
                };
                anyhow::bail!(
                    "Catalog generation {} {reason}. {}. Try another destination or the code of a newer run",
                    code.generation.get(),
                    super::nothing_done(self.install)
                );
            }
            exact.head
        } else if let Some(n) = self.selection.generation {
            // An install needs the highest proven term; a read only reports
            // a newer head and must not depend on unrelated objects.
            newest = match dest.newest(authority, operation).await {
                Ok(head) => head,
                Err(error) if !self.install => {
                    newest_error = Some(format!("{error:#}"));
                    None
                }
                Err(error) => return Err(error),
            };
            dest.generation(authority, Generation::new(n)?, operation)
                .await?
        } else {
            dest.newest(authority, operation).await?
        }
        .with_context(|| self.no_head_at(at))?;
        ensure!(
            !self.install || head.signature_warning().is_none(),
            "Cannot install a head with an invalid signature"
        );
        let selected = head.selected(dest.marker())?;
        let admitted = selected.admitted();
        let binding = admitted.binding();
        let version = admitted.publication().version;
        let generation = binding.generation.get();
        if let Err(below) = self.selection.reached(at, generation, self.install) {
            return Err(match skipped_warning(&head, at) {
                Some(warning) => anyhow::anyhow!("{below:#}\n{warning}"),
                None => below,
            });
        }
        let ident = dest.marker().destination().as_bytes().try_into()?;
        let (mut term, mut epoch) = (
            binding.term.max(highest_term.unwrap_or(binding.term)),
            binding.epoch,
        );
        if self.install && self.selection.exactly.is_some() {
            // Never install without accounting for higher proven terms/epochs.
            newest = dest.newest(authority, operation).await?;
        }
        let newer = if let Some(latest) = newest {
            let latest = latest.selected(dest.marker())?.admitted().binding();
            term = term.max(latest.term);
            epoch = epoch.max(latest.epoch);
            let taken = (binding.term, binding.generation);
            newer_than(taken, (latest.term, latest.generation))
        } else {
            None
        };
        let binding = Binding::at(self.place.0, &dest)?;
        Ok(Found {
            dest: Box::new(dest),
            head,
            generation,
            version,
            ident,
            binding,
            newer,
            newest_error,
            term,
            epoch,
        })
    }

    async fn prepare(
        &self,
        mut found: Found,
        at: &StageAt<'_>,
        progress: Option<&Progress>,
    ) -> Result<(Found, CatalogStage, Staged, std::path::PathBuf)> {
        for advance in 0..=MAX_READER_ADVANCES {
            let (mut stage, path) = CatalogStage::start(at)?;
            stage.create_file(&path)?;
            let attempt = Box::pin(self.stage(&found, &path, progress)).await;
            let staged = match attempt {
                Ok(staged) => staged,
                Err(err) => {
                    if self.selection.selected_generation().is_none()
                        && advance < MAX_READER_ADVANCES
                    {
                        let next = match self.find().await {
                            Ok(next) => next,
                            Err(check) => {
                                return Err(given_up(
                                    stage,
                                    err.context(format!(
                                        "and the final head check failed: {check:#}"
                                    )),
                                ));
                            }
                        };
                        if next.generation > found.generation {
                            stage.remove()?;
                            found = next;
                            continue;
                        }
                    }
                    return Err(given_up(stage, err));
                }
            };
            let next = self.at(&staged.target).await?;
            ensure!(
                next.binding == found.binding && next.ident == found.ident,
                "The destination changed during recovery"
            );
            if next.head.bytes() != found.head.bytes() {
                ensure!(
                    self.selection.selected_generation().is_none()
                        && next.generation > found.generation,
                    "The selected head changed during recovery"
                );
                stage.remove()?;
                found = next;
                continue;
            }
            // A damaged newer head can have arrived while this one was read.
            found.head.skipped = next.head.skipped;
            return Ok((found, stage, staged, path));
        }
        anyhow::bail!("The catalog advanced too many times during recovery")
    }

    fn confirmation(
        &self,
        found: &Found,
        staged: &Staged,
        path: &Path,
        witnesses: Vec<Witness>,
    ) -> Result<(Vec<adoption::Person>, Trusted)> {
        let (people, descriptions) = if self.install {
            adoption::people(path, self.keep)?
        } else {
            (Vec::new(), Vec::new())
        };
        let trusted = Trusted {
            people: descriptions,
            at: staged.shown.clone(),
            generation: found.generation,
            newer: found.newer,
            onward: staged.onward,
            version: found.version,
            completed_at: staged.completed_at,
            completed_versions: staged.completed_versions,
            witnesses,
            ask: self.selection.at_least.is_none() && self.selection.exactly.is_none(),
            exactly: self.selection.exactly,
        };
        Ok((people, trusted))
    }

    pub(super) async fn confirmed(
        &self,
        found: Found,
        at: StageAt<'_>,
        progress: Option<&Progress>,
        warn: impl FnOnce(&str),
        confirm: impl AsyncFnOnce(&Trusted) -> Result<bool>,
    ) -> Result<(Found, CatalogStage, Staged, Vec<Witness>)> {
        let (found, stage, mut staged, path) = Box::pin(self.prepare(found, &at, progress)).await?;
        if let Some(p) = progress {
            p.show(Phase::Witnesses);
        }
        let (witnesses, term, epoch, mut floors) =
            Box::pin(self.witnesses(&found, &staged.destinations)).await;
        if let Some(p) = progress {
            p.show(Phase::Idle);
        }
        // Nobody is asked about, or told what follows from, what is refused.
        if self.install
            && let Some(Member::CoOwner(writer)) = &staged.member
        {
            let selected = found.head.selected(found.dest.marker())?;
            let selected = selected.admitted().binding().epoch;
            if let Err(e) = adoption::co_owner_goes_on(writer, selected, (term, epoch)) {
                return Err(given_up(stage, e));
            }
        }
        // Staging may have advanced. Report only the final choice, before
        // even the first recipient question, not on each head recheck.
        if let Some(warning) = found.skipped_warning(&staged.shown) {
            warn(&warning);
        }
        let (people, trusted) = self.confirmation(&found, &staged, &path, witnesses)?;
        if let Err(e) = accepted(&trusted, self.selection, self.install, confirm).await {
            return Err(given_up(stage, e));
        }
        let (again, second_term, second_epoch, more) =
            Box::pin(self.witnesses(&found, &staged.destinations)).await;
        let damaged: Vec<_> = again
            .iter()
            .filter(|w| {
                matches!(
                    w.seen,
                    Witnessed::RolledBack { .. } | Witnessed::Replaced(_)
                ) && !trusted.witnesses.contains(w)
            })
            .cloned()
            .collect();
        let fresh = self
            .after_answer(
                &found,
                &staged,
                &again,
                term == second_term && epoch == second_epoch,
            )
            .await
            .map_err(|e| {
                e.context(AfterAnswer {
                    damaged: damaged.clone(),
                    generation: found.generation,
                    install: self.install,
                })
            })?;
        if self.install {
            floors.extend(more);
            let install = self
                .install_grants(
                    &path,
                    &fresh,
                    staged.member.take(),
                    (term, epoch),
                    &floors,
                    &people,
                )
                .and_then(|writer| {
                    SqliteCatalog::finish_install(&path)?;
                    Ok(writer)
                });
            staged.writer = install.map(|w| w.map(Box::new)).map_err(|error| {
                if damaged.is_empty() {
                    error
                } else {
                    super::InstallFailed {
                        generation: fresh.generation,
                        damaged: damaged.clone(),
                        error,
                    }
                    .into()
                }
            })?;
        }
        Ok((fresh, stage, staged, damaged))
    }

    async fn stage(
        &self,
        found: &Found,
        path: &Path,
        progress: Option<&Progress>,
    ) -> Result<Staged> {
        let scratch = path.parent().context("Missing private catalog directory")?;
        let opened = found
            .dest
            .open_catalog_reporting(&found.head, self.words.credential(), scratch, progress)
            .await?;
        let CatalogImages::Both(pair) = opened.images else {
            anyhow::bail!("A working catalog requires both images")
        };
        let recipient = match &self.words {
            Phrase::Browse(_) => anyhow::bail!("Only view can use a browse credential"),
            Phrase::Founder(_) => 0,
            Phrase::Recipient(root, _) => pair
                .checked_rows()
                .query_one(
                    "SELECT recipient_id FROM c.Recipients WHERE state='active' AND public_key=?",
                    [root.recipient_key()?.as_bytes()],
                    |r| r.get(0),
                )
                .context("No active recipient for these words")?,
        };
        let losses = u64::try_from(pair.checked_rows().query_one(
            "SELECT count(*) FROM c.LostChunks",
            [],
            |r| r.get::<_, i64>(0),
        )?)?;
        rebuild(path, &pair, Generation::new(found.generation)?)?;
        drop(pair);
        let catalog = SqliteCatalog::open_private_writable(path)?;
        let on_record = catalog.destinations()?;
        let given_up = if self.install && losses != 0 {
            catalog.given_up()?
        } else {
            Vec::new()
        };
        let (completed_at, completed_versions) =
            catalog.completion(i64::try_from(found.version)?)?;
        drop(catalog);
        let source = found.source(&on_record)?;
        let (target, aliases, unread) = self.bindings(found, &on_record, source).await?;
        let rebound = adoption::source(path, found, source, &target, &aliases, &opened.pieces)?;
        let destinations = SqliteCatalog::open_private_writable(path)?.destinations()?;
        let shown = found.source(&destinations)?.label();
        Ok(Staged {
            target,
            aliases,
            unread,
            shown,
            recipient,
            losses,
            given_up,
            rebound,
            completed_at,
            completed_versions,
            on_record,
            destinations,
            onward: match (&self.words, &opened.member) {
                (Phrase::Founder(_), _) => Onward::NewTerm,
                (_, Some(Member::CoOwner(_))) => Onward::SameTerm,
                _ => Onward::ReadOnly,
            },
            member: opened.member,
            writer: None,
        })
    }

    async fn after_answer(
        &self,
        found: &Found,
        staged: &Staged,
        witnesses: &[Witness],
        stable: bool,
    ) -> Result<Found> {
        if self.selection.selected_generation().is_none()
            && let Err(mut refused) = uncontradicted(witnesses, found.generation, &staged.shown)
        {
            refused.damaged.clear();
            return Err(refused.into());
        }
        ensure!(stable, "Term or epoch evidence changed after confirmation");
        let source = found.source(&staged.on_record)?;
        let (target, aliases, unread) = self.bindings(found, &staged.on_record, source).await?;
        ensure!(
            target == staged.target && aliases == staged.aliases && unread == staged.unread,
            "The destination bindings changed after confirmation"
        );
        let dest = self
            .open(&target)
            .await
            .context("could not be read: its marker")
            .context(Unconfirmed {
                shown: staged.shown.clone(),
                install: self.install,
            })?;
        ensure!(
            Binding::at(self.place.0, &dest)? == found.binding,
            "is not the one the recovery read there: it is another directory"
        );
        ensure!(
            dest.marker().encode() == found.dest.marker().encode(),
            "is not the one the recovery read there: its marker is that of another destination"
        );
        let fresh = self.select(dest, &target).await.context(
            "the selected head was retired during recovery, replaced, or could not be confirmed",
        )?;
        ensure!(
            fresh.head.bytes() == found.head.bytes()
                && fresh.term == found.term
                && fresh.epoch == found.epoch,
            "The catalog changed while the recovery waited for its answer"
        );
        Ok(fresh)
    }

    fn install_grants(
        &self,
        path: &Path,
        found: &Found,
        member: Option<Member>,
        (term, epoch): (Term, Epoch),
        floors: &[adoption::Floor],
        people: &[adoption::Person],
    ) -> Result<Option<WriterCredential>> {
        let cert = head::inspect(
            found.head.bytes(),
            found.head.name(),
            found.dest.marker(),
            self.words.credential().authority(),
            Operation::Strict,
        )
        .certificate?;
        let grant = adoption::Grant {
            cert: &cert,
            floors,
            newest: found
                .newer
                .map_or(0, |newer| newer.generation)
                .max(found.generation),
            term,
            epoch,
            next: Generation::new(found.generation)?.next()?,
            selected_epoch: found
                .head
                .selected(found.dest.marker())?
                .admitted()
                .binding()
                .epoch,
        };
        adoption::writer(path, &self.words, member, grant, people)
    }

    async fn bindings(
        &self,
        found: &Found,
        rows: &[Destination],
        source: &Destination,
    ) -> Result<(String, Vec<String>, Vec<String>)> {
        let mut at = self.place.1.clone();
        let mut aliases = Vec::new();
        let mut unread = Vec::new();
        let backup = found.dest.marker().identity().backup();
        match found.binding {
            Binding::Local { directory, .. } => {
                if source.kind == DestinationKind::Filesystem
                    && directory_of(&source.target) == Some(directory)
                {
                    at.clone_from(&source.target);
                }
                ensure!(
                    directory_of(&at) == Some(directory),
                    "Destination path changed during recovery"
                );
                aliases.extend(
                    rows.iter()
                        .filter(|d| {
                            d.kind == DestinationKind::Filesystem
                                && d.id != source.id
                                && directory_of(&d.target) == Some(directory)
                        })
                        .map(|d| d.target.clone()),
                );
            }
            Binding::Remote => {
                for d in rows
                    .iter()
                    .filter(|d| d.kind == DestinationKind::S3 && d.id != source.id)
                {
                    if crate::storage::s3::target::S3Target::parse(&d.target)
                        .is_ok_and(|t| t.to_string() == at)
                    {
                        aliases.push(d.target.clone());
                        continue;
                    }
                    match Remote::open(d.kind, &d.target, backup).await {
                        Ok(remote)
                            if remote.marker().destination()
                                == found.dest.marker().destination() =>
                        {
                            aliases.push(d.target.clone());
                        }
                        Ok(_) => {}
                        Err(_) => unread.push(d.label()),
                    }
                }
            }
        }
        Ok((at, aliases, unread))
    }

    async fn witnesses(
        &self,
        found: &Found,
        rows: &[Destination],
    ) -> (Vec<Witness>, Term, Epoch, Vec<adoption::Floor>) {
        let mut result = Vec::new();
        let mut floors = Vec::new();
        let (mut term, mut epoch) = (found.term, found.epoch);
        for d in rows.iter().filter(|d| {
            d.ident.is_some_and(|id| id != found.ident) && d.kind != DestinationKind::Detached
        }) {
            let observe = async {
                let dest = Remote::open(d.kind, &d.target, found.dest.marker().identity().backup())
                    .await?;
                ensure!(
                    d.ident.as_ref().map(<[u8; 16]>::as_slice)
                        == Some(dest.marker().destination().as_bytes()),
                    "its marker is another destination's"
                );
                let head = dest
                    .newest(
                        self.words.credential().authority(),
                        if self.install {
                            Operation::Strict
                        } else {
                            Operation::ReadOnly
                        },
                    )
                    .await?;
                let Some(head) = head else {
                    return Ok(d.heads.floor.map_or(Witnessed::Empty, |(floor, _)| {
                        Witnessed::RolledBack { found: None, floor }
                    }));
                };
                let selected = head.selected(dest.marker())?;
                let another = selected.admitted();
                let b = another.binding();
                term = term.max(b.term);
                epoch = epoch.max(b.epoch);
                let generation = b.generation.get();
                floors.push(adoption::Floor {
                    dest: d.id,
                    term: b.term,
                    generation,
                });
                let own = found.head.selected(found.dest.marker())?;
                let chosen = own.admitted();
                let commitment = chosen.publication().commitment;
                Ok::<_, anyhow::Error>(match d.heads.floor {
                    _ if b.term > chosen.binding().term
                        || (b.term == chosen.binding().term
                            && another.term_salt() != chosen.term_salt()) =>
                    {
                        Witnessed::OtherTerm {
                            term: b.term.get(),
                            generation,
                        }
                    }
                    _ if generation > found.generation => Witnessed::Newer(generation),
                    Some((floor, _)) if generation < floor => Witnessed::RolledBack {
                        found: Some(generation),
                        floor,
                    },
                    Some((floor, hash))
                        if generation == floor
                            && *blake3::hash(head.bytes()).as_bytes() != hash =>
                    {
                        Witnessed::Replaced(generation)
                    }
                    _ if generation == found.generation
                        && another.publication().commitment == commitment =>
                    {
                        Witnessed::Same
                    }
                    _ if generation == found.generation => Witnessed::Other,
                    _ => Witnessed::Older(generation),
                })
            };
            let seen = Box::pin(within(WITNESS_WAIT, async {
                observe
                    .await
                    .unwrap_or_else(|e| Witnessed::NotChecked(format!("{e:#}")))
            }))
            .await;
            result.push(Witness {
                name: d.label(),
                seen,
            });
        }
        (result, term, epoch, floors)
    }
}

/// The newest head at a destination, where an older catalog was asked for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Newer {
    pub generation: u64,
    /// It is of a later writer term: someone may have been removed between
    /// the catalog asked for and this one.
    pub later_term: bool,
}

/// The newest head, where it comes after the one `taken`.
/// A head of an earlier term is not the newest whatever its number: a person
/// removed since still has the key of that term.
fn newer_than(taken: (Term, Generation), newest: (Term, Generation)) -> Option<Newer> {
    (newest > taken).then_some(Newer {
        generation: newest.1.get(),
        later_term: newest.0 > taken.0,
    })
}

#[cfg(test)]
pub(in crate::engine) async fn stage_newer_image(
    store: &Store,
    backup: &BackupId,
    label: &str,
    credential: ReadCredential<'_>,
    base: &ReaderBase,
    above: u64,
) -> Result<Option<(u64, [u8; 32], ReaderImage)>> {
    let Some(newer) = newer_head(store, backup, label, credential, above).await? else {
        return Ok(None);
    };
    let (generation, commitment) = (newer.generation, newer.commitment);
    let image = stage_head(newer, credential, base).await?;
    Ok(Some((generation, commitment, image)))
}

/// The newest head of a destination above `above`, checked but not yet
/// staged: telling heads apart costs a listing, staging costs an image.
pub(in crate::engine) struct NewerHead {
    dest: Remote,
    head: HeadSelection,
    gen_num: Generation,
    pub(in crate::engine) generation: u64,
    pub(in crate::engine) commitment: [u8; 32],
}

pub(in crate::engine) async fn newer_head(
    store: &Store,
    backup: &BackupId,
    label: &str,
    credential: ReadCredential<'_>,
    above: u64,
) -> Result<Option<NewerHead>> {
    let dest = Remote::from_store(store.clone(), backup, label.to_owned()).await?;
    let Some(head) = dest
        .newest(credential.authority(), Operation::ReadOnly)
        .await?
    else {
        return Ok(None);
    };
    let selected = head.selected(dest.marker())?;
    let admitted = selected.admitted();
    let gen_num = admitted.binding().generation;
    if gen_num.get() <= above {
        return Ok(None);
    }
    // A replan has no independent channel for changing the signature status
    // of the initial selection. Do not silently use a warned archive here.
    ensure!(
        head.signature_warning().is_none(),
        "Newer catalog has an invalid signature"
    );
    let commitment = *admitted.publication().commitment.as_bytes();
    Ok(Some(NewerHead {
        dest,
        head,
        gen_num,
        generation: gen_num.get(),
        commitment,
    }))
}

/// Rebuild the images of a newer head into private scratch.
pub(in crate::engine) async fn stage_head(
    newer: NewerHead,
    credential: ReadCredential<'_>,
    base: &ReaderBase,
) -> Result<ReaderImage> {
    let NewerHead {
        dest,
        head,
        gen_num,
        ..
    } = newer;
    #[cfg(test)]
    if super::FAIL_READER_SCRATCH
        .try_with(|n| n.set(n.get() + 1))
        .is_ok()
    {
        return Err(std::io::Error::from_raw_os_error(libc::ENOSPC)).context(ReaderScratchFailure);
    }
    let (directory, _) = base.scratch().context(ReaderScratchFailure)?;
    let mut staging = ReaderStaging(Some(directory));
    let directory = staging.directory()?;
    directory
        .create_database_file(READER_IMAGE_FILE)
        .context(ReaderScratchFailure)?;
    let path = directory.path().join(READER_IMAGE_FILE);
    let opened = dest
        .open_catalog(&head, credential, directory.path())
        .await?;
    let CatalogImages::Both(pair) = opened.images else {
        return Err(anyhow!("A restore needs both images"));
    };
    rebuild(&path, &pair, gen_num)?;
    let catalog = SqliteCatalog::open_private_image(&path)?;
    Ok(ReaderImage {
        _staging: staging,
        catalog,
    })
}

impl super::ReadFrom {
    /// A browse credential authenticates names, not the destination list,
    /// holdings, content image, or wraps. Never make up those observations.
    pub(crate) async fn browse<T>(
        &self,
        config: &std::path::Path,
        temp_dir: Option<&std::path::Path>,
        key: BrowseCredential,
        confirm: impl AsyncFnOnce(&Trusted) -> Result<bool>,
        use_names: impl FnOnce(&crate::format1::image::NamesImage) -> Result<T>,
    ) -> Result<T> {
        ensure!(
            self.reference.is_none(),
            "A browse credential already names its backup"
        );
        self.selection.asked_within()?;
        let read = PublicationRead {
            place: place_of(&self.destination)?,
            words: Phrase::Browse(key),
            selection: self.selection,
            install: false,
            reference: None,
            keep: None,
        };
        let found = read.find().await?;
        let base = super::reader_base(config, temp_dir, found.binding)?;
        for warning in crate::engine::scratch::existing_warnings(config, &base.path) {
            eprintln!("{warning}");
        }
        let (directory, _) = base.scratch()?;
        let staging = ReaderStaging(Some(directory));
        if let Some(warning) = found.newer_unchecked() {
            eprintln!("{warning}");
        }
        let result = Box::pin(async {
            let dir = staging.0.as_ref().context("Missing private scratch")?;
            let opened = found
                .dest
                .open_catalog(&found.head, read.words.credential(), dir.path())
                .await?;
            if let Some(warning) = opened.signature_warning {
                eprintln!(
                    "WARNING: catalog admitted by its tag despite signature failure: {warning:?}"
                );
            }
            let CatalogImages::Names(names) = opened.images else {
                anyhow::bail!("Expected only the names image")
            };
            let mut completed_at = None;
            let mut completed_versions = 0;
            for version in names.versions()?.rows() {
                let version = version?;
                if version.completed_at.is_some() {
                    completed_at = version.completed_at;
                    completed_versions += 1;
                }
            }
            let trusted = Trusted {
                at: self.destination.clone(),
                generation: found.generation,
                newer: found.newer,
                onward: Onward::ReadOnly,
                version: found.version,
                completed_at,
                completed_versions,
                witnesses: Vec::new(),
                people: Vec::new(),
                ask: self.selection.at_least.is_none() && self.selection.exactly.is_none(),
                exactly: self.selection.exactly,
            };
            if let Some(warning) = found.skipped_warning(&trusted.at) {
                super::warn_stderr(&warning);
            }
            eprintln!("A browse credential cannot check other destinations or file content.");
            accepted(&trusted, self.selection, false, confirm).await?;
            let fresh = read.find().await?;
            ensure!(
                fresh.binding == found.binding && fresh.head.bytes() == found.head.bytes(),
                "Nothing was used: the selected publication changed after confirmation"
            );
            use_names(&names)
        })
        .await;
        staging.remove()?;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A later term is newer whatever the numbers; within one the number is.
    #[test]
    fn a_later_term_follows_any_generation_of_an_earlier_one() -> Result<()> {
        let at = |term, generation| anyhow::Ok((Term::new(term)?, Generation::new(generation)?));
        let newer = |generation, later_term| {
            Some(Newer {
                generation,
                later_term,
            })
        };
        assert_eq!(newer_than(at(1, 1000)?, at(2, 5)?), newer(5, true));
        assert_eq!(newer_than(at(1, 5)?, at(2, 6)?), newer(6, true));
        assert_eq!(newer_than(at(1, 5)?, at(1, 6)?), newer(6, false));
        assert_eq!(newer_than(at(1, 5)?, at(1, 5)?), None);
        assert_eq!(newer_than(at(2, 5)?, at(1, 1000)?), None);
        Ok(())
    }
}
