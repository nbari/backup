//! Install or privately read one authenticated publication. Only a named
//! recovery takes the catalog locks or changes the configuration directory.
mod adoption;
mod publication;
use crate::{
    db::sqlite::{Destination, SqliteCatalog, recovery_backup_id},
    engine::{
        create::{PlaceFor, Staging, check_name, ensure_names_free, put_in_place},
        lock::CatalogLock,
        progress::Progress,
        scratch::ScratchDirectory,
        wkey,
    },
    format1::{head::SignatureWarning, sign::BackupId, text::CatalogCode},
    storage::{DestinationKind, Store},
    utils::format::escaped_path,
};
use adoption::Rebound;
use anyhow::{Context as _, Result, anyhow};
pub use publication::Newer;
#[cfg(test)]
use publication::stage_newer_image;
use publication::{Binding, PublicationRead, ReadAccess};
pub(super) use publication::{newer_head, stage_head};
use std::{
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
/// A recovery that may go ahead: the name is free, and held.
pub struct Recovery {
    keep: adoption::Keep,
    config_dir: PathBuf,
    name: String,
    _lock: CatalogLock,
    progress: Option<std::sync::Arc<Progress>>,
}

/// How a recovered catalog goes on, by whose words recovered it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Onward {
    /// The founder publishes in a new writer term.
    NewTerm,
    /// A co-owner stays in the term of the catalog: a newer head of that
    /// term refuses its runs.
    SameTerm,
    /// A reader writes nothing.
    ReadOnly,
}

/// What a recovery did.
#[derive(Debug)]
pub struct Recovered {
    /// Where the catalog of the backup is now.
    pub db_path: PathBuf,
    /// Number of accepted chunk losses recorded by the authenticated images.
    pub accepted_losses: u64,
    /// Kept versions and paths affected by the accepted losses.
    pub given_up: Vec<(i64, crate::engine::verify::Sample<PathBuf>)>,
    /// The generation of the publication it was recovered from.
    pub generation: u64,
    /// The latest version it holds.
    pub version: u64,
    /// The generation of the newest head at the destination recovered from,
    /// when an older publication was asked for and that head is one of the
    /// destination's.
    pub newer: Option<Newer>,
    /// How this catalog can go on where that newer head is.
    pub onward: Onward,
    /// Where the destination recovered from is on record now (its label):
    /// where it was when that is the directory it was recovered from,
    /// however that was spelled.
    pub at: String,
    /// What it changed of the destinations on record.
    pub rebound: Rebound,
    /// The other S3 destinations on record that could not be looked at, to
    /// tell whether they are the one recovered from (by their labels): they
    /// stay as they are.
    pub unread: Vec<String>,
    /// The destinations on record, as they are now.
    pub destinations: Vec<Destination>,
    /// The other destinations found with a damaged head (rolled back or
    /// replaced) only in the look after the answer, or in another state
    /// than they were told in before it: told by the caller, since nothing
    /// told them yet.
    pub damaged: Vec<Witness>,
}

/// Why a recovery installed nothing once the answer was given: what was
/// confirmed was looked at again and did not hold (the reason is the error
/// this is the context of). It carries the destinations found with a
/// damaged head only in that look, to be told before the refusal, which
/// would hide them otherwise.
#[derive(Debug)]
pub struct AfterAnswer {
    /// The destinations with a damaged head not told yet.
    pub damaged: Vec<Witness>,
    /// The generation that was about to be installed, which what they show
    /// is told against.
    pub generation: u64,
    pub(crate) install: bool,
}

impl std::fmt::Display for AfterAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let command = if self.install { "recovery" } else { "command" };
        write!(
            f,
            "{}: what was confirmed was looked at again after the answer, \
             and did not hold. Run the {command} again",
            nothing_done(self.install)
        )
    }
}

/// Why a recovery installed nothing: the destination recovered from,
/// opened afresh, could not be confirmed to be the one it read (the reason
/// is the error this is the context of: it could not be read, or it is not
/// that one). Said in a recovery's words: there is no catalog installed
/// yet to edit.
#[derive(Debug)]
struct Unconfirmed {
    /// The destination recovered from (its label).
    shown: String,
    install: bool,
}

impl std::fmt::Display for Unconfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let command = if self.install { "recovery" } else { "command" };
        write!(
            f,
            "{}: {} could not be confirmed as the destination the {command} read. \
             Check that it is that destination and that its marker can be read. Run the {command} again",
            nothing_done(self.install),
            self.shown
        )
    }
}

fn nothing_done(install: bool) -> &'static str {
    if install {
        "Nothing was installed"
    } else {
        "Nothing was used"
    }
}

/// A recovery that failed to install its catalog, or its writer file once the
/// catalog was in place, after the look after the answer found other
/// destinations with a damaged head that nothing told yet. It is the error
/// of the installation as it is (its words, its causes, and whether the
/// catalog is in place), with those destinations, to be told before it.
#[derive(Debug)]
pub struct InstallFailed {
    /// The destinations with a damaged head not told yet.
    pub damaged: Vec<Witness>,
    /// The generation that was being installed.
    pub generation: u64,
    /// The error of the installation.
    pub(crate) error: anyhow::Error,
}

impl std::fmt::Display for InstallFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.error)
    }
}

impl std::error::Error for InstallFailed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.error.source()
    }
}

fn warn_stderr(warning: &str) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr(), "{warning}");
}

impl Recovery {
    /// Begin to recover the backup `name` in `config_dir`: under its lock,
    /// where nothing of a backup of that name is. What a `new` or a `recover`
    /// of the name that stopped left in its staging directory goes.
    ///
    /// # Errors
    /// Returns an error if the name is not one a backup can have, the backup
    /// is locked ([`crate::engine::lock::CatalogBusy`]), or anything of a
    /// backup of that name is there.
    pub fn begin(config_dir: &Path, name: &str) -> Result<Self> {
        check_name(name).map_err(|err| anyhow!("{err}"))?;
        super::ownership::writer(config_dir, name)?;
        // Where it really is, once: a link on the way to it that leads
        // elsewhere later does not take the recovery with it.
        let config_dir = std::fs::canonicalize(config_dir).map_err(|err| {
            anyhow!(
                "Cannot open the configuration directory {}: {err}",
                escaped_path(config_dir)
            )
        })?;
        let db_path = config_dir.join(format!("{name}.db"));
        let wkey_path = wkey::writer_path(&config_dir, name);
        ensure_names_free(&db_path, &wkey_path, name, PlaceFor::Recover)?;
        let lock = CatalogLock::try_acquire(&config_dir, name)?;
        Staging::remove_left(&config_dir, name)?;
        ensure_names_free(&db_path, &wkey_path, name, PlaceFor::Recover)?;
        Ok(Self {
            config_dir,
            name: name.to_string(),
            _lock: lock,
            progress: None,
            keep: None,
        })
    }

    pub(crate) fn with_people(mut self, ask: fn(&str) -> Result<bool>) -> Self {
        self.keep = Some(ask);
        self
    }

    pub(crate) fn with_progress(mut self, progress: Option<std::sync::Arc<Progress>>) -> Self {
        self.progress = progress;
        self
    }

    /// Recover the backup from the destination `from`, by the head of the
    /// generation `selection` names there or, without one, by the latest;
    /// `phrase` gives the recovery phrase. What is about to be trusted is
    /// given to `confirm` before the catalog is put in place, which it is
    /// only if `confirm` says so. It is asked (`Trusted::ask`) unless the
    /// minimum generation is reached or the exact catalog code matches. Once it
    /// said so, the destinations are looked at once more, each at its own
    /// time: the destination recovered from, opened afresh, and the bindings
    /// first, then (without a generation asked for) the other destinations'
    /// newest heads, and the selected head last, through that fresh opening,
    /// right before the catalog is put in place. Nothing gives
    /// one view of the stores and the local install at once: each look is
    /// of the moment it was made.
    ///
    /// # Errors
    /// Returns an error if the phrase cannot be had or is not one, `from` is
    /// not a destination of the backup of that phrase, what is there is not
    /// what a publication of it put there, it is below the generation
    /// `selection` must reach, it differs from the exact catalog code, another
    /// destination on record holds a newer catalog or another one of the same
    /// generation (unless a generation was asked for, [`Contradicted`]),
    /// `confirm` does not confirm it, the
    /// head or the destinations changed meanwhile or another destination
    /// contradicts it once it was confirmed (said to be nothing installed,
    /// with the reason), a catalog of the backup is in the
    /// configuration directory already, or the catalog cannot be put in
    /// place. Nothing is put in
    /// place then, unless the error says it is (its writer file could not be
    /// saved after installing the catalog).
    pub async fn recover(
        self,
        from: &str,
        selection: impl Into<Selection>,
        phrase: impl FnOnce() -> Result<Zeroizing<String>>,
        confirm: impl FnOnce(&Trusted) -> Result<bool>,
    ) -> Result<Recovered> {
        Box::pin(self.recover_with(from, None, selection, phrase, warn_stderr, confirm)).await
    }

    /// Recover using a recipient's 24 words and a reference pinning the
    /// backup identity. Verify the certified head before opening a member
    /// slot; a slot cannot authenticate its own head.
    ///
    /// # Errors
    /// Returns what [`Self::recover`] returns, and what a reference that is
    /// not one or a manifest with no valid grant for the phrase returns.
    pub async fn recover_recipient(
        self,
        from: &str,
        reference: &str,
        selection: impl Into<Selection>,
        phrase: impl FnOnce() -> Result<Zeroizing<String>>,
        confirm: impl FnOnce(&Trusted) -> Result<bool>,
    ) -> Result<Recovered> {
        Box::pin(self.recover_with(
            from,
            Some(reference),
            selection,
            phrase,
            warn_stderr,
            confirm,
        ))
        .await
    }

    async fn recover_with(
        self,
        from: &str,
        reference: Option<&str>,
        selection: impl Into<Selection>,
        phrase: impl FnOnce() -> Result<Zeroizing<String>>,
        warn: impl FnOnce(&str),
        confirm: impl FnOnce(&Trusted) -> Result<bool>,
    ) -> Result<Recovered> {
        let mut read = PublicationRead::begin(from, reference, selection.into(), true, phrase)?;
        read.keep = self.keep;
        // Held until the catalog is in place: no other recovery here looks
        // for the catalogs of the backup, under any name, meanwhile.
        let _recovering = lock_directory(&self.config_dir)?;
        if let Some(other) = catalog_of(&self.config_dir, &read.words.backup()?)? {
            return Err(anyhow!(
                "The backup \"{other}\" in {} is this backup. Rerun `recover` with `--config` \
                 pointing to a new, empty directory. Do not use both catalogs to write to \
                 the destinations.",
                escaped_path(&self.config_dir)
            ));
        }

        let found = read.find().await?;
        let (found, staging, staged, damaged) = Box::pin(read.confirmed(
            found,
            StageAt::Install {
                config: &self.config_dir,
                name: &self.name,
            },
            self.progress.as_deref(),
            warn,
            async |trusted| confirm(trusted),
        ))
        .await?;
        let CatalogStage::Install(staging) = staging else {
            return Err(anyhow!("recovery staging has no installation catalog"));
        };
        let db_path = self.config_dir.join(format!("{}.db", self.name));
        let install = ensure_names_free(
            &db_path,
            &wkey::writer_path(&self.config_dir, &self.name),
            &self.name,
            PlaceFor::Recover,
        )
        .and_then(|()| adoption::install(&staging, &db_path, staged.writer.map(|w| *w)));
        if let Err(error) = install {
            return Err(if damaged.is_empty() {
                error
            } else {
                InstallFailed {
                    damaged,
                    generation: found.generation,
                    error,
                }
                .into()
            });
        }
        Ok(Recovered {
            db_path,
            generation: found.generation,
            version: found.version,
            newer: found.newer,
            onward: staged.onward,
            at: staged.shown,
            accepted_losses: staged.losses,
            given_up: staged.given_up,
            rebound: staged.rebound,
            unread: staged.unread,
            destinations: staged.destinations,
            damaged,
        })
    }
}
enum StageAt<'a> {
    Install { config: &'a Path, name: &'a str },
    Read(&'a super::ownership::ReaderBase),
}

enum CatalogStage {
    Install(RecoveryStaging),
    Read(ReaderStaging),
}

impl CatalogStage {
    fn start(at: &StageAt<'_>) -> Result<(Self, PathBuf)> {
        match at {
            StageAt::Install { config, name } => {
                let staging = RecoveryStaging(Staging::make(config, name)?);
                let path = staging.catalog();
                Ok((Self::Install(staging), path))
            }
            StageAt::Read(base) => {
                let (directory, _) = base.scratch()?;
                let path = directory.path().join(READER_IMAGE_FILE);
                Ok((Self::Read(ReaderStaging(Some(directory))), path))
            }
        }
    }

    fn create_file(&mut self, path: &Path) -> Result<()> {
        match self {
            Self::Install(_) => {
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)?;
                Ok(())
            }
            Self::Read(staging) => {
                staging
                    .directory()?
                    .create_database_file(READER_IMAGE_FILE)?;
                Ok(())
            }
        }
    }

    fn remove(self) -> Result<()> {
        match self {
            Self::Install(staging) => staging.remove(),
            Self::Read(staging) => staging.remove(),
        }
    }
}

/// The arguments shared by commands that read a catalog at a destination.
#[derive(Debug)]
pub struct ReadFrom {
    pub destination: String,
    pub selection: Selection,
    pub reference: Option<String>,
}

/// A checked publication and the single store it may read file content from.
pub(crate) struct ReadBackup {
    pub catalog: SqliteCatalog,
    scratch: ReaderStaging,
    access: ReadAccess,
    pub signature_warning: Option<SignatureWarning>,
    pub store: Store,
    pub dest_id: i64,
    pub at: String,
    pub from: PathBuf,
    pub on_record: Vec<Destination>,
    pub generation: u64,
    pub damaged: Vec<Witness>,
    held: Option<u64>,
}

fn reader_base(
    config: &Path,
    temp_dir: Option<&Path>,
    binding: Binding,
) -> Result<super::ownership::ReaderBase> {
    let path = temp_dir.map_or_else(std::env::temp_dir, Path::to_path_buf);
    let directory = super::ownership::ReaderBase::open_directory(&path)
        .with_context(|| format!("cannot open scratch base {}", escaped_path(&path)))?;
    if let Binding::Local {
        directory: destination,
        namespace,
    } = binding
    {
        anyhow::ensure!(
            super::ownership::outside_directory(&directory, destination)?
                && super::ownership::outside_directory(&directory, namespace)?,
            "Choose a scratch directory outside the selected destination: {}",
            escaped_path(&path)
        );
    }
    if config.is_dir() {
        super::ownership::outside_config(config, &path, &directory)?;
    }
    Ok(super::ownership::ReaderBase {
        path,
        external: Some(directory),
    })
}

impl ReadFrom {
    pub(crate) async fn read(
        &self,
        config: &Path,
        temp_dir: Option<&Path>,
        progress: Option<&Progress>,
        phrase: impl FnOnce() -> Result<Zeroizing<String>>,
        confirm: impl AsyncFnOnce(&Trusted) -> Result<bool>,
        mut warn: impl FnMut(String),
    ) -> Result<ReadBackup> {
        let read = PublicationRead::begin(
            &self.destination,
            self.reference.as_deref(),
            self.selection,
            false,
            phrase,
        )?;
        let found = read.find().await?;
        let base = reader_base(config, temp_dir, found.binding)?;
        for warning in super::scratch::existing_warnings(config, &base.path) {
            warn(warning);
        }
        // Before the question: the answer may depend on it.
        if let Some(warning) = found.newer_unchecked() {
            warn(warning);
        }
        let (found, stage, staged, damaged) = Box::pin(read.confirmed(
            found,
            StageAt::Read(&base),
            progress,
            |message| warn(message.to_owned()),
            confirm,
        ))
        .await?;
        let CatalogStage::Read(mut scratch) = stage else {
            return Err(anyhow!("the catalog was not staged for reading"));
        };
        if found.dest.used_founder_fallback() {
            warn("Found the backup by matching the founding words in another namespace; using that namespace for this read only.".to_owned());
        }
        if let Some(warning) = found.head.signature_warning() {
            warn(format!(
                "WARNING: catalog admitted by its tag despite signature failure: {warning:?}"
            ));
        }
        let catalog = SqliteCatalog::open_private_image(
            &scratch.directory()?.path().join(READER_IMAGE_FILE),
        )?;
        let dest_id = staged
            .destinations
            .iter()
            .find(|dest| dest.ident == Some(found.ident))
            .context("the staged catalog no longer names the destination")?
            .id;
        Ok(ReadBackup {
            catalog,
            scratch,
            access: ReadAccess::new(read.words, staged.member, staged.recipient)?,
            signature_warning: found.head.signature_warning(),
            store: found.dest.store,
            dest_id,
            at: staged.shown,
            from: PathBuf::from(read.place.1),
            on_record: staged.on_record,
            generation: found.generation,
            damaged,
            held: staged.rebound.held,
        })
    }
}

impl ReadBackup {
    pub(crate) fn reader(&self) -> super::restore::Reader<'_> {
        self.access.reader()
    }
    pub(crate) fn version_notice(&self, version: i64) -> Result<Option<String>> {
        let whole = self
            .catalog
            .version_seals(version)?
            .iter()
            .any(|seal| seal.dest_id == self.dest_id && seal.held_at.is_some());
        if whole {
            return Ok(None);
        }
        let at = escaped_path(Path::new(&self.at));
        Ok(Some(match self.held {
            Some(held) => format!(
                "{at} holds all chunks of version {held}, the newest version it holds whole. It lacks chunks of version {version}."
            ),
            None => format!("{at} holds no version whole. It lacks chunks of version {version}."),
        }))
    }

    /// Close SQLite before unlinking the private image, reporting cleanup errors.
    pub(crate) fn finish<T>(self, result: Result<T>) -> Result<T> {
        drop(self.catalog);
        match (result, self.scratch.remove()) {
            (result, Ok(())) => result,
            (Ok(_), Err(err)) => Err(err),
            (Err(err), Err(cleanup)) => {
                Err(err.context(format!("and staging was not removed: {cleanup:#}")))
            }
        }
    }
}

/// Which publication a recovery takes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Selection {
    /// The generation to recover by: the newest at the destination without
    /// one.
    pub generation: Option<u64>,
    /// The generation it must reach (`--at-least`, a number that `run` or
    /// `verify` printed while the backup was healthy): one below it is
    /// refused before anything is staged, and once it is reached the
    /// operator is not asked.
    pub at_least: Option<u64>,
    /// The recorded code a publication must match before it can be used.
    pub exactly: Option<CatalogCode>,
}

impl From<Option<u64>> for Selection {
    fn from(generation: Option<u64>) -> Self {
        Self {
            generation,
            ..Self::default()
        }
    }
}

impl Selection {
    /// Whether the generation asked for is one the selection may reach.
    ///
    /// # Errors
    /// Returns an error if it is below the generation to reach or the
    /// exact catalog code conflicts with another selection.
    pub fn asked_within(self) -> Result<()> {
        anyhow::ensure!(
            self.exactly.is_none() || (self.generation.is_none() && self.at_least.is_none()),
            "--exactly conflicts with --generation and --at-least"
        );
        match (self.generation, self.at_least) {
            (Some(asked), Some(least)) if asked < least => Err(anyhow!(
                "generation {asked} was asked for, below generation {least} given with \
                 --at-least"
            )),
            _ => Ok(()),
        }
    }

    fn selected_generation(self) -> Option<u64> {
        self.exactly
            .map(|code| code.generation.get())
            .or(self.generation)
    }

    /// Whether `generation`, the one selected at `from`, reaches the
    /// generation to reach.
    fn reached(self, from: &str, generation: u64, install: bool) -> Result<()> {
        self.asked_within()?;
        match self.at_least {
            Some(least) if generation < least => Err(anyhow!(
                "{}: the newest authenticated catalog there is generation {generation}, \
                 below generation {least} given with --at-least: the destination was rolled \
                 back, or that catalog was never published there. {}",
                escaped_path(Path::new(from)),
                nothing_done(install)
            )),
            _ => Ok(()),
        }
    }
}

/// What a recovery is about to trust, told before the catalog is put in
/// place. All of it comes from the catalog the head authenticates, and the
/// heads of the other destinations: nothing a store makes up, such as the
/// time it says an object was written.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Trusted {
    /// Role, name, date and key fingerprint of every grant being retained.
    pub people: Vec<String>,
    /// The destination it is recovered from (its label).
    pub at: String,
    /// The generation of the catalog.
    pub generation: u64,
    /// The generation of the newest head there, when an older one was
    /// asked for, and how the catalog goes on beside it.
    pub newer: Option<Newer>,
    pub onward: Onward,
    /// Its latest version.
    pub version: u64,
    /// When that version was completed (Unix seconds), by the clock of the
    /// backup host that ran it.
    pub completed_at: Option<i64>,
    /// How many versions it has completed and kept.
    pub completed_versions: u64,
    /// What each other destination on record shows.
    pub witnesses: Vec<Witness>,
    /// Whether the operator is asked for confirmation.
    pub ask: bool,
    /// The catalog code it matched, if the operator gave one.
    pub exactly: Option<CatalogCode>,
}

/// What another destination on record shows of the catalog.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Witness {
    /// The destination, by its label.
    pub name: String,
    pub seen: Witnessed,
}

/// The newest authenticated head at another destination, against the
/// generation recovered and what the recovered catalog knows of it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Witnessed {
    /// The generation recovered, of the same catalog.
    Same,
    /// The generation recovered, of another catalog of the backup.
    Other,
    /// An older generation, not below what the catalog knows of it.
    Older(u64),
    /// A newer generation.
    Newer(u64),
    /// A different, equally ranked certificate, or a newer term.
    OtherTerm { term: u32, generation: u64 },
    /// Below its own floor (`found`: none, no head). The witness comparison
    /// cannot tell a missing head from a replacement. The next run refuses it.
    RolledBack { found: Option<u64>, floor: u64 },
    /// Another head at the generation the catalog knows of it.
    Replaced(u64),
    /// No catalog was published there.
    Empty,
    /// It could not be looked at, and why: not reachable from here, no
    /// namespace of the backup there, or nothing that authenticates.
    NotChecked(String),
}

/// Whether what a recovery is about to trust may be put in place: no other
/// destination contradicts it, unless a generation was asked for, and
/// `confirm` says so.
async fn accepted(
    trusted: &Trusted,
    selection: Selection,
    install: bool,
    confirm: impl AsyncFnOnce(&Trusted) -> Result<bool>,
) -> Result<()> {
    if selection.selected_generation().is_none()
        && let Err(mut refused) =
            uncontradicted(&trusted.witnesses, trusted.generation, &trusted.at)
    {
        refused.why.push_str(". ");
        refused.why.push_str(nothing_done(install));
        return Err(refused.into());
    }
    if confirm(trusted).await? {
        Ok(())
    } else if install {
        Err(anyhow!(
            "Nothing was installed: the catalog was not confirmed (type yes to install it)"
        ))
    } else {
        Err(anyhow!(
            "Nothing was used: the catalog was not confirmed (type yes to use it)"
        ))
    }
}

/// A default recovery refused because another destination on record
/// contradicts the catalog about to be trusted (see [`uncontradicted`]).
#[derive(Debug)]
pub struct Contradicted {
    /// Why, in words, naming the destination.
    why: String,
    /// The destinations that show a damaged head (rolled back or replaced)
    /// and were not told yet: told before the refusal, which would hide
    /// them otherwise.
    pub damaged: Vec<Witness>,
    /// The generation about to be trusted, which what they show is told
    /// against.
    pub generation: u64,
}

impl std::fmt::Display for Contradicted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for Contradicted {}

/// Whether no other destination (`witnesses`) contradicts the catalog of
/// `generation` at `at` about to be trusted: none holds a newer one, nor
/// another one of the same generation (two catalogs of the backup were
/// published at that generation). Neither is refused once a generation is
/// asked for: the operator then takes a side knowingly.
///
/// # Errors
/// Returns the refusal, naming the first destination that contradicts it
/// and `--generation`, with the destinations that show a damaged head.
pub(crate) fn uncontradicted(
    witnesses: &[Witness],
    generation: u64,
    at: &str,
) -> Result<(), Contradicted> {
    let why = witnesses.iter().find_map(|witness| {
        let name = crate::utils::format::escaped_text(&witness.name);
        match witness.seen {
            Witnessed::OtherTerm {term,generation:seen} => Some(format!("{name} holds a conflicting or newer writer term {term} (generation {seen}); inspect both publications before explicitly choosing one")),
            Witnessed::Newer(newer) => Some(format!(
                "{name} holds generation {newer} of the catalog, newer than generation \
                 {generation} at {at}. First find out which host writes this backup now: while \
                 another one does, recover nothing here (two hosts that write one backup stop \
                 each other). Then take one of the catalogs: the newer one by recovering from \
                 that destination (`--from` it), or this one with `--generation {generation}`"
            )),
            Witnessed::Other => Some(format!(
                "{name} holds another catalog of this backup at generation {generation} than the \
                 one at {at}: two catalogs of this backup were published at generation \
                 {generation}. First find out which host writes this backup now. Then take one \
                 of them: recover from a destination that holds it (`--from` that destination), \
                 or take the one at {at} with `--generation {generation}`"
            )),
            Witnessed::Same
            | Witnessed::Older(_)
            | Witnessed::RolledBack { .. }
            | Witnessed::Replaced(_)
            | Witnessed::Empty
            | Witnessed::NotChecked(_) => None,
        }
    });
    match why {
        None => Ok(()),
        Some(why) => Err(Contradicted {
            why,
            damaged: witnesses
                .iter()
                .filter(|witness| {
                    matches!(
                        witness.seen,
                        Witnessed::RolledBack { .. } | Witnessed::Replaced(_)
                    )
                })
                .cloned()
                .collect(),
            generation,
        }),
    }
}

/// `err`, once `staging` is removed, or with why it could not be.
fn given_up(staging: CatalogStage, err: anyhow::Error) -> anyhow::Error {
    match staging.remove() {
        Ok(()) => err,
        Err(left) => err.context(format!("and staging was not removed: {left:#}")),
    }
}

/// A confirmation that confirms, for the tests that recover.
#[cfg(test)]
pub(crate) const CONFIRMED: fn(&Trusted) -> Result<bool> = |_| Ok(true);

// Own the staged catalog across awaits, including cancellation of recovery.
struct RecoveryStaging(Staging);

impl std::ops::Deref for RecoveryStaging {
    type Target = Staging;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for RecoveryStaging {
    fn drop(&mut self) {
        if let Err(err) = self.0.remove() {
            tracing::warn!(error = %err, "cannot remove staged recovery catalog");
        }
    }
}

/// The kind and the spelling of the destination a recovery is from: a disk
/// by its absolute path, an S3 destination by its canonical target. A value
/// that may name S3 and is not a target is refused without being shown (it
/// may carry keys).
///
/// # Errors
fn place_of(from: &str) -> Result<(DestinationKind, String)> {
    match DestinationKind::of_target(from) {
        DestinationKind::S3 => crate::storage::s3::target::S3Target::parse(from)
            .map(|target| (DestinationKind::S3, target.to_string()))
            .map_err(|err| {
                anyhow!(
                    "The destination is not a valid S3 target: {err} (it is not shown: it may \
                     carry keys)"
                )
            }),
        DestinationKind::Filesystem if DestinationKind::may_name_s3(from.as_bytes()) => {
            Err(anyhow!(
                "The destination is not a valid S3 target, and a path cannot look like one (it \
                 is not shown: it may carry keys)"
            ))
        }
        DestinationKind::Filesystem if !Path::new(from).is_absolute() => Err(anyhow!(
            "Destination path must be absolute: {}",
            escaped_path(Path::new(from))
        )),
        DestinationKind::Filesystem => Ok((DestinationKind::Filesystem, from.to_string())),
        DestinationKind::Detached => Err(anyhow!(
            "A backup can be recovered only from a path or an S3 target, not {from}"
        )),
    }
}

/// How long a recovery waits for what another destination shows.
const WITNESS_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// What `looked` tells of another destination, or not checked when it has
/// told nothing within `wait`: a destination that does not answer (a mount
/// that hangs, a store that keeps retrying) does not hold up the recovery.
///
/// The wait bounds how long the recovery waits for a witness, not the
/// process: a read stuck in the system (a hung mount) keeps its blocking
/// thread, and the runtime waits for that thread when the command ends. The
/// recovery has installed the catalog, or refused, by then, and has printed
/// what it did (its report, or the error of the refusal); only the end of
/// the command, and its exit status, wait for the read to return. Nothing
/// such a read does writes anything.
async fn within(wait: std::time::Duration, looked: impl Future<Output = Witnessed>) -> Witnessed {
    tokio::time::timeout(wait, looked)
        .await
        .unwrap_or_else(|_| Witnessed::NotChecked(format!("no answer within {wait:?}")))
}

fn lock_directory(config_dir: &Path) -> Result<super::lock::HeldLock> {
    let directory = std::fs::File::open(config_dir)?;
    match directory.try_lock() {
        Ok(()) => Ok(super::lock::HeldLock::of(directory)),
        Err(std::fs::TryLockError::WouldBlock) => Err(anyhow!(
            "Another recovery is at work in this configuration directory; nothing was changed. \
             Try again when it has finished"
        )),
        Err(std::fs::TryLockError::Error(err)) => {
            Err(anyhow!("Cannot lock {}: {err}", escaped_path(config_dir)))
        }
    }
}

/// The name of a backup in `config_dir` whose catalog has the public key of
/// `keys`, if one has it.
///
/// # Errors
/// Returns an error if the directory cannot be read, or a catalog in it cannot
/// be opened: whether it is of the backup cannot be told then.
fn catalog_of(config_dir: &Path, backup: &BackupId) -> Result<Option<String>> {
    for entry in std::fs::read_dir(config_dir)? {
        let entry = entry?;
        if super::reserved_work_name(entry.file_name().as_encoded_bytes()).is_some() {
            continue;
        }
        let path = entry.path();
        let (Some(name), Some("db")) = (
            path.file_stem().and_then(|stem| stem.to_str()),
            path.extension().and_then(|extension| extension.to_str()),
        ) else {
            continue;
        };
        let key = recovery_backup_id(&path).with_context(|| {
            format!(
                "Cannot tell whether the backup \"{name}\" in this configuration directory \
                     is this one. Recover into a new, empty directory with `--config`."
            )
        })?;
        if key.is_some_and(|key| key.matches(backup)) {
            return Ok(Some(name.to_string()));
        }
    }
    Ok(None)
}
const READER_IMAGE_FILE: &str = "reader-catalog.sqlite";
pub(in crate::engine) const MAX_READER_ADVANCES: u8 = 3;

#[derive(Debug)]
pub(in crate::engine) struct ReaderScratchFailure;

impl std::fmt::Display for ReaderScratchFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cannot stage reader catalog in scratch")
    }
}

pub(in crate::engine) struct ReaderImage {
    // Drop SQLite before the private file's cleanup guard.
    pub(in crate::engine) catalog: SqliteCatalog,
    _staging: ReaderStaging,
}

struct ReaderStaging(Option<ScratchDirectory>);

impl ReaderStaging {
    fn directory(&mut self) -> Result<&mut ScratchDirectory> {
        self.0
            .as_mut()
            .context("reader staging was already handed off")
    }

    fn take(&mut self) -> Result<ScratchDirectory> {
        self.0
            .take()
            .context("reader staging was already handed off")
    }
}

impl ReaderStaging {
    fn remove(mut self) -> Result<()> {
        let directory = self.take()?;
        directory.close().with_context(|| {
            format!(
                "cannot remove catalog scratch {}",
                escaped_path(directory.path())
            )
        })
    }
}

impl Drop for ReaderStaging {
    fn drop(&mut self) {
        if let Some(directory) = &self.0
            && let Err(err) = directory.close()
        {
            tracing::warn!(
                path = %escaped_path(directory.path()),
                error = %err,
                "cannot remove reader catalog scratch"
            );
        }
    }
}

#[cfg(test)]
tokio::task_local! {
    pub(in crate::engine) static FAIL_READER_SCRATCH: std::cell::Cell<usize>;
}
#[cfg(test)]
pub(crate) struct PiecePause {
    pub started: tokio::sync::Notify,
    pub resume: tokio::sync::Notify,
}
#[cfg(test)]
tokio::task_local! {
    pub(crate) static READER_PIECE_PAUSE: std::sync::Arc<PiecePause>;
}
/// Why the first open of the destination `from` failed; `none` is what is
/// said when nothing of the backup is there.
fn first_open_failed(from: &str, none: &str, err: &anyhow::Error) -> anyhow::Error {
    let path = escaped_path(Path::new(from));
    let away = err
        .chain()
        .find_map(|cause| cause.downcast_ref::<crate::storage::NotMounted>());
    let unsure = err
        .chain()
        .find_map(|cause| cause.downcast_ref::<crate::storage::NoNamespace>())
        .map(|found| found.unsure.clone());
    match (away, unsure) {
        (Some(crate::storage::NotMounted::Missing { .. }), _) => anyhow!(
            "The destination {path} is not there. Check its path; if it is on a disk, mount \
             the original disk. Then rerun recovery."
        ),
        (Some(crate::storage::NotMounted::EmptyMountPoint { .. }), _) => anyhow!(
            "{none} If {path} is where a disk is mounted, nothing is mounted there now: mount \
             the original disk."
        ),
        (None, Some(None)) => anyhow!("{none}"),
        (None, Some(Some(why))) => {
            anyhow!("{none} Whether a volume is mounted at {path} cannot be told: {why}")
        }
        (None, None) => anyhow!("{path}: {err:#}"),
    }
}

const ADDED_RECIPIENT_REFERENCE: &str =
    "If you are an added recipient, give the backup reference with --reference.";

/// What a recovery says when nothing of the backup of its phrase is at
/// `from`: the phrase is a valid one (it gave the backup's keys), so it is
/// another backup's, or the destination holds none.
fn no_backup_of_the_phrase(from: &str) -> String {
    let from = crate::utils::format::escaped_path(Path::new(from));
    format!(
        "No backup of this recovery phrase is at {from}. Check the destination and use this \
         backup's founding phrase: rerun recovery and enter the complete 24 words in order. \
         {ADDED_RECIPIENT_REFERENCE}"
    )
}

#[cfg(test)]
mod tests {
    mod published;
    mod read;
    mod trust;
    use super::*;
    use crate::engine::{
        create::{CreateBackupRequest, created as create},
        restore::{RestoreOptions, restore, select},
        run::{IgnoreRules, RunBackupRequest, run},
        testing::{TempRoot, namespace_dir},
    };
    use crate::storage::NoNamespace;
    fn words(text: &str) -> Result<crate::format1::words::Words> {
        crate::engine::recipients::parse_phrase(text)
    }
    fn head_dir(namespace: &Path) -> Result<PathBuf> {
        let mut dirs =
            fs::read_dir(namespace.join("heads"))?.collect::<std::io::Result<Vec<_>>>()?;
        dirs.sort_by_key(std::fs::DirEntry::file_name);
        Ok(dirs.last().context("missing published term")?.path())
    }
    fn copy_catalog(cfg: &Path, path: &Path) -> Result<()> {
        let db = rusqlite::Connection::open(cfg.join("t.db"))?;
        db.execute(
            "VACUUM INTO ?",
            [path.to_str().context("test catalog spelling")?],
        )?;
        Ok(())
    }
    async fn replan(fx: &Fixture) -> Result<Option<(u64, [u8; 32], ReaderImage)>> {
        let founder = crate::format1::tree::FounderRoot::from_words(words(&fx.phrase)?)?;
        let backup = *founder.identity()?.backup();
        let at = fx.dest(0)?.to_str().context("disk target")?;
        let store = Store::open(
            DestinationKind::Filesystem,
            at,
            &crate::storage::Namespace::format1(&backup),
        )?
        .context("no disk")?;
        stage_newer_image(
            &store,
            &backup,
            at,
            crate::engine::format1::ReadCredential::Founder(&founder),
            &crate::engine::ownership::reader_base(&fx.cfg.join("t.db"), None)?,
            1,
        )
        .await
    }

    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn uncertain_mount_details_escape_the_path_each_time() {
        let from = "/disk\nrecovery";
        let source = anyhow::Error::new(NoNamespace {
            destination: PathBuf::from(from),
            namespace: "test-namespace".to_string(),
            unsure: Some("mount status unavailable".to_string()),
        });
        let none = no_backup_of_the_phrase(from);
        let shown = format!("{:?}", first_open_failed(from, &none, &source));
        assert_eq!(shown.matches(r"/disk\x0Arecovery").count(), 2, "{shown}");
        assert!(!shown.contains(from), "{shown}");
        assert!(shown.contains("mount status unavailable"), "{shown}");
    }

    #[tokio::test]
    async fn an_invalid_reference_is_refused_without_asking_for_a_phrase() -> Result<()> {
        let root = TempRoot::new()?;
        let from = root.path().to_str().context("destination path")?;
        for reference in ["backup-ref-00", "backup-recipient-00"] {
            let asked = std::cell::Cell::new(false);
            let result = Recovery::begin(root.path(), "t")?
                .recover_recipient(
                    from,
                    reference,
                    Selection::default(),
                    || {
                        asked.set(true);
                        Err(anyhow!("unexpected phrase prompt"))
                    },
                    |_| Err(anyhow!("unexpected confirmation")),
                )
                .await;
            assert!(!asked.get(), "{reference}: asked for the phrase");
            let error = result.err().context("an invalid reference was accepted")?;
            assert!(!error.to_string().contains(reference), "{error:#}");
            assert!(!root.path().join("t.db").exists());
        }
        Ok(())
    }

    struct Fixture {
        tmp: TempRoot,
        cfg: PathBuf,
        src: PathBuf,
        dests: Vec<PathBuf>,
        phrase: String,
    }

    /// A backup `t` of a source with two files, at two destinations, run
    /// once: each destination holds the catalog it published.
    async fn fixture() -> Result<Fixture> {
        fixture_of(2).await
    }

    /// The backup of [`fixture`], at `count` destinations.
    async fn fixture_of(count: usize) -> Result<Fixture> {
        fixture_in(TempRoot::new()?, count).await
    }

    async fn fixture_in(tmp: TempRoot, count: usize) -> Result<Fixture> {
        let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(src.join("dir"))?;
        fs::write(src.join("a.txt"), b"the first file")?;
        let long: Vec<u8> = (0..200_000_u32).map(|n| (n % 251) as u8).collect();
        fs::write(src.join("dir").join("b.bin"), long)?;
        let dests: Vec<PathBuf> = (0..count)
            .map(|i| tmp.path().join(format!("dest{i}")))
            .collect();
        let created = create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: dests
                .iter()
                .map(|dest| dest.to_string_lossy().into_owned())
                .collect(),
        })?;
        let fx = Fixture {
            tmp,
            cfg,
            src,
            dests,
            phrase: created.recovery_phrase,
        };
        run_in(&fx.cfg).await?;
        Ok(fx)
    }

    /// Run the backup `t` of `cfg`, with its cached keys.
    async fn run_in(cfg: &Path) -> Result<()> {
        Box::pin(run(RunBackupRequest {
            label: None,
            name: "t".to_string(),
            config_dir: cfg.to_path_buf(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            lock: CatalogLock::try_acquire(cfg, "t")?,
        }))
        .await?;
        Ok(())
    }

    impl Fixture {
        fn dest(&self, index: usize) -> Result<&PathBuf> {
            self.dests
                .get(index)
                .ok_or_else(|| anyhow!("no destination {index}"))
        }

        /// A configuration directory of a host that has nothing of the backup.
        fn other_host(&self, name: &str) -> Result<PathBuf> {
            let cfg = self.tmp.path().join(name);
            crate::engine::create::make_config_dir(&cfg)?;
            Ok(cfg)
        }

        /// Recover `t` into `cfg` from `from`, with `phrase`.
        async fn recover(
            &self,
            cfg: &Path,
            from: &Path,
            generation: Option<u64>,
            phrase: &str,
        ) -> Result<Recovered> {
            let phrase = Zeroizing::new(phrase.to_string());
            Recovery::begin(cfg, "t")?
                .recover(
                    &from.to_string_lossy(),
                    generation,
                    move || Ok(phrase),
                    crate::engine::recover::CONFIRMED,
                )
                .await
        }

        /// Restore every file of `version` (the latest without one) of `t`
        /// in `cfg` into `out`, and give the bytes of `a.txt` and `dir/b.bin`.
        async fn restored(
            &self,
            cfg: &Path,
            out: &Path,
            version: Option<i64>,
        ) -> Result<(Vec<u8>, Vec<u8>)> {
            self.restore_version(cfg, out, version).await?;
            let at = out.join(self.src.strip_prefix("/")?);
            Ok((
                fs::read(at.join("a.txt"))?,
                fs::read(at.join("dir").join("b.bin"))?,
            ))
        }

        async fn restore_version(
            &self,
            cfg: &Path,
            out: &Path,
            version: Option<i64>,
        ) -> Result<()> {
            let selection =
                select(cfg, "t", None, version)?.ok_or_else(|| anyhow!("no version"))?;
            let mnemonic = words(&self.phrase)?;
            let report = restore(
                selection,
                mnemonic,
                &RestoreOptions {
                    temp_dir: None,
                    into: out.to_path_buf(),
                    overwrite: false,
                    wider_modes: false,
                },
            )
            .await?;
            assert!(report.failed.is_empty(), "{:?}", report.failed);
            Ok(())
        }
    }

    /// Nothing of the backup `t` is in `cfg`: no catalog, no writer file, no
    /// staging directory.
    fn nothing_in(cfg: &Path) -> Result<()> {
        let left: Vec<String> = fs::read_dir(cfg)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .filter(|name| name != "t.lock")
            .collect();
        assert_eq!(left, Vec::<String>::new());
        Ok(())
    }

    /// Write `bytes` at `path`, in the place of the object there, if one is.
    fn overwrite(path: &Path, bytes: &[u8]) -> Result<()> {
        if path.exists() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        fs::write(path, bytes)?;
        Ok(())
    }

    /// What another destination shows is not waited for longer than the
    /// time given: one that does not answer is not checked, and says why.
    #[tokio::test]
    async fn a_witness_that_does_not_answer_is_not_checked() {
        let wait = std::time::Duration::from_millis(20);
        assert_eq!(
            within(wait, std::future::pending()).await,
            Witnessed::NotChecked("no answer within 20ms".to_string())
        );
        assert_eq!(
            within(wait, std::future::ready(Witnessed::Same)).await,
            Witnessed::Same
        );
    }

    /// A recovery is from a path or an S3 target, each in the spelling it
    /// is on record in; a value that may name S3 and is not a target is
    /// refused, and never shown.
    #[test]
    fn a_recovery_is_from_a_path_or_an_s3_target() -> Result<()> {
        assert_eq!(
            place_of("s3://host/bucket/a/")?,
            (DestinationKind::S3, "s3://host/bucket/a".to_string())
        );
        assert_eq!(
            place_of("/mnt/a")?,
            (DestinationKind::Filesystem, "/mnt/a".to_string())
        );
        for refused in [
            "s3://KEY:CANARY@host/bucket",
            "/mnt/s3:CANARY",
            "https://CANARY",
        ] {
            let Err(err) = place_of(refused) else {
                return Err(anyhow!("a value that is not a target was taken"));
            };
            assert!(!format!("{err:#}").contains("CANARY"), "{err:#}");
        }
        assert!(place_of("relative").is_err());
        assert!(place_of(&DestinationKind::detached_target(&[1; 16])).is_err());
        Ok(())
    }

    /// The first look of a recovery at its destination tells, in words of its
    /// own (there is no installed catalog to edit), the phrase of another
    /// backup apart from a disk that is not there, from the backup's
    /// directory without its marker, and from a marker that cannot be read.
    #[tokio::test]
    async fn recovery_refuses_a_name_taken_after_confirmation() -> Result<()> {
        let fx = fixture_of(1).await?;
        let from = fx.dest(0)?.to_str().context("nontext destination")?;
        let cfg = fx.other_host("new-host")?;
        let occupied = cfg.join("t.db-wal");
        let err = Recovery::begin(&cfg, "t")?
            .recover(
                from,
                None,
                || Ok(Zeroizing::new(fx.phrase.clone())),
                |_| {
                    fs::write(&occupied, b"leftover")?;
                    Ok(true)
                },
            )
            .await
            .err()
            .context("recovery installed a catalog over a leftover name")?;
        let shown = format!("{err:#}");
        assert!(shown.contains(&escaped_path(&occupied)), "{shown}");
        assert!(
            shown.contains("`--config` pointing to a new, empty directory"),
            "{shown}"
        );
        assert!(!cfg.join("t.db").exists());
        assert_eq!(fs::read(&occupied)?, b"leftover");
        Ok(())
    }

    #[tokio::test]
    async fn a_recovery_tells_what_its_first_look_found() -> Result<()> {
        let fx = fixture_of(1).await?;
        let cfg = fx.other_host("empty")?;
        let from = fx.dest(0)?;
        let other = crate::format1::words::Words::generate()?.to_text()?;
        for input in [other.expose(), "not a phrase"] {
            let err = fx
                .recover(&cfg, from, None, input)
                .await
                .err()
                .context("recovered with wrong words")?;
            assert!(!format!("{err:#}").contains(input));
            nothing_in(&cfg)?;
        }
        let marker = namespace_dir(from)?.join("destination");
        let bytes = fs::read(&marker)?;
        fs::remove_file(&marker)?;
        assert!(fx.recover(&cfg, from, None, &fx.phrase).await.is_err());
        nothing_in(&cfg)?;
        overwrite(&marker, &bytes)?;
        let away = fx.tmp.path().join("away");
        fs::rename(from, &away)?;
        let err = fx
            .recover(&cfg, from, None, &fx.phrase)
            .await
            .err()
            .context("recovered from a disk that was away")?;
        assert!(format!("{err:#}").contains("is not there"));
        nothing_in(&cfg)?;
        fs::rename(&away, from)?;
        fx.recover(&cfg, from, None, &fx.phrase).await?;
        Ok(())
    }

    /// With the host, the sources and every other destination gone, a backup
    /// is recovered from one destination, and its files restored from there
    /// alone, byte for byte.
    #[tokio::test]
    async fn a_backup_is_recovered_from_one_destination_alone() -> Result<()> {
        let fx = fixture().await?;
        let versions = [
            b"the first file".as_slice(),
            b"changed file",
            b"the first file",
        ];
        let b = fs::read(fx.src.join("dir").join("b.bin"))?;
        for bytes in versions.iter().skip(1) {
            fs::write(fx.src.join("a.txt"), bytes)?;
            run_in(&fx.cfg).await?;
        }
        fs::remove_dir_all(&fx.src)?;
        fs::remove_dir_all(&fx.cfg)?;

        let away = fx.tmp.path().join("away");
        for (i, dest) in fx.dests.iter().enumerate() {
            let sibling = fx.dest(1 - i)?;
            fs::rename(sibling, &away)?;
            let cfg = fx.other_host(&format!("new-host-{i}"))?;
            let recovered = fx.recover(&cfg, dest, None, &fx.phrase).await?;
            assert_eq!((recovered.version, recovered.generation), (3, 3));
            assert_eq!(recovered.rebound.held, Some(3));
            assert_eq!(Path::new(&recovered.at), dest.as_path());
            assert_eq!(recovered.destinations.len(), 2);
            assert!(wkey::writer_path(&cfg, "t").is_file());
            for (j, bytes) in versions.iter().enumerate() {
                let out = fx.tmp.path().join(format!("out-{i}-{j}"));
                let version = i64::try_from(j + 1)?;
                let (a, restored_b) = fx.restored(&cfg, &out, Some(version)).await?;
                assert_eq!(&a, bytes);
                assert_eq!(restored_b, b);
            }
            fs::rename(&away, sibling)?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_recovered_restore_reports_only_the_unrepresentable_name() -> Result<()> {
        use crate::engine::testing::REFUSED_NAME;
        use std::{ffi::OsStr, io};

        let fx = fixture().await?;
        let refused = OsStr::new("unrepresentable");
        let path = fx.src.join("dir").join(refused);
        fs::write(&path, b"another file")?;
        run_in(&fx.cfg).await?;
        let cfg = fx.other_host("refused-name")?;
        fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
        let out = fx.tmp.path().join("out");
        let selection = select(&cfg, "t", None, Some(2))?.context("missing version")?;
        let mnemonic = words(&fx.phrase)?;
        let report = REFUSED_NAME
            .scope(
                refused,
                restore(
                    selection,
                    mnemonic,
                    &RestoreOptions {
                        temp_dir: None,
                        into: out.clone(),
                        overwrite: false,
                        wider_modes: false,
                    },
                ),
            )
            .await?;
        let [(failed, reason)] = report.failed.as_slice() else {
            anyhow::bail!("Expected one refused name: {report:?}");
        };
        assert_eq!(failed, &path);
        assert!(reason.ends_with(&io::Error::from_raw_os_error(libc::EILSEQ).to_string()));
        assert_eq!(report.restored + 1, report.selected);
        assert_eq!(report.others_made, report.others_selected);
        let mut expected = crate::engine::testing::tree(&fx.src)?;
        expected
            .remove(path.strip_prefix(&fx.src)?)
            .context("missing source file")?;
        assert_eq!(
            crate::engine::testing::tree(&out.join(fx.src.strip_prefix("/")?))?,
            expected
        );
        Ok(())
    }

    /// The first run after a recovery publishes the catalog again at the
    /// destination it came from, and takes the other destination, which got
    /// the same publication, for one of this catalog.
    #[tokio::test]
    async fn a_run_after_a_recovery_publishes_again_everywhere() -> Result<()> {
        let fx = fixture().await?;
        let cfg = fx.other_host("new-host")?;
        fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
        let catalog = SqliteCatalog::open_to_read(&cfg.join("t.db"))?;
        let from = fx.dest(0)?.to_string_lossy().into_owned();
        let source = catalog
            .destinations()?
            .into_iter()
            .find(|dest| dest.target == from)
            .ok_or_else(|| anyhow!("the source is not on record"))?;
        assert_eq!(source.heads.acked_gen, 0);
        assert_eq!(
            source.heads.floor.map(|(generation, _)| generation),
            Some(1)
        );
        drop(catalog);

        // Before it, a check tells each destination as not published since
        // the recovery, and nothing there as gone, damaged or older; a disk
        // that is not there is a trouble of its own.
        let check = || crate::engine::verify::verify(&cfg, "t", None);
        let report = check().await?;
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_eq!(report.lost_catalogs, Vec::<String>::new());
        assert_eq!(report.unpublished_since_recovery.len(), 2);
        assert!(
            matches!(report.unpublished_since_recovery.as_slice(), [one, two]
                if [one, two].iter().any(|told| told.contains("recovered from generation 1 and has published nothing there since"))
                    && [one, two].iter().any(|told| told.contains("has no acknowledged publication there since"))),
            "{:?}",
            report.unpublished_since_recovery
        );
        let other = fx.dest(1)?;
        let away = other.with_file_name("away");
        fs::rename(other, &away)?;
        let report = check().await;
        fs::rename(&away, other)?;
        let report = report?;
        assert!(
            report
                .troubles
                .iter()
                .any(|told| told.contains("is not there")),
            "{:?}",
            report.troubles
        );
        assert_eq!(report.lost_catalogs, Vec::<String>::new());
        assert_eq!(report.unpublished_since_recovery.len(), 1);
        assert!(
            matches!(report.unreached_catalogs.as_slice(), [told] if told.contains("could not be looked at")),
            "{:?}",
            report.unreached_catalogs
        );

        run_in(&cfg).await?;
        for dest in &fx.dests {
            let heads = head_dir(&namespace_dir(dest)?)?;
            assert!(
                heads.join("00000000000000000002").is_file(),
                "{}",
                dest.display()
            );
        }
        let report = check().await?;
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_eq!((report.missing, report.lost_catalogs.len()), (0, 0));
        assert_eq!(report.unpublished_since_recovery, Vec::<String>::new());
        assert_eq!(report.unreached_catalogs, Vec::<String>::new());
        Ok(())
    }

    /// The first regular file found below `dir`.
    fn first_file_below(dir: &Path) -> Result<PathBuf> {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_file() {
                return Ok(path);
            }
            if path.is_dir()
                && let Ok(found) = first_file_below(&path)
            {
                return Ok(found);
            }
        }
        Err(anyhow!("no file below {}", escaped_path(dir)))
    }

    /// Whether a check found the newest head at a destination refused, with
    /// a summary that starts with `told`.
    fn refused_head(report: &crate::engine::verify::VerifyReport, told: &str) -> bool {
        report.heads.iter().any(|head| {
            matches!(
                &head.state,
                crate::engine::verify::HeadState::Refused { summary, .. } if summary.starts_with(told)
            )
        })
    }

    /// After a recovery, the newest head at a destination decides how a
    /// check tells a destination with no publication credit, before any
    /// advice to publish: the source's head removed is a destination rolled
    /// back, and the sibling's head removed after it had published leaves no
    /// head at all; neither is told as not published since the recovery.
    /// Where the head is one the catalog knows, the recovery is told; the
    /// catalog it adopted at the source is on record, so a piece that is
    /// gone there is told as such instead.
    #[tokio::test]
    async fn a_check_after_a_recovery_tells_the_head_before_the_credit() -> Result<()> {
        let fx = fixture().await?;
        let cfg = fx.other_host("new-host")?;
        fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
        let check = || crate::engine::verify::verify(&cfg, "t", None);
        let (source, sibling) = (namespace_dir(fx.dest(0)?)?, namespace_dir(fx.dest(1)?)?);
        let away = fx.tmp.path().join("away");
        let at_source = format!("{}:", escaped_path(fx.dest(0)?));

        let piece = first_file_below(&source.join("catalog-pieces"))?;
        let kept = fs::read(&piece)?;
        fs::remove_file(&piece)?;
        let report = check().await;
        overwrite(&piece, &kept)?;
        let report = report?;
        assert!(
            matches!(report.lost_catalogs.as_slice(), [told]
                if told.starts_with(&at_source) && told.ends_with("of generation 1 is gone")),
            "{:?}",
            report.lost_catalogs
        );
        assert_eq!(report.unsettled_catalogs, Vec::<String>::new());
        assert!(
            matches!(report.unpublished_since_recovery.as_slice(), [told]
                if !told.starts_with(&at_source)
                    && told.contains("has no acknowledged publication there since")),
            "{:?}",
            report.unpublished_since_recovery
        );

        let head = head_dir(&source)?.join("00000000000000000001");
        fs::rename(&head, &away)?;
        let report = check().await;
        fs::rename(&away, &head)?;
        let report = report?;
        assert!(refused_head(&report, "ROLLED BACK: it holds no head"));
        assert!(
            matches!(report.lost_catalogs.as_slice(), [told]
                if told.starts_with(&at_source) && told.ends_with("head of generation 1 is gone")),
            "{:?}",
            report.lost_catalogs
        );
        assert_eq!(report.unpublished_since_recovery.len(), 1);

        let head = head_dir(&sibling)?.join("00000000000000000001");
        fs::rename(&head, &away)?;
        let report = check().await;
        fs::rename(&away, &head)?;
        let report = report?;
        assert!(
            report
                .heads
                .iter()
                .any(|head| head.state == crate::engine::verify::HeadState::Empty)
        );
        assert!(
            matches!(report.lost_catalogs.as_slice(), [told] if told.contains("it holds no catalog head")),
            "{:?}",
            report.lost_catalogs
        );
        assert_eq!(report.unpublished_since_recovery.len(), 1);
        Ok(())
    }

    /// After a recovery of generation 2, the source's head 2 removed exposes
    /// its head 1: a destination rolled back, told before any advice to
    /// publish, and not as not published since the recovery.
    #[tokio::test]
    async fn a_check_after_a_recovery_tells_an_older_head_exposed() -> Result<()> {
        let fx = fixture().await?;
        fs::write(fx.src.join("a.txt"), b"the first file, changed")?;
        run_in(&fx.cfg).await?;
        let cfg = fx.other_host("new-host")?;
        let recovered = fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
        assert_eq!(recovered.generation, 2);
        let head = head_dir(&namespace_dir(fx.dest(0)?)?)?.join("00000000000000000002");
        let away = fx.tmp.path().join("away");
        fs::rename(&head, &away)?;
        let report = crate::engine::verify::verify(&cfg, "t", None).await;
        fs::rename(&away, &head)?;
        let report = report?;
        assert!(refused_head(
            &report,
            "ROLLED BACK: its newest head is generation 1"
        ));
        let source = format!("{}:", escaped_path(fx.dest(0)?));
        assert!(
            matches!(report.lost_catalogs.as_slice(), [told]
                if told.starts_with(&source) && told.ends_with("head of generation 2 is gone")),
            "{:?}",
            report.lost_catalogs
        );
        assert!(
            !report
                .unpublished_since_recovery
                .iter()
                .any(|told| told.starts_with(&source)),
            "{:?}",
            report.unpublished_since_recovery
        );
        Ok(())
    }

    /// What is not the catalog the head names, a phrase of another backup,
    /// and a destination without its marker give nothing: the recovery
    /// fails, and nothing of the backup is left.
    #[tokio::test]
    async fn nothing_is_recovered_from_what_cannot_be_trusted() -> Result<()> {
        let fx = fixture().await?;
        let from = fx.dest(0)?;
        let ns = namespace_dir(from)?;
        let cfg = fx.other_host("manifest-errors")?;
        let manifest = first_file_below(&ns.join("catalog-manifests"))?;
        let bytes = fs::read(&manifest)?;
        let mut changed = bytes.clone();
        *changed.last_mut().context("empty manifest")? ^= 1;
        for damage in [&changed[..], bytes.get(1..).context("empty")?] {
            overwrite(&manifest, damage)?;
            assert!(fx.recover(&cfg, from, None, &fx.phrase).await.is_err());
            nothing_in(&cfg)?;
        }
        fs::remove_file(&manifest)?;
        assert!(fx.recover(&cfg, from, None, &fx.phrase).await.is_err());
        nothing_in(&cfg)?;
        overwrite(&manifest, &bytes)?;
        let head = head_dir(&ns)?.join(format!("{:020}", 1));
        let kept = fs::read(&head)?;
        overwrite(
            &head,
            &fs::read(head_dir(&namespace_dir(fx.dest(1)?)?)?.join(format!("{:020}", 1)))?,
        )?;
        assert!(fx.recover(&cfg, from, None, &fx.phrase).await.is_err());
        nothing_in(&cfg)?;
        overwrite(&head, &kept)?;
        fx.recover(&cfg, from, None, &fx.phrase).await?;
        Ok(())
    }

    #[tokio::test]
    async fn recovery_leaves_a_destination_with_an_unsupported_marker_alone() -> Result<()> {
        let fx = fixture().await?;
        let from = fx.dest(0)?;
        let cfg = fx.other_host("new-host")?;
        let path = namespace_dir(from)?.join("destination");
        let mut marker = fs::read(&path)?;
        *marker
            .get_mut(b"backupd\0".len())
            .context("marker format")? = 97;
        overwrite(&path, &marker)?;
        let before = crate::engine::testing::tree(from)?;
        let err = fx
            .recover(&cfg, from, None, &fx.phrase)
            .await
            .err()
            .context("recovered from an unsupported marker")?;
        assert!(
            format!("{err:#}").contains("marker format is unsupported"),
            "{err:#}"
        );
        assert_eq!(crate::engine::testing::tree(from)?, before);
        nothing_in(&cfg)
    }

    #[test]
    fn installed_catalog_reader_process() -> Result<()> {
        use std::os::unix::fs::MetadataExt as _;
        let Some(path) = std::env::var_os("BACKUP_TEST_INSTALLED_CATALOG") else {
            return Ok(());
        };
        // Drop privileges after exec: the build directory may be private and
        // /tmp may be mounted noexec.
        // SAFETY: setgid takes a numeric ID by value. Only this reader runs
        // in the child selected by --exact.
        if unsafe { libc::setgid(1) } != 0 {
            return Err(std::io::Error::last_os_error()).context("setgid");
        }
        // SAFETY: setuid likewise changes only the dedicated reader process.
        if unsafe { libc::setuid(1) } != 0 {
            return Err(std::io::Error::last_os_error()).context("setuid");
        }
        assert_ne!(
            fs::metadata(&path)?.uid(),
            rustix::process::geteuid().as_raw()
        );
        let _key = SqliteCatalog::open_to_read(Path::new(&path))?.backup_id()?;
        std::io::Write::write_all(&mut std::io::stderr(), b"read")?;
        Ok(())
    }

    fn installation_root() -> Result<TempRoot> {
        // The UID 1 reader must reach the catalog even with a private TMPDIR.
        if rustix::process::geteuid().is_root() {
            TempRoot::new_in(Path::new("/tmp"))
        } else {
            TempRoot::new()
        }
    }

    async fn first_access(cfg: &Path) -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let path = cfg.join("t.db");
        assert_eq!(fs::read(&path)?.get(18..20), Some(&[2, 2][..]));
        let standalone = || {
            for sidecar in ["t.db-wal", "t.db-shm", "t.db-journal"] {
                assert!(
                    cfg.join(sidecar)
                        .symlink_metadata()
                        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
                    "{sidecar}"
                );
            }
        };
        standalone();
        {
            let _read_only = crate::engine::testing::Unwritable::new(cfg)?;
            if rustix::process::geteuid().is_root() {
                let parent = cfg.parent().context("missing test root")?;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o711))?;
                for file in [&path, &cfg.join("t.read")] {
                    fs::set_permissions(file, fs::Permissions::from_mode(0o644))?;
                }
                let result = std::process::Command::new(std::env::current_exe()?)
                    .args([
                        "--exact",
                        "engine::recover::tests::installed_catalog_reader_process",
                    ])
                    .env("BACKUP_TEST_INSTALLED_CATALOG", &path)
                    .output()?;
                assert!(result.status.success(), "{result:?}");
                assert_eq!(result.stderr, b"read");
                for file in [&path, &cfg.join("t.read")] {
                    fs::set_permissions(file, fs::Permissions::from_mode(0o600))?;
                }
            } else {
                let _key = SqliteCatalog::open_to_read(&path)?.backup_id()?;
            }
        }
        standalone();
        fs::set_permissions(cfg, fs::Permissions::from_mode(0o700))?;
        let before = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let mode: String = before.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        assert_eq!(mode, "wal");
        drop(before);
        run_in(cfg).await
    }

    #[tokio::test]
    async fn new_installs_a_closed_wal_catalog() -> Result<()> {
        let tmp = installation_root()?;
        let cfg = tmp.path().join("new");
        crate::engine::create::make_config_dir(&cfg)?;
        let src = tmp.path().join("src");
        fs::create_dir(&src)?;
        let dest = tmp.path().join("dest");
        create(CreateBackupRequest {
            name: "t".to_owned(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![
                dest.to_str()
                    .context("Destination path is not UTF-8")?
                    .to_owned(),
            ],
            retention: Vec::new(),
        })?;
        first_access(&cfg).await
    }

    #[tokio::test]
    async fn recovery_installs_a_closed_wal_catalog() -> Result<()> {
        let fx = fixture_in(installation_root()?, 1).await?;
        let cfg = fx.other_host("recovered")?;
        fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
        first_access(&cfg).await
    }

    #[tokio::test]
    async fn recovery_leaves_an_unsupported_peer_and_its_wal_alone() -> Result<()> {
        use crate::{db::sqlite::CATALOG_FORMAT, engine::testing::tree};
        use std::os::unix::fs::FileExt as _;
        let fx = fixture().await?;
        let cfg = fx.other_host("recovery-with-peer")?;
        let peer = cfg.join("peer.db");
        let peer_wal = cfg.join("peer.db-wal");
        let original = fx.tmp.path().join("peer-original.db");
        copy_catalog(&fx.cfg, &original)?;
        let writer = rusqlite::Connection::open(&original)?;
        writer.execute_batch(
            "PRAGMA user_version = 97; PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0; CREATE TABLE pending (value INTEGER);",
        )?;
        fs::copy(&original, &peer)?;
        fs::copy(original.with_file_name("peer-original.db-wal"), &peer_wal)?;
        // A DELETE catalog with a leftover WAL still declares its format.
        fs::OpenOptions::new()
            .write(true)
            .open(&peer)?
            .write_all_at(&[1, 1], 18)?;
        let saved = (fs::read(&peer)?, fs::read(&peer_wal)?);

        let from = fx.dest(0)?;
        let before = tree(from)?;
        let recovered = fx.recover(&cfg, from, Some(1), &fx.phrase).await?;
        assert_eq!((recovered.generation, recovered.version), (1, 1));
        assert_eq!(tree(from)?, before);
        assert_eq!((fs::read(&peer)?, fs::read(&peer_wal)?), saved);
        assert!(!cfg.join("peer.db-shm").try_exists()?);
        assert_eq!(
            SqliteCatalog::open_to_read(&recovered.db_path)?.format()?,
            CATALOG_FORMAT
        );
        Ok(())
    }

    #[tokio::test]
    async fn recovery_stops_at_a_peer_whose_wal_can_hold_the_current_format() -> Result<()> {
        use crate::{
            db::sqlite::{CATALOG_FORMAT, UnsupportedFormat, recovery_backup_id},
            engine::testing::tree,
        };
        use std::os::unix::fs::FileExt as _;

        let fx = fixture_of(1).await?;
        let original = fx.tmp.path().join("peer-original.db");
        copy_catalog(&fx.cfg, &original)?;
        let writer = rusqlite::Connection::open(&original)?;
        writer.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE pending (value INTEGER);",
        )?;
        let wal = original.with_file_name("peer-original.db-wal");

        for (offset, damage) in [(60, 97_i32), (68, 0)] {
            let dir = fx.other_host(&format!("peer-damaged-at-{offset}"))?;
            let peer = dir.join("peer.db");
            let peer_wal = dir.join("peer.db-wal");
            fs::copy(&original, &peer)?;
            fs::copy(&wal, &peer_wal)?;
            fs::OpenOptions::new()
                .write(true)
                .open(&peer)?
                .write_all_at(&damage.to_be_bytes(), offset)?;

            let control = fx.tmp.path().join("control.db");
            fs::copy(&peer, &control)?;
            fs::copy(&peer_wal, control.with_file_name("control.db-wal"))?;
            let conn = rusqlite::Connection::open(&control)?;
            let format: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
            assert_eq!(format, CATALOG_FORMAT);
            drop(conn);
            assert!(recovery_backup_id(&control)?.is_some_and(|id| {
                SqliteCatalog::open_to_read(&fx.cfg.join("t.db"))
                    .and_then(|c| c.backup_id())
                    .is_ok_and(|known| id.matches(&known))
            }));

            let recovery = Recovery::begin(&dir, "t")?;
            let before = tree(&dir)?;
            let from = fx.dest(0)?.to_str().context("Destination path")?;
            let err = recovery
                .recover(
                    from,
                    None,
                    || Ok(Zeroizing::new(fx.phrase.clone())),
                    |_| anyhow::bail!("Unexpected recovery confirmation"),
                )
                .await
                .err()
                .context("installed a second catalog")?;
            assert!(!err.is::<UnsupportedFormat>(), "{err:#}");
            let message = format!("{err:#}");
            assert!(
                message.contains("\"peer\"")
                    && message.contains("cannot be told")
                    && message.contains("Recover into a new, empty directory with `--config`"),
                "{message}"
            );
            assert_eq!(tree(&dir)?, before);
        }
        Ok(())
    }

    #[tokio::test]
    async fn publication_is_independent_of_a_working_catalog_page_size() -> Result<()> {
        let fx = fixture_of(1).await?;
        let db = fx.cfg.join("t.db");
        let conn = rusqlite::Connection::open(&db)?;
        conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA page_size=8192; VACUUM;")?;
        drop(conn);
        fs::write(fx.src.join("a.txt"), b"edited")?;
        run_in(&fx.cfg).await?;
        let cfg = fx.other_host("new-host")?;
        let recovered = fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
        assert_eq!(recovered.version, 2);
        assert_eq!(
            fx.restored(&cfg, &fx.tmp.path().join("out"), None).await?.0,
            b"edited"
        );
        Ok(())
    }

    /// A disk that is at another path than on record is recovered from where
    /// it is: it takes that path, and the destination that was on record
    /// there is detached, its records kept.
    #[tokio::test]
    async fn a_moved_disk_takes_the_path_it_is_at() -> Result<()> {
        let fx = fixture().await?;
        let (a, b) = (fx.dest(0)?, fx.dest(1)?);
        let a_out = fs::read(fx.src.join("a.txt"))?;
        // Only the first disk is left, and it is mounted where the second was.
        fs::remove_dir_all(b)?;
        fs::rename(a, b)?;

        let cfg = fx.other_host("new-host")?;
        let recovered = fx.recover(&cfg, b, None, &fx.phrase).await?;
        assert_eq!(recovered.generation, 1);
        let (b_target, a_target) = (b.to_string_lossy(), a.to_string_lossy());
        assert_eq!(recovered.rebound.moved_from.as_deref(), Some(&*a_target));
        let [(was, detached)] =
            <[(String, String); 1]>::try_from(recovered.rebound.detached.clone())
                .map_err(|detached| anyhow!("detached: {detached:?}"))?;
        assert_eq!(was, b_target);
        assert!(detached.starts_with("detached:"), "{detached}");
        let kinds: Vec<(String, DestinationKind)> = recovered
            .destinations
            .iter()
            .map(|dest| (dest.target.clone(), dest.kind))
            .collect();
        assert!(kinds.contains(&(b_target.into_owned(), DestinationKind::Filesystem)));
        assert!(kinds.contains(&(detached, DestinationKind::Detached)));

        let out = fx.tmp.path().join("out");
        assert_eq!(fx.restored(&cfg, &out, None).await?.0, a_out);
        // A run goes on at the disk it has; the detached one is left alone.
        run_in(&cfg).await?;
        Ok(())
    }

    /// Add the destination `target` to the backup `t` of `cfg`.
    fn add_destination(cfg: &Path, target: &Path) -> Result<Vec<String>> {
        let edited = crate::engine::edit::edit(crate::engine::edit::EditBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.to_path_buf(),
            add_directories: Vec::new(),
            add_files: Vec::new(),
            add_destinations: vec![target.to_string_lossy().into_owned()],
            remove_directories: Vec::new(),
            remove_files: Vec::new(),
            remove_destinations: Vec::new(),
            remove_destination_ids: Vec::new(),
            size_limits: Vec::new(),
            version_edits: Vec::new(),
            ask_phrase: None,
        })?;
        Ok(edited.destinations)
    }

    /// A detached destination is at its disk again when the disk is added
    /// where it is: its marker says which destination it is, which keeps its
    /// records and the head it may not go below, and the next run takes it.
    #[tokio::test]
    async fn a_detached_disk_is_added_again_where_it_is() -> Result<()> {
        let fx = fixture().await?;
        let (a, b) = (fx.dest(0)?, fx.dest(1)?);
        // The second disk is moved away, and the first is mounted where it was.
        let elsewhere = fx.tmp.path().join("elsewhere");
        fs::rename(b, &elsewhere)?;
        fs::rename(a, b)?;
        let cfg = fx.other_host("new-host")?;
        let recovered = fx.recover(&cfg, b, None, &fx.phrase).await?;
        let [(_, detached)] = <[(String, String); 1]>::try_from(recovered.rebound.detached)
            .map_err(|detached| anyhow!("detached: {detached:?}"))?;
        let before = SqliteCatalog::open_to_read(&cfg.join("t.db"))?
            .destinations()?
            .into_iter()
            .find(|dest| dest.target == detached)
            .ok_or_else(|| anyhow!("the detached destination is not on record"))?;

        let listed = add_destination(&cfg, &elsewhere)?;
        let target = elsewhere.to_string_lossy().into_owned();
        assert!(!listed.contains(&detached), "{listed:?}");
        assert!(listed.contains(&target), "{listed:?}");
        let catalog = SqliteCatalog::open_to_read(&cfg.join("t.db"))?;
        let after = catalog
            .destinations()?
            .into_iter()
            .find(|dest| dest.target == target)
            .ok_or_else(|| anyhow!("the disk is not on record"))?;
        assert_eq!(after.id, before.id);
        assert_eq!(after.kind, DestinationKind::Filesystem);
        // Adding it publishes there again; its floor never goes below the
        // one it had while detached.
        assert!(
            after.heads.floor.map(|(generation, _)| generation)
                >= before.heads.floor.map(|(generation, _)| generation),
            "{:?} {:?}",
            after.heads,
            before.heads
        );
        let held = catalog
            .version_seals(1)?
            .into_iter()
            .find(|seal| seal.target == target)
            .and_then(|seal| seal.held_at);
        assert!(held.is_some(), "its records went");
        drop(catalog);

        run_in(&cfg).await?;
        let report = crate::engine::verify::verify(&cfg, "t", None).await?;
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_eq!((report.missing, report.lost_catalogs.len()), (0, 0));
        Ok(())
    }

    /// A disk recovered from through a link to a path on record is that
    /// destination, where it is on record; a disk mounted where another is on
    /// record, reached through a link, detaches that one all the same.
    #[tokio::test]
    async fn a_link_to_a_destination_is_that_destination() -> Result<()> {
        let fx = fixture().await?;
        let generation = 1;
        let (a, b) = (fx.dest(0)?, fx.dest(1)?);
        let link = fx.tmp.path().join("link");
        std::os::unix::fs::symlink(a, &link)?;
        let cfg = fx.other_host("new-host")?;
        let recovered = fx.recover(&cfg, &link, None, &fx.phrase).await?;
        assert_eq!(recovered.generation, generation);
        assert_eq!(Path::new(&recovered.at), a.as_path());
        assert_eq!(recovered.rebound.moved_from, None);
        assert_eq!(recovered.rebound.detached, Vec::new());

        // The first disk is mounted where the second was, and reached
        // through a link to there.
        fs::remove_dir_all(b)?;
        fs::rename(a, b)?;
        fs::remove_file(&link)?;
        std::os::unix::fs::symlink(b, &link)?;
        let cfg = fx.other_host("another-host")?;
        let recovered = fx.recover(&cfg, &link, None, &fx.phrase).await?;
        assert_eq!(recovered.generation, generation);
        let link_target = link.to_string_lossy().into_owned();
        assert_eq!(recovered.at, link_target);
        let detached: Vec<&str> = recovered
            .rebound
            .detached
            .iter()
            .map(|(was, _)| was.as_str())
            .collect();
        assert_eq!(detached, vec![&*b.to_string_lossy()]);
        run_in(&cfg).await?;
        Ok(())
    }

    /// A catalog of the backup in the configuration directory, under any
    /// name, is not given another: the backup would have two writers.
    #[tokio::test]
    async fn a_backup_is_not_recovered_beside_itself() -> Result<()> {
        let fx = fixture().await?;
        let phrase = Zeroizing::new(fx.phrase.clone());
        let refused = Recovery::begin(&fx.cfg, "alias")?
            .recover(
                &fx.dest(0)?.to_string_lossy(),
                None,
                move || Ok(phrase),
                crate::engine::recover::CONFIRMED,
            )
            .await;
        assert!(
            refused.is_err_and(|err| err.to_string().contains("The backup \"t\"")),
            "a second catalog of the backup was installed"
        );
        assert!(!fx.cfg.join("alias.db").exists());
        assert!(!wkey::writer_path(&fx.cfg, "alias").exists());

        // A catalog that cannot be opened might be of the backup: nothing is
        // recovered beside it, and one recovery at a time looks.
        let cfg = fx.other_host("new-host")?;
        fs::write(cfg.join("other.db"), b"not a catalog")?;
        let refused = fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await;
        assert!(
            refused.is_err_and(|err| err.to_string().contains("Cannot tell whether")),
            "recovered beside a catalog that could not be told"
        );
        fs::remove_file(cfg.join("other.db"))?;
        let held = lock_directory(&cfg)?;
        let refused = fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await;
        assert!(
            refused.is_err_and(|err| err.to_string().contains("Another recovery")),
            "two recoveries at once"
        );
        drop(held);
        fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
        Ok(())
    }

    /// A destination that lacks chunks of the latest version is
    /// recovered from all the same, and says which version it holds whole.
    #[tokio::test]
    async fn a_recovery_tells_which_version_its_destination_holds() -> Result<()> {
        let fx = fixture().await?;
        fs::write(fx.src.join("a.txt"), b"the first file, changed")?;
        // Block pack writes at the first destination while allowing publication.
        let packs = namespace_dir(fx.dest(0)?)?.join("packs");
        let aside = fx.tmp.path().join("old-packs");
        fs::rename(&packs, &aside)?;
        fs::write(&packs, b"in the way")?;
        run_in(&fx.cfg).await?;
        assert_eq!(fs::read(&packs)?, b"in the way");
        fs::remove_file(&packs)?;
        fs::rename(&aside, &packs)?;

        let cfg = fx.other_host("new-host")?;
        let recovered = fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
        assert_eq!(recovered.version, 2);
        assert_eq!(recovered.generation, 2);
        assert_eq!(recovered.rebound.held, Some(1));
        Ok(())
    }

    /// An older publication is recovered from when it is asked for, also
    /// when the latest head cannot be taken.
    #[tokio::test]
    async fn an_older_generation_is_recovered_when_asked() -> Result<()> {
        let fx = fixture().await?;
        let first = fs::read(fx.src.join("a.txt"))?;
        let asked = 1;
        fs::write(fx.src.join("a.txt"), b"the first file, changed")?;
        run_in(&fx.cfg).await?;
        let newer = asked + 1;
        let from = fx.dest(0)?;
        let heads = head_dir(&namespace_dir(from)?)?;
        let latest = heads.join(format!("{newer:020}"));
        let genuine = fs::read(&latest)?;
        let corrupt = vec![0; genuine.len()];
        overwrite(&latest, &corrupt)?;

        let cfg = fx.other_host("new-host")?;
        assert!(fx.recover(&cfg, from, None, &fx.phrase).await.is_err());
        nothing_in(&cfg)?;
        // A newer head that is not one, or not an object, does not keep the
        // one asked for from being recovered, and is not told of.
        let recovered = fx.recover(&cfg, from, Some(asked), &fx.phrase).await?;
        assert_eq!((recovered.version, recovered.generation), (1, asked));
        assert_eq!(recovered.newer, None);
        let aside = fx.tmp.path().join("aside");
        fs::rename(&latest, &aside)?;
        std::os::unix::fs::symlink(&aside, &latest)?;
        // A listed head that cannot be read leaves the highest term
        // unproven: an installation refuses and names it (format 7.2, 7.9).
        let cfg_link = fx.other_host("link-host")?;
        let refused = fx
            .recover(&cfg_link, from, Some(asked), &fx.phrase)
            .await
            .err()
            .context("installed past an unreadable head")?;
        assert!(
            format!("{refused:#}").contains(&format!("{newer:020}")),
            "{refused:#}"
        );
        nothing_in(&cfg_link)?;
        fs::remove_file(&latest)?;
        overwrite(&latest, &genuine)?;
        let cfg_newer = fx.other_host("newer-host")?;
        let recovered = fx
            .recover(&cfg_newer, from, Some(asked), &fx.phrase)
            .await?;
        assert_eq!(recovered.newer.map(|at| at.generation), Some(newer));
        overwrite(&latest, &corrupt)?;
        let out = fx.tmp.path().join("out");
        assert_eq!(fx.restored(&cfg, &out, None).await?.0, first);
        // The run goes on from the older generation in a term of its own, and
        // leaves what is in the earlier one.
        let all_heads = || -> Result<Vec<PathBuf>> {
            let mut all = Vec::new();
            for term in fs::read_dir(heads.parent().context("heads")?)? {
                for head in fs::read_dir(term?.path())? {
                    all.push(head?.path());
                }
            }
            all.sort();
            Ok(all)
        };
        let before = all_heads()?;
        run_in(&cfg).await?;
        let (old, new): (Vec<_>, Vec<_>) = all_heads()?
            .into_iter()
            .partition(|at| at.starts_with(&heads));
        assert_eq!(old, before);
        assert_eq!(fs::read(&latest)?, corrupt);
        assert_eq!(new.len(), 1, "{new:?}");
        Ok(())
    }

    /// A recovery stays in the configuration directory it began in, also
    /// when a link to it leads elsewhere meanwhile.
    #[tokio::test]
    async fn a_recovery_stays_in_the_directory_it_began_in() -> Result<()> {
        let fx = fixture().await?;
        let (one, two) = (fx.other_host("first")?, fx.other_host("second")?);
        let (first, second) = (one.join("cfg"), two.join("cfg"));
        crate::engine::create::make_config_dir(&first)?;
        crate::engine::create::make_config_dir(&second)?;
        let link = fx.tmp.path().join("config");
        std::os::unix::fs::symlink(&one, &link)?;
        assert!(
            matches!(Recovery::begin(&link, "t"), Err(e) if e.is::<super::super::ownership::Refused>())
        );
        let recovery = Recovery::begin(&link.join("cfg"), "t")?;
        fs::remove_file(&link)?;
        std::os::unix::fs::symlink(&two, &link)?;
        let phrase = Zeroizing::new(fx.phrase.clone());
        let recovered = recovery
            .recover(
                &fx.dest(0)?.to_string_lossy(),
                None,
                move || Ok(phrase),
                crate::engine::recover::CONFIRMED,
            )
            .await?;
        assert_eq!(recovered.db_path, fs::canonicalize(&first)?.join("t.db"));
        assert!(first.join("t.db").is_file() && wkey::writer_path(&first, "t").is_file());
        assert_eq!(fs::read_dir(&second)?.count(), 0);
        Ok(())
    }

    /// A recovery goes ahead only where nothing of a backup of the name is,
    /// and removes what a recovery of the name that stopped left.
    #[tokio::test]
    async fn a_recovery_needs_the_name_free() -> Result<()> {
        let fx = fixture().await?;
        let from = fx.dest(0)?;
        let existing = fx.recover(&fx.cfg, from, None, &fx.phrase).await;
        assert!(
            existing.is_err_and(|err| {
                let shown = err.to_string();
                shown.starts_with("A backup with the name 't' already exists.")
                    && shown.contains(&escaped_path(&fx.cfg))
                    && shown.contains("`--config` pointing to a new, empty directory")
            }),
            "recovery did not refuse with advice for the selected configuration"
        );

        let cfg = fx.other_host("new-host")?;
        let left = Staging::make(&cfg, "t")?;
        fs::write(left.catalog(), b"half a catalog")?;
        fx.recover(&cfg, from, None, &fx.phrase).await?;
        assert!(!left.catalog().exists());
        Ok(())
    }

    #[tokio::test]
    async fn recovery_discards_retiring_rows_and_keeps_their_maps() -> Result<()> {
        let fx = fixture().await?;
        let db = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
        db.execute(
            "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen WHERE dest_id = 1",
            [],
        )?;
        drop(db);
        run_in(&fx.cfg).await?;
        let cfg = fx.other_host("retiring-host")?;
        let recovered = fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
        let db = rusqlite::Connection::open(recovered.db_path)?;
        let retiring: i64 = db.query_row(
            "SELECT count(*) FROM PackCopies WHERE state = 'retiring'",
            [],
            |row| row.get(0),
        )?;
        let orphaned: i64 =
            db.query_row("SELECT count(*) FROM Packs WHERE orphaned = 1", [], |row| {
                row.get(0)
            })?;
        assert_eq!(retiring, 0);
        assert!(orphaned > 0);
        Ok(())
    }

    #[tokio::test]
    async fn a_recovery_retry_takes_only_an_authenticated_advance_and_is_bounded() -> Result<()> {
        let fx = fixture_of(1).await?;
        let from = fx.dest(0)?.to_string_lossy().into_owned();
        let cfg = fx.other_host("retry")?;
        let pause = std::sync::Arc::new(PiecePause {
            started: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
        });
        let progress = std::sync::Arc::new(Progress::default());
        let job = READER_PIECE_PAUSE.scope(
            pause.clone(),
            Recovery::begin(&cfg, "t")?
                .with_progress(Some(progress.clone()))
                .recover(
                    &from,
                    None,
                    || Ok(Zeroizing::new(fx.phrase.clone())),
                    CONFIRMED,
                ),
        );
        tokio::pin!(job);
        for generation in 0..=MAX_READER_ADVANCES {
            tokio::select! { ()=pause.started.notified()=>{}, _=&mut job=>anyhow::bail!("did not stage") };
            fs::write(fx.src.join("a.txt"), [generation])?;
            run_in(&fx.cfg).await?;
            let pieces = progress
                .snapshot()
                .context("no assembly progress")?
                .items
                .context("no piece count")?;
            for i in 0..pieces {
                if i > 0 {
                    tokio::select! { ()=pause.started.notified()=>{}, _=&mut job=>anyhow::bail!("early completion") }
                }
                pause.resume.notify_one();
            }
        }
        let err = job.await.err().context("unbounded retry")?;
        assert!(format!("{err:#}").contains("too many times"));
        nothing_in(&cfg)
    }

    #[tokio::test]
    async fn a_requested_generation_whose_head_was_retired_is_unavailable() -> Result<()> {
        let fx = fixture().await?;
        fs::write(fx.src.join("a.txt"), b"new version")?;
        run_in(&fx.cfg).await?;
        fs::remove_file(head_dir(&namespace_dir(fx.dest(0)?)?)?.join("00000000000000000001"))?;
        let cfg = fx.other_host("retired-head")?;
        assert!(
            fx.recover(&cfg, fx.dest(0)?, Some(1), &fx.phrase)
                .await
                .is_err()
        );
        nothing_in(&cfg)?;
        Ok(())
    }

    #[tokio::test]
    async fn a_reader_stages_a_newer_authenticated_image() -> Result<()> {
        let fx = fixture().await?;
        run_in(&fx.cfg).await?;
        let (generation, _, image) = replan(&fx).await?.context("missing newer image")?;
        assert_eq!(generation, 2);
        assert_eq!(image.catalog.latest_version()?, Some(2));
        assert!(image.catalog.db_path().is_file());
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_reader_piece_fetch_removes_its_partial_catalog() -> Result<()> {
        let fx = fixture().await?;
        run_in(&fx.cfg).await?;
        let pause = std::sync::Arc::new(PiecePause {
            started: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
        });
        let mut stage = Box::pin(READER_PIECE_PAUSE.scope(pause.clone(), replan(&fx)));
        tokio::select! { ()=pause.started.notified()=>{}, _=&mut stage=>anyhow::bail!("early end") };
        drop(stage);
        assert_eq!(
            crate::engine::scratch::existing_scratch(&fx.cfg, |_| {}),
            Vec::<PathBuf>::new()
        );
        Ok(())
    }
}
