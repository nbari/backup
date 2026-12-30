//! Recover a backup from one of its destinations, when its catalog is lost
//! with the host (DESIGN §8).
//!
//! A recovery takes the name of the backup and a destination, and asks for
//! the recovery phrase: nothing else is needed. At the destination it reads,
//! under the namespace that the phrase gives, the marker, then the head of
//! the latest publication (or of the generation it is told), and checks both
//! with the catalog key before it uses anything in them. The head names
//! a sealed manifest of pieces checked and opened into a private file
//! before SQLite sees the image.
//!
//! The catalog is opened in a staging directory of its own (the one `new`
//! uses), checked (a backup catalog of this format, with the phrase's public
//! key and the latest version the head names), and adopted
//! ([`SqliteCatalog::adopt_recovered`]): the destination it came from is
//! where it is now, its head is its floor, and it has no credit, so that the
//! next run or repair publishes there again before a version is sealed there.
//! Then it is put in place as the catalog of the backup, and the key cache is
//! written, as `new` does. A stopped recovery removes its staging directory.
//!
//! The destination is a disk at the path it is mounted at now, or an S3
//! destination by its target (its canonical spelling is where it is on
//! record). Every other S3 destination on record is looked at before the
//! catalog is adopted: one whose marker is the recovered destination's is
//! that destination under another name, and is detached.
//!
//! A recovery works under the backup's lock, and only where nothing of a
//! backup of that name is. It writes nothing at the destination.

use crate::{
    db::sqlite::{Destination, Rebound, RecoveredFrom, SqliteCatalog, recovery_public_key},
    engine::{
        catalog_pages::{
            head::{Head, head_lengths, unauthenticated_slots},
            manifest::Manifest,
            recovery::{assemble, assemble_reporting},
            slot::Slot,
        },
        create::{PlaceFor, Staging, check_name, directory_of, ensure_names_free, put_in_place},
        destination::{MarkerVerdict, judge_marker},
        lock::CatalogLock,
        progress::{Phase, Progress},
        published::{MARKER_LEN, check_marker_format, read_marker},
        recipients::{ENTER_COMPLETE_PHRASE, parse_phrase},
        scratch::ScratchDirectory,
        wkey,
    },
    storage::{
        Absent, BlobStore, DestinationKind, Generation, Namespace, NoNamespace, NotMounted,
        ObjectKey, OtherLength, Store, Undecided, local::LocalStore, spool::Scratch,
    },
    utils::{
        catalog_code::CatalogCode,
        crypto::{BackupKeys, Identity, backup_keys, content_keypair},
        format::escaped_path,
        hash::BlobDigest,
        recipient::Reference,
    },
};
use anyhow::{Context as _, Result, anyhow};
use bip39::Mnemonic;
use std::{
    fmt,
    fs::File,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// A recovery that may go ahead: the name is free, and held.
pub struct Recovery {
    config_dir: PathBuf,
    name: String,
    _lock: CatalogLock,
    progress: Option<std::sync::Arc<Progress>>,
}

/// What a recovery did.
#[derive(Debug)]
pub struct Recovered {
    /// Where the catalog of the backup is now.
    pub db_path: PathBuf,
    /// The generation of the publication it was recovered from.
    pub generation: u64,
    /// The latest version it holds.
    pub version: u64,
    /// The generation of the newest head at the destination recovered from,
    /// when an older publication was asked for and that head is one of the
    /// destination's.
    pub newer: Option<u64>,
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

/// A recovery that failed to install its catalog, or its key cache once the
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
        let wkey_path = wkey::wkey_path(&config_dir, name);
        ensure_names_free(&db_path, &wkey_path, name, PlaceFor::Recover)?;
        let lock = CatalogLock::try_acquire(&config_dir, name)?;
        Staging::remove_left(&config_dir, name)?;
        ensure_names_free(&db_path, &wkey_path, name, PlaceFor::Recover)?;
        Ok(Self {
            config_dir,
            name: name.to_string(),
            _lock: lock,
            progress: None,
        })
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
    /// place then, unless the error says it is (the key cache could not be
    /// written after it, which the phrase gives again).
    pub async fn recover(
        self,
        from: &str,
        selection: impl Into<Selection>,
        phrase: impl FnOnce() -> Result<Zeroizing<String>>,
        confirm: impl FnOnce(&Trusted) -> Result<bool>,
    ) -> Result<Recovered> {
        self.recover_with(from, None, selection, phrase, confirm)
            .await
    }

    /// Recover as a recipient: their own phrase and the backup reference
    /// their phrase was given. The reference names the backup (its founding
    /// public key) and commits to its keys, so a recipient can tell the
    /// genuine backup from one a writer to the destination made up. Nothing
    /// else of the founding phrase is needed: the head carries the slot that
    /// gives the naming key and the catalog key.
    ///
    /// # Errors
    /// Returns what [`Self::recover`] returns, and what a reference that is
    /// not one, a head with no slot this phrase opens, or one that offers
    /// keys other than the reference's returns.
    pub async fn recover_recipient(
        self,
        from: &str,
        reference: &str,
        selection: impl Into<Selection>,
        phrase: impl FnOnce() -> Result<Zeroizing<String>>,
        confirm: impl FnOnce(&Trusted) -> Result<bool>,
    ) -> Result<Recovered> {
        self.recover_with(from, Some(reference), selection, phrase, confirm)
            .await
    }

    async fn recover_with(
        self,
        from: &str,
        reference: Option<&str>,
        selection: impl Into<Selection>,
        phrase: impl FnOnce() -> Result<Zeroizing<String>>,
        confirm: impl FnOnce(&Trusted) -> Result<bool>,
    ) -> Result<Recovered> {
        let read = PublicationRead::begin(from, reference, selection.into(), true, phrase).await?;
        // Held until the catalog is in place: no other recovery here looks
        // for the catalogs of the backup, under any name, meanwhile.
        let _recovering = lock_directory(&self.config_dir)?;
        if let Some(other) = catalog_of(&self.config_dir, &read.keys)? {
            return Err(anyhow!(
                "The backup \"{other}\" in {} is this backup. Rerun `recover` with `--config` \
                 pointing to a new, empty directory. Do not use both catalogs to write to \
                 the destinations.",
                escaped_path(&self.config_dir)
            ));
        }

        let (found, staging, staged, damaged) = read
            .confirmed(
                read.find().await?,
                StageAt::Install {
                    config: &self.config_dir,
                    name: &self.name,
                },
                self.progress.as_deref(),
                async |trusted| confirm(trusted),
            )
            .await?;
        let CatalogStage::Install(staging, _) = staging else {
            return Err(anyhow!("recovery staging has no installation catalog"));
        };
        let db_path = self.config_dir.join(format!("{}.db", self.name));
        if let Err(error) = put_in_place(&staging, &db_path, &read.keys, PlaceFor::Recover) {
            return Err(if damaged.is_empty() {
                error
            } else {
                InstallFailed {
                    damaged,
                    generation: found.head.generation.get(),
                    error,
                }
                .into()
            });
        }
        Ok(Recovered {
            db_path,
            generation: found.head.generation.get(),
            version: found.head.version,
            newer: found.newer,
            at: staged.shown,
            rebound: staged.rebound,
            unread: staged.unread,
            destinations: staged.destinations,
            damaged,
        })
    }
}

/// A publication and the proof it requires before the catalog can be used.
struct PublicationRead {
    place: (DestinationKind, String),
    selection: Selection,
    keys: BackupKeys,
    expect: Option<PublicKey>,
    has_reference: bool,
    install: bool,
}

impl PublicationRead {
    async fn begin(
        from: &str,
        reference: Option<&str>,
        selection: Selection,
        install: bool,
        phrase: impl FnOnce() -> Result<Zeroizing<String>>,
    ) -> Result<Self> {
        selection.asked_within()?;
        let place = place_of(from)?;
        let reference = reference.map(Reference::parse).transpose()?;
        let phrase = phrase()?;
        let mnemonic = parse_phrase(&phrase).map_err(|err| {
            if reference.is_none() {
                anyhow!("{err} {ADDED_RECIPIENT_REFERENCE}")
            } else {
                err
            }
        })?;
        drop(phrase);
        let (keys, expect) = keys_for(place.0, &place.1, selection, &mnemonic, reference.as_ref())
            .await
            .map_err(|err| exact_refusal_context(err, install))?;
        Ok(Self {
            place,
            selection,
            keys,
            expect,
            has_reference: reference.is_some(),
            install,
        })
    }

    async fn confirmed(
        &self,
        mut found: Found,
        stage_at: StageAt<'_>,
        progress: Option<&Progress>,
        confirm: impl AsyncFnOnce(&Trusted) -> Result<bool>,
    ) -> Result<(Found, CatalogStage, Staged, Vec<Witness>)> {
        let from = &self.place.1;
        let keys = &self.keys;
        let selection = self.selection;
        let (staging, staged) = stage_at
            .stage(
                &mut found,
                from,
                selection.selected_generation(),
                keys,
                progress,
            )
            .await
            .map_err(|err| exact_refusal_context(err, self.install))?;
        let trusted = Trusted {
            at: staged.shown.clone(),
            generation: found.head.generation.get(),
            version: found.head.version,
            completed_at: staged.completed_at,
            completed_versions: staged.completed_versions,
            witnesses: checking_witnesses(progress, found.witnesses(&staged.destinations, keys))
                .await,
            ask: selection.at_least.is_none() && selection.exactly.is_none(),
            exactly: selection.exactly,
        };
        let install = self.install;
        if let Err(err) = accepted(&trusted, selection, install, confirm).await {
            return Err(given_up(staging, err));
        }
        // The answer may have taken any time: what was confirmed is looked
        // at again before it is installed.
        let (damaged, checked) = checking_witnesses(
            progress,
            found.still_as_staged(
                &staged,
                keys,
                selection.selected_generation().is_some(),
                &trusted.witnesses,
            ),
        )
        .await;
        if let Err(err) = checked {
            // An unconfirmed source or a refused code gives its own
            // advice. Neither has new witness damage to report.
            let err = if err.is::<Unconfirmed>() || err.is::<ExactRefusal>() {
                exact_refusal_context(err, install)
            } else {
                err.context(AfterAnswer {
                    damaged,
                    generation: trusted.generation,
                    install,
                })
            };
            return Err(given_up(staging, err));
        }
        Ok((found, staging, staged, damaged))
    }

    async fn find(&self) -> Result<Found> {
        let found = Found::at(
            self.place.0,
            &self.place.1,
            self.selection,
            &self.keys,
            self.expect,
            self.has_reference,
        )
        .await
        .map_err(|err| exact_refusal_context(err, self.install))?;
        // Refuse a catalog below the known floor before staging anything.
        self.selection
            .reached(&self.place.1, found.head.generation.get(), self.install)?;
        Ok(found)
    }
}

async fn checking_witnesses<T>(progress: Option<&Progress>, read: impl Future<Output = T>) -> T {
    if let Some(progress) = progress {
        progress.show(Phase::Witnesses);
    }
    let result = read.await;
    if let Some(progress) = progress {
        progress.show(Phase::Idle);
    }
    result
}

enum StageAt<'a> {
    Install { config: &'a Path, name: &'a str },
    Read(&'a super::ownership::ReaderBase),
}

enum CatalogStage {
    Install(RecoveryStaging, PathBuf),
    Read(ReaderStaging, Scratch),
}

impl CatalogStage {
    fn start(at: &StageAt<'_>) -> Result<(Self, PathBuf)> {
        match at {
            StageAt::Install { config, name } => {
                let staging = RecoveryStaging(Staging::make(config, name)?);
                let path = staging.catalog();
                Ok((Self::Install(staging, config.to_path_buf()), path))
            }
            StageAt::Read(base) => {
                let (directory, scratch) = base.scratch()?;
                let path = directory.path().join(READER_IMAGE_FILE);
                Ok((Self::Read(ReaderStaging(Some(directory)), scratch), path))
            }
        }
    }

    fn open_files(&mut self, path: &Path) -> Result<(File, Scratch)> {
        match self {
            Self::Install(_, config) => {
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)?;
                Ok((file, Scratch::ready(config.clone())?))
            }
            Self::Read(staging, scratch) => {
                let directory = staging.directory()?;
                directory.create_database_file(READER_IMAGE_FILE)?;
                Ok((directory.database_file()?, scratch.clone()))
            }
        }
    }

    fn remove(self) -> Result<()> {
        match self {
            Self::Install(staging, _) => staging.remove(),
            Self::Read(staging, _) => staging.remove(),
        }
    }
}

impl StageAt<'_> {
    /// Stage the catalog `found` at `from` names, adopted, and check the head
    /// at the destination once more once it is staged. Without
    /// an `explicit` generation, a newer head found there meanwhile is taken
    /// instead, as far as [`MAX_READER_ADVANCES`] allows.
    async fn stage(
        &self,
        found: &mut Found,
        from: &str,
        explicit: Option<u64>,
        keys: &BackupKeys,
        progress: Option<&Progress>,
    ) -> Result<(CatalogStage, Staged)> {
        loop {
            if let Some(progress) = progress {
                progress.show(Phase::Idle);
            }
            let (mut staging, path) = CatalogStage::start(self)?;
            let install = matches!(self, Self::Install { .. });
            let staged = async {
                let (on_record, manifest) = async {
                    let (file, scratch) = staging.open_files(&path)?;
                    found
                        .open_into((&path, file), keys, &scratch, progress, install)
                        .await
                }
                .await
                .with_context(|| {
                    format!(
                        "cannot recover the catalog at {}",
                        escaped_path(Path::new(from))
                    )
                })?;

                let probed = found.probe(&on_record, keys).await;
                let staged = found.adopt(
                    &path,
                    from,
                    &on_record,
                    &probed,
                    install,
                    manifest.pieces().map(|piece| Ok(piece?.sealed)),
                )?;
                found.reopen(&staged, keys, &on_record, &probed).await?;
                Ok::<_, anyhow::Error>(staged)
            }
            .await;
            if let Some(progress) = progress {
                progress.show(Phase::Idle);
            }
            match staged {
                Ok(staged) => match found.final_check(keys, explicit.is_some()).await {
                    Ok(true) => staging.remove()?,
                    Ok(false) => return Ok((staging, staged)),
                    Err(err) => return Err(given_up(staging, err)),
                },
                Err(err) => {
                    if let Err(left) = staging.remove() {
                        return Err(err.context(format!("and staging was not removed: {left:#}")));
                    }
                    if explicit.is_some() {
                        return Err(err);
                    }
                    match found.advance(keys).await {
                        Ok(true) => {}
                        Ok(false) => return Err(err),
                        Err(advance) => {
                            return Err(err
                                .context(format!("and the final head check failed: {advance:#}")));
                        }
                    }
                }
            }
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
    pub identity: std::sync::Arc<Identity>,
    pub private_key: StaticSecret,
    pub store: Store,
    pub dest_id: i64,
    pub at: String,
    pub from: PathBuf,
    pub on_record: Vec<Destination>,
    pub generation: u64,
    pub damaged: Vec<Witness>,
    pub newer: Option<u64>,
    held: Option<u64>,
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
        )
        .await?;
        let found = read.find().await?;
        let path = temp_dir.map_or_else(std::env::temp_dir, Path::to_path_buf);
        let directory = super::ownership::ReaderBase::open_directory(&path)
            .with_context(|| format!("cannot open scratch base {}", escaped_path(&path)))?;
        if let Binding::Local {
            directory: destination,
            namespace,
        } = found.binding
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
        let base = super::ownership::ReaderBase {
            path,
            external: Some(directory),
        };
        for warning in super::scratch::existing_warnings(config, &base.path) {
            warn(warning);
        }
        let (found, stage, staged, damaged) = read
            .confirmed(found, StageAt::Read(&base), progress, confirm)
            .await?;
        let CatalogStage::Read(mut scratch, _) = stage else {
            return Err(anyhow!("the catalog was not staged for reading"));
        };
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
            identity: std::sync::Arc::new(read.keys.identity),
            private_key: read.keys.private_key,
            store: found.store,
            dest_id,
            at: staged.shown,
            from: PathBuf::from(read.place.1),
            on_record: staged.on_record,
            generation: found.head.generation.get(),
            damaged,
            newer: found.newer,
            held: staged.rebound.held,
        })
    }
}

impl ReadBackup {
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
            .map(|code| code.generation().get())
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
    /// The destination it is recovered from (its label).
    pub at: String,
    /// The generation of the catalog.
    pub generation: u64,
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
    /// Below what the catalog knows of it (`found`: none, no head): it was
    /// rolled back, and the next run refuses it.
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
/// Returns an error if `from` is neither.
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

/// The words of a recovery for a first open of the disk `from` that failed
/// with `err`: there is no installed catalog to edit, so none of the advice
/// written for one. A destination that is not there is told so; a directory
/// without the backup's namespace is the phrase of another backup, or of none
/// there; anything else is the error of the look.
fn first_open_failed(from: &str, err: &anyhow::Error) -> anyhow::Error {
    let path = escaped_path(Path::new(from));
    let away = err
        .chain()
        .find_map(|cause| cause.downcast_ref::<NotMounted>());
    let unsure = err
        .chain()
        .find_map(|cause| cause.downcast_ref::<NoNamespace>())
        .map(|found| found.unsure.clone());
    match (away, unsure) {
        (Some(NotMounted::Missing { .. }), _) => anyhow!(
            "The destination {path} is not there. Check its path; if it is on a disk, mount \
             the original disk. Then rerun recovery."
        ),
        (Some(NotMounted::EmptyMountPoint { .. }), _) => anyhow!(
            "{} If {path} is where a disk is mounted, nothing is mounted there now: mount \
             the original disk.",
            no_backup_of_the_phrase(from)
        ),
        (None, Some(None)) => anyhow!("{}", no_backup_of_the_phrase(from)),
        (None, Some(Some(why))) => anyhow!(
            "{} Whether a volume is mounted at {path} cannot be told: {why}",
            no_backup_of_the_phrase(from)
        ),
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
         backup's founding phrase: rerun recovery and {ENTER_COMPLETE_PHRASE}. \
         {ADDED_RECIPIENT_REFERENCE}"
    )
}

/// The marker at `store`, opened at `from` under the namespace of the
/// phrase or reference. A marker that is confirmed not there is told apart from one that
/// cannot be read (the error of the read), with what was looked at: the
/// name of the newest catalog head as listed (that object is not read or
/// checked, so it is told as a name, never as a head), and at a disk the
/// namespace's directory, which is there. Nothing else is listed, so
/// nothing is said of other objects.
async fn marker_at(
    store: &Store,
    kind: DestinationKind,
    from: &str,
    has_reference: bool,
) -> Result<Vec<u8>> {
    let err = match store
        .get_whole(&ObjectKey::Marker, u64::try_from(MARKER_LEN)?)
        .await
    {
        Ok(marker) => return Ok(marker),
        Err(err) => err,
    };
    let from = escaped_path(Path::new(from));
    let unread = |err: &anyhow::Error| anyhow!("{from}: the marker of the destination: {err:#}");
    let absent = err.is::<Absent>() || matches!(store.head(&ObjectKey::Marker).await, Ok(None));
    if !absent {
        let mut told = unread(&err);
        // A key scoped to the backup is refused at the namespace of the
        // phrase of an added recipient.
        if kind == DestinationKind::S3 && !has_reference {
            told = anyhow!("{told:#}. {ADDED_RECIPIENT_REFERENCE}");
        }
        return Err(told);
    }
    let heads = store.highest().await;
    let backup = if has_reference {
        "the backup of this reference"
    } else {
        "the backup of this recovery phrase"
    };
    let found = match (kind, heads) {
        // At S3 the namespace is no directory that could be seen there.
        (DestinationKind::S3, Ok(None)) if has_reference => {
            return Err(anyhow!("No backup of this reference is at {from}"));
        }
        (DestinationKind::S3, Ok(None)) => {
            return Err(anyhow!(
                "Neither a destination marker nor a catalog head of the backup of this recovery \
                 phrase is at {from} (other objects were not looked for): the phrase is a valid \
                 one, and it opens another backup here or none, or this backup's marker and \
                 heads were removed there. Check the phrase and the destination. Nothing can be \
                 recovered from it. {ADDED_RECIPIENT_REFERENCE}"
            ));
        }
        (DestinationKind::S3, Err(look)) => {
            return Err(unread(&err).context(format!("{look:#}")));
        }
        (DestinationKind::S3, Ok(Some(head))) => format!(
            "At {from} no destination marker of {backup} is there, \
             but the name of a catalog head is listed (generation {}; that object was not read \
             or checked)",
            head.get()
        ),
        (_, heads) => format!(
            "At {from} the directory of {backup} is there, but no \
             destination marker is in it{}",
            match heads {
                Ok(None) => ", and no catalog head is listed in it".to_string(),
                Ok(Some(head)) => format!(
                    ", though the name of a catalog head is listed in it (generation {}; that \
                     file was not read or checked)",
                    head.get()
                ),
                Err(look) => format!(" (its catalog heads could not be looked at: {look:#})"),
            }
        ),
    };
    Err(anyhow!(
        "{found}: a `backup new` that did not finish, or a marker that was removed there. \
         Nothing can be recovered from it."
    ))
}

/// The recipient `row` has to be active in the catalog recovered, and the
/// slot it holds has to give the keys this recovery was given: the catalog
/// of a removed recipient, or one that holds other keys, is not this
/// backup's.
fn ensure_recipient_is_active(
    row: &crate::db::sqlite::Recipient,
    opened: &crate::engine::catalog_pages::slot::SlotKeys,
    keys: &BackupKeys,
) -> Result<()> {
    use crate::db::sqlite::RecipientState;
    anyhow::ensure!(
        row.state == RecipientState::Active,
        "Head names a catalog this phrase cannot open: the recipient is {} in it",
        row.state.word()
    );
    anyhow::ensure!(
        *opened.naming_key == *keys.naming_key
            && opened.catalog_key.as_bytes() == keys.catalog_key.as_bytes(),
        "Head names a catalog this phrase cannot open: the keys it holds for this recipient are \
         other than those the destination gave"
    );
    Ok(())
}

/// The keys a recovery with `mnemonic` reads with, and the recipient the
/// recovered catalog must have active (none for the founding phrase). Without
/// a reference the phrase is the founding one and derives the keys. With one,
/// the founding phrase of the backup it names still derives them, checked
/// against the reference; any other phrase is a recipient's, which gives no
/// keys of its own: the head at the destination carries the slot it opens,
/// and the reference says those are the keys of this backup.
async fn keys_for(
    kind: DestinationKind,
    from: &str,
    selection: Selection,
    mnemonic: &Mnemonic,
    reference: Option<&Reference>,
) -> Result<(BackupKeys, Option<PublicKey>)> {
    let Some(reference) = reference else {
        return Ok((backup_keys(mnemonic)?, None));
    };
    let (_, own) = content_keypair(mnemonic)?;
    if own.as_bytes() != reference.public_key().as_bytes() {
        let keys = recipient_keys(kind, from, selection, mnemonic, reference).await?;
        return Ok((keys, Some(own)));
    }
    let keys = backup_keys(mnemonic)?;
    anyhow::ensure!(
        reference.matches(&keys.naming_key, keys.catalog_key.as_bytes()),
        "This founding phrase gives other keys than the reference commits to: refusing (the \
         reference was altered)"
    );
    Ok((keys, None))
}

/// The keys of the backup a recipient recovers: their own phrase opens one
/// of the slots the head at `from` carries, which gives the naming key and
/// the catalog key. The reference says those are the keys of this backup;
/// one that gives other keys is refused.
///
/// # Errors
/// Returns an error if the destination cannot be opened, no head is there,
/// the head is not of a length a head can have, no slot opens with the
/// phrase (with the message the design gives for a head published before
/// the recipient was added), or the keys it gives do not match the reference.
async fn recipient_keys(
    kind: DestinationKind,
    from: &str,
    selection: Selection,
    mnemonic: &Mnemonic,
    reference: &Reference,
) -> Result<BackupKeys> {
    let namespace = Namespace::of(reference.public_key());
    let opened = Store::open(kind, from, &namespace);
    let source = from;
    let from = escaped_path(Path::new(source));
    let store = opened
        .map_err(|err| anyhow!("{from}: {err:#}"))?
        .ok_or_else(|| anyhow!("No backup of this reference is at {from}"))?;
    let store = store.pinned().await.map_err(|err| {
        anyhow!(
            "No backup of this reference is at {from} (another backup's, or a disk that is \
                 not mounted): {err:#}"
        )
    })?;
    let marker = marker_at(&store, kind, source, true).await?;
    check_marker_format(&marker)?;
    let generation = match selection.selected_generation() {
        Some(asked) => Generation::new(asked)?,
        None => store
            .highest()
            .await?
            .ok_or_else(|| anyhow!("No backup of this reference is at {from}"))?,
    };
    let bytes = match store
        .get_small(&ObjectKey::Head(generation), &head_lengths())
        .await
    {
        Ok(bytes) => bytes,
        Err(err) => {
            return Err(head_read_error(&store, generation, selection.exactly, err)
                .await
                .context(format!("{from}: head {generation}")));
        }
    };
    let slots = unauthenticated_slots(&bytes)?;
    let (private_key, _) = content_keypair(mnemonic)?;
    let opened = slots
        .iter()
        .find_map(|slot| slot.open(&private_key, &namespace).ok())
        .ok_or_else(|| {
            anyhow!(
                "Head {generation} at {from} has no slot this phrase opens: it was published \
                 before this recipient was added, the recipient was removed, or this phrase is \
                 for a different backup. If the publication predates the add, a successful new \
                 publication there can help; running again will not help with a different \
                 backup's phrase"
            )
        })?;
    if !reference.matches(&opened.naming_key, opened.catalog_key.as_bytes()) {
        return Err(anyhow!(
            "The keys {from} offers for this phrase do not match the reference: refusing \
             (another backup's keys, or a destination that was tampered with)"
        ));
    }
    Ok(BackupKeys {
        identity: Identity {
            public_key: *reference.public_key(),
            naming_key: opened.naming_key,
            catalog_key: opened.catalog_key,
        },
        private_key,
    })
}

/// What the marker at an S3 target on record says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Probed {
    /// The marker of the destination recovered from: the same place.
    Same,
    /// Another marker, or none.
    Other,
    /// It could not be looked at.
    Unread,
}

/// What the marker at the S3 destination `target` of the backup that `keys`
/// are of says of the identity `ident`.
async fn probe(target: &str, namespace: &Namespace, keys: &Identity, ident: [u8; 16]) -> Probed {
    match marked(DestinationKind::S3, target, namespace, keys).await {
        Ok((_, Some(found))) if found == ident => Probed::Same,
        Ok(_) => Probed::Other,
        Err(_) => Probed::Unread,
    }
}

/// The store of the destination of `kind` at `target`, held to its place,
/// and the identity in its marker (none when it holds none). Nothing is
/// written there, and nothing is made: a disk whose path does not hold the
/// backup's namespace is not looked at.
///
/// # Errors
/// Returns an error if it is at no place, cannot be reached, holds no
/// namespace of the backup, or its marker cannot be read or is not this
/// backup's.
async fn marked(
    kind: DestinationKind,
    target: &str,
    namespace: &Namespace,
    keys: &Identity,
) -> Result<(Store, Option<[u8; 16]>)> {
    let store =
        Store::open(kind, target, namespace)?.ok_or_else(|| anyhow!("it is at no place"))?;
    let store = store.pinned().await.map_err(|err| {
        anyhow!("not reachable from here, or no namespace of this backup there: {err:#}")
    })?;
    if store.head(&ObjectKey::Marker).await?.is_none() {
        return Ok((store, None));
    }
    let marker = store
        .get_whole(&ObjectKey::Marker, u64::try_from(MARKER_LEN)?)
        .await?;
    let ident = read_marker(&keys.catalog_key, &marker)?;
    Ok((store, Some(ident)))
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

/// What the destination `dest`, identified as `ident`, shows of the
/// catalog against the head `recovered`: its newest head, listed, read
/// and authenticated, compared with that generation and with what the
/// recovered catalog knows of it.
async fn witness(
    dest: &Destination,
    ident: [u8; 16],
    namespace: &Namespace,
    keys: &Identity,
    recovered: &Head,
) -> Witnessed {
    let store = match marked(dest.kind, &dest.target, namespace, keys).await {
        Ok((store, Some(found))) if found == ident => store,
        Ok((_, Some(_))) => {
            return Witnessed::NotChecked("its marker is another destination's".to_string());
        }
        Ok((_, None)) => {
            return Witnessed::NotChecked("it holds no marker of this backup".to_string());
        }
        Err(err) => return Witnessed::NotChecked(format!("{err:#}")),
    };
    let newest =
        match store.highest().await {
            Ok(Some(newest)) => newest,
            Ok(None) => {
                return dest.heads.floor.map_or(Witnessed::Empty, |(floor, _)| {
                    Witnessed::RolledBack { found: None, floor }
                });
            }
            Err(err) => {
                return Witnessed::NotChecked(format!("its heads cannot be listed: {err:#}"));
            }
        };
    let (head, digest) = match read_head(&store, keys, ident, newest).await {
        Ok(read) => read,
        Err(err) => {
            return Witnessed::NotChecked(format!(
                "its newest head {newest} does not authenticate: {err:#}"
            ));
        }
    };
    let (generation, at) = (newest.get(), recovered.generation.get());
    match dest.heads.floor {
        _ if generation > at => Witnessed::Newer(generation),
        Some((floor, _)) if generation < floor => Witnessed::RolledBack {
            found: Some(generation),
            floor,
        },
        Some((floor, on_record)) if generation == floor && digest != on_record => {
            Witnessed::Replaced(generation)
        }
        _ if generation == at && head.image_commitment == recovered.image_commitment => {
            Witnessed::Same
        }
        _ if generation == at => Witnessed::Other,
        _ => Witnessed::Older(generation),
    }
}

/// Lock `config_dir` for a recovery: the lock holds as long as what is given
/// does. Only recoveries take it.
///
/// # Errors
/// Returns an error if another recovery holds it, or it cannot be taken.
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
fn catalog_of(config_dir: &Path, keys: &Identity) -> Result<Option<String>> {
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
        let key = recovery_public_key(&path).with_context(|| {
            format!(
                "Cannot tell whether the backup \"{name}\" in this configuration directory \
                     is this one. Recover into a new, empty directory with `--config`."
            )
        })?;
        if key.is_some_and(|key| key.as_bytes() == keys.public_key.as_bytes()) {
            return Ok(Some(name.to_string()));
        }
    }
    Ok(None)
}

/// The generation of the newest head at the destination of `store`, when it
/// is above `asked` and is a head of this destination (`ident`) that the
/// catalog key of `keys` authenticates. What cannot be listed or read is
/// none: the head asked for is all a recovery needs, and a run refuses the
/// destination by what it holds all the same.
async fn newer_head(
    store: &Store,
    keys: &Identity,
    ident: [u8; 16],
    asked: Generation,
) -> Option<u64> {
    let newest = store
        .highest()
        .await
        .ok()
        .flatten()
        .filter(|newest| *newest > asked)?;
    read_head(store, keys, ident, newest)
        .await
        .ok()
        .map(|_| newest.get())
}

pub(in crate::engine) async fn read_head(
    store: &Store,
    keys: &Identity,
    ident: [u8; 16],
    generation: Generation,
) -> Result<(Head, [u8; 32])> {
    let bytes = store
        .get_small(&ObjectKey::Head(generation), &head_lengths())
        .await?;
    let head = Head::decode(&keys.catalog_key, &bytes, generation, ident)?;
    Ok((head, *blake3::hash(&bytes).as_bytes()))
}

#[derive(Debug)]
enum ExactRefusal {
    Missing(Generation),
    Different(Generation),
}

impl fmt::Display for ExactRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(generation) => write!(
                f,
                "Catalog generation {generation} is not at this destination: it was pruned, or \
                 never published there. Try another destination or note the code of a newer run"
            ),
            Self::Different(generation) => write!(
                f,
                "The catalog at generation {generation} is different from the one you noted. \
                 Try another destination"
            ),
        }
    }
}

impl std::error::Error for ExactRefusal {}

fn exact_refusal_context(err: anyhow::Error, install: bool) -> anyhow::Error {
    if err.is::<ExactRefusal>() {
        err.context(nothing_done(install))
    } else {
        err
    }
}

async fn head_read_error(
    store: &Store,
    generation: Generation,
    exactly: Option<CatalogCode>,
    err: anyhow::Error,
) -> anyhow::Error {
    if exactly.is_some()
        && (err.is::<Absent>()
            || (!err.is::<Undecided>()
                && matches!(store.head(&ObjectKey::Head(generation)).await, Ok(None))))
    {
        return ExactRefusal::Missing(generation).into();
    }
    err
}

fn check_catalog_code(exactly: Option<CatalogCode>, head: &Head) -> Result<()> {
    anyhow::ensure!(
        exactly.is_none_or(|code| code == CatalogCode::of(head.generation, &head.image_commitment)),
        ExactRefusal::Different(head.generation)
    );
    Ok(())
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
    pub(in crate::engine) directory: ScratchDirectory,
    pub(in crate::engine) catalog: SqliteCatalog,
}

impl Drop for ReaderImage {
    fn drop(&mut self) {
        if let Err(err) = self.directory.close() {
            tracing::warn!(error = %err, "cannot remove reader catalog scratch");
        }
    }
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

/// Stage a newer authenticated image for a reader that still needs content:
/// the catalog is opened with the private key of the recipient it was
/// recovered as.
pub(in crate::engine) async fn stage_reader_image(
    store: &Store,
    keys: &Identity,
    private_key: &StaticSecret,
    temp_dir: &super::ownership::ReaderBase,
    version: i64,
    head: Head,
    format: i64,
) -> Result<ReaderImage> {
    #[cfg(test)]
    if FAIL_READER_SCRATCH
        .try_with(|attempts| attempts.set(attempts.get() + 1))
        .is_ok()
    {
        return Err(std::io::Error::from_raw_os_error(libc::ENOSPC)).context(ReaderScratchFailure);
    }
    let (directory, scratch) = temp_dir.scratch().context(ReaderScratchFailure)?;
    let mut staging = ReaderStaging(Some(directory));
    staging
        .directory()?
        .create_database_file(READER_IMAGE_FILE)
        .context(ReaderScratchFailure)?;
    let prepared = async {
        let file = assemble(
            store,
            head,
            keys,
            private_key,
            &scratch,
            staging
                .directory()?
                .database_file()
                .context(ReaderScratchFailure)?,
        )
        .await?;
        file.sync_all().context(ReaderScratchFailure)?;
        drop(file);
        let catalog = SqliteCatalog::open_private_image(
            &staging.directory()?.path().join(READER_IMAGE_FILE),
        )?;
        anyhow::ensure!(
            catalog.format()? == format,
            "The newer catalog has another format"
        );
        anyhow::ensure!(
            catalog.public_key()?.as_bytes() == keys.public_key.as_bytes()
                && catalog.latest_version()? == Some(i64::try_from(head.version)?)
                && catalog.is_completed_version(version)?,
            "the newer catalog does not keep the selected version"
        );
        catalog.check()?;
        Ok::<_, anyhow::Error>(catalog)
    }
    .await;
    let catalog = match prepared {
        Ok(catalog) => catalog,
        Err(err) => {
            return match staging.directory()?.close() {
                Ok(()) => {
                    staging.take()?;
                    Err(err)
                }
                Err(close) => Err(err.context(format!("and staging was not removed: {close:#}"))),
            };
        }
    };
    Ok(ReaderImage {
        directory: staging.take()?,
        catalog,
    })
}

/// A recovered catalog in its staging directory, adopted.
struct Staged {
    at: String,
    /// What the destination recovered from is called (its label).
    shown: String,
    install: bool,
    rebound: Rebound,
    destinations: Vec<Destination>,
    /// The other local destinations on record, as they were, and those of
    /// them that led to the directory read.
    others: Vec<String>,
    aliases: Vec<String>,
    /// The other S3 destinations on record that could not be looked at.
    unread: Vec<String>,
    /// When the latest version was completed (Unix seconds, by the backup
    /// host's clock), and how many versions are completed and kept.
    completed_at: Option<i64>,
    completed_versions: u64,
    /// The destinations on record before the catalog was adopted, and what
    /// the markers at the other S3 ones said: looked at again before the
    /// catalog is put in place.
    on_record: Vec<Destination>,
    probed: Vec<(i64, Probed)>,
}

/// How a recovery knows the destination it read.
enum Binding {
    /// A disk: which directories (device and number) the store held when
    /// it was read, the destination's own and the namespace in it.
    Local {
        directory: (u64, u64),
        namespace: (u64, u64),
    },
    /// An S3 destination: by its canonical target. Its marker is read again
    /// before the catalog is put in place, as a disk's is.
    Remote,
}

/// What a recovery found at the destination, authenticated: its identity, the
/// head it recovers by, and the store that holds the image.
struct Found {
    ident: [u8; 16],
    /// How the destination read is known.
    binding: Binding,
    /// The store it was read through, held to it.
    store: Store,
    /// The recipient this recovery is as, when it is as one: the recovered
    /// catalog must have it active, with the same keys.
    expect: Option<PublicKey>,
    /// The generation of a head there newer than the one recovered by, when
    /// an older one was asked for and the newest there is a head of this
    /// destination.
    newer: Option<u64>,
    head: Head,
    head_digest: [u8; 32],
    exactly: Option<CatalogCode>,
    advances: u8,
}

impl Found {
    async fn final_check(&mut self, keys: &Identity, explicit: bool) -> Result<bool> {
        if !explicit && !self.head_still_there(keys).await? {
            return self.follow_retired(keys, explicit).await;
        }
        if !explicit && self.advance(keys).await? {
            return Ok(true);
        }
        // Check the selected digest after the final listing, just before install.
        if !self.head_still_there(keys).await? {
            return self.follow_retired(keys, explicit).await;
        }
        Ok(false)
    }

    async fn follow_retired(&mut self, keys: &Identity, explicit: bool) -> Result<bool> {
        anyhow::ensure!(!explicit, "the selected head was retired during recovery");
        anyhow::ensure!(
            self.advance(keys).await?,
            "the selected head was retired during recovery"
        );
        Ok(true)
    }

    /// Read and check, at the destination `from` of the backup that `keys`
    /// are of, the marker, the head of `generation` (the latest without
    /// one).
    async fn at(
        kind: DestinationKind,
        from: &str,
        selection: Selection,
        keys: &Identity,
        expect: Option<PublicKey>,
        has_reference: bool,
    ) -> Result<Self> {
        let namespace = Namespace::of(&keys.public_key);
        let path = escaped_path(Path::new(from));
        let store = Store::open(kind, from, &namespace)
            .map_err(|err| anyhow!("{path}: {err:#}"))?
            .ok_or_else(|| anyhow!("{path} has no store"))?;
        let store = store
            .pinned()
            .await
            .map_err(|err| first_open_failed(from, &err))?;
        let marker = marker_at(&store, kind, from, has_reference).await?;
        let from = path;
        let ident =
            read_marker(&keys.catalog_key, &marker).map_err(|err| anyhow!("{from}: {err:#}"))?;

        let binding = if kind == DestinationKind::S3 {
            Binding::Remote
        } else {
            let not_held = || anyhow!("{from}: the destination is not held");
            Binding::Local {
                directory: store.held_identity()?.ok_or_else(not_held)?,
                namespace: store.held_namespace()?.ok_or_else(not_held)?,
            }
        };

        let explicit = selection.selected_generation();
        let mut generation = match explicit {
            None => store
                .highest()
                .await?
                .ok_or_else(|| anyhow!("{from}: no catalog of the backup was published there"))?,
            Some(asked) => Generation::new(asked)?,
        };
        let mut advances = 0;
        let (head, head_digest) = loop {
            match read_head(&store, keys, ident, generation).await {
                Ok(found) => break found,
                Err(err) if explicit.is_none() && advances < MAX_READER_ADVANCES => {
                    let next = store.highest().await?;
                    let Some(next) = next.filter(|next| *next > generation) else {
                        return Err(err).with_context(|| format!("{from}: head {generation}"));
                    };
                    generation = next;
                    advances += 1;
                }
                Err(err) => {
                    return Err(head_read_error(&store, generation, selection.exactly, err)
                        .await
                        .context(format!("{from}: head {generation}")));
                }
            }
        };
        check_catalog_code(selection.exactly, &head)
            .with_context(|| format!("{from}: head {generation}"))?;
        let newer = if explicit.is_some() {
            newer_head(&store, keys, ident, generation).await
        } else {
            None
        };
        Ok(Self {
            ident,
            binding,
            store,
            expect,
            newer,
            head,
            head_digest,
            exactly: selection.exactly,
            advances,
        })
    }

    async fn advance(&mut self, keys: &Identity) -> Result<bool> {
        loop {
            let newest = match self.store.highest().await? {
                Some(newest) if newest > self.head.generation => newest,
                Some(newest) if newest == self.head.generation => return Ok(false),
                Some(_) => anyhow::bail!("the selected head is above the listed highest head"),
                None => anyhow::bail!("the selected head is absent from the head listing"),
            };
            anyhow::ensure!(
                self.advances < MAX_READER_ADVANCES,
                "the catalog advanced too many times during recovery"
            );
            self.advances += 1;
            match read_head(&self.store, keys, self.ident, newest).await {
                Ok((head, digest)) => {
                    self.head = head;
                    self.head_digest = digest;
                    return Ok(true);
                }
                Err(err) => {
                    let relisted = self.store.highest().await?;
                    anyhow::ensure!(
                        relisted.is_some_and(|head| head > newest),
                        "the listed newer head could not be authenticated: {err:#}"
                    );
                }
            }
        }
    }

    async fn head_still_there(&self, keys: &Identity) -> Result<bool> {
        match read_head(&self.store, keys, self.ident, self.head.generation).await {
            Ok((head, digest)) => {
                check_catalog_code(self.exactly, &head)?;
                Ok(digest == self.head_digest)
            }
            Err(err) if self.exactly.is_some() => {
                Err(
                    head_read_error(&self.store, self.head.generation, self.exactly, err)
                        .await
                        .context("the selected head could not be confirmed"),
                )
            }
            Err(err) => match self
                .store
                .head(&ObjectKey::Head(self.head.generation))
                .await
            {
                Ok(None) => Ok(false),
                Ok(Some(_)) => Err(err.context("the selected head could not be confirmed")),
                Err(check) => Err(err.context(format!(
                    "the selected head could not be confirmed: {check:#}"
                ))),
            },
        }
    }

    /// Reconstruct the image in staging before opening it as a catalog.
    async fn open_into(
        &self,
        (path, file): (&Path, File),
        keys: &BackupKeys,
        scratch: &Scratch,
        progress: Option<&Progress>,
        install: bool,
    ) -> Result<(Vec<Destination>, Manifest)> {
        let (file, manifest) = assemble_reporting(
            &self.store,
            self.head,
            &keys.identity,
            &keys.private_key,
            scratch,
            file,
            progress,
        )
        .await?;
        file.sync_all()?;
        drop(file);

        let catalog = if install {
            SqliteCatalog::open(path)?
        } else {
            SqliteCatalog::open_private_image(path)?
        };
        // The bytes are compared: a key is wrapped to the bytes on record.
        if catalog.public_key()?.as_bytes() != keys.public_key.as_bytes() {
            return Err(anyhow!(
                "the recovered catalog is not of this recovery phrase"
            ));
        }
        if let Some(expect) = self.expect {
            // A recipient recovers as one: the catalog has to have it, active,
            // with the keys this one was given.
            let row = catalog.recipient(&expect)?.ok_or_else(|| {
                anyhow!(
                    "Head {} names a catalog this phrase cannot open: the recipient is not in \
                     it (it was removed, or it is another backup's catalog)",
                    self.head.generation
                )
            })?;
            let slot = row
                .slot
                .context("the catalog has a recipient without a slot")?;
            let opened = Slot(slot)
                .open(&keys.private_key, &Namespace::of(&keys.public_key))
                .context("the recipient's slot in the catalog does not open with this phrase")?;
            ensure_recipient_is_active(&row, &opened, keys)?;
        }
        catalog.check()?;
        Ok((catalog.destinations()?, manifest))
    }

    /// What the marker at each other S3 destination on record says, when the
    /// destination read is an S3 destination: another target may be the same
    /// place (another name of its host, a legacy spelling). Nothing for a
    /// disk: an S3 destination is not one.
    async fn probe(&self, on_record: &[Destination], keys: &Identity) -> Vec<(i64, Probed)> {
        if !matches!(self.binding, Binding::Remote) {
            return Vec::new();
        }
        let namespace = Namespace::of(&keys.public_key);
        let mut probed = Vec::new();
        for dest in on_record {
            if dest.kind == DestinationKind::S3 && dest.ident != Some(self.ident) {
                let what = probe(&dest.target, &namespace, keys, self.ident).await;
                probed.push((dest.id, what));
            }
        }
        probed
    }

    /// What each other destination on record (`on_record`, as adopted)
    /// shows of the catalog (see [`witness`]). A detached destination, and
    /// one never enrolled, is not looked at.
    async fn witnesses(&self, on_record: &[Destination], keys: &Identity) -> Vec<Witness> {
        let namespace = Namespace::of(&keys.public_key);
        let mut witnesses = Vec::new();
        for dest in on_record {
            let Some(ident) = dest.ident else {
                continue;
            };
            if ident == self.ident || dest.kind == DestinationKind::Detached {
                continue;
            }
            let looked = witness(dest, ident, &namespace, keys, &self.head);
            witnesses.push(Witness {
                name: dest.label(),
                seen: within(WITNESS_WAIT, looked).await,
            });
        }
        witnesses
    }

    /// Whether what was staged (`staged`) still holds once the answer is
    /// given: looked at once more, each at its own time. First the
    /// destination recovered from, opened afresh, and the bindings
    /// ([`Self::reopen`]); then, unless a generation was asked for
    /// (`explicit`), the newest head of each other destination, with the
    /// same refusals as before the answer; and last the selected head, read
    /// through that fresh opening ([`Self::final_check`]), after which
    /// nothing waits on a destination before the catalog is put in place. These are
    /// observations at different times, not one view: a head published
    /// after its look is told by the next run, which refuses what this
    /// catalog does not know.
    ///
    /// Given with the result: the other destinations that show a damaged
    /// head (rolled back or replaced) in that look and were not told so
    /// before the answer (`told`, what was shown then) in the same state,
    /// to be told whether the catalog is then installed or not.
    ///
    /// # Errors
    /// Returns an error if the destination recovered from cannot be opened
    /// afresh or is not the one read ([`Unconfirmed`]), a binding changed,
    /// another destination contradicts the catalog ([`Contradicted`]), the
    /// head is gone or another one is above it (unless a generation was
    /// asked for), or they cannot be looked at.
    async fn still_as_staged(
        &mut self,
        staged: &Staged,
        keys: &Identity,
        explicit: bool,
        told: &[Witness],
    ) -> (Vec<Witness>, Result<()>) {
        if let Err(err) = self
            .reopen(staged, keys, &staged.on_record, &staged.probed)
            .await
        {
            return (Vec::new(), Err(err));
        }
        let mut damaged = Vec::new();
        if !explicit {
            let witnesses = self.witnesses(&staged.destinations, keys).await;
            damaged = witnesses
                .iter()
                .filter(|witness| {
                    matches!(
                        witness.seen,
                        Witnessed::RolledBack { .. } | Witnessed::Replaced(_)
                    ) && !told.contains(witness)
                })
                .cloned()
                .collect();
            if let Err(mut refused) =
                uncontradicted(&witnesses, self.head.generation.get(), &staged.shown)
            {
                // Those not told yet are given with the result; those told
                // before the answer are not told twice.
                refused.damaged.clear();
                return (damaged, Err(refused.into()));
            }
        }
        let checked = match self.final_check(keys, explicit).await {
            Ok(false) => Ok(()),
            Ok(true) => Err(anyhow!(
                "The catalog at {} changed while the recovery waited for its answer (a newer \
                 head is there, or the one selected was taken away)",
                staged.shown
            )),
            Err(err) => Err(err),
        };
        (damaged, checked)
    }

    /// Adopt the catalog in `staging` as the catalog recovered from `from`.
    /// The catalog is left as one file, closed, and what is told of it is
    /// read before.
    fn adopt(
        &self,
        path: &Path,
        from: &str,
        on_record: &[Destination],
        probed: &[(i64, Probed)],
        install: bool,
        pieces: impl Iterator<Item = Result<BlobDigest>>,
    ) -> Result<Staged> {
        let catalog = if install {
            SqliteCatalog::open(path)?
        } else {
            SqliteCatalog::open_private_writable(path)?
        };
        let (at, others, aliases, unread) = match self.binding {
            Binding::Local { directory, .. } => {
                let (at, others, aliases) = self.local_place(from, on_record, directory)?;
                (at, others, aliases, Vec::new())
            }
            Binding::Remote => {
                let (at, aliases, unread) = self.remote_place(from, on_record, probed);
                (at, Vec::new(), aliases, unread)
            }
        };
        let rebound = catalog.adopt_recovered(
            &RecoveredFrom {
                ident: self.ident,
                target: &at,
                aliases: &aliases,
                generation: self.head.generation.get(),
                head_digest: self.head_digest,
                manifest: self.head.manifest,
                image_commitment: self.head.image_commitment,
                latest_version: self.head.version,
            },
            pieces,
        )?;
        let destinations = catalog.destinations()?;
        let (completed_at, completed_versions) =
            catalog.completion(i64::try_from(self.head.version)?)?;
        drop(catalog);
        if install {
            SqliteCatalog::finish_install(path)?;
        }
        // By its label: the path on record that leads to it may be one an
        // earlier release took, which may name S3.
        let shown = destinations
            .iter()
            .find(|dest| dest.target == at)
            .map_or_else(|| "the destination".to_string(), Destination::label);
        Ok(Staged {
            at,
            shown,
            install,
            rebound,
            destinations,
            others,
            aliases,
            unread,
            completed_at,
            completed_versions,
            on_record: on_record.to_vec(),
            probed: probed.to_vec(),
        })
    }

    /// Where the disk read is on record, the other disks on record, and those
    /// of them that lead to it. Told by the directory that was read, which
    /// the store holds, not by where a path leads now: the destination stays
    /// where it is on record when that leads to it, and any other on record
    /// that leads to it (a link to it, another spelling) is detached. A path
    /// that leads elsewhere now is not taken.
    fn local_place(
        &self,
        from: &str,
        on_record: &[Destination],
        directory: (u64, u64),
    ) -> Result<(String, Vec<String>, Vec<String>)> {
        let read = |target: &str| directory_of(target) == Some(directory);
        let at = match on_record
            .iter()
            .find(|dest| dest.ident == Some(self.ident) && dest.kind == DestinationKind::Filesystem)
        {
            Some(source) if read(&source.target) => source.target.clone(),
            _ if read(from) => from.to_string(),
            _ => {
                return Err(anyhow!(
                    "{} leads to another directory than the one recovered from: it changed \
                     meanwhile",
                    escaped_path(Path::new(from))
                ));
            }
        };
        let others: Vec<String> = on_record
            .iter()
            .filter(|dest| dest.kind == DestinationKind::Filesystem)
            .filter(|dest| dest.ident != Some(self.ident) && dest.target != at)
            .map(|dest| dest.target.clone())
            .collect();
        let aliases: Vec<String> = others
            .iter()
            .filter(|target| read(target))
            .cloned()
            .collect();
        Ok((at, others, aliases))
    }

    /// Where the S3 destination read is on record (its canonical target,
    /// which `from` is), the other S3 destinations on record that are the
    /// same place (the same spelling, or the marker read), and the labels of
    /// those that could not be looked at.
    fn remote_place(
        &self,
        from: &str,
        on_record: &[Destination],
        probed: &[(i64, Probed)],
    ) -> (String, Vec<String>, Vec<String>) {
        let at = from.to_string();
        let mut aliases = Vec::new();
        let mut unread = Vec::new();
        for dest in on_record {
            if dest.kind != DestinationKind::S3
                || dest.ident == Some(self.ident)
                || dest.target == at
            {
                continue;
            }
            let spelled = crate::storage::s3::target::S3Target::parse(&dest.target)
                .is_ok_and(|target| target.to_string() == at);
            let found = probed
                .iter()
                .find(|(id, _)| *id == dest.id)
                .map(|(_, what)| what);
            match found {
                _ if spelled => aliases.push(dest.target.clone()),
                Some(Probed::Same) => aliases.push(dest.target.clone()),
                Some(Probed::Other) => {}
                Some(Probed::Unread) | None => unread.push(dest.label()),
            }
        }
        (at, aliases, unread)
    }

    /// Whether the destination read is where `staged` was adopted for, and
    /// the other destinations on record are as they were. The destination
    /// is opened afresh from where the catalog records it ([`Self::afresh`]),
    /// never through the store held so far, which is then let go: what is
    /// read of it from here on (the selected head last) goes through that
    /// opening. Then a disk's other paths on record lead where they led
    /// (none to the directory read but those that were detached), and at S3
    /// each other S3 destination on record says what it said when it was
    /// detached, removed or kept (`probed`). Looked at once the catalog is
    /// staged, and again first of all after the answer (see
    /// [`Self::still_as_staged`]); a change after that is told by the next
    /// run, which refuses a destination whose marker is not its own.
    ///
    /// # Errors
    /// Returns [`Unconfirmed`] if the destination cannot be opened afresh or
    /// is not the one read, and an error if a binding changed.
    async fn reopen(
        &mut self,
        staged: &Staged,
        keys: &Identity,
        on_record: &[Destination],
        probed: &[(i64, Probed)],
    ) -> Result<()> {
        self.store = self.afresh(staged, keys).await.context(Unconfirmed {
            shown: staged.shown.clone(),
            install: staged.install,
        })?;
        let same = match self.binding {
            Binding::Local { directory, .. } => {
                let read = |target: &str| directory_of(target) == Some(directory);
                let aliases: Vec<&String> =
                    staged.others.iter().filter(|target| read(target)).collect();
                aliases.iter().copied().eq(staged.aliases.iter())
            }
            Binding::Remote => self.probe(on_record, keys).await == probed,
        };
        if same {
            Ok(())
        } else {
            Err(anyhow!(
                "The destinations changed while the backup was recovered from {}: another \
                 path on record leads to the directory read, or no longer does, or the marker \
                 at another S3 destination on record is another. Recover it again",
                staged.shown
            ))
        }
    }

    /// The destination recovered from, opened afresh from where `staged`
    /// records it (its path, or its S3 target), with the backup's namespace
    /// found there anew: a disk's is the directory held when it was read
    /// (and so is the destination's own), and its marker, read whole once
    /// (no other request, as a store that answers a read and refuses a look
    /// at metadata allows), is the one the staging authenticated, by the
    /// rule every marker is judged by ([`judge_marker`]).
    ///
    /// # Errors
    /// Returns an error that tells whether the destination could not be
    /// read, or is not the one read.
    async fn afresh(&self, staged: &Staged, keys: &Identity) -> Result<Store> {
        let shown = &staged.shown;
        let unread = |why: &dyn std::fmt::Display| anyhow!("{shown} could not be read: {why}");
        let other = |why: &dyn std::fmt::Display| {
            anyhow!("{shown} is not the one the recovery read there: {why}")
        };
        let namespace = Namespace::of(&keys.public_key);
        let store = match self.binding {
            Binding::Local { .. } => Store::Local(LocalStore::at(&staged.at, &namespace)),
            Binding::Remote => Store::open(DestinationKind::S3, &staged.at, &namespace)
                .map_err(|err| unread(&format_args!("{err:#}")))?
                .ok_or_else(|| unread(&"it is at no place"))?,
        };
        // The store's own words for a missing directory are advice for a
        // destination on record, which a recovery has not installed yet.
        let store = store.pinned().await.map_err(|_| {
            unread(
                &"the destination, or the namespace of this backup in it, is not there or \
                     cannot be opened",
            )
        })?;
        if let Binding::Local {
            directory,
            namespace,
        } = self.binding
        {
            let held = (store.held_identity(), store.held_namespace());
            let (Ok(held_directory), Ok(held_namespace)) = held else {
                return Err(unread(&"the directories opened cannot be looked at"));
            };
            if (held_directory, held_namespace) != (Some(directory), Some(namespace)) {
                return Err(other(
                    &"it is another directory, or holds another namespace of this backup, than \
                      the one read",
                ));
            }
        }
        let bytes = match store
            .get_whole(&ObjectKey::Marker, u64::try_from(MARKER_LEN)?)
            .await
        {
            Ok(bytes) => bytes,
            Err(err) if err.is::<OtherLength>() => {
                return Err(other(&format_args!("its marker is not one: {err:#}")));
            }
            Err(err) => return Err(unread(&format_args!("its marker: {err:#}"))),
        };
        match judge_marker(&keys.catalog_key, self.ident, &bytes) {
            MarkerVerdict::Same => Ok(store),
            MarkerVerdict::NotThisBackup(err) => Err(other(&format_args!(
                "its marker is not one of this backup: {err:#}"
            ))),
            MarkerVerdict::Another => Err(other(
                &"its marker is that of another destination of this backup",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    mod paged;
    mod read;
    mod trust;
    use super::*;
    use crate::engine::{
        create::{CreateBackupRequest, created as create},
        restore::{RestoreOptions, restore, select},
        run::{IgnoreRules, RunBackupRequest, run},
        testing::{TempRoot, namespace_dir},
    };
    use crate::utils::hash::BlobDigest;
    use bip39::Language;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn uncertain_mount_details_escape_the_path_each_time() {
        let from = "/disk\nrecovery";
        let source = anyhow::Error::new(NoNamespace {
            destination: PathBuf::from(from),
            namespace: "test-namespace".to_string(),
            unsure: Some("mount status unavailable".to_string()),
        });
        let shown = format!("{:?}", first_open_failed(from, &source));
        assert_eq!(shown.matches(r"/disk\x0Arecovery").count(), 2, "{shown}");
        assert!(!shown.contains(from), "{shown}");
        assert!(shown.contains("mount status unavailable"), "{shown}");
    }

    #[tokio::test]
    async fn an_invalid_reference_is_refused_without_asking_for_a_phrase() -> Result<()> {
        let root = TempRoot::new()?;
        let from = root.path().to_str().context("destination path")?;
        for (reference, diagnosis) in [
            ("backup-ref-00", "characters long"),
            ("backup-recipient-00", "not a backup reference"),
        ] {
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
            assert!(error.to_string().contains(diagnosis), "{error:#}");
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
        let keys = wkey::cached_keys(cfg, "t")?;
        run(RunBackupRequest {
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
            naming_key: keys.naming_key.clone(),
            catalog_key: keys.catalog_key.clone(),
            lock: CatalogLock::try_acquire(cfg, "t")?,
        })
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
            let mnemonic = Mnemonic::parse_in_normalized(Language::English, &self.phrase)?;
            let report = restore(
                selection,
                &mnemonic,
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

    /// Nothing of the backup `t` is in `cfg`: no catalog, no key cache, no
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
        let fx = fixture().await?;
        let from = fx.dest(0)?;
        let cfg = fx.other_host("new-host")?;
        let told = |result: Result<Recovered>| -> Result<String> {
            let Err(err) = result else {
                anyhow::bail!("recovered");
            };
            let told = format!("{err:#}");
            assert!(!told.contains("backup edit"), "{told}");
            nothing_in(&cfg)?;
            Ok(told)
        };
        let other = Mnemonic::generate_in(Language::English, bip39::WordCount::Words12)?;
        let phrase_of_another = format!(
            "No backup of this recovery phrase is at {}. Check the destination and use this \
             backup's founding phrase: rerun recovery and enter the complete phrase, all its \
             words in order.",
            crate::utils::format::escaped_path(from)
        );

        let said = told(fx.recover(&cfg, from, None, &other.to_string()).await)?;
        assert!(said.starts_with(&phrase_of_another), "{said}");
        assert!(
            said.contains("give the backup reference with --reference"),
            "{said}"
        );
        assert!(!said.contains("marker"), "{said}");
        let said = told(fx.recover(&cfg, from, None, "not a phrase").await)?;
        assert!(said.starts_with("Invalid recovery mnemonic."), "{said}");
        assert!(
            said.contains("give the backup reference with --reference"),
            "{said}"
        );

        let away = from.with_file_name("away");
        fs::rename(from, &away)?;
        let said = told(fx.recover(&cfg, from, None, &fx.phrase).await)?;
        assert!(
            said.contains(
                "is not there. Check its path; if it is on a disk, mount the original disk."
            ),
            "{said}"
        );
        assert!(
            !said.contains("No backup of this recovery phrase"),
            "{said}"
        );
        fs::rename(&away, from)?;

        let marker = namespace_dir(from)?.join("destination");
        let kept = fs::read(&marker)?;
        fs::remove_file(&marker)?;
        let said = told(fx.recover(&cfg, from, None, &fx.phrase).await)?;
        assert!(said.contains("but no destination marker"), "{said}");
        // What was looked at is told (the directory, the name of the head
        // listed there, which is not read), and nothing that was not.
        let listed = "though the name of a catalog head is listed in it (generation 1; that file \
                      was not read or checked)";
        assert!(
            said.contains("the directory of the backup of this recovery phrase is there")
                && said.contains(listed),
            "{said}"
        );
        assert!(!said.contains("holds objects"), "{said}");
        let heads = namespace_dir(from)?.join("heads");
        let heads_away = from.with_file_name("heads-away");
        fs::rename(&heads, &heads_away)?;
        fs::create_dir(&heads)?;
        let without_heads = told(fx.recover(&cfg, from, None, &fx.phrase).await);
        // An empty file at the name of a head is a name, never a head.
        fs::write(heads.join("1"), b"")?;
        let empty_head = told(fx.recover(&cfg, from, None, &fx.phrase).await);
        fs::remove_dir_all(&heads)?;
        fs::rename(&heads_away, &heads)?;
        let without_heads = without_heads?;
        assert!(
            without_heads
                .contains("no destination marker is in it, and no catalog head is listed in it"),
            "{without_heads}"
        );
        let empty_head = empty_head?;
        assert!(empty_head.contains(listed), "{empty_head}");
        assert!(
            said.contains("a `backup new` that did not finish"),
            "{said}"
        );
        assert!(
            !said.contains("No backup of this recovery phrase"),
            "{said}"
        );

        // A marker that cannot be read is told with the error of the read.
        if !rustix::process::geteuid().is_root() {
            overwrite(&marker, &kept)?;
            fs::set_permissions(&marker, fs::Permissions::from_mode(0o000))?;
            let said = told(fx.recover(&cfg, from, None, &fx.phrase).await);
            fs::set_permissions(&marker, fs::Permissions::from_mode(0o600))?;
            let said = said?;
            assert!(said.contains("the marker of the destination:"), "{said}");
            assert!(
                !said.contains("No backup of this recovery phrase"),
                "{said}"
            );
            assert!(!said.contains("no destination marker"), "{said}");
        }
        overwrite(&marker, &kept)?;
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
            assert!(wkey::wkey_path(&cfg, "t").is_file());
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
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &fx.phrase)?;
        let report = REFUSED_NAME
            .scope(
                refused,
                restore(
                    selection,
                    &mnemonic,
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
        let check = || crate::engine::verify::verify(&cfg, "t", None, None);
        let report = check().await?;
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_eq!(report.lost_catalogs, Vec::<String>::new());
        assert_eq!(report.unpublished_since_recovery.len(), 2);
        assert!(
            report.unpublished_since_recovery.iter().all(|told| told
                .contains("recovered from generation 1 and has no publication credit there yet")),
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
            let heads = namespace_dir(dest)?.join("heads");
            assert!(heads.join("2").is_file(), "{}", dest.display());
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
        Err(anyhow!("no file below {}", dir.display()))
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
    /// Where the head is one the catalog knows, the credit is told as a
    /// local fact and the catalog there as not checked, also when a piece of
    /// it is gone.
    #[tokio::test]
    async fn a_check_after_a_recovery_tells_the_head_before_the_credit() -> Result<()> {
        let fx = fixture().await?;
        let cfg = fx.other_host("new-host")?;
        fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
        let check = || crate::engine::verify::verify(&cfg, "t", None, None);
        let (source, sibling) = (namespace_dir(fx.dest(0)?)?, namespace_dir(fx.dest(1)?)?);
        let away = fx.tmp.path().join("away");

        let piece = first_file_below(&source.join("catalog-pieces"))?;
        let kept = fs::read(&piece)?;
        fs::remove_file(&piece)?;
        let report = check().await;
        overwrite(&piece, &kept)?;
        let report = report?;
        assert_eq!(report.lost_catalogs, Vec::<String>::new());
        assert_eq!(report.unsettled_catalogs, Vec::<String>::new());
        assert_eq!(report.unpublished_since_recovery.len(), 2);
        assert!(
            report.unpublished_since_recovery.iter().all(|told| {
                told.contains("has no publication credit there yet")
                    && told.contains("was not checked")
            }),
            "{:?}",
            report.unpublished_since_recovery
        );

        let head = source.join("heads").join("1");
        fs::rename(&head, &away)?;
        let report = check().await;
        fs::rename(&away, &head)?;
        let report = report?;
        assert!(refused_head(&report, "ROLLED BACK: it holds no head"));
        assert!(
            matches!(report.unsettled_catalogs.as_slice(), [told] if told.contains("not what this catalog knows")),
            "{:?}",
            report.unsettled_catalogs
        );
        assert_eq!(report.unpublished_since_recovery.len(), 1);
        assert_eq!(report.lost_catalogs, Vec::<String>::new());

        let head = sibling.join("heads").join("1");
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
        let head = namespace_dir(fx.dest(0)?)?.join("heads").join("2");
        let away = fx.tmp.path().join("away");
        fs::rename(&head, &away)?;
        let report = crate::engine::verify::verify(&cfg, "t", None, None).await;
        fs::rename(&away, &head)?;
        let report = report?;
        assert!(refused_head(
            &report,
            "ROLLED BACK: its newest head is generation 1"
        ));
        assert!(
            matches!(report.unsettled_catalogs.as_slice(), [told] if told.contains("not what this catalog knows")),
            "{:?}",
            report.unsettled_catalogs
        );
        let source = fx.dest(0)?.to_string_lossy().into_owned();
        assert!(
            !report
                .unpublished_since_recovery
                .iter()
                .chain(&report.lost_catalogs)
                .any(|told| told.starts_with(&format!("{source}:"))),
            "{:?} {:?}",
            report.unpublished_since_recovery,
            report.lost_catalogs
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
        let namespace = namespace_dir(from)?;
        let keys = crate::engine::catalog_pages::testing::keys(&fx.phrase)?;
        let store = Store::open(
            DestinationKind::Filesystem,
            &from.to_string_lossy(),
            &Namespace::of(&keys.public_key),
        )?
        .context("missing store")?;
        let marker = fs::read(namespace.join("destination"))?;
        let ident = read_marker(&keys.catalog_key, &marker)?;
        let (head, _) = read_head(&store, &keys, ident, Generation::new(1)?).await?;
        let catalog = paged::object_path(&namespace, "catalog-manifests", head.manifest)?;
        let sealed = fs::read(&catalog)?;
        let cfg = fx.other_host("new-host")?;

        let refused = |result: Result<Recovered>, why: &str| -> Result<()> {
            match result {
                Ok(_) => Err(anyhow!("recovered, expected: {why}")),
                Err(err) if format!("{err:#}").contains(why) => nothing_in(&cfg),
                Err(err) => Err(anyhow!("{err:#}, expected: {why}")),
            }
        };

        let mut changed = sealed.clone();
        if let Some(byte) = changed.get_mut(200) {
            *byte ^= 1;
        }
        overwrite(&catalog, &changed)?;
        refused(fx.recover(&cfg, from, None, &fx.phrase).await, "is damaged")?;
        overwrite(&catalog, sealed.get(..sealed.len() - 1).unwrap_or_default())?;
        refused(fx.recover(&cfg, from, None, &fx.phrase).await, "is damaged")?;
        fs::remove_file(&catalog)?;
        refused(fx.recover(&cfg, from, None, &fx.phrase).await, "is gone")?;
        overwrite(&catalog, &sealed)?;

        let other = Mnemonic::generate_in(Language::English, bip39::WordCount::Words12)?;
        refused(
            fx.recover(&cfg, from, None, &other.to_string()).await,
            "No backup of this recovery phrase",
        )?;
        refused(
            fx.recover(&cfg, from, None, "not a phrase").await,
            "Invalid",
        )?;

        let marker = namespace.join("destination");
        let kept = fs::read(&marker)?;
        fs::remove_file(&marker)?;
        refused(
            fx.recover(&cfg, from, None, &fx.phrase).await,
            "no destination marker",
        )?;
        overwrite(&marker, &kept)?;

        // The head of one destination is not taken at the other.
        let head = namespace.join("heads").join("1");
        let ours = fs::read(&head)?;
        overwrite(
            &head,
            &fs::read(namespace_dir(fx.dest(1)?)?.join("heads").join("1"))?,
        )?;
        refused(
            fx.recover(&cfg, from, None, &fx.phrase).await,
            "published at another destination",
        )?;
        overwrite(&head, &ours)?;

        fx.recover(&cfg, from, None, &fx.phrase).await?;
        Ok(())
    }

    #[tokio::test]
    async fn a_sealed_catalog_of_another_format_is_refused() -> Result<()> {
        let fx = fixture().await?;
        let from = fx.dest(0)?;
        let cfg = fx.other_host("new-host")?;
        let snapshot = fx.tmp.path().join("snapshot");
        SqliteCatalog::open_to_read(&fx.cfg.join("t.db"))?.paged_snapshot_into(&snapshot)?;
        rusqlite::Connection::open(&snapshot)?.pragma_update(None, "user_version", 31)?;
        paged::publish_snapshot(&fx, &snapshot, 2, 1).await?;
        let Err(err) = fx.recover(&cfg, from, None, &fx.phrase).await else {
            return Err(anyhow!("recovered a format-31 catalog"));
        };
        assert!(
            format!("{err:#}").contains("Catalog format 31 is not supported"),
            "{err:#}"
        );
        nothing_in(&cfg)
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
            err.to_string()
                .ends_with("Destination marker format 97 is not supported."),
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
        let _key = SqliteCatalog::open_to_read(Path::new(&path))?.public_key()?;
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
                let _key = SqliteCatalog::open_to_read(&path)?.public_key()?;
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
    async fn recovery_checks_live_wraps_before_installing() -> Result<()> {
        let fx = fixture().await?;
        let from = fx.dest(0)?;
        let cfg = fx.other_host("missing-wrap")?;
        let snapshot = fx.tmp.path().join("missing-wrap.db");
        crate::engine::catalog_pages::testing::snapshot(&fx.cfg, &snapshot)?;
        let deleted = rusqlite::Connection::open(&snapshot)?.execute(
            "DELETE FROM KeyWraps WHERE key_id = (SELECT min(key_id) FROM Keys WHERE NOT retired)
             AND recipient_id = (SELECT recipient_id FROM Recipients WHERE slot IS NULL)",
            [],
        )?;
        assert_eq!(deleted, 1);
        paged::publish_snapshot(&fx, &snapshot, 2, 1).await?;
        let before = crate::engine::testing::tree(from)?;
        let err = fx
            .recover(&cfg, from, None, &fx.phrase)
            .await
            .err()
            .context("installed a catalog with a missing live wrap")?;
        assert!(
            err.chain()
                .any(|cause| cause.to_string() == "Catalog check failed"),
            "{err:#}"
        );
        assert_eq!(
            err.root_cause().to_string(),
            "Live key 1 has no wrap for an active recipient"
        );
        assert_eq!(crate::engine::testing::tree(from)?, before);
        nothing_in(&cfg)
    }

    #[tokio::test]
    async fn recovery_leaves_an_unsupported_peer_and_its_wal_alone() -> Result<()> {
        use crate::{
            db::sqlite::CATALOG_FORMAT,
            engine::{catalog_pages::testing as pages, testing::tree},
        };
        use std::os::unix::fs::FileExt as _;
        let fx = fixture().await?;
        let cfg = fx.other_host("recovery-with-peer")?;
        let peer = cfg.join("peer.db");
        let peer_wal = cfg.join("peer.db-wal");
        let original = fx.tmp.path().join("peer-original.db");
        pages::snapshot(&fx.cfg, &original)?;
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

        let snapshot = fx.tmp.path().join("published-image");
        pages::snapshot(&fx.cfg, &snapshot)?;
        let from = fx.dest(0)?;
        let store = crate::storage::local::LocalStore::new(namespace_dir(from)?);
        let keys = pages::keys(&fx.phrase)?;
        let marker = store
            .get_whole(&ObjectKey::Marker, MARKER_LEN as u64)
            .await?;
        let ident = read_marker(&keys.catalog_key, &marker)?;
        let (head, _) = pages::publish(&store, &snapshot, (&keys, ident), (2, 1), None).await?;
        let before = tree(from)?;
        let recovered = fx.recover(&cfg, from, Some(2), &fx.phrase).await?;
        assert_eq!((recovered.generation, recovered.version), (2, 1));
        assert_eq!(tree(from)?, before);
        assert_eq!((fs::read(&peer)?, fs::read(&peer_wal)?), saved);
        assert!(!cfg.join("peer.db-shm").try_exists()?);
        let local = SqliteCatalog::open_to_read(&cfg.join("t.db"))?;
        assert_eq!(local.format()?, CATALOG_FORMAT);
        let source = local
            .destinations()?
            .into_iter()
            .find(|dest| dest.ident == Some(ident))
            .context("rebound source")?;
        assert_eq!(
            local.head_evidence(source.id, 2)?.image_commitment,
            Some(head.image_commitment)
        );
        Ok(())
    }

    #[tokio::test]
    async fn recovery_stops_at_a_peer_whose_wal_can_hold_the_current_format() -> Result<()> {
        use crate::{
            db::sqlite::{CATALOG_FORMAT, UnsupportedFormat, recovery_public_key},
            engine::{catalog_pages::testing as pages, testing::tree},
        };
        use std::os::unix::fs::FileExt as _;

        let fx = fixture_of(1).await?;
        let original = fx.tmp.path().join("peer-original.db");
        pages::snapshot(&fx.cfg, &original)?;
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
            assert_eq!(
                recovery_public_key(&control)?,
                Some(pages::keys(&fx.phrase)?.identity.public_key)
            );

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
    async fn restore_replan_leaves_a_different_format_unused() -> Result<()> {
        use crate::{
            db::sqlite::CATALOG_FORMAT,
            engine::{catalog_pages::testing as pages, scratch::existing_scratch},
            storage::local::LocalStore,
        };
        let fx = fixture().await?;
        let snapshot = fx.tmp.path().join("other-format");
        pages::snapshot(&fx.cfg, &snapshot)?;
        rusqlite::Connection::open(&snapshot)?.pragma_update(
            None,
            "user_version",
            CATALOG_FORMAT + 1,
        )?;
        let store = Store::Local(LocalStore::new(namespace_dir(fx.dest(0)?)?));
        let keys = pages::keys(&fx.phrase)?;
        let marker = store
            .get_whole(&ObjectKey::Marker, MARKER_LEN as u64)
            .await?;
        let ident = read_marker(&keys.catalog_key, &marker)?;
        let (head, _) = pages::publish(&store, &snapshot, (&keys, ident), (2, 1), None).await?;
        let Err(err) = stage_reader_image(
            &store,
            &keys.identity,
            &keys.private_key,
            &crate::engine::ownership::reader_base(&fx.cfg.join("t.db"), None)?,
            1,
            head,
            CATALOG_FORMAT,
        )
        .await
        else {
            anyhow::bail!("The reader used another format");
        };
        assert!(
            format!("{err:#}").contains(&format!("format {}", CATALOG_FORMAT + 1)),
            "{err:#}"
        );
        assert_eq!(existing_scratch(&fx.cfg, |_| {}), Vec::<PathBuf>::new());
        assert_eq!(
            SqliteCatalog::open_to_read(&fx.cfg.join("t.db"))?.format()?,
            CATALOG_FORMAT
        );
        Ok(())
    }

    #[tokio::test]
    async fn publication_refuses_an_eight_kib_catalog() -> Result<()> {
        let fx = fixture().await?;
        let db = fx.cfg.join("t.db");
        {
            let conn = rusqlite::Connection::open(&db)?;
            conn.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA page_size = 8192; VACUUM;")?;
            let size: u32 = conn.pragma_query_value(None, "page_size", |row| row.get(0))?;
            assert_eq!(size, 8192);
        }
        let paged =
            crate::engine::catalog_pages::testing::snapshot(&fx.cfg, &fx.tmp.path().join("paged"));
        assert!(paged.is_err_and(|err| err.to_string().contains("must use 4 KiB pages")));
        let latest = b"the first file, changed";
        fs::write(fx.src.join("a.txt"), latest)?;
        run_in(&fx.cfg).await?;
        let cfg = fx.other_host("new-host")?;
        let recovered = fx.recover(&cfg, fx.dest(0)?, None, &fx.phrase).await?;
        assert_eq!((recovered.generation, recovered.version), (1, 1));
        assert!(!namespace_dir(fx.dest(0)?)?.join("heads/2").exists());
        let out = fx.tmp.path().join("out");
        assert_eq!(fx.restored(&cfg, &out, None).await?.0, b"the first file");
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
        assert_eq!(after.heads, before.heads);
        let held = catalog
            .version_seals(1)?
            .into_iter()
            .find(|seal| seal.target == target)
            .and_then(|seal| seal.held_at);
        assert!(held.is_some(), "its records went");
        drop(catalog);

        run_in(&cfg).await?;
        let report = crate::engine::verify::verify(&cfg, "t", None, None).await?;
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
        assert!(!wkey::wkey_path(&fx.cfg, "alias").exists());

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
        let heads = namespace_dir(from)?.join("heads");
        let latest = heads.join(newer.to_string());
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
        let cfg_link = fx.other_host("link-host")?;
        let recovered = fx.recover(&cfg_link, from, Some(asked), &fx.phrase).await?;
        assert_eq!(recovered.newer, None);
        fs::remove_file(&latest)?;
        overwrite(&latest, &genuine)?;
        let cfg_newer = fx.other_host("newer-host")?;
        let recovered = fx
            .recover(&cfg_newer, from, Some(asked), &fx.phrase)
            .await?;
        assert_eq!(recovered.newer, Some(newer));
        overwrite(&latest, &corrupt)?;
        let out = fx.tmp.path().join("out");
        assert_eq!(fx.restored(&cfg, &out, None).await?.0, first);
        // The destination holds catalogs newer than the recovered one: a run
        // writes nothing there.
        let _ = run_in(&cfg).await;
        assert!(!heads.join((newer + 1).to_string()).exists());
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
        assert!(first.join("t.db").is_file() && wkey::wkey_path(&first, "t").is_file());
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
        let fx = fixture().await?;
        fs::write(fx.src.join("a.txt"), b"new version")?;
        run_in(&fx.cfg).await?;
        let keys = backup_keys(&Mnemonic::parse_in_normalized(
            Language::English,
            &fx.phrase,
        )?)?;
        let from = fx
            .dest(0)?
            .to_str()
            .ok_or_else(|| anyhow!("destination path"))?;
        let mut found = Found::at(
            DestinationKind::Filesystem,
            from,
            Some(1).into(),
            &keys,
            None,
            false,
        )
        .await?;
        assert!(found.advance(&keys).await?);
        assert_eq!(found.head.generation.get(), 2);
        assert!(!found.advance(&keys).await?);
        fs::write(fx.src.join("a.txt"), b"one more version")?;
        run_in(&fx.cfg).await?;
        found.advances = 3;
        assert!(found.advance(&keys).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn a_requested_generation_whose_head_was_retired_is_unavailable() -> Result<()> {
        let fx = fixture().await?;
        fs::write(fx.src.join("a.txt"), b"new version")?;
        run_in(&fx.cfg).await?;
        fs::remove_file(namespace_dir(fx.dest(0)?)?.join("heads/1"))?;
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
        fs::write(fx.src.join("a.txt"), b"new version")?;
        run_in(&fx.cfg).await?;
        let keys = backup_keys(&Mnemonic::parse_in_normalized(
            Language::English,
            &fx.phrase,
        )?)?;
        let namespace = namespace_dir(fx.dest(0)?)?;
        let store = Store::Local(crate::storage::local::LocalStore::new(namespace));
        let marker = store
            .get_whole(&ObjectKey::Marker, u64::try_from(MARKER_LEN)?)
            .await?;
        let ident = read_marker(&keys.catalog_key, &marker)?;
        let (head, _) = read_head(&store, &keys, ident, Generation::new(2)?).await?;
        let image = stage_reader_image(
            &store,
            &keys.identity,
            &keys.private_key,
            &crate::engine::ownership::reader_base(&fx.cfg.join("t.db"), None)?,
            1,
            head,
            crate::db::sqlite::CATALOG_FORMAT,
        )
        .await?;
        assert_eq!(image.catalog.catalog_generation()?, 2);
        assert_eq!(image.catalog.latest_version()?, Some(2));
        assert!(
            image
                .directory
                .path()
                .join("reader-catalog.sqlite")
                .is_file()
        );
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_reader_piece_fetch_removes_its_partial_catalog() -> Result<()> {
        use crate::engine::catalog_pages::recovery::{PiecePause, READER_PIECE_PAUSE};
        let fx = fixture().await?;
        fs::write(fx.src.join("a.txt"), b"new version")?;
        run_in(&fx.cfg).await?;
        let keys = backup_keys(&Mnemonic::parse_in_normalized(
            Language::English,
            &fx.phrase,
        )?)?;
        let namespace = namespace_dir(fx.dest(0)?)?;
        let store = Store::Local(crate::storage::local::LocalStore::new(namespace));
        let marker = store
            .get_whole(&ObjectKey::Marker, u64::try_from(MARKER_LEN)?)
            .await?;
        let ident = read_marker(&keys.catalog_key, &marker)?;
        let (head, _) = read_head(&store, &keys, ident, Generation::new(2)?).await?;
        let pause = std::sync::Arc::new(PiecePause {
            started: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
        });
        let base = crate::engine::ownership::reader_base(&fx.cfg.join("t.db"), None)?;
        let mut stage = Box::pin(READER_PIECE_PAUSE.scope(
            pause.clone(),
            stage_reader_image(
                &store,
                &keys.identity,
                &keys.private_key,
                &base,
                1,
                head,
                crate::db::sqlite::CATALOG_FORMAT,
            ),
        ));
        tokio::select! {
            biased;
            () = pause.started.notified() => {},
            _ = &mut stage => anyhow::bail!("reader staging finished early"),
        }
        drop(stage);
        assert_eq!(
            crate::engine::scratch::existing_scratch(&fx.cfg, |_| {}),
            Vec::<PathBuf>::new()
        );
        Ok(())
    }
}
