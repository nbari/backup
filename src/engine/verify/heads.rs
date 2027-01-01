//! The newest head at each destination, against what the catalog knows of it.
//!
//! A check takes no writer lock and admits nothing, so it looks at each
//! destination as admission does without writing. Its marker is judged
//! first: a marker that is missing, of another backup or of another
//! destination tells a destination that is not the one on record, whose
//! newest head is not compared, and fails the check. Then the newest
//! acceptable head of the highest proven term is selected (format 1, section
//! 7) and compared with the floor on record by its exact bytes: no head
//! while one is on record, or one below the floor, is a destination rolled
//! back when the head on record is confirmed gone; another head at the floor,
//! or other bytes in its place, is one replaced; above the floor a head
//! is taken only when this catalog made it there, or knows its publication
//! from another destination, as after a recovery.
//!
//! The head key of the writer file admits a head of its own term by its tag
//! (section 7.3); a head of another term, or any head when there is no
//! writer file, is admitted by its certificate and signature. The floor is
//! read again after the head: a run that raised it meanwhile makes the check
//! look again.
//!
//! A repair admits each destination, which is the same judgment: what it
//! tells is the generation on record once it is done.

use super::{Dest, PUBLISHED_TRIES, VerifyReport};
use crate::{
    db::sqlite::{Destination, PublishedFloor, SqliteCatalog, format1::publications::OwnHead},
    engine::{
        destination::{FENCE_ADVICE, MissingMarker},
        format1::{
            Destination as Admitted, FenceError, GONE_OR_REPLACED, HeadSelection as Selected,
        },
    },
    format1::{head::Authority, object_name::HeadName, text::WriterCredential},
};
use anyhow::{Context, Result, ensure};

async fn stored_version(
    at: &Dest,
    d: &crate::db::sqlite::format1::given_up_heads::Decision,
    present: bool,
) -> Result<&'static str> {
    use crate::storage::{
        Store,
        s3::error::{Op, S3Error},
    };
    let Some(id) = &d.version else { return Ok("") };
    let Store::S3(s3) = &at.store else {
        anyhow::bail!("version changed")
    };
    let key = crate::storage::ObjectKey::Format1Head(d.key.into());
    let stored = async {
        let Some(v) = s3.archive_version(&key).await? else {
            ensure!(!present, "version changed");
            return Ok(" It is no longer there.");
        };
        ensure!(present && v.id == *id, "version changed");
        let bytes = s3
            .check_version_bytes(&v, crate::format1::head::HEAD_LEN)
            .await?
            .context("Missing version bytes")?;
        ensure!(
            blake3::hash(&bytes).as_bytes() == &d.digest,
            "bytes changed"
        );
        anyhow::Ok("")
    }
    .await;
    if let Err(error) = &stored
        && error.downcast_ref::<S3Error>().is_some_and(|e| {
            (e.op == Op::Get || (e.op == Op::List && e.object == "head versions"))
                && e.kind.refuses_keys()
                && !e.clock_refused
                && e.clock_skew.is_none()
        })
    {
        return Ok(" not checked: no permission to read its stored version");
    }
    stored
}

async fn decisions(
    catalog: &SqliteCatalog,
    stores: &[Dest],
    report: &mut VerifyReport,
    writer: Option<&WriterCredential>,
) -> Result<()> {
    use crate::format1::head::{self, Operation};
    use crate::storage::BlobStore;
    for d in catalog.given_up_heads()? {
        let description = d.description();
        let Some(at) = stores.iter().find(|s| s.ident == Some(d.marker)) else {
            // A destination that should be there is reported on its own.
            report.given_up_heads.push(format!(
                "{description} Destination unavailable; evidence not checked."
            ));
            continue;
        };
        let checked = async {
            let site = Box::pin(Admitted::from_store(
                at.store.clone(),
                &catalog.backup_id()?,
                at.name.clone(),
            ))
            .await?;
            ensure!(
                site.marker().destination().as_bytes() == d.marker.as_slice(),
                "marker changed"
            );
            let key = crate::storage::ObjectKey::Format1Head(d.key.into());
            let current = match &at.store {
                crate::storage::Store::S3(s3) => s3.look_with_version(&key).await?,
                crate::storage::Store::Local(_) => at.store.head(&key).await?.map(|m| (m, None)),
            };
            if current.is_none() && d.version.is_none() {
                return Ok(" It is no longer there.");
            }
            if current.is_some() {
                match at.store.get_whole(&key, head::HEAD_LEN as u64).await {
                    Ok(bytes) => {
                        if let Some(w) = writer {
                            let inspected = head::inspect(
                                &bytes,
                                &d.key.to_string(),
                                site.marker(),
                                Authority::Writer(w),
                                Operation::Strict,
                            );
                            let on_line = inspected.certificate.is_ok_and(|cert| {
                                cert.description_digest() == w.certificate().description_digest()
                                    || (cert.term() < w.term()
                                        && d.key.generation < w.certificate().first_generation())
                            });
                            if on_line
                                && inspected
                                    .admission
                                    .and_then(head::Admission::require_clean)
                                    .is_ok()
                            {
                                return Ok(" It authenticates again. Prune checks it normally.");
                            }
                        }
                        ensure!(
                            blake3::hash(&bytes).as_bytes() == &d.digest,
                            "bytes changed"
                        );
                    }
                    Err(e) if d.version.is_none() || e.is::<crate::storage::OtherLength>() => {
                        return Err(e);
                    }
                    Err(_) => {} // Only an exact immutable version can answer instead.
                }
                if let (Some((_, Some(id))), Some(expected)) = (&current, &d.version) {
                    ensure!(id == expected, "version changed");
                }
            }
            Box::pin(stored_version(at, &d, current.is_some())).await
        }
        .await;
        let mut notice = format!("{}: {description}", at.display_name());
        if writer.is_none() {
            notice.push_str(" Writer tag and publication line not checked.");
        }
        match checked.context("Evidence changed or cannot be checked") {
            Ok(note) => report.given_up_heads.push(format!("{notice}{note}")),
            Err(error) => report.troubles.push(format!("{notice} {error:#}")),
        }
    }
    Ok(())
}

#[cfg(test)]
tokio::task_local! {
    /// Called with the destination after each look at its heads and before
    /// its floor is read again: a test changes the floor there.
    pub(super) static LOOKED: std::sync::Arc<dyn Fn(i64) -> Result<()> + Send + Sync>;
}

/// What a command found of the newest head at a destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeadReport {
    pub(crate) id: i64,
    /// The destination, by its label.
    pub name: String,
    pub state: HeadState,
    /// The catalog code of the newest publication acknowledged there.
    pub catalog_code: Option<String>,
    /// The head was admitted by its tag although a signature check failed
    /// (format 1, section 7.3): never suppressed, also in structured output.
    pub signature_warning: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HeadState {
    /// No catalog was published there yet.
    Empty,
    /// The head on record (`ahead`: one of this catalog above it, which a
    /// publication not yet acknowledged there put there): `generation`, of
    /// the catalog whose latest version is `version` when the catalog knows
    /// it.
    Current {
        generation: u64,
        version: Option<u64>,
        ahead: bool,
    },
    /// A repair did not admit it: why is among the troubles.
    NotAdmitted,
    /// Its marker is not the one on record (why, in words): it is not the
    /// destination on record, and its newest head was not compared.
    NotThisDestination(String),
    /// What is there is not what the catalog knows of it: what was found
    /// (`summary`), and what to do about it (`advice`).
    Refused {
        summary: String,
        advice: String,
        reason: &'static str,
    },
    /// It could not be told, and why: a trouble.
    Unknown(String),
}

/// How the heads were authenticated, for the whole check.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum WriterFile {
    /// The writer file of the catalog admitted heads of its term by tag.
    #[default]
    Used,
    /// There is no writer file this user can read: every head was admitted
    /// by its certificate and signature alone.
    Missing,
    /// The writer file could not be loaded (why): heads were admitted by
    /// certificate and signature, and the check fails.
    Unusable(String),
}

/// The newest head at each of `stores` that has an identity, into
/// `report`, for a check (not a `repair`), before its contents: what a check
/// tells of them is of this catalog, which a destination published past
/// makes a stale one. What could not be told is a trouble.
///
/// # Errors
/// Returns an error if the catalog cannot be read.
pub(super) async fn check(
    repair: bool,
    catalog: &SqliteCatalog,
    stores: &[Dest],
    report: &mut VerifyReport,
) -> Result<()> {
    if repair {
        let writer = Box::new(catalog.prune_writer()?);
        return decisions(catalog, stores, report, Some(&writer)).await;
    }
    // Another user checking the backup cannot read the private writer file:
    // that is no fault, the heads are then checked as any reader checks them.
    let path = catalog.format1_key_path();
    let present = match std::fs::File::open(&path) {
        Ok(_) => Ok(true),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            Ok(false)
        }
        Err(err) => Err(anyhow::Error::from(err)),
    };
    let writer = match present.and_then(|present| {
        present
            .then(|| crate::engine::wkey::load_writer(&path))
            .transpose()
    }) {
        Ok(Some(file)) => {
            report.writer_file = WriterFile::Used;
            // On the heap: the credential is kilobytes of keys, held while
            // every destination is looked at.
            Some(Box::new(file.into_current()))
        }
        Ok(None) => {
            report.writer_file = WriterFile::Missing;
            None
        }
        Err(err) => {
            let why = format!("{err:#}");
            report
                .troubles
                .push(format!("the writer file cannot be used: {why}"));
            report.writer_file = WriterFile::Unusable(why);
            None
        }
    };
    report.heads = looked_at(catalog, stores, writer.as_deref()).await?;
    // A replacement file can be ahead of the committed term. It cannot
    // establish that an older head authenticates again.
    let checked = writer
        .as_deref()
        .filter(|w| catalog.check_prune_writer(w).is_ok());
    decisions(catalog, stores, report, checked).await?;
    for head in &report.heads {
        if let HeadState::Unknown(why) = &head.state {
            report.troubles.push(why.clone());
        }
        if let Some(warning) = &head.signature_warning {
            report.troubles.push(warning.clone());
        }
    }
    Ok(())
}

/// The newest head at each of `stores` that has an identity (see [`check`]).
async fn looked_at(
    catalog: &SqliteCatalog,
    stores: &[Dest],
    writer: Option<&WriterCredential>,
) -> Result<Vec<HeadReport>> {
    let backup = catalog.backup_id()?;
    let mut reports = Vec::new();
    for dest in stores {
        let Some(ident) = dest.ident else {
            continue;
        };
        let mut observation = None;
        for _ in 0..PUBLISHED_TRIES {
            let floor = floor_of(catalog, dest.id)?;
            let looked = look(catalog, dest, ident, &backup, floor, writer).await?;
            #[cfg(test)]
            if let Ok(hook) = LOOKED.try_with(std::sync::Arc::clone) {
                hook(dest.id)?;
            }
            if floor_of(catalog, dest.id)? == floor {
                observation = Some(looked);
                break;
            }
        }
        let (state, signature_warning) = observation.unwrap_or_else(|| {
            (
                HeadState::Unknown(format!(
                    "{}: the head on record changed while the heads there were looked at: \
                     check again once no run is publishing",
                    dest.display_name()
                )),
                None,
            )
        });
        let catalog_code = match state {
            HeadState::Current { ahead: false, .. } => catalog.catalog_code(dest.id)?,
            _ => None,
        };
        reports.push(HeadReport {
            id: dest.id,
            name: dest.name.clone(),
            state,
            catalog_code,
            signature_warning,
        });
    }
    Ok(reports)
}

/// What a repair tells of the heads: for each destination it admitted
/// (`stores`), the generation on record once it is done; each of the others
/// in `configured`, but a detached one, was not admitted.
///
/// # Errors
/// Returns an error if the catalog cannot be read.
pub(super) fn admitted(
    catalog: &SqliteCatalog,
    configured: &[Destination],
    stores: &[Dest],
) -> Result<Vec<HeadReport>> {
    let floors = catalog.published_floors()?;
    let mut reports = Vec::new();
    for destination in configured {
        if destination.kind == crate::storage::DestinationKind::Detached {
            continue;
        }
        let (state, catalog_code) = if stores.iter().any(|dest| dest.id == destination.id) {
            let state = match floors.iter().find(|floor| floor.dest_id == destination.id) {
                Some(floor) => HeadState::Current {
                    generation: floor.generation.get(),
                    version: catalog.published_version(floor.generation.get())?,
                    ahead: false,
                },
                None => HeadState::Empty,
            };
            (state, catalog.catalog_code(destination.id)?)
        } else {
            (HeadState::NotAdmitted, None)
        };
        reports.push(HeadReport {
            id: destination.id,
            name: destination.label(),
            state,
            catalog_code,
            signature_warning: None,
        });
    }
    Ok(reports)
}

/// The floor on record of the destination `dest_id`.
fn floor_of(catalog: &SqliteCatalog, dest_id: i64) -> Result<Option<PublishedFloor>> {
    Ok(catalog
        .published_floors()?
        .into_iter()
        .find(|floor| floor.dest_id == dest_id))
}

/// What the newest head at `dest` (identified as `ident`) is to a catalog
/// that knows `floor` of it, with the signature warning of an admitted head.
async fn look(
    catalog: &SqliteCatalog,
    dest: &Dest,
    ident: [u8; 16],
    backup: &crate::format1::sign::BackupId,
    floor: Option<PublishedFloor>,
    writer: Option<&WriterCredential>,
) -> Result<(HeadState, Option<String>)> {
    let shown = dest.display_name();
    let unread = |err: anyhow::Error| {
        (
            HeadState::Unknown(format!(
                "{shown}: the heads there cannot be looked at: {err:#}"
            )),
            None,
        )
    };
    // Kept on the heap while the heads are listed and read: the marker holds
    // the founder's public keys, and the selection of format 1 is a large
    // future of its own.
    let destination = match Box::pin(Admitted::from_store(
        dest.store.clone(),
        backup,
        dest.name.clone(),
    ))
    .await
    {
        Ok(destination) => Box::new(destination),
        Err(err) => return Ok((marker_state(&shown, &err), None)),
    };
    if destination.marker().destination().as_bytes() != ident.as_slice() {
        return Ok((
            HeadState::NotThisDestination(format!(
                "{shown}: its marker names another destination than the one on record"
            )),
            None,
        ));
    }
    // The writer file's head key is trusted for its own term only. With a
    // floor of an earlier term, or none (a catalog recovered and not
    // published there since), a head is judged by certificate and signature,
    // as for any other reader.
    let floor_term = floor
        .and_then(|floor| floor.name)
        .map(|name| name.directory.term);
    let authority = match writer {
        Some(writer) if floor_term == Some(writer.term()) => Authority::Writer(writer),
        _ => Authority::Public,
    };
    let selected =
        match Box::pin(destination.newest(authority, crate::format1::head::Operation::ReadOnly))
            .await
        {
            Ok(selected) => selected,
            Err(err) => return Ok(unread(err)),
        };
    let warning = selected
        .as_ref()
        .and_then(Selected::signature_warning)
        .map(|warning| {
            format!(
                "{shown}: the newest head there was admitted by its tag although a signature \
                 check failed ({warning:?})"
            )
        });
    let found = match &selected {
        Some(head) => match HeadName::parse(head.name()) {
            Ok(name) => {
                let selected = head.selected(destination.marker())?;
                let admitted = selected.admitted();
                let hash = blake3::hash(head.bytes());
                let own =
                    catalog.own_head(dest.id, hash, admitted.binding(), admitted.publication())?;
                Some(Found {
                    generation: name.generation.get(),
                    hash: *hash.as_bytes(),
                    own: own != OwnHead::Unknown,
                })
            }
            Err(err) => return Ok(unread(anyhow::Error::from(err))),
        },
        None => None,
    };
    // Junk in the place of the newest head is passed over by the search: the
    // object of the head on record tells which of the two it is.
    if let Some(floor) = floor
        && found
            .as_ref()
            .is_none_or(|found| found.generation < floor.generation.get())
    {
        match Box::pin(destination.below_floor(floor.name, floor.head)).await {
            Ok(FenceError::Changed) => {
                let on_record = floor.generation.get();
                let state = Refused::Replaced(on_record).state(&shown, on_record);
                return Ok((state, warning));
            }
            Ok(FenceError::Unnamed) => {
                let newest = found.map(|found| found.generation);
                let state = Refused::Unnamed(newest).state(&shown, floor.generation.get());
                return Ok((state, warning));
            }
            Ok(_) => {}
            Err(err) => return Ok(unread(err)),
        }
    }
    Ok((judge(catalog, dest, floor, found)?, warning))
}

/// What a marker that could not be read and matched tells: one that is
/// missing, or not of this backup and destination, is a destination that is
/// not the one on record; anything else could not be told.
fn marker_state(shown: &str, err: &anyhow::Error) -> HeadState {
    if crate::storage::not_mounted(err) {
        return HeadState::Unknown(format!("{shown}: {err:#}"));
    }
    if matches!(err.downcast_ref::<FenceError>(), Some(FenceError::Marker))
        || err.is::<MissingMarker>()
    {
        HeadState::NotThisDestination(format!(
            "{shown}: it holds no marker of this backup ({err:#})"
        ))
    } else {
        HeadState::Unknown(format!(
            "{shown}: the marker there cannot be looked at: {err:#}"
        ))
    }
}

/// The newest head at a destination.
struct Found {
    generation: u64,
    /// The hash of its exact bytes.
    hash: [u8; 32],
    /// It is on record there, or of a publication this catalog was recovered
    /// from or knows from elsewhere: admission takes it above the floor by
    /// the same comparison.
    own: bool,
}

/// What the head `found` there is against the `floor` on record.
fn judge(
    catalog: &SqliteCatalog,
    dest: &Dest,
    floor: Option<PublishedFloor>,
    found: Option<Found>,
) -> Result<HeadState> {
    let on_record = floor.map_or(0, |floor| floor.generation.get());
    let current = |generation: u64, ahead| -> Result<HeadState> {
        Ok(HeadState::Current {
            generation,
            version: catalog.published_version(generation)?,
            ahead,
        })
    };
    let refused = match (floor, found) {
        (None, None) => return Ok(HeadState::Empty),
        (Some(_), None) => Refused::RolledBack(None),
        (_, Some(found)) if found.generation < on_record => {
            Refused::RolledBack(Some(found.generation))
        }
        (Some(floor), Some(found)) if found.generation == on_record => {
            if found.hash == floor.head {
                return current(found.generation, false);
            }
            Refused::Replaced(found.generation)
        }
        (_, Some(found)) => {
            if found.own {
                return current(found.generation, true);
            }
            Refused::Newer(found.generation)
        }
    };
    Ok(refused.state(&dest.display_name(), on_record))
}

/// Why the newest head at a destination is not one this catalog knows: what
/// the fence of admission refuses there.
enum Refused {
    RolledBack(Option<u64>),
    /// Below the floor, and the head on record has no name to look for.
    Unnamed(Option<u64>),
    Replaced(u64),
    Newer(u64),
}

impl Refused {
    /// What a check tells of it at `name`, with the floor `on_record`.
    fn state(self, name: &str, on_record: u64) -> HeadState {
        let (summary, reason) = match self {
            Self::RolledBack(None) => (
                format!("ROLLED BACK: it holds no head, where generation {on_record} is on record"),
                "Destination catalog was rolled back",
            ),
            Self::RolledBack(Some(found)) => (
                format!(
                    "ROLLED BACK: its newest head is generation {found}, below generation \
                     {on_record} on record there"
                ),
                "Destination catalog was rolled back",
            ),
            Self::Unnamed(found) => (
                format!(
                    "UNKNOWN: its newest head is {}, below generation {on_record} on record \
                     there: whether that one is gone or replaced cannot be told, as this \
                     catalog does not have its name",
                    found.map_or_else(|| "none".to_string(), |found| format!("generation {found}"))
                ),
                GONE_OR_REPLACED,
            ),
            Self::Replaced(generation) => (
                format!("REPLACED: head {generation} there is not the one on record"),
                "Destination catalog head was replaced",
            ),
            Self::Newer(generation) => (
                format!(
                    "NEWER: generation {generation}, which this catalog did not publish (on \
                     record: {on_record})"
                ),
                "Destination holds a newer catalog",
            ),
        };
        HeadState::Refused {
            advice: format!("{name}: {summary}. {FENCE_ADVICE}"),
            summary,
            reason,
        }
    }
}
