//! The newest head at each destination, against what the catalog knows of it.
//!
//! A check takes no writer lock and admits nothing, so it looks at each
//! destination as admission does without writing. Its marker is judged
//! first, by the rule of admission ([`destination::marked_as_on_record`],
//! with the catalog key from the key cache): a marker that is missing or
//! another destination's tells a destination that is not the one on
//! record, whose newest head is not compared, and fails the check; without
//! the key cache the marker, and so the destination, is not checked, which
//! fails the check too (told once, not as a trouble of each destination). Then the newest head is listed and read, and
//! judged by the fence of admission ([`destination::judge`]): no head while
//! one is on record, or one below the floor, is a destination rolled back;
//! another head at the floor is one replaced; above the floor a head is
//! taken only when this catalog made it there, or, once its tag is checked
//! with that key, when it is one of the catalog this one was recovered
//! from. The floor is read again after the head: a run that raised it
//! meanwhile makes the check look again.
//!
//! A repair admits each destination, which is the same judgment: what it
//! tells is the generation on record once it is done.

use super::{Dest, PUBLISHED_TRIES, VerifyReport};
use crate::{
    db::sqlite::{Destination, GENERATION_MAX, SqliteCatalog},
    engine::{
        catalog_pages::head::{Head, stored_len},
        destination::{self, Fenced, Refused, Seen, Tip},
        wkey,
    },
    storage::{BlobStore, Generation, ObjectKey, OtherLength},
    utils::{catalog_code::CatalogCode, tag::CatalogKey},
};
use anyhow::Result;
use std::path::Path;

/// What a command found of the newest head at a destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeadReport {
    pub(crate) id: i64,
    /// The destination, by its label.
    pub name: String,
    pub state: HeadState,
    /// The code of the authenticated head confirmed by the catalog.
    pub catalog_code: Option<CatalogCode>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HeadState {
    /// No catalog was published there yet.
    Empty,
    /// The head on record (`ahead`: one of this catalog above it, which a
    /// publication not yet confirmed there, or the catalog this one was
    /// recovered from, put there): `generation`, of the catalog whose latest
    /// version is `version` when the catalog knows it.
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
    /// Not checked: there is no key cache to check its marker with (`None`),
    /// or the one there failed validation, and why. The same for every
    /// destination, so it is told once.
    NoKeyCache(Option<String>),
    /// The cache could not be read. That does not show it needs replacing.
    UnreadableKeyCache { why: String, private: bool },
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

/// The newest head at each of `stores` that has an identity, into
/// `report`, for a check (not a `repair`) of the backup `local` (its
/// configuration directory and name), before its contents: what a check
/// tells of them is of this catalog, which a destination published past
/// makes a stale one. What could not be told is a trouble.
///
/// # Errors
/// Returns an error if the catalog cannot be read.
pub(super) async fn check(
    repair: bool,
    catalog: &SqliteCatalog,
    stores: &[Dest],
    (config_dir, name): (&Path, &str),
    report: &mut VerifyReport,
) -> Result<()> {
    if repair {
        return Ok(());
    }
    // The catalog key from the key cache, which is never asked for: none
    // when there is none, or why it could not be read.
    let key = wkey::load_keys(config_dir, name, &catalog.public_key()?)
        .map(|keys| keys.map(|keys| keys.catalog_key));
    report.heads = looked_at(catalog, stores, &key).await?;
    let unknown = report.heads.iter().filter_map(|head| match &head.state {
        HeadState::Unknown(why) => Some(why.clone()),
        _ => None,
    });
    report.troubles.extend(unknown);
    Ok(())
}

/// The newest head at each of `stores` that has an identity, judged with
/// `key` (see [`check`]).
async fn looked_at(
    catalog: &SqliteCatalog,
    stores: &[Dest],
    key: &Result<Option<CatalogKey>>,
) -> Result<Vec<HeadReport>> {
    let mut reports = Vec::new();
    for dest in stores {
        let Some(ident) = dest.ident else {
            continue;
        };
        let mut observation = None;
        for _ in 0..PUBLISHED_TRIES {
            let floor = floor_of(catalog, dest.id)?;
            let looked = look(catalog, dest, ident, floor, key).await?;
            #[cfg(test)]
            crate::engine::publish::paged_testing::hit(
                crate::engine::publish::paged_testing::Event::CheckedHead(dest.id),
            )?;
            if floor_of(catalog, dest.id)? == floor {
                observation = Some(looked);
                break;
            }
        }
        let (state, catalog_code) = observation.unwrap_or_else(|| {
            (
                HeadState::Unknown(format!(
                    "{}: the head on record changed while the heads there were looked at: \
                     check again once no run is publishing",
                    dest.display_name()
                )),
                None,
            )
        });
        reports.push(HeadReport {
            id: dest.id,
            name: dest.name.clone(),
            state,
            catalog_code,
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
    let now = catalog.destinations()?;
    let mut reports = Vec::new();
    for destination in configured {
        if destination.kind == crate::storage::DestinationKind::Detached {
            continue;
        }
        let (state, catalog_code) = match (
            stores.iter().find(|dest| dest.id == destination.id),
            now.iter().find(|known| known.id == destination.id),
        ) {
            (Some(dest), Some(known)) => {
                let state = match known.heads.floor {
                    Some((generation, _)) => HeadState::Current {
                        generation,
                        version: catalog.publication_version(generation)?,
                        ahead: false,
                    },
                    None => HeadState::Empty,
                };
                let code =
                    destination::catalog_code_after_writes(catalog, known, dest.admitted_tip)?;
                (state, code)
            }
            _ => (HeadState::NotAdmitted, None),
        };
        reports.push(HeadReport {
            id: destination.id,
            name: destination.label(),
            state,
            catalog_code,
        });
    }
    Ok(reports)
}

/// The floor on record of the destination `dest_id`.
fn floor_of(catalog: &SqliteCatalog, dest_id: i64) -> Result<Option<(u64, [u8; 32])>> {
    Ok(catalog
        .destinations()?
        .into_iter()
        .find(|known| known.id == dest_id)
        .and_then(|known| known.heads.floor))
}

/// What the newest head at `dest` (identified as `ident`) is to a catalog
/// that knows `floor` of it.
async fn look(
    catalog: &SqliteCatalog,
    dest: &Dest,
    ident: [u8; 16],
    floor: Option<(u64, [u8; 32])>,
    key: &Result<Option<CatalogKey>>,
) -> Result<(HeadState, Option<CatalogCode>)> {
    let shown = dest.display_name();
    let unread = |err: anyhow::Error| {
        (
            HeadState::Unknown(format!(
                "{shown}: the heads there cannot be looked at: {err:#}"
            )),
            None,
        )
    };
    let key = match key {
        Ok(Some(key)) => key,
        Ok(None) => return Ok((HeadState::NoKeyCache(None), None)),
        Err(err) => {
            let private = match err.downcast_ref::<wkey::CacheRefusal>() {
                Some(wkey::CacheRefusal::Invalid(why)) => {
                    return Ok((HeadState::NoKeyCache(Some(why.clone())), None));
                }
                Some(wkey::CacheRefusal::Private(_)) => true,
                None => false,
            };
            return Ok((
                HeadState::UnreadableKeyCache {
                    why: format!("{err:#}"),
                    private,
                },
                None,
            ));
        }
    };
    // Held to one namespace, once its marker is the one on record, while the
    // heads are listed and read.
    let store = match destination::marked_as_on_record(&shown, ident, &dest.store, key).await {
        Ok(store) => store,
        Err(err) if err.is::<destination::NotOnRecord>() => {
            return Ok((HeadState::NotThisDestination(format!("{err:#}")), None));
        }
        Err(err) => return Ok(unread(err)),
    };
    let tip = match store.highest().await {
        Ok(tip) => tip,
        Err(err) => return Ok(unread(err)),
    };
    let mut bytes = None;
    let seen = match tip {
        None => None,
        // Below the floor, or past every generation, it is not read: what it
        // holds does not change what it is.
        Some(generation)
            if floor.is_some_and(|(floor, _)| generation.get() < floor)
                || generation.get() > GENERATION_MAX.unsigned_abs() =>
        {
            Some(Seen {
                generation: generation.get(),
                digest: None,
                image_commitment: None,
            })
        }
        Some(generation) => {
            let key = ObjectKey::Head(generation);
            let digest = match store.get_whole(&key, stored_len(&store, &key).await).await {
                Ok(read) => Some(*blake3::hash(bytes.insert(read)).as_bytes()),
                Err(err) if err.is::<OtherLength>() => None,
                Err(err) => return Ok(unread(err.context(format!("head {generation}")))),
            };
            Some(Seen {
                generation: generation.get(),
                digest,
                image_commitment: None,
            })
        }
    };
    let evidence = |generation| catalog.head_evidence(dest.id, generation);
    let tip = seen.zip(bytes).and_then(|(seen, bytes)| {
        let generation = Generation::new(seen.generation).ok()?;
        let head = Head::decode(key, &bytes, generation, ident).ok()?;
        Some(Tip::from_head(&head, seen.digest?))
    });
    let fenced = match (destination::judge(floor, seen, evidence)?, tip.as_ref()) {
        (Fenced::Unauthenticated, Some(tip)) => {
            destination::judge(floor, Some(Seen::from(tip)), evidence)?
        }
        (fenced, _) => fenced,
    };
    let catalog_code = match (fenced, tip) {
        (Fenced::OnRecord | Fenced::Ours | Fenced::Sibling, Some(tip)) => {
            tip.catalog_code(catalog, dest.id)?
        }
        _ => None,
    };
    Ok((state(catalog, &shown, floor, seen, fenced)?, catalog_code))
}

/// What a check tells of what the fence made of the newest head at `name`.
fn state(
    catalog: &SqliteCatalog,
    name: &str,
    floor: Option<(u64, [u8; 32])>,
    seen: Option<Seen>,
    fenced: Fenced,
) -> Result<HeadState> {
    let current = |ahead| -> Result<HeadState> {
        let generation = seen.map_or(0, |seen| seen.generation);
        Ok(HeadState::Current {
            generation,
            version: catalog.publication_version(generation)?,
            ahead,
        })
    };
    let refused = match fenced {
        Fenced::Empty => return Ok(HeadState::Empty),
        Fenced::OnRecord => return current(false),
        Fenced::Ours | Fenced::Sibling => return current(true),
        Fenced::Refused(refused) => refused,
        Fenced::Unauthenticated => Refused::NotAHead {
            generation: seen.map_or(0, |seen| seen.generation),
        },
    };
    let on_record = floor.map_or(0, |(floor, _)| floor);
    let summary = match refused {
        Refused::RolledBack { found: None, .. } => {
            format!("ROLLED BACK: it holds no head, where generation {on_record} is on record")
        }
        Refused::RolledBack {
            found: Some(found), ..
        } => format!(
            "ROLLED BACK: its newest head is generation {found}, below generation {on_record} \
             on record there"
        ),
        Refused::Replaced { generation } => {
            format!("REPLACED: head {generation} there is not the one on record")
        }
        Refused::Newer { generation } => format!(
            "NEWER: generation {generation}, which this catalog did not publish (on record: \
             {on_record})"
        ),
        Refused::NotAHead { generation } => format!(
            "NOT A HEAD: what is in the place of head {generation} is not a head of this \
             destination"
        ),
    };
    Ok(HeadState::Refused {
        summary,
        advice: refused.told(name),
        reason: refused.report_reason(),
    })
}
