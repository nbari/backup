//! The published catalog at each destination: the head its floor names, the
//! manifest of that head and the pieces `CatalogObjects` records for its
//! generation (format 1, section 6.3), and what a check tells of the
//! destinations where the latest version cannot be recovered from there
//! alone.

use super::{
    CatalogCheck, Depth, Dest, HeadReport, HeadState, PUBLISHED_TRIES, Sample, VerifyReport, packs,
};
use crate::{
    db::sqlite::{PublishedFloor, SqliteCatalog},
    format1::head::HEAD_LEN,
    storage::{BlobCopy, BlobStore, ObjectKey, check_object},
    utils::hash::BlobDigest,
};
use anyhow::Result;
use std::collections::HashMap;

/// A destination where part of the published catalog is gone or damaged.
pub(super) struct Lost {
    pub dest_id: i64,
    /// The generation of the publication its floor names.
    pub generation: u64,
    /// The head itself is gone or damaged: no publication there can take
    /// its place until that is settled (the destination looks rolled back).
    pub head: bool,
    /// What is lost, in words.
    pub what: String,
}

/// What [`check_published`] found.
#[derive(Default)]
pub(super) struct Published {
    pub checks: HashMap<i64, CatalogCheck>,
    pub lost: Vec<Lost>,
    /// What could not be looked at or told.
    pub troubles: Sample,
    /// Destinations whose floor publication has no manifest on record, and
    /// how a check tells it: the catalog there cannot be checked. A repair
    /// publishes there anew instead, sealing everything again.
    pub unrecorded: Vec<(i64, String)>,
}

/// Check the head, manifest and pieces of the publication each of `stores`
/// has as its floor.
///
/// # Errors
/// Returns an error if the catalog cannot be read.
pub(super) async fn check_published<'a>(
    catalog: &SqliteCatalog,
    floors: &[PublishedFloor],
    stores: impl Iterator<Item = &'a Dest>,
    checks: packs::Checks<'_>,
) -> Result<Published> {
    let mut found = Published::default();
    for dest in stores {
        if let Some(floor) = floors.iter().find(|floor| floor.dest_id == dest.id) {
            check_floor(catalog, dest, floor, checks, &mut found).await?;
        }
    }
    Ok(found)
}

async fn check_floor(
    catalog: &SqliteCatalog,
    dest: &Dest,
    floor: &PublishedFloor,
    checks: packs::Checks<'_>,
    found: &mut Published,
) -> Result<()> {
    let generation = floor.generation.get();
    let mut check = FloorCheck {
        dest,
        depth: checks.depth,
        generation,
        lost: None,
        head_lost: false,
        detail: checks.details.then(|| {
            let detail = found.checks.entry(dest.id).or_default();
            detail.checked = Some(0);
            detail.credited_generation = Some(generation);
            detail
        }),
        troubles: &mut found.troubles,
    };
    let (Some(name), Some(manifest)) = (floor.name, floor.manifest) else {
        if let Some(detail) = &mut check.detail {
            detail.reason = Some("The publication on record there cannot be named");
        }
        found.unrecorded.push((
            dest.id,
            format!(
                "{}: the catalog published there as generation {generation} has no record of \
                 its head or manifest; it was not checked (check inconclusive)",
                dest.display_name()
            ),
        ));
        return Ok(());
    };
    // A head is one small read: it is told by its exact bytes.
    let head = BlobDigest {
        len: HEAD_LEN as u64,
        hash: floor.head,
    };
    if check
        .object_at(
            "head",
            &ObjectKey::Format1Head(name.into()),
            head,
            Depth::Bytes,
        )
        .await
    {
        check.head_lost = true;
    }
    check
        .object("manifest", &ObjectKey::CatalogManifest(manifest), manifest)
        .await;
    let mut pieces = Vec::new();
    let listed = catalog.prune_objects(dest.id, name, manifest, |key| {
        if let ObjectKey::CatalogPiece(digest) = key {
            pieces.push(digest);
        }
        Ok(())
    });
    match listed {
        Ok(()) => {
            for piece in pieces {
                let key = ObjectKey::CatalogPiece(piece);
                check.object(&key, &key, piece).await;
            }
        }
        Err(err) => {
            if let Some(detail) = &mut check.detail {
                detail.reason = Some("The pieces on record could not be read");
            }
            check.troubles.push(format!(
                "{}: cannot read the pieces on record for generation {generation}: {err:#}",
                dest.display_name()
            ));
        }
    }
    if let Some(what) = check.lost {
        found.lost.push(Lost {
            dest_id: dest.id,
            generation,
            head: check.head_lost,
            what,
        });
    }
    Ok(())
}

struct FloorCheck<'a> {
    dest: &'a Dest,
    depth: Depth,
    generation: u64,
    lost: Option<String>,
    head_lost: bool,
    detail: Option<&'a mut CatalogCheck>,
    troubles: &'a mut Sample,
}

impl FloorCheck<'_> {
    async fn object(
        &mut self,
        what: impl std::fmt::Display + Send,
        key: &ObjectKey,
        digest: BlobDigest,
    ) -> bool {
        self.object_at(what, key, digest, self.depth).await
    }

    /// Whether the object `key` is gone or damaged, looked at as far as
    /// `depth` says. What could not be looked at is a trouble, never a loss.
    async fn object_at(
        &mut self,
        what: impl std::fmt::Display + Send,
        key: &ObjectKey,
        digest: BlobDigest,
        depth: Depth,
    ) -> bool {
        let found = look_at(&self.dest.store, key, digest, depth).await;
        if let Some(detail) = &mut self.detail {
            if !matches!(found, BlobCopy::Unread(_)) {
                *detail.checked.get_or_insert(0) += 1;
            }
            let issues = match found {
                BlobCopy::Blob(()) => None,
                BlobCopy::Gone => Some(&mut detail.issues.missing),
                BlobCopy::Damaged => Some(&mut detail.issues.damaged),
                BlobCopy::Unread(_) => Some(&mut detail.issues.unreadable),
            };
            if let Some(issues) = issues {
                issues.push(self.dest.store.report_path(key));
            }
        }
        let status = match found {
            BlobCopy::Blob(()) => return false,
            BlobCopy::Gone => "gone",
            BlobCopy::Damaged => "damaged",
            BlobCopy::Unread(err) => {
                self.troubles.push(format!(
                    "{}: cannot look at the published {what} of generation {}: {err:#}",
                    self.dest.display_name(),
                    self.generation
                ));
                return false;
            }
        };
        self.lost.get_or_insert_with(|| {
            format!(
                "{}: {what} of generation {} is {status}",
                self.dest.display_name(),
                self.generation
            )
        });
        true
    }
}

/// What the object `key` at `store` is, against `digest`, as far as `depth`
/// says: by its size, or by its bytes.
pub(super) async fn look_at<S: BlobStore>(
    store: &S,
    key: &ObjectKey,
    digest: BlobDigest,
    depth: Depth,
) -> BlobCopy<()> {
    // A size that differs is read before it is believed.
    match depth {
        Depth::Bytes | Depth::Part(_) => read_object(store, key, digest).await,
        Depth::Size => match store.head(key).await {
            Ok(None) => BlobCopy::Gone,
            Ok(Some(meta)) if meta.size != digest.len => read_object(store, key, digest).await,
            Ok(Some(_)) => BlobCopy::Blob(()),
            Err(err) => BlobCopy::Unread(err),
        },
    }
}

async fn read_object<S: BlobStore>(store: &S, key: &ObjectKey, digest: BlobDigest) -> BlobCopy<()> {
    check_object(store, key, digest)
        .await
        .unwrap_or_else(BlobCopy::Unread)
}

/// What a check found lacking of the published catalogs, in words.
struct Gaps {
    by_destination: Vec<(i64, &'static str)>,
    /// The catalogs and heads that are lost, and the destinations where no
    /// catalog published there seals the latest version.
    lacking: Vec<String>,
    /// The destinations behind only because this catalog, recovered, has
    /// not published there since.
    since_recovery: Vec<String>,
    /// The destinations behind on record whose newest head could not be
    /// looked at or was not checked.
    unreached: Vec<String>,
    /// The destinations behind on record whose newest head or marker is not
    /// what this catalog knows of them.
    unsettled: Vec<String>,
    /// The destinations awaiting the publication of a retention.
    pending: Vec<String>,
}

/// How a destination behind on record is told, by what its newest head is.
enum Behind {
    Lacking(String),
    SinceRecovery(String),
    Unreached(String),
    Unsettled(String),
}

/// How the destination `dest`, behind on record (no catalog on record there
/// seals the latest version) and with nothing found lost there, is told,
/// by what a check found of its newest head in `heads`. That head decides
/// first: one that is not what this catalog knows of the destination (or a
/// marker that is not the one on record) is unsettled, one that could not
/// be looked at is unreached, and no head at all is told as such. Only
/// where the newest head is one of this catalog is the destination told as
/// not published since a recovery, and then only as far as the catalog
/// knows: its floor is a head the recovery adopted, or it has none and the
/// recovery adopted a head elsewhere.
fn behind_at(catalog: &SqliteCatalog, dest: &Dest, heads: &[HeadReport]) -> Result<Behind> {
    let state = heads
        .iter()
        .find(|head| head.id == dest.id)
        .map(|head| &head.state);
    let name = dest.display_name();
    let lacking = || {
        Behind::Lacking(format!(
            "{name}: no catalog published there has the latest version, with the keys as they \
             are now"
        ))
    };
    Ok(match state {
        Some(HeadState::Current {
            generation, ahead, ..
        }) => {
            // The catalog recovered from can name an older floor there than
            // the head that its own publication left.
            if *ahead && catalog.adopted_a_head()? && catalog.catalog_code(dest.id)?.is_none() {
                Behind::SinceRecovery(format!(
                    "{name}: this catalog was recovered and has no acknowledged publication \
                     there since; the newest head there, generation {generation}, is one of its \
                     own line"
                ))
            } else if let Some(recovered) = catalog.unpublished_since_recovery(dest.id)? {
                Behind::SinceRecovery(format!(
                    "{name}: this catalog was recovered from generation {recovered} and has \
                     published nothing there since; the newest head there, generation \
                     {generation}, is the one on record"
                ))
            } else {
                lacking()
            }
        }
        Some(HeadState::Empty) => Behind::Lacking(format!(
            "{name}: it holds no catalog head, and none is on record there, so no catalog there \
             has the latest version"
        )),
        Some(HeadState::Refused { .. } | HeadState::NotThisDestination(_)) => {
            Behind::Unsettled(format!(
                "{name}: no catalog on record there has the latest version, and what is there \
                 is not what this catalog knows of it"
            ))
        }
        Some(HeadState::Unknown(_) | HeadState::NotAdmitted) => Behind::Unreached(format!(
            "{name}: no catalog on record there has the latest version, and what is \
             published there could not be looked at"
        )),
        None => lacking(),
    })
}

/// What a check found lacking of the published catalogs at `stores`: the
/// catalogs and heads that are `lost`, and the destinations where no catalog
/// published there seals the latest version. Each is told by what its newest
/// head in `heads` is ([`behind_at`]).
fn unpublished(
    catalog: &SqliteCatalog,
    stores: &[Dest],
    lost: Vec<Lost>,
    heads: &[HeadReport],
) -> Result<Gaps> {
    let ids: Vec<i64> = stores.iter().map(|dest| dest.id).collect();
    let mut gaps = Gaps {
        by_destination: Vec::new(),
        lacking: Vec::new(),
        since_recovery: Vec::new(),
        unreached: Vec::new(),
        unsettled: Vec::new(),
        pending: Vec::new(),
    };
    for (id, retention, behind) in catalog.publication_gaps(&ids)? {
        let Some(dest) = stores.iter().find(|dest| dest.id == id) else {
            continue;
        };
        let alone = !lost.iter().any(|lost| lost.dest_id == id);
        if retention {
            // A pending retention raises the seal on purpose, so a seal gap
            // there may be only that, or also a copy no published catalog
            // maps: recovery from there is not confirmed.
            gaps.by_destination.push((id, "retention_pending"));
            gaps.pending.push(if behind && alone {
                format!(
                    "{}: retention publication is pending; recovering the latest version from \
                     there alone is not confirmed until it is published",
                    dest.display_name()
                )
            } else {
                format!("{}: retention publication is pending", dest.display_name())
            });
        } else if behind && alone {
            match behind_at(catalog, dest, heads)? {
                Behind::Lacking(told) => {
                    gaps.by_destination.push((id, "unsealed"));
                    gaps.lacking.push(told);
                }
                Behind::SinceRecovery(told) => {
                    gaps.by_destination.push((id, "unpublished_since_recovery"));
                    gaps.since_recovery.push(told);
                }
                Behind::Unreached(told) => {
                    gaps.by_destination.push((id, "unreached"));
                    gaps.unreached.push(told);
                }
                Behind::Unsettled(told) => {
                    gaps.by_destination.push((id, "unsettled"));
                    gaps.unsettled.push(told);
                }
            }
        }
    }
    for lost in lost {
        gaps.by_destination.push((lost.dest_id, "lost"));
        gaps.lacking.push(lost.what);
    }
    gaps.lacking.sort();
    gaps.since_recovery.sort();
    gaps.unreached.sort();
    gaps.unsettled.sort();
    gaps.pending.sort();
    Ok(gaps)
}

#[cfg(test)]
tokio::task_local! {
    /// Called once the published catalogs were looked at and before the
    /// floors are read again: a test changes a floor there.
    pub(super) static CHECKED: std::sync::Arc<dyn Fn() -> Result<()> + Send + Sync>;
}

/// What a check tells at its end, into `report`: the published catalogs of
/// the destinations `stores` that are lost, and the ones where the latest
/// version cannot be recovered from there alone.
///
/// A check takes no lock, so a run can publish while it looks: what it finds
/// counts only when the floors it looked at are still the ones on record
/// once it has applied the seal rule. It looks again if they changed, and
/// reports an inconclusive check if they keep changing.
///
/// # Errors
/// Returns an error if the catalog cannot be read.
pub(super) async fn published_last(
    catalog: &SqliteCatalog,
    stores: &[Dest],
    checks: packs::Checks<'_>,
    report: &mut VerifyReport,
) -> Result<bool> {
    let heads = report.heads.clone();
    for _ in 0..PUBLISHED_TRIES {
        let floors = catalog.published_floors()?;
        let found = check_published(catalog, &floors, stores.iter(), checks).await?;
        let gaps = unpublished(catalog, stores, found.lost, &heads)?;
        #[cfg(test)]
        if let Ok(hook) = CHECKED.try_with(std::sync::Arc::clone) {
            hook()?;
        }
        if catalog.published_floors()? == floors {
            report.troubles.merge(found.troubles);
            // A recovered catalog does not know the term salt of an older
            // floor. Where a newer head of its line is there, that is told as
            // not published since the recovery, not as a second trouble.
            let passed = |id: i64| {
                floors
                    .iter()
                    .any(|floor| floor.dest_id == id && floor.name.is_none())
                    && heads.iter().any(|head| {
                        head.id == id
                            && matches!(head.state, HeadState::Current { ahead: true, .. })
                    })
            };
            report.troubles.extend(
                found
                    .unrecorded
                    .into_iter()
                    .filter(|(id, _)| !passed(*id))
                    .map(|(_, told)| told),
            );
            report.catalog_checks(found.checks);
            for (id, gap) in gaps.by_destination {
                if let Some(site) = report.site(id) {
                    site.catalog.gap = Some(gap);
                }
            }
            report.lost_catalogs = gaps.lacking;
            report.unpublished_since_recovery = gaps.since_recovery;
            report.unreached_catalogs = gaps.unreached;
            report.unsettled_catalogs = gaps.unsettled;
            report.retention_pending = gaps.pending;
            return Ok(true);
        }
    }
    report
        .check_reasons
        .push("Catalog publications changed during the check");
    report.troubles.push(
        "catalog publications changed while they were looked at: check again once no run is \
         publishing"
            .to_string(),
    );
    Ok(false)
}
