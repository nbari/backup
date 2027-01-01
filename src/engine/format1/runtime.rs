use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Result, ensure};

use super::{PublicationReport, PublicationStatus, Publish, stage};
use crate::{
    db::sqlite::{SqliteCatalog, images::Metadata},
    engine::lock::CatalogLock,
};

pub(crate) fn image_directory(db_path: &Path) -> PathBuf {
    db_path.with_extension("images")
}

impl PublicationReport {
    /// Check after reporting all outcomes, including successes. Unavailable
    /// destinations and work with no answer are not publication refusals.
    pub(crate) fn ensure_not_refused(&self) -> Result<()> {
        let mut refused = Vec::new();
        for (id, status) in &self.destinations {
            if let PublicationStatus::Refused(reason) = status {
                refused.push(format!("Destination {id}: {reason}"));
            }
        }
        ensure!(
            refused.is_empty(),
            "Catalog publication refused. {}",
            refused.join("; ")
        );
        Ok(())
    }
}

pub(crate) async fn publish(
    catalog: &SqliteCatalog,
    lock: Arc<CatalogLock>,
    compact: bool,
) -> Result<PublicationReport> {
    Box::pin(publish_beside(catalog, lock, compact, Vec::new())).await
}

/// [`publish`] for a command that already refused the destinations in
/// `turned_away`: they are reported as given and not contacted again.
pub(crate) async fn publish_beside(
    catalog: &SqliteCatalog,
    lock: Arc<CatalogLock>,
    compact: bool,
    turned_away: Vec<(i64, PublicationStatus)>,
) -> Result<PublicationReport> {
    let skipped: Vec<i64> = turned_away.iter().map(|(id, _)| *id).collect();
    Box::pin(crate::engine::write::probe_losses(
        catalog,
        lock.clone(),
        &skipped,
    ))
    .await?;
    Box::pin(execute(catalog, lock, compact, false, turned_away)).await
}

/// A later scan can fail before it records a version. Give the already
/// committed version its pinned attempts back first, without reserving a
/// generation or sending a new catalog for requests that only retry.
pub(crate) async fn resume(
    catalog: &SqliteCatalog,
    lock: Arc<CatalogLock>,
    turned_away: Vec<(i64, PublicationStatus)>,
) -> Result<PublicationReport> {
    for destination in catalog.destinations()? {
        if catalog.has_pending_publication(destination.id)?
            && turned_away.iter().all(|(id, _)| *id != destination.id)
        {
            return Box::pin(execute(catalog, lock, false, true, turned_away)).await;
        }
    }
    Ok(PublicationReport::default())
}

async fn execute(
    catalog: &SqliteCatalog,
    lock: Arc<CatalogLock>,
    compact: bool,
    resume_only: bool,
    turned_away: Vec<(i64, PublicationStatus)>,
) -> Result<PublicationReport> {
    let backup = catalog.backup_id()?;
    let (created_at, profiles) = catalog.image_metadata()?;
    let metadata = Metadata {
        backup_id: backup.as_bytes().try_into()?,
        created_at,
        minimum_release: "0.6.0",
        profiles: &profiles,
    };
    let images = image_directory(catalog.db_path());
    let request = Publish {
        catalog,
        lock,
        images,
        metadata: &metadata,
        now: jiff::Timestamp::now().as_second(),
        compact,
    };
    catalog.ensure_writer_lock(&request.lock)?;
    stage::prepare(&request.images)?;
    Box::pin(request.execute(resume_only, turned_away)).await
}
