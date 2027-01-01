//! A history check is good for one phase only. Keep the bucket bindings,
//! not the inventories, between phases.

use super::{Admitted, Outlet, Path, Retention, S3Store, Store};
use crate::storage::s3::{canary::Binding, head_history::Observation};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, params};
use std::collections::BTreeMap;

struct Site {
    marker: [u8; 16],
    setting: Option<Retention>,
    binding: Option<Binding>,
}

pub(in crate::engine::prune) struct Gate(BTreeMap<i64, Site>, crate::storage::retention::Clock);

impl Gate {
    /// Before a clean return or any canary, including on restart. Check
    /// every S3 site, even when admission found no current head.
    pub(in crate::engine::prune) async fn inspect(
        admitted: &Admitted,
        base: &Path,
        clock: &crate::storage::retention::Clock,
    ) -> Result<Self> {
        let mut sites = BTreeMap::new();
        for (dest, label, store, _) in &admitted.entries {
            let Store::S3(s3) = store else { continue };
            let binding = s3
                .versioned_binding(dest.retention)
                .await
                .with_context(|| format!("Cannot classify {label}"))?;
            if binding.is_some() {
                check(s3, base, dest.id).await?;
            }
            sites.insert(
                dest.id,
                Site {
                    marker: dest.ident.context("missing authenticated marker")?,
                    setting: dest.retention,
                    binding,
                },
            );
        }
        Ok(Self(sites, clock.clone()))
    }

    pub(in crate::engine::prune) fn now(&self) -> Result<jiff::Timestamp> {
        Ok(jiff::Timestamp::try_from(self.time())?)
    }

    pub(super) fn time(&self) -> std::time::SystemTime {
        (self.1)()
    }

    pub(in crate::engine::prune) fn binding(&self, id: i64) -> Option<&Binding> {
        self.0.get(&id)?.binding.as_ref()
    }

    pub(in crate::engine::prune) async fn recheck(
        &self,
        at: &Outlet<'_>,
        base: &Path,
    ) -> Result<()> {
        let Store::S3(s3) = at.store else {
            ensure!(!self.0.contains_key(&at.dest_id), "S3 destination changed");
            return Ok(());
        };
        let site = self
            .0
            .get(&at.dest_id)
            .context("unclassified S3 destination")?;
        ensure!(
            site.marker == at.ident && s3.versioned_binding(site.setting).await? == site.binding,
            "head history binding changed at {}",
            at.name
        );
        if site.binding.is_some() {
            check(s3, base, at.dest_id).await?;
        }
        Ok(())
    }
}

async fn check(s3: &S3Store, base: &Path, dest: i64) -> Result<()> {
    let (count, _) = compare(s3, base, Some(dest))
        .await
        .with_context(|| format!("Cannot confirm head history at {}", s3.label()))?;
    if count != 0 {
        tracing::debug!(
            destination = s3.label(),
            count,
            "diagnostic delete markers under heads/"
        );
    }
    Ok(())
}

#[cfg(test)]
pub(super) async fn inventory(s3: &S3Store, base: &Path) -> Result<u64> {
    Ok(compare(s3, base, None).await?.0)
}

pub(in crate::engine::prune) async fn snapshot(s3: &S3Store, base: &Path) -> Result<blake3::Hash> {
    Ok(compare(s3, base, None).await?.1)
}

/// Match both inventories by term-qualified name. History carries names,
/// not authenticated digests; the line fence checks the actual bytes.
async fn compare(s3: &S3Store, base: &Path, dest: Option<i64>) -> Result<(u64, blake3::Hash)> {
    let file = tempfile::NamedTempFile::new_in(base)?;
    let db = Connection::open(file.path())?;
    db.execute_batch(
        "PRAGMA journal_mode = OFF;
         PRAGMA synchronous = OFF;
         PRAGMA cache_size = -2048;
         CREATE TABLE Heads (name TEXT PRIMARY KEY, size INTEGER, modified TEXT, etag TEXT) STRICT;
         CREATE TABLE Diagnostics (name TEXT, id TEXT, PRIMARY KEY(name, id)) WITHOUT ROWID;",
    )?;
    let mut diagnostics = 0;
    let mut digest = blake3::Hasher::new();
    s3.head_history(|entry| {
        match entry {
            Observation::Diagnostic { name, id } => {
                if dest.is_none() {
                    digest.update(&serde_json::to_vec(&("marker", &name, &id))?);
                }
                ensure!(
                    db.prepare_cached("INSERT OR IGNORE INTO Diagnostics VALUES (?, ?)")?
                        .execute([name, id])?
                        == 1,
                    "duplicate diagnostic version ID"
                );
                diagnostics += 1;
            }
            Observation::Version(head) => {
                if dest.is_none() {
                    digest.update(&serde_json::to_vec(&(
                        "version", &head.name, &head.id, head.size, head.modified.to_string(), &head.etag
                    ))?);
                }
                db.prepare_cached("INSERT INTO Heads VALUES (?, ?, ?, ?)")?
                    .execute(params![
                        head.name,
                        i64::try_from(head.size)?,
                        head.modified.to_string(),
                        head.etag
                    ])?;
            }
            Observation::Current(head) => {
                if let Some(id) = dest && head.size == crate::format1::head::HEAD_LEN as u64 {
                    super::super::heads::check_seen(id, &head.name, None)?;
                }
                ensure!(
                    db.prepare_cached(
                        "DELETE FROM Heads WHERE name = ? AND size = ? AND modified = ? AND etag = ?"
                    )?
                    .execute(params![
                        head.name,
                        i64::try_from(head.size)?,
                        head.modified.to_string(),
                        head.etag
                    ])? == 1,
                    "current head {} disagrees with its history",
                    head.name
                );
            }
        }
        Ok(())
    })
    .await?;
    ensure!(
        !db.query_row("SELECT EXISTS(SELECT 1 FROM Heads)", [], |row| row
            .get::<_, bool>(0))?,
        "a head version is missing from the current inventory"
    );
    Ok((diagnostics, digest.finalize()))
}
