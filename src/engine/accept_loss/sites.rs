use super::Session;
use crate::{
    db::sqlite::Destination,
    engine::{
        destination,
        format1::{self, PublicationReport, PublicationStatus},
        verify::{Depth, look_at_pack},
        write::{self, Place},
    },
    storage::{BlobCopy, DestinationKind, Store},
    utils::format::{escaped_text, shell_word},
};
use anyhow::{Context, Result, bail, ensure};
use futures::{StreamExt, stream};
use std::collections::HashSet;
use std::io::Write;

fn removal(name: &str, dest: &Destination) -> String {
    let option = if crate::engine::edit::shown_by_number(dest) {
        format!("--rm-id {}", dest.id)
    } else {
        format!("--rm-to {}", shell_word(&escaped_text(&dest.label())))
    };
    format!(
        "If it is gone for good, remove it with `backup edit {} {option}`, then try again.",
        shell_word(name)
    )
}

pub(super) struct Site {
    id: i64,
    label: String,
    store: Store,
}

impl Site {
    pub(super) fn place(&self) -> Place<'_> {
        Place {
            dest_id: self.id,
            name: &self.label,
            store: &self.store,
        }
    }
}

pub(super) fn validate(name: &str, sites: &[Destination], excluded: &[String]) -> Result<()> {
    let mut seen = HashSet::new();
    for target in excluded {
        let dest = sites
            .iter()
            .find(|d| d.target == *target)
            .context("Unknown --left-out destination. Use the exact name on record.")?;
        ensure!(
            dest.kind == DestinationKind::Detached,
            "{} is still attached. {}",
            dest.display_label(),
            removal(name, dest)
        );
        ensure!(
            seen.insert(target),
            "Name each detached destination just once: {}",
            escaped_text(target)
        );
    }
    let missing: Vec<_> = sites
        .iter()
        .filter(|d| d.kind == DestinationKind::Detached && !seen.contains(&d.target))
        .map(|d| format!("--left-out {}", escaped_text(&d.target)))
        .collect();
    ensure!(
        missing.is_empty(),
        "Detached destinations must be named. Add {}",
        missing.join(" ")
    );
    Ok(())
}

impl Session<'_> {
    pub(super) fn check_detached(&self, name: &str) -> Result<()> {
        if self.excluded.is_empty() {
            return Ok(());
        }
        let mut problems = Vec::new();
        for d in self.catalog.destinations()? {
            if d.kind == DestinationKind::Detached {
                let files = self.plan.detached_files(d.id)?;
                if files > 0 {
                    problems.push(format!("{files} files depend on copies only at detached destinations including {}. {}", escaped_text(&d.target),removal(name,&d)));
                }
            }
        }
        ensure!(problems.is_empty(), "{}", problems.join("\n"));
        Ok(())
    }

    pub(super) async fn settle(&self, name: &str, out: &mut impl Write) -> Result<Vec<Site>> {
        let mut sites = Vec::new();
        let mut failures = Vec::new();
        let configured = self.catalog.destinations()?;
        for d in &configured {
            if d.kind == DestinationKind::Detached {
                continue;
            }
            let label = d.display_label();
            match destination::admit(self.catalog, self.lock.clone(), d).await {
                Ok(dest) => sites.push(Site {
                    id: d.id,
                    label,
                    store: dest.store,
                }),
                Err(err) => failures.push(format!("{label}: {err:#}. {}", removal(name, d))),
            }
        }
        ensure!(
            failures.is_empty(),
            "Cannot check every destination. Check the disks and access, then try again. {}",
            failures.join("; ")
        );
        if sites.is_empty() {
            self.check_detached(name)?;
            bail!("Add a destination before accepting a loss.");
        }
        for site in &sites {
            if let Err(err) =
                write::reconcile_for_retention(&self.recorder, &site.place(), &self.scratch).await
            {
                failures.push(format!("{}: {err:#}", site.label));
            }
        }
        ensure!(
            failures.is_empty(),
            "Unsettled pack writes: {}",
            failures.join("; ")
        );
        let resumed =
            Box::pin(format1::resume(self.catalog, self.lock.clone(), Vec::new())).await?;
        self.check_report(resumed)?;
        for d in configured {
            self.plan.conflicts(d.id, |hash| {
                writeln!(
                    out,
                    "Write conflict: pack {hash} at {}. The object stays in place.",
                    d.display_label()
                )?;
                Ok(())
            })?;
            if let Some((_, intent)) = self.catalog.intended_packs_page(d.id, i64::MIN)?.first() {
                bail!(
                    "{}: pack {} still has an open write. Check it with backup verify --repair.",
                    d.display_label(),
                    intent.hash
                );
            }
            ensure!(
                !self.catalog.has_pending_publication(d.id)?,
                "{}: an earlier publication is still pending",
                d.display_label()
            );
        }
        Ok(sites)
    }

    // No loss is recorded on the first disk while a later disk could still
    // refuse the check. Use the same size and absence evidence as verify.
    pub(super) async fn check_copies(&self, sites: &[Site]) -> Result<()> {
        for site in sites {
            let store = match &site.store {
                Store::Local(disk) => Store::Local(disk.for_loss_search()),
                Store::S3(_) => site.store.clone(),
            };
            let mut first = i64::MIN;
            loop {
                let page = self.catalog.packs_page(site.id, first, 128)?;
                let store = &store;
                let mut checked = stream::iter(&page)
                    .map(|p| async move { (p, look_at_pack(store, p, Depth::Size).await) })
                    .buffer_unordered(crate::engine::run::scan_worker_count());
                while let Some((p, result)) = checked.next().await {
                    match result?.0 {
                        BlobCopy::Blob(_) => (),
                        BlobCopy::Gone | BlobCopy::Damaged => self.plan.failed(site.id, p.hash)?,
                        BlobCopy::Unread(err) => bail!(
                            "{}: cannot read pack {}. Check access and try again: {err:#}",
                            site.label,
                            p.hash
                        ),
                    }
                }
                let Some(next) = page.last().and_then(|p| p.id.checked_add(1)) else {
                    break;
                };
                first = next;
            }
        }
        Ok(())
    }

    fn check_report(&self, report: PublicationReport) -> Result<()> {
        let configured = self.catalog.destinations()?;
        let mut failures = Vec::new();
        for (id, status) in report.destinations {
            let site = configured
                .iter()
                .find(|d| d.id == id)
                .context("Destination changed")?;
            let why = match status {
                PublicationStatus::Acknowledged { .. } => continue,
                PublicationStatus::Away if site.kind == DestinationKind::Detached => continue,
                PublicationStatus::Away => "away".to_owned(),
                PublicationStatus::Pending(reason) | PublicationStatus::Refused(reason) => reason,
            };
            failures.push(format!("{}: {why}", site.display_label()));
        }
        ensure!(
            failures.is_empty(),
            "Catalog publication still owed. {}",
            failures.join("; ")
        );
        Ok(())
    }

    pub(super) async fn publish(&self, ids: &[i64]) -> Result<()> {
        if self.catalog.owed_publication(ids)?.is_empty() {
            return Ok(());
        }
        let report = Box::pin(format1::publish_beside(
            self.catalog,
            self.lock.clone(),
            false,
            Vec::new(),
        ))
        .await?;
        self.check_report(report)?;
        let owed = self.catalog.owed_publication(ids)?;
        ensure!(
            owed.is_empty(),
            "Catalog publication still owed to destinations {owed:?}"
        );
        Ok(())
    }
}
