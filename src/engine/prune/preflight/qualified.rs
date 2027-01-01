//! The versioned leg of preflight, under the caller's writer lock.

use super::{Admitted, Destination, Store, history::Gate, private_staging};
use crate::storage::{retention::Clock, s3::canary::Sample};
use anyhow::{Context, Result, bail, ensure};
use journal::{Journal, Phase, Record};
use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

mod create;
mod journal;
#[cfg(test)]
pub(super) mod tests;

#[cfg(test)]
tokio::task_local! {
    static STOP: Box<dyn Fn(&Phase) -> Result<()> + Send + Sync>;
}

struct Site<'a> {
    admitted: &'a Admitted,
    dest: &'a Destination,
    store: &'a Store,
}

struct Attempt<'a> {
    site: Site<'a>,
    journal: Journal<'a>,
    row: Record,
    sample: Sample,
    clock: &'a Clock,
    initial_save: Option<bool>,
    /// Made in this pass: nothing was sent to its name yet.
    made: bool,
}

impl Attempt<'_> {
    fn save(&mut self, phase: Phase) -> Result<()> {
        self.row.phase = phase;
        self.journal.save(&self.row, false)
    }

    async fn fence(&self) -> Result<()> {
        let site = &self.site;
        super::super::line::preflight(
            &site.admitted.catalog,
            site.dest,
            site.store,
            &site.admitted.key,
        )
        .await?;
        let checked = self
            .sample
            .store
            .versioned_sample(site.dest.retention, &self.row.bytes)
            .await?;
        ensure!(
            checked.is_some_and(|s| s.binding == self.row.binding),
            "canary binding changed"
        );
        Ok(())
    }

    async fn begin(&self) -> Result<()> {
        self.fence().await?;
        if matches!(
            self.row.phase,
            Phase::Intended
                | Phase::Reconcile
                | Phase::Created
                | Phase::Challenged
                | Phase::Started(_)
                | Phase::Sending(_)
        ) {
            self.sample.probe_completion().await?;
        }
        // A refused temporary probe has not touched the canary name.
        if let Some(new) = self.initial_save {
            self.journal.save(&self.row, new)?;
        }
        Ok(())
    }

    async fn advance(&mut self) -> Result<Outcome> {
        if let Some(until) = self.create().await? {
            return Ok(Outcome::Wait(until));
        }
        let Phase::Bound { id, dispatched, .. } = self.row.phase.clone() else {
            ensure!(self.row.valid((self.clock)()), "canary receipt expired");
            return Ok(Outcome::Proved);
        };
        if let Some(current) = self.sample.inventory().await? {
            ensure!(current == id, "bound canary version changed");
            self.sample.check_locks(&id, &self.row.dates).await?;
            self.fence().await?;
            ensure!(
                self.sample.inventory().await?.as_ref() == Some(&id),
                "canary changed after lock reads"
            );
            if let Some(&latest) = self.row.dates.iter().max() {
                let until = UNIX_EPOCH
                    .checked_add(Duration::from_secs(u64::try_from(latest)?))
                    .context("invalid canary wait")?;
                if (self.clock)() < until {
                    self.save(Phase::Bound {
                        id,
                        wait: Some(until),
                        dispatched,
                    })?;
                    return Ok(Outcome::Wait(until));
                }
            }
            self.save(Phase::Bound {
                id: id.clone(),
                wait: None,
                dispatched: true,
            })?;
            self.sample.delete(&id).await?;
        } else {
            ensure!(dispatched, "bound canary disappeared before dispatch");
            // The journal can reach disk before the request leaves. Absence
            // alone does not show that this signer can delete a version.
            self.fence().await?;
            self.row.bytes = crate::format1::random::canary()?.as_bytes().try_into()?;
            self.sample.set_bytes(&self.row.bytes);
            self.row.name = self.sample.name();
            self.row.created = None;
            self.row.dates.clear();
            self.row.late = None;
            self.row.phase = Phase::Intended;
            self.initial_save = Some(false);
            self.made = true;
            self.begin().await?;
            return Box::pin(self.advance()).await;
        }
        self.fence().await?;
        ensure!(
            self.sample.inventory().await?.is_none(),
            "canary remains after dispatch"
        );
        self.fence().await?;
        self.save(Phase::Receipt {
            id,
            at: (self.clock)(),
        })?;
        Ok(Outcome::Proved)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(in crate::engine::prune) enum Outcome {
    Wait(SystemTime),
    Proved,
}

type Report = Vec<(i64, Result<Outcome>)>;

fn cohort(markers: &mut [[u8; 16]]) -> Result<[u8; 32]> {
    markers.sort_unstable();
    ensure!(
        markers.windows(2).all(|pair| pair.first() != pair.last()),
        "duplicate prune marker"
    );
    Ok(*blake3::hash(markers.as_flattened()).as_bytes())
}

/// Check the saved proofs after the last network fence, not against
/// the time at which the command started or the policy was evaluated.
pub(in crate::engine::prune) fn recheck_receipts(
    staging: &Path,
    outlets: &[super::Outlet<'_>],
    gate: &Gate,
) -> Result<()> {
    let dir = private_staging(staging)?;
    let cohort = cohort(&mut outlets.iter().map(|at| at.ident).collect::<Vec<_>>())?;
    for at in outlets {
        if let Some(binding) = gate.binding(at.dest_id) {
            let journal = Journal {
                path: staging.join(hex::encode(at.ident)),
                dir: &dir,
            };
            ensure!(
                journal.read()?.is_some_and(|row| {
                    row.cohort == cohort && &row.binding == binding && row.valid(gate.time())
                }),
                "Missing, changed or expired canary receipt at {}",
                at.name
            );
        }
    }
    Ok(())
}

pub(in crate::engine::prune) fn only_receipts(staging: &Path) -> Result<bool> {
    only_receipts_or_waits(staging, &[])
}

pub(in crate::engine::prune) fn only_receipts_or_waits(
    staging: &Path,
    waiting: &[[u8; 16]],
) -> Result<bool> {
    if !staging.try_exists()? {
        return Ok(true);
    }
    let dir = private_staging(staging)?;
    for entry in std::fs::read_dir(staging)? {
        let path = entry?.path();
        let Ok(Some(row)) = (Journal { path, dir: &dir }).read() else {
            return Ok(false);
        };
        if !matches!(row.phase, Phase::Receipt { .. }) && !waiting.contains(&row.marker) {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(in crate::engine::prune) fn canary_name(staging: &Path, marker: [u8; 16]) -> Result<String> {
    let dir = private_staging(staging)?;
    let journal = Journal {
        path: staging.join(hex::encode(marker)),
        dir: &dir,
    };
    Ok(journal.read()?.context("missing waiting canary")?.name)
}

impl<'a> Site<'a> {
    async fn prepare(
        self,
        journal: Journal<'a>,
        cohort: [u8; 32],
        clock: &'a Clock,
    ) -> Result<Option<Attempt<'a>>> {
        let Store::S3(s3) = self.store else {
            return Ok(None);
        };
        let marker = self.dest.ident.context("missing marker")?;
        let setting = self.dest.retention;
        let bytes = crate::format1::random::canary()?.as_bytes().try_into()?;
        let checked = s3
            .versioned_sample(setting, &bytes)
            .await
            .with_context(|| match journal.read() {
                Ok(Some(record)) => record.report(),
                _ => "Cannot check the versioned canary binding".to_owned(),
            })?;
        let Some(mut sample) = checked else {
            if super::read_journal(&journal.path, true).is_err()
                && let Some(old) = journal.read()?
            {
                bail!("Incompatible mode: {}", old.manual(&journal.path));
            }
            return Ok(None);
        };
        journal.refuse_key_only(&sample)?;
        let existing = journal.read()?;
        let new = existing.is_none();
        let (row, initial_save, made) = match existing {
            Some(mut old)
                if !matches!(old.phase, Phase::Receipt { .. })
                    || (old.valid(clock())
                        && old.cohort == cohort
                        && old.binding == sample.binding) =>
            {
                ensure!(
                    old.binding == sample.binding,
                    "Incompatible binding: {}",
                    old.manual(&journal.path)
                );
                sample.set_bytes(&old.bytes);
                ensure!(
                    sample.name() == old.name,
                    "Incompatible canary: {}",
                    old.manual(&journal.path)
                );
                // Only a completed proof depends on the other destinations.
                let changed = old.cohort != cohort;
                old.cohort = cohort;
                (old, changed.then_some(false), false)
            }
            _ => {
                let row = Record {
                    marker,
                    cohort,
                    binding: sample.binding.clone(),
                    bytes,
                    name: sample.name(),
                    created: None,
                    dates: Vec::new(),
                    late: None,
                    phase: Phase::Intended,
                };
                (row, Some(new), true)
            }
        };
        Ok(Some(Attempt {
            site: self,
            journal,
            row,
            sample,
            clock,
            initial_save,
            made,
        }))
    }
}

/// Visit every versioned destination once, even after a wait or refusal.
/// This is only the versioned proof; disk and key-only proofs are separate.
/// Keep the original bindings for cleanup. The gate is not a receipt:
/// every outcome must be proved before proceeding.
pub(in crate::engine::prune) async fn prove(
    admitted: &Admitted,
    staging: &Path,
    scratch: &Path,
    clock: &Clock,
) -> Result<(Gate, Report)> {
    // No canary, including a resumed one, until every history is clear.
    let gate = Gate::inspect(admitted, scratch, clock).await?;
    let dir = private_staging(staging)?;
    journal::remove_temporaries(&dir)?;
    let mut markers = admitted
        .entries
        .iter()
        .map(|(dest, ..)| dest.ident.context("missing prune marker"))
        .collect::<Result<Vec<_>>>()?;
    let cohort = cohort(&mut markers)?;
    journal::check_abandoned(staging, &dir, &markers)?;
    let mut report = Vec::new();
    let mut receipts = Vec::new();
    for (dest, label, store, _) in &admitted.entries {
        let marker = dest.ident.context("missing marker")?;
        let path = staging.join(hex::encode(marker));
        let journal = Journal { path, dir: &dir };
        let result = async {
            let site = Site {
                admitted,
                dest,
                store,
            };
            let prepared = site.prepare(journal, cohort, clock).await?;
            ensure!(
                prepared.as_ref().map(|a| &a.row.binding) == gate.binding(dest.id),
                "bucket binding changed before the canary at {label}"
            );
            let Some(mut attempt) = prepared else {
                return Ok(None);
            };
            attempt.begin().await.map_err(|err| {
                if attempt.made {
                    err
                } else {
                    err.context(attempt.row.report())
                }
            })?;
            let result = attempt
                .advance()
                .await
                .with_context(|| attempt.row.report())?;
            if result == Outcome::Proved {
                receipts.push((report.len(), attempt));
            }
            Ok(Some(result))
        }
        .await;
        if let Some(result) = result.transpose() {
            match result {
                Err(error) if super::super::line::dispute(&error) => return Err(error),
                other => report.push((dest.id, other)),
            }
        }
    }
    for (index, attempt) in &receipts {
        if let Err(error) = attempt.fence().await {
            report.get_mut(*index).context("missing receipt")?.1 = Err(error);
        }
    }
    let now = clock();
    for (_, attempt) in receipts {
        ensure!(
            attempt.row.valid(now),
            "canary receipt expired during preflight at {}",
            attempt.sample.store.label()
        );
    }
    Ok((gate, report))
}
