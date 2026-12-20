//! A lost create can be recovered by finding the journaled bytes. A lost
//! challenge cannot: repeat it, and keep the window for the earlier send.

use super::{
    Attempt,
    journal::{Phase, Send},
};
use crate::{engine::destination::STAGING_IDLE, storage::s3::canary::Answer};
use anyhow::{Context, Result, bail, ensure};
use std::time::{SystemTime, UNIX_EPOCH};

impl Attempt<'_> {
    fn sending(&mut self, request: Send) -> Result<Option<i64>> {
        let date = if self.sample.short_lock() && !matches!(request, Send::Complete(_)) {
            let now = (self.clock)().duration_since(UNIX_EPOCH)?;
            let seconds = now
                .as_secs()
                .checked_add(60 + u64::from(now.subsec_nanos() != 0))
                .context("canary date overflow")?;
            let until = i64::try_from(seconds)?;
            jiff::Timestamp::from_second(until)?;
            if !self.row.dates.contains(&until) {
                self.row.dates.push(until);
            }
            Some(until)
        } else {
            None
        };
        self.save(Phase::Sending(request))?;
        Ok(date)
    }

    fn uncertain(&mut self, request: &Send) -> Result<SystemTime> {
        let until = (self.clock)()
            .checked_add(STAGING_IDLE)
            .context("late create date overflow")?;
        let until = self.row.late.map_or(until, |old| old.max(until));
        self.row.late = Some(until);
        self.save(match request {
            Send::Create => Phase::Reconcile,
            Send::Challenge => Phase::Created,
            Send::Initiate | Send::Complete(_) => Phase::Challenged,
        })?;
        Ok(until)
    }

    async fn created(&self) -> Result<String> {
        let id = self
            .sample
            .inventory()
            .await?
            .context("created canary is absent")?;
        ensure!(
            self.row.created.as_ref() == Some(&id),
            "created canary version changed"
        );
        Ok(id)
    }

    async fn bind(&self) -> Result<Phase> {
        if self.row.late.is_some() {
            self.sample.cleanup(None).await?;
        }
        Ok(Phase::Bound {
            id: self.created().await?,
            wait: None,
            dispatched: false,
        })
    }

    pub(super) async fn create(&mut self) -> Result<Option<SystemTime>> {
        if let Phase::Sending(request) = self.row.phase.clone() {
            self.uncertain(&request)?;
        }
        loop {
            let now = (self.clock)();
            let late = self.row.late.filter(|until| *until > now);
            let next = match self.row.phase.clone() {
                Phase::Intended => {
                    ensure!(
                        self.sample.inventory().await?.is_none(),
                        "canary name in use"
                    );
                    let date = self.sending(Send::Create)?;
                    match self.sample.put(date).await? {
                        Answer::Accepted(id) => {
                            self.row.created = Some(id);
                            Phase::Created
                        }
                        Answer::Uncertain => return self.uncertain(&Send::Create).map(Some),
                        Answer::Failed(e) => {
                            self.save(Phase::Intended)?;
                            return Err(e);
                        }
                        Answer::Refused => Phase::Rejected,
                    }
                }
                Phase::Reconcile => {
                    self.sample.cleanup(None).await?;
                    if let Some(id) = self.sample.inventory().await? {
                        // The exact bytes account for the only unanswered PUT.
                        // Neither challenge has started yet.
                        self.row.late = None;
                        self.row.created = Some(id);
                        Phase::Created
                    } else if late.is_some() {
                        return Ok(late);
                    } else {
                        // No evidence of creation. Do the entire proof.
                        Phase::Intended
                    }
                }
                Phase::Created => {
                    self.created().await?;
                    let date = self.sending(Send::Challenge)?;
                    match self.sample.put(date).await? {
                        Answer::Refused => Phase::Challenged,
                        Answer::Uncertain => return self.uncertain(&Send::Challenge).map(Some),
                        Answer::Failed(e) => {
                            self.save(Phase::Created)?;
                            return Err(e);
                        }
                        Answer::Accepted(_) => Phase::Rejected,
                    }
                }
                Phase::Challenged => {
                    self.created().await?;
                    self.sample.cleanup(None).await?;
                    let date = self.sending(Send::Initiate)?;
                    match self.sample.initiate(date).await? {
                        Answer::Accepted(upload) => Phase::Started(upload),
                        Answer::Uncertain => return self.uncertain(&Send::Initiate).map(Some),
                        Answer::Failed(e) => {
                            self.save(Phase::Challenged)?;
                            return Err(e);
                        }
                        Answer::Refused => Phase::Rejected,
                    }
                }
                Phase::Started(upload) => {
                    self.created().await?;
                    let parts = match self.sample.parts(&upload).await {
                        Ok(parts) => parts,
                        Err(error) => {
                            self.save(Phase::Challenged)?;
                            return Err(error);
                        }
                    };
                    let request = Send::Complete(upload.clone());
                    self.sending(request.clone())?;
                    match self.sample.complete(&upload, parts).await {
                        Answer::Refused => Phase::Proved(upload),
                        Answer::Uncertain => return self.uncertain(&request).map(Some),
                        Answer::Failed(e) => {
                            self.save(Phase::Challenged)?;
                            return Err(e);
                        }
                        Answer::Accepted(()) => Phase::Rejected,
                    }
                }
                Phase::Proved(upload) => {
                    self.sample.cleanup(Some(&upload)).await?;
                    Phase::Ready
                }
                Phase::Ready if late.is_some() => return Ok(late),
                Phase::Ready => self.bind().await?,
                Phase::Rejected => bail!("canary create condition not proved; inspect manually"),
                Phase::Sending(_) => bail!("unreconciled canary request"),
                Phase::Bound { .. } | Phase::Receipt { .. } => return Ok(None),
            };
            self.save(next)?;
        }
    }
}
