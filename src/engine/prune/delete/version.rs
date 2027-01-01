//! Versioned archival work under the prune writer lock. There is no
//! unqualified send here, even after a bucket changes delete mode.
use super::{
    DeleteMode, DeleteWait, Outlet, SqliteCatalog, Store, cursor_of, dispatch_fence, name_page,
};
use crate::{
    db::sqlite::{DeleteIntent, Destination},
    engine::{
        destination::STAGING_IDLE, prune::Context as PruneContext, prune::preflight::history::Gate,
    },
    storage::{
        BlobStore, ObjectKey,
        s3::{S3Store, canary::Binding, head_history::Version},
    },
};
use anyhow::{Context, Result, bail, ensure};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug)]
struct TargetRead;

impl std::fmt::Display for TargetRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cannot verify the target version")
    }
}

#[cfg(test)]
use super::kind_of;

pub(in crate::engine::prune) struct Qualified<'a> {
    db: &'a SqliteCatalog,
    publisher: &'a PruneContext<'a>,
    at: &'a Outlet<'a>,
    dest: Destination,
    store: &'a S3Store,
    binding: &'a Binding,
    gate: &'a Gate,
    troubled: AtomicBool,
    heads: Option<&'a super::super::heads::LockCheck<'a>>,
    packs: Option<&'a crate::db::sqlite::PackRetirements>,
}

pub(in crate::engine::prune) enum Reproof {
    Ready,
    Pinned,
    AbsentOnly,
    Refused(&'static str),
}

impl<'a> Qualified<'a> {
    pub(in crate::engine::prune) fn new(
        db: &'a SqliteCatalog,
        publisher: &'a PruneContext<'a>,
        at: &'a Outlet<'a>,
        history: Option<&'a Gate>,
    ) -> Result<Option<Self>> {
        let Some(gate) = history else { return Ok(None) };
        let Some(binding) = gate.binding(at.dest_id) else {
            return Ok(None);
        };
        let Store::S3(store) = at.store else {
            bail!("not a versioned destination")
        };
        let dest = db
            .destinations()?
            .into_iter()
            .find(|d| d.id == at.dest_id && d.ident == Some(at.ident))
            .context("versioned destination left the catalog")?;
        Ok(Some(Self {
            db,
            publisher,
            at,
            dest,
            store,
            binding,
            gate,
            troubled: AtomicBool::new(false),
            heads: None,
            packs: None,
        }))
    }

    pub(in crate::engine::prune) fn for_packs(
        mut self,
        work: &'a crate::db::sqlite::PackRetirements,
    ) -> Self {
        self.packs = Some(work);
        self
    }
    pub(in crate::engine::prune) fn for_heads(
        mut self,
        proof: &'a super::super::heads::LockCheck<'a>,
    ) -> Self {
        self.heads = Some(proof);
        self
    }

    pub(in crate::engine::prune) async fn protected(&self, key: &ObjectKey) -> Result<bool> {
        if !self.binding.locked() {
            return Ok(false);
        }
        let version = self
            .store
            .archive_version(key)
            .await?
            .context("Listed head disappeared")?;
        let (held, date) = self.store.version_locks(key, &version.id).await?;
        let now = self.publisher.now;
        Ok(held || date.is_some_and(|(_, until)| until > now))
    }

    fn check_refusal(&self, key: &ObjectKey) -> Result<()> {
        if let Some(proof) = self.heads {
            ensure!(
                proof.retained(key)?,
                "Unexpected refusal at {key}; prove this head before further deletes"
            );
        }
        Ok(())
    }

    /// Whether a fence refused here, or a delete or its proof failed. The
    /// journal row tells why. A lock that waits is none of these.
    pub(in crate::engine::prune) fn troubled(&self) -> bool {
        self.troubled.load(Ordering::Relaxed)
    }

    fn trouble(&self) {
        self.troubled.store(true, Ordering::Relaxed);
    }

    async fn fence(&self, key: Option<&ObjectKey>) -> Result<()> {
        let fenced = dispatch_fence(
            self.db,
            &self.dest,
            self.at.store,
            self.publisher.key,
            key.is_some_and(|k| !matches!(k, ObjectKey::Format1Head(_))),
        )
        .await;
        self.publisher.heed(self.dest.id, fenced)?;
        ensure!(
            self.store
                .versioned_binding(self.dest.retention)
                .await?
                .as_ref()
                == Some(self.binding),
            "bucket settings changed during deletion"
        );
        Ok(())
    }

    async fn check(&self, key: &ObjectKey, version: &Version) -> Result<()> {
        if matches!(
            key,
            ObjectKey::CatalogManifest(_) | ObjectKey::CatalogPiece(_)
        ) {
            ensure!(
                self.publisher.now.as_nanosecond() - version.modified.as_nanosecond()
                    > i128::try_from(STAGING_IDLE.as_nanos())?,
                "catalog object too young"
            );
        }
        let result = self
            .store
            .check_version_bytes(version, crate::format1::head::HEAD_LEN)
            .await;
        let head = if matches!(key, ObjectKey::Format1Head(_)) {
            result?
        } else {
            result.context(TargetRead)?
        };
        if let ObjectKey::Format1Head(path) = key {
            let bytes = head.context("missing head bytes")?;
            let site =
                super::super::line::admitted(&self.dest, self.at.store, self.publisher.key).await?;
            let head = super::super::line::judge(
                Some(self.db),
                &bytes,
                path.as_str(),
                site.marker(),
                self.publisher.key,
            )?
            .context("Invalid qualified head")?;
            super::super::heads::check_seen(self.dest.id, path.as_str(), Some(head.digest))?;
            ensure!(
                self.at
                    .store
                    .get_whole(key, u64::try_from(bytes.len())?)
                    .await?
                    == bytes,
                "qualified head differs from the current head"
            );
        }
        Ok(())
    }

    // A failed read concerns only this target. A contradictory history,
    // a failed fence and uncertainty after a send are different failures.
    fn metadata<T>(key: &ObjectKey, answer: Result<T>) -> Result<T> {
        match answer {
            Err(error)
                if !matches!(key, ObjectKey::Format1Head(_))
                    && error.is::<crate::storage::s3::error::S3Error>() =>
            {
                Err(error.context(TargetRead))
            }
            other => other,
        }
    }

    async fn target_version(&self, key: &ObjectKey) -> Result<Option<Version>> {
        Self::metadata(key, self.store.archive_version(key).await)
    }

    async fn bindable(&self, key: &ObjectKey) -> Result<Option<Version>> {
        let version = self.target_version(key).await?;
        if let Some(v) = &version {
            self.check(key, v).await?;
        }
        Ok(version)
    }

    /// Only a name's own proof can defer it without stopping its siblings.
    /// A failed fence or journal write still stops the family.
    pub(in crate::engine::prune) async fn candidate(
        &self,
        key: &ObjectKey,
        barrier: i64,
        unbound: &mut super::Unbound,
    ) -> Result<Candidate> {
        self.candidate_with_head(key, barrier, unbound, &[]).await
    }
    pub(in crate::engine::prune) async fn candidate_with_head(
        &self,
        key: &ObjectKey,
        barrier: i64,
        unbound: &mut super::Unbound,
        heads: &[(ObjectKey, Vec<u8>)],
    ) -> Result<Candidate> {
        self.fence(Some(key)).await?;
        let version = match self.bindable(key).await {
            Ok(Some(version)) => version,
            Ok(None) => {
                if let Some(work) = self.packs {
                    super::survivors(work, self.at.store, std::slice::from_ref(key)).await?;
                }
                self.fence(Some(key)).await?;
                return Ok(Candidate::Absent);
            }
            Err(error) if super::super::line::dispute(&error) => return Err(error),
            Err(error) if error.is::<TargetRead>() => {
                unbound
                    .names
                    .push(super::target_issue(self.at.store, key, &error));
                return Ok(Candidate::Deferred);
            }
            Err(error) => {
                self.trouble();
                unbound.blockers += 1;
                unbound.names.push(format!(
                    "{} deferred: {error:#}",
                    self.at.store.object_name(key)
                ));
                self.check_refusal(key)?;
                return Ok(Candidate::Deferred);
            }
        };
        let row = self.db.record_bound_delete(
            self.dest.id,
            self.at.ident,
            key,
            barrier,
            &version.id,
            heads,
        )?;
        if matches!(key, ObjectKey::Format1Head(_)) {
            super::super::line::reprove_head(
                self.db,
                &self.dest,
                self.at.store,
                self.publisher.key,
                &row,
            )
            .await?;
        }
        #[cfg(test)]
        super::super::fault::check(super::super::fault::Point::Bound(kind_of(key)))?;
        let outcome = self.dispatch(&row, &version).await?;
        if outcome == Candidate::Deferred {
            self.check_refusal(key)?;
        }
        Ok(outcome)
    }

    pub(in crate::engine::prune) async fn resume(
        &self,
        family: &str,
        mut prove: impl FnMut(&DeleteIntent) -> Result<Reproof>,
    ) -> Result<Resumed> {
        let mut cursor = super::start(Some(family));
        let mut result = Resumed::default();
        loop {
            let page = name_page(self.db, self.at.ident, cursor.as_ref(), Some(family))?;
            let Some(last) = page.last() else { break };
            cursor = Some(cursor_of(last));
            for row in page {
                let proof = prove(&row)?;
                match self.resume_one(&row, proof).await {
                    Ok(Candidate::Deferred) => self.check_refusal(&row.key)?,
                    // A dispatched delete can land before we record its
                    // confirmation. Count those bytes when we settle it.
                    Ok(Candidate::Absent) if family == "pack" && !row.started => {
                        let ObjectKey::Pack(_, len) = row.key else {
                            bail!("not a pack")
                        };
                        result.absent += 1;
                        result.absent_bytes += len;
                    }
                    Ok(Candidate::Removed | Candidate::Absent) => result.removed += 1,
                    Err(error) if super::super::line::dispute(&error) => return Err(error),
                    Err(error) if error.is::<TargetRead>() => {
                        let reason = super::target_issue(self.at.store, &row.key, &error);
                        self.db.park_delete(&row, DeleteWait::Proof, &reason)?;
                    }
                    Err(error) => {
                        self.trouble();
                        self.db
                            .park_delete(&row, DeleteWait::Proof, &format!("{error:#}"))?;
                        self.check_refusal(&row.key)?;
                    }
                }
            }
        }
        Ok(result)
    }

    async fn resume_one(&self, row: &DeleteIntent, proof: Reproof) -> Result<Candidate> {
        let DeleteMode::Version(id) = &row.mode else {
            // Only started key-only rows survive reconciliation. Leave
            // their mode-change wait intact even on a failed reproof.
            return Ok(Candidate::Deferred);
        };
        if let Reproof::Refused(reason) = proof {
            self.db.park_delete(row, DeleteWait::Proof, reason)?;
            return Ok(Candidate::Deferred);
        }
        if matches!(proof, Reproof::Pinned) {
            self.db
                .note_delete_page(std::slice::from_ref(row), super::PINNED)?;
            return Ok(Candidate::Deferred);
        }
        // There is no dispatch or settlement while this exact version is
        // still protected. Head cleanup has already opened and pinned it.
        if !row.started
            && !row.confirmed
            && self.binding.locked()
            && matches!(row.wait, Some(DeleteWait::Hold | DeleteWait::Timed(_)))
            && matches!(proof, Reproof::Ready)
            && self
                .target_version(&row.key)
                .await?
                .is_some_and(|v| v.id == *id)
        {
            let (held, date) =
                Self::metadata(&row.key, self.store.version_locks(&row.key, id).await)?;
            if held {
                self.db
                    .park_delete(row, DeleteWait::Hold, "legal hold ON")?;
                return Ok(Candidate::Deferred);
            }
            if let Some((_, until)) = date
                && until > self.publisher.now
            {
                let retry = until.as_second() + i64::from(until.subsec_nanosecond() != 0);
                self.db
                    .park_delete(row, DeleteWait::Timed(retry), "version retained")?;
                return Ok(Candidate::Deferred);
            }
        }
        if matches!(row.key, ObjectKey::Format1Head(_)) {
            super::super::line::reprove_head(
                self.db,
                &self.dest,
                self.at.store,
                self.publisher.key,
                row,
            )
            .await?;
        }
        self.fence(Some(&row.key)).await?;
        let Some(version) = self.target_version(&row.key).await? else {
            if let Some(work) = self.packs {
                super::survivors(work, self.at.store, std::slice::from_ref(&row.key)).await?;
            }
            self.confirm(row).await?;
            return Ok(Candidate::Absent);
        };
        ensure!(
            version.id == *id && !row.confirmed,
            "bound version changed or reappeared"
        );
        ensure!(
            matches!(proof, Reproof::Ready),
            "object missing from family inventory"
        );
        self.check(&row.key, &version).await?;
        self.dispatch(row, &version).await
    }

    async fn eligible(&self, row: &DeleteIntent, version: &Version) -> Result<bool> {
        let (held, retention) = if self.binding.locked() {
            Self::metadata(
                &row.key,
                self.store.version_locks(&row.key, &version.id).await,
            )?
        } else {
            (false, None)
        };
        self.fence(Some(&row.key)).await?;
        ensure!(
            self.target_version(&row.key).await?.as_ref() == Some(version),
            "version changed after lock reads"
        );
        if held {
            self.db
                .park_delete(row, DeleteWait::Hold, "legal hold ON")?;
            return Ok(false);
        }
        if let Some((_, until)) = retention
            && until > self.publisher.now
        {
            let retry = until.as_second() + i64::from(until.subsec_nanosecond() != 0);
            self.db
                .park_delete(row, DeleteWait::Timed(retry), "version retained")?;
            return Ok(false);
        }
        Ok(true)
    }

    async fn dispatch(&self, row: &DeleteIntent, version: &Version) -> Result<Candidate> {
        match self.eligible(row, version).await {
            Ok(true) => {}
            Ok(false) => return Ok(Candidate::Deferred),
            Err(error) if super::super::line::dispute(&error) => return Err(error),
            Err(error) if error.is::<TargetRead>() => {
                let reason = super::target_issue(self.at.store, &row.key, &error);
                self.db.park_delete(row, DeleteWait::Proof, &reason)?;
                return Ok(Candidate::Deferred);
            }
            Err(error) => {
                self.trouble();
                self.db
                    .park_delete(row, DeleteWait::Proof, &format!("{error:#}"))?;
                return Ok(Candidate::Deferred);
            }
        }
        if row.wait.is_some() {
            self.db.unpark_delete(row)?;
        }
        if let Some(work) = self.packs {
            super::survivors(work, self.at.store, std::slice::from_ref(&row.key)).await?;
        }
        self.fence(Some(&row.key)).await?;
        self.db.start_delete_page(std::slice::from_ref(row))?;
        let sent = self.store.delete_version(version).await;
        #[cfg(test)]
        super::super::fault::check(super::super::fault::Point::Sent(kind_of(&row.key)))?;
        if let Err(error) = sent {
            if row.started
                && let Some(locks) = self.heads
                && (error.is::<crate::storage::s3::head_history::VersionDeleteRefused>()
                    || super::denied_request(&error))
            {
                Box::pin(locks.recheck(&self.dest, &row.key)).await?;
                let reason = format!(
                    "{}{} ({error:#}). Check version delete permissions and retry prune.",
                    super::REFUSED_HEAD,
                    self.at.store.object_name(&row.key)
                );
                self.db.park_delete(row, DeleteWait::Proof, &reason)?;
                return Ok(Candidate::Deferred);
            }
            self.trouble();
            self.db
                .park_delete(row, DeleteWait::Uncertain, &format!("{error:#}"))?;
            return Ok(Candidate::Deferred);
        }
        let absence = async {
            self.fence(Some(&row.key)).await?;
            ensure!(
                self.store.archive_version(&row.key).await?.is_none(),
                "version or replacement remains"
            );
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = absence {
            if super::super::line::dispute(&error) {
                return Err(error);
            }
            self.trouble();
            self.db
                .park_delete(row, DeleteWait::Uncertain, &format!("{error:#}"))?;
            return Ok(Candidate::Deferred);
        }
        self.confirm(row).await?;
        Ok(Candidate::Removed)
    }

    async fn confirm(&self, row: &DeleteIntent) -> Result<()> {
        let page = std::slice::from_ref(row);
        self.db.mark_delete_page(page, &[None])?;
        #[cfg(test)]
        super::super::fault::check(super::super::fault::Point::Confirmed(kind_of(&row.key)))?;
        self.fence(Some(&row.key)).await?;
        if matches!(row.key, ObjectKey::Format1Head(_)) {
            super::super::line::reprove_head(
                self.db,
                &self.dest,
                self.at.store,
                self.publisher.key,
                row,
            )
            .await?;
        }
        self.db.settle_delete_page(self.dest.id, page, &[true])
    }

    /// Never send. A key-only batch can be partially dispatched; a failed
    /// check leaves that receipt parked without withholding its siblings.
    pub(in crate::engine::prune) async fn abandon(
        &self,
        attempt: i64,
        proof: Reproof,
    ) -> Result<()> {
        let rows = self.db.delete_attempt_rows(self.at.ident, attempt)?;
        let mut parked = rows.iter().filter(|row| row.wait.is_some()).peekable();
        ensure!(parked.peek().is_some(), "no parked delete at that attempt");
        self.fence(None).await?;
        let mut failure = None;
        for row in parked {
            if let Err(error) = self.abandon_one(row, &proof).await {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn abandon_one(&self, row: &DeleteIntent, proof: &Reproof) -> Result<()> {
        if !row.started {
            return self.db.cancel_delete(row);
        }
        if row.mode == DeleteMode::KeyOnly {
            self.store.check_key_only_history(&row.key).await?;
        } else {
            self.gate
                .recheck(self.at, self.publisher.scratch.directory())
                .await?;
            match self.store.archive_version(&row.key).await? {
                None => {
                    ensure!(
                        !matches!(proof, Reproof::Refused(_)),
                        "version absent; run prune without --abandon-delete to prove the family and settle it"
                    );
                    return self.confirm(row).await;
                }
                Some(v) => ensure!(
                    row.mode.version() == Some(&v.id),
                    "replacement at a dispatched name"
                ),
            }
        }
        self.fence(None).await?;
        self.db.cancel_delete(row)
    }
}

#[derive(PartialEq, Eq)]
pub(in crate::engine::prune) enum Candidate {
    Removed,
    Absent,
    Deferred,
}

#[derive(Default)]
pub(in crate::engine::prune) struct Resumed {
    pub removed: u64,
    pub absent: u64,
    pub absent_bytes: u64,
}
