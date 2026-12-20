//! Versioned archival work under the prune writer lock. There is no
//! unqualified send here, even when resuming a legacy receipt.
use super::{DeleteMode, DeleteWait, Outlet, SqliteCatalog, Store, cursor_of, fence, name_page};
use crate::{
    db::sqlite::{DeleteIntent, Destination},
    engine::{
        catalog_pages::head::{HEAD_MAX, Head},
        destination::STAGING_IDLE,
        prune::preflight::history::Gate,
        publish::Publisher,
    },
    storage::{
        BlobStore, ObjectKey,
        s3::{S3Store, canary::Binding, head_history::Version},
    },
};
use anyhow::{Context, Result, bail, ensure};

#[cfg(test)]
use super::kind_of;

// Private until the CLI and the verified live gate are enabled together.
const _: () = {
    let _ = Qualified::abandon;
};

pub(in crate::engine::prune) struct Qualified<'a> {
    db: &'a SqliteCatalog,
    publisher: &'a Publisher<'a>,
    at: &'a Outlet<'a>,
    dest: Destination,
    store: &'a S3Store,
    binding: &'a Binding,
    gate: &'a Gate,
}

pub(in crate::engine::prune) enum Reproof {
    Ready,
    AbsentOnly,
    Refused(&'static str),
}

impl<'a> Qualified<'a> {
    pub(in crate::engine::prune) fn new(
        db: &'a SqliteCatalog,
        publisher: &'a Publisher<'a>,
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
        }))
    }

    async fn fence(&self) -> Result<()> {
        fence(self.db, &self.dest, self.at.store, self.publisher.key).await?;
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
                self.gate.now()?.as_nanosecond() - version.modified.as_nanosecond()
                    > i128::try_from(STAGING_IDLE.as_nanos())?,
                "catalog object too young"
            );
        }
        let head = self.store.check_version_bytes(version, HEAD_MAX).await?;
        if let ObjectKey::Head(generation) = key {
            let bytes = head.context("missing head bytes")?;
            Head::decode(self.publisher.key, &bytes, *generation, self.at.ident)?;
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

    async fn bindable(&self, key: &ObjectKey) -> Result<Version> {
        let version = self.store.archive_version(key).await?.context(match key {
            ObjectKey::Pack(..) => {
                "retiring pack absent with no version history; its copy stays on record as retiring"
            }
            _ => "object absent before binding",
        })?;
        self.check(key, &version).await?;
        Ok(version)
    }

    /// Only a name's own proof can defer it without stopping its siblings.
    /// A failed fence or journal write still stops the family.
    pub(in crate::engine::prune) async fn candidate(
        &self,
        key: &ObjectKey,
        barrier: i64,
        unbound: &mut super::Unbound,
    ) -> Result<bool> {
        self.fence().await?;
        let version = match self.bindable(key).await {
            Ok(version) => version,
            Err(error) => {
                unbound.push(format!(
                    "{} deferred for manual review: {error:#}",
                    self.at.store.object_name(key)
                ));
                return Ok(false);
            }
        };
        let row = self.db.record_version_delete(
            self.dest.id,
            self.at.ident,
            key,
            barrier,
            &version.id,
        )?;
        #[cfg(test)]
        super::super::fault::check(super::super::fault::Point::Bound(kind_of(key)))?;
        self.dispatch(&row, &version).await
    }

    pub(in crate::engine::prune) async fn resume(
        &self,
        family: &str,
        mut prove: impl FnMut(&DeleteIntent) -> Result<Reproof>,
    ) -> Result<u64> {
        let mut cursor = super::start(Some(family));
        let mut removed = 0;
        loop {
            let page = name_page(self.db, self.at.ident, cursor.as_ref(), Some(family))?;
            let Some(last) = page.last() else { break };
            cursor = Some(cursor_of(last));
            for row in page {
                let proof = prove(&row)?;
                match self.resume_one(&row, proof).await {
                    Ok(settled) => removed += u64::from(settled),
                    Err(error) => {
                        self.db
                            .park_delete(&row, DeleteWait::Proof, &format!("{error:#}"))?;
                    }
                }
            }
        }
        Ok(removed)
    }

    async fn resume_one(&self, row: &DeleteIntent, proof: Reproof) -> Result<bool> {
        let DeleteMode::Version(id) = &row.mode else {
            // Only started key-only rows survive reconciliation. Leave
            // their mode-change wait intact even on a failed reproof.
            return Ok(false);
        };
        if let Reproof::Refused(reason) = proof {
            self.db.park_delete(row, DeleteWait::Proof, reason)?;
            return Ok(false);
        }
        self.fence().await?;
        let Some(version) = self.store.archive_version(&row.key).await? else {
            self.confirm(row).await?;
            return Ok(true);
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
            self.store.version_locks(&row.key, &version.id).await?
        } else {
            (false, None)
        };
        self.fence().await?;
        ensure!(
            self.store.archive_version(&row.key).await?.as_ref() == Some(version),
            "version changed after lock reads"
        );
        if held {
            self.db
                .park_delete(row, DeleteWait::Hold, "legal hold ON")?;
            return Ok(false);
        }
        if let Some((_, until)) = retention
            && until > self.gate.now()?
        {
            let retry = until.as_second() + i64::from(until.subsec_nanosecond() != 0);
            self.db
                .park_delete(row, DeleteWait::Timed(retry), "version retained")?;
            return Ok(false);
        }
        Ok(true)
    }

    async fn dispatch(&self, row: &DeleteIntent, version: &Version) -> Result<bool> {
        match self.eligible(row, version).await {
            Ok(true) => {}
            Ok(false) => return Ok(false),
            Err(error) => {
                self.db
                    .park_delete(row, DeleteWait::Proof, &format!("{error:#}"))?;
                return Ok(false);
            }
        }
        if row.wait.is_some() {
            self.db.unpark_delete(row)?;
        }
        self.db.start_delete_page(std::slice::from_ref(row))?;
        let sent = self.store.delete_version(version).await;
        #[cfg(test)]
        super::super::fault::check(super::super::fault::Point::Sent(kind_of(&row.key)))?;
        if let Err(error) = sent {
            self.db
                .park_delete(row, DeleteWait::Uncertain, &format!("{error:#}"))?;
            return Ok(false);
        }
        let absence = async {
            self.fence().await?;
            ensure!(
                self.store.archive_version(&row.key).await?.is_none(),
                "version or replacement remains"
            );
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = absence {
            self.db
                .park_delete(row, DeleteWait::Uncertain, &format!("{error:#}"))?;
            return Ok(false);
        }
        self.confirm(row).await?;
        Ok(true)
    }

    async fn confirm(&self, row: &DeleteIntent) -> Result<()> {
        let page = std::slice::from_ref(row);
        self.db.mark_delete_page(page, &[None])?;
        #[cfg(test)]
        super::super::fault::check(super::super::fault::Point::Confirmed(kind_of(&row.key)))?;
        self.fence().await?;
        self.db.settle_delete_page(self.dest.id, page, &[true])
    }

    /// Never send. A legacy batch can be partially dispatched; a failed
    /// check leaves that receipt parked without withholding its siblings.
    pub(in crate::engine::prune) async fn abandon(
        &self,
        attempt: i64,
        proof: Reproof,
    ) -> Result<()> {
        let rows = self.db.delete_attempt_rows(self.at.ident, attempt)?;
        let mut parked = rows.iter().filter(|row| row.wait.is_some()).peekable();
        ensure!(parked.peek().is_some(), "no parked delete at that attempt");
        self.fence().await?;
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
                        "family proof withheld"
                    );
                    return self.confirm(row).await;
                }
                Some(v) => ensure!(
                    row.mode.version() == Some(&v.id),
                    "replacement at a dispatched name"
                ),
            }
        }
        self.fence().await?;
        self.db.cancel_delete(row)
    }
}
