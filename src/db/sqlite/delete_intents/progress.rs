//! A wait parks work without hiding it from retention, recovery or edit.
use super::{DeleteIntent, SqliteCatalog, key};
use anyhow::{Result, bail, ensure};
use rusqlite::{Connection, Row, params};

#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) enum DeleteMode {
    Disk,
    KeyOnly,
    Version(String),
}

impl DeleteMode {
    pub(super) const fn name(&self) -> &'static str {
        match self {
            Self::Disk => "disk",
            Self::KeyOnly => "s3-key-only",
            Self::Version(_) => "s3-version",
        }
    }

    pub(crate) fn version(&self) -> Option<&str> {
        match self {
            Self::Disk | Self::KeyOnly => None,
            Self::Version(id) => Some(id),
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum DeleteWait {
    Timed(i64),
    Hold,
    Proof,
    ModeChanged,
    Uncertain,
}

pub(super) fn decode(row: &Row<'_>) -> Result<DeleteIntent> {
    let mode = match row.get_ref("delete_mode")?.as_str()? {
        "disk" => DeleteMode::Disk,
        "s3-key-only" => DeleteMode::KeyOnly,
        "s3-version" => DeleteMode::Version(row.get("version_id")?),
        _ => bail!("unknown delete mode"),
    };
    let wait = match row.get::<_, Option<String>>("wait_kind")?.as_deref() {
        None => None,
        Some("timed") => Some(DeleteWait::Timed(row.get("retry_at")?)),
        Some("hold") => Some(DeleteWait::Hold),
        Some("proof") => Some(DeleteWait::Proof),
        Some("mode-changed") => Some(DeleteWait::ModeChanged),
        Some("uncertain") => Some(DeleteWait::Uncertain),
        Some(_) => bail!("unknown delete wait"),
    };
    Ok(DeleteIntent {
        id: row.get("intent_id")?,
        ident: row.get("ident")?,
        receipt: row.get("receipt")?,
        name: row.get("name")?,
        key: key(
            row.get_ref("name")?.as_str()?,
            row.get_ref("kind")?.as_str()?,
            row.get("hash")?,
            row.get("object_len")?,
            row.get("generation")?,
        )?,
        attempt: row.get("attempt")?,
        barrier: row.get("barrier_gen")?,
        reason: row.get("reason")?,
        confirmed: row.get("confirmed")?,
        started: row.get("dispatch_started")?,
        mode,
        wait,
    })
}

pub(super) fn wait_in(
    db: &Connection,
    row: &DeleteIntent,
    wait: Option<DeleteWait>,
    reason: Option<&str>,
) -> Result<()> {
    let (kind, retry) = match wait {
        Some(DeleteWait::Timed(at)) => (Some("timed"), Some(at)),
        Some(DeleteWait::Hold) => (Some("hold"), None),
        Some(DeleteWait::Proof) => (Some("proof"), None),
        Some(DeleteWait::ModeChanged) => (Some("mode-changed"), None),
        Some(DeleteWait::Uncertain) => (Some("uncertain"), None),
        None => (None, None),
    };
    ensure!(
        db.execute(
            "UPDATE DeleteIntents SET wait_kind = ?1, retry_at = ?2, reason = ?3
         WHERE intent_id = ?4 AND receipt = ?5 AND ident = ?6 AND attempt = ?7
         AND delete_mode = ?8 AND version_id IS ?9 AND active AND state = 'pending'",
            params![
                kind,
                retry,
                reason,
                row.id,
                row.receipt,
                row.ident,
                row.attempt,
                row.mode.name(),
                row.mode.version()
            ],
        )? == 1,
        "stale delete receipt"
    );
    Ok(())
}

impl SqliteCatalog {
    /// Before any family proof, give up unsent names and preserve only
    /// possible sends. The dispatch bit was committed before the request.
    pub(crate) fn reconcile_key_only_deletes(&self, ident: [u8; 16]) -> Result<()> {
        self.pool.get()?.execute(
            "UPDATE DeleteIntents SET active = dispatch_started, retry_at = NULL,
             wait_kind = CASE WHEN dispatch_started THEN 'mode-changed' END,
             reason = CASE WHEN dispatch_started
                 THEN 'delete mode changed; inspect before --abandon-delete'
                 ELSE 'delete mode changed before dispatch' END
             WHERE ident = ?1 AND active = 1 AND state = 'pending'
             AND delete_mode = 's3-key-only'
             AND (NOT dispatch_started OR wait_kind IS NOT 'mode-changed')",
            [ident],
        )?;
        Ok(())
    }

    pub(super) fn pending_delete(
        &self,
        ident: [u8; 16],
        kind: &str,
        name: &str,
    ) -> Result<Option<DeleteIntent>> {
        let db = self.pool.get()?;
        let mut stmt = db.prepare_cached(
            "SELECT * FROM DeleteIntents WHERE ident = ?1
            AND kind = ?2 AND name = ?3 AND active = 1 AND state = 'pending'",
        )?;
        stmt.query_and_then(params![ident, kind, name], decode)?
            .next()
            .transpose()
    }

    pub(crate) fn delete_attempt_rows(
        &self,
        ident: [u8; 16],
        attempt: i64,
    ) -> Result<Vec<DeleteIntent>> {
        let db = self.pool.get()?;
        let mut stmt = db.prepare_cached(
            "SELECT * FROM DeleteIntents WHERE ident = ?1
            AND attempt = ?2 AND active = 1 AND state = 'pending' LIMIT 1001",
        )?;
        let rows = stmt
            .query_and_then(params![ident, attempt], decode)?
            .collect::<Result<Vec<_>>>()?;
        ensure!(rows.len() <= 1000, "oversized delete batch");
        Ok(rows)
    }

    #[cfg(test)]
    pub(crate) fn delete_attempt(&self, ident: [u8; 16], attempt: i64) -> Result<DeleteIntent> {
        let mut rows = self.delete_attempt_rows(ident, attempt)?;
        ensure!(rows.len() == 1, "expected one active delete");
        Ok(rows.remove(0))
    }

    pub(crate) fn park_delete(
        &self,
        row: &DeleteIntent,
        wait: DeleteWait,
        reason: &str,
    ) -> Result<()> {
        wait_in(&*self.pool.get()?, row, Some(wait), Some(reason))
    }

    pub(crate) fn unpark_delete(&self, row: &DeleteIntent) -> Result<()> {
        wait_in(&*self.pool.get()?, row, None, None)
    }

    pub(crate) fn cancel_delete(&self, row: &DeleteIntent) -> Result<()> {
        ensure!(
            self.pool.get()?.execute(
                "UPDATE DeleteIntents SET active = 0, state = 'cancelled'
             WHERE intent_id = ?1 AND ident = ?2 AND receipt = ?3 AND attempt = ?4
             AND active AND state = 'pending' AND wait_kind IS NOT NULL
             AND dispatch_started = ?5 AND version_id IS ?6 AND delete_mode = ?7",
                params![
                    row.id,
                    row.ident,
                    row.receipt,
                    row.attempt,
                    row.started,
                    row.mode.version(),
                    row.mode.name()
                ],
            )? == 1,
            "not the parked attempt"
        );
        Ok(())
    }
}
