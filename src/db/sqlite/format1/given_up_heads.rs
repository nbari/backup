//! Local only. Destination numbers may change; a marker identifies the site.
use super::{Format1Writer, SqliteCatalog};
use crate::format1::object_name::HeadName;
use anyhow::{Result, ensure};
use rusqlite::params;

pub(crate) struct Decision {
    pub marker: [u8; 16],
    pub key: HeadName,
    pub digest: [u8; 32],
    pub version: Option<String>,
    pub floor: (u64, [u8; 32]),
    pub reason: String,
}

impl Decision {
    pub(crate) fn description(&self) -> String {
        format!(
            "Catalog given up for prune at marker {}: {}. {}. The object was not removed by this decision.",
            hex::encode(self.marker),
            self.key,
            crate::utils::format::escaped_text(&self.reason)
        )
    }
}

impl Format1Writer<'_> {
    pub(crate) fn give_up_head(&self, d: &Decision) -> Result<()> {
        self.transaction(|tx, state| {
            let recorded = tx.execute(
                "INSERT INTO GivenUpHeads(backup_id,ident,name,digest,len,version_id,floor_gen,floor_head,reason)
                 SELECT ?1,ident,?3,?4,8956,?5,floor_gen,floor_head,?8 FROM Destinations
                 WHERE ident=?2 AND floor_gen=?6 AND floor_head=?7 AND kind!='detached'
                 ON CONFLICT(backup_id,ident,name) DO UPDATE SET
                    digest=excluded.digest,version_id=excluded.version_id,reason=excluded.reason,
                    floor_gen=excluded.floor_gen,floor_head=excluded.floor_head
                 WHERE GivenUpHeads.floor_gen<excluded.floor_gen OR
                    (GivenUpHeads.floor_gen=excluded.floor_gen AND GivenUpHeads.floor_head=excluded.floor_head)",
                params![
                    state.backup.as_bytes(), d.marker, d.key.to_string(), d.digest,
                    d.version, i64::try_from(d.floor.0)?, d.floor.1, d.reason
                ],
            )?;
            ensure!(recorded == 1, "Destination floor changed. Nothing given up.");
            Ok(())
        })
    }
}

pub(in crate::db::sqlite) fn read(db: &rusqlite::Connection) -> Result<Vec<Decision>> {
    let mut query = db.prepare_cached(
        "SELECT ident,name,digest,version_id,floor_gen,floor_head,reason FROM GivenUpHeads
         WHERE backup_id=(SELECT backup_id FROM Format1State WHERE one=1) ORDER BY ident,name",
    )?;
    query
        .query_and_then([], |r| {
            Ok(Decision {
                marker: r.get(0)?,
                key: HeadName::parse(r.get_ref(1)?.as_str()?)?,
                digest: r.get(2)?,
                version: r.get(3)?,
                floor: (u64::try_from(r.get::<_, i64>(4)?)?, r.get(5)?),
                reason: r.get(6)?,
            })
        })?
        .collect()
}

impl SqliteCatalog {
    pub(crate) fn given_up_heads(&self) -> Result<Vec<Decision>> {
        read(&*self.pool.get()?)
    }

    // Only prune, after a fresh admission. Keep the receipt, including
    // whether it was dispatched. Never settle it as a successful deletion.
    pub(crate) fn withdraw_head_deletes(&self, decision: &Decision) -> Result<()> {
        self.pool.get()?.execute(
            "UPDATE DeleteIntents SET state='cancelled',active=0,reason='Catalog given up here'
             WHERE ident=?1 AND name=?2 AND active=1 AND state='pending' AND kind='head'
               AND name IN (SELECT name FROM GivenUpHeads WHERE ident=?1 AND
                 backup_id=(SELECT backup_id FROM Format1State WHERE one=1))",
            params![decision.marker, decision.key.to_string()],
        )?;
        Ok(())
    }

    pub(crate) fn head_revision(&self) -> Result<rusqlite::Connection> {
        Ok(rusqlite::Connection::open_with_flags(
            self.db_path(),
            super::super::READ_ONLY,
        )?)
    }
}
