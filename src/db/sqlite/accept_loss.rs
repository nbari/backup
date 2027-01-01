//! Private, file-backed evidence for one answer. The catalog attachment is read-only.
use super::{
    CatalogConnection, Destination, SqliteCatalog, configured_destinations, note_copies_changed,
    path_from_bytes,
};
use anyhow::{Result, ensure};
use rusqlite::{Connection, TransactionBehavior, params};
use std::path::{Path, PathBuf};

mod sources;
pub(crate) use sources::Cut;

pub(crate) struct Plan(CatalogConnection);

pub(crate) struct Preview {
    revision: i64,
    sites: Vec<Destination>,
    pub files: u64,
    pub chunks: u64,
    pub bytes: u64,
}

pub(crate) struct Affected {
    pub version: i64,
    pub path: PathBuf,
    pub size: u64,
    pub body: bool,
    pub attribute: bool,
}

// The same predicate selects the rows again in the immediate writer transaction.
const MISSING: &str = "SELECT c.chunk_id,c.hash,c.size FROM LiveChunks l
    JOIN Chunks c USING(chunk_id)
    WHERE NOT EXISTS (SELECT 1 FROM LostChunks a WHERE a.chunk_id=c.chunk_id)
    AND NOT EXISTS (SELECT 1 FROM Encodings e CROSS JOIN PackEntries pe USING(enc_id)
        CROSS JOIN PackCopies pc USING(pack_id)
        WHERE e.chunk_id=c.chunk_id AND pc.state IN ('uploaded','verified'))";

// Seek both reverse indexes rather than materializing the whole ContentMap
// for each branch. The source pass and the display must follow the same links.
const REFERENCES: &str = "WITH hits AS (
    SELECT s.chunk_id,f.content_id,0 AS offset
    FROM sought s CROSS JOIN Contents f USING(chunk_id) WHERE f.form=1
    UNION ALL
    SELECT s.chunk_id,m.content_id,m.offset
    FROM sought s CROSS JOIN ContentChunks m USING(chunk_id)
), refs AS (
    SELECT h.*,e.entry_id,NULL AS item FROM hits h CROSS JOIN Entries e USING(content_id)
    UNION ALL
    SELECT h.*,e.entry_id,a.item FROM hits h CROSS JOIN AttributeContents a USING(content_id)
        CROSS JOIN Entries e ON e.attrs_id=a.set_id
)";

const AFFECTED: &str = "
SELECT r.chunk_id,r.content_id,r.offset,coalesce(r.item,-1) AS item,e.entry_id,v.version_id,
    CAST(CASE WHEN length(e.name)=0 THEN p.path WHEN p.path=x'2f' THEN p.path||e.name
        ELSE p.path||'/'||e.name END AS BLOB) AS full_path,
    coalesce(e.size,0) AS logical_size,e.kind,e.attrs_id,e.attrs_system
FROM refs r CROSS JOIN gaps g USING(chunk_id)
CROSS JOIN Entries e USING(entry_id) CROSS JOIN Paths p USING(path_id)
LEFT JOIN Ends x ON x.entry_id=e.entry_id
JOIN Versions v ON v.completed_at IS NOT NULL
    AND v.version_id BETWEEN e.first_version AND coalesce(x.last_version,9223372036854775807)";

const CHANGED: &str = "The catalog or the missing files changed. Nothing accepted. Check again.";

impl Plan {
    // Use the same version, path and attribute expansion as the question.
    // These chunks still have credit, so never put them in the loss set.
    pub(crate) fn detached_files(&self, dest: i64) -> Result<u64> {
        let sql = format!(
            "WITH sought AS (
                SELECT DISTINCT e.chunk_id FROM PackCopies pc
                JOIN PackEntries pe USING(pack_id) JOIN Encodings e USING(enc_id)
                JOIN LiveChunks l USING(chunk_id)
                WHERE pc.dest_id=?1 AND pc.state IN ('uploaded','verified')
                AND NOT EXISTS (
                    SELECT 1 FROM Encodings other CROSS JOIN PackEntries p USING(enc_id)
                    CROSS JOIN PackCopies c USING(pack_id) JOIN Destinations d USING(dest_id)
                    WHERE other.chunk_id=e.chunk_id AND c.state IN ('uploaded','verified')
                    AND d.kind!='detached')
            ), gaps AS (SELECT chunk_id FROM sought)
            SELECT count(*) FROM ({REFERENCES} {AFFECTED} GROUP BY version_id,full_path)"
        );
        Ok(self
            .0
            .query_one(&sql, [dest], |r| r.get::<_, i64>(0))?
            .try_into()?)
    }

    pub(crate) fn conflicts(
        &self,
        dest: i64,
        mut visit: impl FnMut(String) -> Result<()>,
    ) -> Result<()> {
        let mut stmt = self.0.prepare(
            "SELECT lower(hex(p.hash)) FROM WriteIntents w JOIN Packs p USING(pack_id)
             WHERE w.dest_id=?1 AND w.state='conflict' ORDER BY w.pack_id",
        )?;
        for hash in stmt.query_map([dest], |r| r.get(0))? {
            visit(hash?)?;
        }
        Ok(())
    }

    pub(crate) fn open(catalog: &SqliteCatalog, path: &Path) -> Result<Self> {
        let db = catalog.open_work(path)?;
        super::catalog_cache(&db)?;
        db.execute_batch(
            "CREATE TABLE gaps(chunk_id INTEGER PRIMARY KEY, hash BLOB, size INTEGER);
            CREATE TABLE failed(dest INTEGER, hash BLOB, PRIMARY KEY(dest,hash)) WITHOUT ROWID;",
        )?;
        Ok(Self(db))
    }

    pub(crate) fn failed(&self, dest: i64, hash: crate::storage::PackHash) -> Result<()> {
        self.0.execute(
            "INSERT INTO failed VALUES(?1,?2)",
            params![dest, hash.as_bytes().as_slice()],
        )?;
        Ok(())
    }

    pub(crate) fn copies(&self, dest: i64) -> Result<u64> {
        Ok(self.0.query_one(
            "SELECT count(*) FROM PackCopies WHERE dest_id=?1 AND state IN ('uploaded','verified')",
            [dest],
            |r| r.get::<_,i64>(0),
        )?.try_into()?)
    }

    pub(crate) fn record_failures(
        &self,
        catalog: &SqliteCatalog,
    ) -> Result<std::collections::HashMap<i64, u64>> {
        let mut counts = std::collections::HashMap::new();
        let mut stmt = self.0.prepare("SELECT dest,hash FROM failed")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let dest = row.get(0)?;
            catalog.record_pack_lost(crate::storage::PackHash::from_bytes(row.get(1)?), dest)?;
            *counts.entry(dest).or_default() += 1;
        }
        drop(rows);
        self.0.execute("DELETE FROM failed", [])?;
        Ok(counts)
    }

    pub(crate) fn require_no_new_failure(&self) -> Result<()> {
        let changed: bool = self
            .0
            .query_one("SELECT EXISTS(SELECT 1 FROM failed)", [], |r| r.get(0))?;
        ensure!(!changed, "{CHANGED}");
        Ok(())
    }

    pub(crate) fn removed(&self) -> Result<Vec<String>> {
        Ok(self
            .0
            .prepare("SELECT lower(hex(ident)) FROM RemovedDestinations ORDER BY ident, layout")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    // Compare on one persistent connection, not two pooled ones. This also
    // catches a change to a record outside the set displayed at the prompt.
    fn revision(&self) -> Result<i64> {
        Ok(self
            .0
            .query_one("PRAGMA catalog.data_version", [], |r| r.get(0))?)
    }

    pub(crate) fn preview(&self) -> Result<Preview> {
        let revision = self.revision()?;
        self.0.execute_batch(&format!(
            "DELETE FROM gaps; INSERT INTO gaps {MISSING};
            CREATE TABLE shown AS {REFERENCES} {AFFECTED};
            CREATE INDEX by_name ON shown(version_id,full_path);
            CREATE INDEX by_path ON shown(full_path);"
        ))?;
        self.check_search()?;
        let (chunks, bytes): (i64, i64) =
            self.0
                .query_one("SELECT count(*),coalesce(sum(size),0) FROM gaps", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
        let files: i64 = self.0.query_one(
            "SELECT count(*) FROM (SELECT 1 FROM shown GROUP BY version_id,full_path)",
            [],
            |r| r.get(0),
        )?;
        let unlisted: bool = self.0.query_one(
            "SELECT EXISTS(
            SELECT chunk_id FROM gaps EXCEPT SELECT chunk_id FROM shown)",
            [],
            |r| r.get(0),
        )?;
        ensure!(!unlisted, "Cannot identify all affected files");
        Ok(Preview {
            revision,
            sites: configured_destinations(&self.0)?,
            files: files.try_into()?,
            chunks: chunks.try_into()?,
            bytes: bytes.try_into()?,
        })
    }

    pub(crate) fn list(&self, mut visit: impl FnMut(Affected) -> Result<()>) -> Result<()> {
        let mut stmt = self.0.prepare(
            "SELECT version_id,full_path,max(logical_size),max(item=-1),max(item>=0)
            FROM shown GROUP BY version_id,full_path ORDER BY version_id,full_path",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            visit(Affected {
                version: row.get(0)?,
                path: path_from_bytes(row.get(1)?),
                size: row.get::<_, i64>(2)?.try_into()?,
                body: row.get(3)?,
                attribute: row.get(4)?,
            })?;
        }
        Ok(())
    }

    pub(crate) fn unchanged(&self, preview: &Preview) -> Result<()> {
        ensure!(self.revision()? == preview.revision, "{CHANGED}");
        Ok(())
    }

    pub(crate) fn affected_paths(
        &self,
        mut visit: impl FnMut(PathBuf) -> Result<()>,
    ) -> Result<()> {
        let mut stmt = self
            .0
            .prepare("SELECT DISTINCT full_path FROM shown ORDER BY full_path")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            visit(path_from_bytes(row.get(0)?))?;
        }
        Ok(())
    }

    // A gap may be accepted only if both searches actually classified it
    // as gone. Never infer that from a missing copy record alone.
    fn check_search(&self) -> Result<()> {
        let skipped: bool = self.0.query_one(
            "SELECT EXISTS(
            SELECT chunk_id FROM gaps EXCEPT SELECT chunk_id FROM sought)",
            [],
            |r| r.get(0),
        )?;
        ensure!(!skipped, "{CHANGED}");
        Ok(())
    }

    pub(crate) fn accept(&self, catalog: &SqliteCatalog, preview: &Preview) -> Result<()> {
        let mut conn = catalog.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.unchanged(preview)?;
        self.check_search()?;
        ensure!(configured_destinations(&tx)? == preview.sites, "{CHANGED}");
        compare(&self.0, "gaps", MISSING)?;
        compare(&self.0, "shown", &format!("{REFERENCES} {AFFECTED}"))?;
        let count = tx.execute(
            &format!(
                "INSERT INTO LostChunks(chunk_id,accepted_at,shown_version)
            SELECT chunk_id,?1,(SELECT max(version_id) FROM Versions WHERE completed_at IS NOT NULL)
            FROM ({MISSING})"
            ),
            [jiff::Timestamp::now().as_second()],
        )?;
        ensure!(
            count > 0 && u64::try_from(count)? == preview.chunks,
            "{CHANGED}"
        );
        note_copies_changed(&tx)?;
        // The head that reported the missing copy can predate consent.
        // Prune needs two heads carrying the answer, not just the loss.
        tx.execute(
            "UPDATE DestinationAttempts SET prune_barrier_gen=max(prune_barrier_gen,
                min(?1,(SELECT copies_changed_gen FROM Generations)))",
            [super::GENERATION_MAX],
        )?;
        tx.commit()?;
        Ok(())
    }
}

fn compare(db: &Connection, table: &str, query: &str) -> Result<()> {
    let same: bool = db.query_one(
        &format!(
            "WITH current_set AS ({query})
        SELECT NOT EXISTS(SELECT * FROM {table} EXCEPT SELECT * FROM current_set)
           AND NOT EXISTS(SELECT * FROM current_set EXCEPT SELECT * FROM {table})"
        ),
        [],
        |r| r.get(0),
    )?;
    ensure!(same, "{CHANGED}");
    Ok(())
}
