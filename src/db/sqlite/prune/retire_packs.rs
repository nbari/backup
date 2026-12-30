//! Index retiring copies and their counted survivors for one delete pass.

use super::super::{DeleteIntent, PackEntry, PackToCheck, SqliteCatalog, catalog_uri, pack_supply};
use super::PackChecks;
use crate::storage::{ObjectKey, PackHash};
use anyhow::Result;
use rusqlite::{Connection, OpenFlags, params};
use std::path::Path;

const SCHEMA: &str = "
    CREATE TABLE Retiring (
        hash BLOB PRIMARY KEY, pack_id INTEGER NOT NULL, len INTEGER NOT NULL,
        gen INTEGER NOT NULL, pending INTEGER NOT NULL DEFAULT 0
    ) WITHOUT ROWID;
    CREATE TABLE Kept (version_id INTEGER PRIMARY KEY);
    CREATE TABLE LiveContents (content_id INTEGER PRIMARY KEY);
    CREATE TABLE Live (chunk_id INTEGER PRIMARY KEY);
    CREATE TABLE Coverage (chunk_id INTEGER PRIMARY KEY, gen INTEGER);
    CREATE TABLE Needed (chunk_id INTEGER PRIMARY KEY);
    CREATE TABLE Chosen (chunk_id INTEGER PRIMARY KEY, pack_id INTEGER NOT NULL);
    CREATE TABLE Extents (
        pack_id INTEGER NOT NULL, offset INTEGER NOT NULL,
        PRIMARY KEY (pack_id, offset)
    ) WITHOUT ROWID;
    CREATE TABLE Survivors (pack_id INTEGER PRIMARY KEY);
    CREATE TABLE Rejected (pack_id INTEGER PRIMARY KEY);
    CREATE TABLE Inventory (hash BLOB PRIMARY KEY, len INTEGER) WITHOUT ROWID;";

const RETIRING: &str = "INSERT INTO Retiring (hash, pack_id, len, gen)
    SELECT p.hash, p.pack_id, p.len, pc.retired_gen
    FROM catalog.PackCopies AS pc CROSS JOIN catalog.Packs AS p USING (pack_id)
    WHERE pc.dest_id = ?1 AND pc.state = 'retiring'";

// The kept versions, apart: an interval then finds its first kept version
// with one seek, however many pruned versions lie between.
const STOPPED_OUTSIDE_RETIREMENT: &str = "SELECT count(*)
    FROM catalog.DeleteIntents AS intent
    WHERE intent.ident = ?1 AND intent.active = 1 AND intent.state = 'pending'
      AND intent.kind = 'pack'
      AND NOT EXISTS (SELECT 1 FROM Retiring WHERE hash = intent.hash)";

const KEPT: &str = "INSERT INTO Kept
    SELECT version_id FROM catalog.Versions WHERE completed_at IS NOT NULL";

const CONTENTS: &str = "INSERT OR IGNORE INTO LiveContents
    SELECT e.content_id FROM catalog.Entries AS e
    LEFT JOIN catalog.Ends AS x USING (entry_id)
    WHERE e.kind = 'file' AND (
        SELECT k.version_id FROM Kept AS k
        WHERE k.version_id >= e.first_version ORDER BY k.version_id LIMIT 1
    ) <= coalesce(x.last_version, 9223372036854775807)";

const LIVE: &str = "INSERT OR IGNORE INTO Live
    SELECT cc.chunk_id FROM LiveContents AS live
    CROSS JOIN catalog.ContentChunks AS cc USING (content_id)";

const CREDIT: &str = "SELECT coalesce(min(coalesce(p.gen, 0)), 0)
    FROM catalog.Destinations AS d
    LEFT JOIN catalog.PublicationHeads AS h ON h.dest_id = d.dest_id AND h.gen = d.acked_gen
      AND h.state = 'acknowledged' AND h.state_digest = d.acked_state_digest
      AND h.retained = 1 AND h.closure_valid = 1 AND d.publication_fresh = 0
    LEFT JOIN catalog.Publications AS p ON p.gen = h.gen
    WHERE d.kind != 'detached'";

const SEALS: &str = "SELECT
    coalesce(sum(h.seal_gen IS NULL OR h.seal_gen < v.needs_gen), 0),
    coalesce(max(h.seal_gen), 0)
    FROM catalog.Versions AS v LEFT JOIN catalog.HeldVersions AS h
      ON h.version_id = v.version_id AND h.dest_id = ?1
    WHERE v.completed_at IS NOT NULL";

const COVERAGE: &str = "INSERT INTO Coverage
    SELECT live.chunk_id, (
        SELECT min(pc.recorded_gen) FROM catalog.Encodings AS e
        CROSS JOIN catalog.PackEntries AS pe USING (enc_id)
        CROSS JOIN catalog.PackCopies AS pc USING (pack_id)
        WHERE e.chunk_id = live.chunk_id AND pc.dest_id = ?1
          AND NOT EXISTS (SELECT 1 FROM Rejected AS bad WHERE bad.pack_id = pc.pack_id)
          AND pc.state IN ('uploaded', 'verified')
    ) FROM Live AS live";

const COVERAGE_STATUS: &str = "SELECT coalesce(sum(gen IS NULL), 0), coalesce(max(gen), 0)
    FROM Coverage";

const NEEDED: &str = "INSERT OR IGNORE INTO Needed
    SELECT e.chunk_id FROM Retiring AS r
    CROSS JOIN catalog.PackEntries AS pe USING (pack_id)
    CROSS JOIN catalog.Encodings AS e USING (enc_id)
    CROSS JOIN Live AS live USING (chunk_id)
    WHERE r.gen <= ?1";

const CHOOSE: &str = "INSERT INTO Chosen
    SELECT n.chunk_id, (
        SELECT pe.pack_id FROM catalog.Encodings AS e
        CROSS JOIN catalog.PackEntries AS pe USING (enc_id)
        CROSS JOIN catalog.PackCopies AS pc USING (pack_id)
        WHERE e.chunk_id = n.chunk_id AND pc.dest_id = ?1
          AND NOT EXISTS (SELECT 1 FROM Rejected AS bad WHERE bad.pack_id = pc.pack_id)
          AND pc.state IN ('uploaded', 'verified') AND pc.recorded_gen <= ?2 LIMIT 1
    ) FROM Needed AS n";

const EXTENTS: &str = "INSERT OR IGNORE INTO Extents
    SELECT c.pack_id, (
        SELECT min(pe.offset) FROM catalog.Encodings AS e
        CROSS JOIN catalog.PackEntries AS pe USING (enc_id)
        WHERE e.chunk_id = c.chunk_id AND pe.pack_id = c.pack_id
    ) FROM Chosen AS c";

const SURVIVORS: &str = "INSERT OR IGNORE INTO Survivors SELECT pack_id FROM Extents";

const SOURCES: &str = "SELECT s.pack_id, p.hash, p.len FROM Survivors AS s
    CROSS JOIN catalog.Packs AS p USING (pack_id)
    WHERE s.pack_id > ?1 ORDER BY s.pack_id LIMIT 128";

const ENTRIES: &str = "EXISTS (
    SELECT 1 FROM Extents AS ex WHERE ex.pack_id = pe.pack_id AND ex.offset = pe.offset
)";

const ACCEPT: &str = "UPDATE Retiring SET pending = 1
    WHERE hash = ?1 AND len = ?2 AND gen <= ?3";

const CANDIDATES: &str = "SELECT hash, len FROM Retiring
    WHERE hash > ?1 AND gen <= ?2 AND pending = 0 ORDER BY hash LIMIT 1000";

const RETIREMENT_COUNTS: &str = "SELECT count(*), coalesce(sum(gen <= ?1), 0) FROM Retiring";

const DELETED: &str = "SELECT count(*), coalesce(sum(r.len), 0) FROM Retiring AS r
    WHERE NOT EXISTS (SELECT 1 FROM catalog.PackCopies AS pc
       WHERE pc.pack_id = r.pack_id AND pc.dest_id = ?1 AND pc.state = 'retiring')";

pub(crate) struct PackRetirements(Connection);

impl SqliteCatalog {
    /// The backup lock keeps the catalog facts in the index stable. Journal
    /// writes and settling a retiring copy cannot affect any survivor.
    pub(crate) fn pack_retirements(&self, file: &Path, dest: i64) -> Result<PackRetirements> {
        let db = Connection::open_with_flags(
            file,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_URI,
        )?;
        db.execute_batch(
            "PRAGMA journal_mode = OFF;
             PRAGMA synchronous = OFF;
             PRAGMA cache_size = -2048;",
        )?;
        db.execute(
            "ATTACH DATABASE ?1 AS catalog",
            [catalog_uri(&self.db_path, "?mode=ro")],
        )?;
        db.execute_batch(SCHEMA)?;
        db.execute(RETIRING, [dest])?;
        Ok(PackRetirements(db))
    }
}

impl PackRetirements {
    pub(crate) fn exclude_failed_reads(&self, checks: &PackChecks, dest: i64) -> Result<()> {
        checks.attach(&self.0)?;
        self.0.execute(
            "INSERT INTO Rejected
             SELECT pc.pack_id FROM catalog.PackCopies AS pc
             CROSS JOIN catalog.Packs AS p USING (pack_id)
             LEFT JOIN pack_checks.Reads AS r ON r.dest_id = pc.dest_id AND r.hash = p.hash AND r.len = p.len
             LEFT JOIN Inventory AS i ON i.hash = p.hash AND i.len = p.len
             WHERE pc.dest_id = ?1 AND pc.state IN ('uploaded', 'verified')
               AND (r.healthy IS NOT 1 OR i.hash IS NULL)",
            [dest],
        )?;
        Ok(self.0.execute_batch("DETACH DATABASE pack_checks")?)
    }

    /// There is no version to journal and no request to send. Match the
    /// exact retirement from this pass, not a new copy at the same name.
    pub(crate) fn settle_absent(
        &self,
        catalog: &SqliteCatalog,
        dest: &super::super::Destination,
        key: &ObjectKey,
        barrier: i64,
    ) -> Result<u64> {
        let ObjectKey::Pack(hash, len) = key else {
            anyhow::bail!("not a retiring pack");
        };
        let (pack, generation) = self.pair(
            "SELECT pack_id, gen FROM Retiring
             WHERE hash = ?1 AND len = ?2 AND gen <= ?3 AND pending = 0",
            params![hash.as_bytes(), i64::try_from(*len)?, barrier],
        )?;
        let mut conn = catalog.pool.get()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE PackCopies SET state = 'deleted'
             WHERE dest_id = ?1 AND pack_id = ?2 AND state = 'retiring' AND retired_gen = ?3
               AND EXISTS (SELECT 1 FROM Destinations WHERE dest_id = ?1 AND ident = ?4 AND kind = 's3')
               AND EXISTS (SELECT 1 FROM Packs WHERE pack_id = ?2 AND hash = ?5 AND len = ?6)
               AND NOT EXISTS (SELECT 1 FROM WriteIntents WHERE pack_id = ?2)
               AND NOT EXISTS (SELECT 1 FROM DeleteIntents WHERE ident = ?4 AND active = 1
                   AND state = 'pending' AND kind = 'pack' AND name = ?7)",
            params![dest.id, pack, generation, dest.ident, hash.as_bytes(), i64::try_from(*len)?,
                super::super::delete_intents::physical_name("pack", hash.as_bytes(), 0)],
        )?;
        anyhow::ensure!(
            changed == 1,
            "retiring pack {hash} changed before absence settlement"
        );
        super::super::packs::drop_settled_pack(&tx, pack)?;
        tx.commit()?;
        Ok(*len)
    }

    pub(crate) fn deleted(&self, dest: i64) -> Result<(u64, u64)> {
        let (packs, bytes): (i64, i64) = self
            .0
            .query_row(DELETED, [dest], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok((u64::try_from(packs)?, u64::try_from(bytes)?))
    }

    pub(crate) fn credit(&self) -> Result<i64> {
        Ok(self.0.query_row(CREDIT, [], |row| row.get(0))?)
    }

    pub(crate) fn counts(&self, generation: i64) -> Result<(u64, u64)> {
        let (total, ready) = self.pair(RETIREMENT_COUNTS, [generation])?;
        Ok((u64::try_from(total)?, u64::try_from(ready)?))
    }

    pub(crate) fn deferred(&self, ident: [u8; 16], retiring: u64) -> Result<u64> {
        let outside = self
            .0
            .query_row(STOPPED_OUTSIDE_RETIREMENT, [ident.as_slice()], |row| {
                row.get::<_, i64>(0)
            })?;
        Ok(retiring + u64::try_from(outside)?)
    }

    pub(crate) fn seals(&self, dest: i64) -> Result<(i64, i64)> {
        self.pair(SEALS, [dest])
    }

    pub(crate) fn coverage(&self, dest: i64) -> Result<(i64, i64)> {
        self.0.execute(KEPT, [])?;
        self.0.execute(CONTENTS, [])?;
        self.0.execute(LIVE, [])?;
        self.0.execute(COVERAGE, [dest])?;
        self.pair(COVERAGE_STATUS, [])
    }

    fn pair(&self, sql: &str, params: impl rusqlite::Params) -> Result<(i64, i64)> {
        Ok(self
            .0
            .query_row(sql, params, |row| Ok((row.get(0)?, row.get(1)?)))?)
    }

    pub(crate) fn plan(&self, dest: i64, barrier: i64, older: i64) -> Result<()> {
        let tx = self.0.unchecked_transaction()?;
        tx.execute(NEEDED, [barrier])?;
        tx.execute(CHOOSE, params![dest, older])?;
        tx.execute(EXTENTS, [])?;
        tx.execute(SURVIVORS, [])?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn sources(&self, after: i64) -> Result<Vec<PackToCheck>> {
        let mut stmt = self.0.prepare_cached(SOURCES)?;
        let rows = stmt.query_map([after], |row| {
            Ok(PackToCheck {
                id: row.get(0)?,
                hash: PackHash::from_bytes(row.get(1)?),
                len: u64::from(row.get::<_, u32>(2)?),
                recorded_gen: None,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn entries(&self, pack: i64) -> Result<Vec<PackEntry>> {
        pack_supply::pack_entries(&self.0, ENTRIES, [pack])
    }

    pub(crate) fn accept(&self, intent: &DeleteIntent, barrier: i64) -> Result<bool> {
        let ObjectKey::Pack(hash, len) = intent.key else {
            return Ok(false);
        };
        if intent.barrier > barrier {
            return Ok(false);
        }
        Ok(self.0.prepare_cached(ACCEPT)?.execute(params![
            hash.as_bytes().as_slice(),
            i64::try_from(len)?,
            intent.barrier
        ])? == 1)
    }

    /// A refused versioned attempt still owns the physical name, even
    /// when its length or barrier no longer matches this retirement.
    pub(crate) fn omit_candidate(&self, intent: &DeleteIntent) -> Result<()> {
        let ObjectKey::Pack(hash, _) = intent.key else {
            anyhow::bail!("not a pack intent");
        };
        self.0
            .prepare_cached("UPDATE Retiring SET pending = 1 WHERE hash = ?1")?
            .execute([hash.as_bytes().as_slice()])?;
        Ok(())
    }

    pub(crate) fn candidates(&self, after: &[u8], barrier: i64) -> Result<Vec<ObjectKey>> {
        let mut stmt = self.0.prepare_cached(CANDIDATES)?;
        let rows = stmt.query_map(params![after, barrier], |row| {
            Ok(ObjectKey::Pack(
                PackHash::from_bytes(row.get(0)?),
                u64::from(row.get::<_, u32>(1)?),
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

#[test]
fn retirement_proof_uses_indexed_pages_and_joins() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
    let file = tempfile::NamedTempFile::new_in(dir.path())?;
    let work = catalog.pack_retirements(file.path(), 1)?;
    let entries = pack_supply::pack_entries_sql(ENTRIES);
    super::super::assert_indexed_queries(
        &work.0,
        [
            RETIRING,
            STOPPED_OUTSIDE_RETIREMENT,
            KEPT,
            CONTENTS,
            LIVE,
            CREDIT,
            SEALS,
            COVERAGE,
            COVERAGE_STATUS,
            NEEDED,
            CHOOSE,
            EXTENTS,
            SURVIVORS,
            SOURCES,
            &entries,
            ACCEPT,
            CANDIDATES,
            RETIREMENT_COUNTS,
            DELETED,
        ]
        .map(|sql| (sql, sql)),
    )
}
