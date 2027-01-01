//! What the destinations listed of their packs in one prune, and which live
//! chunks of the kept versions no listed copy has.

use super::{PlannedPrune, SqliteCatalog};
use crate::{
    db::sqlite::{PackToCheck, catalog_uri},
    storage::PackHash,
};
use anyhow::{Result, anyhow};
use rusqlite::{Connection, params};
use std::{
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
};

// A destination is in `Complete` only after a listing that ended.
const SCHEMA: &str = "
    CREATE TABLE Listed (
        dest_id INTEGER, hash BLOB, len INTEGER NOT NULL, PRIMARY KEY (dest_id, hash)
    ) WITHOUT ROWID;
    CREATE TABLE Complete (dest_id INTEGER PRIMARY KEY);
    CREATE TABLE HeadPins (hash BLOB PRIMARY KEY) WITHOUT ROWID;
    CREATE TABLE VerifiedTargets (dest_id INTEGER, hash BLOB, len INTEGER,
        PRIMARY KEY(dest_id,hash,len)) WITHOUT ROWID;
    CREATE TABLE OrphanDeletePins (hash BLOB PRIMARY KEY) WITHOUT ROWID;
    CREATE TABLE Orphans (pack_id INTEGER PRIMARY KEY);
    CREATE TABLE Short (chunk_id INTEGER PRIMARY KEY);
    CREATE TABLE Absent (pack_id INTEGER PRIMARY KEY, hash BLOB NOT NULL, len INTEGER NOT NULL);";

const NEEDS: &str = "SELECT EXISTS (
    SELECT 1 FROM catalog.LiveChunks AS live
    WHERE live.chunk_id NOT IN (SELECT chunk_id FROM catalog.LostChunks))";

// A recorded loss that was accepted has no copy to ask for.
const SHORT: &str = "INSERT INTO Short
    SELECT live.chunk_id FROM catalog.LiveChunks AS live
    WHERE NOT EXISTS (
        SELECT 1 FROM catalog.Encodings AS e
        CROSS JOIN catalog.PackEntries AS pe USING (enc_id)
        CROSS JOIN catalog.PackCopies AS pc USING (pack_id)
        CROSS JOIN catalog.Packs AS p USING (pack_id)
        CROSS JOIN Listed AS i ON i.dest_id = pc.dest_id AND i.hash = p.hash AND i.len = p.len
        WHERE e.chunk_id = live.chunk_id AND pc.dest_id = ?1
          AND pc.state IN ('uploaded', 'verified')
    ) AND NOT EXISTS (SELECT 1 FROM catalog.LostChunks AS l WHERE l.chunk_id = live.chunk_id)";

// A pack listed at another length is there: it is not among these.
const ABSENT: &str = "INSERT OR IGNORE INTO Absent
    SELECT p.pack_id, p.hash, p.len FROM Short AS s
    CROSS JOIN catalog.Encodings AS e USING (chunk_id)
    CROSS JOIN catalog.PackEntries AS pe USING (enc_id)
    CROSS JOIN catalog.PackCopies AS pc USING (pack_id)
    CROSS JOIN catalog.Packs AS p USING (pack_id)
    WHERE pc.dest_id = ?1 AND pc.state IN ('uploaded', 'verified')
      AND NOT EXISTS (SELECT 1 FROM Listed AS i WHERE i.dest_id = ?1 AND i.hash = p.hash)";

const ABSENT_PAGE: &str =
    "SELECT pack_id, hash, len FROM Absent WHERE pack_id > ?1 ORDER BY pack_id LIMIT 128";

const UNLISTED: &str = "INSERT INTO Absent
    SELECT o.pack_id, p.hash, p.len FROM Orphans AS o CROSS JOIN catalog.Packs AS p USING(pack_id)
    WHERE NOT EXISTS (
        SELECT 1 FROM Complete AS d CROSS JOIN Listed AS i USING(dest_id) WHERE i.hash = p.hash
    )";

/// The pack listings of one prune, made under its lock. The clones share them.
#[derive(Clone, Debug)]
pub(crate) struct PackListing {
    conn: Arc<Mutex<Connection>>,
    file: Arc<tempfile::NamedTempFile>,
}

impl PackListing {
    /// An older catalog can use a copy anywhere. Keep the packs it counts.
    /// If none of them is on record any more, keep even the locations it did
    /// not count. A retiring one is on record, was compared whole before it
    /// retired and is pinned here. Were it taken as gone, each catalog under
    /// a lock would hand every earlier pack of a chunk on to the next one.
    pub(crate) fn remember_head(&self, image: &Connection) -> Result<()> {
        let mut db = self.db()?;
        let tx = db.transaction()?;
        {
            let mut locations = image.prepare(
                "SELECT l.chunk_id,p.hash,EXISTS(SELECT 1 FROM c.PackCopies pc
                    WHERE pc.pack_id=l.pack_id AND pc.state IN ('uploaded','verified')) AS counted
                 FROM LivePackEntries l CROSS JOIN c.Packs p USING(pack_id)
                 ORDER BY l.chunk_id,counted DESC",
            )?;
            let mut rows = locations.query([])?;
            let mut current = tx.prepare(
                "SELECT EXISTS(SELECT 1 FROM catalog.Packs p
                CROSS JOIN catalog.PackCopies pc USING(pack_id)
                WHERE p.hash=? AND pc.state IN ('uploaded','verified','retiring'))",
            )?;
            let mut insert = tx.prepare("INSERT OR IGNORE INTO HeadPins VALUES(?)")?;
            let mut covered = None;
            while let Some(row) = rows.next()? {
                let chunk = row.get::<_, i64>(0)?;
                let hash = row.get_ref(1)?;
                if row.get::<_, bool>(2)? {
                    if covered != Some(chunk)
                        && current.query_one([hash], |r| r.get::<_, bool>(0))?
                    {
                        covered = Some(chunk);
                    }
                } else if covered == Some(chunk) {
                    continue;
                }
                insert.execute([hash])?;
            }
        }
        Ok(tx.commit()?)
    }

    pub(crate) fn bind_pins(&self, work: &super::PackRetirements) -> Result<()> {
        let db = self.db()?;
        let mut query = db.prepare("SELECT hash FROM HeadPins")?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            work.pin(PackHash::from_bytes(row.get(0)?))?;
        }
        Ok(())
    }

    /// A second location may be a replacement for an unreadable pack
    /// that still counts. A stop between the two commits leaves both rows.
    pub(crate) fn newer_locations(
        &self,
        dest: i64,
        generation: i64,
        mut visit: impl FnMut(i64, i64) -> Result<()>,
    ) -> Result<()> {
        let db = self.db()?;
        let mut query = db.prepare_cached(
            "SELECT pc.pack_id,e.chunk_id FROM catalog.PackCopies pc
             CROSS JOIN catalog.Packs p USING(pack_id)
             CROSS JOIN Listed i ON i.dest_id=pc.dest_id AND i.hash=p.hash AND i.len=p.len
             CROSS JOIN catalog.PackEntries pe USING(pack_id)
             CROSS JOIN catalog.Encodings e USING(enc_id)
             WHERE pc.dest_id=?1 AND pc.recorded_gen>?2 AND pc.state IN ('uploaded','verified')",
        )?;
        let mut rows = query.query(params![dest, generation])?;
        while let Some(row) = rows.next()? {
            visit(row.get(0)?, row.get(1)?)?;
        }
        Ok(())
    }

    pub(crate) fn counted_here(&self, dest: i64, hash: [u8; 32], len: i64) -> Result<bool> {
        Ok(self
            .db()?
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM Listed i JOIN Complete USING(dest_id)
             JOIN catalog.Packs p ON p.hash=i.hash AND p.len=i.len
             JOIN catalog.PackCopies pc USING(pack_id,dest_id)
             WHERE i.dest_id=? AND i.hash=? AND i.len=? AND pc.state IN ('uploaded','verified'))",
            )?
            .query_one(params![dest, hash, len], |r| r.get(0))?)
    }

    pub(crate) fn verified_target(&self, dest: i64, hash: PackHash, len: u64) -> Result<bool> {
        Ok(self.db()?.query_one(
            "SELECT EXISTS(SELECT 1 FROM VerifiedTargets
            WHERE dest_id=? AND hash=? AND len=?)",
            params![dest, hash.as_bytes(), i64::try_from(len)?],
            |r| r.get(0),
        )?)
    }

    pub(crate) fn verify_target(&self, dest: i64, hash: PackHash, len: u64) -> Result<()> {
        self.db()?.execute(
            "INSERT OR IGNORE INTO VerifiedTargets VALUES(?,?,?)",
            params![dest, hash.as_bytes(), i64::try_from(len)?],
        )?;
        Ok(())
    }

    pub(crate) fn new(catalog: &SqliteCatalog, directory: &Path) -> Result<Self> {
        let file = tempfile::NamedTempFile::new_in(directory)?;
        let conn = Connection::open(file.path())?;
        conn.execute_batch(
            "PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF; PRAGMA cache_size = -2048;",
        )?;
        conn.execute_batch(SCHEMA)?;
        conn.execute(
            "ATTACH DATABASE ?1 AS catalog",
            [catalog_uri(&catalog.db_path, "?mode=ro")],
        )?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            file: Arc::new(file),
        })
    }

    fn db(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| anyhow!("Pack listing unavailable"))
    }

    /// Forget the listing of `dest` and begin another one.
    pub(crate) fn begin(&self, dest: i64) -> Result<()> {
        let db = self.db()?;
        db.execute("DELETE FROM Complete WHERE dest_id = ?1", [dest])?;
        db.execute("DELETE FROM Listed WHERE dest_id = ?1", [dest])?;
        Ok(db.execute_batch("BEGIN")?)
    }

    /// A pack that the destination listed, or confirmed after its listing.
    pub(crate) fn note(&self, dest: i64, hash: PackHash, len: u64) -> Result<()> {
        let db = self.db()?;
        db.prepare_cached("DELETE FROM VerifiedTargets WHERE dest_id=? AND hash=? AND len!=?")?
            .execute(params![dest, hash.as_bytes(), i64::try_from(len)?])?;
        db.prepare_cached("INSERT OR REPLACE INTO Listed VALUES (?1, ?2, ?3)")?
            .execute(params![
                dest,
                hash.as_bytes().as_slice(),
                i64::try_from(len)?
            ])?;
        Ok(())
    }

    /// End a listing. One that failed proves nothing.
    pub(crate) fn end(&self, dest: i64, complete: bool) -> Result<()> {
        let db = self.db()?;
        db.execute_batch("COMMIT")?;
        if complete {
            db.execute("INSERT INTO Complete VALUES (?1)", [dest])?;
        }
        Ok(())
    }

    /// Let no listing made so far prove anything again.
    pub(crate) fn expire(&self) -> Result<()> {
        self.db()?
            .execute_batch("DELETE FROM Complete; DELETE FROM HeadPins;")?;
        Ok(())
    }

    pub(crate) fn complete(&self, dest: i64) -> Result<bool> {
        Ok(self.db()?.query_row(
            "SELECT EXISTS (SELECT 1 FROM Complete WHERE dest_id = ?1)",
            [dest],
            |r| r.get(0),
        )?)
    }

    /// Compare the entire inventory around consent, not just the packs
    /// selected by either surviving catalog.
    pub(crate) fn fingerprint(&self, dest: i64) -> Result<blake3::Hash> {
        let db = self.db()?;
        let mut query = db.prepare("SELECT hash,len FROM Listed WHERE dest_id=? ORDER BY hash")?;
        let mut rows = query.query([dest])?;
        let mut digest = blake3::Hasher::new();
        while let Some(row) = rows.next()? {
            digest.update(&row.get::<_, [u8; 32]>(0)?);
            digest.update(&row.get::<_, i64>(1)?.to_le_bytes());
        }
        Ok(digest.finalize())
    }

    /// Settlement can leave a pack without its last recorded copy. Use the
    /// same candidates as the retention mark, but with the surviving rows.
    pub(crate) fn orphan_candidates(&self) -> Result<bool> {
        let mut db = self.db()?;
        let tx = db.transaction()?;
        tx.execute_batch("DELETE FROM Orphans; DELETE FROM OrphanDeletePins;")?;
        super::retention::orphans::candidates(&tx)?;
        let any = tx.query_one("SELECT EXISTS (SELECT 1 FROM Orphans)", [], |r| r.get(0))?;
        tx.commit()?;
        Ok(any)
    }

    /// Fill the absent pages only after every destination finished listing.
    /// A name at the wrong length is still a name.
    pub(crate) fn unlisted_orphans(&self) -> Result<()> {
        let db = self.db()?;
        db.execute("DELETE FROM Absent", [])?;
        anyhow::ensure!(
            db.query_one(
                "SELECT NOT EXISTS (
                SELECT 1 FROM catalog.Destinations WHERE kind = 'detached'
                OR dest_id NOT IN (SELECT dest_id FROM Complete)
            )",
                [],
                |r| r.get::<_, bool>(0)
            )?,
            "Incomplete pack inventory"
        );
        db.execute(UNLISTED, [])?;
        Ok(())
    }

    pub(crate) fn remaining_orphans(&self) -> Result<u64> {
        Ok(u64::try_from(self.db()?.query_one(
            "SELECT count(*) FROM Orphans CROSS JOIN catalog.Packs USING(pack_id)",
            [],
            |r| r.get::<_, i64>(0),
        )?)?)
    }

    /// Whether the kept versions have any chunk that a destination has to list.
    pub(crate) fn needed(&self) -> Result<bool> {
        Ok(self.db()?.query_row(NEEDS, [], |r| r.get(0))?)
    }

    /// Whether `dest` listed a counted copy, at its exact length, of every
    /// live chunk of the kept versions.
    pub(crate) fn covers(&self, dest: i64) -> Result<bool> {
        let db = self.db()?;
        db.execute_batch("DELETE FROM Short; DELETE FROM Absent")?;
        if db.execute(SHORT, [dest])? == 0 {
            return Ok(true);
        }
        db.execute(ABSENT, [dest])?;
        Ok(false)
    }

    /// The names missing from the last coverage or orphan check.
    pub(crate) fn absent(&self, after: i64) -> Result<Vec<PackToCheck>> {
        let db = self.db()?;
        let mut stmt = db.prepare_cached(ABSENT_PAGE)?;
        Ok(stmt
            .query_map([after], |r| {
                Ok(PackToCheck {
                    id: r.get(0)?,
                    hash: PackHash::from_bytes(r.get(1)?),
                    len: u64::from(r.get::<_, u32>(2)?),
                    recorded_gen: None,
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
    }
}

impl PlannedPrune {
    /// Take the copies that `dest` listed as the checked ones, and every
    /// accepted loss as accepted there.
    pub(crate) fn use_listing(&self, listing: &PackListing, dest: i64) -> Result<()> {
        self.conn.execute(
            "ATTACH DATABASE ?1 AS pack_listing",
            [catalog_uri(listing.file.path(), "?mode=ro")],
        )?;
        self.conn.execute(
            "INSERT OR IGNORE INTO mark.CheckedCopies
             SELECT pc.dest_id, pc.pack_id FROM PackCopies AS pc CROSS JOIN Packs AS p USING (pack_id)
             CROSS JOIN pack_listing.Listed AS i
                ON i.dest_id = pc.dest_id AND i.hash = p.hash AND i.len = p.len
             WHERE pc.dest_id = ?1 AND pc.state IN ('uploaded', 'verified')",
            [dest],
        )?;
        self.conn.execute(
            "INSERT OR IGNORE INTO mark.Accepted SELECT ?1, chunk_id FROM LostChunks",
            [dest],
        )?;
        Ok(self.conn.execute_batch("DETACH DATABASE pack_listing")?)
    }
}

#[test]
fn only_a_counted_pack_still_on_record_releases_the_earlier_ones() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
    let db = Connection::open(catalog.db_path())?;
    db.execute_batch(
        "INSERT INTO Destinations(kind,target,ident) VALUES('filesystem','/disk',zeroblob(16));
         INSERT INTO Packs(hash,len,body_len) VALUES(zeroblob(32),64,48);
         INSERT INTO PackCopies(pack_id,dest_id,state,recorded_gen) VALUES(1,1,'verified',1);",
    )?;
    let listing = PackListing::new(&catalog, dir.path())?;
    let image = Connection::open_in_memory()?;
    image.execute_batch(
        "ATTACH ':memory:' AS c;
         CREATE TABLE c.Packs(pack_id INTEGER PRIMARY KEY, hash BLOB);
         INSERT INTO c.Packs VALUES(1,zeroblob(32)),(2,randomblob(32)),(3,randomblob(32));
         CREATE TABLE c.PackCopies(pack_id,dest_id,state);
         INSERT INTO c.PackCopies VALUES(1,2,'uploaded'),(2,1,'retiring');
         CREATE TABLE LivePackEntries(chunk_id,pack_id);
         INSERT INTO LivePackEntries VALUES(11,2),(11,1),(11,3);",
    )?;
    let pins = || -> Result<i64> {
        listing.remember_head(&image)?;
        Ok(listing
            .db()?
            .query_one("SELECT count(*) FROM HeadPins", [], |r| r.get(0))?)
    };
    assert_eq!(pins()?, 1);
    db.execute("UPDATE PackCopies SET state='retiring', retired_gen=2", [])?;
    assert_eq!(pins()?, 1);
    db.execute("UPDATE PackCopies SET state='deleted'", [])?;
    assert_eq!(pins()?, 3);
    listing.expire()?;
    db.execute(
        "UPDATE PackCopies SET state='uploaded', retired_gen=NULL",
        [],
    )?;
    assert_eq!(pins()?, 1);
    Ok(())
}

#[test]
fn two_hundred_images_pin_one_pack_once() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
    let listing = PackListing::new(&catalog, dir.path())?;
    let image = Connection::open_in_memory()?;
    image.execute_batch(
        "ATTACH ':memory:' AS c;
        CREATE TABLE c.Packs AS SELECT 1 pack_id,zeroblob(32) hash,10 len;
        CREATE TABLE c.Destinations AS SELECT 1 dest_id,zeroblob(16) ident;
        CREATE TABLE c.PackCopies AS SELECT 1 pack_id,1 dest_id,1 recorded_gen,'uploaded' state;
        CREATE TABLE LivePackEntries AS WITH RECURSIVE ids(n) AS
        (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<1000)
        SELECT n chunk_id,1 pack_id FROM ids;",
    )?;
    let pages = || {
        listing
            .db()?
            .query_one("PRAGMA page_count", [], |r| r.get::<_, i64>(0))
            .map_err(anyhow::Error::from)
    };
    let before = pages()?;
    for _ in 1..=200 {
        listing.remember_head(&image)?;
    }
    assert_eq!(
        listing
            .db()?
            .query_one("SELECT count(*) FROM HeadPins", [], |r| r.get::<_, i64>(0))?,
        1
    );
    assert_eq!(pages()?, before, "repeated images grew pack scratch");
    Ok(())
}

#[test]
fn the_listing_proof_uses_indexes_and_a_failed_listing_is_not_complete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
    let listing = PackListing::new(&catalog, dir.path())?;
    // The view builds the distinct set of live chunks once. Every chunk of it
    // is looked up by indexes.
    let lookup = SHORT.replace("catalog.LiveChunks", "catalog.Chunks");
    crate::db::sqlite::assert_indexed_queries(
        &*listing.db()?,
        [lookup.as_str(), ABSENT, ABSENT_PAGE, UNLISTED].map(|sql| (sql, sql)),
    )?;
    let hash = PackHash::from_bytes([1; 32]);
    for complete in [true, false] {
        listing.begin(1)?;
        listing.note(1, hash, 7)?;
        listing.end(1, complete)?;
        assert_eq!(listing.complete(1)?, complete);
        assert!(!listing.complete(2)?);
        listing.expire()?;
        assert!(!listing.complete(1)?);
    }
    Ok(())
}
