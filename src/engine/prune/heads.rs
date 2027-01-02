//! Prove both retained format-1 publications before dispatching any head intent.
use super::{
    Context as PruneContext, Outlet, delete,
    line::{self, Head},
    preflight::history,
};
use crate::{
    db::sqlite::{Destination, PackListing, SqliteCatalog},
    engine::format1::{CatalogImages, ReadCredential},
    format1::object_name::HeadName,
    storage::{BlobStore, ObjectKey, PackHash, Store, format1::Stamp},
    utils::hash::BlobDigest,
};
use anyhow::{Context, Result, anyhow, ensure};
use rusqlite::{Connection, params};
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
};

// A scan still judges every name. Once a site's proof is complete, no
// later scan in this pass may silently expand the set it protects.
type Index = Arc<Mutex<Connection>>;
#[derive(Default)]
struct Pass {
    sites: BTreeMap<i64, Index>,
    collecting: Option<i64>,
    unexpected: Option<String>,
    /// Heads on the line that this pass read and authenticated, with what a
    /// bucket listing showed of their bytes. Without it, each delete would
    /// read all the heads that are left.
    judged: HashMap<(i64, String), (Option<Stamp>, Head)>,
}

/// Past this many, a scan reads the others again.
const JUDGED: usize = 1 << 16;

tokio::task_local! {
    static PROOFS: RefCell<Pass>;
}

pub(super) async fn in_pass<T>(pass: impl Future<Output = T>) -> T {
    PROOFS.scope(RefCell::default(), pass).await
}

/// What this pass judged at a name, if `same` says that it stands for the
/// bytes there now.
pub(super) fn judged(
    dest: i64,
    name: &str,
    same: impl FnOnce(Option<&Stamp>, &Head) -> bool,
) -> Option<Head> {
    PROOFS
        .try_with(|pass| {
            let pass = pass.borrow();
            let (stamp, head) = pass.judged.get(&(dest, name.to_owned()))?;
            same(stamp.as_ref(), head).then_some(*head)
        })
        .ok()
        .flatten()
}

/// Only a head on the line: that is never taken back while the lock is held.
pub(super) fn remember(dest: i64, name: &str, stamp: Option<Stamp>, head: Head) {
    let _ = PROOFS.try_with(|pass| {
        let mut pass = pass.borrow_mut();
        let name = (dest, name.to_owned());
        if head.ancestor && (pass.judged.len() < JUDGED || pass.judged.contains_key(&name)) {
            pass.judged.insert(name, (stamp, head));
        }
    });
}

// The history listing still has this name. It supplies no witness or pin.
pub(super) fn excluded(dest: i64, name: &str, decided: bool) -> Result<()> {
    let Ok(Some(index)) = PROOFS.try_with(|pass| pass.borrow().sites.get(&dest).cloned()) else {
        return Ok(());
    };
    let db = index
        .lock()
        .map_err(|_| anyhow!("Head proof unavailable"))?;
    // History can confirm a name alone. Exclusion must never replace the
    // authenticated bytes that justified a delete in this pass.
    if db.query_one(
        "SELECT EXISTS(SELECT 1 FROM Observed WHERE name=?)",
        [name],
        |r| r.get::<_, bool>(0),
    )? {
        return unexpected(name);
    }
    if PROOFS.with(|pass| pass.borrow().collecting == Some(dest)) {
        db.execute(
            "INSERT OR IGNORE INTO Excluded VALUES(?,?)",
            params![name, decided],
        )?;
    }
    if !db.query_one(
        "SELECT EXISTS(SELECT 1 FROM Excluded WHERE name=? AND decided=?)",
        params![name, decided],
        |r| r.get::<_, bool>(0),
    )? {
        return unexpected(name);
    }
    check_pass()
}

pub(super) fn check_seen(dest: i64, name: &str, digest: Option<[u8; 32]>) -> Result<()> {
    let Ok(Some(index)) = PROOFS.try_with(|pass| pass.borrow().sites.get(&dest).cloned()) else {
        return Ok(());
    };
    let db = index
        .lock()
        .map_err(|_| anyhow!("Head proof unavailable"))?;
    if PROOFS.with(|pass| pass.borrow().collecting == Some(dest)) {
        if let Some(hash) = digest {
            db.prepare_cached("INSERT OR IGNORE INTO Observed VALUES(?,?)")?
                .execute(params![name, hash])?;
        }
        return Ok(());
    }
    let known = db
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM Heads h WHERE h.name=?1
        AND (?2 IS NULL OR h.digest=?2))
        OR (?2 IS NULL AND EXISTS(SELECT 1 FROM Excluded WHERE name=?1))",
        )?
        .query_one(params![name, digest], |r| r.get::<_, bool>(0))?;
    if !known {
        return unexpected(name);
    }
    check_pass()
}

fn unexpected(name: &str) -> Result<()> {
    PROOFS.with(|pass| {
        pass.borrow_mut()
            .unexpected
            .get_or_insert_with(|| name.into());
    });
    check_pass()
}

// A failed version recheck may park just one intent. Never let another
// request use the old proof, even if the new head has vanished again.
pub(super) fn check_pass() -> Result<()> {
    if let Ok(Some(name)) = PROOFS.try_with(|pass| pass.borrow().unexpected.clone()) {
        return Err(line::StopsHere::new("Unproved head appeared at", &name).into());
    }
    Ok(())
}

#[derive(Debug, Default)]
pub(crate) struct HeadCleanupReport {
    pub dest_id: i64,
    pub removed: u64,
    pub kept_witnesses: u64,
    pub kept_invalid: u64,
    invalid_keys: Vec<String>,
    pub kept_newer: u64,
    pub deferred: u64,
    pub pending_version: bool,
    pub unbound: delete::Unbound,
    pub reason: Option<String>,
    pub publication_requested: bool,
    /// The reason concerns this destination alone (`line::StopsHere`).
    pub stops_here: bool,
    proof: Option<Proof>,
    headless_marker: Option<[u8; 16]>,
}
/// A retained catalog lacks a counted copy of a live chunk, or the seal of a
/// version, at its destination.
#[derive(Debug)]
struct Uncovered(String);

impl std::fmt::Display for Uncovered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Uncovered {}

#[derive(Debug)]
pub(super) struct Proof {
    listing: Option<PackListing>,
    db: Index,
    directory: tempfile::TempDir,
    ident: [u8; 16],
    pair: Vec<(u64, [u8; 32])>,
}
const INDEX_SCHEMA:&str="CREATE TABLE Heads(name TEXT PRIMARY KEY,gen INTEGER UNIQUE,digest BLOB,manifest BLOB,len INTEGER,commitment BLOB,certificate BLOB,ancestor INTEGER NOT NULL) WITHOUT ROWID;
 CREATE TABLE Objects(name TEXT,kind TEXT,hash BLOB,len INTEGER,PRIMARY KEY(name,kind,hash)) WITHOUT ROWID;
 CREATE TABLE Presence(id INTEGER PRIMARY KEY,kind TEXT NOT NULL,name TEXT NOT NULL,hash BLOB NOT NULL,len INTEGER NOT NULL CHECK(len>=0),UNIQUE(kind,name,hash));
 CREATE TABLE Checked(kind TEXT,hash BLOB,len INTEGER,PRIMARY KEY(kind,hash,len)) WITHOUT ROWID;
 CREATE TABLE Previous(name TEXT PRIMARY KEY,refused INTEGER NOT NULL) WITHOUT ROWID;
 CREATE TABLE Retained(name TEXT PRIMARY KEY) WITHOUT ROWID;
 CREATE TABLE Swept(name TEXT PRIMARY KEY) WITHOUT ROWID;
 CREATE TABLE Excluded(name TEXT PRIMARY KEY,decided INTEGER NOT NULL) WITHOUT ROWID;
 CREATE TABLE Observed(name TEXT,digest BLOB,PRIMARY KEY(name,digest)) WITHOUT ROWID;
 CREATE TABLE Packs(hash BLOB PRIMARY KEY) WITHOUT ROWID;
 CREATE TABLE PresentChunks(id INTEGER PRIMARY KEY);
 CREATE TABLE PresentPacks(id INTEGER PRIMARY KEY);
 CREATE TABLE Losses(id INTEGER PRIMARY KEY,witnesses INTEGER NOT NULL);
 CREATE TABLE Gaps(id INTEGER PRIMARY KEY);";
impl Proof {
    fn new(ctx: &PruneContext<'_>, at: &Outlet<'_>, pair: Vec<(u64, [u8; 32])>) -> Result<Self> {
        let directory = tempfile::tempdir_in(ctx.scratch.directory())?;
        let db = Connection::open(directory.path().join("proof"))?;
        db.execute_batch(
            "PRAGMA journal_mode=OFF;PRAGMA synchronous=OFF;PRAGMA cache_size=-2048;",
        )?;
        db.execute_batch(INDEX_SCHEMA)?;
        Ok(Self {
            listing: None,
            db: Arc::new(Mutex::new(db)),
            directory,
            ident: at.ident,
            pair,
        })
    }
    fn db(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.db
            .lock()
            .map_err(|_| anyhow!("Head proof unavailable"))
    }
    fn head(row: &rusqlite::Row<'_>) -> Result<Head> {
        Ok(Head {
            name: HeadName::parse(row.get_ref(0)?.as_str()?)?,
            digest: row.get(1)?,
            manifest: BlobDigest {
                hash: row.get(2)?,
                len: u64::try_from(row.get::<_, i64>(3)?)?,
            },
            commitment: blake3::Hash::from_bytes(row.get(4)?),
            certificate: blake3::Hash::from_bytes(row.get(5)?),
            ancestor: row.get(6)?,
        })
    }
    fn page(&self, after: u64, below: u64) -> Result<Vec<Head>> {
        let db = self.db()?;
        let mut q=db.prepare_cached("SELECT name,digest,manifest,len,commitment,certificate,ancestor FROM Heads WHERE gen>? AND gen<? ORDER BY gen LIMIT 128")?;
        q.query_and_then(
            params![i64::try_from(after)?, i64::try_from(below)?],
            Self::head,
        )?
        .collect()
    }
    // The tip fence also walks the line. A head that vanishes between
    // that walk and this one has no deletion proof.
    fn begin_scan(&self, dest: i64) {
        let _ = PROOFS.try_with(|pass| {
            let mut pass = pass.borrow_mut();
            pass.sites.insert(dest, self.db.clone());
            pass.collecting = Some(dest);
        });
    }

    fn end_scan(&self) -> Result<()> {
        let _ = PROOFS.try_with(|pass| pass.borrow_mut().collecting = None);
        let db = self.db()?;
        let mut missing = db.prepare(
            "SELECT name FROM Observed o WHERE NOT EXISTS(
            SELECT 1 FROM Heads h WHERE h.name=o.name AND h.digest=o.digest) LIMIT 1",
        )?;
        if let Some(row) = missing.query([])?.next()? {
            return Err(line::StopsHere::new(
                "Head changed or disappeared at",
                row.get_ref(0)?.as_str()?,
            )
            .into());
        }
        Ok(())
    }

    fn remember_prior(&self, catalog: &SqliteCatalog, at: &Outlet<'_>) -> Result<()> {
        let mut cursor = None;
        loop {
            let rows = catalog.delete_intents_name_page(
                at.ident,
                cursor
                    .as_ref()
                    .map(|(n, id): &(String, i64)| ("head", n.as_str(), *id)),
                128,
            )?;
            let mut more = false;
            for row in rows {
                if !matches!(row.key, ObjectKey::Format1Head(_)) {
                    break;
                }
                self.db()?.execute(
                    "INSERT INTO Previous VALUES(?,?)",
                    params![
                        row.name,
                        (row.started || row.reason.is_some()) && !row.confirmed
                    ],
                )?;
                cursor = Some((row.name, row.id));
                more = true;
            }
            if !more {
                break;
            }
        }
        Ok(())
    }
    fn covered(&self, catalog: &SqliteCatalog, at: &Outlet<'_>, h: Head) -> Result<()> {
        let db = self.db()?;
        let name = h.name.to_string();
        db.execute(
            "INSERT INTO Heads VALUES(?,?,?,?,?,?,?,?)",
            params![
                name,
                i64::try_from(h.name.generation.get())?,
                h.digest,
                h.manifest.hash,
                i64::try_from(h.manifest.len)?,
                h.commitment.as_bytes(),
                h.certificate.as_bytes(),
                h.ancestor
            ],
        )?;
        // Only a retained head must be covered (§8). The coverage of an old
        // head goes when its delete settles; its objects are not pinned here.
        if !self.pair.contains(&(h.name.generation.get(), h.digest)) {
            return Ok(());
        }
        Self::cover_objects(&db, catalog, at, h)
    }
    fn cover_objects(
        db: &Connection,
        catalog: &SqliteCatalog,
        at: &Outlet<'_>,
        h: Head,
    ) -> Result<()> {
        catalog.prune_objects(at.dest_id, h.name, h.manifest, |object| {
            Self::cover(db, h, &object)
        })
    }
    fn cover(db: &Connection, h: Head, object: &ObjectKey) -> Result<()> {
        let (kind, d) = Self::catalog_object(object)?;
        db.prepare_cached("INSERT OR IGNORE INTO Objects VALUES(?,?,?,?)")?
            .execute(params![
                h.name.to_string(),
                kind,
                d.hash,
                i64::try_from(d.len)?
            ])?;
        Ok(())
    }
    fn catalog_object(object: &ObjectKey) -> Result<(&'static str, BlobDigest)> {
        match object {
            ObjectKey::CatalogManifest(d) => Ok(("manifest", *d)),
            ObjectKey::CatalogPiece(d) => Ok(("piece", *d)),
            _ => anyhow::bail!("Invalid catalog object"),
        }
    }
    // Read the actual map. A sweep can remove a given-up head's piece
    // from CatalogObjects while the manifest is still locked.
    async fn mapped_pieces(
        &self,
        site: &crate::engine::format1::Destination,
        ctx: &PruneContext<'_>,
        h: Head,
    ) -> Result<Vec<ObjectKey>> {
        let selected = site.retained_head(h.name, h.digest).await?;
        let credential = Self::credential(ctx, h).with_context(|| {
            format!(
                "Cannot open the manifest of {}. Retry prune at a terminal \
                 with the recovery words to check this catalog",
                h.name
            )
        })?;
        let pieces = Box::pin(site.manifest_pieces(&selected, credential, ctx.scratch.directory(), Some(self.directory.path())))
            .await?
            .with_context(|| format!("The manifest of {} is missing or damaged. Check access and restore the original object from a trusted copy before retrying prune", h.name))?;
        Self::note_checked(&*self.db()?, "manifest", h.manifest)?;
        Ok(pieces.into_iter().map(ObjectKey::CatalogPiece).collect())
    }
    /// What opens the catalog of `h`: a writer opens those of its own term.
    fn credential<'a>(ctx: &'a PruneContext<'_>, h: Head) -> Result<ReadCredential<'a>> {
        if h.name.directory.term == ctx.key.term() {
            return Ok(ReadCredential::Writer(ctx.key));
        }
        ctx.prior
            .context(super::EARLIER_TERM)?
            .read(&ctx.recorder.lock.read_catalog()?, ctx.name)
    }
    fn object(row: &rusqlite::Row<'_>) -> Result<(ObjectKey, BlobDigest)> {
        let d = BlobDigest {
            hash: row.get(2)?,
            len: u64::try_from(row.get::<_, i64>(3)?)?,
        };
        let key = match row.get_ref(0)?.as_str()? {
            "head" => ObjectKey::Format1Head(HeadName::parse(row.get_ref(1)?.as_str()?)?.into()),
            "manifest" => ObjectKey::CatalogManifest(d),
            "piece" => ObjectKey::CatalogPiece(d),
            _ => anyhow::bail!("Unexpected closure object"),
        };
        Ok((key, d))
    }
    fn presence_page(&self, after: i64) -> Result<Vec<(i64, ObjectKey, BlobDigest)>> {
        let db = self.db()?;
        let mut q = db.prepare_cached(
            "SELECT kind,name,hash,len,id FROM Presence WHERE id>? ORDER BY id LIMIT 128",
        )?;
        q.query_and_then([after], |r| {
            let (key, digest) = Self::object(r)?;
            Ok((r.get(4)?, key, digest))
        })?
        .collect()
    }
    async fn lost(&self, at: &Outlet<'_>, h: Head) -> Result<bool> {
        let mut cursor = (String::new(), Vec::new());
        loop {
            let page = {
                let db = self.db()?;
                let mut q=db.prepare_cached("SELECT kind,name,hash,len FROM Objects WHERE name=?1 AND (kind,hash)>(?2,?3) ORDER BY kind,hash LIMIT 128")?;
                q.query_and_then(
                    params![h.name.to_string(), cursor.0, cursor.1],
                    Self::object,
                )?
                .collect::<Result<Vec<_>>>()?
            };
            if page.is_empty() {
                return Ok(false);
            }
            for (key, digest) in page {
                cursor = (
                    if matches!(key, ObjectKey::CatalogPiece(_)) {
                        "piece"
                    } else {
                        "manifest"
                    }
                    .into(),
                    digest.hash.into(),
                );
                if matches!(
                    crate::storage::check_object(at.store, &key, digest).await?,
                    crate::storage::BlobCopy::Gone | crate::storage::BlobCopy::Damaged
                ) {
                    return Ok(true);
                }
            }
        }
    }
    async fn open_image(
        &self,
        site: &crate::engine::format1::Destination,
        ctx: &PruneContext<'_>,
        h: Head,
    ) -> Result<crate::format1::image::ImagePair> {
        let selected = site.retained_head(h.name, h.digest).await?;
        let opened = Box::pin(site.open_catalog_for_prune(
            &selected,
            Self::credential(ctx, h)?,
            ctx.scratch.directory(),
            &self.directory,
        ))
        .await?;
        let CatalogImages::Both(pair) = opened.images else {
            anyhow::bail!("Cannot read both retained catalog images")
        };
        let name = h.name.to_string();
        let db = self.db()?;
        for p in opened.pieces {
            ensure!(db.query_one("SELECT EXISTS(SELECT 1 FROM Objects WHERE name=? AND kind='piece' AND hash=? AND len=?)",params![name,p.hash,i64::try_from(p.len)?],|r|r.get::<_,bool>(0))?,"CatalogObjects lacks a piece of {name}");
            Self::note_checked(&db, "piece", p)?;
        }
        Self::note_checked(&db, "manifest", h.manifest)?;
        Ok(pair)
    }
    async fn keep(
        &self,
        site: &crate::engine::format1::Destination,
        ctx: &PruneContext<'_>,
        at: &Outlet<'_>,
        h: Head,
        witness: bool,
        listing: Option<&PackListing>,
    ) -> Result<()> {
        let pair = Box::pin(self.open_image(site, ctx, h)).await?;
        let db = self.db()?;
        let name = h.name.to_string();
        let image = pair.checked_rows();
        if self.pair.contains(&(h.name.generation.get(), h.digest)) {
            Self::prove_image(&db, image, at, h, listing)?;
        } else if let Some(index) = &self.listing {
            index.remember_head(image)?;
        }
        if witness {
            let mut add=db.prepare_cached("INSERT INTO Losses VALUES(?,1) ON CONFLICT(id) DO UPDATE SET witnesses=witnesses+1")?;
            for row in pair.accepted_losses()?.rows() {
                add.execute([row?.0])?;
            }
        }
        db.execute("INSERT INTO Presence(kind,name,hash,len) SELECT kind,'',hash,len FROM Objects WHERE name=?1
                    ON CONFLICT(kind,name,hash) DO UPDATE SET len=CASE WHEN len=excluded.len THEN len ELSE -1 END",[&name])?;
        Self::retain_head(&db, h)
    }

    fn retain_head(db: &Connection, h: Head) -> Result<()> {
        let name = h.name.to_string();
        db.execute(
            "INSERT INTO Presence(kind,name,hash,len) VALUES('head',?,?,?)",
            params![
                name,
                h.digest,
                i64::try_from(crate::format1::head::HEAD_LEN)?
            ],
        )?;
        db.execute("INSERT INTO Retained VALUES(?)", [name])?;
        Ok(())
    }

    fn prove_image(
        db: &Connection,
        image: &Connection,
        at: &Outlet<'_>,
        h: Head,
        listing: Option<&PackListing>,
    ) -> Result<()> {
        let name = h.name.to_string();
        // A destination number is local to the image. Its persistent identity is the marker.
        let dest: i64 = image.query_one(
            "SELECT dest_id FROM c.Destinations WHERE ident=?",
            [at.ident],
            |r| r.get(0),
        )?;
        let gaps="SELECT l.chunk_id FROM LiveChunks l WHERE NOT EXISTS(
            SELECT 1 FROM LivePackEntries e CROSS JOIN c.PackCopies pc USING(pack_id)
            WHERE e.chunk_id=l.chunk_id AND pc.dest_id=?1 AND pc.recorded_gen<=?2 AND pc.state IN ('uploaded','verified'))";
        // A partial version cannot have a complete-version receipt. Its missing
        // chunks enter Gaps below, where both acknowledgments and the current
        // catalog must agree. The query still requires seals for other versions.
        // In version order, an affected entry covers an unsealed version when
        // the furthest end among the entries that began by then reaches it.
        let missing_seal=format!("WITH gaps AS MATERIALIZED ({gaps}), affected AS MATERIALIZED (
            SELECT content_id FROM c.Contents WHERE form=1 AND chunk_id IN (SELECT chunk_id FROM gaps)
            UNION SELECT content_id FROM LiveContentChunks WHERE chunk_id IN (SELECT chunk_id FROM gaps)
        ), sets AS MATERIALIZED (
            SELECT DISTINCT set_id FROM c.AttributeContents WHERE content_id IN affected
        ), places AS (
            SELECT l.first_kept AS at,0 AS unsealed,l.last
            FROM LiveEntries l CROSS JOIN n.Entries e USING(entry_id)
            WHERE e.content_id IN affected OR e.attrs_id IN sets
            UNION ALL
            SELECT v.version_id,1,NULL FROM Completed v WHERE NOT EXISTS(
                SELECT 1 FROM c.HeldVersions hv
                WHERE hv.version_id=v.version_id AND hv.dest_id=?1 AND hv.seal_gen<=?2)
        ) SELECT EXISTS(SELECT 1 FROM (
            SELECT at,unsealed,max(last) OVER (ORDER BY at,unsealed ROWS UNBOUNDED PRECEDING) AS reach
            FROM places) WHERE unsealed AND (reach IS NULL OR reach<at))");
        let generation = i64::try_from(h.name.generation.get())?;
        ensure!(
            !image.query_one(&missing_seal, params![dest, generation], |r| r
                .get::<_, bool>(0))?,
            Uncovered(format!("A retained version lacks a seal at {name}"))
        );
        let mut packs = image.prepare(
            // The live locations are ordered by chunk: read them once.
            "SELECT DISTINCT p.hash FROM LivePackEntries l CROSS JOIN c.PackCopies pc USING(pack_id)
            CROSS JOIN c.Packs p USING(pack_id)
            WHERE pc.dest_id=?1 AND (pc.state IN ('uploaded','verified') OR (pc.state='retiring' AND
            EXISTS(SELECT 1 FROM c.LostChunks a WHERE a.chunk_id=l.chunk_id)))",
        )?;
        let mut add = db.prepare_cached("INSERT OR IGNORE INTO Packs VALUES(?)")?;
        for hash in packs.query_map([dest], |r| r.get::<_, [u8; 32]>(0))? {
            add.execute([hash?])?;
        }
        if let Some(listing) = listing {
            Self::listed_locations(db, image, at.dest_id, generation, listing)?;
        }
        let mut gaps = image.prepare(gaps)?;
        for id in gaps.query_map(params![dest, generation], |r| r.get::<_, i64>(0))? {
            db.execute("INSERT OR IGNORE INTO Gaps VALUES(?)", [id?])?;
        }
        Ok(())
    }

    fn listed_locations(
        db: &Connection,
        image: &Connection,
        dest: i64,
        generation: i64,
        listing: &PackListing,
    ) -> Result<()> {
        db.execute_batch("DELETE FROM PresentChunks; DELETE FROM PresentPacks")?;
        let mut packs = image.prepare("SELECT pack_id,hash,len FROM c.Packs")?;
        let mut rows = packs.query([])?;
        let mut add = db.prepare_cached("INSERT INTO PresentPacks VALUES(?)")?;
        while let Some(row) = rows.next()? {
            if listing.counted_here(dest, row.get(1)?, row.get(2)?)? {
                add.execute([row.get::<_, i64>(0)?])?;
            }
        }
        let mut locations = image.prepare("SELECT chunk_id,pack_id FROM LivePackEntries")?;
        let mut cover = db.prepare_cached(
            "INSERT OR IGNORE INTO PresentChunks SELECT ?1 WHERE ?2 IN PresentPacks",
        )?;
        for row in locations.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
            let (chunk, pack) = row?;
            cover.execute([chunk, pack])?;
        }
        // Require the new map for an old chunk even when the damaged
        // original still lists at full length. New chunks alone cost nothing.
        let mut replacement = db.prepare_cached(
            "INSERT OR IGNORE INTO Gaps SELECT ?2 WHERE ?1 NOT IN PresentPacks AND ?2 IN PresentChunks",
        )?;
        listing.newer_locations(dest, generation, |pack, chunk| {
            replacement.execute(params![pack, chunk])?;
            Ok(())
        })?;
        let mut live = image.prepare("SELECT chunk_id FROM LiveChunks")?;
        let mut gap = db
            .prepare_cached("INSERT OR IGNORE INTO Gaps SELECT ?1 WHERE ?1 NOT IN PresentChunks")?;
        for id in live.query_map([], |r| r.get::<_, i64>(0))? {
            gap.execute([id?])?;
        }
        Ok(())
    }
    fn note_checked(db: &Connection, kind: &str, object: BlobDigest) -> Result<()> {
        db.prepare_cached("INSERT OR IGNORE INTO Checked VALUES(?,?,?)")?
            .execute(params![kind, object.hash, i64::try_from(object.len)?])?;
        Ok(())
    }
    /// Every head that may go is on the recorded line, or none goes: also
    /// before the deletes that a stopped prune left on record.
    fn recorded_line(&self, catalog: &SqliteCatalog, at: &Outlet<'_>, older: u64) -> Result<()> {
        let mut after = 0;
        loop {
            let page = self.page(after, older)?;
            if page.is_empty() {
                return Ok(());
            }
            for h in page {
                after = h.name.generation.get();
                line::check_recorded(catalog, at.dest_id, &h)?;
            }
        }
    }
    /// R2 tells of a bucket lock only when it refuses the delete, so any older
    /// head may be one that stays (format §8). Read the catalog objects of all
    /// of them by their hash before the first delete is sent. What the pair
    /// shares with them was read when its images were opened: only the
    /// objects the pair no longer needs are read here.
    async fn check_older(
        &self,
        catalog: &SqliteCatalog,
        at: &Outlet<'_>,
        older: u64,
    ) -> Result<()> {
        let mut after = 0;
        loop {
            let page = self.page(after, older)?;
            if page.is_empty() {
                return Ok(());
            }
            for h in page {
                after = h.name.generation.get();
                let refused = self.db()?.query_one(
                    "SELECT EXISTS(SELECT 1 FROM Previous WHERE name=? AND refused)",
                    [h.name.to_string()],
                    |r| r.get::<_, bool>(0),
                )?;
                let r2 = matches!(at.store,Store::S3(s) if s.prunes_r2());
                if (!r2 && !refused)
                    || self.swept(h)?
                    || self.retained(&ObjectKey::Format1Head(h.name.into()))?
                {
                    continue;
                }
                let proved = async {
                    let mut objects = Vec::new();
                    catalog.prune_objects(at.dest_id, h.name, h.manifest, |key| {
                        objects.push(key);
                        Ok(())
                    })?;
                    // Prove all bytes now. Only a fresh refusal makes this
                    // a retained image; open it then, from checked pieces.
                    if let Some(key) = self.check_closure(at, &objects).await? {
                        anyhow::bail!("{key} is missing");
                    }
                    anyhow::Ok(())
                };
                proved.await.with_context(|| {
                    format!(
                        "no old head is deleted here: a lock or refusal may keep {}, \
                         whose catalog is not proved",
                        h.name
                    )
                })?;
            }
        }
    }
    async fn check_closure<'a>(
        &self,
        at: &Outlet<'_>,
        objects: &'a [ObjectKey],
    ) -> Result<Option<&'a ObjectKey>> {
        for key in objects {
            let (kind, digest) = Self::catalog_object(key)?;
            if self.db()?.query_one(
                "SELECT EXISTS(SELECT 1 FROM Checked WHERE kind=? AND hash=? AND len=?)",
                params![kind, digest.hash, i64::try_from(digest.len)?],
                |r| r.get::<_, bool>(0),
            )? {
                continue;
            }
            let scratch = crate::storage::spool::Scratch::new(self.directory.path());
            match crate::storage::read_object(at.store, key, digest, &scratch).await? {
                crate::storage::BlobCopy::Blob(bytes) => {
                    let dir = self.directory.path();
                    let path = if matches!(key, ObjectKey::CatalogPiece(_)) {
                        dir.join(hex::encode(digest.hash))
                    } else {
                        crate::engine::format1::manifest_path(dir, digest)
                    };
                    bytes.write_to(&mut std::fs::File::create_new(path)?)?;
                }
                crate::storage::BlobCopy::Unread(e) => {
                    return Err(e.context(format!("Cannot read {key}")));
                }
                crate::storage::BlobCopy::Gone => return Ok(Some(key)),
                crate::storage::BlobCopy::Damaged => anyhow::bail!("{key} is damaged"),
            }
            Self::note_checked(&*self.db()?, kind, digest)?;
        }
        Ok(None)
    }
    pub(super) fn retained(&self, key: &ObjectKey) -> Result<bool> {
        let ObjectKey::Format1Head(path) = key else {
            anyhow::bail!("not a head")
        };
        Ok(self.db()?.query_one(
            "SELECT EXISTS(SELECT 1 FROM Retained WHERE name=?)",
            [path.as_str()],
            |r| r.get(0),
        )?)
    }
    fn swept(&self, h: Head) -> Result<bool> {
        Ok(self.db()?.query_one(
            "SELECT EXISTS(SELECT 1 FROM Swept WHERE name=?)",
            [h.name.to_string()],
            |r| r.get(0),
        )?)
    }

    // A decision may have let an earlier sweep remove the manifest or
    // a piece. An ordinary miss can hide a version behind a delete marker.
    async fn check_decided(
        &self,
        at: &Outlet<'_>,
        h: Head,
        versioned: bool,
        missing: &ObjectKey,
    ) -> Result<()> {
        if versioned && let Store::S3(s3) = at.store {
            ensure!(
                s3.archive_version(missing).await?.is_none(),
                "A version of {missing} remains"
            );
        }
        self.db()?
            .execute("INSERT INTO Swept VALUES(?)", [h.name.to_string()])?;
        Ok(())
    }

    async fn check_map(
        &self,
        site: &crate::engine::format1::Destination,
        ctx: &PruneContext<'_>,
        at: &Outlet<'_>,
        h: Head,
        decided: bool,
        versioned: bool,
    ) -> Result<Option<Vec<ObjectKey>>> {
        use crate::storage::{BlobCopy, check_object};
        if decided {
            let key = ObjectKey::CatalogManifest(h.manifest);
            match check_object(at.store, &key, h.manifest).await? {
                BlobCopy::Gone => {
                    self.check_decided(at, h, versioned, &key).await?;
                    return Ok(None);
                }
                BlobCopy::Blob(()) => {}
                BlobCopy::Damaged => {
                    anyhow::bail!("{key} is damaged. Remove head {} by hand.", h.name)
                }
                BlobCopy::Unread(e) => return Err(e.context(format!("Cannot read {key}"))),
            }
        }
        let objects = self.mapped_pieces(site, ctx, h).await?;
        if let Some(key) = self.check_closure(at, &objects).await? {
            ensure!(decided, "{key} is missing");
            self.check_decided(at, h, versioned, key).await?;
            return Ok(None);
        }
        Ok(Some(objects))
    }

    async fn keep_locked(
        &self,
        site: &crate::engine::format1::Destination,
        ctx: &PruneContext<'_>,
        at: &Outlet<'_>,
        catalog: &SqliteCatalog,
        older: u64,
        qualified: Option<&delete::Qualified<'_>>,
    ) -> Result<()> {
        let mut after = 0;
        let mut failed = None;
        let decided: std::collections::BTreeSet<_> = catalog
            .given_up_heads()?
            .into_iter()
            .filter(|d| d.marker == at.ident)
            .map(|d| d.key.to_string())
            .collect();
        loop {
            let page = self.page(after, older)?;
            if page.is_empty() {
                break;
            }
            for h in page {
                after = h.name.generation.get();
                // A cancelled send, like recovery at another destination,
                // can leave a signed ancestor without local coverage.
                if h.ancestor {
                    catalog.check_ancestor_receipt(at.dest_id, h.name, h.digest, h.manifest)?;
                }
                let recorded = catalog.prune_manifest_recorded(at.dest_id, after)?;
                let decided = decided.contains(&h.name.to_string());
                if recorded && (h.ancestor || decided) {
                    catalog.check_prune_manifest(at.dest_id, h.name, h.manifest)?;
                }
                let rebuild = h.ancestor && !recorded;
                if (decided || rebuild)
                    && let Some(objects) = self
                        .check_map(site, ctx, at, h, decided, qualified.is_some())
                        .await
                        .with_context(|| {
                            format!(
                                "no old head is deleted here: the catalog of {} is not proved",
                                h.name
                            )
                        })?
                    && rebuild
                {
                    catalog.record_recovered_closure(at.dest_id, h.name, h.manifest, &objects)?;
                }
                let key = ObjectKey::Format1Head(h.name.into());
                let locked = matches!(at.store,Store::S3(s) if s.locked(&key)?);
                if locked
                    || match qualified {
                        Some(q) => match q.protected(&key).await {
                            Ok(held) => held,
                            Err(error) if line::dispute(&error) => return Err(error),
                            Err(error) => {
                                let name = h.name.to_string();
                                if let Some(row) =
                                    catalog.pending_delete(at.ident, "head", &name)?
                                {
                                    catalog.park_delete(
                                        &row,
                                        crate::db::sqlite::DeleteWait::Proof,
                                        &format!("{error:#}"),
                                    )?;
                                }
                                failed.get_or_insert_with(|| {
                                    error.context(format!("Cannot check protection of {name}"))
                                });
                                continue;
                            }
                        },
                        None => false,
                    }
                {
                    if self.retained(&key)? {
                        continue;
                    }
                    if self.swept(h)? {
                        Self::retain_head(&*self.db()?, h)?;
                        continue;
                    }
                    Self::cover_objects(&*self.db()?, catalog, at, h)?;
                    self.keep(site, ctx, at, h, false, None).await?;
                }
            }
        }
        if let Some(error) = failed {
            return Err(error);
        }
        Ok(())
    }
    fn prove_gaps(&self, catalog: &SqliteCatalog) -> Result<()> {
        let db = self.db()?;
        let mut q =
            db.prepare("SELECT g.id,coalesce(witnesses,0) FROM Gaps g LEFT JOIN Losses USING(id)")?;
        let mut rows = q.query([])?;
        while let Some(row) = rows.next()? {
            ensure!(
                catalog.prune_loss(row.get(0)?)?,
                Uncovered("Unaccepted chunk gap in a retained catalog".into())
            );
            ensure!(
                row.get::<_, i64>(1)? == 2,
                "An accepted loss is not in the two newest catalogs yet. Run the backup once more, then prune."
            );
        }
        Ok(())
    }
}
impl HeadCleanupReport {
    fn invalid(&mut self, path: &str) {
        self.kept_invalid += 1;
        if self.invalid_keys.len() < 3 {
            self.invalid_keys
                .push(crate::utils::format::escaped_path(std::path::Path::new(
                    path,
                )));
        }
    }

    pub(super) fn sweep_warning(&self) -> Option<String> {
        if self.invalid_keys.is_empty() {
            return None;
        }
        let names = self.invalid_keys.join(", ");
        let more = self.kept_invalid.saturating_sub(3);
        let rest = if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        };
        Some(format!(
            "Old catalog objects are not being removed because of invalid objects: {names}{rest}. Look at each object and remove it by hand if nothing needs it."
        ))
    }

    pub(super) fn unproved_wait(&self) -> bool {
        self.pending_version && self.proof.is_none()
    }
    pub(super) fn headless(&self, at: &Outlet<'_>) -> bool {
        self.headless_marker == Some(at.ident) && self.dest_id == at.dest_id
    }
    pub(super) fn matches(&self, at: &Outlet<'_>, pair: &[(u64, [u8; 32])]) -> bool {
        self.proof
            .as_ref()
            .is_some_and(|p| p.ident == at.ident && p.pair == pair)
            && self.dest_id == at.dest_id
    }
    pub(super) fn visit_proved(
        &self,
        mut visit: impl FnMut(ObjectKey, BlobDigest) -> Result<()>,
    ) -> Result<()> {
        let proof = self.proof.as_ref().context("Missing retained head proof")?;
        let mut after = 0;
        loop {
            let page = proof.presence_page(after)?;
            if page.is_empty() {
                break;
            }
            for (id, key, digest) in page {
                after = id;
                visit(key, digest)?;
            }
        }
        Ok(())
    }
    pub(super) fn check_locks(&self, at: &Outlet<'_>) -> Result<()> {
        let proof = self.proof.as_ref().context("Missing retained head proof")?;
        let db = proof.db()?;
        let mut q = db.prepare("SELECT r.name,h.gen FROM Retained r JOIN Heads h USING(name)")?;
        let mut rows = q.query([])?;
        while let Some(row) = rows.next()? {
            let name = HeadName::parse(row.get_ref(0)?.as_str()?)?;
            if !proof.pair.iter().any(|(g, _)| *g == name.generation.get()) {
                let key = ObjectKey::Format1Head(name.into());
                ensure!(
                    matches!(at.store, Store::S3(s) if s.locked(&key)?),
                    "head {} has no current lock refusal",
                    name.generation.get()
                );
            }
        }
        Ok(())
    }
    pub(super) fn bind_retirements(&self, work: &crate::db::sqlite::PackRetirements) -> Result<()> {
        let proof = self.proof.as_ref().context("Missing retained pack proof")?;
        let db = proof.db()?;
        let mut q = db.prepare("SELECT hash FROM Packs")?;
        for hash in q.query_map([], |r| r.get::<_, [u8; 32]>(0))? {
            work.pin(PackHash::from_bytes(hash?))?;
        }
        let mut q = db.prepare("SELECT id FROM Losses WHERE witnesses=2")?;
        for id in q.query_map([], |r| r.get::<_, i64>(0))? {
            work.witness_loss(id?)?;
        }
        Ok(())
    }
    pub(super) async fn recheck_presence(
        &self,
        ctx: &PruneContext<'_>,
        at: &Outlet<'_>,
    ) -> Result<()> {
        let proof = self.proof.as_ref().context("Missing retained head proof")?;
        let mut after = 0;
        loop {
            let page = proof.presence_page(after)?;
            if page.is_empty() {
                return Ok(());
            }
            for (id, key, digest) in page {
                after = id;
                if at
                    .store
                    .head(&key)
                    .await?
                    .is_some_and(|m| m.size == digest.len)
                {
                    continue;
                }
                match crate::storage::check_object(at.store, &key, digest).await? {
                    crate::storage::BlobCopy::Blob(()) => {}
                    crate::storage::BlobCopy::Unread(e) => {
                        return Err(e.context("Retained closure is unreadable"));
                    }
                    crate::storage::BlobCopy::Gone | crate::storage::BlobCopy::Damaged => {
                        let db = ctx.recorder.call(|db| Ok(db.clone())).await?;
                        db.format1_writer(&ctx.recorder.lock)?
                            .require_fresh(at.dest_id)?;
                        db.advance_prune_barrier(at.dest_id, db.catalog_generation()? + 1)?;
                        anyhow::bail!("A retained closure object is lost: {key}");
                    }
                }
            }
        }
    }
}
pub(super) async fn witness_losses(
    db: &SqliteCatalog,
    ctx: &PruneContext<'_>,
    outlets: &[Outlet<'_>],
    plan: &crate::db::sqlite::PlannedPrune,
) -> Result<()> {
    plan.forget_witnessed_losses()?;
    if !db.any_prune_loss()? {
        return Ok(());
    }
    for at in outlets {
        let pair = db.prune_witnesses(at.dest_id)?;
        if pair.len() != 2 {
            continue;
        }
        let dest = fence_at(db, ctx, at).await?;
        let site = Box::pin(line::admitted(&dest, at.store, ctx.key)).await?;
        let proof = Proof::new(ctx, at, pair)?;
        let scanned = line::scan(db, &dest, at.store, site.marker(), ctx.key, |_, h| {
            if let Some(h) = h
                && proof.pair.contains(&(h.name.generation.get(), h.digest))
            {
                proof.covered(db, at, h)?;
            }
            Ok(())
        })
        .await;
        ctx.heed(at.dest_id, scanned)?;
        for &(generation, _) in &proof.pair {
            let h = proof
                .page(generation - 1, generation + 1)?
                .pop()
                .context("A loss witness is absent")?;
            proof
                .keep(
                    &site,
                    ctx,
                    at,
                    h,
                    db.prune_acknowledged(at.dest_id, generation, h.digest)?,
                    None,
                )
                .await?;
        }
        let index = proof.db()?;
        let mut q = index.prepare("SELECT id FROM Losses WHERE witnesses=2")?;
        for id in q.query_map([], |r| r.get::<_, i64>(0))? {
            plan.record_witnessed_loss(at.dest_id, id?)?;
        }
    }
    Ok(())
}
pub(super) async fn check_survivors(
    ctx: &PruneContext<'_>,
    at: &Outlet<'_>,
    site: &crate::engine::format1::Destination,
    db: &SqliteCatalog,
    survivors: &[Head],
) -> Result<(blake3::Hash, bool)> {
    let pair = db.prune_witnesses(at.dest_id)?;
    ensure!(
        survivors.len() == 2 && pair.len() == 2,
        "Two newer checked catalogs are required"
    );
    let proof = Proof::new(ctx, at, pair)?;
    let listing = PackListing::new(db, ctx.scratch.directory())?;
    super::repack::list(&listing, at).await?;
    ensure!(
        listing.covers(at.dest_id)?,
        "Listed packs do not cover the kept versions"
    );
    let mut needs_publication = false;
    for &h in survivors {
        let generation = h.name.generation.get();
        ensure!(
            proof.pair.contains(&(generation, h.digest))
                && db.prune_acknowledged(at.dest_id, generation, h.digest)?,
            "Not an acknowledged survivor: {}",
            h.name
        );
        proof.covered(db, at, h)?;
        let opened = Box::pin(proof.open_image(site, ctx, h)).await?;
        let image = opened.checked_rows();
        let mut completed =
            image.prepare("SELECT EXISTS(SELECT 1 FROM Completed WHERE version_id=?)")?;
        db.prune_versions(|row| {
            if let crate::db::sqlite::PruneRecord::Version { id, .. } = row
                && !completed.query_one([id], |r| r.get::<_, bool>(0))?
            {
                ensure!(
                    proof.pair.last() == Some(&(generation, h.digest)),
                    "Catalog {} does not cover version {id}. {}",
                    h.name,
                    super::give_up_head::RUN_AGAIN
                );
                // Still prove both images, seals, locations and gaps before writing.
                needs_publication = true;
            }
            Ok(())
        })?;
        let index = proof.db()?;
        Proof::prove_image(&index, image, at, h, Some(&listing)).map_err(retry_coverage)?;
        for row in opened.accepted_losses()?.rows() {
            index.execute("INSERT INTO Losses VALUES(?,1) ON CONFLICT(id) DO UPDATE SET witnesses=witnesses+1",[row?.0])?;
        }
    }
    proof.prove_gaps(db).map_err(retry_coverage)?;
    Ok((listing.fingerprint(at.dest_id)?, needs_publication))
}

fn retry_coverage(error: anyhow::Error) -> anyhow::Error {
    if error.is::<Uncovered>() {
        anyhow!("{error}. {}", super::give_up_head::RUN_AGAIN)
    } else {
        error
    }
}

pub(super) async fn verify_latest(
    db: &SqliteCatalog,
    ctx: &PruneContext<'_>,
    at: &Outlet<'_>,
) -> Result<()> {
    let dest = fence_at(db, ctx, at).await?;
    let site = Box::pin(line::admitted(&dest, at.store, ctx.key)).await?;
    let pair = db.prune_witnesses(at.dest_id)?;
    let floor = *pair.first().context("No acknowledged baseline")?;
    ensure!(
        Some(floor) == dest.heads.floor,
        "Baseline is not the destination tip"
    );
    let mut found = None;
    let scanned = line::scan(db, &dest, at.store, site.marker(), ctx.key, |_, head| {
        if let Some(h) = head
            && (h.name.generation.get(), h.digest) == floor
        {
            found = Some(h);
        }
        Ok(())
    })
    .await;
    ctx.heed(at.dest_id, scanned)?;
    let h = found.context("Acknowledged baseline is absent")?;
    let proof = Proof::new(ctx, at, pair)?;
    proof.covered(db, at, h)?;
    Box::pin(proof.open_image(&site, ctx, h)).await.map(drop)
}
pub(super) async fn fence_at(
    catalog: &SqliteCatalog,
    ctx: &PruneContext<'_>,
    at: &Outlet<'_>,
) -> Result<Destination> {
    let dest = catalog
        .destinations()?
        .into_iter()
        .find(|d| d.id == at.dest_id && d.ident == Some(at.ident))
        .context("Prune destination is no longer enrolled")?;
    let fenced = line::fence(catalog, &dest, at.store, ctx.key).await;
    ctx.heed(at.dest_id, fenced)?;
    Ok(dest)
}
#[cfg(test)]
pub(super) async fn remove_old_heads(
    ctx: &PruneContext<'_>,
    outlets: &[Outlet<'_>],
    blocked: &[(i64, String)],
) -> Vec<HeadCleanupReport> {
    remove_with_history(ctx, outlets, blocked, None, None).await
}
pub(super) async fn remove_with_history(
    ctx: &PruneContext<'_>,
    outlets: &[Outlet<'_>],
    blocked: &[(i64, String)],
    history: Option<&history::Gate>,
    listing: Option<&PackListing>,
) -> Vec<HeadCleanupReport> {
    let mut reports = Vec::new();
    for at in outlets {
        let mut report = HeadCleanupReport {
            dest_id: at.dest_id,
            ..Default::default()
        };
        if let Some((_, reason)) = blocked.iter().find(|(id, _)| *id == at.dest_id) {
            let id = at.dest_id;
            if let Ok(pair) = ctx.recorder.call(move |db| db.prune_witnesses(id)).await {
                report.kept_witnesses = u64::try_from(pair.len()).unwrap_or(0);
            }
            report.reason = Some(reason.clone());
        } else {
            let cleaned = Box::pin(clean_at(ctx, at, &mut report, history, listing)).await;
            if let Err(e) = ctx.heed(at.dest_id, cleaned) {
                report.stops_here = e.is::<line::StopsHere>();
                report.reason = Some(format!("{e:#}"));
            }
        }
        reports.push(report);
        if ctx.check_writer().is_err() {
            break;
        }
    }
    reports
}
async fn clean_at(
    ctx: &PruneContext<'_>,
    at: &Outlet<'_>,
    report: &mut HeadCleanupReport,
    history: Option<&history::Gate>,
    listing: Option<&PackListing>,
) -> Result<()> {
    let catalog = ctx.recorder.call(|db| Ok(db.clone())).await?;
    let pair = catalog.prune_witnesses(at.dest_id)?;
    report.kept_witnesses = u64::try_from(pair.len())?;
    let mut proof = Proof::new(ctx, at, pair)?;
    proof.begin_scan(at.dest_id);
    let dest = fence_at(&catalog, ctx, at).await?;
    let site = Box::pin(line::admitted(&dest, at.store, ctx.key)).await?;
    proof.listing = listing.cloned();
    line::scan(
        &catalog,
        &dest,
        at.store,
        site.marker(),
        ctx.key,
        |path, found| {
            if let Some(h) = found {
                proof.covered(&catalog, at, h)
            } else {
                report.invalid(path);
                Ok(())
            }
        },
    )
    .await?;
    proof.end_scan()?;
    if catalog.never_published()? {
        ensure!(
            proof.page(0, u64::try_from(i64::MAX)?)?.is_empty(),
            "Unexpected head in empty namespace"
        );
        report.headless_marker = Some(at.ident);
        return Ok(());
    }
    let [newer, older] = proof.pair.as_slice() else {
        ensure!(
            catalog.latest_version()?.is_some(),
            "A catalog with published heads and no completed version cannot publish a retained witness"
        );
        catalog.advance_prune_barrier(at.dest_id, at.seen.max(1))?;
        report.publication_requested = true;
        anyhow::bail!("Two retained acknowledgments are required");
    };
    let older = older.0;
    ensure!(
        Some(*newer) == dest.heads.floor,
        "Newest acknowledgment does not match the destination tip"
    );
    ensure!(
        catalog.prune_barrier_met(at.dest_id)? && !catalog.has_pending_publication(at.dest_id)?,
        "A publication is still owed or pending"
    );
    Box::pin(keep_pair(ctx, at, &catalog, &site, &proof, report, listing)).await?;
    if let Err(e) = proof.prove_gaps(&catalog) {
        return Err(if e.is::<Uncovered>() {
            ask_for_covering_heads(&catalog, at, &proof, older, report, e)?
        } else {
            e
        });
    }
    if !proof.page(older, newer.0)?.is_empty() {
        catalog.advance_prune_barrier(at.dest_id, newer.0)?;
        report.publication_requested = true;
        anyhow::bail!("A head in the witness gap needs another acknowledgment");
    }
    proof.recorded_line(&catalog, at, older)?;
    proof.remember_prior(&catalog, at)?;
    let qualified = delete::Qualified::new(&catalog, ctx, at, history)?;
    if let Err(error) =
        Box::pin(proof.keep_locked(&site, ctx, at, &catalog, older, qualified.as_ref())).await
    {
        report.pending_version = qualified.is_some() && catalog.pending_head_deletes(at.ident)? > 0;
        return Err(error);
    }
    Box::pin(proof.check_older(&catalog, at, older)).await?;
    Box::pin(send_old(
        ctx,
        at,
        &catalog,
        &dest,
        (&proof, older),
        report,
        qualified,
    ))
    .await?;
    proof
        .db()?
        .execute("DELETE FROM Heads WHERE name NOT IN Retained", [])?;
    report.proof = Some(proof);
    Ok(())
}

/// Open, check and pin both retained catalogs.
async fn keep_pair(
    ctx: &PruneContext<'_>,
    at: &Outlet<'_>,
    catalog: &SqliteCatalog,
    site: &crate::engine::format1::Destination,
    proof: &Proof,
    report: &mut HeadCleanupReport,
    listing: Option<&PackListing>,
) -> Result<()> {
    let older = proof.pair.last().context("No retained head")?.0;
    for &(generation, hash) in &proof.pair {
        let h = proof
            .page(generation - 1, generation + 1)?
            .pop()
            .context("Retained head is missing")?;
        ensure!(h.digest == hash, "Retained head changed: {}", h.name);
        let witness = catalog.prune_acknowledged(at.dest_id, generation, h.digest)?;
        let Err(e) = proof.keep(site, ctx, at, h, witness, listing).await else {
            continue;
        };
        if proof.lost(at, h).await? {
            catalog
                .format1_writer(&ctx.recorder.lock)?
                .require_fresh(at.dest_id)?;
            catalog.advance_prune_barrier(at.dest_id, catalog.catalog_generation()? + 1)?;
            anyhow::bail!("A retained closure object is lost: {e:#}");
        }
        if e.is::<Uncovered>() {
            return Err(ask_for_covering_heads(
                catalog, at, proof, older, report, e,
            )?);
        }
        return Err(e.context("Retained catalog unreadable"));
    }
    Ok(())
}

/// A retained catalog does not show a counted copy or a seal at `at`. Where
/// the current catalog has them all, they were recorded after that head was
/// published: ask for retained heads that show them. Nothing is deleted at
/// the destination before that. Returns why it is refused now.
fn ask_for_covering_heads(
    catalog: &SqliteCatalog,
    at: &Outlet<'_>,
    proof: &Proof,
    older: u64,
    report: &mut HeadCleanupReport,
    found: anyhow::Error,
) -> Result<anyhow::Error> {
    let file = tempfile::NamedTempFile::new_in(proof.directory.path())?;
    let work = catalog.pack_retirements(file.path(), at.dest_id)?;
    let (uncovered, coverage) = work.coverage(at.dest_id)?;
    if uncovered > 0 {
        return Ok(found.context(
            "kept versions have live chunks without a counted survivor there \
             (`backup verify --repair` stores them again)",
        ));
    }
    let (missing, seals) = work.seals(at.dest_id)?;
    if missing > 0 {
        return Ok(found.context("a kept version lacks a holding or valid seal"));
    }
    // What an expired version alone needed is in no current row: any newer
    // pair does without it.
    let mut needed = u64::try_from(coverage.max(seals))?;
    if needed <= older
        || proof
            .db()?
            .query_one("SELECT EXISTS(SELECT 1 FROM Gaps)", [], |r| {
                r.get::<_, bool>(0)
            })?
    {
        needed = catalog.catalog_generation()? + 1;
    }
    catalog.advance_prune_barrier(at.dest_id, needed)?;
    report.publication_requested = true;
    Ok(found.context("counted survivors or kept seals need newer retained publications"))
}

async fn send_old(
    ctx: &PruneContext<'_>,
    at: &Outlet<'_>,
    catalog: &SqliteCatalog,
    dest: &Destination,
    (proof, older): (&Proof, u64),
    report: &mut HeadCleanupReport,
    qualified: Option<delete::Qualified<'_>>,
) -> Result<()> {
    let locks = LockCheck {
        proof,
        ctx,
        at,
        catalog,
        older,
    };
    let qualified = qualified.map(|q| q.for_heads(&locks));
    if let Some(q) = &qualified {
        let resumed = q.resume("head", |row| {
            let ObjectKey::Format1Head(path) = &row.key else {
                anyhow::bail!("not a head")
            };
            Ok(
                if HeadName::parse(path.as_str())?.generation.get() < older {
                    delete::Reproof::Ready
                } else {
                    delete::Reproof::Refused("Head is not below the witnesses on this line")
                },
            )
        });
        report.removed += Box::pin(resumed).await?.removed;
    } else {
        let prior = catalog.pending_head_deletes(at.ident)?;
        Box::pin(locks.resume(dest)).await?;
        report.deferred = catalog.pending_head_deletes(at.ident)?;
        report.removed += prior.saturating_sub(report.deferred);
    }
    let mut after = 0;
    loop {
        let page = proof.page(after, older)?;
        if page.is_empty() {
            break;
        }
        let mut keys = Vec::new();
        for h in page {
            after = h.name.generation.get();
            if proof.db()?.query_one(
                "SELECT EXISTS(SELECT 1 FROM Previous WHERE name=?)",
                [h.name.to_string()],
                |r| r.get::<_, bool>(0),
            )? {
                continue;
            }
            let key = ObjectKey::Format1Head(h.name.into());
            let wire = at
                .store
                .get_whole(&key, crate::format1::head::HEAD_LEN as u64)
                .await?;
            ensure!(
                blake3::hash(&wire).as_bytes() == &h.digest,
                "Head changed while recording intent: {}",
                h.name
            );
            keys.push((key, wire));
        }
        if keys.is_empty() {
            continue;
        }
        if let Some(q) = &qualified {
            for head in &keys {
                report.removed += u64::from(
                    q.candidate_with_head(
                        &head.0,
                        i64::try_from(older)?,
                        &mut report.unbound,
                        std::slice::from_ref(head),
                    )
                    .await?
                        == delete::Candidate::Removed,
                );
            }
        } else {
            let prior = catalog.pending_head_deletes(at.ident)?;
            let count = u64::try_from(keys.len())?;
            catalog.record_head_deletes(at.dest_id, at.ident, &keys, i64::try_from(older)?)?;
            Box::pin(locks.resume(dest)).await?;
            report.deferred = catalog.pending_head_deletes(at.ident)?;
            report.removed += (prior + count).saturating_sub(report.deferred);
        }
    }
    report.deferred =
        catalog.pending_head_deletes(at.ident)? + u64::try_from(report.unbound.names.len())?;
    if qualified.is_some() && report.deferred != 0 {
        report.pending_version = true;
        return Ok(());
    }
    Ok(())
}

pub(super) struct LockCheck<'a> {
    proof: &'a Proof,
    ctx: &'a PruneContext<'a>,
    at: &'a Outlet<'a>,
    catalog: &'a SqliteCatalog,
    older: u64,
}
impl LockCheck<'_> {
    pub(super) fn retained(&self, key: &ObjectKey) -> Result<bool> {
        self.proof.retained(key)
    }

    async fn resume(&self, dest: &Destination) -> Result<()> {
        delete::resume_heads(
            self.catalog,
            dest,
            self.at.store,
            self.ctx.key,
            self.older,
            Some(self),
        )
        .await
    }
    pub(super) async fn recheck(&self, dest: &Destination, key: &ObjectKey) -> Result<()> {
        let ObjectKey::Format1Head(path) = key else {
            anyhow::bail!("not a head")
        };
        if self.proof.retained(key)? {
            return Ok(());
        }
        let generation = HeadName::parse(path.as_str())?.generation.get();
        let h = self
            .proof
            .page(generation - 1, generation + 1)?
            .pop()
            .context("Refused head was not proved")?;
        ensure!(h.name.to_string() == path.as_str(), "Refused head changed");
        if self.proof.swept(h)? {
            return Proof::retain_head(&*self.proof.db()?, h);
        }
        let site = line::admitted(dest, self.at.store, self.ctx.key).await?;
        Proof::cover_objects(&*self.proof.db()?, self.catalog, self.at, h)?;
        self.proof
            .keep(&site, self.ctx, self.at, h, false, None)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{
            create::{CreateBackupRequest, created},
            destination::admit,
            lock::CatalogLock,
            run::{RunBackupRequest, run},
            testing::TempRoot,
            walk::IgnoreRules,
            write::Recorder,
        },
        storage::{
            s3::mock::{self, Reply},
            spool::Scratch,
        },
        utils::stat::Unchecked,
    };
    use std::{
        collections::HashSet,
        fs,
        sync::Arc,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    #[test]
    fn head_proof_pages_use_their_indexes() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(INDEX_SCHEMA)?;
        crate::db::sqlite::assert_indexed_queries(
            &db,
            [
                (
                    "head page",
                    "SELECT name,digest FROM Heads WHERE gen>? AND gen<? ORDER BY gen LIMIT 128",
                ),
                (
                    "pinned object",
                    "SELECT len FROM Objects WHERE name=? AND kind=? AND hash=?",
                ),
                ("accepted losses", "SELECT witnesses FROM Losses WHERE id=?"),
            ],
        )
    }

    async fn run_s3(cfg: &std::path::Path, content: &[u8]) -> Result<()> {
        fs::write(cfg.join("source").join("file"), content)?;

        Box::pin(run(RunBackupRequest {
            label: None,
            name: "t".into(),
            config_dir: cfg.to_path_buf(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            lock: CatalogLock::try_acquire(cfg, "t")?,
        }))
        .await?;
        Ok(())
    }

    async fn s3_history() -> Result<(TempRoot, std::path::PathBuf, String)> {
        let root = TempRoot::new()?;
        let cfg = root.path().join("cfg");
        let src = cfg.join("source");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir(&src)?;
        let prefix = format!("head-proof-{:016x}", rand::random::<u64>());
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![format!("s3://mock/bucket/{prefix}")],
        })?;
        for bytes in [b"one".as_slice(), b"two", b"three"] {
            run_s3(&cfg, bytes).await?;
        }
        Ok((root, cfg, prefix))
    }

    #[tokio::test]
    async fn accepted_gap_needs_a_second_publication() -> Result<()> {
        let (_root, cfg, _) = s3_history().await?;
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let conn = Connection::open(catalog.db_path())?;
        conn.execute(
            "INSERT INTO LostChunks SELECT chunk_id,1,1 FROM LiveChunks LIMIT 1",
            [],
        )?;
        let directory = tempfile::tempdir_in(&cfg)?;
        let db = Connection::open(directory.path().join("proof"))?;
        db.execute_batch(INDEX_SCHEMA)?;
        let id: i64 = conn.query_one("SELECT chunk_id FROM LostChunks", [], |r| r.get(0))?;
        db.execute("INSERT INTO Gaps VALUES(?)", [id])?;
        db.execute("INSERT INTO Losses VALUES(?,1)", [id])?;
        let proof = Proof {
            listing: None,
            db: Arc::new(Mutex::new(db)),
            directory,
            ident: [0; 16],
            pair: Vec::new(),
        };
        let error = proof
            .prove_gaps(&catalog)
            .err()
            .context("accepted without both witnesses")?;
        assert_eq!(
            error.to_string(),
            "An accepted loss is not in the two newest catalogs yet. Run the backup once more, then prune."
        );
        Ok(())
    }

    #[tokio::test]
    async fn shared_witness_pieces_are_read_once_at_s3() -> Result<()> {
        let (_root, cfg, prefix) = s3_history().await?;
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let dest = catalog
            .destinations()?
            .into_iter()
            .next()
            .context("destination")?;
        let mut pieces = HashSet::new();
        for witness in crate::engine::prune::testing::witnesses(&catalog, dest.id)? {
            let at = witness;
            crate::engine::prune::testing::closure(&catalog, dest.id, at, |key| {
                if let ObjectKey::CatalogPiece(digest) = key {
                    pieces.insert(digest.hash);
                }
                Ok(())
            })?;
        }
        let lock = Arc::new(CatalogLock::try_acquire(&cfg, "t")?);
        let keys = catalog.prune_writer()?;
        let recorder = Recorder::new(catalog.clone(), lock);
        let admitted = Box::pin(admit(&catalog, recorder.lock.clone(), &dest)).await?;
        let reads = Arc::new(AtomicUsize::new(0));
        let seen = reads.clone();
        let deny = Arc::new(AtomicBool::new(true));
        let blocked = deny.clone();
        let blocked_prefix = prefix.clone();
        mock::shared().0.add_hook(move |request, _| {
            if blocked.load(Ordering::Relaxed)
                && request.method == "GET"
                && request.key.contains(&blocked_prefix)
                && request.key.contains("/catalog-pieces/")
            {
                return Some(Reply::error(503, "ServiceUnavailable").into());
            }
            None
        });
        mock::shared().0.add_hook(move |request, _| {
            if request.method == "GET"
                && request.key.contains(&prefix)
                && request.key.contains("/catalog-pieces/")
            {
                seen.fetch_add(1, Ordering::Relaxed);
            }
            None
        });
        let label = dest.label();
        let outlet = Outlet {
            dest_id: dest.id,
            name: &label,
            store: &admitted.store,
            ident: dest.ident.context("marker")?,
            seen: dest.heads.floor.map_or(0, |f| f.0),
        };
        let scratch = Scratch::new(&cfg);
        let publisher = PruneContext {
            now: jiff::Timestamp::now(),
            prior: None,
            turned_away: crate::engine::prune::TurnedAway::default(),
            recorder: &recorder,
            config_dir: &cfg,
            name: "t",
            key: &keys,
            scratch: &scratch,
        };
        let first = remove_old_heads(&publisher, std::slice::from_ref(&outlet), &[]).await;
        assert_eq!(first.first().context("first report")?.removed, 0);
        assert!(
            first
                .first()
                .context("first report")?
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("unreadable"))
        );
        assert!(!crate::engine::prune::testing::fresh(&catalog, dest.id)?);
        deny.store(false, Ordering::Relaxed);
        reads.store(0, Ordering::Relaxed);
        let report = remove_old_heads(&publisher, &[outlet], &[]).await;
        assert_eq!(report.first().context("report")?.removed, 1);
        assert_eq!(reads.load(Ordering::Relaxed), pieces.len());
        Ok(())
    }
}
