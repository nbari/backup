//! Format 1 generation reservations, exact write intents and acknowledgements.

use anyhow::{Context as _, Result, ensure};
use rusqlite::{OptionalExtension as _, params};

use super::Format1Writer;
use crate::{
    format1::{
        head::HEAD_LEN,
        manifest::ManifestExtent,
        object_name::HeadName,
        tree::{DestinationId, Epoch, Generation, Term, TermSalt},
    },
    utils::hash::BlobDigest,
};

pub(in crate::db::sqlite) const SCHEMA: &str = "
CREATE TABLE Format1Publications (
    gen INTEGER PRIMARY KEY CHECK (gen BETWEEN 1 AND 4611686018427387904),
    term INTEGER NOT NULL CHECK (term BETWEEN 1 AND 4294967295),
    term_salt BLOB CHECK (length(term_salt) = 32),
    epoch INTEGER NOT NULL CHECK (epoch BETWEEN 1 AND 4294967295),
    parent BLOB NOT NULL CHECK (length(parent) = 32),
    published_at INTEGER NOT NULL,
    latest_version INTEGER CHECK (latest_version >= 0),
    image_commitment BLOB CHECK (length(image_commitment) = 32),
    acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (acknowledged IN (0, 1)),
    CHECK ((latest_version IS NULL) = (image_commitment IS NULL)),
    CHECK (NOT acknowledged OR image_commitment IS NOT NULL)
) STRICT;

CREATE TABLE Format1PublicationHeads (
    dest_id INTEGER NOT NULL REFERENCES Destinations(dest_id) ON DELETE CASCADE,
    gen INTEGER NOT NULL REFERENCES Format1Publications(gen),
    head BLOB CHECK (length(head) = 8956),
    head_hash BLOB NOT NULL CHECK (length(head_hash) = 32),
    manifest_hash BLOB CHECK (length(manifest_hash) = 32),
    manifest_len INTEGER CHECK (manifest_len BETWEEN 114 AND 1099511627776),
    baseline_hash BLOB CHECK (length(baseline_hash) = 32),
    stage TEXT UNIQUE,
    state TEXT NOT NULL CHECK (state IN ('pending', 'acknowledged', 'cancelled', 'adopted')),
    sent INTEGER NOT NULL DEFAULT 0 CHECK (sent IN (0, 1)),
    PRIMARY KEY (dest_id, gen),
    CHECK ((stage IS NULL) = (head IS NULL) AND (stage IS NULL) = (baseline_hash IS NULL)),
    CHECK ((manifest_hash IS NULL) = (manifest_len IS NULL)),
    CHECK (state != 'pending' OR stage IS NOT NULL),
    CHECK (stage IS NULL OR manifest_hash IS NOT NULL),
    CHECK (state != 'cancelled' OR (sent = (manifest_hash IS NOT NULL) AND stage IS NULL))
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX idx_format1_pending ON Format1PublicationHeads(dest_id) WHERE state='pending';

CREATE TABLE Format1PublicationPieces (
    dest_id INTEGER NOT NULL,
    gen INTEGER NOT NULL,
    hash BLOB NOT NULL CHECK (length(hash) = 32),
    len INTEGER NOT NULL CHECK (len BETWEEN 25 AND 2097152),
    staged INTEGER NOT NULL CHECK (staged IN (0, 1)),
    PRIMARY KEY (dest_id, gen, hash),
    FOREIGN KEY (dest_id, gen) REFERENCES Format1PublicationHeads(dest_id, gen) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE TABLE GivenUpHeads (
    backup_id BLOB NOT NULL CHECK (length(backup_id) = 32),
    ident BLOB NOT NULL CHECK (length(ident) = 16),
    name TEXT NOT NULL,
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    len INTEGER NOT NULL CHECK (len = 8956),
    version_id TEXT CHECK (version_id != '' AND version_id != 'null'),
    floor_gen INTEGER NOT NULL CHECK (floor_gen > 0),
    floor_head BLOB NOT NULL CHECK (length(floor_head) = 32),
    reason TEXT NOT NULL,
    PRIMARY KEY (backup_id, ident, name)
) STRICT, WITHOUT ROWID;

CREATE TABLE Format1Removals (
    recipient_id INTEGER PRIMARY KEY REFERENCES Recipients(recipient_id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL CHECK (epoch BETWEEN 1 AND 4294967295)
) STRICT;
";

pub(crate) const GENERATION_HIGHWATER: &str =
    "SELECT max(COALESCE((SELECT max(gen) FROM Format1Publications),0),
                COALESCE((SELECT max(floor_gen) FROM Destinations),0),
                COALESCE((SELECT max(floor_gen) FROM RemovedDestinations),0),
                COALESCE((SELECT seen_gen FROM Format1State WHERE one=1),0))";

pub(crate) struct Reserved {
    pub generation: Generation,
    pub parent: Option<blake3::Hash>,
    pub version: u64,
}

pub(crate) struct RecordedHead {
    pub generation: Generation,
    pub term: Term,
    pub salt: TermSalt,
    pub epoch: Epoch,
    pub head: Option<Vec<u8>>,
    pub sent: bool,
    pub hash: blake3::Hash,
    pub manifest: ManifestExtent,
    pub baseline_hash: Option<blake3::Hash>,
    pub stage: Option<String>,
}

/// What a head at a destination is to this catalog ([`super::SqliteCatalog::own_head`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OwnHead {
    /// Its exact bytes are on record for that destination.
    Recorded,
    /// It is of a publication this catalog knows from elsewhere.
    OnLine,
    Unknown,
}

#[derive(Clone, Copy)]
pub(crate) struct DestinationFloor {
    pub id: DestinationId,
    pub generation: u64,
    pub head: Option<blake3::Hash>,
}

pub(crate) struct HeadIntent<'a> {
    pub dest: i64,
    pub generation: Generation,
    pub head: &'a [u8],
    pub manifest: ManifestExtent,
    pub baseline_hash: blake3::Hash,
    pub stage: &'a str,
    pub pieces: &'a [(BlobDigest, bool)],
}

impl super::SqliteCatalog {
    /// A recovered catalog contains the acknowledged line, not copies of
    /// every old head. The authenticated publication must match *all* of
    /// that ancestor's fields. This confers no destination credit.
    pub(crate) fn on_publication_line<W: Copy>(
        &self,
        head: &crate::format1::head::AdmittedHead<'_, W>,
    ) -> Result<bool> {
        self.matches_ancestor(head.binding(), head.publication())
    }

    pub(crate) fn matches_ancestor(
        &self,
        binding: crate::format1::manifest::ManifestBinding,
        publication: crate::format1::head::Publication,
    ) -> Result<bool> {
        Ok(self.pool.get()?.query_one(
            "SELECT EXISTS(
              SELECT 1 FROM Format1Publications
              WHERE acknowledged AND gen=?1 AND term=?2 AND epoch=?3
              AND image_commitment=?4 AND parent=?5 AND coalesce(latest_version,0)=?6
            )",
            params![
                i64::try_from(binding.generation.get())?,
                binding.term.get(),
                binding.epoch.get(),
                publication.commitment.as_bytes(),
                publication.parent.map_or([0; 32], |hash| *hash.as_bytes()),
                i64::try_from(publication.version)?,
            ],
            |row| row.get(0),
        )?)
    }

    /// What an authenticated head found at `dest` is to this catalog: the one
    /// comparison that the fence of a writer and a check share.
    ///
    /// A recovery reads one destination, so the head the same publication put
    /// at another one is on no record there. Its publication is on the
    /// adopted line all the same. Any record of that generation there with
    /// other bytes decides against it.
    pub(crate) fn own_head(
        &self,
        dest: i64,
        hash: blake3::Hash,
        binding: crate::format1::manifest::ManifestBinding,
        publication: crate::format1::head::Publication,
    ) -> Result<OwnHead> {
        let recorded: Option<[u8; 32]> = self
            .pool
            .get()?
            .query_row(
                super::super::status::PUBLISHED_HEAD,
                params![dest, i64::try_from(binding.generation.get())?],
                |row| row.get(0),
            )
            .optional()?;
        Ok(match recorded {
            Some(recorded) if hash == recorded => OwnHead::Recorded,
            None if self.matches_ancestor(binding, publication)? => OwnHead::OnLine,
            _ => OwnHead::Unknown,
        })
    }

    pub(crate) fn catalog_code(&self, dest: i64) -> Result<Option<String>> {
        let db = self.pool.get()?;
        db.query_row(
            "SELECT gen,image_commitment FROM Format1PublicationHeads
             JOIN Format1Publications USING(gen)
             WHERE dest_id=?1 AND state='acknowledged' ORDER BY gen DESC LIMIT 1",
            [dest],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, [u8; 32]>(1)?)),
        )
        .optional()?
        .map(|(number, commitment)| {
            let generation = Generation::new(u64::try_from(number)?)?;
            Ok(crate::format1::text::CatalogCode::new(generation, &commitment)?.to_text()?)
        })
        .transpose()
    }
}

impl Format1Writer<'_> {
    pub(crate) fn observe_floor(
        &self,
        dest: i64,
        generation: Generation,
        hash: blake3::Hash,
    ) -> Result<()> {
        self.transaction(|tx, state| raise_floor(tx, dest, generation, hash, state.term))
    }

    /// A missing object invalidates inheritance, not the floor. Even an
    /// outstanding head could refer to that object. Only a new, complete
    /// attempt can clear this barrier.
    pub(crate) fn require_fresh(&self, dest: i64) -> Result<()> {
        self.transaction(|tx, _| {
            let changed = tx.execute(
                "UPDATE DestinationAttempts SET publication_fresh=1 WHERE dest_id=?1",
                [dest],
            )?;
            ensure!(changed == 1, "Destination is not configured");
            Ok(())
        })
    }

    pub(crate) fn fresh_required(&self, dest: i64) -> Result<bool> {
        let db = self.catalog.pool.get()?;
        Ok(db.query_one(
            "SELECT publication_fresh FROM DestinationAttempts WHERE dest_id=?1",
            [dest],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn block_publication(&self, dest: i64, term: Term) -> Result<()> {
        self.block_at(dest, term, None)
    }

    pub(crate) fn block_at(&self, dest: i64, term: Term, seen: Option<Generation>) -> Result<()> {
        self.transaction(|tx, _| {
            tx.execute(
                "UPDATE Destinations SET term_seen=max(term_seen,?2) WHERE dest_id=?1",
                params![dest, term.get()],
            )?;
            let maximum = seen.map_or(0, Generation::get);
            tx.execute(
                "UPDATE Format1State SET outranked=1,seen_gen=max(seen_gen,?1) WHERE one=1",
                [i64::try_from(maximum)?],
            )?;
            Ok(())
        })
    }

    pub(crate) fn note_seen_generation(&self, seen: Generation) -> Result<()> {
        self.transaction(|tx, _| {
            tx.execute(
                "UPDATE Format1State SET seen_gen=?1 WHERE one=1 AND seen_gen<?1",
                [i64::try_from(seen.get())?],
            )?;
            Ok(())
        })
    }

    pub(crate) fn reserve_publication(&self, now: i64) -> Result<Reserved> {
        self.transaction(|tx, state| {
            let latest: i64 = tx.query_one(GENERATION_HIGHWATER, [], |row| row.get(0))?;
            let generation = Generation::new((u64::try_from(latest)? + 1).max(state.first.get()))?;
            let parent = tx.query_row(
                "SELECT image_commitment FROM Format1Publications WHERE acknowledged ORDER BY gen DESC LIMIT 1",
                [], |row| row.get::<_, [u8; 32]>(0),
            ).optional()?.map(blake3::Hash::from_bytes);
            let version: i64 = tx.query_one(
                "SELECT coalesce(max(version_id),0) FROM Versions WHERE completed_at IS NOT NULL",
                [], |row| row.get(0),
            )?;
            tx.execute(
                "INSERT INTO Format1Publications(gen,term,term_salt,epoch,parent,published_at)
                 VALUES(?1,?2,?3,?4,?5,?6)",
                params![i64::try_from(generation.get())?, state.term.get(), state.salt.as_bytes(), state.epoch.get(),
                    parent.unwrap_or(blake3::Hash::from_bytes([0; 32])).as_bytes(), now],
            )?;
            Ok(Reserved { generation, parent, version: u64::try_from(version)? })
        })
    }

    pub(crate) fn destination_floor(&self, dest: i64) -> Result<DestinationFloor> {
        let db = self.catalog.pool.get()?;
        let (id, generation, head): (Option<[u8; 16]>, i64, Option<[u8; 32]>) = db.query_row(
            "SELECT ident,floor_gen,floor_head FROM Destinations WHERE dest_id=?1",
            [dest],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let id = id.context(
            "The destination was never enrolled (`backup edit` removes it and adds it again)",
        )?;
        Ok(DestinationFloor {
            id: DestinationId::parse(&id)?,
            generation: u64::try_from(generation)?,
            head: head.map(blake3::Hash::from_bytes),
        })
    }

    /// Record a head of the adopted line that is on no record at `dest`, with
    /// the manifest and pieces it needs, as a recovery from there would: the
    /// floor goes up, and nothing gets credit.
    pub(crate) fn adopt_head(
        &self,
        dest: i64,
        generation: Generation,
        hash: blake3::Hash,
        manifest: ManifestExtent,
        pieces: &[BlobDigest],
    ) -> Result<()> {
        self.transaction(|tx, state| {
            raise_floor(tx, dest, generation, hash, state.term)?;
            let number = i64::try_from(generation.get())?;
            let len = i64::try_from(manifest.length())?;
            tx.execute(
                "INSERT INTO Format1PublicationHeads(dest_id,gen,head_hash,manifest_hash,manifest_len,state,sent)
                 VALUES(?1,?2,?3,?4,?5,'adopted',1)",
                params![dest, number, hash.as_bytes(), manifest.hash().as_bytes(), len],
            )?;
            tx.execute(
                "INSERT INTO CatalogObjects(dest_id,kind,hash,len,first_gen,last_gen) VALUES(?1,'manifest',?2,?3,?4,?4)",
                params![dest, manifest.hash().as_bytes(), len, number],
            )?;
            super::super::record_catalog_pieces(tx, dest, number, pieces.iter().copied().map(Ok))
        })
        .context("Could not record a head of the recovered catalog")
    }

    pub(crate) fn floor_name(&self, generation: Generation) -> Result<Option<HeadName>> {
        let db = self.catalog.pool.get()?;
        let (term, salt): (u32, Option<[u8; 32]>) = db
            .query_row(
                "SELECT term,term_salt FROM Format1Publications WHERE gen=?1",
                [i64::try_from(generation.get())?],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .context("No publication record for the destination floor")?;
        salt.map(|salt| {
            Ok(HeadName::new(
                Term::new(term)?,
                &TermSalt::parse(&salt)?,
                generation,
            ))
        })
        .transpose()
    }

    pub(crate) fn publication_stages(&self) -> Result<std::collections::HashSet<String>> {
        let db = self.catalog.pool.get()?;
        let mut query =
            db.prepare_cached("SELECT stage FROM Format1PublicationHeads WHERE stage IS NOT NULL")?;
        Ok(query
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn recorded_head(
        &self,
        dest: i64,
        state: &str,
        generation: Option<Generation>,
    ) -> Result<Option<RecordedHead>> {
        let db = self.catalog.pool.get()?;
        db.query_row(
            "SELECT h.gen,p.term,p.term_salt,p.epoch,h.head,h.head_hash,h.manifest_hash,
                    h.manifest_len,h.baseline_hash,h.stage,h.sent
             FROM Format1PublicationHeads h JOIN Format1Publications p USING(gen)
             WHERE h.dest_id=?1 AND h.state=?2 AND h.manifest_hash IS NOT NULL
               AND (?3 IS NULL OR h.gen=?3) ORDER BY h.gen DESC LIMIT 1",
            params![
                dest,
                state,
                generation
                    .map(|number| i64::try_from(number.get()))
                    .transpose()?
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, u32>(1)?,
                    row.get::<_, [u8; 32]>(2)?,
                    row.get::<_, u32>(3)?,
                    row.get(4)?,
                    row.get::<_, [u8; 32]>(5)?,
                    row.get::<_, [u8; 32]>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, Option<[u8; 32]>>(8)?,
                    row.get(9)?,
                    row.get(10)?,
                ))
            },
        )
        .optional()?
        .map(
            |(number, term, salt, epoch, head, hash, manifest, len, baseline, stage, sent)| {
                Ok(RecordedHead {
                    generation: Generation::new(u64::try_from(number)?)?,
                    term: Term::new(term)?,
                    salt: TermSalt::parse(&salt)?,
                    epoch: Epoch::new(epoch)?,
                    head,
                    sent,
                    hash: blake3::Hash::from_bytes(hash),
                    manifest: ManifestExtent::new(
                        u64::try_from(len)?,
                        blake3::Hash::from_bytes(manifest),
                    )?,
                    baseline_hash: baseline.map(blake3::Hash::from_bytes),
                    stage,
                })
            },
        )
        .transpose()
    }

    pub(crate) fn record_head_intents(
        &self,
        reserved: &Reserved,
        commitment: blake3::Hash,
        heads: &[HeadIntent<'_>],
    ) -> Result<()> {
        self.transaction(|tx, state| {
            let changed = tx.execute(
                "UPDATE Format1Publications SET image_commitment=?1,latest_version=?2
                 WHERE gen=?3 AND term=?4 AND epoch=?5 AND image_commitment IS NULL",
                params![
                    commitment.as_bytes(),
                    i64::try_from(reserved.version)?,
                    i64::try_from(reserved.generation.get())?,
                    state.term.get(),
                    state.epoch.get()
                ],
            )?;
            ensure!(changed == 1, "Publication reservation has changed");
            let mut add =
                tx.prepare_cached("INSERT INTO Format1PublicationPieces VALUES(?1,?2,?3,?4,?5)")?;
            for head in heads {
                ensure!(
                    head.generation == reserved.generation && head.head.len() == HEAD_LEN,
                    "Wrong publication intent"
                );
                tx.execute(
                    "INSERT INTO Format1PublicationHeads VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'pending',0)",
                    params![
                        head.dest,
                        i64::try_from(head.generation.get())?,
                        head.head,
                        blake3::hash(head.head).as_bytes(),
                        head.manifest.hash().as_bytes(),
                        i64::try_from(head.manifest.length())?,
                        head.baseline_hash.as_bytes(),
                        head.stage
                    ],
                )?;
                for (piece, staged) in head.pieces {
                    add.execute(params![
                        head.dest,
                        i64::try_from(head.generation.get())?,
                        piece.hash,
                        i64::try_from(piece.len)?,
                        staged
                    ])?;
                }
            }
            Ok(())
        })
    }

    pub(crate) fn staged_pieces(
        &self,
        dest: i64,
        generation: Generation,
    ) -> Result<Vec<BlobDigest>> {
        self.pieces(dest, generation, true)
    }

    /// The pieces that the attempt takes over from its baseline.
    pub(crate) fn inherited_pieces(
        &self,
        dest: i64,
        generation: Generation,
    ) -> Result<Vec<BlobDigest>> {
        self.pieces(dest, generation, false)
    }

    fn pieces(&self, dest: i64, generation: Generation, staged: bool) -> Result<Vec<BlobDigest>> {
        let db = self.catalog.pool.get()?;
        let mut query = db.prepare_cached("SELECT hash,len FROM Format1PublicationPieces WHERE dest_id=?1 AND gen=?2 AND staged=?3 ORDER BY hash")?;
        Ok(query
            .query_map(
                params![dest, i64::try_from(generation.get())?, staged],
                piece_digest,
            )?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn inherits_pieces(&self, dest: i64, generation: Generation) -> Result<bool> {
        let db = self.catalog.pool.get()?;
        Ok(db.query_one(
            "SELECT EXISTS(SELECT 1 FROM Format1PublicationPieces
             WHERE dest_id=?1 AND gen=?2 AND NOT staged)",
            params![dest, i64::try_from(generation.get())?],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn sending_head(&self, dest: i64, generation: Generation) -> Result<()> {
        self.transaction(|tx, _| {
            let changed = tx.execute(
                "UPDATE Format1PublicationHeads SET sent=1 WHERE dest_id=?1 AND gen=?2 AND state='pending'",
                params![dest, i64::try_from(generation.get())?],
            )?;
            ensure!(changed == 1, "Publication intent is missing");
            Ok(())
        })
    }

    pub(crate) fn cancel_head(
        &self,
        dest: i64,
        generation: Generation,
        occupied: bool,
    ) -> Result<()> {
        self.transaction(|tx, _| {
            let args = params![dest, i64::try_from(generation.get())?, occupied];
            tx.execute(
                "UPDATE Format1PublicationHeads SET state='cancelled',stage=NULL,head=NULL,baseline_hash=NULL,
                 manifest_hash=CASE WHEN sent AND NOT ?3 THEN manifest_hash END,
                 manifest_len=CASE WHEN sent AND NOT ?3 THEN manifest_len END,
                 sent=sent AND NOT ?3 WHERE dest_id=?1 AND gen=?2 AND state='pending'",
                args,
            )?;
            tx.execute(
                "DELETE FROM Format1PublicationPieces WHERE dest_id=?1 AND gen=?2 AND EXISTS (
                   SELECT 1 FROM Format1PublicationHeads
                   WHERE dest_id=?1 AND gen=?2 AND state='cancelled' AND NOT sent
                 )",
                params![dest, i64::try_from(generation.get())?],
            )?;
            Ok(())
        })
    }

    pub(crate) fn acknowledge_head(
        &self,
        dest: i64,
        ready: &RecordedHead,
        fresh: bool,
    ) -> Result<()> {
        self.transaction(|tx, _| {
            let number = i64::try_from(ready.generation.get())?;
            raise_floor(tx, dest, ready.generation, ready.hash, ready.term)?;
            let acknowledged = tx.execute(
                "UPDATE Format1PublicationHeads SET state='acknowledged'
                 WHERE dest_id=?1 AND gen=?2 AND head_hash=?3 AND (state='pending' OR (state='cancelled' AND sent))",
                params![dest, number, ready.hash.as_bytes()],
            )?;
            ensure!(acknowledged == 1, "The confirmed head has no matching write intent");
            if fresh {
                tx.execute(
                    "UPDATE DestinationAttempts SET publication_fresh=0 WHERE dest_id=?1",
                    [dest],
                )?;
            }
            tx.execute(
                "UPDATE Format1Publications SET acknowledged=1 WHERE gen=?1
                 AND (parent != zeroblob(32) OR NOT EXISTS(
                   SELECT 1 FROM Format1Publications
                   WHERE gen>?1 AND parent=zeroblob(32) AND image_commitment IS NOT NULL
                 ))",
                [number],
            )?;
            tx.execute(
                "INSERT INTO CatalogObjects(dest_id,kind,hash,len,first_gen,last_gen) VALUES(?1,'manifest',?2,?3,?4,?4)",
                params![dest, ready.manifest.hash().as_bytes(), i64::try_from(ready.manifest.length())?, number],
            )?;
            {
                let mut query = tx.prepare_cached("SELECT hash,len FROM Format1PublicationPieces WHERE dest_id=?1 AND gen=?2 ORDER BY hash")?;
                let pieces = query.query_map(params![dest, number], piece_digest)?;
                super::super::record_catalog_pieces(tx, dest, number, pieces.map(|row| Ok(row?)))?;
            }
            tx.execute(
                "DELETE FROM Format1PublicationPieces WHERE dest_id=?1 AND gen=?2",
                params![dest, number],
            )?;
            // A detached destination does not hold a removed person here: it
            // owes a fresh publication once it is taken back.
            tx.execute(
                "DELETE FROM Recipients WHERE recipient_id IN (
                   SELECT r.recipient_id FROM Format1Removals r WHERE NOT EXISTS (
                     SELECT 1 FROM Destinations d LEFT JOIN Format1Publications p ON p.gen=d.floor_gen
                     LEFT JOIN Format1PublicationHeads h ON h.dest_id=d.dest_id AND h.gen=d.floor_gen
                     WHERE d.kind!='detached' AND (p.epoch IS NULL OR p.epoch<r.epoch
                       OR h.state IS NULL OR h.state!='acknowledged')
                   )
                 ) AND state='removing'",
                [],
            )?;
            // A prune can take the objects of an older head: only the newest
            // one, published or adopted, keeps naming its manifest here.
            tx.execute(
                "UPDATE Format1PublicationHeads
                 SET stage=NULL,head=NULL,baseline_hash=NULL,manifest_hash=NULL,manifest_len=NULL
                 WHERE dest_id=?1 AND state IN ('acknowledged','adopted')
                   AND manifest_hash IS NOT NULL
                   AND (gen<?2 OR (gen=?2 AND stage IS NULL))",
                params![dest, number],
            )?;
            Ok(())
        }).context("Could not record the confirmed publication")
    }
}

fn raise_floor(
    tx: &rusqlite::Transaction<'_>,
    dest: i64,
    generation: Generation,
    hash: blake3::Hash,
    term: Term,
) -> Result<()> {
    let changed = tx.execute(
        "UPDATE Destinations SET floor_gen=?2,floor_head=?3,term_seen=max(term_seen,?4)
         WHERE dest_id=?1 AND (floor_gen<?2 OR (floor_gen=?2 AND floor_head=?3))",
        params![
            dest,
            i64::try_from(generation.get())?,
            hash.as_bytes(),
            term.get()
        ],
    )?;
    ensure!(changed == 1, "The destination head is behind its floor");
    Ok(())
}

fn piece_digest(row: &rusqlite::Row<'_>) -> rusqlite::Result<BlobDigest> {
    let length: i64 = row.get(1)?;
    Ok(BlobDigest {
        hash: row.get(0)?,
        len: u64::try_from(length)
            .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(1, length))?,
    })
}
