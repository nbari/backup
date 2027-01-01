use std::{ffi::OsString, os::unix::ffi::OsStringExt as _, path::PathBuf};

use rusqlite::{Connection, OptionalExtension as _, Row, Statement, ToSql};

use super::{ImagePair, NamesImage, Result, database::prepare, names::RESOLVED_PATH, require, sql};

/// A prepared read, with parameters bound. Each traversal holds one row
/// at a time and can be stopped without reading the rest of the image.
pub struct ReadQuery<'a, T> {
    statement: Statement<'a>,
    decode: fn(&Row<'_>) -> rusqlite::Result<T>,
}

impl<T> ReadQuery<'_, T> {
    pub fn rows(&mut self) -> impl Iterator<Item = Result<T>> + '_ {
        let mut rows = self.statement.raw_query();
        let decode = self.decode;
        std::iter::from_fn(move || {
            sql(rows.next())
                .transpose()
                .map(|row| row.and_then(|row| sql(decode(row))))
        })
    }
}

fn query<'a, T>(
    db: &'a Connection,
    text: &str,
    args: &[&dyn ToSql],
    decode: fn(&Row<'_>) -> rusqlite::Result<T>,
) -> Result<ReadQuery<'a, T>> {
    let mut statement = sql(prepare(db, text))?;
    for (index, value) in args.iter().enumerate() {
        sql(statement.raw_bind_parameter(index + 1, value))?;
    }
    Ok(ReadQuery { statement, decode })
}

#[derive(Debug, Eq, PartialEq)]
pub struct Version {
    pub id: i64,
    pub started_at: i64,
    pub scanned_at: Option<i64>,
    pub completed_at: Option<i64>,
    pub as_of: Option<i64>,
    pub label: Option<String>,
    pub pinned: bool,
    pub system: String,
    pub files_read: u64,
    pub files_carried: u64,
    pub files_unread: u64,
    pub files_torn: u64,
    pub meta_omitted: u64,
}

impl Version {
    #[must_use]
    pub fn effective_time(&self) -> Option<i64> {
        self.as_of.or(self.completed_at)
    }

    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            started_at: row.get(1)?,
            scanned_at: row.get(2)?,
            completed_at: row.get(3)?,
            as_of: row.get(4)?,
            label: row.get(5)?,
            pinned: row.get(6)?,
            system: row.get(7)?,
            files_read: unsigned(row.get(8)?, 8)?,
            files_carried: unsigned(row.get(9)?, 9)?,
            files_unread: unsigned(row.get(10)?, 10)?,
            files_torn: unsigned(row.get(11)?, 11)?,
            meta_omitted: unsigned(row.get(12)?, 12)?,
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Entry {
    pub id: i64,
    pub path: PathBuf,
    pub name: OsString,
    pub kind: String,
    pub content_id: Option<i64>,
    pub size: Option<u64>,
    pub target: Option<PathBuf>,
    pub rdev_major: Option<u32>,
    pub rdev_minor: Option<u32>,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub user_name: Option<OsString>,
    pub group_name: Option<OsString>,
    pub mtime: (i64, u32),
    pub btime: Option<(i64, u32)>,
    /// Native unsigned bits stored in the SQLite signed integer.
    pub flags: Option<u64>,
    pub state: u8,
    pub link_group: Option<i64>,
    pub attrs_id: Option<i64>,
    pub attrs_state: u8,
    pub acl_state: u8,
    pub flags_state: u8,
    pub system: String,
}

fn unsigned(value: i64, column: usize) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(column, value))
}

fn os(value: Vec<u8>) -> OsString {
    OsString::from_vec(value)
}

impl Entry {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            path: os(row.get(1)?).into(),
            name: os(row.get(2)?),
            kind: row.get(3)?,
            content_id: row.get(4)?,
            size: row
                .get::<_, Option<i64>>(5)?
                .map(|size| unsigned(size, 5))
                .transpose()?,
            target: row
                .get::<_, Option<Vec<u8>>>(6)?
                .map(|value| os(value).into()),
            rdev_major: row.get(7)?,
            rdev_minor: row.get(8)?,
            mode: row.get(9)?,
            uid: row.get(10)?,
            gid: row.get(11)?,
            user_name: row.get::<_, Option<Vec<u8>>>(12)?.map(os),
            group_name: row.get::<_, Option<Vec<u8>>>(13)?.map(os),
            mtime: (row.get(14)?, row.get(15)?),
            btime: row
                .get::<_, Option<i64>>(16)?
                .zip(row.get::<_, Option<u32>>(17)?),
            flags: row
                .get::<_, Option<i64>>(18)?
                .map(|flags| u64::from_ne_bytes(flags.to_ne_bytes())),
            state: row.get(19)?,
            link_group: row.get(20)?,
            attrs_id: row.get(21)?,
            attrs_state: row.get(22)?,
            acl_state: row.get(23)?,
            flags_state: row.get(24)?,
            system: row.get(25)?,
        })
    }
}

impl NamesImage {
    /// List all versions, in ID order, including unfinished runs.
    ///
    /// # Errors
    /// Reports a scratch SQLite read failure.
    pub fn versions(&self) -> Result<ReadQuery<'_, Version>> {
        query(
            &self.db,
            "SELECT * FROM n.Versions ORDER BY version_id",
            &[],
            Version::from_row,
        )
    }

    /// List a kept completed version's entries in entry ID order.
    ///
    /// # Errors
    /// Refuses an unknown, pruned or unfinished version, and reports read failures.
    pub fn entries(&self, version: i64) -> Result<ReadQuery<'_, Entry>> {
        let kept = sql(self.db.query_one(
            "SELECT EXISTS(SELECT 1 FROM Completed WHERE version_id=?)",
            [version],
            |row| row.get::<_, bool>(0),
        ))?;
        require(kept, "Versions", "kept completed version")?;
        query(&self.db, &format!("
            SELECT e.entry_id,{RESOLVED_PATH},e.name,e.kind,e.content_id,e.size,e.target,e.rdev_major,e.rdev_minor,
              e.mode,e.uid,e.gid,u.name,g.name,e.mtime_sec,e.mtime_nsec,e.btime_sec,e.btime_nsec,
              e.flags,e.state,e.link_group,e.attrs_id,e.attrs_state,e.acl_state,e.flags_state,l.system
            FROM LiveEntries l CROSS JOIN n.Entries e USING(entry_id)
            CROSS JOIN n.Paths p USING(path_id)
            LEFT JOIN n.Names u ON u.name_id=e.user_name_id
            LEFT JOIN n.Names g ON g.name_id=e.group_name_id
            WHERE l.first_kept<=?1 AND l.last>=?1
            ORDER BY l.entry_id
        "), &[&version], Entry::from_row)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum Content {
    Empty {
        profile: i64,
    },
    Single {
        profile: i64,
        size: u64,
        chunk_id: i64,
    },
    Multiple {
        profile: i64,
        size: u64,
        chunks: u64,
        hash: [u8; 32],
    },
}

impl Content {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        let profile = row.get(0)?;
        match row.get::<_, u8>(1)? {
            0 => Ok(Self::Empty { profile }),
            1 => Ok(Self::Single {
                profile,
                size: unsigned(row.get(2)?, 2)?,
                chunk_id: row.get(3)?,
            }),
            2 => Ok(Self::Multiple {
                profile,
                size: unsigned(row.get(2)?, 2)?,
                chunks: unsigned(row.get(4)?, 4)?,
                hash: row.get(5)?,
            }),
            _ => Err(rusqlite::Error::InvalidQuery),
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Chunk {
    pub sequence: u64,
    pub offset: u64,
    pub id: i64,
    pub hash: [u8; 32],
    pub size: u64,
    /// Records an accepted loss, independently of known locations.
    pub accepted_at: Option<i64>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Location {
    pub encoding_id: i64,
    pub key_id: i64,
    pub key_ident: [u8; 16],
    pub session_id: i64,
    pub session_ident: [u8; 16],
    pub sequence: u64,
    pub codec: u8,
    pub encoding_len: u64,
    pub encoding_hash: [u8; 32],
    pub pack_id: i64,
    pub pack_hash: [u8; 32],
    pub pack_len: u64,
    pub offset: u64,
}

/// Object identity from a retained destination head the caller has admitted.
pub struct RetainedHead {
    pub destination: i64,
    pub generation: i64,
    pub manifest_hash: [u8; 32],
    pub manifest_len: i64,
}

#[derive(Debug, Eq, PartialEq)]
pub struct CatalogPiece {
    pub hash: [u8; 32],
    pub len: u64,
}

impl ImagePair {
    /// Return the form of a live content, or `None` for an unknown or expired ID.
    ///
    /// # Errors
    /// Reports a scratch SQLite read failure.
    pub fn content(&self, id: i64) -> Result<Option<Content>> {
        let db = &self.names.db;
        sql(db
            .query_row(
                "
            SELECT c.profile,c.form,c.size,c.chunk_id,c.chunks,c.hash
            FROM LiveContents l JOIN c.Contents c USING(content_id) WHERE l.content_id=?
        ",
                [id],
                Content::from_row,
            )
            .optional())
    }

    /// Stream the live content's chunks in file order. An empty content has
    /// no chunks. A single-chunk content yields one chunk at offset zero.
    ///
    /// # Errors
    /// Refuses an unknown or expired content ID, and reports read failures.
    pub fn chunks(&self, content: i64) -> Result<ReadQuery<'_, Chunk>> {
        let live = sql(self.names.db.query_one(
            "SELECT EXISTS(SELECT 1 FROM LiveContents WHERE content_id=?)",
            [content],
            |row| row.get::<_, bool>(0),
        ))?;
        require(live, "Contents", "live content ID")?;
        query(
            &self.names.db,
            "
            SELECT 0 AS seq,0,k.chunk_id,k.hash,k.size,a.accepted_at
            FROM LiveContents l JOIN c.Contents c USING(content_id)
            JOIN c.Chunks k USING(chunk_id) LEFT JOIN c.LostChunks a USING(chunk_id)
            WHERE l.content_id=?1 AND c.form=1
            UNION ALL
            SELECT m.seq,m.offset,k.chunk_id,k.hash,k.size,a.accepted_at
            FROM LiveContentChunks m JOIN c.Chunks k USING(chunk_id)
            LEFT JOIN c.LostChunks a USING(chunk_id) WHERE m.content_id=?1 ORDER BY seq
        ",
            &[&content],
            |r| {
                Ok(Chunk {
                    sequence: unsigned(r.get(0)?, 0)?,
                    offset: unsigned(r.get(1)?, 1)?,
                    id: r.get(2)?,
                    hash: r.get(3)?,
                    size: unsigned(r.get(4)?, 4)?,
                    accepted_at: r.get(5)?,
                })
            },
        )
    }

    /// Stream all live locations of a chunk in pack and offset order. A
    /// missing location remains visible as an empty iterator, independently
    /// of an accepted loss on the chunk.
    ///
    /// # Errors
    /// Refuses an unknown or expired chunk ID, and reports read failures.
    pub fn locations(&self, chunk: i64) -> Result<ReadQuery<'_, Location>> {
        let live = sql(self.names.db.query_one(
            "SELECT EXISTS(SELECT 1 FROM LiveChunks WHERE chunk_id=?)",
            [chunk],
            |row| row.get::<_, bool>(0),
        ))?;
        require(live, "Chunks", "live chunk ID")?;
        query(&self.names.db, "
            SELECT e.enc_id,k.key_id,k.ident,s.session_id,s.ident,e.seq,e.codec,e.enc_len,e.enc_hash,
                   p.pack_id,p.hash,p.len,l.offset
            FROM LivePackEntries l CROSS JOIN c.Encodings e USING(enc_id)
            CROSS JOIN c.Packs p USING(pack_id) CROSS JOIN c.Keys k USING(key_id)
            CROSS JOIN c.Sessions s USING(session_id)
            WHERE l.chunk_id=? ORDER BY l.pack_id,l.offset
        ", &[&chunk], |r| Ok(Location {
            encoding_id:r.get(0)?,key_id:r.get(1)?,key_ident:r.get(2)?,session_id:r.get(3)?,
            session_ident:r.get(4)?,sequence:unsigned(r.get(5)?,5)?,codec:r.get(6)?,encoding_len:unsigned(r.get(7)?,7)?,
            encoding_hash:r.get(8)?,pack_id:r.get(9)?,pack_hash:r.get(10)?,pack_len:unsigned(r.get(11)?,11)?,offset:unsigned(r.get(12)?,12)?,
        }))
    }

    /// Read the byte-for-byte item list of one live set for `AttributeItems`.
    ///
    /// # Errors
    /// Reports a scratch SQLite read failure.
    pub fn attribute_data(&self, set: i64) -> Result<Option<Vec<u8>>> {
        sql(self.names.db.query_row("
            SELECT a.data FROM LiveAttributeSets l JOIN c.AttributeSets a USING(set_id) WHERE l.set_id=?
        ", [set], |r| r.get(0)).optional())
    }

    /// Stream (item index, content ID) bindings of one live set in item order.
    ///
    /// # Errors
    /// Refuses an unknown or expired set ID, and reports read failures.
    pub fn indirect_attributes(&self, set: i64) -> Result<ReadQuery<'_, (u32, i64)>> {
        let live = sql(self.names.db.query_one(
            "SELECT EXISTS(SELECT 1 FROM LiveAttributeSets WHERE set_id=?)",
            [set],
            |row| row.get::<_, bool>(0),
        ))?;
        require(live, "AttributeSets", "live attribute set ID")?;
        query(
            &self.names.db,
            "
            SELECT a.item,a.content_id FROM LiveAttributeSets l
            CROSS JOIN c.AttributeContents a USING(set_id) WHERE l.set_id=? ORDER BY a.item
        ",
            &[&set],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
    }

    /// Stream all recorded accepted losses in chunk ID order, including those
    /// for chunks that still have known locations.
    ///
    /// # Errors
    /// Reports a scratch SQLite read failure.
    pub fn accepted_losses(&self) -> Result<ReadQuery<'_, (i64, i64, i64)>> {
        query(
            &self.names.db,
            "SELECT chunk_id,accepted_at,shown_version FROM c.LostChunks ORDER BY chunk_id",
            &[],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
    }

    /// Verify the manifest coverage row for a retained head and stream the
    /// pieces its generation needs at that destination.
    ///
    /// # Errors
    /// Refuses missing or mismatched manifest coverage, and reports read failures.
    pub fn retained_pieces(&self, head: &RetainedHead) -> Result<ReadQuery<'_, CatalogPiece>> {
        let db = &self.names.db;
        let found = sql(db.query_one(
            "
            SELECT EXISTS(SELECT 1 FROM c.CatalogObjects
                          WHERE dest_id=? AND kind='manifest' AND hash=? AND first_gen=? AND len=?)
        ",
            rusqlite::params![
                head.destination,
                head.manifest_hash.as_slice(),
                head.generation,
                head.manifest_len
            ],
            |r| r.get::<_, bool>(0),
        ))?;
        require(found, "CatalogObjects", "retained head coverage")?;
        query(
            db,
            "
            SELECT hash,len FROM c.CatalogObjects WHERE dest_id=?1 AND kind='piece'
            AND first_gen<=?2 AND last_gen>=?2 ORDER BY hash,first_gen
        ",
            &[&head.destination, &head.generation],
            |r| {
                Ok(CatalogPiece {
                    hash: r.get(0)?,
                    len: unsigned(r.get(1)?, 1)?,
                })
            },
        )
    }
}
