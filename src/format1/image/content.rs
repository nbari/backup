use rusqlite::Connection;
use subtle::ConstantTimeEq as _;

use super::{
    Result, attributes, checked,
    database::{prepare, shared_meta},
    liveness, refuse, reject, require, sql,
};
use crate::format1::{
    chunk::{MAX_CHUNK_LEN, encoding_length, valid_encoding_length},
    hpke::Slot,
    kem::RecipientKey,
    pack::{MAX_ENCODINGS, PackExtent},
};

const MAX_RECIPIENTS: u8 = 16;

pub(super) fn check(db: &Connection) -> Result<()> {
    shared_meta(db)?;
    sql(db.execute_batch("BEGIN"))?;
    sources(db)?;
    recipients(db)?;
    sessions(db)?;
    keys(db)?;
    contents(db)?;
    content_chunks(db)?;
    chunks(db)?;
    encodings(db)?;
    pack_rows(db)?;
    destinations(db)?;
    holdings(db)?;
    catalog_objects(db)?;
    attributes::check(db)?;
    liveness::live_contents(db)?;
    content_references(db)?;
    liveness::live_chunks(db)?;
    lost_chunks(db)?;
    chunk_references(db)?;
    chunk_maps(db)?;
    pack_coverage(db)?;
    liveness::live_locations(db)?;
    encoding_references(db)?;
    sql(db.execute_batch("COMMIT"))?;
    Ok(())
}

fn sources(db: &Connection) -> Result<()> {
    super::names::path_rows(db, "Sources", "c.Sources")?;
    reject(
        db,
        "Sources",
        "row bounds",
        "
        SELECT 1 FROM c.Sources WHERE min(source_id,profile)<=0 OR kind NOT IN ('dir','file')
          OR explicit NOT IN (0,1)",
    )?;
    reject(
        db,
        "Sources",
        "profile reference",
        "
        SELECT 1 FROM c.Sources s LEFT JOIN c.Meta m ON m.name='profile/'||s.profile
        WHERE m.name IS NULL",
    )?;
    reject(
        db,
        "Excludes",
        "nonempty pattern",
        "SELECT 1 FROM c.Excludes WHERE pattern=x''",
    )
}

fn recipients(db: &Connection) -> Result<()> {
    reject(
        db,
        "Recipients",
        "recipient fields",
        "
        SELECT 1 FROM c.Recipients WHERE recipient_id<0 OR suite<>1
          OR (recipient_id=0 AND (role<>0 OR state<>'active'))
          OR (recipient_id>0 AND role NOT IN (1,2))
          OR state NOT IN ('active','pending','removing')",
    )?;
    reject(
        db,
        "Recipients",
        "recipient state",
        "
        SELECT 1 FROM c.Recipients WHERE
          (recipient_id>0 AND state='active')<>(slot IS NOT NULL)",
    )?;
    let mut stmt = sql(prepare(
        db,
        "SELECT recipient_id,public_key FROM c.Recipients ORDER BY recipient_id",
    ))?;
    let mut rows = sql(stmt.query([]))?;
    let mut count = 0_u8;
    while let Some(row) = sql(rows.next())? {
        require(count < MAX_RECIPIENTS, "Recipients", "recipient count")?;
        if count == 0 {
            require(sql(row.get::<_, i64>(0))? == 0, "Recipients", "founder row")?;
        }
        let key = sql(row.get_ref(1).and_then(|v| Ok(v.as_blob()?)))?;
        RecipientKey::parse(key).map_err(|_| refuse("Recipients", "public key"))?;
        count += 1;
    }
    require(count > 0, "Recipients", "founder row")?;
    reject(
        db,
        "Recipients",
        "unique public keys",
        "
        SELECT 1 FROM c.Recipients GROUP BY public_key HAVING count(*)>1",
    )
}

pub(super) fn check_bindings(
    db: &Connection,
    founder: &RecipientKey,
    slots: &[&[u8]],
) -> Result<()> {
    let active = publication_slots(db, founder)?;
    require(
        active.len() == slots.len()
            && active
                .iter()
                .zip(slots)
                .all(|(stored, slot)| bool::from(stored.as_bytes().ct_eq(slot))),
        "Recipients",
        "manifest slots",
    )
}

pub(super) fn publication_slots(db: &Connection, founder: &RecipientKey) -> Result<Vec<Slot>> {
    let matches = sql(db.query_one(
        "SELECT public_key FROM c.Recipients WHERE recipient_id=0",
        [],
        |r| {
            Ok(bool::from(
                r.get_ref(0)?.as_blob()?.ct_eq(founder.as_bytes()),
            ))
        },
    ))?;
    require(matches, "Recipients", "marker founder key")?;
    let mut stmt = sql(prepare(
        db,
        "
        SELECT slot FROM c.Recipients WHERE recipient_id>0 AND state='active' ORDER BY recipient_id
    ",
    ))?;
    let mut rows = sql(stmt.query([]))?;
    let mut slots = Vec::new();
    while let Some(row) = sql(rows.next())? {
        let stored = sql(row.get_ref(0).and_then(|v| Ok(v.as_blob()?)))?;
        slots.push(Slot::parse(stored).map_err(|_| refuse("Recipients", "manifest slots"))?);
    }
    Ok(slots)
}

fn sessions(db: &Connection) -> Result<()> {
    reject(
        db,
        "Sessions",
        "row bounds",
        "
        SELECT 1 FROM c.Sessions WHERE session_id<=0
          OR term NOT BETWEEN 1 AND 4294967295 OR epoch NOT BETWEEN 1 AND 4294967295",
    )?;
    checked(
        db.execute_batch(
            "
        CREATE TABLE SessionIdents(ident BLOB PRIMARY KEY) WITHOUT ROWID;
        INSERT INTO SessionIdents SELECT ident FROM c.Sessions;
        DROP TABLE SessionIdents;",
        ),
        "Sessions",
        "unique session idents",
    )?;
    reject(
        db,
        "SessionWraps",
        "row bounds",
        "
        SELECT 1 FROM c.SessionWraps WHERE session_id<=0 OR recipient_id<0",
    )?;
    reject(
        db,
        "SessionWraps",
        "session and recipient references",
        "
        SELECT 1 FROM c.SessionWraps w LEFT JOIN c.Sessions s USING(session_id)
        LEFT JOIN c.Recipients r USING(recipient_id)
        WHERE s.session_id IS NULL OR r.recipient_id IS NULL",
    )?;
    reject(db, "SessionWraps", "removing recipient has wrap", "
        SELECT 1 FROM c.SessionWraps w JOIN c.Recipients r USING(recipient_id) WHERE r.state='removing'")?;
    reject(
        db,
        "SessionWraps",
        "active recipient missing wrap",
        "
        SELECT 1 FROM c.Recipients r CROSS JOIN c.Sessions s
        LEFT JOIN c.SessionWraps w USING(session_id,recipient_id)
        WHERE r.state='active' AND w.recipient_id IS NULL",
    )
}

fn keys(db: &Connection) -> Result<()> {
    reject(
        db,
        "Keys",
        "row bounds",
        "
        SELECT 1 FROM c.Keys WHERE min(key_id,session_id)<=0",
    )?;
    reject(
        db,
        "Keys",
        "session reference",
        "
        SELECT 1 FROM c.Keys k LEFT JOIN c.Sessions s USING(session_id) WHERE s.session_id IS NULL",
    )?;
    checked(db.execute_batch("
        CREATE TABLE SessionKeys(session_id INTEGER,ident BLOB,PRIMARY KEY(session_id,ident)) WITHOUT ROWID;
        INSERT INTO SessionKeys SELECT session_id,ident FROM c.Keys;"), "Keys", "unique key idents per session")?;
    reject(
        db,
        "Sessions",
        "keys per session",
        "
        SELECT 1 FROM c.Sessions s WHERE (SELECT count(*) FROM SessionKeys k
            WHERE k.session_id=s.session_id) NOT BETWEEN 1 AND 1024",
    )?;
    sql(db.execute_batch("DROP TABLE SessionKeys"))?;
    Ok(())
}

fn contents(db: &Connection) -> Result<()> {
    reject(
        db,
        "Contents",
        "row bounds",
        "
        SELECT 1 FROM c.Contents WHERE min(content_id,profile)<=0 OR min(size,chunks)<0
          OR chunk_id<=0",
    )?;
    reject(
        db,
        "Contents",
        "content form",
        "
        SELECT 1 FROM c.Contents WHERE NOT (
            (form=0 AND size=0 AND chunks=0 AND hash IS NULL AND chunk_id IS NULL)
         OR (form=1 AND size>0 AND chunks=1 AND hash IS NULL AND chunk_id IS NOT NULL)
         OR (form=2 AND size>=chunks AND chunks>=2 AND hash IS NOT NULL AND chunk_id IS NULL)
        )",
    )
}

fn content_chunks(db: &Connection) -> Result<()> {
    reject(
        db,
        "ContentChunks",
        "row bounds",
        "
        SELECT 1 FROM c.ContentChunks WHERE min(content_id,chunk_id)<=0 OR min(seq,offset)<0",
    )
}

fn chunks(db: &Connection) -> Result<()> {
    reject(
        db,
        "Chunks",
        "row bounds",
        "
        SELECT 1 FROM c.Chunks WHERE chunk_id<=0 OR size NOT BETWEEN 1 AND 4194304",
    )
}

fn encodings(db: &Connection) -> Result<()> {
    reject(
        db,
        "Encodings",
        "row bounds",
        "
        SELECT 1 FROM c.Encodings WHERE min(enc_id,chunk_id,key_id)<=0 OR seq<0
          OR codec NOT IN (0,1)",
    )?;
    let mut stmt = sql(prepare(db, "SELECT enc_len FROM c.Encodings"))?;
    let mut rows = sql(stmt.query([]))?;
    while let Some(row) = sql(rows.next())? {
        let len: u32 = checked(row.get(0), "Encodings", "framed length")?;
        let stream =
            encoding_length(len as usize).map_err(|_| refuse("Encodings", "framed length"))?;
        require(
            stream.plain() <= MAX_CHUNK_LEN as u64,
            "Encodings",
            "framed length",
        )?;
    }
    Ok(())
}

fn pack_rows(db: &Connection) -> Result<()> {
    reject(
        db,
        "Packs",
        "row bounds",
        "
        SELECT 1 FROM c.Packs WHERE pack_id<=0 OR min(len,body_len)<0",
    )?;
    reject(
        db,
        "PackEntries",
        "row bounds",
        "
        SELECT 1 FROM c.PackEntries WHERE min(pack_id,enc_id)<=0 OR offset<16 OR offset>=37749776",
    )
}

fn destinations(db: &Connection) -> Result<()> {
    reject(
        db,
        "Destinations",
        "row bounds",
        "
        SELECT 1 FROM c.Destinations WHERE dest_id<=0 OR term_seen NOT BETWEEN 0 AND 4294967295
          OR host_can_delete NOT IN (0,1) OR size_limit<=0
          OR (ident IS NULL AND kind<>'s3')",
    )?;
    reject(
        db,
        "Destinations",
        "floor",
        "
        SELECT 1 FROM c.Destinations WHERE floor_gen NOT BETWEEN 0 AND 4611686018427387904
          OR (floor_gen=0)<>(floor_head IS NULL)",
    )?;
    reject(db, "Destinations", "retention", "
        SELECT 1 FROM c.Destinations WHERE (s3_retention_mode IS NULL)<>(s3_retention_days IS NULL)
          OR s3_retention_days NOT BETWEEN 1 AND 365
          OR (s3_retention_mode IS NOT NULL AND
            (s3_retention_mode NOT IN ('COMPLIANCE','GOVERNANCE') OR kind NOT IN ('s3','detached')))")?;
    checked(
        db.execute_batch(
            "
        CREATE TABLE DestinationIdents(ident BLOB PRIMARY KEY) WITHOUT ROWID;
        INSERT INTO DestinationIdents SELECT ident FROM c.Destinations WHERE ident IS NOT NULL;
        DROP TABLE DestinationIdents;",
        ),
        "Destinations",
        "unique idents",
    )?;
    reject(
        db,
        "Destinations",
        "kind",
        "SELECT 1 FROM c.Destinations WHERE kind NOT IN ('filesystem','s3','detached')",
    )?;
    reject(
        db,
        "Destinations",
        "target",
        "SELECT 1 FROM c.Destinations WHERE target='' OR instr(target,char(0))>0",
    )
}

fn holdings(db: &Connection) -> Result<()> {
    reject(
        db,
        "PackCopies",
        "state and generations",
        "
        SELECT 1 FROM c.PackCopies WHERE state NOT IN ('uploaded','verified','retiring','deleted')
          OR recorded_gen NOT BETWEEN 1 AND 4611686018427387904
          OR (state IN ('retiring','deleted'))<>(retired_gen IS NOT NULL)
          OR retired_gen<recorded_gen OR retired_gen>4611686018427387904",
    )?;
    for table in ["PackCopies", "PackReads"] {
        reject(
            db,
            table,
            "pack and destination references",
            &format!(
                "
            SELECT 1 FROM c.{table} r LEFT JOIN c.Packs p USING(pack_id)
            LEFT JOIN c.Destinations d USING(dest_id) WHERE p.pack_id IS NULL OR d.dest_id IS NULL"
            ),
        )?;
    }
    reject(
        db,
        "HeldVersions",
        "generation",
        "
        SELECT 1 FROM c.HeldVersions WHERE seal_gen NOT BETWEEN 1 AND 4611686018427387904",
    )?;
    reject(
        db,
        "HeldVersions",
        "kept version and destination references",
        "
        SELECT 1 FROM c.HeldVersions h LEFT JOIN Completed v USING(version_id)
        LEFT JOIN c.Destinations d USING(dest_id) WHERE v.version_id IS NULL OR d.dest_id IS NULL",
    )
}

fn catalog_objects(db: &Connection) -> Result<()> {
    reject(
        db,
        "CatalogObjects",
        "object bounds",
        "
        SELECT 1 FROM c.CatalogObjects WHERE kind NOT IN ('manifest','piece')
          OR (kind='manifest' AND len NOT BETWEEN 114 AND 1099511627776)
          OR (kind='piece' AND len NOT BETWEEN 25 AND 2097152)",
    )?;
    reject(
        db,
        "CatalogObjects",
        "generation interval",
        "
        SELECT 1 FROM c.CatalogObjects WHERE first_gen<=0 OR last_gen<first_gen
          OR last_gen>4611686018427387904 OR (kind='manifest' AND first_gen<>last_gen)",
    )?;
    reject(
        db,
        "CatalogObjects",
        "destination reference",
        "
        SELECT 1 FROM c.CatalogObjects o LEFT JOIN c.Destinations d USING(dest_id)
        WHERE d.dest_id IS NULL",
    )?;
    let mut stmt = sql(prepare(
        db,
        "
        SELECT dest_id,kind,hash,first_gen,last_gen FROM c.CatalogObjects
        ORDER BY dest_id,kind,hash,first_gen
    ",
    ))?;
    let mut rows = sql(stmt.query([]))?;
    let mut previous = None;
    while let Some(row) = sql(rows.next())? {
        let key = (
            sql(row.get::<_, i64>(0))?,
            sql(row.get::<_, String>(1))?,
            sql(row.get::<_, [u8; 32]>(2))?,
        );
        let first: i64 = sql(row.get(3))?;
        require(
            previous.is_none_or(|(prev, last)| prev != key || first > last),
            "CatalogObjects",
            "overlapping generation intervals",
        )?;
        previous = Some((key, sql(row.get::<_, i64>(4))?));
    }
    Ok(())
}

fn content_references(db: &Connection) -> Result<()> {
    reject(db, "Entries", "live content and size", "
        SELECT 1 FROM LiveEntries l JOIN n.Entries e USING(entry_id)
        LEFT JOIN c.Contents c USING(content_id) WHERE e.content_id IS NOT NULL AND c.size IS NOT e.size")?;
    reject(db, "Entries", "live attribute set", "
        SELECT 1 FROM LiveAttributeSets l LEFT JOIN c.AttributeSets a USING(set_id) WHERE a.set_id IS NULL")?;
    reject(
        db,
        "Contents",
        "live profile reference",
        "
        SELECT 1 FROM LiveContents l JOIN c.Contents c USING(content_id)
        LEFT JOIN c.Meta m ON m.name='profile/'||c.profile WHERE m.name IS NULL",
    )
}

fn lost_chunks(db: &Connection) -> Result<()> {
    reject(
        db,
        "LostChunks",
        "version number",
        "SELECT 1 FROM c.LostChunks WHERE shown_version NOT BETWEEN 1
            AND (SELECT value FROM n.Meta WHERE name='highwater/Versions')",
    )?;
    reject(
        db,
        "LostChunks",
        "live chunk reference",
        "
        SELECT 1 FROM c.LostChunks a LEFT JOIN LiveChunks l USING(chunk_id)
        LEFT JOIN c.Chunks c USING(chunk_id) WHERE l.chunk_id IS NULL OR c.chunk_id IS NULL",
    )
}

fn chunk_references(db: &Connection) -> Result<()> {
    reject(
        db,
        "Contents",
        "single chunk size",
        "
        SELECT 1 FROM LiveContents l JOIN c.Contents c USING(content_id)
        LEFT JOIN c.Chunks k USING(chunk_id) WHERE c.form=1 AND k.size IS NOT c.size",
    )?;
    reject(db, "ContentChunks", "live chunk reference", "
        SELECT 1 FROM LiveContentChunks m LEFT JOIN c.Chunks k USING(chunk_id) WHERE k.chunk_id IS NULL")
}

fn chunk_maps(db: &Connection) -> Result<()> {
    reject(
        db,
        "ContentChunks",
        "only form 2 has a chunk map",
        "
        SELECT 1 FROM LiveContentChunks m JOIN c.Contents c USING(content_id) WHERE c.form<>2",
    )?;
    let mut contents = sql(prepare(
        db,
        "
        SELECT c.content_id,c.size,c.chunks FROM LiveContents l
        CROSS JOIN c.Contents c USING(content_id) WHERE c.form=2
    ",
    ))?;
    let mut map = sql(prepare(
        db,
        "
        SELECT m.seq,m.offset,k.size FROM LiveContentChunks m
        CROSS JOIN c.Chunks k USING(chunk_id) WHERE m.content_id=? ORDER BY m.seq
    ",
    ))?;
    let mut rows = sql(contents.query([]))?;
    while let Some(row) = sql(rows.next())? {
        let id: i64 = sql(row.get(0))?;
        let size: i64 = sql(row.get(1))?;
        let chunks: i64 = sql(row.get(2))?;
        let mut entries = sql(map.query([id]))?;
        let (mut count, mut offset) = (0, 0);
        while let Some(entry) = sql(entries.next())? {
            let seq: i64 = sql(entry.get(0))?;
            let start: i64 = sql(entry.get(1))?;
            let len: i64 = sql(entry.get(2))?;
            require(seq == count, "ContentChunks", "sequence")?;
            require(
                start == offset && len <= size - offset,
                "ContentChunks",
                "offset and extent",
            )?;
            offset += len;
            count += 1;
        }
        require(
            count == chunks && offset == size,
            "Contents",
            "chunk map count and size",
        )?;
    }
    Ok(())
}

fn pack_coverage(db: &Connection) -> Result<()> {
    let mut packs = sql(prepare(
        db,
        "SELECT pack_id,body_len,len FROM c.Packs ORDER BY pack_id",
    ))?;
    let mut entries = sql(prepare(
        db,
        "
        SELECT p.offset,e.enc_len FROM c.PackEntries p
        LEFT JOIN c.Encodings e USING(enc_id) WHERE p.pack_id=? ORDER BY p.offset
    ",
    ))?;
    let mut rows = sql(packs.query([]))?;
    while let Some(row) = sql(rows.next())? {
        let id: i64 = sql(row.get(0))?;
        let body: u32 = checked(row.get(1), "Packs", "extent and padding")?;
        let len: u32 = checked(row.get(2), "Packs", "extent and padding")?;
        let pack = PackExtent::new(u64::from(body), u64::from(len))
            .map_err(|_| refuse("Packs", "extent and padding"))?;
        let mut expected = 16;
        let mut count = 0;
        let mut map = sql(entries.query([id]))?;
        while let Some(entry) = sql(map.next())? {
            let offset: u32 = checked(entry.get(0), "PackEntries", "present pack coverage")?;
            let len: Option<u32> = sql(entry.get(1))?;
            let len = len.ok_or(refuse("PackEntries", "present pack encoding"))?;
            require(
                count < MAX_ENCODINGS
                    && u64::from(offset) == expected
                    && u64::from(len) <= pack.body_len() - expected,
                "PackEntries",
                "present pack coverage",
            )?;
            expected += u64::from(len);
            count += 1;
        }
        require(
            expected == pack.body_len(),
            "PackEntries",
            "present pack coverage",
        )?;
    }
    Ok(())
}

fn encoding_references(db: &Connection) -> Result<()> {
    reject(
        db,
        "Encodings",
        "live key reference",
        "
        SELECT 1 FROM LiveEncodings l JOIN c.Encodings e USING(enc_id)
        LEFT JOIN c.Keys k USING(key_id) WHERE k.key_id IS NULL",
    )?;
    checked(db.execute_batch("
        CREATE TABLE LiveSequences(key_id INTEGER,seq INTEGER,PRIMARY KEY(key_id,seq)) WITHOUT ROWID;
        INSERT INTO LiveSequences
          SELECT e.key_id,e.seq FROM LiveEncodings l JOIN c.Encodings e USING(enc_id);
        DROP TABLE LiveSequences;"), "Encodings", "unique live key and sequence")?;
    live_encoding_extents(db)
}

fn live_encoding_extents(db: &Connection) -> Result<()> {
    let mut stmt = sql(prepare(
        db,
        "
        SELECT e.enc_len,e.codec,k.size FROM LiveEncodings l
        JOIN c.Encodings e USING(enc_id) JOIN c.Chunks k USING(chunk_id)
    ",
    ))?;
    let mut rows = sql(stmt.query([]))?;
    while let Some(row) = sql(rows.next())? {
        let len: u32 = sql(row.get(0))?;
        let codec: u8 = sql(row.get(1))?;
        let size: u32 = sql(row.get(2))?;
        require(
            valid_encoding_length(codec, size as usize, len as usize),
            "Encodings",
            "live chunk extent",
        )?;
    }
    Ok(())
}
