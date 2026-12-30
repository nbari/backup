//! Shared SQL for the reachability rules of §6.4.
//!
//! Evaluate in dependency order. `Completed` contains only kept completed
//! versions. `EndByEntry` is indexed by entry ID after proving its uniqueness.
//! The result tables and indexes are private scratch, never published.

use rusqlite::Connection;

use super::{Result, checked};

/// The first kept completed version in each entry's interval, its system,
/// the next version on a different system, and the inclusive interval end.
pub const ENTRIES: &str = "
    SELECT e.entry_id, v.version_id, coalesce(d.last_version,9223372036854775807),
           v.system, v.next_other
    FROM n.Entries e
    LEFT JOIN EndByEntry d USING(entry_id)
    CROSS JOIN Completed v
    WHERE v.version_id = (SELECT min(version_id) FROM Completed WHERE version_id>=e.first_version)
      AND (d.last_version IS NULL OR v.version_id<=d.last_version)";

pub const ENDS: &str = "
    SELECT d.last_version,d.entry_id FROM EndByEntry d JOIN LiveEntries l USING(entry_id)";

pub const PATHS: &str = "
    SELECT e.path_id FROM LiveEntries l JOIN n.Entries e USING(entry_id)";

// Deduplicate sets before expanding their items: a set can be shared by
// many entries, and one set can contain many indirect items.
pub const ENTRY_CONTENTS: &str = "
    SELECT e.content_id FROM LiveEntries l JOIN n.Entries e USING(entry_id)
    WHERE e.content_id IS NOT NULL";
pub const ATTRIBUTE_SETS: &str = "
    SELECT e.attrs_id FROM LiveEntries l JOIN n.Entries e USING(entry_id)
    WHERE e.attrs_id IS NOT NULL";
pub const ATTRIBUTE_CONTENTS: &str = "
    SELECT a.content_id FROM LiveAttributeSets l
    CROSS JOIN c.AttributeContents a ON a.set_id=l.set_id";

pub const CONTENT_CHUNKS: &str = "
    SELECT m.content_id,m.seq,m.chunk_id,m.offset FROM LiveContents l
    CROSS JOIN c.ContentChunks m USING(content_id)";

pub const CHUNKS: &str = "
    SELECT c.chunk_id FROM LiveContents l JOIN c.Contents c USING(content_id)
    WHERE c.form=1
    UNION ALL
    SELECT m.chunk_id FROM LiveContentChunks m";

pub const PACK_ENTRIES: &str = "
    SELECT p.pack_id,p.offset,e.enc_id,e.chunk_id
    FROM c.PackEntries p
    CROSS JOIN c.Packs k USING(pack_id)
    CROSS JOIN c.Encodings e USING(enc_id)
    CROSS JOIN LiveChunks l USING(chunk_id)";

pub const ENCODINGS: &str = "
    SELECT enc_id FROM LivePackEntries";

/// A present pack needs these rows even when the chunk is expired.
pub const PRESENT_PACK_ENTRIES: &str = "
    SELECT p.pack_id,p.offset,p.enc_id FROM c.PackEntries p
    CROSS JOIN c.Packs k USING(pack_id)";

pub(super) fn live_entries(db: &Connection) -> Result<()> {
    checked(
        db.execute_batch(&format!(
            "CREATE TABLE LiveEntries (
             entry_id INTEGER PRIMARY KEY, first_kept INTEGER, last INTEGER,
             system TEXT, next_other INTEGER
         );
         INSERT INTO LiveEntries {ENTRIES};"
        )),
        "Entries",
        "live intervals",
    )?;
    Ok(())
}

pub(super) fn live_contents(db: &Connection) -> Result<()> {
    checked(
        db.execute_batch(&format!(
            "CREATE TABLE LiveAttributeSets(set_id INTEGER PRIMARY KEY);
         INSERT OR IGNORE INTO LiveAttributeSets {ATTRIBUTE_SETS};
         CREATE TABLE LiveContents(content_id INTEGER PRIMARY KEY);
         INSERT OR IGNORE INTO LiveContents {ENTRY_CONTENTS};
         INSERT OR IGNORE INTO LiveContents {ATTRIBUTE_CONTENTS};"
        )),
        "Contents",
        "live references",
    )?;
    Ok(())
}

pub(super) fn live_chunks(db: &Connection) -> Result<()> {
    checked(
        db.execute_batch(&format!(
            "CREATE TABLE LiveContentChunks(
             content_id INTEGER, seq INTEGER, chunk_id INTEGER, offset INTEGER,
             PRIMARY KEY(content_id,seq)
         ) WITHOUT ROWID;
         INSERT INTO LiveContentChunks {CONTENT_CHUNKS};
         CREATE TABLE LiveChunks(chunk_id INTEGER PRIMARY KEY);
         INSERT OR IGNORE INTO LiveChunks {CHUNKS};"
        )),
        "Chunks",
        "live references",
    )?;
    Ok(())
}

pub(super) fn live_locations(db: &Connection) -> Result<()> {
    checked(
        db.execute_batch(&format!(
            "CREATE TABLE LivePackEntries(
             pack_id INTEGER, offset INTEGER, enc_id INTEGER, chunk_id INTEGER,
             PRIMARY KEY (chunk_id, pack_id, offset)
         ) WITHOUT ROWID;
         INSERT INTO LivePackEntries {PACK_ENTRIES};
         CREATE TABLE LiveEncodings(enc_id INTEGER PRIMARY KEY);
         INSERT OR IGNORE INTO LiveEncodings {ENCODINGS};"
        )),
        "PackEntries",
        "live locations",
    )?;
    Ok(())
}
