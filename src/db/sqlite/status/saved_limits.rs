//! The size limits saved with `edit --size-limit`, with what is on record at
//! their destinations, read together so that the two belong to one moment.

use anyhow::Result;
use rusqlite::Connection;

/// A saved limit, which only warns.
pub(crate) struct SavedLimit {
    pub(crate) dest_id: i64,
    /// The destination as messages name it.
    pub(crate) label: String,
    pub(crate) bytes: u64,
    pub(crate) used_bytes: u64,
}

/// Reads on the connection given: the caller's transaction is the moment.
pub(super) fn read(conn: &Connection) -> Result<Vec<SavedLimit>> {
    let limits = crate::db::sqlite::size_limits_in(conn)?;
    if limits.is_empty() {
        return Ok(Vec::new());
    }
    let destinations = crate::db::sqlite::configured_destinations(conn)?;
    limits
        .into_iter()
        .filter_map(|(id, bytes)| {
            let site = destinations.iter().find(|site| site.id == id)?;
            Some((site, bytes))
        })
        .map(|(site, bytes)| {
            Ok(SavedLimit {
                dest_id: site.id,
                label: site.display_label(),
                bytes,
                used_bytes: super::recorded_bytes(conn, site.id, site.ident.is_some())?,
            })
        })
        .collect()
}
