//! A disposable database for maps that need a second ordering.

use crate::engine::scratch::{ScratchDirectory, scratch};
use anyhow::Result;
use rusqlite::Connection;
use std::path::Path;

const NAME: &str = "pages.sqlite";

pub(in crate::engine) struct Work {
    // Drop the connection before removing its file.
    pub(in crate::engine) db: Connection,
    _directory: Directory,
}

struct Directory(ScratchDirectory);

impl Drop for Directory {
    fn drop(&mut self) {
        if let Err(err) = self.0.close() {
            tracing::warn!("cannot remove catalog page scratch: {err:#}");
        }
    }
}

impl Work {
    pub(in crate::engine) fn new(base: &Path, schema: &str) -> Result<Self> {
        let (directory, _) = scratch(base)?;
        let mut directory = Directory(directory);
        directory.0.create_database_file(NAME)?;
        let db = Connection::open(directory.0.path().join(NAME))?;
        db.execute_batch(
            "PRAGMA journal_mode = OFF;
             PRAGMA synchronous = OFF;
             PRAGMA cache_size = -2048;
             PRAGMA temp_store = FILE;",
        )?;
        db.execute_batch(schema)?;
        Ok(Self {
            db,
            _directory: directory,
        })
    }
}
