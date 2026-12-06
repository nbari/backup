use crate::utils::crypto::{content_key_aad, encrypt, generate_file_key};
use anyhow::{Result, anyhow};
use base64::{Engine as _, engine::general_purpose};
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::{
    cmp,
    collections::HashMap,
    ffi::OsString,
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    sync::Arc,
};
use x25519_dalek::PublicKey;

/// The catalog format this version reads and writes, kept in `PRAGMA
/// user_version`. A catalog with any other number is refused: there are no
/// migrations yet, and a format this binary does not know must not be written to.
///
/// Every change to the schema gets a new number, however small: format 1 had the
/// same columns in tables that were not `STRICT`.
const CATALOG_FORMAT: i64 = 2;

/// What marks a database as a backup catalog, kept in `PRAGMA application_id`
/// ("bckp"). The format number alone says nothing about whose database it is.
const APPLICATION_ID: i64 = 0x6263_6B70;

/// How a database is opened to look at it without changing it.
const READ_ONLY: OpenFlags =
    OpenFlags::SQLITE_OPEN_READ_ONLY.union(OpenFlags::SQLITE_OPEN_NO_MUTEX);

/// The table 0.1.x recorded versions in. It knew neither mark; its catalogs are
/// recognised by this table, and because the table is called `Versions` now, a
/// 0.1.x binary fails when it opens a current catalog instead of writing to it.
const EARLIER_VERSIONS_TABLE: &str = "BackupVersions";

/// Wrapped content keys for newly-stored content, keyed by content id (hash):
/// `hash -> (wrapped_key, ephemeral_public_key)`. Produced by the engine when it
/// seals + uploads a blob, and recorded verbatim in `Files`.
pub type SealedKeys = HashMap<String, (Vec<u8>, [u8; 32])>;

#[derive(Clone, Debug)]
pub struct ScannedFile {
    pub path: PathBuf,
    pub hash: String,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RestoreEntry {
    pub path: PathBuf,
    pub hash: String,
}

/// A file entry for browsing: its stable id (`FileNames.name_id`) and full path.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ViewEntry {
    pub id: i64,
    pub path: PathBuf,
}

#[derive(Clone)]
pub struct SqliteCatalog {
    db_path: PathBuf,
    pool: Arc<Pool<SqliteConnectionManager>>,
}

impl SqliteCatalog {
    /// Initialize a metadata catalog database.
    ///
    /// # Errors
    /// Returns an error if the database cannot be initialized.
    pub fn initialize(db_path: &Path) -> Result<Self> {
        create_metadata_schema(db_path)?;
        Self::open(db_path)
    }

    /// Open an existing metadata catalog database.
    ///
    /// # Errors
    /// Returns an error if the connection pool cannot be created, or if the
    /// catalog is not in the format this version supports.
    pub fn open(db_path: &Path) -> Result<Self> {
        let db_path = &catalog_file(db_path)?;
        // Look before touching anything: the pool switches the database to WAL,
        // and a database that is not a catalog in this format stays as it is.
        {
            let conn = Connection::open_with_flags(db_path, READ_ONLY)?;
            check_catalog_format(&conn)?;
        }
        let pool = create_connection_pool(db_path)?;
        Ok(Self {
            db_path: db_path.clone(),
            pool,
        })
    }

    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Read the backup public key.
    ///
    /// # Errors
    /// Returns an error if the public key cannot be read or decoded.
    pub fn public_key(&self) -> Result<PublicKey> {
        get_public_key(&self.db_path)
    }

    /// Save the backup public key.
    ///
    /// # Errors
    /// Returns an error if the key cannot be stored.
    pub fn save_public_key(&self, public_key: &PublicKey) -> Result<()> {
        let conn = self.pool.get()?;

        let public_key_b64 = general_purpose::STANDARD.encode(public_key.as_bytes());
        conn.execute(
            "INSERT INTO Config (name, value) VALUES ('public_key', ?1)",
            params![public_key_b64],
        )?;

        Ok(())
    }

    /// Save the naming key sealed to the backup public key.
    ///
    /// The blob is ciphertext (`ephemeral_public_key || wrapped_key`) and can
    /// only be opened with the recovery mnemonic, so storing it in the catalog
    /// leaks nothing at rest.
    ///
    /// # Errors
    /// Returns an error if the sealed key cannot be stored.
    pub fn save_sealed_naming_key(&self, sealed: &[u8]) -> Result<()> {
        let conn = self.pool.get()?;

        let sealed_b64 = general_purpose::STANDARD.encode(sealed);
        conn.execute(
            "INSERT INTO Config (name, value) VALUES ('sealed_naming_key', ?1)",
            params![sealed_b64],
        )?;

        Ok(())
    }

    /// Save the public key and the sealed naming key together in one transaction.
    ///
    /// Both are written at backup-creation time; doing it atomically avoids a
    /// half-initialized catalog (public key present but naming key missing, or
    /// vice versa) if the process dies mid-write. `INSERT OR REPLACE` keeps it
    /// idempotent if creation is retried.
    ///
    /// # Errors
    /// Returns an error if either key cannot be stored.
    pub fn save_keys(&self, public_key: &PublicKey, sealed_naming_key: &[u8]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        let public_key_b64 = general_purpose::STANDARD.encode(public_key.as_bytes());
        let sealed_b64 = general_purpose::STANDARD.encode(sealed_naming_key);
        tx.execute(
            "INSERT OR REPLACE INTO Config (name, value) VALUES ('public_key', ?1)",
            params![public_key_b64],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO Config (name, value) VALUES ('sealed_naming_key', ?1)",
            params![sealed_b64],
        )?;

        tx.commit()?;

        Ok(())
    }

    /// Read the sealed naming key.
    ///
    /// # Errors
    /// Returns an error if the sealed key is missing or cannot be decoded.
    pub fn sealed_naming_key(&self) -> Result<Vec<u8>> {
        let conn = self.pool.get()?;

        let sealed_b64: String = conn
            .query_row(
                "SELECT value FROM Config WHERE name='sealed_naming_key'",
                [],
                |row| row.get(0),
            )
            .map_err(|err| anyhow!("Sealed naming key not found: {err}"))?;

        Ok(general_purpose::STANDARD.decode(sealed_b64)?)
    }

    /// Save configured backup directories.
    ///
    /// # Errors
    /// Returns an error if any directory cannot be stored.
    pub fn save_directories(&self, dirs: &[PathBuf]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        let mut stmt = tx.prepare("INSERT OR IGNORE INTO config_directories (path) VALUES (?1)")?;

        for dir in dirs {
            stmt.execute(params![path_bytes(dir)])?;
        }

        drop(stmt);
        tx.commit()?;

        Ok(())
    }

    /// Save configured backup files.
    ///
    /// # Errors
    /// Returns an error if any file path cannot be stored.
    pub fn save_files(&self, files: &[PathBuf]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        let directories = configured_directories(&tx)?;
        let mut stmt = tx.prepare("INSERT OR IGNORE INTO config_files (path) VALUES (?1)")?;

        for file in files {
            let is_child = directories.iter().any(|dir| file.starts_with(dir));

            if !is_child {
                stmt.execute(params![path_bytes(file)])?;
            }
        }

        drop(stmt);
        tx.commit()?;

        Ok(())
    }

    /// Replace the configured directories with the given set.
    ///
    /// # Errors
    /// Returns an error if the directories cannot be stored.
    pub fn set_directories(&self, dirs: &[PathBuf]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        tx.execute("DELETE FROM config_directories", [])?;

        let mut stmt = tx.prepare("INSERT OR IGNORE INTO config_directories (path) VALUES (?1)")?;
        for dir in dirs {
            stmt.execute(params![path_bytes(dir)])?;
        }

        drop(stmt);
        tx.commit()?;

        Ok(())
    }

    /// Replace the configured files with the given set (stored verbatim).
    ///
    /// # Errors
    /// Returns an error if the files cannot be stored.
    pub fn set_files(&self, files: &[PathBuf]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        tx.execute("DELETE FROM config_files", [])?;

        let mut stmt = tx.prepare("INSERT OR IGNORE INTO config_files (path) VALUES (?1)")?;
        for file in files {
            stmt.execute(params![path_bytes(file)])?;
        }

        drop(stmt);
        tx.commit()?;

        Ok(())
    }

    /// Return configured backup directories.
    ///
    /// # Errors
    /// Returns an error if the directories cannot be read.
    pub fn configured_directories(&self) -> Result<Vec<PathBuf>> {
        let conn = self.pool.get()?;
        configured_directories(&conn)
    }

    /// Return configured backup files.
    ///
    /// # Errors
    /// Returns an error if the files cannot be read.
    pub fn configured_files(&self) -> Result<Vec<PathBuf>> {
        let conn = self.pool.get()?;
        configured_files(&conn)
    }

    /// Whether content with this id already has a stored blob (a `Files` row).
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be queried.
    pub fn is_stored(&self, hash: &str) -> Result<bool> {
        let conn = self.pool.get()?;
        Ok(get_file_id(&conn, hash)?.is_some())
    }

    /// Return the wrapped content key (`encrypted_key`, `ephemeral_public_key`)
    /// for a content id — what restore needs to unwrap and decrypt the blob.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be queried or the stored key is malformed.
    pub fn wrapped_content_key(&self, hash: &str) -> Result<Option<(Vec<u8>, [u8; 32])>> {
        let conn = self.pool.get()?;

        let row = conn
            .query_row(
                "SELECT encrypted_key, ephemeral_public_key FROM Files WHERE hash = ?1",
                params![hash],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;

        match row {
            Some((wrapped, eph)) => {
                let eph: [u8; 32] = eph
                    .try_into()
                    .map_err(|_| anyhow!("stored ephemeral public key has wrong length"))?;
                Ok(Some((wrapped, eph)))
            }
            None => Ok(None),
        }
    }

    /// Return every stored content id (`Files.hash`).
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be queried.
    pub fn all_content_ids(&self) -> Result<Vec<String>> {
        let conn = self.pool.get()?;
        let ids = conn
            .prepare("SELECT hash FROM Files")?
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(ids)
    }

    /// Replace the wrapped content key for a content id (used by repair when a
    /// blob is re-sealed with a fresh key).
    ///
    /// # Errors
    /// Returns an error if the update fails.
    pub fn update_content_key(&self, hash: &str, wrapped: &[u8], eph: &[u8; 32]) -> Result<()> {
        let conn = self.pool.get()?;
        let rows = conn.execute(
            "UPDATE Files SET encrypted_key = ?2, ephemeral_public_key = ?3 WHERE hash = ?1",
            params![hash, wrapped, eph.as_slice()],
        )?;
        // The caller re-sealed a blob with a fresh key; if no row matched, the new
        // key would be silently dropped, leaving the blob unrecoverable. Fail loudly.
        if rows != 1 {
            return Err(anyhow!(
                "update_content_key: expected 1 Files row for hash {hash}, updated {rows}"
            ));
        }
        Ok(())
    }

    /// Save backup destinations (filesystem paths and/or S3 targets).
    ///
    /// # Errors
    /// Returns an error if any destination cannot be stored.
    pub fn save_destinations(&self, destinations: &[String]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        let mut stmt =
            tx.prepare("INSERT OR IGNORE INTO config_destinations (target) VALUES (?1)")?;
        for target in destinations {
            stmt.execute(params![target])?;
        }

        drop(stmt);
        tx.commit()?;

        Ok(())
    }

    /// Replace the configured destinations with the given set.
    ///
    /// # Errors
    /// Returns an error if the destinations cannot be stored.
    pub fn set_destinations(&self, destinations: &[String]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        tx.execute("DELETE FROM config_destinations", [])?;

        let mut stmt =
            tx.prepare("INSERT OR IGNORE INTO config_destinations (target) VALUES (?1)")?;
        for target in destinations {
            stmt.execute(params![target])?;
        }

        drop(stmt);
        tx.commit()?;

        Ok(())
    }

    /// Return configured backup destinations.
    ///
    /// # Errors
    /// Returns an error if the destinations cannot be read.
    pub fn configured_destinations(&self) -> Result<Vec<String>> {
        let conn = self.pool.get()?;

        let destinations = conn
            .prepare("SELECT target FROM config_destinations")?
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        Ok(destinations)
    }

    /// Create a backup version.
    ///
    /// # Errors
    /// Returns an error if the version cannot be stored.
    pub fn create_version(&self) -> Result<i64> {
        let conn = self.pool.get()?;

        conn.execute("INSERT INTO Versions (timestamp) VALUES (unixepoch())", [])?;

        Ok(conn.last_insert_rowid())
    }

    /// Record a completed scan into version metadata.
    ///
    /// # Errors
    /// Returns an error if scanned files cannot be written atomically.
    pub fn record_scan(
        &self,
        public_key: PublicKey,
        sealed_keys: &SealedKeys,
        version: i64,
        scanned_files: &[ScannedFile],
        close_missing_files: bool,
        progress: Option<&dyn Fn(usize)>,
    ) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        tx.execute(
            "CREATE TEMP TABLE IF NOT EXISTS seen_files (
                path_id INTEGER NOT NULL,
                name BLOB NOT NULL,
                PRIMARY KEY (path_id, name)
            ) STRICT",
            [],
        )?;
        tx.execute("DELETE FROM seen_files", [])?;

        let scanned_file_count = scanned_files.len();

        for (index, scanned_file) in scanned_files.iter().enumerate() {
            upsert_scanned_file(&tx, public_key, sealed_keys, version, scanned_file)?;
            if let Some(progress) = progress {
                let written_files = index + 1;
                if written_files == scanned_file_count || written_files % 100 == 0 {
                    progress(written_files);
                }
            }
        }

        if close_missing_files {
            close_deleted_files(&tx, version)?;
        }

        // Mark the version complete in the same transaction as its metadata, so
        // "complete" means the metadata is committed (and, since uploads run
        // first, all its blobs are stored). Interrupted runs never reach here.
        tx.execute(
            "UPDATE Versions SET completed_at = unixepoch() WHERE version_id = ?1",
            params![version],
        )?;

        tx.commit()?;

        Ok(())
    }

    /// Query restorable path/hash entries for a version.
    ///
    /// # Errors
    /// Returns an error if restore metadata cannot be read.
    pub fn restore_entries(&self, version: i64) -> Result<Vec<RestoreEntry>> {
        let conn = self.pool.get()?;
        restore_entries(&conn, version)
    }

    /// List browsable file entries active at a version, optionally scoped to a
    /// directory subtree.
    ///
    /// # Errors
    /// Returns an error if the metadata cannot be read.
    pub fn view_entries(&self, version: i64, root: Option<&Path>) -> Result<Vec<ViewEntry>> {
        let conn = self.pool.get()?;
        view_entries(&conn, version, root)
    }

    /// Resolve a file id (`FileNames.name_id`) to its full path, if it is active
    /// at the given version.
    ///
    /// # Errors
    /// Returns an error if the metadata cannot be read.
    pub fn file_path_at_version(&self, name_id: i64, version: i64) -> Result<Option<PathBuf>> {
        let conn = self.pool.get()?;

        let row = conn
            .query_row(
                "SELECT Paths.path, FileNames.name
                 FROM FileNames
                 JOIN Paths ON Paths.path_id = FileNames.path_id
                 WHERE FileNames.name_id = ?1
                   AND FileNames.first_version <= ?2
                   AND (FileNames.last_version IS NULL OR FileNames.last_version >= ?2)",
                params![name_id, version],
                |row| Ok(joined_path(row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        Ok(row)
    }

    /// Return the most recent backup version, or `None` if no runs are recorded.
    ///
    /// # Errors
    /// Returns an error if the version metadata cannot be read.
    pub fn latest_version(&self) -> Result<Option<i64>> {
        let conn = self.pool.get()?;

        Ok(conn.query_row(
            "SELECT MAX(version_id) FROM Versions WHERE completed_at IS NOT NULL",
            [],
            |row| row.get::<_, Option<i64>>(0),
        )?)
    }

    /// Return the unix timestamp (seconds) a version was recorded.
    ///
    /// # Errors
    /// Returns an error if the version metadata cannot be read.
    pub fn version_timestamp(&self, version: i64) -> Result<Option<i64>> {
        let conn = self.pool.get()?;

        let timestamp = conn
            .query_row(
                "SELECT timestamp FROM Versions WHERE version_id = ?1",
                params![version],
                |row| row.get::<_, Option<i64>>(0),
            )
            .optional()?
            .flatten();

        Ok(timestamp)
    }

    /// Count rows in a table.
    ///
    /// # Errors
    /// Returns an error if the table cannot be queried.
    #[cfg(test)]
    pub(crate) fn count_rows(&self, table: &str) -> Result<i64> {
        if !matches!(table, "Files" | "FileNames") {
            return Err(anyhow!("Unsupported count table"));
        }

        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(&format!("SELECT COUNT(*) FROM {table}"))?;

        Ok(stmt.query_row([], |row| row.get(0))?)
    }

    /// Count distinct file hashes.
    ///
    /// # Errors
    /// Returns an error if file metadata cannot be queried.
    #[cfg(test)]
    pub(crate) fn count_unique_hashes(&self) -> Result<i64> {
        let conn = self.pool.get()?;

        Ok(
            conn.query_row("SELECT COUNT(DISTINCT hash) FROM Files", [], |row| {
                row.get(0)
            })?,
        )
    }

    /// Count active filename rows.
    ///
    /// # Errors
    /// Returns an error if filename metadata cannot be queried.
    #[cfg(test)]
    pub(crate) fn count_active_file_names(&self) -> Result<i64> {
        let conn = self.pool.get()?;

        Ok(conn.query_row(
            "SELECT COUNT(*) FROM FileNames WHERE last_version IS NULL",
            [],
            |row| row.get(0),
        )?)
    }

    /// Ensure private recovery material is not persisted.
    ///
    /// # Errors
    /// Returns an error if the config table cannot be queried.
    #[cfg(test)]
    pub(crate) fn recovery_secret_count(&self) -> Result<i64> {
        let conn = self.pool.get()?;

        Ok(conn.query_row(
            "SELECT COUNT(*)
             FROM Config
             WHERE name IN ('mnemonic', 'password', 'private_key')",
            [],
            |row| row.get(0),
        )?)
    }

    /// Return one wrapped file key for test verification.
    ///
    /// # Errors
    /// Returns an error if file key metadata cannot be read.
    #[cfg(test)]
    pub(crate) fn first_wrapped_file_key(&self) -> Result<(String, Vec<u8>, [u8; 32])> {
        let conn = self.pool.get()?;
        let (hash, encrypted_key, ephemeral_public_key): (String, Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT hash, encrypted_key, ephemeral_public_key FROM Files LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;

        let ephemeral_public_key = ephemeral_public_key
            .try_into()
            .map_err(|_| anyhow!("Invalid ephemeral public key length"))?;

        Ok((hash, encrypted_key, ephemeral_public_key))
    }
}

/// Create the metadata schema used by backup databases.
///
/// Every table is `STRICT`: a column holds the type it declares and nothing else.
/// Every file system path and name is a BLOB holding its bytes exactly as the
/// file system gave them, so text cannot be stored in its place: a name is never
/// decoded, one that is not valid UTF-8 is stored and restored as it is, and two
/// different names can never become the same row. Text is produced only for
/// display.
///
/// # Errors
/// Returns an error if the database cannot be opened, already holds something
/// else than a catalog in the current format, or a schema statement fails.
pub fn create_metadata_schema(db_path: &Path) -> Result<()> {
    let db_path = &catalog_file(db_path)?;
    // A file with something in it is only looked at: it must already be a
    // catalog in this format, and a writable connection would change it (it
    // checkpoints a write-ahead log, for one).
    if std::fs::metadata(db_path).is_ok_and(|metadata| metadata.len() > 0) {
        let conn = Connection::open_with_flags(db_path, READ_ONLY)?;
        return check_catalog_format(&conn);
    }

    let mut conn = Connection::open(db_path)?;
    // Decide and create under one write lock: only a database with nothing in it
    // and no mark of its own is initialized.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let objects: i64 = tx.query_row("SELECT COUNT(*) FROM sqlite_master", [], |row| row.get(0))?;
    if objects != 0 || format_number(&tx)? != 0 || application_id(&tx)? != 0 {
        return check_catalog_format(&tx);
    }

    tx.execute_batch(
        "CREATE TABLE Config (
            name TEXT PRIMARY KEY,
            value TEXT NOT NULL
        ) STRICT;

        CREATE TABLE Files (
            file_id INTEGER PRIMARY KEY,
            hash TEXT NOT NULL UNIQUE,
            encrypted_key BLOB NOT NULL,
            ephemeral_public_key BLOB NOT NULL
        ) STRICT;

        CREATE TABLE Paths (
            path_id INTEGER PRIMARY KEY,
            path BLOB NOT NULL UNIQUE
        ) STRICT;

        CREATE TABLE FileNames (
            name_id INTEGER PRIMARY KEY,
            path_id INTEGER NOT NULL,
            name BLOB NOT NULL,
            file_id INTEGER NOT NULL,
            first_version INTEGER NOT NULL,
            last_version INTEGER,

            FOREIGN KEY (path_id) REFERENCES Paths(path_id),
            FOREIGN KEY (file_id) REFERENCES Files(file_id),
            CHECK(last_version IS NULL OR last_version >= first_version),

            UNIQUE(path_id, name, first_version)
        ) STRICT;

        -- timestamp and completed_at are Unix seconds.
        CREATE TABLE Versions (
            version_id INTEGER PRIMARY KEY,
            timestamp INTEGER NOT NULL DEFAULT (unixepoch()),
            completed_at INTEGER
        ) STRICT;

        CREATE TABLE config_directories (
            id INTEGER PRIMARY KEY,
            path BLOB NOT NULL UNIQUE
        ) STRICT;

        CREATE TABLE config_files (
            id INTEGER PRIMARY KEY,
            path BLOB NOT NULL UNIQUE
        ) STRICT;

        CREATE TABLE config_destinations (
            id INTEGER PRIMARY KEY,
            target TEXT NOT NULL UNIQUE
        ) STRICT;

        CREATE INDEX idx_files_version
            ON FileNames(first_version, last_version);

        CREATE UNIQUE INDEX idx_filenames_one_active
            ON FileNames(path_id, name)
            WHERE last_version IS NULL;

        CREATE INDEX idx_filenames_path_history
            ON FileNames(path_id, name, first_version, last_version);",
    )?;
    tx.pragma_update(None, "application_id", APPLICATION_ID)?;
    tx.pragma_update(None, "user_version", CATALOG_FORMAT)?;
    tx.commit()?;

    Ok(())
}

/// The path a catalog is opened by: the absolute form of the one given.
///
/// `SQLite` reads a name that starts with `file:` as a URI, and a relative path
/// can start that way; it would then open another file than the one the file
/// system is asked about. An absolute path is never read as a URI.
fn catalog_file(db_path: &Path) -> Result<PathBuf> {
    Ok(std::path::absolute(db_path)?)
}

fn format_number(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("PRAGMA user_version", [], |row| row.get(0))?)
}

fn application_id(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("PRAGMA application_id", [], |row| row.get(0))?)
}

fn has_table(conn: &Connection, table: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        params![table],
        |row| row.get(0),
    )?)
}

/// Refuse a database that is not a catalog in the format this version supports:
/// it must carry the catalog mark and this format number.
///
/// # Errors
/// Returns an error that says what the database is instead; it is not modified.
fn check_catalog_format(conn: &Connection) -> Result<()> {
    let format = format_number(conn)?;

    if application_id(conn)? == APPLICATION_ID {
        if format == CATALOG_FORMAT {
            return Ok(());
        }
        return Err(anyhow!(
            "Catalog format {format} is not supported by this version of backup, which \
             uses format {CATALOG_FORMAT}"
        ));
    }
    if has_table(conn, EARLIER_VERSIONS_TABLE)? {
        return Err(anyhow!(
            "This backup was created by an earlier version of backup, whose catalog \
             format is no longer supported. Create the backup again."
        ));
    }
    Err(anyhow!("Not a backup catalog"))
}

/// Read the backup public key from a `SQLite` database.
/// # Errors
/// Returns an error if the database cannot be read or the stored key is invalid.
pub fn get_public_key(db_path: &Path) -> Result<PublicKey> {
    let db_path = &catalog_file(db_path)?;
    let conn = Connection::open_with_flags(db_path, READ_ONLY)?;
    check_catalog_format(&conn)?;

    let mut stmt = conn.prepare("SELECT value FROM Config WHERE name='public_key'")?;

    let key: String = stmt.query_row([], |row| row.get(0))?;

    let key = general_purpose::STANDARD.decode(key)?;

    if key.len() != 32 {
        return Err(anyhow!("Invalid private key length"));
    }

    // Convert Vec<u8> to [u8; 32]
    let key_array: [u8; 32] = key
        .try_into()
        .map_err(|_| anyhow!("Failed to convert key to 32-byte array"))?;

    Ok(PublicKey::from(key_array))
}

fn create_connection_pool(db_file: &Path) -> Result<Arc<Pool<SqliteConnectionManager>>> {
    let manager = SqliteConnectionManager::file(db_file).with_init(|conn| {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )
    });

    // One connection per logical CPU (falling back to 1), capped at 32. SQLite
    // serializes writers under WAL, so a larger pool mainly helps concurrent reads.
    let logical = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let pool_size = u32::try_from(cmp::min(logical, 32))?;

    Ok(Arc::new(
        Pool::builder().max_size(pool_size).build(manager)?,
    ))
}

/// A path as the catalog stores it: its bytes, exactly as the file system gave
/// them.
fn path_bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

/// The path that stored bytes stand for.
fn path_from_bytes(bytes: Vec<u8>) -> PathBuf {
    PathBuf::from(OsString::from_vec(bytes))
}

/// The full path of a file from its stored directory and name.
fn joined_path(directory: Vec<u8>, name: Vec<u8>) -> PathBuf {
    path_from_bytes(directory).join(OsString::from_vec(name))
}

fn configured_directories(conn: &Connection) -> Result<Vec<PathBuf>> {
    let directories: Vec<Vec<u8>> = conn
        .prepare("SELECT path FROM config_directories")?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;

    Ok(directories.into_iter().map(path_from_bytes).collect())
}

fn configured_files(conn: &Connection) -> Result<Vec<PathBuf>> {
    let files: Vec<Vec<u8>> = conn
        .prepare("SELECT path FROM config_files")?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;

    Ok(files.into_iter().map(path_from_bytes).collect())
}

fn restore_entries(conn: &Connection, version: i64) -> Result<Vec<RestoreEntry>> {
    let mut stmt = conn.prepare(
        "SELECT Paths.path, FileNames.name, Files.hash
         FROM FileNames
         JOIN Paths ON Paths.path_id = FileNames.path_id
         JOIN Files ON Files.file_id = FileNames.file_id
         WHERE FileNames.first_version <= ?1
           AND (
               FileNames.last_version IS NULL
               OR FileNames.last_version >= ?1
           )
         ORDER BY Paths.path, FileNames.name",
    )?;

    let mut entries = stmt
        .query_map(params![version], |row| {
            Ok(RestoreEntry {
                path: joined_path(row.get(0)?, row.get(1)?),
                hash: row.get(2)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    entries.sort();

    Ok(entries)
}

fn view_entries(conn: &Connection, version: i64, root: Option<&Path>) -> Result<Vec<ViewEntry>> {
    // Optional subtree scope: the directory itself, and a range over Paths.path
    // (served by its unique index) for everything below it.
    let scope_sql = if root.is_some() {
        "AND (Paths.path = ?2 OR (Paths.path >= ?3 AND Paths.path < ?4))"
    } else {
        ""
    };

    let sql = format!(
        "SELECT FileNames.name_id, Paths.path, FileNames.name
         FROM FileNames
         JOIN Paths ON Paths.path_id = FileNames.path_id
         WHERE FileNames.first_version <= ?1
           AND (FileNames.last_version IS NULL OR FileNames.last_version >= ?1)
           {scope_sql}
         ORDER BY Paths.path, FileNames.name"
    );

    let mut stmt = conn.prepare(&sql)?;

    let map_row = |row: &rusqlite::Row| {
        Ok(ViewEntry {
            id: row.get(0)?,
            path: joined_path(row.get(1)?, row.get(2)?),
        })
    };

    let mut entries = match root {
        Some(root) => {
            let (directory, first, end) = subtree_bounds(root);
            stmt.query_map(params![version, directory, first, end], map_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        }
        None => stmt
            .query_map(params![version], map_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?,
    };

    entries.sort();

    Ok(entries)
}

/// The stored form of a directory, and the half-open range of stored paths that
/// lie below it: `[root/, root0)`, because `0` is the byte after `/`. Trailing
/// slashes are dropped first, and the file system root covers every absolute path.
fn subtree_bounds(root: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut directory = path_bytes(root).to_vec();
    while directory.last() == Some(&b'/') {
        directory.pop();
    }

    let mut first = directory.clone();
    first.push(b'/');
    let mut end = directory.clone();
    end.push(b'0');

    if directory.is_empty() {
        directory.push(b'/');
    }

    (directory, first, end)
}

fn upsert_scanned_file(
    conn: &Connection,
    public_key: PublicKey,
    sealed_keys: &SealedKeys,
    version: i64,
    scanned_file: &ScannedFile,
) -> Result<()> {
    let path = path_bytes(
        scanned_file
            .path
            .parent()
            .ok_or_else(|| anyhow!("Invalid file path"))?,
    );

    let file_name = scanned_file
        .path
        .file_name()
        .ok_or_else(|| anyhow!("Invalid file name"))?
        .as_bytes();

    let path_id = get_or_insert_path(conn, path)?;
    let file_id = get_or_insert_file(conn, &scanned_file.hash, public_key, sealed_keys)?;

    conn.execute(
        "INSERT OR IGNORE INTO seen_files (path_id, name)
         VALUES (?1, ?2)",
        params![path_id, file_name],
    )?;

    let active_file_id = get_active_file_id(conn, path_id, file_name)?;

    match active_file_id {
        Some(active_file_id) if active_file_id == file_id => {}
        Some(_) => {
            conn.execute(
                "UPDATE FileNames
                 SET last_version = ?1 - 1
                 WHERE path_id = ?2
                   AND name = ?3
                   AND last_version IS NULL",
                params![version, path_id, file_name],
            )?;

            insert_file_name(conn, path_id, file_name, file_id, version)?;
        }
        None => insert_file_name(conn, path_id, file_name, file_id, version)?,
    }

    Ok(())
}

fn get_or_insert_path(conn: &Connection, path: &[u8]) -> Result<i64> {
    conn.execute(
        "INSERT OR IGNORE INTO Paths (path) VALUES (?1)",
        params![path],
    )?;

    let mut stmt = conn.prepare("SELECT path_id FROM Paths WHERE path = ?1")?;

    Ok(stmt.query_row(params![path], |row| row.get(0))?)
}

fn get_or_insert_file(
    conn: &Connection,
    hash: &str,
    public_key: PublicKey,
    sealed_keys: &SealedKeys,
) -> Result<i64> {
    if let Some(file_id) = get_file_id(conn, hash)? {
        return Ok(file_id);
    }

    // Prefer the wrapped key the engine produced when it sealed+stored the blob;
    // fall back to generating one for metadata-only runs (no destinations).
    let (wrapped, e_public) = match sealed_keys.get(hash) {
        Some((wrapped, e_public)) => (wrapped.clone(), *e_public),
        None => encrypted_file_key(public_key, hash)?,
    };

    conn.execute(
        "INSERT INTO Files (hash, encrypted_key, ephemeral_public_key)
         VALUES (?1, ?2, ?3)",
        params![hash, wrapped, e_public],
    )?;

    get_file_id(conn, hash)?.ok_or_else(|| anyhow!("Failed to get inserted file id"))
}

fn get_file_id(conn: &Connection, hash: &str) -> Result<Option<i64>> {
    let mut stmt = conn.prepare("SELECT file_id FROM Files WHERE hash = ?1")?;
    let mut rows = stmt.query(params![hash])?;

    rows.next()?.map_or(Ok(None), |row| Ok(Some(row.get(0)?)))
}

fn encrypted_file_key(public_key: PublicKey, hash: &str) -> Result<(Vec<u8>, [u8; 32])> {
    let file_key = generate_file_key();
    encrypt(&file_key, &public_key, &content_key_aad(hash))
}

fn get_active_file_id(conn: &Connection, path_id: i64, file_name: &[u8]) -> Result<Option<i64>> {
    let mut stmt = conn.prepare(
        "SELECT file_id
         FROM FileNames
         WHERE path_id = ?1
           AND name = ?2
           AND last_version IS NULL",
    )?;

    let mut rows = stmt.query(params![path_id, file_name])?;

    rows.next()?.map_or(Ok(None), |row| Ok(Some(row.get(0)?)))
}

fn insert_file_name(
    conn: &Connection,
    path_id: i64,
    file_name: &[u8],
    file_id: i64,
    version: i64,
) -> Result<()> {
    conn.execute(
        "INSERT INTO FileNames (path_id, name, file_id, first_version)
         VALUES (?1, ?2, ?3, ?4)",
        params![path_id, file_name, file_id, version],
    )?;

    Ok(())
}

fn close_deleted_files(conn: &Connection, version: i64) -> Result<()> {
    conn.execute(
        "UPDATE FileNames
         SET last_version = ?1 - 1
         WHERE last_version IS NULL
           AND first_version < ?1
           AND NOT EXISTS (
               SELECT 1
               FROM seen_files
               WHERE seen_files.path_id = FileNames.path_id
                 AND seen_files.name = FileNames.name
           )",
        params![version],
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use x25519_dalek::StaticSecret;

    type Open = fn(&Path) -> Result<SqliteCatalog>;

    fn public_key() -> PublicKey {
        PublicKey::from(&StaticSecret::from([7u8; 32]))
    }

    fn catalog() -> Result<(tempfile::TempDir, SqliteCatalog)> {
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
        Ok((dir, catalog))
    }

    fn raw(bytes: &[u8]) -> PathBuf {
        PathBuf::from(OsStr::from_bytes(bytes))
    }

    /// Record a full scan of `files` (path bytes and content id) as a new version.
    fn scan(catalog: &SqliteCatalog, files: &[(&[u8], &str)]) -> Result<i64> {
        let version = catalog.create_version()?;
        let scanned: Vec<ScannedFile> = files
            .iter()
            .map(|(path, hash)| ScannedFile {
                path: raw(path),
                hash: (*hash).to_string(),
            })
            .collect();
        catalog.record_scan(
            public_key(),
            &SealedKeys::new(),
            version,
            &scanned,
            true,
            None,
        )?;
        Ok(version)
    }

    /// What a version restores, as path bytes and content id, sorted.
    fn restored(catalog: &SqliteCatalog, version: i64) -> Result<Vec<(Vec<u8>, String)>> {
        let mut entries: Vec<(Vec<u8>, String)> = catalog
            .restore_entries(version)?
            .into_iter()
            .map(|entry| (path_bytes(&entry.path).to_vec(), entry.hash))
            .collect();
        entries.sort();
        Ok(entries)
    }

    fn expected(files: &[(&[u8], &str)]) -> Vec<(Vec<u8>, String)> {
        let mut entries: Vec<(Vec<u8>, String)> = files
            .iter()
            .map(|(path, hash)| (path.to_vec(), (*hash).to_string()))
            .collect();
        entries.sort();
        entries
    }

    fn user_version(db_path: &Path) -> Result<i64> {
        let conn = Connection::open(db_path)?;
        Ok(conn.query_row("PRAGMA user_version", [], |row| row.get(0))?)
    }

    /// Names that a lossy conversion would merge: two that differ only in an
    /// invalid byte, the text both would have become, the text their display
    /// looks like, and a file below a directory with an invalid name.
    const LOOKALIKES: [(&[u8], &str); 6] = [
        (b"/b/a\xFE", "h-fe"),
        (b"/b/a\xFF", "h-ff"),
        (b"/b/a\xEF\xBF\xBD", "h-replacement-character"),
        (b"/b/a\\xFF", "h-literal-backslash"),
        (b"/b/d\xFF/in.txt", "h-in-invalid-directory"),
        (b"/b/caf\xC3\xA9.txt", "h-valid-utf8"),
    ];

    #[test]
    fn names_round_trip_byte_for_byte_and_do_not_collide() -> Result<()> {
        let (_dir, catalog) = catalog()?;

        let version = scan(&catalog, &LOOKALIKES)?;

        assert_eq!(restored(&catalog, version)?, expected(&LOOKALIKES));
        assert_eq!(catalog.count_active_file_names()?, 6);
        // The same holds when they all have the same content.
        let same: Vec<(&[u8], &str)> = LOOKALIKES.iter().map(|(path, _)| (*path, "h")).collect();
        let version = scan(&catalog, &same)?;
        assert_eq!(restored(&catalog, version)?, expected(&same));
        assert_eq!(catalog.count_active_file_names()?, 6);

        // Each id resolves to its own name, and the listing has them all.
        let listed = catalog.view_entries(version, None)?;
        assert_eq!(listed.len(), 6);
        for entry in &listed {
            assert_eq!(
                catalog.file_path_at_version(entry.id, version)?.as_ref(),
                Some(&entry.path)
            );
        }

        // Everything is stored as bytes, valid UTF-8 or not.
        let conn = Connection::open(catalog.db_path())?;
        let not_blobs: i64 = conn.query_row(
            "SELECT (SELECT COUNT(*) FROM Paths WHERE typeof(path) <> 'blob')
                  + (SELECT COUNT(*) FROM FileNames WHERE typeof(name) <> 'blob')",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(not_blobs, 0);

        Ok(())
    }

    #[test]
    fn names_that_differ_only_in_invalid_bytes_have_separate_histories() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let (fe, ff, kept): (&[u8], &[u8], &[u8]) = (b"/b/a\xFE", b"/b/a\xFF", b"/b/kept");

        let first = scan(&catalog, &[(fe, "h1"), (ff, "h2"), (kept, "h3")])?;
        let unchanged = scan(&catalog, &[(fe, "h1"), (ff, "h2"), (kept, "h3")])?;
        // One is modified and the other deleted, then the first goes back.
        let changed = scan(&catalog, &[(fe, "h4"), (kept, "h3")])?;
        let reverted = scan(&catalog, &[(fe, "h1"), (kept, "h3")])?;

        let both = expected(&[(fe, "h1"), (ff, "h2"), (kept, "h3")]);
        assert_eq!(restored(&catalog, first)?, both);
        assert_eq!(restored(&catalog, unchanged)?, both);
        assert_eq!(
            restored(&catalog, changed)?,
            expected(&[(fe, "h4"), (kept, "h3")])
        );
        assert_eq!(
            restored(&catalog, reverted)?,
            expected(&[(fe, "h1"), (kept, "h3")])
        );
        // fe: h1, h4, h1 again; ff: one closed interval; kept: one open interval.
        assert_eq!(catalog.count_rows("FileNames")?, 5);
        assert_eq!(catalog.count_active_file_names()?, 2);
        assert_eq!(catalog.count_unique_hashes()?, 4);

        Ok(())
    }

    #[test]
    fn subtree_is_selected_by_bytes() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let files: [(&[u8], &str); 7] = [
            (b"/r/f", "h1"),
            (b"/r/sub/g", "h2"),
            (b"/r/d\xFF/in", "h3"),
            (b"/r/d\xFF/deep/er", "h4"),
            // Siblings whose names start like the directory's.
            (b"/rx/f", "h5"),
            (b"/r0/f", "h6"),
            (b"/r\xFF/f", "h7"),
        ];
        let version = scan(&catalog, &files)?;

        let under = |root: &[u8]| -> Result<Vec<Vec<u8>>> {
            let mut paths: Vec<Vec<u8>> = catalog
                .view_entries(version, Some(&raw(root)))?
                .into_iter()
                .map(|entry| path_bytes(&entry.path).to_vec())
                .collect();
            paths.sort();
            Ok(paths)
        };
        let paths = |items: &[&[u8]]| -> Vec<Vec<u8>> {
            let mut paths: Vec<Vec<u8>> = items.iter().map(|path| path.to_vec()).collect();
            paths.sort();
            paths
        };

        let in_r = paths(&[b"/r/f", b"/r/sub/g", b"/r/d\xFF/in", b"/r/d\xFF/deep/er"]);
        assert_eq!(under(b"/r")?, in_r);
        assert_eq!(under(b"/r/")?, in_r);
        assert_eq!(
            under(b"/r/d\xFF")?,
            paths(&[b"/r/d\xFF/in", b"/r/d\xFF/deep/er"])
        );
        assert_eq!(under(b"/r\xFF")?, paths(&[b"/r\xFF/f"]));
        assert_eq!(under(b"/r/sub")?, paths(&[b"/r/sub/g"]));
        assert_eq!(under(b"/r/su")?, Vec::<Vec<u8>>::new());
        assert_eq!(under(b"/")?.len(), 7);

        Ok(())
    }

    #[test]
    fn configured_sources_are_kept_byte_for_byte() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let directories = [raw(b"/data/d\xFF"), raw(b"/data/plain")];
        let files = [
            raw(b"/etc/caf\xE9.conf"),
            // Below a configured directory: covered by it, not stored.
            raw(b"/data/d\xFF/inside"),
        ];

        catalog.save_directories(&directories)?;
        catalog.save_files(&files)?;
        assert_eq!(catalog.configured_directories()?, directories);
        assert_eq!(catalog.configured_files()?, [raw(b"/etc/caf\xE9.conf")]);

        catalog.set_directories(&[raw(b"/other\xFE")])?;
        catalog.set_files(&[raw(b"/f\xFE"), raw(b"/f\xFF")])?;
        assert_eq!(catalog.configured_directories()?, [raw(b"/other\xFE")]);
        assert_eq!(
            catalog.configured_files()?,
            [raw(b"/f\xFE"), raw(b"/f\xFF")]
        );

        Ok(())
    }

    #[test]
    fn text_is_refused_where_a_path_or_name_belongs() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        scan(&catalog, &[(b"/b/a", "h")])?;
        let conn = Connection::open(catalog.db_path())?;

        for statement in [
            "INSERT INTO Paths (path) VALUES ('/text')",
            "UPDATE Paths SET path = '/text'",
            "INSERT INTO FileNames (path_id, name, file_id, first_version)
             VALUES (1, 'text', 1, 9)",
            "UPDATE FileNames SET name = 'text'",
            "INSERT INTO config_directories (path) VALUES ('/text')",
            "INSERT INTO config_files (path) VALUES ('/text')",
            "CREATE TEMP TABLE seen_files (path_id INTEGER NOT NULL, name BLOB NOT NULL) STRICT;
             INSERT INTO seen_files (path_id, name) VALUES (1, 'text')",
        ] {
            let error = conn
                .execute_batch(statement)
                .err()
                .ok_or_else(|| anyhow!("accepted: {statement}"))?;
            assert!(
                error
                    .to_string()
                    .contains("cannot store TEXT value in BLOB column"),
                "{statement}: {error}"
            );
        }

        Ok(())
    }

    #[test]
    fn new_catalog_is_stamped_and_reopens() -> Result<()> {
        let (dir, catalog) = catalog()?;
        let db_path = dir.path().join("t.db");
        let version = scan(&catalog, &[(b"/b/a", "h")])?;
        drop(catalog);

        assert_eq!(user_version(&db_path)?, CATALOG_FORMAT);
        assert_eq!(
            application_id(&Connection::open(&db_path)?)?,
            APPLICATION_ID
        );
        // Every table enforces its column types.
        let not_strict: i64 = Connection::open(&db_path)?.query_row(
            "SELECT COUNT(*) FROM pragma_table_list
             WHERE schema = 'main' AND type = 'table' AND name NOT LIKE 'sqlite_%' AND strict = 0",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(not_strict, 0);
        // Initializing again leaves an existing catalog as it is.
        let reopened = SqliteCatalog::initialize(&db_path)?;
        assert_eq!(restored(&reopened, version)?, expected(&[(b"/b/a", "h")]));
        assert_eq!(
            restored(&SqliteCatalog::open(&db_path)?, version)?,
            expected(&[(b"/b/a", "h")])
        );

        Ok(())
    }

    #[test]
    fn database_that_is_not_a_current_catalog_is_refused_and_left_alone() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let make = |name: &str, sql: &str| -> Result<PathBuf> {
            let db_path = dir.path().join(name);
            Connection::open(&db_path)?.execute_batch(sql)?;
            Ok(db_path)
        };

        // What 0.1.x wrote: text columns, its own table name, no format number.
        let earlier = make(
            "earlier.db",
            "CREATE TABLE Paths (path_id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE);
             CREATE TABLE BackupVersions (version_id INTEGER PRIMARY KEY);
             INSERT INTO Paths (path) VALUES ('/b');",
        )?;
        // A catalog in a later format, and one in the format before this one,
        // whose tables were not STRICT.
        let later = dir.path().join("later.db");
        create_metadata_schema(&later)?;
        Connection::open(&later)?.pragma_update(None, "user_version", CATALOG_FORMAT + 1)?;
        let previous = make(
            "previous.db",
            &format!(
                "CREATE TABLE Paths (path_id INTEGER PRIMARY KEY, path BLOB NOT NULL UNIQUE);
                 CREATE TABLE Versions (version_id INTEGER PRIMARY KEY, timestamp INTEGER);
                 PRAGMA application_id = {APPLICATION_ID};
                 PRAGMA user_version = 1;"
            ),
        )?;
        // Databases that are not catalogs, whatever they carry: nothing, a format
        // number, the catalog mark alone, or a table with a familiar name.
        let empty = make("empty.db", "")?;
        let stamped = make("stamped.db", "PRAGMA user_version = 2;")?;
        let later_stamp = make("later-stamp.db", "PRAGMA user_version = 3;")?;
        let other = make("other.db", "CREATE VIEW v AS SELECT 1;")?;
        let same_table = make(
            "same-table.db",
            "CREATE TABLE Versions (release TEXT, timestamp INTEGER);
             PRAGMA user_version = 2;",
        )?;
        let marked = make(
            "marked.db",
            &format!("PRAGMA application_id = {APPLICATION_ID};"),
        )?;

        let (open, initialize): (Open, Open) = (SqliteCatalog::open, SqliteCatalog::initialize);
        for (db_path, message, attempts) in [
            (
                &earlier,
                "created by an earlier version",
                vec![open, initialize],
            ),
            (
                &later,
                "Catalog format 3 is not supported",
                vec![open, initialize],
            ),
            (
                &previous,
                "Catalog format 1 is not supported",
                vec![open, initialize],
            ),
            (
                &marked,
                "Catalog format 0 is not supported",
                vec![open, initialize],
            ),
            (&later_stamp, "Not a backup catalog", vec![open, initialize]),
            (&stamped, "Not a backup catalog", vec![open, initialize]),
            (&other, "Not a backup catalog", vec![open, initialize]),
            (&same_table, "Not a backup catalog", vec![open, initialize]),
            (&empty, "Not a backup catalog", vec![open]),
        ] {
            let before = std::fs::read(db_path)?;
            for attempt in attempts {
                let error = attempt(db_path)
                    .err()
                    .ok_or_else(|| anyhow!("{} was opened", db_path.display()))?;
                assert!(error.to_string().contains(message), "{error}");
                // Not a byte changed: no format number, no schema, no journal mode.
                assert_eq!(std::fs::read(db_path)?, before, "{}", db_path.display());
            }
        }

        // An empty database is what `initialize` starts from.
        SqliteCatalog::initialize(&empty)?;
        assert_eq!(user_version(&empty)?, CATALOG_FORMAT);

        Ok(())
    }

    #[test]
    fn catalog_path_is_a_file_name_not_a_uri() -> Result<()> {
        let (dir, catalog) = catalog()?;
        let db_path = dir.path().join("t.db");
        scan(&catalog, &[(b"/b/a", "h")])?;
        drop(catalog);
        let before = std::fs::read(&db_path)?;

        // As a URI this would be the catalog above; as the relative file name it
        // is, it lies below a directory called `file:` that does not exist.
        let spelled_as_uri = PathBuf::from(format!("file:{}", db_path.display()));
        assert!(!spelled_as_uri.exists());

        assert!(SqliteCatalog::open(&spelled_as_uri).is_err());
        assert!(SqliteCatalog::initialize(&spelled_as_uri).is_err());
        assert!(get_public_key(&spelled_as_uri).is_err());
        assert_eq!(std::fs::read(&db_path)?, before);

        Ok(())
    }

    #[test]
    fn public_key_is_read_from_a_catalog_only() -> Result<()> {
        let (dir, catalog) = catalog()?;
        catalog.save_public_key(&public_key())?;
        assert_eq!(get_public_key(catalog.db_path())?, public_key());

        // A database that only looks like one where the key is.
        let foreign = dir.path().join("foreign.db");
        Connection::open(&foreign)?.execute_batch(
            "CREATE TABLE Config (name TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO Config VALUES
                 ('public_key', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=');",
        )?;
        let error = get_public_key(&foreign)
            .err()
            .ok_or_else(|| anyhow!("a key was read from a database that is not a catalog"))?;
        assert!(
            error.to_string().contains("Not a backup catalog"),
            "{error}"
        );

        Ok(())
    }

    #[test]
    fn refused_database_keeps_its_write_ahead_log() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("earlier.db");
        let wal_path = dir.path().join("earlier.db-wal");

        // A 0.1.x catalog with a committed row that is still only in its log.
        let writer = Connection::open(&db_path)?;
        writer.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE BackupVersions (version_id INTEGER PRIMARY KEY);
             INSERT INTO BackupVersions DEFAULT VALUES;",
        )?;
        let (database, log) = (std::fs::read(&db_path)?, std::fs::read(&wal_path)?);
        assert_ne!(log, Vec::<u8>::new());

        for attempt in [SqliteCatalog::open as Open, SqliteCatalog::initialize] {
            let error = attempt(&db_path)
                .err()
                .ok_or_else(|| anyhow!("an earlier catalog was opened"))?;
            assert!(error.to_string().contains("created by an earlier version"));
            assert_eq!(std::fs::read(&db_path)?, database);
            assert_eq!(std::fs::read(&wal_path)?, log);
        }
        drop(writer);

        Ok(())
    }

    #[test]
    fn earlier_binaries_fail_when_they_open_the_catalog() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let conn = Connection::open(catalog.db_path())?;

        // 0.1.x starts by looking at `BackupVersions` and adding a column to it.
        assert!(!has_table(&conn, EARLIER_VERSIONS_TABLE)?);
        let error = conn
            .execute(
                "ALTER TABLE BackupVersions ADD COLUMN completed_at INTEGER",
                [],
            )
            .err()
            .ok_or_else(|| anyhow!("the earlier version's first statement succeeded"))?;
        assert!(error.to_string().contains("no such table"), "{error}");

        Ok(())
    }
}
