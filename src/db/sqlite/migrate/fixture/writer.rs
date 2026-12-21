//! Add schemas to the archive, but capture catalog pairs only outside it.

use super::{CATALOG_FORMAT, SqliteCatalog, fixtures, schema, write_listing};
use crate::{db::sqlite::create_metadata_schema, utils::format::escaped_path};
use anyhow::{Result, ensure};
use rusqlite::Connection;
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};

pub(crate) fn write_schema_fixture() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("fresh.db");
    create_metadata_schema(&path)?;
    let text = schema::text(&Connection::open(&path)?)?;
    append_schema(&fixtures(), CATALOG_FORMAT, &text)
}

fn append_schema(archive: &Path, number: i64, text: &str) -> Result<()> {
    let path = archive.join(format!("schema-{number}.sql"));
    match fs::read_to_string(&path) {
        Ok(old) => ensure!(old == text, "Refusing to replace {}", escaped_path(&path)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            File::create_new(path)?.write_all(text.as_bytes())?;
        }
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

pub(crate) struct NewPair {
    database: PathBuf,
    listing: PathBuf,
}

pub(crate) fn prepare_fixtures(output: &Path) -> Result<NewPair> {
    NewPair::new(&fixtures(), output, CATALOG_FORMAT)
}

impl NewPair {
    fn new(archive: &Path, output: &Path, number: i64) -> Result<Self> {
        let database = format!("format-{number}.db");
        let listing = format!("format-{number}.expected");
        ensure!(
            !archive.join(&database).try_exists()? && !archive.join(&listing).try_exists()?,
            "A catalog fixture for format {number} already exists"
        );
        ensure!(
            fs::read_dir(output)?.next().is_none(),
            "Fixture output directory must be empty"
        );
        Ok(Self {
            database: output.join(database),
            listing: output.join(listing),
        })
    }

    pub(crate) fn write_catalog_fixture(self, path: &Path) -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("fixture.db");
        SqliteCatalog::open_to_read(path)?.paged_snapshot_into(&image)?;
        let reader = SqliteCatalog::open_private_image(&image)?;
        let mut listing = Vec::new();
        write_listing(&reader, &mut listing)?;
        self.write(&fs::read(image)?, &listing)
    }

    fn write(self, image: &[u8], listing: &[u8]) -> Result<()> {
        let mut db = File::create_new(self.database)?;
        let mut expected = File::create_new(self.listing)?;
        db.write_all(image)?;
        expected.write_all(listing)?;
        Ok(())
    }
}

#[test]
fn migration_fixture_maintenance_only_adds_a_new_number() -> Result<()> {
    use crate::engine::testing::tree;

    let archive = tempfile::tempdir()?;
    let output = tempfile::tempdir()?;
    let (saved, out) = (archive.path(), output.path());
    for name in [
        "format-47.db",
        "format-48.db",
        "format-48.expected",
        "schema-48.sql",
    ] {
        fs::write(saved.join(name), name)?;
    }
    let mut expected = tree(saved)?;
    assert!(NewPair::new(saved, out, 48).is_err());
    assert!(NewPair::new(saved, saved, 49).is_err());
    assert!(append_schema(saved, 48, "changed").is_err());
    append_schema(saved, 49, "later")?;
    append_schema(saved, 49, "later")?;
    expected.insert("schema-49.sql".into(), b"later".to_vec());
    assert_eq!(tree(saved)?, expected);

    let pair = NewPair::new(saved, out, 49)?;
    let competing = NewPair::new(saved, out, 49)?;
    pair.write(b"new database", b"new listing")?;
    assert!(competing.write(b"replacement", b"replacement").is_err());
    assert_eq!(
        tree(out)?,
        [
            ("format-49.db".into(), b"new database".to_vec()),
            ("format-49.expected".into(), b"new listing".to_vec()),
        ]
        .into()
    );
    let other = tempfile::tempdir()?;
    let pair = NewPair::new(saved, other.path(), 49)?;
    let listing = other.path().join("format-49.expected");
    fs::write(&listing, "already here")?;
    assert!(pair.write(b"other", b"replacement").is_err());
    assert_eq!(fs::read(listing)?, b"already here");
    Ok(())
}
