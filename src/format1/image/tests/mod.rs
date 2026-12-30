use std::{fs, path::Path, sync::OnceLock};

use rusqlite::Connection;
use serde_json::{Map, Value};

use super::{HeadBinding, ImageFile, ImagePair, NamesImage, Refusal, Result};
use crate::format1::{field, kem::RecipientKey};

mod model;
mod oracle;
mod rules;
mod vectors;

type Test<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

const VECTORS: &str = include_str!("../../../../tests/fixtures/format1/sqlite.json");
const RELATED: &str = include_str!("../../../../tests/fixtures/format1/vectors.json");

fn cases(
    text: &str,
    slot: &'static OnceLock<Map<String, Value>>,
) -> Test<&'static Map<String, Value>> {
    if let Some(cases) = slot.get() {
        return Ok(cases);
    }
    let mut value: Value = serde_json::from_str(text)?;
    let cases = value.get_mut("done").ok_or("missing cases")?.take();
    let Value::Object(cases) = cases else {
        return Err("invalid cases".into());
    };
    Ok(slot.get_or_init(|| cases))
}

fn sqlite() -> Test<&'static Map<String, Value>> {
    static CASES: OnceLock<Map<String, Value>> = OnceLock::new();
    cases(VECTORS, &CASES)
}

fn related() -> Test<&'static Map<String, Value>> {
    static CASES: OnceLock<Map<String, Value>> = OnceLock::new();
    cases(RELATED, &CASES)
}

fn get<'a>(value: &'a Value, key: &str) -> Test<&'a Value> {
    Ok(value.get(key).ok_or_else(|| format!("missing {key}"))?)
}

fn string(value: &Value) -> Test<&str> {
    Ok(value.as_str().ok_or("expected text")?)
}

fn hex(value: &Value) -> Test<Vec<u8>> {
    Ok(hex::decode(string(value)?)?)
}

fn number(value: &Value) -> Test<u64> {
    Ok(value.as_u64().ok_or("expected unsigned integer")?)
}

fn fixture(group: &Map<String, Value>, name: &str) -> Test<Vec<u8>> {
    hex(get(
        group
            .get(name)
            .ok_or_else(|| format!("missing fixture {name}"))?,
        "out",
    )?)
}

fn pinned() -> Test<[u8; 32]> {
    Ok(*field(&fixture(related()?, "backup_id")?, 0)?)
}

fn head(case: &str) -> Test<HeadBinding> {
    let head = fixture(related()?, case)?;
    Ok(HeadBinding {
        generation: u64::from_be_bytes(*field(&head, 10)?),
        version: u64::from_be_bytes(*field(&head, 18)?),
        commitment: *field(&head, 82)?,
        parent: *field(&head, 114)?,
    })
}

fn bindings() -> Test<(RecipientKey, [Vec<u8>; 2])> {
    let cases = related()?;
    Ok((
        RecipientKey::parse(&fixture(cases, "founder.xwing_public")?)?,
        [
            fixture(cases, "slot.coowner")?,
            fixture(cases, "slot.reader")?,
        ],
    ))
}

struct Files {
    dir: tempfile::TempDir,
    names: std::path::PathBuf,
    content: std::path::PathBuf,
    pinned: [u8; 32],
}

impl Files {
    fn new() -> Test<Self> {
        let dir = tempfile::tempdir()?;
        Ok(Self {
            names: dir.path().join("names"),
            content: dir.path().join("content"),
            dir,
            pinned: pinned()?,
        })
    }

    fn fixture() -> Test<Self> {
        let files = Self::new()?;
        files.write(
            &fixture(sqlite()?, "sqlite.names")?,
            &fixture(sqlite()?, "sqlite.content")?,
        )?;
        Ok(files)
    }

    fn write(&self, names: &[u8], content: &[u8]) -> Test {
        fs::write(&self.names, names)?;
        fs::write(&self.content, content)?;
        Ok(())
    }

    fn names(&self) -> Result<NamesImage> {
        NamesImage::open_rows(&self.names, self.dir.path(), self.pinned)
    }

    fn pair(&self) -> Result<ImagePair> {
        self.names()?.content_rows(&self.content)
    }

    fn execute(&self, side: &str, script: &str) -> Test {
        Connection::open(self.side(side))?.execute_batch(script)?;
        Ok(())
    }

    fn side(&self, side: &str) -> &Path {
        if side == "names" {
            &self.names
        } else {
            &self.content
        }
    }
}

fn refused<T>(result: Result<T>, table: &'static str, rule: &'static str) {
    assert_eq!(result.err(), Some(Refusal::Invalid { table, rule }));
}

fn authenticated(path: &Path) -> Test<ImageFile<'_>> {
    let mut hash = blake3::Hasher::new();
    hash.update_reader(fs::File::open(path)?)?;
    Ok(ImageFile {
        path,
        digest: *hash.finalize().as_bytes(),
    })
}
