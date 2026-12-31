use std::sync::OnceLock;

use serde_json::Value;

mod anchors;
mod chunk_timing;
mod chunks;
mod codecs;
mod interoperability;
mod packs;
mod published;
mod refusals;
mod selection;
mod streams;
mod timings;
mod vectors;
mod wire_vectors;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn load(text: &str, cell: &'static OnceLock<Value>) -> TestResult<&'static Value> {
    if let Some(value) = cell.get() {
        return Ok(value);
    }
    let value = serde_json::from_str(text)?;
    Ok(cell.get_or_init(|| value))
}

fn vectors() -> TestResult<&'static Value> {
    static DATA: OnceLock<Value> = OnceLock::new();
    load(
        include_str!("../../../tests/fixtures/format1/vectors.json"),
        &DATA,
    )
}

fn published() -> TestResult<&'static Value> {
    static DATA: OnceLock<Value> = OnceLock::new();
    load(
        include_str!("../../../tests/fixtures/format1/published.json"),
        &DATA,
    )
}

fn fixture(name: &str) -> TestResult<&'static Value> {
    static SQLITE: OnceLock<Value> = OnceLock::new();
    static CODECS: OnceLock<Value> = OnceLock::new();
    if let Some(case) = get(vectors()?, "done")?.get(name) {
        return Ok(case);
    }
    let codecs = load(
        include_str!("../../../tests/fixtures/format1/codecs.json"),
        &CODECS,
    )?;
    if let Some(case) = get(codecs, "done")?.get(name) {
        return Ok(case);
    }
    let sqlite = load(
        include_str!("../../../tests/fixtures/format1/sqlite.json"),
        &SQLITE,
    )?;
    get(get(sqlite, "done")?, name)
}

fn source(name: &str) -> TestResult<&'static Value> {
    get(fixture(name)?, "in")
}

fn target(name: &str) -> TestResult<&'static Value> {
    get(fixture(name)?, "out")
}

fn get<'a>(value: &'a Value, name: &str) -> TestResult<&'a Value> {
    value
        .get(name)
        .ok_or_else(|| format!("missing fixture field {name}").into())
}

fn string(value: &Value) -> TestResult<&str> {
    value
        .as_str()
        .ok_or_else(|| "expected a string in fixture".into())
}

fn txt<'a>(value: &'a Value, name: &str) -> TestResult<&'a str> {
    string(get(value, name)?)
}

fn hex(value: &Value) -> TestResult<Vec<u8>> {
    Ok(hex::decode(string(value)?)?)
}

fn bin(value: &Value, name: &str) -> TestResult<Vec<u8>> {
    hex(get(value, name)?)
}

fn cases<'a>(value: &'a Value, name: &str, count: usize) -> TestResult<&'a [Value]> {
    let cases = get(value, name)?
        .as_array()
        .ok_or("expected fixture cases")?;
    assert_eq!(cases.len(), count, "{name}");
    Ok(cases)
}

fn number(value: &Value, name: &str) -> TestResult<u64> {
    get(value, name)?
        .as_u64()
        .ok_or_else(|| format!("expected integer {name}").into())
}

fn flag(value: &Value, name: &str) -> TestResult<bool> {
    get(value, name)?
        .as_bool()
        .ok_or_else(|| format!("expected boolean {name}").into())
}

#[test]
fn self_check_caches_success_or_build_failure() -> TestResult {
    use super::{Error, check_once, self_check};

    self_check()?;
    let state = OnceLock::new();
    check_once(&state, || Ok(()))?;
    check_once(&state, || Err(Error::Signature))?;

    let state = OnceLock::new();
    let failed = check_once(&state, || Err(Error::Authentication));
    assert_eq!(failed, Err(Error::SelfCheck));
    assert_eq!(check_once(&state, || Ok(())), failed);
    assert_eq!(
        Error::SelfCheck.to_string(),
        "format 1 cryptographic self-check failed on this computer or build"
    );
    Ok(())
}
