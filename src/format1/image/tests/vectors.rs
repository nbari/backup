use std::{collections::BTreeSet, fs};

use serde_json::{Value, json};

use super::{
    super::{AttributeIssue, AttributeItems, Content, ImagePair, NamesImage, Result},
    Files, Test, authenticated, bindings, fixture, get, head, hex, number, refused, sqlite, string,
};

#[test]
fn sqlite_vectors() -> Test {
    let cases = sqlite()?;
    assert_eq!(cases.len(), 52);
    for (name, case) in cases {
        let input = get(case, "in")?;
        let output = get(case, "out")?;
        let files = Files::fixture()?;
        match string(get(case, "kind")?)? {
            "sqlite" => base_image(name, &files, input, output)?,
            "sqlite_rules" => rules(name, &files, input, output)?,
            "sqlite_refusal" => malformed(name, &files, input, output)?,
            "head_version_refusal" => {
                let admission = NamesImage::open(
                    authenticated(&files.names)?,
                    files.dir.path(),
                    files.pinned,
                    &head("head.version_mismatch.signed")?,
                );
                refused(admission, "Versions", "head version");
            }
            _ => return Err(format!("unknown fixture kind in {name}").into()),
        }
    }
    Ok(())
}

fn base_image(name: &str, files: &Files, input: &Value, output: &Value) -> Test {
    let bytes = hex(output)?;
    assert_eq!(
        blake3::hash(&bytes).to_hex().as_str(),
        string(get(input, "digest")?)?
    );
    assert_eq!(bytes.len() as u64, number(get(input, "pages")?)? * 4096);
    let names = NamesImage::open(
        authenticated(&files.names)?,
        files.dir.path(),
        files.pinned,
        &head("head.1")?,
    )?;
    let entries = names.entries(3)?.rows().collect::<Result<Vec<_>>>()?;
    assert_eq!(
        entries
            .iter()
            .map(|e| (&*e.name, e.content_id, e.size))
            .collect::<Vec<_>>(),
        [
            (std::ffi::OsStr::new("empty"), Some(1), Some(0)),
            (std::ffi::OsStr::new("one"), Some(2), Some(3)),
            (std::ffi::OsStr::new("many"), Some(3), Some(1003)),
        ]
    );
    if name == "sqlite.content" {
        let (founder, [owner, reader]) = bindings()?;
        let pair =
            names.with_content(authenticated(&files.content)?, &founder, &[&owner, &reader])?;
        assert_eq!(pair.content(1)?, Some(Content::Empty { profile: 1 }));
        assert_eq!(
            pair.content(2)?,
            Some(Content::Single {
                profile: 1,
                size: 3,
                chunk_id: 1
            })
        );
        assert!(matches!(
            pair.content(3)?,
            Some(Content::Multiple {
                profile: 1,
                size: 1003,
                chunks: 2,
                ..
            })
        ));
        assert_eq!(pair.chunks(1)?.rows().count(), 0);
        assert_eq!(pair.chunks(2)?.rows().count(), 1);
        assert_eq!(pair.chunks(3)?.rows().count(), 2);
        assert_eq!(
            locations(&pair, [1, 2])?,
            [json!([1, 16, 1]), json!([1, 35, 2])]
        );
    }
    Ok(())
}

fn patch(base: &str, change: &Value) -> Test<Vec<u8>> {
    let mut bytes = fixture(sqlite()?, base)?;
    bytes.resize(usize::try_from(number(get(change, "size")?)?)?, 0);
    let mut previous = None;
    for block in get(change, "blocks")?.as_array().ok_or("blocks")? {
        let offset = usize::try_from(number(block.get(0).ok_or("offset")?)?)?;
        let payload = hex(block.get(1).ok_or("payload")?)?;
        assert_eq!(offset % 64, 0);
        assert_eq!(payload.len(), 64);
        assert!(previous.is_none_or(|start| start + 64 <= offset));
        let target = bytes.get_mut(offset..offset + 64).ok_or("block extent")?;
        assert_ne!(target, payload);
        target.copy_from_slice(&payload);
        previous = Some(offset);
    }
    assert_eq!(
        blake3::hash(&bytes).to_hex().as_str(),
        string(get(change, "hash")?)?
    );
    Ok(bytes)
}

fn rules(name: &str, files: &Files, input: &Value, output: &Value) -> Test {
    fs::write(&files.names, patch("sqlite.names", get(input, "names")?)?)?;
    let content = get(input, "content")?;
    if !content.is_null() {
        fs::write(&files.content, patch("sqlite.content", content)?)?;
    }
    if let Some(expected) = output.get("refuse") {
        let actual = if content.is_null() {
            files.names().map(|_| ())
        } else {
            files.pair().map(|_| ())
        };
        assert!(actual.is_err(), "{name}");
        let (table, rule) = checkpoint(name, string(expected)?)?;
        refused(actual, table, rule);
    } else if content.is_null() {
        let names = files.names().map_err(|error| format!("{name}: {error}"))?;
        let mut head = head("head.1")?;
        if let Some(tip) = output.get("tip") {
            head.parent = hex(tip)?.try_into().map_err(|_| "tip length")?;
            head.generation = 100;
        } else {
            head.version = number(get(output, "version")?)?;
        }
        super::super::names::check_head(&names.db, &head)?;
    } else {
        let pair = files.pair().map_err(|error| format!("{name}: {error}"))?;
        compare_pair(&pair, output)?;
    }
    Ok(())
}

fn malformed(name: &str, files: &Files, input: &Value, output: &Value) -> Test {
    let base = string(get(input, "fixture")?)?;
    let side = base.strip_prefix("sqlite.").ok_or("image fixture")?;
    if let Some(script) = input.get("sql") {
        files.execute(side, string(script)?)?;
    }
    if let Some(offset) = input.get("offset") {
        let mut bytes = fs::read(files.side(side))?;
        *bytes
            .get_mut(usize::try_from(number(offset)?)?)
            .ok_or("mutation extent")? ^= u8::try_from(number(get(input, "xor")?)?)?;
        fs::write(files.side(side), bytes)?;
    }
    let result = if side == "names" {
        files.names().map(|_| ())
    } else {
        files.pair().map(|_| ())
    };
    let (table, rule) = checkpoint(name, string(get(output, "refuse")?)?)?;
    refused(result, table, rule);
    Ok(())
}

fn checkpoint(name: &str, reference: &str) -> Test<(&'static str, &'static str)> {
    Ok(match reference {
        "SQLite settings" => ("image", "SQLite settings"),
        "SQLite high-water mark" => ("Meta", "high-water mark"),
        "SQLite version number" if name == "sqlite.end_above_highwater" => {
            ("Ends", "version number")
        }
        "SQLite version number" => ("Entries", "version number"),
        "SQLite CatalogObjects" => ("CatalogObjects", "overlapping generation intervals"),
        "SQLite Versions" => ("Versions", "completion requires scan"),
        "SQLite contents" => ("Contents", "content form"),
        "one system per entry" => ("Entries", "one system per entry"),
        "publication parent" => ("Publications", "parent must precede child"),
        "SQLite encoding" => ("Encodings", "row bounds"),
        "SQLite attributes" => ("AttributeSets", "hash and indirect identities"),
        "lost chunk is not live" => ("LostChunks", "live chunk reference"),
        "pack encoding" => ("PackEntries", "present pack encoding"),
        "pack coverage" => ("PackEntries", "present pack coverage"),
        "recipient state" if name == "sqlite.content_removing_with_wrap" => {
            ("SessionWraps", "removing recipient has wrap")
        }
        "recipient state" => ("Recipients", "recipient state"),
        "SQLite Entries" if name == "sqlite.expired_bad_null_pair" => ("Entries", "timestamps"),
        "SQLite Entries" => ("Entries", "read state"),
        "SQLite Ends" if name == "sqlite.expired_duplicate_end" => ("Ends", "one end per entry"),
        "SQLite Ends" => ("Ends", "end precedes start"),
        _ => return Err(format!("unexpected reference checkpoint {reference}").into()),
    })
}

fn locations(pair: &ImagePair, chunks: impl IntoIterator<Item = i64>) -> Test<Vec<Value>> {
    let mut result = Vec::new();
    for chunk in chunks {
        for location in pair.locations(chunk)?.rows() {
            let location = location?;
            result.push((location.pack_id, location.offset, chunk));
        }
    }
    result.sort_unstable();
    Ok(result
        .into_iter()
        .map(|(pack, offset, chunk)| json!([pack, offset, chunk]))
        .collect())
}

fn compare_pair(pair: &ImagePair, expected: &Value) -> Test {
    let (mut chunks, mut losses, mut attributes, mut gaps) = (
        BTreeSet::new(),
        BTreeSet::new(),
        Vec::new(),
        BTreeSet::new(),
    );
    let mut seen_sets = BTreeSet::new();
    for version in pair.names().versions()?.rows() {
        let version = version?;
        for entry in pair.names().entries(version.id)?.rows() {
            let entry = entry?;
            if let Some(content) = entry.content_id {
                collect_chunks(
                    pair,
                    version.id,
                    entry.id,
                    None,
                    content,
                    &mut chunks,
                    &mut losses,
                    &mut gaps,
                )?;
            }
            if let Some(set) = entry.attrs_id {
                for binding in pair.indirect_attributes(set)?.rows() {
                    let (item, content) = binding?;
                    collect_chunks(
                        pair,
                        version.id,
                        entry.id,
                        Some(item),
                        content,
                        &mut chunks,
                        &mut losses,
                        &mut gaps,
                    )?;
                }
                if seen_sets.insert(set) {
                    let data = pair.attribute_data(set)?.ok_or("set payload")?;
                    for item in AttributeItems::new(&data)? {
                        let item = item?;
                        if let Some(issue) = item.issue(&entry.system, entry.kind == "dir", None) {
                            let issue = match issue {
                                AttributeIssue::MacosAcl => "macOS ACL",
                                AttributeIssue::UnsupportedAcl => "unsupported ACL",
                                _ => return Err(format!("unexpected item issue {issue:?}").into()),
                            };
                            let value = item.inline.ok_or("issue fixture value")?;
                            let flags = (issue == "unsupported ACL").then_some(0);
                            attributes.push(json!([
                                set,
                                item.index,
                                issue,
                                hex::encode(value),
                                flags
                            ]));
                        }
                    }
                }
            }
        }
    }
    assert_eq!(
        json!(locations(pair, chunks)?),
        *get(expected, "locations")?
    );
    compare_optional(
        expected,
        "accepted_losses",
        losses
            .into_iter()
            .map(|(chunk, time)| json!([chunk, time]))
            .collect(),
    );
    compare_optional(
        expected,
        "gaps",
        gaps.into_iter()
            .map(|(entry, item, chunk, version, lost)| json!([version, entry, item, chunk, lost]))
            .collect(),
    );
    compare_optional(expected, "metadata", attributes);
    Ok(())
}

fn compare_optional(expected: &Value, key: &str, actual: Vec<Value>) {
    if let Some(expected) = expected.get(key) {
        assert_eq!(Value::Array(actual), *expected, "{key}");
    } else {
        assert!(actual.is_empty(), "{key}");
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_chunks(
    pair: &ImagePair,
    version: i64,
    entry: i64,
    item: Option<u32>,
    content: i64,
    chunks: &mut BTreeSet<i64>,
    losses: &mut BTreeSet<(i64, i64)>,
    gaps: &mut BTreeSet<(i64, Option<u32>, i64, i64, bool)>,
) -> Test {
    for chunk in pair.chunks(content)?.rows() {
        let chunk = chunk?;
        chunks.insert(chunk.id);
        if let Some(time) = chunk.accepted_at {
            losses.insert((chunk.id, time));
        }
        if pair
            .locations(chunk.id)?
            .rows()
            .next()
            .transpose()?
            .is_none()
        {
            gaps.insert((entry, item, chunk.id, version, chunk.accepted_at.is_some()));
        }
    }
    Ok(())
}
