use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

use serde_json::{Value, json};

mod reports;

use super::{
    super::{AttributeIssue, AttributeItems, Content, Entry, ImagePair, NamesImage, Result},
    Files, Test, authenticated, bindings, fixture, get, head, hex, number, refused, sqlite, string,
};

#[test]
fn sqlite_vectors() -> Test {
    let cases = sqlite()?;
    assert_eq!(cases.len(), 152);
    let mut failures = Vec::new();
    for (name, case) in cases {
        if let Err(error) = check_case(name, case) {
            failures.push(format!("{name}: {error}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    Ok(())
}

fn check_case(name: &str, case: &Value) -> Test {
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
        if actual.is_ok() {
            return Err(format!("accepted despite {expected}").into());
        }
        let (table, rule) = checkpoint(name, string(expected)?)?;
        if actual != Err(super::Refusal::Invalid { table, rule }) {
            return Err(format!("expected {table} {rule}, got {actual:?}").into());
        }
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
        if let Some(unread) = output.get("unread") {
            reports::unread(files, &names, unread)?;
        }
    } else {
        let pair = files.pair().map_err(|error| format!("{name}: {error}"))?;
        compare_pair(&pair, output)?;
        if let Some(metadata) = output.get("entry_metadata") {
            reports::metadata(files, &pair, metadata)?;
        }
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
        "SQLite Names" => ("Entries", "live owner name reference"),
        "SQLite Paths" => ("Entries", "live path reference"),
        "SQLite LinkGroups" => ("Entries", "live link group reference"),
        "SQLite MountPoints" => ("MountPoints", "version reference"),
        "SQLite Sources" => ("Sources", "profile reference"),
        "SQLite profile" => ("Contents", "live profile reference"),
        "missing chunk row" => ("ContentChunks", "live chunk reference"),
        "missing content" | "file size" => ("Entries", "live content and size"),
        "chunk map entry" => ("ContentChunks", "offset and extent"),
        "live encoding" => ("Encodings", "live key reference"),
        "SQLite Keys" => ("Keys", "session reference"),
        "SQLite PackCopies" => ("PackCopies", "pack and destination references"),
        "SQLite PackReads" => ("PackReads", "pack and destination references"),
        "SQLite HeldVersions" => ("HeldVersions", "kept version and destination references"),
        "SQLite CatalogObjects" if name == "sqlite.join_object_dest" => {
            ("CatalogObjects", "destination reference")
        }
        "SQLite contents" if name == "sqlite.join_single_size" => ("Contents", "single chunk size"),
        "SQLite attributes" if name == "sqlite.live_set_unresolved" => {
            ("Entries", "live attribute set")
        }
        "SQLite attributes" if name == "sqlite.join_attribute_content" => {
            ("AttributeContents", "indirect binding")
        }
        "founder recipient" => ("Recipients", "unique public keys"),
        "recipient state" if name == "sqlite.join_active_wrap" => {
            ("SessionWraps", "active recipient missing wrap")
        }
        "recipient state" if name == "sqlite.join_wrap_recipient" => {
            ("SessionWraps", "session and recipient references")
        }
        "SQLite SessionWraps" => ("SessionWraps", "session and recipient references"),
        "SQLite UnreadRoots" => (
            "UnreadRoots",
            match name {
                "sqlite.unread_bad_path" => "absolute byte path",
                "sqlite.unread_bad_detail" => "UTF-8 text",
                _ => "version and subtree",
            },
        ),
        "SQLite settings" => ("image", "SQLite settings"),
        "SQLite high-water mark" => ("Meta", "high-water mark"),
        "SQLite version number" if name.starts_with("sqlite.loss_shown_") => {
            ("LostChunks", "version number")
        }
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
        "SQLite Entries" => (
            "Entries",
            match name {
                "sqlite.attrs_id_zero" => "ID bounds",
                "sqlite.carried_torn_directory" | "sqlite.unrecognized_entry_state" => "read state",
                _ if name.ends_with("_state_unknown") => "metadata states",
                _ => "metadata references",
            },
        ),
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
    let mut seen = Observations::default();
    for row in pair.accepted_losses()?.rows() {
        let (id, time, shown) = row?;
        seen.losses.insert(id, (time, shown));
    }
    let mut attributes = Vec::new();
    let mut seen_sets = BTreeSet::new();
    for version in pair.names().versions()?.rows() {
        let version = version?;
        for entry in pair.names().entries(version.id)?.rows() {
            let entry = entry?;
            if let Some(content) = entry.content_id {
                seen.collect(pair, version.id, &entry, None, content)?;
            }
            if let Some(set) = entry.attrs_id {
                for binding in pair.indirect_attributes(set)?.rows() {
                    let (item, content) = binding?;
                    seen.collect(pair, version.id, &entry, Some(item), content)?;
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
        json!(locations(pair, seen.chunks)?),
        *get(expected, "locations")?
    );
    compare_optional(expected, "after_acceptance", seen.later);
    compare_optional(
        expected,
        "accepted_losses",
        seen.losses
            .into_iter()
            .map(|(chunk, (time, shown))| json!([chunk, time, shown]))
            .collect(),
    );
    compare_optional(
        expected,
        "gaps",
        seen.gaps
            .into_iter()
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

#[derive(Default)]
struct Observations {
    chunks: BTreeSet<i64>,
    losses: BTreeMap<i64, (i64, i64)>,
    gaps: BTreeSet<(i64, Option<u32>, i64, i64, bool)>,
    later: Vec<Value>,
}

impl Observations {
    fn collect(
        &mut self,
        pair: &ImagePair,
        version: i64,
        entry: &Entry,
        item: Option<u32>,
        content: i64,
    ) -> Test {
        for chunk in pair.chunks(content)?.rows() {
            let chunk = chunk?;
            self.chunks.insert(chunk.id);
            let loss = self.losses.get(&chunk.id);
            assert_eq!(chunk.accepted_at, loss.map(|&(time, _)| time));
            if loss.is_some_and(|&(_, shown)| version > shown) {
                self.later.push(json!([
                    version,
                    entry.id,
                    item,
                    chunk.id,
                    hex::encode(entry.path.as_os_str().as_encoded_bytes())
                ]));
            }
            if pair
                .locations(chunk.id)?
                .rows()
                .next()
                .transpose()?
                .is_none()
            {
                self.gaps
                    .insert((entry.id, item, chunk.id, version, loss.is_some()));
            }
        }
        Ok(())
    }
}
