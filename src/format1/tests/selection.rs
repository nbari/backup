use std::{
    fs,
    os::unix::fs::{PermissionsExt as _, symlink},
    path::Path,
};

use serde_json::Value;

use super::{TestResult, get, hex, source, string, target, txt, wire_vectors::flip};
use crate::{
    engine::{
        format1::{Destination, SelectionNotice, select_exact},
        testing::TempRoot,
    },
    format1::{
        head::{Authority, Operation},
        sign::BackupId,
        text::CatalogCode,
    },
    storage::DestinationKind,
    utils::format::escaped_path,
};

fn group(kind: &str, count: usize) -> TestResult<Vec<&'static str>> {
    use std::sync::OnceLock;
    static DATA: OnceLock<Value> = OnceLock::new();
    let codecs = super::load(
        include_str!("../../../tests/fixtures/format1/codecs.json"),
        &DATA,
    )?;
    let names = get(codecs, "done")?
        .as_object()
        .ok_or("fixture cases")?
        .iter()
        .filter(|(_, value)| value.get("kind").and_then(Value::as_str) == Some(kind))
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(names.len(), count);
    Ok(names)
}

fn fixture(input: &Value) -> TestResult<(&str, &str, Vec<u8>)> {
    let name = input.as_str().map_or_else(|| txt(input, "fixture"), Ok)?;
    let path = input
        .get("path")
        .map_or_else(|| txt(source(name)?, "path"), string)?;
    let mut wire = hex(target(name)?)?;
    if input.get("offset").is_some() {
        flip(&mut wire, input)?;
    }
    // The path may be an override in the selection fixture.
    Ok((name, path, wire))
}

fn layout(base: &Path, id: &BackupId, input: &Value) -> TestResult {
    let root = base.join(id.namespace());
    fs::create_dir_all(&root)?;
    let mut marker = hex(target("marker")?)?;
    if let Some(destination) = input.get("destination") {
        marker
            .get_mut(11..27)
            .ok_or("marker destination")?
            .copy_from_slice(&hex(destination)?);
    }
    fs::write(root.join("destination"), marker)?;
    match input.get("directories") {
        Some(Value::Null) => fs::write(root.join("heads"), b"obstructed listing")?,
        Some(dirs) => {
            for directory in string(dirs)?.lines() {
                fs::create_dir_all(root.join(directory))?;
            }
        }
        None => {}
    }
    if let Some(entries) = input.get("entries").or_else(|| input.get("heads")) {
        for entry in entries.as_array().ok_or("fixture heads")? {
            let (_, path, wire) = fixture(entry)?;
            let path = root.join(path);
            fs::create_dir_all(path.parent().ok_or("head directory")?)?;
            fs::write(path, wire)?;
        }
    }
    if let Some(junk) = input.get("junk_paths") {
        for path in string(junk)?.lines() {
            fs::write(root.join(path), b"short")?;
        }
    }
    if let Some(unreadable) = input.get("unreadable") {
        for path in unreadable.as_array().ok_or("unreadable fixture names")? {
            symlink("unreadable-object", root.join(string(path)?))?;
        }
    }
    Ok(())
}

async fn destination(base: &Path, id: &BackupId) -> TestResult<Destination> {
    Ok(Destination::open(DestinationKind::Filesystem, &escaped_path(base), id).await?)
}

fn chosen_wire(name: &str, actual: &[u8]) -> TestResult {
    assert_eq!(actual, hex(target(name)?)?, "{name}");
    Ok(())
}

#[tokio::test]
async fn normal_selection_vectors() -> TestResult {
    let id = BackupId::parse(&hex(target("backup_id")?)?)?;
    for name in group("selection", 7)?
        .into_iter()
        .chain(group("selection_budget", 14)?)
    {
        let input = source(name)?;
        let expect = target(name)?;
        if input.get("exact").is_some() || input.get("code").is_some_and(|code| !code.is_null()) {
            continue;
        }
        let dir = TempRoot::new()?;
        layout(dir.path(), &id, input)?;
        let dest = destination(dir.path(), &id).await?;
        let selected = dest.newest(Authority::Public, Operation::Strict).await;
        if let Some(chosen) = expect.get("chosen") {
            chosen_wire(
                string(chosen)?,
                selected?.ok_or("no head was chosen")?.bytes(),
            )?;
            continue;
        }
        let refused = selected
            .err()
            .ok_or("expected selection refusal")?
            .to_string();
        if let Some(path) = expect.get("bound_path") {
            assert!(refused.contains(string(path)?), "{name}: {refused}");
            assert!(refused.contains(txt(expect, "hint")?), "{name}: {refused}");
        }
        let reason = match txt(expect, "refuse")? {
            "two certificates" => "Conflicting certificates",
            "proven higher term" => "No acceptable head for proven term",
            "head read failed" => "Cannot read",
            "directory bound" => "Too many head directory",
            "head bound" => "Too many refused head",
            other => return Err(format!("unknown selection refusal {other}").into()),
        };
        assert!(refused.contains(reason), "{name}: {refused}");
    }
    Ok(())
}

#[tokio::test]
async fn exact_selection_vectors() -> TestResult {
    let id = BackupId::parse(&hex(target("backup_id")?)?)?;
    for name in group("selection", 7)?
        .into_iter()
        .chain(group("selection_budget", 14)?)
    {
        let input = source(name)?;
        let code = if let Some(code) = input.get("exact") {
            string(code)?
        } else if let Some(code) = input.get("code").filter(|code| !code.is_null()) {
            string(target(string(code)?)?)?
        } else {
            continue;
        };
        let expect = target(name)?;
        let dir = TempRoot::new()?;
        layout(dir.path(), &id, input)?;
        let dest = destination(dir.path(), &id).await?;
        let mut bounded = Vec::new();
        let mut unreadable = Vec::new();
        let exact = dest
            .exactly(
                Authority::Public,
                &CatalogCode::parse(code)?,
                |event| match event {
                    SelectionNotice::EvidenceLimit(path) => bounded.push(path),
                    SelectionNotice::Unreadable(path) => unreadable.push(path),
                },
            )
            .await?;
        assert!(unreadable.is_empty(), "{name}: {unreadable:?}");
        chosen_wire(
            txt(expect, "chosen")?,
            exact.head.ok_or("no head was chosen")?.bytes(),
        )?;
        assert_eq!(
            u64::from(exact.highest_term.ok_or("no proven term")?.get()) + 1,
            super::number(expect, "next_term")?,
            "{name}"
        );
        let expected = expect
            .get("bounded_directories")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        assert_eq!(
            bounded,
            expected
                .iter()
                .map(|key| Ok(format!("{} {}", escaped_path(dir.path()), string(key)?)))
                .collect::<TestResult<Vec<_>>>()?,
            "{name}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn exact_selection_across_destinations() -> TestResult {
    let id = BackupId::parse(&hex(target("backup_id")?)?)?;
    for name in group("exact_destinations", 4)? {
        let input = source(name)?;
        let expect = target(name)?;
        let dir = TempRoot::new()?;
        let mut stores = Vec::new();
        for item in get(input, "sources")?
            .as_array()
            .ok_or("fixture destinations")?
        {
            let base = dir.path().join(txt(item, "name")?);
            layout(&base, &id, item)?;
            stores.push(destination(&base, &id).await?);
        }
        let mut unreadable = Vec::new();
        let mut bounded = Vec::new();
        let code = CatalogCode::parse(string(target(txt(input, "code")?)?)?)?;
        let result = select_exact(&stores, Authority::Public, &code, |event| match event {
            SelectionNotice::Unreadable(message) => unreadable.push(message),
            SelectionNotice::EvidenceLimit(path) => bounded.push(path),
        })
        .await;
        assert!(bounded.is_empty(), "{name}: {bounded:?}");
        if let Some(refuse) = expect.get("refuse") {
            let refused = result.err().ok_or("expected refusal")?.to_string();
            let reason = if string(refuse)? == "head listing failed" {
                "heads"
            } else {
                "No matching head could be verified"
            };
            assert!(refused.contains(reason), "{name}: {refused}");
        } else {
            let matches = result?;
            let expected = get(expect, "matches")?
                .as_array()
                .ok_or("fixture matches")?;
            assert_eq!(matches.len(), expected.len(), "{name}");
            for ((_, head), expected) in matches.iter().zip(expected) {
                chosen_wire(
                    string(expected.get(1).ok_or("expected head")?)?,
                    head.bytes(),
                )?;
            }
        }
        let expected = expect
            .get("unreadable")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        assert_eq!(unreadable.len(), expected.len(), "{name}: {unreadable:?}");
        for (message, key) in unreadable.iter().zip(expected) {
            let (destination, key) = string(key)?.split_once('/').ok_or("fixture key")?;
            assert!(
                message.contains(destination) && message.ends_with(key),
                "{name}: {message}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn founding_words_fallback_requires_the_markers_own_namespace_and_stays_read_only()
-> TestResult {
    use crate::format1::{head::SignatureWarning, marker::Marker, tree::FounderRoot};

    let dir = TempRoot::new()?;
    let founder = FounderRoot::from_words(super::vectors::phrase("founder.words")?)?;
    let original_pin = *founder.identity()?.backup();
    let original_marker = hex(target("marker")?)?;
    let wire = hex(target("head.1")?)?;
    let head_path = txt(source("head.1")?, "path")?;
    let alternate = |change: u8| -> TestResult<(Marker, Vec<u8>)> {
        let mut marker = original_marker.clone();
        *marker.get_mut(27).ok_or("missing founder key")? ^= change;
        Ok((Marker::fallback(&marker, &founder)?, marker))
    };
    let plant = |name: &str, marker: &[u8]| -> TestResult {
        let root = dir.path().join(name);
        let head = root.join(head_path);
        fs::create_dir_all(head.parent().ok_or("head directory")?)?;
        fs::write(root.join("destination"), marker)?;
        fs::write(head, &wire)?;
        Ok(())
    };
    let (altered, marker) = alternate(1)?;
    plant(&"a".repeat(32), &marker)?;
    let target = escaped_path(dir.path());
    assert!(
        Box::pin(Destination::from_words(
            DestinationKind::Filesystem,
            &target,
            &founder
        ))
        .await
        .is_err()
    );
    plant(&altered.identity().backup().namespace(), &marker)?;
    let fallback = Box::pin(Destination::from_words(
        DestinationKind::Filesystem,
        &target,
        &founder,
    ))
    .await?;
    assert!(fallback.used_founder_fallback());
    let chosen = fallback
        .newest(Authority::Founder(&founder), Operation::ReadOnly)
        .await?
        .ok_or("missing fallback head")?;
    assert_eq!(
        chosen.signature_warning(),
        Some(SignatureWarning::Certificate)
    );
    assert!(
        fallback
            .newest(Authority::Founder(&founder), Operation::Strict)
            .await
            .is_err()
    );

    let unreadable = dir.path().join("b".repeat(32));
    fs::create_dir(&unreadable)?;
    let closed = unreadable.join("destination");
    fs::write(&closed, b"x")?;
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o0))?;
    // Root reads it all the same.
    if fs::File::open(&closed).is_err() {
        let error = Box::pin(Destination::from_words(
            DestinationKind::Filesystem,
            &target,
            &founder,
        ))
        .await
        .err()
        .ok_or("unreadable fallback namespace was skipped")?;
        assert!(
            error
                .to_string()
                .contains(&format!("{} {}/destination", target, "b".repeat(32)))
        );
    }
    fs::remove_dir_all(unreadable)?;
    // What holds no marker, or something of another length, is no backup.
    fs::create_dir(dir.path().join("b".repeat(32)))?;
    fs::create_dir(dir.path().join("c".repeat(32)))?;
    fs::write(dir.path().join("c".repeat(32)).join("destination"), b"x")?;

    let (other, marker) = alternate(2)?;
    plant(&other.identity().backup().namespace(), &marker)?;
    let refused = Box::pin(Destination::from_words(
        DestinationKind::Filesystem,
        &target,
        &founder,
    ))
    .await
    .err()
    .ok_or("ambiguous fallback accepted")?;
    assert!(refused.to_string().contains("more than one namespace"));

    plant(&original_pin.namespace(), b"damaged pinned marker")?;
    assert!(
        Box::pin(Destination::from_words(
            DestinationKind::Filesystem,
            &target,
            &founder
        ))
        .await
        .is_err()
    );
    Ok(())
}
