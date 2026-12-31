use super::*;
use crate::storage::s3::{
    mock::{Mock, Reply},
    tests::store,
};

mod aws;
mod boundary;
mod current;

const PROBE: &str = "protection-0123456789abcdef0123456789abcdef";

fn suffix(name: &str) -> String {
    match name.parse::<u64>() {
        Ok(n) => format!("0000000001-0000000000000000/{n:020}"),
        Err(_) => name.to_owned(),
    }
}

fn entry(name: &str, id: &str, latest: bool, data: bool) -> String {
    let name = suffix(name);
    let (kind, fields) = if data {
        ("Version", "<Size>7</Size><ETag>\"tag\"</ETag>")
    } else {
        ("DeleteMarker", "")
    };
    format!(
        "<{kind}><Key>ROOT{name}</Key><VersionId>{id}</VersionId><IsLatest>{latest}</IsLatest>\
         <LastModified>2026-12-01T00:00:00Z</LastModified>{fields}</{kind}>"
    )
}

fn listing(rows: &str, after: Option<(&str, &str)>, next: Option<(&str, &str)>) -> String {
    let (key, id) = after.unwrap_or_default();
    let key = if key.is_empty() {
        String::new()
    } else {
        format!("ROOT{}", suffix(key))
    };
    let more = next.map_or_else(String::new, |(name, id)| {
        format!(
            "<NextKeyMarker>ROOT{}</NextKeyMarker><NextVersionIdMarker>{id}</NextVersionIdMarker>",
            suffix(name)
        )
    });
    format!(
        "<ListVersionsResult><Name>bucket</Name><Prefix>ROOT</Prefix><KeyMarker>{key}</KeyMarker>\
         <VersionIdMarker>{id}</VersionIdMarker>{more}<MaxKeys>1000</MaxKeys>\
         <IsTruncated>{}</IsTruncated>{rows}</ListVersionsResult>",
        next.is_some()
    )
}

fn pages(mock: &Mock, root: &str, pages: impl IntoIterator<Item = String>) {
    let mut replies = pages
        .into_iter()
        .map(|xml| xml.replace("ROOT", root))
        .collect::<Vec<_>>()
        .into_iter();
    mock.hook(move |r, _| {
        if !r.query.contains_key("versions") {
            return None;
        }
        Some(
            replies
                .next()
                .map_or_else(
                    || Reply::error(400, "InvalidRequest"),
                    |xml| Reply::new(200).body(xml),
                )
                .into(),
        )
    });
}

async fn scan(s3: &S3Store) -> Result<Vec<String>> {
    let mut found = Vec::new();
    s3.head_history(|row| {
        match row {
            Observation::Version(head) => found.push(
                crate::format1::object_name::HeadName::parse(&head.name)?
                    .generation
                    .get()
                    .to_string(),
            ),
            Observation::Diagnostic { id, .. } => found.push(id),
            Observation::Current(_) => bail!("unexpected current entry"),
        }
        Ok(())
    })
    .await?;
    Ok(found)
}

#[tokio::test]
async fn head_history_preserves_the_term_path_of_each_generation() -> Result<()> {
    let (mock, s3) = store().await?;
    let first = suffix("1");
    let other = first.replacen("0000000001-", "0000000002-", 1);
    let rows = entry(&first, "a", true, true) + &entry(&other, "b", true, true);
    pages(&mock, &s3.root().heads(), [listing(&rows, None, None)]);
    let mut versions = Vec::new();
    s3.head_history(|row| {
        if let Observation::Version(head) = row {
            versions.push(head.name);
        }
        Ok(())
    })
    .await?;
    assert_eq!(
        versions,
        [format!("heads/{first}"), format!("heads/{other}")]
    );
    Ok(())
}

#[tokio::test]
async fn only_exact_marker_only_probes_are_exempt() -> Result<()> {
    let (mock, s3) = store().await?;
    let probe = entry(PROBE, "p", true, false);
    let head = entry("1", "v", true, true);
    for bad in [
        entry("1", "hidden", true, false),
        entry("1", "null", true, true),
        entry("1", "", true, true),
        entry("1", "v", false, true),
        head.clone() + &entry("1", "old", false, true),
        head.clone() + &entry("1", "older", false, false),
        head.replace("ROOT", "foreign/"),
        entry("10.tmp", "v", true, true),
        entry(PROBE, "null", true, false),
        entry(PROBE, "data", true, true),
        probe.clone() + &entry(PROBE, "old", false, true),
        probe.replace(PROBE, &PROBE.to_uppercase()),
        probe.replace(PROBE, &format!("{PROBE}0")),
        probe.replace(PROBE, &format!("{PROBE} ")),
        probe.replace("abcdef</Key>", "abcde</Key>"),
        probe.replace("ROOT", "foreign/"),
    ] {
        pages(&mock, &s3.root().heads(), [listing(&bad, None, None)]);
        assert!(scan(&s3).await.is_err(), "{bad}");
    }
    Ok(())
}

#[tokio::test]
async fn malformed_or_filtered_history_cannot_prove_an_empty_namespace() -> Result<()> {
    let (mock, s3) = store().await?;
    let empty = listing("", None, None);
    let marker = listing(&entry(PROBE, "a", true, false), None, None);
    for xml in [
        empty.replace("bucket", "other"),
        empty.replace("ROOT", "other/"),
        empty.replace("1000", "999"),
        empty.replace("false", "0"),
        empty.replace("false", "true"),
        empty.replace("<KeyMarker></KeyMarker>", ""),
        empty.replace("<KeyMarker>", "<KeyMarker>other"),
        empty.replace("<VersionIdMarker>", "<VersionIdMarker>x"),
        empty.replace("<Prefix>", "<Prefix/><Prefix>"),
        empty.replace("<Prefix>", "<CommonPrefixes/><Prefix>"),
        empty.replace("<Prefix>", "oops<Prefix>"),
        empty.replace("<Prefix>", "<NextKeyMarker>ROOT1</NextKeyMarker><Prefix>"),
        empty.replace("</ListVersionsResult>", ""),
        marker.replace("<VersionId>", "<VersionId>extra</VersionId><VersionId>"),
        marker.replace("<Key>", "oops<Key>"),
        marker.replace("<IsLatest>true</IsLatest>", ""),
        marker.replace("2026-12-01", "never"),
    ] {
        pages(&mock, &s3.root().heads(), [xml.clone()]);
        assert!(scan(&s3).await.is_err(), "{xml}");
    }
    Ok(())
}

#[tokio::test]
async fn both_cursors_follow_the_last_row_in_wire_order() -> Result<()> {
    let (mock, s3) = store().await?;
    let root = s3.root().heads();
    let latest = entry(PROBE, "z+/=", true, false);
    let older = entry(PROBE, "a", false, false);
    let rows = entry("1", "a", true, true)
        + &entry("2", "a", true, true)
        + &entry("10", "b", true, true)
        + &latest;
    let boundary = (PROBE, "z+/=");
    let first = listing(&rows, None, Some(boundary));
    let last = listing(&older, Some(boundary), None);
    let check = listing(&(latest + &older), None, None)
        .replace("ROOT</Prefix>", &format!("ROOT{PROBE}</Prefix>"));
    let name = format!("{root}{PROBE}");
    mock.add_hook(move |r, _| {
        if r.query.contains_key("versions")
            && (r.query.contains_key("key-marker") || r.query.contains_key("version-id-marker"))
            && (r.query.get("key-marker") != Some(&name)
                || r.query.get("version-id-marker").map(String::as_str) != Some("z+/="))
        {
            return Some(Reply::error(400, "InvalidRequest").into());
        }
        None
    });
    pages(&mock, &root, [first.clone(), last.clone(), check]);
    assert_eq!(scan(&s3).await?, ["1", "2", "10", "z+/=", "a"]);
    for bad in [
        listing(&rows, None, Some(("2", "b"))),
        listing(&rows, None, Some((PROBE, "b"))),
        first.replace("<NextVersionIdMarker>z+/=</NextVersionIdMarker>", ""),
        first.replace(&format!("<NextKeyMarker>ROOT{PROBE}</NextKeyMarker>"), ""),
    ] {
        pages(&mock, &root, [bad, last.clone()]);
        assert!(
            scan(&s3)
                .await
                .is_err_and(|e| e.to_string().contains("continuation"))
        );
    }
    for bad in [
        last.replace("false</IsLatest>", "true</IsLatest>"),
        last.replace("z+/=", "old"),
        last.replace("<KeyMarker>ROOT", "<KeyMarker>other"),
        listing("", Some(boundary), None),
        listing(&entry("2", "c", true, true), Some(boundary), None),
        listing(
            &entry(PROBE, "a", false, false),
            Some(boundary),
            Some(boundary),
        ),
    ] {
        pages(&mock, &root, [first.clone(), bad.clone(), last.clone()]);
        assert!(scan(&s3).await.is_err(), "{bad}");
    }
    Ok(())
}

#[tokio::test]
async fn a_full_final_page_is_not_an_overfull_or_unbounded_history() -> Result<()> {
    let (mock, s3) = store().await?;
    let root = s3.root().heads();
    let mut rows = entry(PROBE, "0", true, false);
    for id in 1..1000 {
        rows += &entry(PROBE, &id.to_string(), false, false);
    }
    pages(&mock, &root, [listing(&rows, None, None)]);
    assert_eq!(scan(&s3).await?.len(), 1000);
    rows += &entry(PROBE, "1000", false, false);
    pages(&mock, &root, [listing(&rows, None, None)]);
    assert!(scan(&s3).await.is_err());

    let history = (1..=1024).map(|n| {
        let id = n.to_string();
        let previous = (n - 1).to_string();
        listing(
            &entry(PROBE, &id, n == 1, false),
            (n > 1).then_some((PROBE, previous.as_str())),
            (n < 1024).then_some((PROBE, id.as_str())),
        )
    });
    pages(&mock, &root, history);
    assert!(
        scan(&s3)
            .await
            .is_err_and(|e| e.to_string().contains("page limit"))
    );
    Ok(())
}
