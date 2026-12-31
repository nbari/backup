use super::*;

// The continuation echoes the requested pair. Only the independent
// listing of "1" can reveal what the server skipped on the way to "10".
async fn crossing(check: String) -> Result<(Mock, S3Store)> {
    let (mock, s3) = store().await?;
    let root = s3.root().heads();
    let key = format!("{root}{}", suffix("1"));
    let cursor = Some(("1", "v"));
    pages(
        &mock,
        &root,
        [
            listing(&entry("1", "v", true, true), None, cursor),
            listing(
                &(entry("10", "next", true, true) + &entry("100", "last", true, true)),
                cursor,
                None,
            ),
            check.replace(
                "<Prefix>ROOT</Prefix>",
                &format!("<Prefix>ROOT{}</Prefix>", suffix("1")),
            ),
        ],
    );
    let mut calls = 0;
    mock.add_hook(move |r, _| {
        if !r.query.contains_key("versions") {
            return None;
        }
        calls += 1;
        if calls == 3
            && (r.query.get("prefix") != Some(&key)
                || r.query.contains_key("key-marker")
                || r.query.contains_key("version-id-marker"))
        {
            return Some(Reply::error(400, "InvalidRequest").into());
        }
        None
    });
    Ok((mock, s3))
}

#[tokio::test]
async fn an_echoed_but_ignored_version_marker_cannot_hide_an_older_version() -> Result<()> {
    let rows = entry("1", "v", true, true) + &entry("1", "old", false, true);
    let (_mock, s3) = crossing(listing(&rows, None, None)).await?;
    let error = scan(&s3).await.err().context("older version missed")?;
    assert_eq!(error.to_string(), "head history boundary mismatch");
    Ok(())
}

#[tokio::test]
async fn a_key_change_needs_one_check_even_with_a_suffix_neighbor() -> Result<()> {
    let neighbor = format!("{}.other", suffix("1"));
    let rows = entry("1", "v", true, true) + &entry(&neighbor, "next", true, true);
    let (mock, s3) = crossing(listing(&rows, None, Some((&neighbor, "next")))).await?;
    assert_eq!(scan(&s3).await?, ["1", "10", "100"]);
    let state = mock.state();
    let requests = state.log.iter().filter(|line| line.contains("versions"));
    assert_eq!(requests.count(), 3);
    Ok(())
}

#[tokio::test]
async fn a_check_truncated_inside_the_boundary_key_is_inconclusive() -> Result<()> {
    let row = entry("1", "v", true, true);
    let (_mock, s3) = crossing(listing(&row, None, Some(("1", "v")))).await?;
    let error = scan(&s3).await.err().context("accepted a partial check")?;
    assert_eq!(error.to_string(), "truncated head history boundary");
    Ok(())
}

#[tokio::test]
async fn a_missing_or_changed_boundary_row_is_refused() -> Result<()> {
    for row in [
        String::new(),
        entry("1", "changed", true, true),
        entry("1", "v", true, false),
        entry("1", "v", true, true).replace("\"tag\"", "\"changed\""),
    ] {
        let (_mock, s3) = crossing(listing(&row, None, None)).await?;
        let error = scan(&s3).await.err().context("boundary change missed")?;
        assert_eq!(error.to_string(), "head history boundary mismatch");
    }
    Ok(())
}

const OTHER: &str = "protection-ffffffffffffffffffffffffffffffff";

// The marker-free history is z, a, c regardless of where the server resumes.
async fn resume(rows: &str) -> Result<(Mock, S3Store)> {
    let (mock, s3) = store().await?;
    let first = entry(PROBE, "z", true, false);
    let history =
        first.clone() + &entry(PROBE, "a", false, false) + &entry(PROBE, "c", false, false);
    let cursor = Some((PROBE, "z"));
    pages(
        &mock,
        &s3.root().heads(),
        [
            listing(&first, None, cursor),
            listing(rows, cursor, None),
            listing(&history, None, None)
                .replace("ROOT</Prefix>", &format!("ROOT{PROBE}</Prefix>")),
        ],
    );
    Ok((mock, s3))
}

#[tokio::test]
async fn mid_key_skip_before_another_name_is_refused() -> Result<()> {
    let rows = entry(PROBE, "c", false, false) + &entry(OTHER, "b", true, false);
    let (_mock, s3) = resume(&rows).await?;
    let error = scan(&s3).await.err().context("skipped marker accepted")?;
    assert_eq!(error.to_string(), "head history boundary mismatch");
    Ok(())
}

#[tokio::test]
async fn mid_key_resume_before_another_name_needs_one_check() -> Result<()> {
    let rows = entry(PROBE, "a", false, false)
        + &entry(PROBE, "c", false, false)
        + &entry(OTHER, "b", true, false);
    let (mock, s3) = resume(&rows).await?;
    assert_eq!(scan(&s3).await?, ["z", "a", "c", "b"]);
    let state = mock.state();
    let requests = state.log.iter().filter(|line| line.contains("versions"));
    assert_eq!(requests.count(), 3);
    Ok(())
}

#[tokio::test]
async fn mid_key_resume_at_listing_end_cannot_hide_a_trailing_marker() -> Result<()> {
    let (_mock, s3) = resume(&entry(PROBE, "a", false, false)).await?;
    let error = scan(&s3)
        .await
        .err()
        .context("missing final marker accepted")?;
    assert_eq!(error.to_string(), "head history boundary mismatch");
    Ok(())
}

#[tokio::test]
async fn the_check_includes_diagnostic_markers_from_earlier_pages() -> Result<()> {
    use crate::storage::s3::proof_xml::INERT_XML;
    let (mock, s3) = store().await?;
    let first = entry(PROBE, "z", true, false);
    let second = entry(PROBE, "a", false, false);
    let next = entry(OTHER, "b", true, false);
    let check = listing(&(first.clone() + &second), None, None)
        .replace("ROOT</Prefix>", &format!("ROOT{PROBE}</Prefix>"));
    pages(
        &mock,
        &s3.root().heads(),
        [
            listing(&first, None, Some((PROBE, "z"))),
            listing(&second, Some((PROBE, "z")), Some((PROBE, "a"))),
            listing(&next, Some((PROBE, "a")), None),
            check,
        ]
        .map(|page| {
            page.replace(
                "</ListVersionsResult>",
                &format!("{INERT_XML}</ListVersionsResult>"),
            )
        }),
    );
    assert_eq!(scan(&s3).await?, ["z", "a", "b"]);
    Ok(())
}
