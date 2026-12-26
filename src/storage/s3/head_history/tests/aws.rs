use super::*;

#[tokio::test]
async fn aws_data_delete_echoes_even_missing_ids_but_never_a_marker() -> Result<()> {
    // DELETE responses, 2026-12-20, in wire order. Case three is a stand-in,
    // not the captured exchange: this reader sends a qualified request,
    // but gets the marker response from the captured key-only DELETE.
    const FIRST: &str = "O9c_B8zdvvj31SDuoy63nwkqkDRc4GLe";
    const CURRENT: &str = "_emaftw86E41dqdHnF2HcI1fJQVdK2ak";
    const MARKER: &str = "gvD49sIFyflLEC_TM1BmqGcmFkdFbZo3";
    const NEVER: &str = "W8WWaE6Y4I9GlB7EexYTv2PtTtsrDrt6";
    let (mock, s3) = store().await?;
    let key = crate::storage::ObjectKey::Head(Generation::new(1)?);
    let mut accepted = Vec::new();
    for (requested, echoed, marker) in [
        (FIRST, FIRST, false),
        (FIRST, FIRST, false),
        (CURRENT, MARKER, true),
        (MARKER, MARKER, true),
        (CURRENT, CURRENT, false),
        (NEVER, NEVER, false),
    ] {
        let name = s3.name(&key);
        mock.hook(move |r, _| {
            if r.method != "DELETE"
                || r.key != name
                || r.query.get("versionId").map(String::as_str) != Some(requested)
            {
                return Some(Reply::error(400, "InvalidRequest").into());
            }
            let mut reply = Reply::new(204)
                .header("Content-Length", "none")
                .header("x-amz-version-id", echoed);
            if marker {
                reply = reply.header("x-amz-delete-marker", "true");
            }
            Some(reply.into())
        });
        accepted.push(s3.delete_data_version(&key, requested).await.is_ok());
    }
    assert_eq!(accepted, [true, true, false, false, true, true]);
    Ok(())
}

// ListObjectVersions, 2026-12-20. Keep the two-row limit, the initial
// empty echoes and the wire order, including the noncanonical test names.
// The owner ID is a fake 64-hex value; the request URLs supplied the
// prefix redacted in the captured responses.
const AWS: Listing<'static> = Listing {
    bucket: "s3m-test-7f3k",
    prefix: "ci/20261220T183918Z-list-versions/heads/",
    max_keys: 2,
    purpose: Purpose::Reclaim,
};
const PAGES: [&str; 3] = [
    include_str!("../../../../../tests/fixtures/s3/aws-list-versions-1.xml"),
    include_str!("../../../../../tests/fixtures/s3/aws-list-versions-2.xml"),
    include_str!("../../../../../tests/fixtures/s3/aws-list-versions-3.xml"),
];

#[test]
fn aws_history_resumes_inside_one_name_then_moves_to_its_neighbor() -> Result<()> {
    let mut request = ListObjectVersions::new(AWS.prefix);
    let mut rows = Vec::new();
    for xml in PAGES {
        for entry in AWS.read(xml.as_bytes().to_vec(), &mut request)? {
            let marker = matches!(entry, Entry::DeleteMarker(_));
            let item = entry.item();
            let name = item.key.strip_prefix(AWS.prefix).context("foreign name")?;
            rows.push((name.to_owned(), marker, item.version_id.clone()));
        }
        if request.key_marker.is_none() {
            break;
        }
    }
    assert_eq!(
        rows,
        [
            (
                "0001".into(),
                true,
                "Hl7q_Q2nzBLWfjt9_m3RE3bCGfPI6M7V".into()
            ),
            (
                "0001".into(),
                false,
                "W8WWaE6Y4I9GlB7EexYTv2PtTtsrDrt6".into()
            ),
            (
                "0001".into(),
                false,
                "pwfA1r9OI_SNQGFrv1TO508ZDGXJAo6m".into()
            ),
            (
                "00010".into(),
                false,
                "cuP9eLBx.OTgbt38CgPJKp2rDQ6pRkDt".into()
            ),
            (
                "0002".into(),
                false,
                "YA5FiVpbnifYXb3OYw89Xqeqn0.bF1z.".into()
            ),
        ]
    );
    Ok(())
}

#[test]
fn skipping_to_the_neighbor_without_echoing_the_version_is_refused() -> Result<()> {
    let [first, second, _] = PAGES;
    let mut request = ListObjectVersions::new(AWS.prefix);
    AWS.read(first.as_bytes().to_vec(), &mut request)?;
    let (header, rest) = second.split_once("<Version>").context("older version")?;
    let (_, neighbor) = rest.split_once("</Version>").context("suffix neighbor")?;
    let skipped = header.replace("W8WWaE6Y4I9GlB7EexYTv2PtTtsrDrt6", "") + neighbor;
    let error = AWS
        .read(skipped.into_bytes(), &mut request)
        .err()
        .context("missing version echo accepted")?;
    assert_eq!(error.to_string(), "inconsistent head history page");
    Ok(())
}

#[tokio::test]
async fn aws_marker_blocks_the_head_gate_before_name_parsing() -> Result<()> {
    let (mock, s3) = store().await?;
    // Adapt only the request echoes for the ordinary loopback request.
    let prefix = s3.root().heads();
    pages(
        &mock,
        &prefix,
        PAGES.map(|xml| {
            xml.replace(AWS.prefix, &prefix)
                .replace(AWS.bucket, "bucket")
                .replace("<MaxKeys>2", "<MaxKeys>1000")
        }),
    );
    let error = scan(&s3).await.err().context("marker accepted")?;
    assert_eq!(
        error.to_string(),
        format!("delete marker or extra version at {prefix}0001")
    );
    Ok(())
}
