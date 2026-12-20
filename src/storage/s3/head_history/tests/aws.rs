use super::*;

// ListObjectVersions, 2026-12-20. Keep the two-row limit, the initial
// empty echoes and the wire order, including the noncanonical test names.
// The owner ID is a fake 64-hex value; the request URLs supplied the
// prefix redacted in the captured responses.
const AWS: Listing<'static> = Listing {
    bucket: "s3m-test-7f3k",
    prefix: "ci/20261220T183918Z-list-versions/heads/",
    max_keys: 2,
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
        for entry in AWS.read(xml.as_bytes(), &mut request)? {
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
    AWS.read(first.as_bytes(), &mut request)?;
    let (header, rest) = second.split_once("<Version>").context("older version")?;
    let (_, neighbor) = rest.split_once("</Version>").context("suffix neighbor")?;
    let skipped = header.replace("W8WWaE6Y4I9GlB7EexYTv2PtTtsrDrt6", "") + neighbor;
    let error = AWS
        .read(skipped.as_bytes(), &mut request)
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
