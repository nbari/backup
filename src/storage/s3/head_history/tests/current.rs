use super::*;
use crate::storage::s3::{error::Kind, proof_xml::INVALID_LISTING, tests::kind};

// One strictly rising name per page. Finish with either a valid last
// object or an empty response to a StartAfter request.
async fn inventory(last: u32, empty: bool) -> Result<(u32, Option<Kind>)> {
    let (mock, s3) = store().await?;
    let mut page = 0;
    mock.hook(move |r, _| {
        let prefix = r.query.get("prefix")?;
        let start = r.query.get("start-after").map_or("", String::as_str);
        page += 1;
        let more = page < last;
        let next = if more {
            "<NextContinuationToken>more</NextContinuationToken>"
        } else {
            ""
        };
        let present = more || !empty;
        let row = if present {
            format!(
                "<Contents><Key>{prefix}1{page:04}</Key><Size>7</Size>\
                 <LastModified>2026-12-01T00:00:00Z</LastModified><ETag>\"tag\"</ETag></Contents>"
            )
        } else {
            String::new()
        };
        Some(Reply::new(200).body(format!(
            "<ListBucketResult><Name>bucket</Name><Prefix>{prefix}</Prefix><MaxKeys>1000</MaxKeys>\
             <StartAfter>{start}</StartAfter><KeyCount>{}</KeyCount>\
             <IsTruncated>{more}</IsTruncated>{next}{row}</ListBucketResult>",
            u8::from(present)
        )).into())
    });
    let mut taken = 0;
    let result = s3
        .current_heads(&s3.root().heads(), |_| {
            taken += 1;
            Ok(())
        })
        .await;
    Ok((taken, result.as_ref().err().and_then(kind)))
}

#[tokio::test]
async fn current_heads_refuse_page_1024_even_if_final() -> Result<()> {
    assert_eq!(
        inventory(1024, false).await?,
        (1023, Some(Kind::Protocol("head inventory page limit")))
    );
    Ok(())
}

#[tokio::test]
async fn current_heads_refuse_an_empty_continuation() -> Result<()> {
    assert_eq!(inventory(2, true).await?, (1, Some(INVALID_LISTING)));
    Ok(())
}
