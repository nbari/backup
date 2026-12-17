//! A listing that is whole or none: every page is checked to answer the
//! request it was sent for before anything is taken from it, so a page that
//! was not read, answers another request, or was cut short never proves an
//! absence or a highest generation.

use super::{
    S3Store,
    error::{Kind, Op, S3Error},
    proof_xml::{check_xml, object_metadata_field},
};
use s3m_core::s3::{actions::ListObjectsV2, responses::ListBucketResult};
use std::{collections::HashSet, fmt};

/// An object a listing gave: its name and its size.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Listed {
    pub key: String,
    pub size: u64,
    pub modified: String,
    /// Its `ETag`, as the listing gives it.
    pub etag: String,
}

/// What a page was asked for.
struct Asked<'a> {
    bucket: &'a str,
    prefix: &'a str,
    max_keys: u32,
    /// The continuation token sent, on a page after the first.
    token: Option<&'a str>,
    start_after: Option<&'a str>,
    by_name: bool,
}

#[derive(Clone, Copy)]
enum Cursor<'a> {
    Tokens,
    // Prune works under the writer lock and resumes at the last checked
    // name. A bounded window is used to prove absence after deletion.
    Names {
        after: Option<&'a str>,
        through: Option<&'a str>,
    },
}

impl S3Store {
    /// Every object whose name begins with `prefix`, page by page, given to
    /// `take` in the order of their names. `object` says in a message what
    /// is listed.
    pub(super) async fn list(
        &self,
        prefix: &str,
        max_keys: u32,
        object: &(dyn fmt::Display + Sync),
        mut take: impl FnMut(Listed) -> Result<(), S3Error>,
    ) -> Result<(), S3Error> {
        self.walk_list(prefix, max_keys, object, Cursor::Tokens, &mut take)
            .await
    }

    pub(super) async fn list_window<E: From<S3Error>>(
        &self,
        prefix: &str,
        max_keys: u32,
        object: &(dyn fmt::Display + Sync),
        bounds: Option<(&str, &str)>,
        take: impl FnMut(Listed) -> Result<(), E>,
    ) -> Result<(), E> {
        let (after, through) = bounds.unzip();
        self.walk_list(
            prefix,
            max_keys,
            object,
            Cursor::Names { after, through },
            take,
        )
        .await
    }

    async fn walk_list<E: From<S3Error>>(
        &self,
        prefix: &str,
        max_keys: u32,
        object: &(dyn fmt::Display + Sync),
        cursor: Cursor<'_>,
        mut take: impl FnMut(Listed) -> Result<(), E>,
    ) -> Result<(), E> {
        let (mut last, through) = match cursor {
            Cursor::Tokens => (None, None),
            Cursor::Names { after, through } => (after.map(str::to_owned), through),
        };
        let mut token: Option<String> = None;
        let mut seen = HashSet::new();
        let proof = through.is_some();
        loop {
            let start_after = match cursor {
                Cursor::Tokens => None,
                Cursor::Names { .. } => last.as_deref(),
            };
            let mut request = ListObjectsV2::new(
                Some(prefix.to_string()),
                start_after.map(str::to_owned),
                Some(max_keys.to_string()),
            );
            request.continuation_token.clone_from(&token);
            let page = self
                .retrying(Op::List, object, || async {
                    if proof {
                        self.absence_page(&request).await
                    } else {
                        Ok(request.request(self.s3()).await?)
                    }
                })
                .await?;
            let asked = Asked {
                bucket: &self.inner.bucket,
                prefix,
                max_keys,
                token: token.as_deref(),
                start_after,
                by_name: matches!(cursor, Cursor::Names { .. }),
            };
            let next = check(&asked, &page, last.as_deref())
                .map_err(|what| self.error(Op::List, object, Kind::Protocol(what)))?;
            last = page.contents.last().map(|entry| entry.key.clone()).or(last);
            for entry in page.contents {
                if through.is_some_and(|end| entry.key.as_str() > end) {
                    return Ok(());
                }
                take(Listed {
                    key: entry.key,
                    size: entry.size,
                    modified: entry.last_modified,
                    etag: entry.e_tag,
                })?;
            }
            match next {
                None => return Ok(()),
                Some(_) if matches!(cursor, Cursor::Names { .. }) => {}
                Some(next) if !seen.insert(next.clone()) => {
                    return Err(self
                        .error(
                            Op::List,
                            object,
                            Kind::Protocol("a listing that gave a continuation token twice"),
                        )
                        .into());
                }
                Some(next) => token = Some(next),
            }
        }
    }

    async fn absence_page(&self, request: &ListObjectsV2) -> Result<ListBucketResult, Kind> {
        let (_, xml) = self.proof_response(request, None, false).await?;
        let mut has_next = false;
        check_xml(
            &xml,
            "ListBucketResult",
            &["Contents", "Owner", "RestoreStatus"],
            |parent, name| {
                has_next |= parent == "ListBucketResult" && name == "NextContinuationToken";
                matches!(
                    (parent, name),
                    (
                        "ListBucketResult",
                        "Name"
                            | "Prefix"
                            | "MaxKeys"
                            | "KeyCount"
                            | "IsTruncated"
                            | "StartAfter"
                            | "NextContinuationToken"
                            | "Contents"
                    ) | (
                        "Contents",
                        "Key"
                            | "Size"
                            | "LastModified"
                            | "ETag"
                            | "StorageClass"
                            | "Owner"
                            | "ChecksumAlgorithm"
                            | "ChecksumType"
                            | "RestoreStatus"
                    )
                ) || object_metadata_field(parent, name)
            },
        )?;
        let page: ListBucketResult = quick_xml::de::from_reader(xml.as_slice())
            .map_err(|_| Kind::Protocol("an invalid absence listing"))?;
        if !page.is_truncated && has_next {
            return Err(Kind::Protocol("a last page of a listing with a way on"));
        }
        Ok(page)
    }
}

/// Check that `page` answers `asked`, whose last key before it was `last`,
/// and give the token of the next page (`None` on the last one), or what is
/// wrong with it.
fn check(
    asked: &Asked<'_>,
    page: &ListBucketResult,
    last: Option<&str>,
) -> Result<Option<String>, &'static str> {
    if page.name != asked.bucket || page.prefix != asked.prefix {
        return Err("a page of a listing that answers another request");
    }
    if u32::try_from(page.max_keys).ok() != Some(asked.max_keys) {
        return Err("a page of a listing with another page size");
    }
    if [
        &page.marker,
        &page.next_marker,
        &page.delimiter,
        &page.encoding_type,
    ]
    .into_iter()
    .flatten()
    .any(|value| !value.is_empty())
        || page
            .common_prefixes
            .as_ref()
            .is_some_and(|common| !common.is_empty())
    {
        return Err(
            "a page of a listing with a cursor, grouping or encoding that was not asked for",
        );
    }
    let read = page.contents.len();
    match page.key_count.value() {
        Some(&count)
            if usize::try_from(count).ok() == Some(read) && count <= u64::from(asked.max_keys) => {}
        _ => return Err("a page of a listing whose key count is not what it gave"),
    }
    let echo = &page.continuation_token;
    let echoed = match asked.token {
        Some(sent) => echo.value().is_some_and(|token| token == sent),
        None => echo.is_absent() || echo.is_blank(),
    };
    let start_echoed = match asked.start_after {
        Some(sent) => page.start_after.value().is_some_and(|start| start == sent),
        None => page.start_after.is_absent() || page.start_after.is_blank(),
    };
    if !echoed || !start_echoed {
        return Err("a page of a listing that does not echo its request");
    }
    let mut before = last;
    for entry in &page.contents {
        if (!asked.by_name && !entry.key.is_ascii()) || !entry.key.starts_with(asked.prefix) {
            return Err("a listing with a name outside of what was asked for");
        }
        if before.is_some_and(|before| entry.key.as_str() <= before) {
            return Err("a listing whose names do not rise");
        }
        before = Some(&entry.key);
    }
    // A token that will be used as a cursor must be ASCII. Name-based
    // pages resume at the last key, including foreign UTF-8 names.
    if !asked.by_name
        && page
            .next_continuation_token
            .as_ref()
            .is_some_and(|next| !next.is_ascii())
    {
        return Err("a page of a listing with a token that cannot be sent");
    }
    if !page.is_truncated {
        // The last page gives no way on: one that does cannot be told.
        if page
            .next_continuation_token
            .as_ref()
            .is_some_and(|next| !next.is_empty())
        {
            return Err("a last page of a listing with a way on");
        }
        return Ok(None);
    }
    match &page.next_continuation_token {
        Some(next) if read > 0 && !next.trim().is_empty() => Ok(Some(next.clone())),
        _ => Err("a page of a listing cut short without a way on"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{BlobStore, Generation, ObjectFamily, ObjectKey};
    use anyhow::Result;

    fn page(xml: &str) -> Result<ListBucketResult> {
        Ok(quick_xml::de::from_str(&format!(
            "<ListBucketResult><Name>b</Name><Prefix>p/</Prefix><MaxKeys>2</MaxKeys>{xml}\
             </ListBucketResult>"
        ))?)
    }

    fn contents(keys: &[&str]) -> String {
        use std::fmt::Write as _;
        keys.iter().fold(String::new(), |mut xml, key| {
            let _ = write!(
                xml,
                "<Contents><Key>{key}</Key><LastModified>x</LastModified><Size>1</Size>\
                 </Contents>"
            );
            xml
        })
    }

    const FIRST: Asked<'static> = Asked {
        bucket: "b",
        prefix: "p/",
        max_keys: 2,
        token: None,
        start_after: None,
        by_name: false,
    };
    const LATER: Asked<'static> = Asked {
        token: Some("t1"),
        ..FIRST
    };

    #[test]
    fn s3_xml_routine_pages_accept_empty_optional_fields() -> Result<()> {
        let page = page(
            "<KeyCount>0</KeyCount><IsTruncated>false</IsTruncated><Marker/><NextMarker/>\
             <Delimiter/><EncodingType/><NextContinuationToken/><ContinuationToken/><StartAfter/>",
        )?;
        assert_eq!(check(&FIRST, &page, None), Ok(None));
        Ok(())
    }

    #[test]
    fn s3_xml_routine_pages_refuse_unrequested_fields() -> Result<()> {
        for field in [
            "<Marker>some/key</Marker>",
            "<NextMarker>more</NextMarker>",
            "<Delimiter>/</Delimiter>",
            "<EncodingType>url</EncodingType>",
            "<CommonPrefixes><Prefix>p/group/</Prefix></CommonPrefixes>",
            "<NextContinuationToken>more</NextContinuationToken>",
        ] {
            let page = page(&format!(
                "<KeyCount>0</KeyCount><IsTruncated>false</IsTruncated>{field}"
            ))?;
            assert!(check(&FIRST, &page, None).is_err(), "{field}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn s3_xml_astra_last_page_fails_highest_and_inventory() -> Result<()> {
        use super::super::{mock::Reply, tests::store};
        let (mock, store) = store().await?;
        let head = Generation::new(20)?;
        store.put(&ObjectKey::Head(head), b"head").await?;
        assert_eq!(store.highest().await?, Some(head));
        mock.hook(|request, _| {
            let prefix = request.query.get("prefix")?;
            let max = request.query.get("max-keys")?;
            Some(Reply::new(200).body(format!(
                "<ListBucketResult><Name>bucket</Name><Prefix>{prefix}</Prefix><MaxKeys>{max}</MaxKeys>\
                 <KeyCount>0</KeyCount><IsTruncated>false</IsTruncated><NextMarker>more</NextMarker>\
                 </ListBucketResult>"
            )).into())
        });
        assert!(store.highest().await.is_err());
        assert!(
            store
                .inventory(ObjectFamily::Heads, |_| Ok(()))
                .await
                .is_err()
        );
        assert!(store.list_packs().await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn s3_xml_absence_proof_refuses_mixed_content() -> Result<()> {
        use super::super::{mock::Reply, proof_xml::mixed_content, tests::store};
        let (mock, store) = store().await?;
        let request = ListObjectsV2::new(Some("p/".into()), None, Some("2".into()));
        let xml = "<ListBucketResult><Name>bucket</Name><Prefix>p/</Prefix><MaxKeys>2</MaxKeys>\
                   <KeyCount>1</KeyCount><IsTruncated>false</IsTruncated><Contents>\
                   <Key>p/key</Key><LastModified>2026-12-01T00:00:00Z</LastModified><Size>1</Size>\
                   <Owner><ID>id</ID></Owner><RestoreStatus><IsRestoreInProgress>false</IsRestoreInProgress>\
                   </RestoreStatus></Contents></ListBucketResult>";
        for container in ["ListBucketResult", "Contents", "Owner", "RestoreStatus"] {
            for reply in mixed_content(xml, container) {
                mock.hook(move |_, _| Some(Reply::new(200).body(reply.clone()).into()));
                assert!(
                    matches!(
                        store.absence_page(&request).await,
                        Err(Kind::Protocol("an invalid S3 proof response"))
                    ),
                    "{container}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_page_that_answers_its_request_is_taken() -> Result<()> {
        let last = page(&format!(
            "<KeyCount>1</KeyCount><IsTruncated>false</IsTruncated>{}",
            contents(&["p/a"])
        ))?;
        assert_eq!(check(&FIRST, &last, None), Ok(None));
        let cut = page(&format!(
            "<KeyCount>2</KeyCount><IsTruncated>true</IsTruncated>\
             <NextContinuationToken>t1</NextContinuationToken>{}",
            contents(&["p/a", "p/b"])
        ))?;
        assert_eq!(check(&FIRST, &cut, None), Ok(Some("t1".to_string())));
        let later = page(&format!(
            "<KeyCount>1</KeyCount><IsTruncated>false</IsTruncated>\
             <ContinuationToken>t1</ContinuationToken><StartAfter/>{}",
            contents(&["p/c"])
        ))?;
        assert_eq!(check(&LATER, &later, Some("p/b")), Ok(None));
        let empty = page("<KeyCount>0</KeyCount><IsTruncated>false</IsTruncated>")?;
        assert_eq!(check(&FIRST, &empty, None), Ok(None));
        Ok(())
    }

    #[test]
    fn a_page_that_does_not_answer_its_request_fails() -> Result<()> {
        let refused = [
            // Entries that were not read, or more than were asked for.
            (FIRST, "<IsTruncated>false</IsTruncated>".to_string(), None),
            (FIRST, format!("<KeyCount>0</KeyCount><IsTruncated>false</IsTruncated>{}", contents(&["p/a"])), None),
            (FIRST, "<KeyCount>3</KeyCount><IsTruncated>false</IsTruncated>".to_string(), None),
            (FIRST, "<KeyCount>x</KeyCount><IsTruncated>false</IsTruncated>".to_string(), None),
            // A cursor that is not the one sent.
            (LATER, format!("<KeyCount>1</KeyCount><IsTruncated>false</IsTruncated>{}", contents(&["p/c"])), Some("p/b")),
            (LATER, format!("<KeyCount>1</KeyCount><IsTruncated>false</IsTruncated><ContinuationToken>t2</ContinuationToken>{}", contents(&["p/c"])), Some("p/b")),
            (LATER, format!("<KeyCount>1</KeyCount><IsTruncated>false</IsTruncated><ContinuationToken>  </ContinuationToken>{}", contents(&["p/c"])), Some("p/b")),
            (LATER, format!("<KeyCount>1</KeyCount><IsTruncated>false</IsTruncated><ContinuationToken>t1</ContinuationToken><ContinuationToken>t1</ContinuationToken>{}", contents(&["p/c"])), Some("p/b")),
            (FIRST, "<KeyCount>0</KeyCount><IsTruncated>false</IsTruncated><ContinuationToken>t0</ContinuationToken>".to_string(), None),
            (FIRST, "<KeyCount>0</KeyCount><IsTruncated>false</IsTruncated><StartAfter>p/a</StartAfter>".to_string(), None),
            // Names outside, not rising, or not ASCII.
            (FIRST, format!("<KeyCount>1</KeyCount><IsTruncated>false</IsTruncated>{}", contents(&["q/a"])), None),
            (FIRST, format!("<KeyCount>2</KeyCount><IsTruncated>false</IsTruncated>{}", contents(&["p/b", "p/a"])), None),
            (LATER, format!("<KeyCount>1</KeyCount><IsTruncated>false</IsTruncated><ContinuationToken>t1</ContinuationToken>{}", contents(&["p/a"])), Some("p/b")),
            (FIRST, format!("<KeyCount>1</KeyCount><IsTruncated>false</IsTruncated>{}", contents(&["p/\u{fffd}"])), None),
            // Common prefixes.
            (FIRST, "<KeyCount>1</KeyCount><IsTruncated>false</IsTruncated><CommonPrefixes><Prefix>p/x/</Prefix></CommonPrefixes>".to_string(), None),
            // Cut short without a way on.
            (FIRST, format!("<KeyCount>1</KeyCount><IsTruncated>true</IsTruncated>{}", contents(&["p/a"])), None),
            (FIRST, format!("<KeyCount>1</KeyCount><IsTruncated>true</IsTruncated><NextContinuationToken> </NextContinuationToken>{}", contents(&["p/a"])), None),
            (FIRST, "<KeyCount>0</KeyCount><IsTruncated>true</IsTruncated><NextContinuationToken>t1</NextContinuationToken>".to_string(), None),
            (FIRST, format!("<KeyCount>1</KeyCount><IsTruncated>true</IsTruncated><NextContinuationToken>t\u{e9}</NextContinuationToken>{}", contents(&["p/a"])), None),
            // A last page with a way on.
            (FIRST, format!("<KeyCount>1</KeyCount><IsTruncated>false</IsTruncated><NextContinuationToken>t1</NextContinuationToken>{}", contents(&["p/a"])), None),
            // A token that cannot be sent, also on the last page.
            (FIRST, format!("<KeyCount>1</KeyCount><IsTruncated>false</IsTruncated><NextContinuationToken>t\u{e9}</NextContinuationToken>{}", contents(&["p/a"])), None),
        ];
        for (asked, xml, last) in refused {
            assert!(check(&asked, &page(&xml)?, last).is_err(), "{xml}");
        }
        let other = |name: &str, prefix: &str, max: &str| -> Result<ListBucketResult> {
            Ok(quick_xml::de::from_str(&format!(
                "<ListBucketResult><Name>{name}</Name><Prefix>{prefix}</Prefix>\
                 <MaxKeys>{max}</MaxKeys><KeyCount>0</KeyCount><IsTruncated>false</IsTruncated>\
                 </ListBucketResult>"
            ))?)
        };
        for (name, prefix, max) in [("c", "p/", "2"), ("b", "p", "2"), ("b", "p/", "3")] {
            assert!(
                check(&FIRST, &other(name, prefix, max)?, None).is_err(),
                "{name} {prefix} {max}"
            );
        }
        Ok(())
    }
}
