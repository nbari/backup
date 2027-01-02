//! A listing that is whole or none: every page is checked to answer the
//! request it was sent for before anything is taken from it, so a page that
//! was not read, answers another request, or was cut short never proves an
//! absence or a highest generation.

use super::{
    S3Store,
    error::{Kind, Op, S3Error},
    proof_xml::{Field, INVALID_LISTING, check_listing},
};
use crate::storage::ObjectKey;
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
    HeadProof,
    // Prune works under the writer lock and resumes at the last checked
    // name. A bounded window is used to prove absence after deletion.
    Names {
        after: Option<&'a str>,
        through: Option<&'a str>,
    },
}

impl S3Store {
    pub(super) async fn current_heads(
        &self,
        prefix: &str,
        take: impl FnMut(Listed) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        self.walk_list(prefix, 1000, &"heads", Cursor::HeadProof, true, take)
            .await
    }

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
        self.walk_list(prefix, max_keys, object, Cursor::Tokens, false, &mut take)
            .await
    }

    async fn list_names<E: From<S3Error>>(
        &self,
        prefix: &str,
        max_keys: u32,
        object: &(dyn fmt::Display + Sync),
        take: impl FnMut(Listed) -> Result<(), E>,
    ) -> Result<(), E> {
        self.walk_list(
            prefix,
            max_keys,
            object,
            Cursor::Names {
                after: None,
                through: None,
            },
            false,
            take,
        )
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
            true,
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
        strict_time: bool,
        mut take: impl FnMut(Listed) -> Result<(), E>,
    ) -> Result<(), E> {
        let (mut last, through) = match cursor {
            Cursor::Tokens | Cursor::HeadProof => (None, None),
            Cursor::Names { after, through } => (after.map(str::to_owned), through),
        };
        let mut token: Option<String> = None;
        let mut seen = HashSet::new();
        let mut pages = 0;
        loop {
            let start_after = match cursor {
                Cursor::Tokens => None,
                Cursor::Names { .. } => last.as_deref(),
                Cursor::HeadProof => {
                    pages += 1;
                    if pages >= super::head_history::PAGE_LIMIT {
                        return Err(self
                            .error(
                                Op::List,
                                object,
                                Kind::Protocol("head inventory page limit"),
                            )
                            .into());
                    }
                    last.as_deref()
                }
            };
            let mut request = ListObjectsV2::new(
                Some(prefix.to_string()),
                start_after.map(str::to_owned),
                Some(max_keys.to_string()),
            );
            request.continuation_token.clone_from(&token);
            let page = self
                .retrying(Op::List, object, || async {
                    let (_, xml) = self.xml_response(&request, None, false).await?;
                    object_page(xml, strict_time)
                })
                .await?;
            let asked = Asked {
                bucket: &self.inner.bucket,
                prefix,
                max_keys,
                token: token.as_deref(),
                start_after,
                by_name: !matches!(cursor, Cursor::Tokens),
            };
            let next = check(&asked, &page, last.as_deref())
                .map_err(|what| self.error(Op::List, object, Kind::Protocol(what)))?;
            if matches!(cursor, Cursor::HeadProof) && last.is_some() && page.contents.is_empty() {
                return Err(self.error(Op::List, object, INVALID_LISTING).into());
            }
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
                Some(_) if !matches!(cursor, Cursor::Tokens) => {}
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

    /// Whether a listing has the exact name, in a window that ends at it: one
    /// page whose times are all read, and nothing of the names after it.
    pub(super) async fn listed_exactly(
        &self,
        key: &ObjectKey,
        name: &str,
    ) -> Result<bool, S3Error> {
        Ok(self.exact_entry(key, name).await?.is_some())
    }

    pub(super) async fn exact_entry(
        &self,
        key: &ObjectKey,
        name: &str,
    ) -> Result<Option<Listed>, S3Error> {
        let mut found = None;
        self.walk_list(
            name,
            2,
            key,
            Cursor::Names {
                after: None,
                through: Some(name),
            },
            true,
            |entry| {
                if entry.key == name {
                    found = Some(entry);
                }
                Ok(())
            },
        )
        .await?;
        Ok(found)
    }
}

fn object_page(mut xml: Vec<u8>, strict_time: bool) -> Result<ListBucketResult, Kind> {
    check_listing(&mut xml, "ListBucketResult", |parent, name| {
        use Field::{Container, Cursor, Empty, Metadata, Scalar, Truncated};
        match (parent, name) {
            (
                "ListBucketResult",
                "Name" | "Prefix" | "MaxKeys" | "KeyCount" | "ContinuationToken" | "StartAfter",
            )
            | ("Contents", "Key" | "Size" | "LastModified" | "ETag" | "StorageClass") => Scalar,
            ("ListBucketResult", "NextContinuationToken") => Cursor,
            ("ListBucketResult", "IsTruncated") => Truncated,
            ("ListBucketResult", "Contents") | ("Contents", "Owner" | "RestoreStatus") => Container,
            // Delimiter and EncodingType were not requested, so only empty echoes count.
            ("ListBucketResult", _) => Empty,
            _ => Metadata,
        }
    })?;
    let page: ListBucketResult =
        quick_xml::de::from_reader(xml.as_slice()).map_err(|_| INVALID_LISTING)?;
    if page.contents.iter().any(|entry| {
        // Every listing names a time for each object; one that proves
        // absence or age also has to be able to read it.
        !super::is_etag(&entry.e_tag)
            || entry.last_modified.trim().is_empty()
            || (strict_time && entry.last_modified.parse::<jiff::Timestamp>().is_err())
    }) {
        return Err(INVALID_LISTING);
    }
    Ok(page)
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
        return Ok(None);
    }
    match &page.next_continuation_token {
        Some(next) if read > 0 && !next.trim().is_empty() => Ok(Some(next.clone())),
        _ => Err("a page of a listing cut short without a way on"),
    }
}

impl S3Store {
    pub(in crate::storage) async fn format1_entries(
        &self,
        directory: &str,
        before: Option<&crate::storage::format1::Entry>,
        limit: usize,
    ) -> anyhow::Result<Vec<crate::storage::format1::Entry>> {
        use crate::storage::format1::{Entry, Stamp, Window};

        let root = self.root().as_str();
        let prefix = format!("{root}{directory}/");
        let mut window = Window::new(before, limit);
        self.list_names::<anyhow::Error>(&prefix, self.inner.policy.page, &"head names", |entry| {
            let path = entry
                .key
                .strip_prefix(root)
                .ok_or_else(|| anyhow::anyhow!("Invalid head listing"))?;
            let stamp = super::strong_tag(&entry.etag).map(|tag| Stamp {
                tag: tag.to_owned(),
                size: entry.size,
                modified: entry.modified.clone(),
            });
            let entry = if directory == "heads" {
                let rest = entry
                    .key
                    .strip_prefix(&prefix)
                    .ok_or_else(|| anyhow::anyhow!("Invalid head listing"))?;
                match rest.split_once('/') {
                    Some((first, _)) if !first.is_empty() => Entry {
                        path: format!("{directory}/{first}"),
                        directory: true,
                        unreadable: false,
                        stamp: None,
                    },
                    _ => Entry {
                        path: path.to_owned(),
                        directory: false,
                        unreadable: false,
                        stamp,
                    },
                }
            } else {
                Entry {
                    path: path.to_owned(),
                    directory: false,
                    unreadable: false,
                    stamp,
                }
            };
            window.add(entry);
            Ok(())
        })
        .await?;
        Ok(window.finish())
    }

    pub(in crate::storage) async fn format1_namespace_exists(&self) -> anyhow::Result<bool> {
        let mut exists = false;
        self.list_names::<anyhow::Error>(
            self.root().as_str(),
            self.inner.policy.page,
            &"backup namespace",
            |_| {
                exists = true;
                Ok(())
            },
        )
        .await?;
        Ok(exists)
    }

    pub(in crate::storage) async fn format1_namespaces(
        &self,
        before: Option<&crate::storage::format1::Entry>,
        limit: usize,
    ) -> anyhow::Result<Vec<crate::storage::format1::Entry>> {
        use crate::storage::format1::{Entry, Window, namespace_name};

        let root = self.root().as_str().trim_end_matches('/');
        let prefix = root.rsplit_once('/').map_or("", |(prefix, _)| prefix);
        let prefix = if prefix.is_empty() {
            String::new()
        } else {
            format!("{prefix}/")
        };
        let mut window = Window::new(before, limit);
        self.list_names::<anyhow::Error>(
            &prefix,
            self.inner.policy.page,
            &"backup namespaces",
            |entry| {
                if let Some((name, _)) = entry
                    .key
                    .strip_prefix(&prefix)
                    .and_then(|path| path.split_once('/'))
                    && namespace_name(name)
                {
                    window.add(Entry {
                        path: name.to_owned(),
                        directory: true,
                        unreadable: false,
                        stamp: None,
                    });
                }
                Ok(())
            },
        )
        .await?;
        Ok(window.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::super::proof_xml::mixed_content;
    use super::*;
    use crate::storage::{BlobStore, ObjectFamily};
    use anyhow::Result;

    fn page(xml: &str) -> Result<ListBucketResult> {
        raw_page(xml).map_err(|kind| anyhow::anyhow!("{kind}"))
    }

    fn raw_page(xml: &str) -> Result<ListBucketResult, Kind> {
        object_page(
            format!(
                "<ListBucketResult><Name>b</Name><Prefix>p/</Prefix><MaxKeys>2</MaxKeys>{xml}\
             </ListBucketResult>"
            )
            .into_bytes(),
            true,
        )
    }

    #[test]
    fn routine_page_accepts_unusual_modification_time() -> Result<()> {
        let xml = "<KeyCount>1</KeyCount><IsTruncated>false</IsTruncated><Contents><Key>p/a</Key><Size>1</Size><ETag>\"tag\"</ETag><LastModified>unusual</LastModified></Contents>";
        let bytes = format!(
            "<ListBucketResult><Name>b</Name><Prefix>p/</Prefix><MaxKeys>2</MaxKeys>{xml}</ListBucketResult>"
        );
        assert_eq!(
            object_page(bytes.clone().into_bytes(), false)
                .map_err(|kind| anyhow::anyhow!("{kind}"))?
                .contents
                .len(),
            1
        );
        // A listing that names no time at all is refused, as it always was.
        let blank = bytes.replace("<LastModified>unusual</LastModified>", "<LastModified/>");
        assert!(object_page(blank.into_bytes(), false).is_err());
        Ok(())
    }

    fn contents(keys: &[&str]) -> String {
        use std::fmt::Write as _;
        keys.iter().fold(String::new(), |mut xml, key| {
            let _ = write!(
                xml,
                "<Contents><Key>{key}</Key><LastModified>2026-12-01T00:00:00Z</LastModified><ETag>tag</ETag><Size>1</Size>\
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
             <Delimiter/><EncodingType/><NextContinuationToken/><ContinuationToken/><StartAfter/>\
             <CommonPrefixes></CommonPrefixes><FutureOptional/>",
        )?;
        assert_eq!(check(&FIRST, &page, None), Ok(None));
        Ok(())
    }

    #[test]
    fn objects_allow_one_inert_field_per_page_and_keep_entry_metadata() -> Result<()> {
        use super::super::proof_xml::{INERT_XML, rejected_listing_fields};
        let first = format!(
            "<KeyCount>1</KeyCount><IsTruncated>true</IsTruncated>\
             <NextContinuationToken>t1</NextContinuationToken>{}{INERT_XML}",
            contents(&["p/a"])
        );
        let last = format!(
            "<KeyCount>1</KeyCount><IsTruncated>false</IsTruncated>\
             <ContinuationToken>t1</ContinuationToken>{}{INERT_XML}",
            contents(&["p/b"])
        );
        assert_eq!(
            check(&FIRST, &page(&first)?, None),
            Ok(Some("t1".to_string()))
        );
        assert_eq!(check(&LATER, &page(&last)?, Some("p/a")), Ok(None));
        let base = "<KeyCount>0</KeyCount><IsTruncated>false</IsTruncated>";
        assert_eq!(
            raw_page(&format!("{base}<HasMore>untrusted</HasMore>")).err(),
            Some(Kind::Protocol("an S3 listing with an unknown field"))
        );
        for field in rejected_listing_fields() {
            assert!(raw_page(&format!("{base}{field}")).is_err(), "{field}");
        }
        let nested = contents(&["p/a"]).replace("</Contents>", &format!("{INERT_XML}</Contents>"));
        assert_eq!(
            check(
                &FIRST,
                &page(&format!(
                    "<KeyCount>1</KeyCount><IsTruncated>false</IsTruncated>{nested}"
                ))?,
                None,
            ),
            Ok(None)
        );
        Ok(())
    }

    #[test]
    fn s3_xml_routine_pages_refuse_unrequested_fields() {
        assert!(object_page(b"<ListVersionsResult/>".to_vec(), false).is_err());
        for field in [
            "<Marker>some/key</Marker>",
            "<Delimiter>/</Delimiter>",
            "<EncodingType>url</EncodingType>",
            "<CommonPrefixes><Prefix>p/group/</Prefix></CommonPrefixes>",
            "<ProviderExtension><Child/></ProviderExtension>",
            "<NextContinuationToken>&#x20;</NextContinuationToken>",
        ] {
            assert!(
                page(&format!(
                    "<KeyCount>0</KeyCount><IsTruncated>false</IsTruncated>{field}"
                ))
                .is_err(),
                "{field}"
            );
        }
    }

    #[tokio::test]
    async fn s3_xml_contradictory_pages_fail_listing_and_inventory() -> Result<()> {
        use super::super::{mock::Reply, tests::store};
        let (mock, store) = store().await?;
        let head = crate::storage::test_head(20)?;
        store.create_bytes(&head, b"head").await?;
        store.inventory(ObjectFamily::Heads, |_| Ok(())).await?;
        for field in [
            "<NextMarker>more</NextMarker>",
            "<NextKeyMarker>more</NextKeyMarker>",
            "<NextVersionIdMarker>more</NextVersionIdMarker>",
            "<NextContinuationToken>more</NextContinuationToken>",
            "<Error/>",
            "<Error><Code>InternalError</Code></Error>",
            "InternalError",
            "&lt;Error&gt;InternalError&lt;/Error&gt;",
            "<![CDATA[<Error><Code>InternalError</Code></Error>]]>",
        ] {
            mock.hook(move |request, _| {
                let prefix = request.query.get("prefix")?;
                let max = request.query.get("max-keys")?;
                Some(Reply::new(200).body(format!(
                    "<ListBucketResult><Name>bucket</Name><Prefix>{prefix}</Prefix><MaxKeys>{max}</MaxKeys>\
                     <KeyCount>0</KeyCount><IsTruncated>false</IsTruncated>{field}</ListBucketResult>"
                )).into())
            });
            assert!(store.list_packs().await.is_err(), "{field}");
            assert!(
                store
                    .inventory(ObjectFamily::Heads, |_| anyhow::bail!(
                        "unexpected inventory entry"
                    ))
                    .await
                    .is_err(),
                "{field}"
            );
            assert!(store.list_packs().await.is_err(), "{field}");
        }
        Ok(())
    }

    #[test]
    fn s3_xml_object_records_refuse_mixed_content_and_nested_errors() -> Result<()> {
        let fields = "<KeyCount>1</KeyCount><IsTruncated>false</IsTruncated><Contents>\
                      <Key>p/key</Key><LastModified>2026-12-01T00:00:00Z</LastModified>\
                      <Size>1</Size><ETag>tag</ETag><Owner><ID>id</ID></Owner>\
                      <RestoreStatus><IsRestoreInProgress>false</IsRestoreInProgress></RestoreStatus>\
                      <Provider><Nested><Value>metadata</Value></Nested></Provider></Contents>";
        assert_eq!(check(&FIRST, &page(fields)?, None), Ok(None));
        for container in ["Contents", "Owner", "RestoreStatus", "Provider", "Nested"] {
            for reply in mixed_content(fields, container)
                .into_iter()
                .chain(std::iter::once(fields.replace(
                    &format!("</{container}>"),
                    &format!("<s:Error xmlns:s=\"urn:s3\"/></{container}>"),
                )))
            {
                assert!(matches!(raw_page(&reply), Err(INVALID_LISTING)), "{reply}");
            }
        }
        for (before, after) in [
            ("<Key>p/key</Key>", ""),
            ("<ETag>tag</ETag>", ""),
            ("<Size>1</Size>", "<Size>one</Size>"),
            (
                "<LastModified>2026-12-01T00:00:00Z</LastModified>",
                "<LastModified/>",
            ),
            ("<Key>p/key</Key>", "<Key>p/key<Unexpected/></Key>"),
        ] {
            assert!(page(&fields.replace(before, after)).is_err(), "{before}");
        }
        Ok(())
    }

    #[test]
    fn s3_xml_aws_and_rustfs_objects() -> Result<()> {
        // AWS ListObjectsV2 general-purpose bucket example, reduced to one object.
        // https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectsV2.html
        let aws = br#"<?xml version="1.0" encoding="UTF-8"?>
            <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
                <Name>bucket</Name><Prefix/><KeyCount>1</KeyCount><MaxKeys>1000</MaxKeys>
                <IsTruncated>false</IsTruncated>
                <Contents><Key>my-image.jpg</Key><LastModified>2009-10-12T17:50:30.000Z</LastModified>
                <ETag>"fba9dede5f27731c9771645a39863328"</ETag><Size>434234</Size>
                <StorageClass>STANDARD</StorageClass></Contents>
            </ListBucketResult>"#;
        let asked = Asked {
            bucket: "bucket",
            prefix: "",
            max_keys: 1000,
            ..FIRST
        };
        let aws = object_page(aws.to_vec(), false).map_err(|kind| anyhow::anyhow!("{kind}"))?;
        assert_eq!(check(&asked, &aws, None), Ok(None));

        // RustFS 1.0.0 puts ETag first. Add empty echoes and an object metadata extension.
        let rustfs = br#"<?xml version="1.0" encoding="UTF-8"?>
            <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>b</Name>
            <Prefix>shape/</Prefix><MaxKeys>2</MaxKeys><KeyCount>1</KeyCount><IsTruncated>false</IsTruncated>
            <Delimiter/><Optional/><NextContinuationToken></NextContinuationToken>
            <Contents><ETag>"fe1e505aab473669d193f2e9e3c4ed62"</ETag><Key>shape/example.txt</Key>
            <LastModified>2026-12-17T05:03:13.223Z</LastModified><Size>2703</Size>
            <StorageClass>STANDARD</StorageClass><ProviderInfo><Checksum>value</Checksum></ProviderInfo>
            </Contents></ListBucketResult>"#;
        let asked = Asked {
            prefix: "shape/",
            ..FIRST
        };
        let rustfs =
            object_page(rustfs.to_vec(), false).map_err(|kind| anyhow::anyhow!("{kind}"))?;
        assert_eq!(check(&asked, &rustfs, None), Ok(None));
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
            assert!(
                page(&xml)
                    .and_then(|page| check(&asked, &page, last).map_err(anyhow::Error::msg))
                    .is_err(),
                "{xml}"
            );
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
