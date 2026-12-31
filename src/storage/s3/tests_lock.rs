//! Writing at a bucket with Object Lock: the lock configuration read once for
//! a store, the checksum of every create there (the exact signed bytes of a
//! single PUT and of an upload in parts), the answers that restart or settle
//! a create, a bucket that refuses a write with a missing or wrong checksum,
//! the probes, and requests at an unlocked bucket that stay as they were.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::{
    Policy, S3Store,
    error::Kind,
    mock::{Answer, DEFAULT_RETENTION, Mock, Reply, Request, State},
    protection::{Lock, LockRead, Period, Probe, Retention, RetentionMode},
    tests::{bytes, kind, pack_key, quick, store_with},
};
use crate::storage::{AlreadyThere, BlobStore, ObjectKey, spool::Spooled};
use anyhow::Result;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::{
    fmt::Write as _,
    sync::{Arc, Mutex},
};

pub(super) const LOCKED: &str = DEFAULT_RETENTION;

/// A part short enough that a blob of ten bytes goes up in three.
const SHORT: usize = 4;
pub(super) const SHORT_PART: u64 = SHORT as u64;

pub(super) type Seen = Arc<Mutex<Vec<Request>>>;

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(Sha256::digest(bytes))
}

fn etag(bytes: &[u8]) -> String {
    format!("\"{}\"", &blake3::hash(bytes).to_hex()[..32])
}

/// Every request the bucket gets from now on is kept; `answer` may answer it.
pub(super) fn watch(
    mock: &Mock,
    mut answer: impl FnMut(&Request, &mut State) -> Option<Answer> + Send + 'static,
) -> Seen {
    let seen = Seen::default();
    let kept = Arc::clone(&seen);
    mock.hook(move |request, state| {
        kept.lock().unwrap().push(request.clone());
        answer(request, state)
    });
    seen
}

type Pick = fn(&Request) -> bool;
type Tamper = fn(&mut Request);
type Case = (&'static str, u64, Pick, Tamper);
type LockAnswer = (&'static str, Reply, Option<bool>);

/// The completion of an upload whose parts are `chunks`, as it is sent.
fn completion_xml(chunks: &[&[u8]], checksums: bool) -> String {
    let mut parts = String::new();
    for (at, chunk) in chunks.iter().enumerate() {
        let checksum = if checksums {
            format!("<ChecksumSHA256>{}</ChecksumSHA256>", b64(chunk))
        } else {
            String::new()
        };
        let _ = write!(
            parts,
            "<Part>{checksum}<ETag>{}</ETag><PartNumber>{}</PartNumber></Part>",
            etag(chunk),
            at + 1
        );
    }
    format!("<CompleteMultipartUpload>{parts}</CompleteMultipartUpload>")
}

pub(super) fn requests(seen: &Seen, pick: impl Fn(&Request) -> bool) -> Vec<Request> {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|request| pick(request))
        .cloned()
        .collect()
}

pub(super) fn is_put(request: &Request) -> bool {
    request.method == "PUT" && !request.query.contains_key("partNumber")
}

pub(super) fn is_part(request: &Request) -> bool {
    request.method == "PUT" && request.query.contains_key("partNumber")
}

pub(super) fn is_initiation(request: &Request) -> bool {
    request.method == "POST" && request.query.contains_key("uploads")
}

pub(super) fn is_completion(request: &Request) -> bool {
    request.method == "POST" && request.query.contains_key("uploadId")
}

/// Whether the request carries a header of the checksum family.
fn has_checksum_header(request: &Request) -> bool {
    request
        .headers
        .keys()
        .any(|name| name.starts_with("x-amz-checksum-") || name == "x-amz-sdk-checksum-algorithm")
}

pub(super) async fn unlocked(part: u64) -> Result<(Mock, S3Store)> {
    store_with(Policy { part, ..quick() }).await
}

async fn locked(part: u64) -> Result<(Mock, S3Store)> {
    let (mock, store) = unlocked(part).await?;
    mock.state().lock = Some(LOCKED.to_string());
    let store = store.with_write_settings(None).await?;
    if part == SHORT_PART {
        store.prove_create_only().await?;
    }
    Ok((mock, store))
}

pub(super) async fn create(store: &S3Store, blob: &[u8]) -> Result<()> {
    store
        .create_spooled(&pack_key(blob), &Spooled::of(blob.to_vec()))
        .await
}

#[tokio::test]
async fn a_single_put_at_a_locked_bucket_carries_the_signed_checksum() -> Result<()> {
    let (mock, store) = locked(1 << 20).await?;
    let seen = watch(&mock, |_, _| None);
    let blob = bytes(10);
    create(&store, &blob).await?;
    store
        .create_bytes(&ObjectKey::Format1Marker, b"marker")
        .await?;

    let puts = requests(&seen, is_put);
    let [create, marker] = puts.as_slice() else {
        anyhow::bail!("{} PUTs", puts.len());
    };
    assert_eq!(create.headers["x-amz-checksum-sha256"], b64(&blob));
    assert_eq!(create.headers["x-amz-sdk-checksum-algorithm"], "SHA256");
    assert_eq!(create.headers["if-none-match"], "*");
    assert_eq!(
        create.headers["x-amz-content-sha256"],
        hex::encode(Sha256::digest(&blob))
    );
    let signed = create.headers["authorization"]
        .split("SignedHeaders=")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .unwrap_or_default()
        .split(';')
        .collect::<Vec<_>>();
    assert!(signed.contains(&"x-amz-checksum-sha256"), "{signed:?}");
    assert!(
        signed.contains(&"x-amz-sdk-checksum-algorithm"),
        "{signed:?}"
    );
    assert_eq!(marker.headers["x-amz-checksum-sha256"], b64(b"marker"));
    assert_eq!(marker.headers["if-none-match"], "*");
    Ok(())
}

#[tokio::test]
async fn an_upload_in_parts_at_a_locked_bucket_is_made_for_sha256_with_each_part_named()
-> Result<()> {
    let (mock, store) = locked(SHORT_PART).await?;
    let seen = watch(&mock, |_, _| None);
    let blob = bytes(10);
    create(&store, &blob).await?;

    let initiations = requests(&seen, is_initiation);
    let [initiation] = initiations.as_slice() else {
        anyhow::bail!("{} initiations", initiations.len());
    };
    assert_eq!(initiation.headers["x-amz-checksum-algorithm"], "SHA256");

    let mut parts = requests(&seen, is_part);
    parts.sort_by_key(|part| part.query["partNumber"].parse::<u16>().unwrap());
    let sent: Vec<&[u8]> = blob.chunks(SHORT).collect();
    assert_eq!(parts.len(), sent.len());
    for (part, chunk) in parts.iter().zip(&sent) {
        assert_eq!(part.body, *chunk);
        assert_eq!(part.headers["x-amz-checksum-sha256"], b64(chunk));
        assert_eq!(part.headers["x-amz-sdk-checksum-algorithm"], "SHA256");
        assert_eq!(
            part.headers["x-amz-content-sha256"],
            hex::encode(Sha256::digest(chunk))
        );
    }

    let completions = requests(&seen, is_completion);
    let [completion] = completions.as_slice() else {
        anyhow::bail!("{} completions", completions.len());
    };
    assert_eq!(
        String::from_utf8(completion.body.clone())?,
        completion_xml(&sent, true)
    );
    assert_eq!(completion.headers["if-none-match"], "*");
    assert_eq!(mock.state().objects[&store.name(&pack_key(&blob))], blob);
    Ok(())
}

#[tokio::test]
async fn an_unlocked_bucket_gets_the_requests_it_always_did() -> Result<()> {
    let (mock, store) = unlocked(SHORT_PART).await?;
    let store = store.with_write_settings(None).await?;
    store.prove_create_only().await?;
    let seen = watch(&mock, |_, _| None);
    let blob = bytes(10);
    create(&store, &blob).await?;
    create(&store, b"abc").await?;
    store
        .create_bytes(&ObjectKey::Format1Marker, b"repl")
        .await?;

    assert!(
        requests(&seen, has_checksum_header).is_empty(),
        "no write carries a checksum header"
    );
    let initiations = requests(&seen, is_initiation);
    assert_eq!(initiations.len(), 1);
    assert!(
        !initiations[0]
            .headers
            .contains_key("x-amz-checksum-algorithm")
    );
    let completions = requests(&seen, is_completion);
    let [completion] = completions.as_slice() else {
        anyhow::bail!("{} completions", completions.len());
    };
    let sent: Vec<&[u8]> = blob.chunks(SHORT).collect();
    assert_eq!(
        String::from_utf8(completion.body.clone())?,
        completion_xml(&sent, false)
    );
    Ok(())
}

#[tokio::test]
async fn an_object_at_the_name_of_a_locked_create_is_compared() -> Result<()> {
    for part in [1 << 20, SHORT_PART] {
        let (mock, store) = locked(part).await?;
        let blob = bytes(10);
        let name = store.name(&pack_key(&blob));
        mock.state().objects.insert(name.clone(), blob.clone());
        create(&store, &blob).await?;
        assert_eq!(mock.state().objects[&name], blob);

        mock.state().objects.insert(name.clone(), b"other".to_vec());
        let err = create(&store, &blob).await.unwrap_err();
        assert!(err.is::<AlreadyThere>(), "{part}: {err:#}");
        assert_eq!(mock.state().objects[&name], b"other");
        assert!(mock.state().uploads.is_empty() || part == 1 << 20);
    }
    Ok(())
}

#[tokio::test]
async fn a_conflicting_completion_starts_a_fresh_upload_made_the_same_way() -> Result<()> {
    let (mock, store) = locked(SHORT_PART).await?;
    let mut first = true;
    let seen = watch(&mock, move |request, _| {
        (is_completion(request) && std::mem::take(&mut first))
            .then(|| Reply::error(409, "ConditionalRequestConflict").into())
    });
    let blob = bytes(10);
    create(&store, &blob).await?;

    let initiations = requests(&seen, is_initiation);
    assert_eq!(initiations.len(), 2);
    for initiation in &initiations {
        assert_eq!(initiation.headers["x-amz-checksum-algorithm"], "SHA256");
    }
    let parts = requests(&seen, is_part);
    assert_eq!(parts.len(), 6);
    for part in &parts {
        assert_eq!(part.headers["x-amz-checksum-sha256"], b64(&part.body));
    }
    let completions = requests(&seen, is_completion);
    assert_eq!(completions.len(), 2);
    assert_eq!(completions[0].body, completions[1].body);
    assert_ne!(
        completions[0].query["uploadId"],
        completions[1].query["uploadId"]
    );
    assert_eq!(mock.state().objects[&store.name(&pack_key(&blob))], blob);
    Ok(())
}

#[tokio::test]
async fn an_error_inside_the_200_of_a_completion_is_an_error_and_completes_again() -> Result<()> {
    let (mock, store) = locked(SHORT_PART).await?;
    let mut first = true;
    let seen = watch(&mock, move |request, _| {
        (is_completion(request) && std::mem::take(&mut first)).then(|| {
            Reply::new(200)
                .body("<Error><Code>InternalError</Code><Message>try again</Message></Error>")
                .into()
        })
    });
    let blob = bytes(10);
    create(&store, &blob).await?;

    let completions = requests(&seen, is_completion);
    assert_eq!(completions.len(), 2);
    assert_eq!(completions[0].body, completions[1].body);
    assert!(
        String::from_utf8(completions[1].body.clone())?.contains("<ChecksumSHA256>"),
        "the completion again names the checksums"
    );
    assert_eq!(requests(&seen, is_initiation).len(), 1);
    assert_eq!(mock.state().objects[&store.name(&pack_key(&blob))], blob);
    Ok(())
}

#[tokio::test]
async fn a_lost_answer_is_sent_again_with_the_same_checksums() -> Result<()> {
    for part in [1 << 20, SHORT_PART] {
        let (mock, store) = locked(part).await?;
        let mut first = true;
        let seen = watch(&mock, move |request, state| {
            let lost = if part == SHORT_PART {
                is_completion(request)
            } else {
                is_put(request)
            };
            (lost && std::mem::take(&mut first)).then(|| {
                state.answer(request);
                Answer::Disconnect
            })
        });
        let blob = bytes(10);
        create(&store, &blob).await?;

        let sent = requests(&seen, |request| is_put(request) || is_completion(request));
        assert_eq!(sent.len(), 2, "{part}");
        assert_eq!(sent[0].body, sent[1].body);
        assert_eq!(
            sent[0].headers.get("x-amz-checksum-sha256"),
            sent[1].headers.get("x-amz-checksum-sha256")
        );
        assert_eq!(mock.state().objects[&store.name(&pack_key(&blob))], blob);
    }
    Ok(())
}

#[tokio::test]
async fn a_part_sent_again_keeps_its_number_and_checksum() -> Result<()> {
    let (mock, store) = locked(SHORT_PART).await?;
    let mut first = true;
    let seen = watch(&mock, move |request, _| {
        (is_part(request) && request.query["partNumber"] == "2" && std::mem::take(&mut first))
            .then(|| Reply::error(503, "ServiceUnavailable").into())
    });
    create(&store, &bytes(10)).await?;
    let again = requests(&seen, |request| {
        is_part(request) && request.query["partNumber"] == "2"
    });
    assert_eq!(again.len(), 2);
    assert_eq!(again[0].body, again[1].body);
    assert_eq!(
        again[0].headers["x-amz-checksum-sha256"],
        again[1].headers["x-amz-checksum-sha256"]
    );
    assert_eq!(
        again[0].headers["x-amz-checksum-sha256"],
        b64(&again[0].body)
    );
    Ok(())
}

/// The bucket refuses what its Object Lock needs and does not get: a write
/// with no checksum, a wrong one, a part named wrong at the completion.
#[tokio::test]
async fn a_locked_bucket_refuses_a_missing_or_wrong_checksum() -> Result<()> {
    let cases: [Case; 6] = [
        ("a PUT without it", 1 << 20, is_put, |request| {
            request.headers.remove("x-amz-checksum-sha256");
        }),
        ("a PUT with another", 1 << 20, is_put, |request| {
            request
                .headers
                .insert("x-amz-checksum-sha256".into(), b64(b"other"));
        }),
        (
            "an initiation for no algorithm",
            SHORT_PART,
            is_initiation,
            |request| {
                request.headers.remove("x-amz-checksum-algorithm");
            },
        ),
        ("a part without it", SHORT_PART, is_part, |request| {
            request.headers.remove("x-amz-checksum-sha256");
        }),
        ("a part with another", SHORT_PART, is_part, |request| {
            request
                .headers
                .insert("x-amz-checksum-sha256".into(), b64(b"other"));
        }),
        (
            "a completion naming another",
            SHORT_PART,
            is_completion,
            |request| {
                let body = String::from_utf8_lossy(&request.body).replacen(
                    "<ChecksumSHA256>",
                    &format!("<ChecksumSHA256>{}</ChecksumSHA256><X>", b64(b"other")),
                    1,
                );
                request.body = body.into_bytes();
            },
        ),
    ];
    for (what, part, pick, tamper) in cases {
        let (mock, store) = locked(part).await?;
        mock.hook(move |request, state| {
            pick(request).then(|| {
                let mut request = request.clone();
                tamper(&mut request);
                state.answer(&request).into()
            })
        });
        let blob = bytes(10);
        let err = create(&store, &blob).await.unwrap_err();
        assert!(
            matches!(kind(&err), Some(Kind::Status(400, _) | Kind::NotFound)),
            "{what}: {err:#}"
        );
        assert!(mock.state().objects.is_empty(), "{what}");
    }
    Ok(())
}

#[tokio::test]
async fn the_probe_of_the_create_condition_carries_the_checksum_at_a_locked_bucket() -> Result<()> {
    let (mock, store) = locked(1 << 20).await?;
    let seen = watch(&mock, |_, _| None);
    store.prove_create_only().await?;
    assert!(mock.state().objects.is_empty() && mock.state().uploads.is_empty());
    let writes = requests(&seen, |request| {
        is_put(request) || is_part(request) || is_initiation(request)
    });
    assert!(writes.len() >= 4, "{}", writes.len());
    for write in &writes {
        let checksum = write.headers.get("x-amz-checksum-sha256");
        if is_initiation(write) {
            assert_eq!(write.headers["x-amz-checksum-algorithm"], "SHA256");
        } else {
            assert_eq!(checksum, Some(&b64(&write.body)), "{write:?}");
        }
    }

    let (mock, store) = unlocked(1 << 20).await?;
    let seen = watch(&mock, |_, _| None);
    store.prove_create_only().await?;
    assert!(requests(&seen, has_checksum_header).is_empty());
    Ok(())
}

#[tokio::test]
async fn protection_puts_with_the_checksum_only_where_the_lock_is_on() -> Result<()> {
    let (mock, store) = locked(1 << 20).await?;
    let seen = watch(&mock, |_, _| None);
    let found = store.protection().await;
    assert_eq!(
        found.lock,
        LockRead::Read(Lock::On(Some(Retention {
            mode: RetentionMode::Compliance,
            period: Period::Days(7),
        })))
    );
    assert_eq!(found.overwrite, Probe::Allowed);
    let puts = requests(&seen, is_put);
    let [put] = puts.as_slice() else {
        anyhow::bail!("{} PUTs", puts.len());
    };
    assert!(put.key.contains("/.tmp/"), "{}", put.key);
    assert_eq!(put.headers["x-amz-checksum-sha256"], b64(b"probe"));
    assert!(!put.headers.contains_key("if-none-match"));

    for (what, reply) in [
        ("no configuration", None),
        (
            "one the provider does not implement",
            Some(Reply::error(501, "NotImplemented")),
        ),
    ] {
        let (mock, store) = unlocked(1 << 20).await?;
        let seen = watch(&mock, move |request, _| {
            let lock = request.query.contains_key("object-lock");
            reply.clone().filter(|_| lock).map(Answer::from)
        });
        let found = store.protection().await;
        assert_eq!(found.overwrite, Probe::Allowed, "{what}");
        assert!(
            matches!(
                found.lock,
                LockRead::Read(Lock::Off) | LockRead::Unsupported
            ),
            "{what}: {:?}",
            found.lock
        );
        assert!(requests(&seen, has_checksum_header).is_empty(), "{what}");
    }
    Ok(())
}

#[tokio::test]
async fn protection_does_not_put_where_the_lock_cannot_be_read() -> Result<()> {
    let (mock, store) = locked(1 << 20).await?;
    let seen = watch(&mock, |request, _| {
        request
            .query
            .contains_key("object-lock")
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    let found = store.protection().await;
    assert_eq!(found.lock, LockRead::Refused);
    assert!(
        matches!(found.overwrite, Probe::Failed(_)),
        "{:?}",
        found.overwrite
    );
    assert!(requests(&seen, is_put).is_empty());
    assert!(found.summary().is_none());
    assert_eq!(found.deletes.len(), 4);
    Ok(())
}

fn enabled(rule: &str) -> Reply {
    Reply::new(200).body(format!(
        "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>{rule}\
         </ObjectLockConfiguration>"
    ))
}

fn lock_answers() -> Vec<LockAnswer> {
    let mut answers = vec![
        (
            "the exact no-lock answer",
            Reply::error(404, "ObjectLockConfigurationNotFoundError"),
            Some(false),
        ),
        (
            "disabled",
            Reply::new(200).body(
                "<ObjectLockConfiguration><ObjectLockEnabled>Disabled</ObjectLockEnabled>\
                 </ObjectLockConfiguration>",
            ),
            Some(false),
        ),
        ("on with no default", enabled(""), Some(true)),
        (
            "on with a default in years",
            enabled(
                "<Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Years>1</Years>\
                 </DefaultRetention></Rule>",
            ),
            Some(true),
        ),
        (
            "a provider that does not implement it",
            Reply::error(501, "NotImplemented"),
            Some(false),
        ),
        ("a 501 that does not say so", Reply::new(501), None),
        (
            "a 501 of another code",
            Reply::error(501, "Unsupported"),
            None,
        ),
        ("another 404", Reply::error(404, "NoSuchKey"), None),
        ("no bucket", Reply::error(404, "NoSuchBucket"), None),
        ("R2", Reply::error(403, "AccessDenied"), Some(false)),
        ("404 denial", Reply::error(404, "AccessDenied"), None),
        ("404 key", Reply::error(404, "InvalidAccessKeyId"), None),
        (
            "404 signature",
            Reply::error(404, "SignatureDoesNotMatch"),
            None,
        ),
        ("a rejected token", Reply::error(403, "ExpiredToken"), None),
        ("a server error", Reply::error(500, "InternalError"), None),
        (
            "an answer that is not XML",
            Reply::new(200).body("not xml"),
            None,
        ),
        (
            "a truncated document",
            Reply::new(200).body("<ObjectLockConfiguration><ObjectLockEnabled>Enabled"),
            None,
        ),
    ];
    answers.extend(malformed_lock_answers());
    answers
}

fn malformed_lock_answers() -> Vec<LockAnswer> {
    vec![
        (
            "a state of its own",
            Reply::new(200).body(
                "<ObjectLockConfiguration><ObjectLockEnabled>Suspended</ObjectLockEnabled>\
                 </ObjectLockConfiguration>",
            ),
            None,
        ),
        (
            "a rule on a bucket that says it is disabled",
            Reply::new(200).body(
                "<ObjectLockConfiguration><ObjectLockEnabled>Disabled</ObjectLockEnabled>\
                 <Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>1</Days>\
                 </DefaultRetention></Rule></ObjectLockConfiguration>",
            ),
            None,
        ),
        (
            "a default with a fixed date",
            enabled(
                "<Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>1</Days>\
                 <RetainUntilDate>2030-01-01T00:00:00Z</RetainUntilDate>\
                 </DefaultRetention></Rule>",
            ),
            None,
        ),
        (
            "a default with no period (a hold of its own)",
            enabled("<Rule><DefaultRetention><Mode>COMPLIANCE</Mode></DefaultRetention></Rule>"),
            None,
        ),
        (
            "a default of days and years",
            enabled(
                "<Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>1</Days><Years>1</Years>\
                 </DefaultRetention></Rule>",
            ),
            None,
        ),
        (
            "a mode that is not told",
            enabled(
                "<Rule><DefaultRetention><Mode>EVENT</Mode><Days>1</Days></DefaultRetention>\
                 </Rule>",
            ),
            None,
        ),
        (
            "a legal hold in the configuration",
            enabled("<LegalHold><Status>ON</Status></LegalHold>"),
            None,
        ),
    ]
}

/// What a store makes of the answer to `GetObjectLockConfiguration`: whether
/// it writes with a checksum, or is not given the settings at all.
#[tokio::test]
async fn the_lock_configuration_is_read_as_told_and_nothing_else() -> Result<()> {
    let mut mismatches = Vec::new();
    for (what, reply, expected) in lock_answers() {
        let (mock, store) = unlocked(1 << 20).await?;
        let seen = watch(&mock, move |request, _| {
            request
                .query
                .contains_key("object-lock")
                .then(|| reply.clone().into())
        });
        let admitted = if let Ok(writer) = store.with_write_settings(None).await {
            create(&writer, b"test").await?;
            Some(writer.checksummed)
        } else {
            None
        };
        let puts = requests(&seen, is_put).len();
        let checksums = requests(&seen, has_checksum_header).len();
        if (admitted, puts, checksums)
            != (
                expected,
                usize::from(expected.is_some()),
                usize::from(expected == Some(true)),
            )
        {
            mismatches.push((what, expected, admitted, puts, checksums));
        }
    }
    assert!(
        mismatches.is_empty(),
        "case, expected, admitted, PUTs, checksums: {mismatches:?}"
    );
    Ok(())
}

#[tokio::test]
async fn the_lock_configuration_is_asked_once_for_a_store() -> Result<()> {
    let (mock, store) = unlocked(SHORT_PART).await?;
    let seen = watch(&mock, |_, _| None);
    let store = store.with_write_settings(None).await?;
    create(&store, &bytes(10)).await?;
    create(&store, b"short").await?;
    assert_eq!(
        requests(&seen, |request| request.query.contains_key("object-lock")).len(),
        1
    );
    Ok(())
}
