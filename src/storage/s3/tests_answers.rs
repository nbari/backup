//! Answers that a store must not take for what they are not: a read that
//! says nothing about the object is never damage, a conflict or absence; an
//! error is what its code says; an answer is checked against the request it
//! answers before it is acted on.

#![allow(clippy::unwrap_used)]

use super::{
    Policy,
    error::Kind,
    mock::{Answer, Reply, Request, Upload},
    tests::{bytes, kind, pack_key, quick, store, store_with, store_with_proof},
};
use crate::storage::{
    AlreadyThere, BlobCopy, BlobStore, ObjectKey, OtherLength, PackEvidence, Undecided,
    check_object, read_pack_evidence,
    spool::{Scratch, Spooled},
    test_head,
};
use anyhow::Result;
use std::{
    any::Any,
    io::{self, Write},
    sync::{Arc, mpsc},
    time::Duration,
};

fn is_get(request: &Request) -> bool {
    request.method == "GET" && !request.key.is_empty()
}

fn is_completion(request: &Request) -> bool {
    request.method == "POST" && request.query.contains_key("uploadId")
}

fn count(log: &[String], what: &str) -> usize {
    log.iter().filter(|entry| entry.starts_with(what)).count()
}

/// A whole read needs its length and must answer without a range. A
/// different length needs corroboration from the body and a listing.
#[tokio::test]
async fn a_whole_read_needs_its_length_and_corroboration_for_a_mismatch() -> Result<()> {
    let (mock, store) = store().await?;
    let blob = bytes(3000);
    let key = pack_key(&blob);
    let digest = crate::utils::hash::BlobDigest::of(&blob);
    store
        .create_spooled(&key, &Spooled::of(blob.clone()))
        .await?;

    // The right bytes, without a length.
    mock.hook(|request, state| {
        is_get(request).then(|| {
            state
                .answer(request)
                .header("Content-Length", "none")
                .into()
        })
    });
    let err = store
        .get_whole_into(&key, blob.len() as u64, Vec::new())
        .await
        .unwrap_err();
    assert!(err.downcast_ref::<OtherLength>().is_none(), "{err:#}");
    assert!(err.downcast_ref::<Undecided>().is_some(), "{err:#}");
    assert!(matches!(
        check_object(&store, &key, digest).await?,
        BlobCopy::Unread(_)
    ));
    let err = store
        .create_spooled(&key, &Spooled::of(blob.clone()))
        .await
        .unwrap_err();
    assert!(err.downcast_ref::<AlreadyThere>().is_none(), "{err:#}");

    // A different length the listing cannot corroborate, or a range the
    // whole read did not ask for, leaves the read undecided.
    let longer = bytes(3005);
    let answers = [
        Reply::new(200).body(longer.clone()),
        Reply::new(200).header("ETag", "\"t\"").body(longer.clone()),
        Reply::new(200)
            .header("Last-Modified", "Tue, 01 Dec 2026 00:00:00 GMT")
            .body(longer),
        Reply::new(200)
            .header("ETag", "\"t\"")
            .header("Last-Modified", "Tue, 01 Dec 2026 00:00:00 GMT")
            .header("Content-Range", "bytes 0-1/3000")
            .body(blob.get(..2).unwrap_or_default().to_vec()),
    ];
    for answer in answers {
        let sent = answer.clone();
        mock.hook(move |request, _| is_get(request).then(|| Answer::Cut(sent.clone(), 0)));
        assert!(
            matches!(
                check_object(&store, &key, digest).await?,
                BlobCopy::Unread(_)
            ),
            "{answer:?}"
        );
        let err = store
            .create_spooled(&key, &Spooled::of(blob.clone()))
            .await
            .unwrap_err();
        assert!(err.downcast_ref::<AlreadyThere>().is_none(), "{err:#}");
        let whole = answer.clone();
        mock.hook(move |request, _| is_get(request).then(|| whole.clone().into()));
        assert!(
            matches!(
                check_object(&store, &key, digest).await?,
                BlobCopy::Unread(_)
            ),
            "{answer:?}"
        );
    }

    // The different length agrees with the body and the listing.
    mock.hook(|_, _| None);
    mock.state().objects.insert(store.name(&key), bytes(3005));
    assert!(matches!(
        check_object(&store, &key, digest).await?,
        BlobCopy::Damaged
    ));
    let err = store
        .create_spooled(&key, &Spooled::of(blob))
        .await
        .unwrap_err();
    assert!(err.downcast_ref::<AlreadyThere>().is_some(), "{err:#}");
    Ok(())
}

/// A read that fails says what it can: a 404 that a listing confirms is a
/// copy that is gone, anything else is unread, and no other look is taken
/// to make it say more.
#[tokio::test]
async fn a_failed_read_is_not_looked_at_again() -> Result<()> {
    let (mock, store) = store().await?;
    let blob = bytes(100);
    let key = pack_key(&blob);
    let digest = crate::utils::hash::BlobDigest::of(&blob);
    store
        .create_spooled(&key, &Spooled::of(blob.clone()))
        .await?;

    mock.hook(|request, _| is_get(request).then(|| Reply::error(403, "AccessDenied").into()));
    let before = mock.state().log.len();
    assert!(matches!(
        check_object(&store, &key, digest).await?,
        BlobCopy::Unread(_)
    ));
    let log = mock.state().log.split_off(before);
    assert_eq!(count(&log, "HEAD"), 0, "{log:?}");

    // A 404 of what a look finds: unread, not gone.
    mock.hook(|request, _| is_get(request).then(|| Reply::error(404, "NoSuchKey").into()));
    assert!(matches!(
        check_object(&store, &key, digest).await?,
        BlobCopy::Unread(_)
    ));

    // A 404 that a listing confirms: gone.
    mock.hook(|_, _| None);
    mock.state().objects.clear();
    assert!(matches!(
        check_object(&store, &key, digest).await?,
        BlobCopy::Gone
    ));
    Ok(())
}

/// Every `Content-Encoding` of an answer is looked at, and a range is
/// answered by one `Content-Range` that is exactly it.
#[tokio::test]
async fn a_header_said_twice_or_with_a_sign_is_not_taken() -> Result<()> {
    let (mock, store) = store().await?;
    let blob = bytes(100);
    let key = pack_key(&blob);
    store
        .create_spooled(&key, &Spooled::of(blob.clone()))
        .await?;

    mock.hook(|request, state| {
        is_get(request).then(|| {
            state
                .answer(request)
                .header("Content-Encoding", "identity")
                .header("Content-Encoding", "gzip")
                .into()
        })
    });
    let err = store
        .get_whole_into(&key, blob.len() as u64, Vec::new())
        .await
        .unwrap_err();
    assert_eq!(
        kind(&err),
        Some(Kind::Protocol("an answer with an encoded body"))
    );
    assert!(store.get(&key, None).await.is_err());

    mock.hook(|request, state| {
        is_get(request).then(|| {
            state
                .answer(request)
                .header("Content-Range", "bytes 0-0/9999")
                .into()
        })
    });
    assert!(store.get(&key, Some(0..1)).await.is_err());

    mock.hook(|request, state| {
        is_get(request).then(|| {
            let mut reply = state.answer(request);
            for (name, value) in &mut reply.headers {
                if name == "Content-Range" {
                    *value = value.replace("/100", "/+100");
                }
            }
            reply.into()
        })
    });
    assert!(store.get(&key, Some(0..1)).await.is_err());
    mock.hook(|_, _| None);
    assert_eq!(
        store.get(&key, Some(0..1)).await?,
        blob.get(..1).unwrap_or_default()
    );
    Ok(())
}

/// An `ETag` of quotes alone, or of blanks, acknowledges nothing.
#[tokio::test]
async fn an_empty_etag_acknowledges_nothing() -> Result<()> {
    let (mock, store) = store().await?;
    let blob = bytes(100);
    let key = pack_key(&blob);
    for tag in ["\"\"", "W/\"\"", "\" \"", " ", "\"", "\"abc", "a\"b"] {
        mock.hook(move |request, _| {
            (request.method == "PUT").then(|| Reply::new(200).header("ETag", tag).into())
        });
        assert!(
            store
                .create_spooled(&key, &Spooled::of(blob.clone()))
                .await
                .is_err(),
            "{tag}"
        );
        assert!(
            store
                .create_bytes(&ObjectKey::Format1Marker, b"m")
                .await
                .is_err(),
            "{tag}"
        );
    }
    assert!(mock.state().objects.is_empty());

    // Nor does it describe an object to a look.
    mock.hook(|_, _| None);
    store
        .create_spooled(&key, &Spooled::of(blob.clone()))
        .await?;
    mock.hook(|request, state| {
        (request.method == "HEAD").then(|| {
            let mut reply = state.answer(request);
            for (name, value) in &mut reply.headers {
                if name == "ETag" {
                    *value = "\"".to_string();
                }
            }
            reply.into()
        })
    });
    assert!(store.head(&key).await.is_err());

    // Nor completes an upload.
    let (mock, store) = store_with_proof(Policy {
        part: 1000,
        ..quick()
    })
    .await?;
    let blob = bytes(2500);
    let key = pack_key(&blob);
    let name = store.name(&key);
    mock.hook(move |request, _| {
        is_completion(request).then(|| {
            Reply::new(200)
                .body(format!(
                    "<CompleteMultipartUploadResult><Bucket>bucket</Bucket><Key>{name}</Key>\
                     <ETag>\"</ETag></CompleteMultipartUploadResult>"
                ))
                .into()
        })
    });
    assert!(
        store
            .create_spooled(&key, &Spooled::of(blob))
            .await
            .is_err()
    );
    assert!(mock.state().objects.is_empty());
    Ok(())
}

/// An answer with two different `ETag`s, in two fields or joined in one,
/// contradicts itself and acknowledges nothing: not a PUT, not a part.
#[tokio::test]
async fn two_etags_acknowledge_nothing() -> Result<()> {
    let (mock, store) = store_with_proof(Policy {
        part: 1000,
        ..quick()
    })
    .await?;
    let small = bytes(100);
    let large = bytes(2500);
    for joined in [false, true] {
        let tagged = move |reply: Reply| {
            if joined {
                reply.header("ETag", "\"aaaa\", \"bbbb\"")
            } else {
                reply.header("ETag", "\"aaaa\"").header("ETag", "\"bbbb\"")
            }
        };
        mock.hook(move |request, _| {
            (request.method == "PUT").then(|| tagged(Reply::new(200)).into())
        });
        assert!(
            store
                .create_spooled(&pack_key(&small), &Spooled::of(small.clone()))
                .await
                .is_err(),
            "{joined}"
        );
        assert!(
            store
                .create_bytes(&ObjectKey::Format1Marker, b"m")
                .await
                .is_err(),
            "{joined}"
        );
        // A part, answered so, does not go into a completion.
        mock.hook(move |request, state| {
            (request.method == "PUT" && request.query.contains_key("partNumber")).then(|| {
                let _ = state.answer(request);
                tagged(Reply::new(200)).into()
            })
        });
        assert!(
            store
                .create_spooled(&pack_key(&large), &Spooled::of(large.clone()))
                .await
                .is_err(),
            "{joined}"
        );
        assert!(mock.state().objects.is_empty(), "{joined}");
        let completions = mock
            .state()
            .log
            .iter()
            .filter(|entry| entry.starts_with("POST ") && entry.ends_with("?uploadId"))
            .count();
        assert_eq!(completions, 0, "{joined}");
    }
    Ok(())
}

/// A refusal is one whatever code it carries: it is not taken for an object
/// at the name, nor for one that is not there, and nothing more is asked.
#[tokio::test]
async fn a_refusal_is_one_whatever_its_code() -> Result<()> {
    let (mock, store) = store().await?;
    let blob = bytes(100);
    let key = pack_key(&blob);
    let digest = crate::utils::hash::BlobDigest::of(&blob);
    mock.hook(|request, _| {
        (request.method == "PUT").then(|| Reply::error(403, "PreconditionFailed").into())
    });
    let before = mock.state().log.len();
    let err = store
        .create_spooled(&key, &Spooled::of(blob.clone()))
        .await
        .unwrap_err();
    assert_eq!(kind(&err), Some(Kind::AccessDenied));
    let log = mock.state().log.split_off(before);
    assert_eq!(log.len(), 1, "{log:?}");

    mock.hook(|_, _| None);
    mock.state().objects.clear();
    mock.hook(|request, _| is_get(request).then(|| Reply::error(403, "NoSuchKey").into()));
    let before = mock.state().log.len();
    assert!(matches!(
        check_object(&store, &key, digest).await?,
        BlobCopy::Unread(_)
    ));
    let log = mock.state().log.split_off(before);
    assert_eq!(log.len(), 1, "{log:?}");
    Ok(())
}

/// A sink that fails by panicking is the sink's failure: the copy is not
/// looked at to say what it is.
#[tokio::test]
async fn a_sink_that_panics_says_nothing_of_the_copy() -> Result<()> {
    #[derive(Debug)]
    struct Panics;
    impl Write for Panics {
        #[allow(clippy::panic)]
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            panic!("a sink that fails")
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let (mock, store) = store().await?;
    let blob = bytes(100);
    let key = pack_key(&blob);
    store
        .create_spooled(&key, &Spooled::of(blob.clone()))
        .await?;
    let before = mock.state().log.len();
    let err = store.get_whole_into(&key, 100, Panics).await.unwrap_err();
    assert!(
        err.downcast_ref::<crate::storage::SinkFailed>().is_some(),
        "{err:#}"
    );
    let log = mock.state().log.split_off(before);
    assert_eq!(count(&log, "HEAD"), 0, "{log:?}");
    Ok(())
}

/// An error in a `200` to a completion is what its code says: a refusal
/// that finds the blob there is the blob, an upload that is gone is
/// compared, a conflict starts a fresh upload, and a refusal of the keys
/// fails at once, aborting the upload.
#[tokio::test]
async fn an_error_in_a_completion_is_what_its_code_says() -> Result<()> {
    let (mock, store) = store_with_proof(Policy {
        part: 1000,
        ..quick()
    })
    .await?;
    let blob = bytes(2500);
    let key = pack_key(&blob);
    let name = store.name(&key);

    for code in ["PreconditionFailed", "NoSuchUpload"] {
        mock.state().objects.insert(name.clone(), blob.clone());
        mock.hook(move |request, _| is_completion(request).then(|| Reply::error(200, code).into()));
        let before = mock.state().log.len();
        store
            .create_spooled(&key, &Spooled::of(blob.clone()))
            .await?;
        let log = mock.state().log.split_off(before);
        assert_eq!(count(&log, "POST"), 2, "{code}: {log:?}");
        mock.state().uploads.clear();
    }

    mock.state().objects.clear();
    let mut once = true;
    mock.hook(move |request, _| {
        (is_completion(request) && std::mem::take(&mut once))
            .then(|| Reply::error(200, "ConditionalRequestConflict").into())
    });
    let before = mock.state().log.len();
    store
        .create_spooled(&key, &Spooled::of(blob.clone()))
        .await?;
    let log = mock.state().log.split_off(before);
    assert_eq!(count(&log, &format!("POST {name}?uploads")), 2, "{log:?}");
    assert_eq!(mock.state().objects.get(&name), Some(&blob));

    mock.state().objects.clear();
    mock.hook(|request, _| {
        is_completion(request).then(|| Reply::error(200, "AccessDenied").into())
    });
    let before = mock.state().log.len();
    let err = store
        .create_spooled(&key, &Spooled::of(blob))
        .await
        .unwrap_err();
    assert_eq!(kind(&err), Some(Kind::AccessDenied));
    let log = mock.state().log.split_off(before);
    assert_eq!(count(&log, &format!("POST {name}?uploadId")), 1, "{log:?}");
    assert!(mock.state().uploads.is_empty());
    Ok(())
}

/// A redirect is never followed or tried again, whatever its code.
#[tokio::test]
async fn a_redirect_is_not_tried_again() -> Result<()> {
    let (mock, store) = store().await?;
    mock.hook(|_, _| Some(Reply::error(307, "SlowDown").into()));
    let before = mock.state().log.len();
    let err = store
        .create_bytes(&ObjectKey::Format1Marker, b"m")
        .await
        .unwrap_err();
    assert_eq!(kind(&err), Some(Kind::Redirect(307)));
    assert_eq!(mock.state().log.len(), before + 1);
    Ok(())
}

/// An upload that starts for another object is not used, nor aborted.
#[tokio::test]
async fn an_upload_started_for_another_object_is_not_used() -> Result<()> {
    let (mock, store) = store_with_proof(Policy {
        part: 1000,
        ..quick()
    })
    .await?;
    let blob = bytes(2500);
    let key = pack_key(&blob);
    mock.hook(|request, _| {
        (request.method == "POST" && request.query.contains_key("uploads")).then(|| {
            Reply::new(200)
                .body(
                    "<InitiateMultipartUploadResult><Bucket>bucket</Bucket><Key>other</Key>\
                     <UploadId>u</UploadId></InitiateMultipartUploadResult>",
                )
                .into()
        })
    });
    let before = mock.state().log.len();
    assert!(
        store
            .create_spooled(&key, &Spooled::of(blob))
            .await
            .is_err()
    );
    let log = mock.state().log.split_off(before);
    assert_eq!(count(&log, "PUT"), 0, "{log:?}");
    assert_eq!(count(&log, "DELETE"), 0, "{log:?}");
    Ok(())
}

/// When a part fails, no other one is started, and the ones under way end
/// before the upload is aborted.
#[tokio::test]
async fn a_part_that_fails_lets_the_others_end_before_the_abort() -> Result<()> {
    let (mock, store) = store_with_proof(Policy {
        part: 1000,
        ..quick()
    })
    .await?;
    let blob = bytes(12_000);
    let key = pack_key(&blob);
    // The other parts are answered late; the abort finds none under way.
    let at_abort = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&at_abort);
    mock.hook(move |request, state| {
        let part = request.query.get("partNumber").map(String::as_str);
        match (request.method.as_str(), part) {
            ("PUT", Some("2")) => Some(Reply::error(400, "InvalidRequest").into()),
            ("PUT", Some(_)) => Some(Answer::Late(
                state.answer(request),
                Duration::from_millis(200),
            )),
            ("DELETE", _) => {
                seen.lock().ok()?.push(state.late);
                None
            }
            _ => None,
        }
    });
    assert!(
        store
            .create_spooled(&key, &Spooled::of(blob))
            .await
            .is_err()
    );
    let log = mock.state().log.clone();
    let abort = log
        .iter()
        .position(|entry| entry.starts_with("DELETE"))
        .unwrap_or_default();
    assert!(abort > 0, "{log:?}");
    assert_eq!(
        count(log.get(abort..).unwrap_or_default(), "PUT"),
        0,
        "{log:?}"
    );
    assert!(count(&log, "PUT") < 12, "{log:?}");
    assert_eq!(*at_abort.lock().unwrap(), [0]);
    assert!(mock.state().uploads.is_empty());
    Ok(())
}

/// A create that finds an object at its name, and then nothing there, is
/// sent once more, and no more.
#[tokio::test]
async fn a_create_that_finds_nothing_after_a_refusal_is_sent_once_more() -> Result<()> {
    let (mock, store) = store().await?;
    let blob = bytes(100);
    let key = pack_key(&blob);
    mock.hook(|request, _| {
        (request.method == "PUT").then(|| Reply::error(412, "PreconditionFailed").into())
    });
    let err = store
        .create_spooled(&key, &Spooled::of(blob))
        .await
        .unwrap_err();
    assert_eq!(kind(&err), Some(Kind::Precondition));
    assert_eq!(count(&mock.state().log, "PUT"), 2);
    Ok(())
}

/// The sweep goes through every page of the uploads, and acts on a page
/// only once it answers its request.
#[tokio::test]
async fn the_sweep_goes_through_pages_it_has_checked() -> Result<()> {
    let (mock, store) = store_with(Policy { page: 2, ..quick() }).await?;
    {
        let mut state = mock.state();
        for number in 1..=5_u64 {
            let key = test_head(number)?;
            state.uploads.insert(
                format!("u{number}"),
                Upload {
                    key: store.name(&key),
                    ..Default::default()
                },
            );
        }
    }
    let before = mock.state().log.len();
    assert_eq!(store.sweep_exclusive(Duration::ZERO).await?, 5);
    let log = mock.state().log.split_off(before);
    // Three pages of uploads, and the probes.
    assert_eq!(count(&log, "GET ?"), 4, "{log:?}");

    // A page that answers another prefix, another page size, or goes on
    // from past its last upload: nothing on it is aborted.
    for (from, to) in [
        ("<Prefix>backups/", "<Prefix>elsewhere/"),
        ("<MaxUploads>2<", "<MaxUploads>1<"),
        ("<NextKeyMarker>", "<NextKeyMarker>~"),
    ] {
        {
            let mut state = mock.state();
            state.uploads.clear();
            for number in 7..=9_u64 {
                let key = test_head(number)?;
                state.uploads.insert(
                    format!("u{number}"),
                    Upload {
                        key: store.name(&key),
                        ..Default::default()
                    },
                );
            }
        }
        mock.hook(move |request, state| {
            (request.query.contains_key("uploads") && request.method == "GET").then(|| {
                let mut reply = state.answer(request);
                reply.body = String::from_utf8_lossy(&reply.body)
                    .replace(from, to)
                    .into_bytes();
                reply.into()
            })
        });
        assert!(store.sweep_exclusive(Duration::ZERO).await.is_err(), "{to}");
        assert_eq!(mock.state().uploads.len(), 3, "{to}");
    }
    Ok(())
}

/// Another length counts only when the body bears it out, read no further
/// than the blob would be (a shorter object to its end, a longer one past the
/// blob, however long it says it is), and a listing agrees on its length
/// and strong tag.
#[tokio::test]
async fn another_length_is_borne_out_by_the_body_and_a_listing() -> Result<()> {
    let (mock, store) = store().await?;
    let blob = bytes(3000);
    let key = pack_key(&blob);
    let name = store.name(&key);
    let digest = crate::utils::hash::BlobDigest::of(&blob);
    store
        .create_spooled(&key, &Spooled::of(blob.clone()))
        .await?;
    let described = |length: &str, body: usize| {
        Reply::new(200)
            .header("ETag", "\"t\"")
            .header("Last-Modified", "Tue, 01 Dec 2026 00:00:00 GMT")
            .header("Content-Length", length)
            .body(bytes(body))
    };
    // (answer, bytes delivered, the length the bucket has, whether it is
    // another object)
    let cases = [
        (described("3005", 3005), 0, 3005, false),
        (described("3005", 3005), 2999, 3005, false),
        (described("3005", 3005), 3000, 3005, false),
        (described("3005", 3005), 3001, 3005, true),
        (described("1000000000000", 3001), 3001, 3000, false),
        (described("2000", 2000), 1000, 2000, false),
        (described("2000", 2000), 2000, 2000, true),
        (
            Reply::new(200).header("ETag", "W/\"t\"").body(bytes(2000)),
            2000,
            2000,
            false,
        ),
        (described("0", 0), 0, 0, true),
        // A page in front of the bucket: whole, described, and not what the
        // bucket has.
        (described("55", 55), 55, 3000, false),
        (described("3005", 3005), 3001, 3000, false),
    ];
    for (answer, delivered, held, other) in cases {
        mock.state().objects.insert(name.clone(), bytes(held));
        let sent = answer.clone();
        mock.hook(move |request, state| {
            if is_get(request) {
                return Some(Answer::Cut(sent.clone(), delivered));
            }
            request.query.contains_key("list-type").then(|| {
                let mut reply = state.answer(request);
                reply.body =
                    with_etags(&String::from_utf8_lossy(&reply.body), "\"t\"").into_bytes();
                reply.into()
            })
        });
        let copy = check_object(&store, &key, digest).await?;
        let err = store
            .create_spooled(&key, &Spooled::of(blob.clone()))
            .await
            .unwrap_err();
        let conflict = err.downcast_ref::<AlreadyThere>().is_some();
        if other {
            assert!(matches!(copy, BlobCopy::Damaged), "{delivered}/{held}");
            assert!(conflict, "{delivered}/{held}: {err:#}");
        } else {
            assert!(matches!(copy, BlobCopy::Unread(_)), "{delivered}/{held}");
            assert!(!conflict, "{delivered}/{held}: {err:#}");
        }
    }
    mock.hook(|_, _| None);
    Ok(())
}

/// Other bytes of the blob's own length count as another object only when
/// the listing has the object the read had (its length and `ETag`): a page
/// of that length in front of the bucket says nothing, a head of its fixed
/// length included, while what the bucket really holds is damage and, for a
/// create, a conflict.
#[tokio::test]
async fn other_bytes_of_the_same_length_are_borne_out_by_a_listing() -> Result<()> {
    let (mock, store) = store().await?;
    let blob = bytes(3000);
    let key = pack_key(&blob);
    let digest = crate::utils::hash::BlobDigest::of(&blob);
    store
        .create_spooled(&key, &Spooled::of(blob.clone()))
        .await?;
    let page = |len: usize| {
        Reply::new(200)
            .header("ETag", "\"page\"")
            .header("Last-Modified", "Tue, 01 Dec 2026 00:00:00 GMT")
            .header("Content-Length", len.to_string())
            .body(vec![b'<'; len])
    };
    mock.hook(move |request, _| is_get(request).then(|| page(3000).into()));
    assert!(matches!(
        check_object(&store, &key, digest).await?,
        BlobCopy::Unread(_)
    ));
    let err = store
        .create_spooled(&key, &Spooled::of(blob.clone()))
        .await
        .unwrap_err();
    assert!(err.downcast_ref::<AlreadyThere>().is_none(), "{err:#}");

    // Nor when the listing names it with a tag that is not one, however
    // close to the answer's.
    for listed in ["\"\"page\"\"", "W/W/\"page\"", "\"page"] {
        mock.hook(move |request, state| {
            if is_get(request) {
                return Some(page(3000).into());
            }
            let listing = request.method == "GET"
                && request.key.is_empty()
                && !request.query.contains_key("uploads");
            listing.then(|| {
                let reply = state.answer(request);
                let body = with_etags(&String::from_utf8_lossy(&reply.body), listed);
                Reply {
                    body: body.into_bytes(),
                    ..reply
                }
                .into()
            })
        });
        assert!(
            matches!(
                check_object(&store, &key, digest).await?,
                BlobCopy::Unread(_)
            ),
            "{listed}"
        );
    }

    // A head, whose length is fixed: the same.
    let head = test_head(7)?;
    let bytes_of_head = vec![7_u8; 113];
    mock.hook(|_, _| None);
    store
        .create_spooled(&head, &Spooled::of(bytes_of_head.clone()))
        .await?;
    mock.hook(move |request, _| is_get(request).then(|| page(113).into()));
    let head_digest = crate::utils::hash::BlobDigest::of(&bytes_of_head);
    assert!(matches!(
        crate::storage::check_object(&store, &head, head_digest).await?,
        BlobCopy::Unread(_)
    ));

    // What the bucket holds, with its own ETag in the read and the listing.
    mock.hook(|_, _| None);
    let mut other = blob.clone();
    if let Some(last) = other.last_mut() {
        *last ^= 1;
    }
    mock.state().objects.insert(store.name(&key), other);
    assert!(matches!(
        check_object(&store, &key, digest).await?,
        BlobCopy::Damaged
    ));
    let err = store
        .create_spooled(&key, &Spooled::of(blob.clone()))
        .await
        .unwrap_err();
    assert!(err.downcast_ref::<AlreadyThere>().is_some(), "{err:#}");
    Ok(())
}

/// `body`, a listing, with the `ETag` of each entry made `tag`.
fn with_etags(body: &str, tag: &str) -> String {
    let tag = tag.replace('"', "&quot;");
    let mut out = String::new();
    let mut rest = body;
    while let Some(start) = rest.find("<ETag>") {
        out.push_str(rest.get(..start + "<ETag>".len()).unwrap_or_default());
        rest = rest.get(start + "<ETag>".len()..).unwrap_or_default();
        let end = rest.find("</ETag>").unwrap_or(rest.len());
        out.push_str(&tag);
        rest = rest.get(end..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

#[tokio::test]
async fn a_weak_get_tag_leaves_mismatching_bytes_undecided() -> Result<()> {
    let (mock, store) = store().await?;
    let bytes = b"original".to_vec();
    let key = pack_key(&bytes);
    let blob = Spooled::of(bytes.clone());
    mock.state().objects.insert(store.name(&key), bytes);
    for stale in [false, true] {
        mock.hook(move |req, state| {
            if is_get(req) {
                let mut reply = state.answer(req);
                reply
                    .headers
                    .retain(|(name, _)| !name.eq_ignore_ascii_case("etag"));
                if stale {
                    reply.body = b"modified".to_vec();
                }
                return Some(reply.header("ETag", "W/\"x\"").into());
            }
            req.query.contains_key("list-type").then(|| {
                let mut reply = state.answer(req);
                reply.body =
                    with_etags(&String::from_utf8_lossy(&reply.body), "\"x\"").into_bytes();
                reply.into()
            })
        });
        let result = store.create_spooled(&key, &blob).await;
        if stale {
            assert!(result.is_err_and(|err| err.is::<Undecided>()));
        } else {
            result?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn evidence_of_damage_needs_matching_strong_get_and_list_tags() -> Result<()> {
    let (mock, store) = store().await?;
    let key = pack_key(b"original");
    let ObjectKey::Pack(hash, len) = key else {
        anyhow::bail!("expected a pack");
    };
    mock.state()
        .objects
        .insert(store.name(&key), b"original".to_vec());
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path());
    for (get, listed, confirmed) in [
        (Some("W/\"x\""), "\"x\"", false),
        (Some("\"x\""), "W/\"x\"", false),
        (Some("W/\"x\""), "W/\"x\"", false),
        (None, "\"x\"", false),
        (Some("\"x\""), "", false),
        (Some("\"x\""), "\"y\"", false),
        (Some("\"x\""), "\"x\"", true),
        (Some("x"), "\"x\"", true),
    ] {
        mock.hook(move |req, state| {
            if is_get(req) {
                let mut reply = state.answer(req);
                reply
                    .headers
                    .retain(|(name, _)| !name.eq_ignore_ascii_case("etag"));
                reply.body = b"modified".to_vec();
                if let Some(tag) = get {
                    reply = reply.header("ETag", tag);
                }
                return Some(reply.into());
            }
            req.query.contains_key("list-type").then(|| {
                let mut reply = state.answer(req);
                reply.body = with_etags(&String::from_utf8_lossy(&reply.body), listed).into_bytes();
                reply.into()
            })
        });
        let evidence = read_pack_evidence(&store, hash, len, &scratch).await?;
        if confirmed {
            assert!(
                matches!(evidence, PackEvidence::Damaged(_)),
                "{get:?}/{listed}"
            );
        } else {
            assert!(
                matches!(evidence, PackEvidence::Unread(err) if err.is::<Undecided>()),
                "{get:?}/{listed}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn an_overlong_s3_object_spools_only_its_recorded_length() -> Result<()> {
    let (mock, store) = store().await?;
    let prefix = b"recorded pack";
    let key = pack_key(prefix);
    let ObjectKey::Pack(hash, len) = key else {
        anyhow::bail!("expected a pack");
    };
    let mut longer = prefix.to_vec();
    longer.resize(8 << 20, 7);
    mock.state().objects.insert(store.name(&key), longer);
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path()).keeping_in_memory(0);

    let PackEvidence::Damaged(spool) = read_pack_evidence(&store, hash, len, &scratch).await?
    else {
        anyhow::bail!("the listing should confirm the longer object");
    };
    assert_eq!(spool.digest(), crate::utils::hash::BlobDigest::of(prefix));
    Ok(())
}

/// The small whole read (`get` of the marker) takes an answer only when it
/// describes the object, as the streaming one does; an `ETag` given twice
/// with the same value is one.
#[tokio::test]
async fn a_small_whole_read_needs_a_description() -> Result<()> {
    let (mock, store) = store().await?;
    store
        .create_bytes(&ObjectKey::Format1Marker, b"mark")
        .await?;
    mock.hook(|request, _| {
        is_get(request).then(|| {
            Reply::new(200)
                .header("Content-Length", "4")
                .body(b"page".to_vec())
                .into()
        })
    });
    assert!(store.get(&ObjectKey::Format1Marker, None).await.is_err());
    mock.hook(|request, state| {
        is_get(request).then(|| {
            let reply = state.answer(request);
            let tag = reply
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("etag"))
                .map_or_else(String::new, |(_, value)| value.clone());
            reply.header("ETag", tag).into()
        })
    });
    assert_eq!(store.get(&ObjectKey::Format1Marker, None).await?, b"mark");
    Ok(())
}

/// A page of the blob's length needs a strong tag before a listing can
/// confirm its bytes are at the pack's name.
#[tokio::test]
async fn a_whole_read_without_a_description_says_nothing() -> Result<()> {
    let (mock, store) = store().await?;
    let blob = bytes(3000);
    let key = pack_key(&blob);
    let digest = crate::utils::hash::BlobDigest::of(&blob);
    store
        .create_spooled(&key, &Spooled::of(blob.clone()))
        .await?;
    mock.hook(|request, _| {
        is_get(request).then(|| {
            Reply::new(200)
                .header("Content-Type", "text/html")
                .header("Content-Length", "3000")
                .body(vec![b'x'; 3000])
                .into()
        })
    });
    let copy = check_object(&store, &key, digest).await?;
    assert!(matches!(copy, BlobCopy::Unread(_)));
    mock.hook(|_, _| None);
    assert!(matches!(
        check_object(&store, &key, digest).await?,
        BlobCopy::Blob(())
    ));
    Ok(())
}

/// A body cut on its way while another length is checked is a read error,
/// tried again within the budget: the next answer, the blob, counts.
#[tokio::test]
async fn a_cut_while_checking_another_length_is_tried_again() -> Result<()> {
    let (mock, store) = store().await?;
    let blob = bytes(3000);
    let key = pack_key(&blob);
    let digest = crate::utils::hash::BlobDigest::of(&blob);
    store
        .create_spooled(&key, &Spooled::of(blob.clone()))
        .await?;
    let cut = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let once = cut.clone();
    mock.hook(move |request, _| {
        (is_get(request) && !once.swap(true, std::sync::atomic::Ordering::SeqCst)).then(|| {
            Answer::Cut(
                Reply::new(200)
                    .header("ETag", "\"t\"")
                    .header("Last-Modified", "Tue, 01 Dec 2026 00:00:00 GMT")
                    .header("Content-Length", "3005")
                    .body(bytes(3005)),
                0,
            )
        })
    });
    let before = count(&mock.state().log, "GET");
    assert!(matches!(
        check_object(&store, &key, digest).await?,
        BlobCopy::Blob(..)
    ));
    assert_eq!(count(&mock.state().log, "GET") - before, 2);
    mock.hook(|_, _| None);
    Ok(())
}

/// A look at the whole object answered with a range, or with an encoded
/// body, gives the length of something else: it says nothing of the copy.
#[tokio::test]
async fn a_look_takes_no_range_and_no_encoding() -> Result<()> {
    let (mock, store) = store().await?;
    let blob = bytes(3);
    let key = pack_key(&blob);
    store
        .create_spooled(&key, &Spooled::of(blob.clone()))
        .await?;
    for (name, value) in [
        ("Content-Range", "bytes 0-1/3"),
        ("Content-Encoding", "gzip"),
    ] {
        mock.hook(move |request, state| {
            (request.method == "HEAD").then(|| {
                let mut reply = state.answer(request);
                for (header, length) in &mut reply.headers {
                    if header.eq_ignore_ascii_case("content-length") {
                        *length = "2".to_string();
                    }
                }
                reply.header(name, value).into()
            })
        });
        assert!(store.head(&key).await.is_err(), "{name}");
    }
    mock.hook(|_, _| None);
    assert_eq!(store.head(&key).await?.map(|meta| meta.size), Some(3));
    Ok(())
}

/// A read of a small object whole (the marker) takes no answer with a
/// range: it holds a part of the object at most.
#[tokio::test]
async fn a_whole_get_takes_no_range() -> Result<()> {
    let (mock, store) = store().await?;
    mock.hook(|request, _| {
        is_get(request).then(|| {
            Reply::new(200)
                .header("ETag", "\"t\"")
                .header("Last-Modified", "Tue, 01 Dec 2026 00:00:00 GMT")
                .header("Content-Range", "bytes 0-1/3")
                .body(b"ab".to_vec())
                .into()
        })
    });
    let answer = store.get(&ObjectKey::Format1Marker, None).await;
    assert!(answer.is_err(), "{answer:?}");
    Ok(())
}

/// An upload that a listing gives twice, on a page or across pages, or
/// without an id, stops the sweep: it would be counted twice and leave
/// another in place.
#[tokio::test]
async fn the_sweep_takes_each_upload_once() -> Result<()> {
    type Rewrite = fn(&str) -> String;
    let (mock, store) = store_with(Policy { page: 2, ..quick() }).await?;
    let repeat_on_the_page: Rewrite = |body| match (body.find("<Upload>"), body.find("</Upload>")) {
        (Some(start), Some(end)) => {
            let upload = body.get(start..end + "</Upload>".len()).unwrap_or_default();
            body.replacen(upload, &format!("{upload}{upload}"), 1)
        }
        _ => body.to_string(),
    };
    let without_id: Rewrite = |body| {
        body.replacen("<UploadId>u", "<UploadId> </UploadId><X>u", 1)
            .replacen("</UploadId><Initiated>", "</X><Initiated>", 1)
    };
    for rewrite in [repeat_on_the_page, without_id] {
        {
            let mut state = mock.state();
            state.uploads.clear();
            let key = test_head(9)?;
            state.uploads.insert(
                "u9".to_string(),
                Upload {
                    key: store.name(&key),
                    ..Default::default()
                },
            );
        }
        mock.hook(move |request, state| {
            (request.query.contains_key("uploads") && request.method == "GET").then(|| {
                let mut reply = state.answer(request);
                reply.body = rewrite(&String::from_utf8_lossy(&reply.body)).into_bytes();
                reply.into()
            })
        });
        assert!(store.sweep_exclusive(Duration::ZERO).await.is_err());
        assert_eq!(mock.state().uploads.len(), 1);
    }

    // The same upload on a later page as on an earlier one.
    {
        let mut state = mock.state();
        state.uploads.clear();
        for number in 7..=9_u64 {
            let key = test_head(number)?;
            state.uploads.insert(
                format!("u{number}"),
                Upload {
                    key: store.name(&key),
                    ..Default::default()
                },
            );
        }
    }
    let first = mock
        .state()
        .uploads
        .keys()
        .next()
        .cloned()
        .unwrap_or_default();
    let first_key = mock
        .state()
        .uploads
        .get(&first)
        .map_or_else(String::new, |upload| upload.key.clone());
    mock.hook(move |request, state| {
        (request.query.contains_key("uploads")
            && request.method == "GET"
            && request.query.contains_key("key-marker"))
        .then(|| {
            let reply = state.answer(request);
            let body = String::from_utf8_lossy(&reply.body).replace(
                "</IsTruncated>",
                &format!(
                    "</IsTruncated><Upload><Key>{first_key}</Key><UploadId>{first}</UploadId>\
                     <Initiated>2026-12-01T00:00:00.000Z</Initiated></Upload>"
                ),
            );
            reply.body(body).into()
        })
    });
    assert!(store.sweep_exclusive(Duration::ZERO).await.is_err());
    Ok(())
}

/// A 409 is tried again only for a conditional write that conflicted,
/// whatever other code it carries.
#[tokio::test]
async fn a_conflict_of_another_kind_is_not_tried_again() -> Result<()> {
    let (mock, store) = store().await?;
    let blob = bytes(100);
    let key = pack_key(&blob);
    mock.hook(|request, _| (request.method == "PUT").then(|| Reply::error(409, "SlowDown").into()));
    let err = store
        .create_spooled(&key, &Spooled::of(blob))
        .await
        .unwrap_err();
    assert_eq!(kind(&err), Some(Kind::Status(409, Some("SlowDown"))));
    assert_eq!(count(&mock.state().log, "PUT"), 1);
    Ok(())
}

/// A sink that takes its first write only when it is let.
struct Held {
    entered: Option<mpsc::Sender<()>>,
    let_go: mpsc::Receiver<()>,
}

impl Write for Held {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(entered) = self.entered.take() {
            let _ = entered.send(());
            let _ = self.let_go.recv();
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A read that is dropped while its sink writes keeps what the store keeps
/// alive (a share of the lock) until the sink is done.
#[tokio::test]
async fn a_dropped_read_keeps_its_guard_while_its_sink_writes() -> Result<()> {
    let (_mock, store) = store().await?;
    let blob = bytes(100);
    let key = pack_key(&blob);
    store
        .create_spooled(&key, &Spooled::of(blob.clone()))
        .await?;
    let guard: Arc<dyn Any + Send + Sync> = Arc::new(());
    let kept = Arc::downgrade(&guard);
    let held = store.clone().holding(guard);
    let (entered, writing) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let sink = Held {
        entered: Some(entered),
        let_go: released,
    };
    let read = tokio::spawn(async move { held.get_whole_into(&key, 100, sink).await.map(drop) });
    tokio::task::spawn_blocking(move || writing.recv()).await??;
    read.abort();
    assert!(read.await.is_err());
    assert!(kept.upgrade().is_some());
    release.send(())?;
    for _ in 0..200 {
        if kept.upgrade().is_none() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    anyhow::bail!("the guard outlived the sink")
}
