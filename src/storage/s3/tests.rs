//! The S3 store against a bucket on loopback (`mock`): the shared contract,
//! then what is S3's own: absence that a listing confirms, the status that
//! counts, pages that answer their request, reads that go on, uploads in
//! parts and their completion, the sweep of stopped uploads, and errors that
//! show nothing of an answer.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::{
    Policy, S3Store,
    error::{Kind, S3Error},
    mock::{Answer, Mock, Reply},
    open,
    target::S3Target,
};
use crate::{
    storage::{
        AlreadyThere, BlobStore, Namespace, NotItsEncoding, ObjectKey, OtherDigest, OtherLength,
        PackHash, contract, spool::Scratch, spool::Spooled,
    },
    utils::hash::BlobDigest,
};
use anyhow::Result;
use s3m_core::s3::{Credentials, Region};
use secrecy::SecretString;
use std::{io::Write, time::Duration};

pub(super) async fn store_with(policy: Policy) -> Result<(Mock, S3Store)> {
    let mock = Mock::start().await;
    let store = store_at(mock.endpoint(), policy)?;
    Ok((mock, store))
}

pub(super) async fn store_with_proof(policy: Policy) -> Result<(Mock, S3Store)> {
    let (mock, store) = store_with(policy).await?;
    store.prove_create_only().await?;
    mock.state().log.clear();
    Ok((mock, store))
}

fn store_at(endpoint: String, policy: Policy) -> Result<S3Store> {
    let target = S3Target::parse("s3://mock/bucket/backups")?;
    let credentials = Credentials::new("AKIA", &SecretString::new("secret".into()));
    let s3 = open::with(&target, &credentials, &Region::custom("r", endpoint))?;
    let namespace = Namespace::of(&x25519_dalek::PublicKey::from([7_u8; 32]));
    Ok(S3Store::new(s3, &target, &namespace, policy))
}

pub(super) fn quick() -> Policy {
    Policy {
        pause: Duration::ZERO,
        ..Policy::default()
    }
}

pub(super) async fn store() -> Result<(Mock, S3Store)> {
    store_with(quick()).await
}

pub(super) fn bytes(len: usize) -> Vec<u8> {
    (0..=250_u8).cycle().take(len).collect()
}

pub(super) fn pack_key(bytes: &[u8]) -> ObjectKey {
    let digest = BlobDigest::of(bytes);
    ObjectKey::Pack(PackHash::from_bytes(digest.hash), digest.len)
}

/// The kind of a store's error, also inside an [`Undecided`] read (its
/// source).
pub(super) fn kind(err: &anyhow::Error) -> Option<Kind> {
    err.chain()
        .find_map(|cause| cause.downcast_ref::<S3Error>())
        .map(|err| err.kind)
}

#[tokio::test]
async fn clock_refusals_give_advice_without_changing_the_kind() -> Result<()> {
    use std::{sync::Arc, time::UNIX_EPOCH};
    let (mock, store) = store().await?;
    // 2027-01-01 at midnight UTC.
    let store = store.with_clock(Arc::new(|| UNIX_EPOCH + Duration::from_hours(499_656)));
    for (date, advice) in [
        (
            Some("Thu, 31 Dec 2026 23:44:59 GMT"),
            Some("15 minutes ahead"),
        ),
        (Some("Thu, 31 Dec 2026 23:45:00 GMT"), None),
        (Some("Fri, 01 Jan 2027 00:15:00 GMT"), None),
        (
            Some("Fri, 01 Jan 2027 00:15:01 GMT"),
            Some("15 minutes behind"),
        ),
        (Some("not a date"), None),
        (None, None),
    ] {
        for method in ["HEAD", "GET"] {
            mock.hook(move |request, _| {
                (request.method == method).then(|| {
                    let reply = if method == "HEAD" {
                        Reply::new(403)
                    } else {
                        Reply::error(403, "RequestTimeTooSkewed")
                    };
                    date.map_or_else(|| reply.clone(), |date| reply.clone().header("Date", date))
                        .into()
                })
            });
            let result = if method == "HEAD" {
                store.head(&ObjectKey::Marker).await.map(|_| ())
            } else {
                store.get(&ObjectKey::Marker, None).await.map(|_| ())
            };
            let err = result
                .err()
                .ok_or_else(|| anyhow::anyhow!("expected 403"))?;
            assert_eq!(kind(&err), Some(Kind::AccessDenied));
            let shown = format!("{err:#}");
            if let Some(advice) = advice.filter(|_| method == "HEAD") {
                assert!(shown.contains(advice), "{date:?}: {shown}");
            }
            let skew = method == "GET" || advice.is_some();
            assert_eq!(
                shown.contains("set this machine's clock"),
                skew,
                "{date:?}: {shown}"
            );
            assert_eq!(
                shown.contains("check the credentials"),
                !skew,
                "{date:?}: {shown}"
            );
        }
    }
    mock.hook(|_, _| Some(Reply::error(403, "AccessDenied").into()));
    let err = store
        .get(&ObjectKey::Marker, None)
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("expected 403"))?;
    assert!(format!("{err:#}").contains("check the credentials"));
    Ok(())
}

#[tokio::test]
async fn a_disconnect_after_the_request_is_a_transport_error() -> Result<()> {
    let (mock, store) = store_with(Policy {
        tries: 1,
        ..quick()
    })
    .await?;
    mock.hook(|request, _| (request.method == "GET").then_some(Answer::Disconnect));
    let key = pack_key(b"stored bytes");
    let err = store
        .get_range_into(&key, 0..1, Vec::new())
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("the mock did not return an object"))?;
    assert_eq!(kind(&err), Some(Kind::Transport), "{err:#}");
    assert_eq!(mock.state().log.len(), 1);
    Ok(())
}

#[tokio::test]
async fn the_store_keeps_the_contract() -> Result<()> {
    let (_mock, store) = store().await?;
    // A bucket reads back only what it committed: no create again to confirm.
    contract::check(&store, true).await
}

#[tokio::test]
async fn the_contract_holds_across_pages() -> Result<()> {
    let (_mock, store) = store_with(Policy { page: 2, ..quick() }).await?;
    contract::check(&store, true).await
}

#[tokio::test]
async fn catalog_objects_use_their_shards_and_keep_foreign_bytes() -> Result<()> {
    let (mock, store) = store().await?;
    let digest = BlobDigest::of(b"good");
    let hash = hex::encode(digest.hash);
    let shard = hash
        .get(..2)
        .ok_or_else(|| anyhow::anyhow!("missing shard"))?;
    for (prefix, key) in [
        ("catalog-pieces", ObjectKey::CatalogPiece(digest)),
        ("catalog-manifests", ObjectKey::CatalogManifest(digest)),
    ] {
        store
            .create_spooled(&key, &Spooled::of(b"good".to_vec()))
            .await?;
        let root = store.root();
        let name = format!("{}{prefix}/{shard}/{hash}", root.as_str());
        assert!(root.is_ours(&name));
        {
            let mut state = mock.state();
            assert_eq!(
                state.objects.get(&name).map(Vec::as_slice),
                Some(b"good".as_slice())
            );
            state.objects.insert(name, b"evil".to_vec());
        }
        contract::catalog_conflict(&store, &key).await?;
    }
    Ok(())
}

#[tokio::test]
async fn whole_reads_check_digest_keys_without_resuming() -> Result<()> {
    let (mock, store) = store().await?;
    let digest = BlobDigest::of(b"good");
    for key in [
        pack_key(b"good"),
        ObjectKey::CatalogPiece(digest),
        ObjectKey::CatalogManifest(digest),
    ] {
        let name = store.name(&key);
        store
            .create_spooled(&key, &Spooled::of(b"good".to_vec()))
            .await?;
        assert_eq!(store.get_whole(&key, digest.len).await?, b"good");
        mock.state().objects.insert(name.clone(), b"evil".to_vec());
        let err = store
            .get_whole(&key, digest.len)
            .await
            .err()
            .ok_or_else(|| anyhow::anyhow!("the read accepted a different digest for {key}"))?;
        assert!(err.is::<OtherDigest>(), "{err:#}");
        let get = format!("GET {name}?");
        let reads = mock
            .state()
            .log
            .iter()
            .filter(|entry| **entry == get)
            .count();
        assert_eq!(reads, 2);
    }
    Ok(())
}

#[tokio::test]
async fn a_pack_listing_filters_names_and_requires_every_page() -> Result<()> {
    let (mock, store) = store_with(Policy { page: 1, ..quick() }).await?;
    let (hash, len) = contract::pack(b"good");
    let key = ObjectKey::Pack(hash, len);
    store
        .create_spooled(&key, &Spooled::of(b"good".to_vec()))
        .await?;
    let prefix = store.root().packs();
    let name = store.name(&key);
    {
        let mut state = mock.state();
        state
            .objects
            .insert(format!("{prefix}stray"), b"stray".to_vec());
        state
            .objects
            .insert(format!("{prefix}{hash}"), b"unsharded".to_vec());
        state.objects.insert(name, b"evil".to_vec());
    }
    assert_eq!(
        store.list_packs().await?,
        vec![(hash, crate::storage::ObjectMeta { size: len })]
    );
    contract::pack_conflicts(&store, b"good", b"evil").await?;

    mock.hook(|request, _| {
        request
            .query
            .contains_key("continuation-token")
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    assert!(store.list_packs().await.is_err());
    Ok(())
}

#[tokio::test]
async fn a_get_404_with_an_unsupported_code_still_needs_absence_confirmation() -> Result<()> {
    let (mock, store) = store().await?;
    mock.hook(|request, _| {
        (request.method == "GET" && !request.key.is_empty())
            .then(|| Reply::error(404, "NotImplemented").into())
    });
    let err = store
        .get_whole_into(&ObjectKey::Marker, 32, Vec::new())
        .await
        .unwrap_err();
    assert!(err.is::<crate::storage::Absent>(), "{err:#}");
    assert!(
        mock.state()
            .log
            .iter()
            .any(|line| line.contains("list-type"))
    );
    Ok(())
}

#[tokio::test]
async fn an_absence_is_one_that_a_listing_confirms() -> Result<()> {
    let (mock, store) = store().await?;
    let marker = ObjectKey::Marker;
    let name = store.name(&marker);
    mock.state()
        .objects
        .insert(format!("{name}.bak"), b"x".to_vec());
    assert_eq!(store.head(&marker).await?, None);

    // A 404 to the look, and the listing has it: looked at again.
    mock.state().objects.insert(name.clone(), b"m".to_vec());
    let mut first = true;
    mock.hook(move |request, _| {
        (request.method == "HEAD" && std::mem::take(&mut first)).then(|| Reply::new(404).into())
    });
    assert_eq!(store.head(&marker).await?.map(|meta| meta.size), Some(1));

    // A 404 and a bucket that is not there: an error, not an absence.
    mock.hook(|request, _| match request.method.as_str() {
        "HEAD" => Some(Reply::new(404).into()),
        "GET" if request.key.is_empty() => Some(Reply::error(404, "NoSuchBucket").into()),
        _ => None,
    });
    let err = store.head(&marker).await.unwrap_err();
    assert_eq!(kind(&err), Some(Kind::NoSuchBucket), "{err:#}");
    Ok(())
}

#[tokio::test]
async fn absent_object_needs_a_strict_timestamped_listing() -> Result<()> {
    let (mock, store) = store().await?;
    let key = ObjectKey::Marker;
    let later = format!("{}-later", store.name(&key));
    mock.hook(move |request, _| {
        let prefix = request.query.get("prefix")?;
        Some(Reply::new(200).body(format!(
            "<ListBucketResult><Name>bucket</Name><Prefix>{prefix}</Prefix><MaxKeys>2</MaxKeys>\
             <KeyCount>1</KeyCount><IsTruncated>false</IsTruncated>\
             <Contents><Key>{later}</Key><LastModified>bad</LastModified><ETag>\"etag\"</ETag><Size>1</Size></Contents>\
             </ListBucketResult>"
        )).into())
    });
    assert!(store.head(&key).await.is_err());
    Ok(())
}

/// A name that is the beginning of many others (the head of generation 1
/// among those of 10 and above) is proved absent by the one page that ends
/// at it, not by a listing of all of them.
#[tokio::test]
async fn an_absent_name_is_proved_by_the_page_that_ends_at_it() -> Result<()> {
    let (mock, store) = store().await?;
    for generation in 10..=15 {
        store
            .put(&ObjectKey::Head(contract::generation(generation)?), b"h")
            .await?;
    }
    let lists = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = lists.clone();
    mock.hook(move |request, _| {
        if request.query.contains_key("list-type") {
            seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        None
    });
    let absent = ObjectKey::Head(contract::generation(1)?);
    assert!(store.head(&absent).await?.is_none());
    assert_eq!(lists.load(std::sync::atomic::Ordering::Relaxed), 1);
    Ok(())
}

#[tokio::test]
async fn only_the_documented_success_counts() -> Result<()> {
    let (mock, store) = store().await?;
    store.put(&ObjectKey::Marker, b"m").await?;
    // A look without its ETag, and a 202 to a write.
    mock.hook(|request, state| match request.method.as_str() {
        "HEAD" => Some(
            Reply::new(200)
                .header("Content-Length", "1")
                .header("Last-Modified", "Tue, 01 Dec 2026 00:00:00 GMT")
                .into(),
        ),
        "PUT" => {
            state.answer(request);
            Some(Reply::new(202).header("ETag", "\"x\"").into())
        }
        _ => None,
    });
    assert!(matches!(
        kind(&store.head(&ObjectKey::Marker).await.unwrap_err()),
        Some(Kind::Protocol(_))
    ));
    let blob = bytes(10);
    let err = store
        .create_spooled(&pack_key(&blob), &Spooled::of(blob.clone()))
        .await
        .unwrap_err();
    assert!(
        kind(&err).is_some_and(|kind| !kind.is_transient()),
        "{err:#}"
    );
    Ok(())
}

#[tokio::test]
async fn a_page_that_does_not_answer_its_request_fails_the_listing() -> Result<()> {
    let (mock, store) = store_with(Policy { page: 2, ..quick() }).await?;
    for generation in 1..=5 {
        store
            .put(&ObjectKey::Head(contract::generation(generation)?), b"h")
            .await?;
    }
    assert_eq!(
        store.highest().await?.map(super::super::Generation::get),
        Some(5)
    );
    // A later page that does not echo the token sent.
    mock.hook(|request, state| {
        let token = request.query.get("continuation-token")?;
        let reply = state.answer(request);
        let body = String::from_utf8(reply.body).ok()?;
        Some(
            Reply::new(200)
                .body(body.replace(&format!(">{token}<"), ">other<"))
                .into(),
        )
    });
    let err = store.highest().await.unwrap_err();
    assert!(matches!(kind(&err), Some(Kind::Protocol(_))), "{err:#}");
    // A name that is not a generation where only generations are.
    mock.hook(|_, _| None);
    let stray = format!("{}x", store.root().heads());
    mock.state().objects.insert(stray, b"x".to_vec());
    assert!(store.highest().await.is_err());
    Ok(())
}

#[tokio::test]
async fn a_transient_failure_is_tried_again() -> Result<()> {
    let (mock, store) = store().await?;
    let mut failures = 2;
    mock.hook(move |_, _| {
        (failures > 0).then(|| {
            failures -= 1;
            Reply::error(503, "SlowDown").into()
        })
    });
    store.put(&ObjectKey::Marker, b"m").await?;
    // A refusal is not tried again.
    mock.hook(|_, _| Some(Reply::error(403, "AccessDenied").into()));
    let before = mock.state().log.len();
    let err = store.get(&ObjectKey::Marker, None).await.unwrap_err();
    assert_eq!(kind(&err), Some(Kind::AccessDenied));
    assert_eq!(mock.state().log.len(), before + 1);

    mock.hook(|_, _| Some(Reply::error(401, "Unauthorized").into()));
    for (admin, expected_kind, config) in [
        (false, Kind::AccessDenied, "s3m's config.yml"),
        (true, Kind::AdminAccessDenied, "the S3 admin config"),
    ] {
        let mut store = store.clone();
        store.admin = admin;
        for head in [false, true] {
            let result = if head {
                store.head(&ObjectKey::Marker).await.map(|_| ())
            } else {
                store.get(&ObjectKey::Marker, None).await.map(|_| ())
            };
            let err = result.unwrap_err();
            assert_eq!(kind(&err), Some(expected_kind), "{err:#}");
            let shown = format!("{err:#}");
            assert!(
                shown.contains("check the credentials") && shown.contains(config),
                "{shown}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn restore_does_not_retry_an_unreachable_get() -> Result<()> {
    use super::error::Op;

    let (_mock, ordinary) = store().await?;
    let restoring = ordinary.clone().for_restore();
    for (store, kind, expected) in [
        (&restoring, Kind::Unreachable, 1),
        (&ordinary, Kind::Unreachable, ordinary.inner.policy.tries),
        (&restoring, Kind::Timeout, restoring.inner.policy.tries),
    ] {
        let mut attempts = 0;
        let result = store
            .retrying(Op::Get, &ObjectKey::Marker, || {
                attempts += 1;
                std::future::ready(Err::<(), _>(kind))
            })
            .await;
        assert_eq!(result.unwrap_err().kind, kind);
        assert_eq!(attempts, expected, "{kind:?}");
    }
    let mut admin = ordinary;
    admin.admin = true;
    let err = admin
        .retrying(Op::Get, &ObjectKey::Marker, || {
            std::future::ready(Err::<(), _>(Kind::Unreachable))
        })
        .await
        .unwrap_err();
    assert_eq!(err.kind, Kind::Unreachable);
    let shown = err.to_string();
    assert!(
        shown.contains("before the request was sent")
            && shown.contains("the S3 admin config")
            && !shown.contains("config.yml"),
        "{shown}"
    );
    Ok(())
}

#[tokio::test]
async fn a_refused_resume_after_a_cut_body_makes_the_restore_source_unreachable() -> Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let store = store_at(format!("http://{}", listener.local_addr()?), quick())?.for_restore();
    let blob = bytes(3 << 20);
    let key = pack_key(&blob);
    let len = blob.len();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await?;
        drop(listener);
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        loop {
            line.clear();
            let read = stream.read_line(&mut line).await?;
            anyhow::ensure!(read > 0, "request ended before its headers");
            if line == "\r\n" {
                break;
            }
        }
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nETag: \"pack\"\r\n\
             Last-Modified: Tue, 01 Dec 2026 00:00:00 GMT\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        let partial = blob
            .get(..len / 2)
            .ok_or_else(|| anyhow::anyhow!("missing partial body"))?;
        stream.write_all(partial).await?;
        stream.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    });

    let sink = tempfile::tempfile()?;
    let result = store
        .get_whole_into(&key, len as u64, sink.try_clone()?)
        .await;
    server.await??;
    let Err(err) = result else {
        anyhow::bail!("the cut read unexpectedly succeeded");
    };
    assert!(sink.metadata()?.len() > 0, "no bytes reached the sink");
    assert_eq!(kind(&err), Some(Kind::Unreachable), "{err:#}");
    Ok(())
}

/// A whole read that is cut can start again before anything reaches the sink.
/// Afterward, a blob resumes and is checked. A read of any other object fails.
#[tokio::test]
async fn a_read_that_is_cut_goes_on_only_for_a_blob() -> Result<()> {
    let (mock, store) = store().await?;
    let blob = bytes(3 << 20);
    let key = pack_key(&blob);
    store
        .create_spooled(&key, &Spooled::of(blob.clone()))
        .await?;
    let cut = |at: usize| {
        let mut once = true;
        move |request: &super::mock::Request, state: &mut super::mock::State| {
            (request.method == "GET" && !request.key.is_empty() && std::mem::take(&mut once))
                .then(|| Answer::Cut(state.answer(request), at))
        }
    };
    for at in [10, (3 << 20) / 2] {
        mock.hook(cut(at));
        let read = store
            .get_whole_into(&key, blob.len() as u64, Vec::new())
            .await?;
        assert!(read == blob, "cut at {at}");
    }
    let resumed = mock
        .state()
        .log
        .iter()
        .filter(|entry| entry.starts_with("GET backups"))
        .count();
    assert_eq!(resumed, 4);

    // The object replaced while the read was cut: the read fails, and is
    // not taken for another object.
    let other = bytes(3 << 20)
        .into_iter()
        .map(|byte| byte ^ 1)
        .collect::<Vec<_>>();
    let name = store.name(&key);
    let mut once = true;
    mock.hook(move |request, state| {
        if request.method != "GET" || request.key.is_empty() {
            return None;
        }
        let answer = state.answer(request);
        if std::mem::take(&mut once) {
            state.objects.insert(name.clone(), other.clone());
            return Some(Answer::Cut(answer, (3 << 20) / 2));
        }
        Some(answer.into())
    });
    let err = store
        .get_whole_into(&key, blob.len() as u64, Vec::new())
        .await
        .unwrap_err();
    assert!(
        err.downcast_ref::<OtherLength>().is_none() && kind(&err).is_some(),
        "{err:#}"
    );

    // A marker's read is not taken up again after bytes reached the sink.
    mock.hook(|_, _| None);
    let marker = bytes(2 << 20);
    store.put(&ObjectKey::Marker, &marker).await?;
    mock.hook(cut((3 << 20) / 2));
    assert!(
        store
            .get_whole_into(&ObjectKey::Marker, marker.len() as u64, Vec::new())
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn a_long_blob_goes_up_in_parts() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mock, store) = store_with_proof(Policy {
        part: 100_000,
        ..quick()
    })
    .await?;
    let bytes = bytes(250_001);
    for scratch in [
        Scratch::new(dir.path()).keeping_in_memory(1000),
        Scratch::new(dir.path())
            .keeping_in_memory(1000)
            .digesting_parts(100_000),
    ] {
        let mut spool = scratch.spool();
        spool.write_all(&bytes)?;
        let blob = spool.finish();
        let key = ObjectKey::Pack(PackHash::from_bytes(blob.digest().hash), blob.digest().len);
        store.create_spooled(&key, &blob).await?;
        assert_eq!(mock.state().objects.get(&store.name(&key)), Some(&bytes));
        assert!(mock.state().uploads.is_empty());
        // Created again: the same bytes are taken.
        store.create_spooled(&key, &blob).await?;
        mock.state().objects.clear();
    }
    let parts = mock
        .state()
        .log
        .iter()
        .filter(|entry| entry.contains("partNumber"))
        .count();
    assert_eq!(parts, 12);
    Ok(())
}

/// The completion's answer is lost after the upload was completed: it is
/// completed again, finds no upload, and the object is compared.
#[tokio::test]
async fn a_completion_whose_answer_is_lost_is_compared() -> Result<()> {
    let (mock, store) = store_with_proof(Policy {
        part: 1000,
        ..quick()
    })
    .await?;
    let bytes = bytes(2500);
    let key = pack_key(&bytes);
    let mut once = true;
    mock.hook(move |request, state| {
        let completing = request.method == "POST" && request.query.contains_key("uploadId");
        (completing && std::mem::take(&mut once)).then(|| Answer::Cut(state.answer(request), 0))
    });
    store
        .create_spooled(&key, &Spooled::of(bytes.clone()))
        .await?;
    assert_eq!(mock.state().objects.get(&store.name(&key)), Some(&bytes));

    // Another object is there by the completion: it is left as it is.
    mock.state()
        .objects
        .insert(store.name(&key), b"x".repeat(2500));
    let err = store
        .create_spooled(&key, &Spooled::of(bytes.clone()))
        .await
        .unwrap_err();
    assert!(err.downcast_ref::<AlreadyThere>().is_some(), "{err:#}");
    assert!(mock.state().uploads.is_empty());
    Ok(())
}

/// A 409 to the completion, or a 412 that finds nothing at the name, starts
/// a fresh upload; twice at most.
#[tokio::test]
async fn a_completion_that_is_refused_starts_again() -> Result<()> {
    let (mock, store) = store_with_proof(Policy {
        part: 1000,
        ..quick()
    })
    .await?;
    let bytes = bytes(2500);
    let key = pack_key(&bytes);
    let mut refusals = vec![
        Reply::error(409, "ConditionalRequestConflict"),
        Reply::error(412, "PreconditionFailed"),
    ];
    mock.hook(move |request, _| {
        let completing = request.method == "POST" && request.query.contains_key("uploadId");
        completing
            .then(|| refusals.pop())
            .flatten()
            .map(Answer::from)
    });
    store
        .create_spooled(&key, &Spooled::of(bytes.clone()))
        .await?;
    assert_eq!(mock.state().objects.get(&store.name(&key)), Some(&bytes));
    assert!(mock.state().uploads.is_empty());

    mock.state().objects.clear();
    mock.hook(|request, _| {
        let completing = request.method == "POST" && request.query.contains_key("uploadId");
        completing.then(|| Reply::error(409, "ConditionalRequestConflict").into())
    });
    assert!(
        store
            .create_spooled(&key, &Spooled::of(bytes.clone()))
            .await
            .is_err()
    );
    let starts = mock
        .state()
        .log
        .iter()
        .filter(|entry| entry.ends_with("?uploads") && entry.starts_with("POST"))
        .count();
    assert_eq!(starts, 3 + 3);
    Ok(())
}

/// A pack longer than a part whose upload stops once two of its parts are in
/// (the process ends: nothing is aborted) leaves an upload and no object.
/// The sweep that admission makes aborts the upload, and the next create of
/// the pack starts a fresh upload and sends every part again: what lands of
/// a pack is the whole object, never a part that a later create takes up.
#[tokio::test]
async fn a_stopped_upload_in_parts_is_swept_and_the_pack_is_sent_whole_again() -> Result<()> {
    let (mock, store) = store_with_proof(Policy {
        part: 1000,
        ..quick()
    })
    .await?;
    let bytes = bytes(4500);
    let key = pack_key(&bytes);
    let name = store.name(&key);
    let blob = Spooled::of(bytes.clone());
    let (answered, mut parts) = tokio::sync::mpsc::unbounded_channel();
    let mut held = Vec::new();
    mock.hook(move |request, state| {
        let number: u16 = request.query.get("partNumber")?.parse().ok()?;
        if number <= 2 {
            let reply = state.answer(request);
            let _ = answered.send(number);
            return Some(reply.into());
        }
        let (release, receiver) = tokio::sync::oneshot::channel();
        held.push(release);
        Some(Answer::Await(receiver))
    });
    {
        let creating = store.create_spooled(&key, &blob);
        tokio::pin!(creating);
        let mut stored = 0;
        while stored < 2 {
            tokio::select! {
                biased;
                part = parts.recv() => {
                    part.ok_or_else(|| anyhow::anyhow!("the hook is gone"))?;
                    stored += 1;
                }
                done = &mut creating => {
                    anyhow::bail!("the upload ended before it was stopped: {done:?}");
                }
            }
        }
    }
    mock.hook(|_, _| None);
    {
        let state = mock.state();
        assert!(!state.objects.contains_key(&name));
        let uploads: Vec<(&String, Vec<u16>)> = state
            .uploads
            .values()
            .map(|upload| (&upload.key, upload.parts.keys().copied().collect()))
            .collect();
        assert_eq!(uploads, [(&name, vec![1, 2])]);
    }

    assert_eq!(store.sweep_exclusive(Duration::ZERO).await?, 1);
    assert!(mock.state().uploads.is_empty());
    let from = mock.state().log.len();
    store.create_spooled(&key, &blob).await?;
    assert_eq!(mock.state().objects.get(&name), Some(&bytes));
    let log = mock.state().log[from..].to_vec();
    let count = |entry: String| log.iter().filter(|sent| **sent == entry).count();
    assert_eq!(count(format!("POST {name}?uploads")), 1, "{log:?}");
    assert_eq!(
        count(format!("PUT {name}?partNumber&uploadId")),
        5,
        "{log:?}"
    );
    assert_eq!(count(format!("POST {name}?uploadId")), 1, "{log:?}");
    Ok(())
}

#[tokio::test]
async fn a_blob_that_is_not_its_encoding_is_not_sent() -> Result<()> {
    let (mock, store) = store().await?;
    let key = pack_key(b"one");
    let err = store
        .create_spooled(&key, &Spooled::of(b"two".to_vec()))
        .await
        .unwrap_err();
    assert!(err.downcast_ref::<NotItsEncoding>().is_some());
    assert_eq!(mock.state().log.len(), 0);
    assert!(store.put(&key, b"one").await.is_err());
    Ok(())
}

#[tokio::test]
async fn the_sweep_aborts_only_the_uploads_of_the_backup() -> Result<()> {
    let (mock, store) = store().await?;
    let bytes = bytes(10);
    let ours = store.name(&pack_key(&bytes));
    let (hash, len) = contract::pack(&bytes);
    let pack = store.name(&ObjectKey::Pack(hash, len));
    {
        let mut state = mock.state();
        for (id, key) in [
            ("u1", ours.as_str()),
            ("u2", "backups/other"),
            ("u3", "elsewhere"),
            ("u4", pack.as_str()),
        ] {
            state.uploads.insert(
                id.to_string(),
                super::mock::Upload {
                    key: key.to_string(),
                    ..Default::default()
                },
            );
        }
    }
    assert_eq!(store.sweep_exclusive(Duration::ZERO).await?, 2);
    let left: Vec<String> = mock.state().uploads.keys().cloned().collect();
    assert_eq!(left, ["u2", "u3"]);
    Ok(())
}

#[tokio::test]
async fn the_sweep_aborts_stopped_catalog_uploads() -> Result<()> {
    let (mock, store) = store().await?;
    let digest = BlobDigest::of(b"sealed");
    let piece = ObjectKey::CatalogPiece(digest);
    let manifest = ObjectKey::CatalogManifest(digest);
    let pack = pack_key(b"pack");
    let other = Namespace::of(&x25519_dalek::PublicKey::from([8_u8; 32]));
    let other_root = super::names::Root::new(Some("backups"), &other);
    store.start(&piece, &store.name(&piece), true).await?;
    store.start(&manifest, &store.name(&manifest), true).await?;
    let other_name = other_root.name(&pack);
    let other_upload = store.start(&pack, &other_name, true).await?;
    assert_eq!(mock.state().uploads.len(), 3);
    assert_eq!(store.sweep_exclusive(Duration::ZERO).await?, 2);
    let state = mock.state();
    assert_eq!(state.uploads.len(), 1);
    assert_eq!(
        state
            .uploads
            .get(&other_upload)
            .map(|upload| upload.key.as_str()),
        Some(other_name.as_str())
    );
    Ok(())
}

#[tokio::test]
async fn an_error_shows_nothing_of_the_answer() -> Result<()> {
    let (mock, store) = store().await?;
    mock.hook(|_, _| {
        Some(
            Reply::new(400)
                .header("x-amz-SECRET", "SECRET")
                .body("<Error><Code>SECRET</Code><Message>SECRET</Message></Error>")
                .into(),
        )
    });
    let err = store.get(&ObjectKey::Marker, None).await.unwrap_err();
    for shown in [
        format!("{err}"),
        format!("{err:#}"),
        format!("{err:?}"),
        format!("{store:?}"),
    ] {
        assert!(
            !shown.contains("SECRET") && !shown.contains("127.0.0.1"),
            "{shown}"
        );
    }
    Ok(())
}

/// The endpoint, keys and bucket of a real S3 server, from
/// `BACKUP_TEST_S3_ENDPOINT`, `BACKUP_TEST_S3_KEY`, `BACKUP_TEST_S3_SECRET` and
/// `BACKUP_TEST_S3_BUCKET`, or `None` when they are not set: the tests that
/// need one say so and pass.
fn real(policy: Policy) -> Result<Option<S3Store>> {
    let var = |name| {
        std::env::var(name)
            .ok()
            .filter(|value: &String| !value.is_empty())
    };
    let (Some(endpoint), Some(key), Some(secret), Some(bucket)) = (
        var("BACKUP_TEST_S3_ENDPOINT"),
        var("BACKUP_TEST_S3_KEY"),
        var("BACKUP_TEST_S3_SECRET"),
        var("BACKUP_TEST_S3_BUCKET"),
    ) else {
        eprintln!("BACKUP_TEST_S3_* is not set: no real S3 server is tested");
        return Ok(None);
    };
    let prefix = format!("test-{:016x}", rand::random::<u64>());
    let target = S3Target::parse(&format!("s3://test/{bucket}/{prefix}"))?;
    let credentials = Credentials::new(&key, &SecretString::new(secret.into()));
    let s3 = open::with(
        &target,
        &credentials,
        &Region::custom("us-east-1", endpoint),
    )?;
    let namespace = Namespace::of(&x25519_dalek::PublicKey::from([7_u8; 32]));
    Ok(Some(S3Store::new(s3, &target, &namespace, policy)))
}

#[tokio::test]
async fn a_real_server_keeps_the_contract() -> Result<()> {
    for policy in [
        Policy::default(),
        Policy {
            page: 2,
            ..Policy::default()
        },
    ] {
        if let Some(store) = real(policy)? {
            contract::check(&store, true).await?;
            // Enrollment requires the PUT refusal and tests the completion
            // before permitting multipart uploads.
            store.prove_create_only().await?;
        }
    }
    Ok(())
}

/// Parts of 5 MiB, the shortest a real server takes: a blob of two parts and
/// a byte, created, created again (the same bytes), and refused for other
/// bytes; then a stopped upload swept.
#[tokio::test]
async fn a_real_server_takes_a_blob_in_parts() -> Result<()> {
    let Some(store) = real(Policy {
        part: 5 << 20,
        page: 2,
        ..Policy::default()
    })?
    else {
        return Ok(());
    };
    store.prove_create_only().await?;
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path()).digesting_parts(5 << 20);
    let bytes = bytes((10 << 20) + 1);
    let mut spool = scratch.spool();
    spool.write_all(&bytes)?;
    let blob = spool.finish();
    let key = ObjectKey::Pack(PackHash::from_bytes(blob.digest().hash), blob.digest().len);
    store.create_spooled(&key, &blob).await?;
    store.create_spooled(&key, &blob).await?;
    let read = store
        .get_whole_into(&key, blob.digest().len, Vec::new())
        .await?;
    assert!(read == bytes);
    let other: Vec<u8> = bytes.iter().map(|byte| byte ^ 1).collect();
    let mut spool = scratch.spool();
    spool.write_all(&other)?;
    let other = spool.finish();
    let err = store
        .create_spooled(
            &ObjectKey::Pack(PackHash::from_bytes(blob.digest().hash), blob.digest().len),
            &other,
        )
        .await
        .unwrap_err();
    assert!(err.downcast_ref::<NotItsEncoding>().is_some());

    // Stopped uploads, more than a page of them, two under one name: the
    // sweep goes through the pages and aborts each.
    let names = [
        store.name(&key),
        store.name(&key),
        store.name(&ObjectKey::Marker),
        store.name(&ObjectKey::Head(crate::storage::Generation::new(1)?)),
        store.name(&ObjectKey::CatalogManifest(
            crate::utils::hash::BlobDigest::of(b"manifest"),
        )),
    ];
    for name in &names {
        // The provider's own error is not shown: only its kind.
        let stopped =
            s3m_core::s3::actions::CreateMultipartUpload::new(name, None, None, None, None)
                .request(store.s3())
                .await
                .map_err(|err| anyhow::anyhow!("could not start an upload: {}", Kind::of(&err)))?;
        assert_ne!(stopped.upload_id.len(), 0);
    }
    assert_eq!(store.sweep_exclusive(Duration::ZERO).await?, names.len());
    assert_eq!(store.sweep_exclusive(Duration::ZERO).await?, 0);
    store.delete(&key).await?;
    assert_eq!(store.head(&key).await?, None);
    Ok(())
}

/// Places nest by the whole path below the origin, however the endpoint and
/// the bucket share it: a path-style endpoint whose path has the bucket is in
/// the way of a target that names the bucket; another bucket, another part
/// of the path or another origin is not.
#[test]
fn places_nest_by_the_whole_path() -> anyhow::Result<()> {
    use super::Place;
    let at = |url: &str, prefix: Option<&str>| -> anyhow::Result<Place> {
        Ok(Place::at(&url::Url::parse(url)?, prefix))
    };
    let here = at("http://x:9000/bucket", Some("base/path"))?;
    assert!(!here.staging_contains(&at("http://x:9000/bucket", Some("base/path.tmp"))?));
    assert!(here.nests(&at("http://x:9000/bucket/base/", Some("path/nested"))?));
    assert!(here.nests(&at("http://x:9000/bucket/base/path", None)?));
    assert!(at("http://x:9000/bucket/base/path", None)?.nests(&here));
    for apart in [
        at("http://x:9000/bucket2", Some("base/path"))?,
        at("http://x:9000/bucket", Some("base/pathX"))?,
        at("http://x:9000/bucket", Some("other"))?,
        at("http://y:9000/bucket", Some("base/path"))?,
        at("https://x:9000/bucket", Some("base/path"))?,
    ] {
        assert!(!here.nests(&apart), "{apart:?}");
    }
    // A segment anywhere in the whole path: the endpoint's, the bucket's,
    // the prefix's; never a part of one.
    assert!(at("http://x:9000/bucket/ns", Some("base"))?.has_segment("ns"));
    assert!(at("http://x:9000/ns", None)?.has_segment("ns"));
    assert!(here.has_segment("path"));
    assert!(!here.has_segment("pat"));
    assert!(!at("http://ns:9000/bucket", Some("nsx"))?.has_segment("ns"));
    // As the server reads it.
    assert!(at("http://x:9000/b%75cket/%6Es", None)?.has_segment("ns"));
    assert!(at("http://x:9000/bucket/p%2Fns", None)?.has_segment("ns"));
    assert!(at("http://x:9000/bucket%2fp/ns", None)?.nests(&at("http://x:9000/bucket/p", None)?));
    assert!(at("http://x:9000/b%75cket/%6Es", None)?.nests(&at("http://x:9000/bucket/ns", None)?));
    // An escape of a byte that is not text is read too, in either case.
    assert!(at("http://x:9000/bucket/ns%2Fb%FF", None)?.has_segment("ns"));
    assert_eq!(
        at("http://x:9000/bucket/a%ff", None)?,
        at("http://x:9000/bucket/a%FF", None)?
    );
    Ok(())
}

/// A probe that an enrollment could not delete is swept when the
/// destination is admitted; a name that only looks like one is left.
#[tokio::test]
async fn the_sweep_deletes_the_probes_left() -> Result<()> {
    let (mock, store) = store().await?;
    let root = store.root().clone();
    let left = root.probe(7);
    let stray = format!("{}x", root.probe(8));
    {
        let mut state = mock.state();
        state.objects.insert(left.clone(), b"first".to_vec());
        state.objects.insert(stray.clone(), b"other".to_vec());
    }
    assert_eq!(store.sweep_exclusive(Duration::ZERO).await?, 1);
    let state = mock.state();
    assert!(!state.objects.contains_key(&left));
    assert!(state.objects.contains_key(&stray));
    Ok(())
}

/// Keys without the right to delete probes or abort uploads sweep without
/// an error: what they may not remove stays, the rest of the sweep is done,
/// and a refusal is not asked again. Another failure is still the sweep's.
#[tokio::test]
async fn a_sweep_without_delete_rights_is_no_error() -> Result<()> {
    let (mock, store) = store().await?;
    let root = store.root().clone();
    let probes = [root.probe(1), root.probe(2)];
    let upload = store.name(&ObjectKey::Head(crate::storage::Generation::new(3)?));
    let leave = || {
        let mut state = mock.state();
        for probe in &probes {
            state.objects.insert(probe.clone(), b"first".to_vec());
        }
        state.uploads.insert(
            "u1".to_string(),
            super::mock::Upload {
                key: upload.clone(),
                ..Default::default()
            },
        );
        state.log.clear();
    };
    let deletes = |aborts: bool| {
        mock.state()
            .log
            .iter()
            .filter(|sent| sent.starts_with("DELETE ") && sent.ends_with("?uploadId") == aborts)
            .count()
    };
    let refuse = |aborts: bool, status: u16, code: &'static str| {
        mock.hook(move |request, _| {
            (request.method == "DELETE" && request.query.contains_key("uploadId") == aborts)
                .then(|| Reply::error(status, code).into())
        });
    };

    // Probe deletes refused: the upload is aborted, both probes stay, and
    // only the first delete was sent.
    leave();
    refuse(false, 403, "AccessDenied");
    assert_eq!(store.sweep_exclusive(Duration::ZERO).await?, 1);
    assert!(mock.state().uploads.is_empty());
    assert!(
        probes
            .iter()
            .all(|probe| mock.state().objects.contains_key(probe))
    );
    assert_eq!(deletes(false), 1);

    // Aborts refused: the upload stays, and the probes are still deleted.
    leave();
    refuse(true, 403, "AccessDenied");
    assert_eq!(store.sweep_exclusive(Duration::ZERO).await?, 2);
    assert_eq!(mock.state().uploads.len(), 1);
    assert!(
        probes
            .iter()
            .all(|probe| !mock.state().objects.contains_key(probe))
    );
    assert_eq!(deletes(true), 1);

    // A probe delete that fails otherwise fails the sweep.
    mock.state().uploads.clear();
    leave();
    mock.state().uploads.clear();
    refuse(false, 400, "InvalidRequest");
    let err = store.sweep_exclusive(Duration::ZERO).await.unwrap_err();
    assert_eq!(kind(&err), Some(Kind::Status(400, None)));
    mock.hook(|_, _| None);
    Ok(())
}

/// The sweep is quiet only for an access denial of keys that were taken
/// (403 `AccessDenied`): keys, a signature, a token or a clock that are not
/// taken, and a bucket that is not there, are the sweep's error, for a probe
/// delete as for an abort. A probe that is not there (404 `NoSuchKey`) is
/// done.
#[tokio::test]
async fn a_sweep_is_quiet_only_for_a_policy_denial() -> Result<()> {
    let (mock, store) = store().await?;
    let root = store.root().clone();
    let probes = [root.probe(1), root.probe(2)];
    let upload = store.name(&ObjectKey::Head(crate::storage::Generation::new(3)?));
    let leave = |with_upload: bool| {
        let mut state = mock.state();
        for probe in &probes {
            state.objects.insert(probe.clone(), b"first".to_vec());
        }
        state.uploads.clear();
        if with_upload {
            state.uploads.insert(
                "u1".to_string(),
                super::mock::Upload {
                    key: upload.clone(),
                    ..Default::default()
                },
            );
        }
    };
    let answer = |aborts: bool, status: u16, code: &'static str| {
        mock.hook(move |request, _| {
            (request.method == "DELETE" && request.query.contains_key("uploadId") == aborts)
                .then(|| Reply::error(status, code).into())
        });
    };
    for (status, code, failed) in [
        (
            403,
            "SignatureDoesNotMatch",
            Kind::NotAccepted(403, Some("SignatureDoesNotMatch")),
        ),
        (
            403,
            "InvalidAccessKeyId",
            Kind::NotAccepted(403, Some("InvalidAccessKeyId")),
        ),
        (
            403,
            "ExpiredToken",
            Kind::NotAccepted(403, Some("ExpiredToken")),
        ),
        (400, "ExpiredToken", Kind::Status(400, Some("ExpiredToken"))),
        (
            403,
            "RequestTimeTooSkewed",
            Kind::NotAccepted(403, Some("RequestTimeTooSkewed")),
        ),
        (401, "Unauthorized", Kind::NotAccepted(401, None)),
        (404, "NoSuchBucket", Kind::NoSuchBucket),
    ] {
        for aborts in [false, true] {
            leave(aborts);
            answer(aborts, status, code);
            let err = store.sweep_exclusive(Duration::ZERO).await.unwrap_err();
            assert_eq!(kind(&err), Some(failed), "{status} {code} aborts: {aborts}");
            if matches!(failed, Kind::NotAccepted(..)) {
                let shown = format!("{err:#}");
                let clock = code == "RequestTimeTooSkewed";
                assert_eq!(shown.contains("set this machine's clock"), clock, "{shown}");
                assert_eq!(shown.contains("s3m's config.yml"), !clock, "{shown}");
            }
        }
    }

    // A probe delete answered 404 is done unless the bucket is missing.
    for code in ["NoSuchKey", "NotImplemented"] {
        leave(false);
        answer(false, 404, code);
        assert_eq!(store.sweep_exclusive(Duration::ZERO).await?, 2);
    }
    mock.hook(|_, _| None);
    Ok(())
}
