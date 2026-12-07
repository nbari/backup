//! What every backend has to do, as a test that each backend runs on a store of
//! its own that holds nothing yet.

use super::{BlobId, BlobStore, ObjectKey, ObjectMeta, OtherLength};
use anyhow::Result;
use std::ops::Range;

/// Check `store`, which holds nothing, against what [`BlobStore`] promises.
pub(crate) async fn check<S: BlobStore>(store: &S) -> Result<()> {
    nothing_is_there(store).await?;
    each_kind_of_object_round_trips(store).await?;
    put_replaces(store).await?;
    ranges_are_read_exactly(store).await?;
    a_whole_object_is_read_by_its_length(store).await?;
    only_blobs_are_listed(store).await?;
    delete_removes_once(store).await
}

fn blob(id: &str) -> Result<ObjectKey> {
    Ok(ObjectKey::Blob(BlobId::new(id)?))
}

/// The ids and sizes of a listing, in order.
async fn listed<S: BlobStore>(store: &S) -> Result<Vec<(String, u64)>> {
    let mut blobs: Vec<(String, u64)> = store
        .list_blobs()
        .await?
        .into_iter()
        .map(|(id, meta)| (id.to_string(), meta.size))
        .collect();
    blobs.sort();
    Ok(blobs)
}

/// The keys the tests use, one or two of each kind.
fn keys() -> Result<Vec<ObjectKey>> {
    Ok(vec![
        blob(&"ab".repeat(32))?,
        blob("abcd")?,
        ObjectKey::Catalog(1),
        ObjectKey::Catalog(i64::MAX),
        ObjectKey::Head,
    ])
}

/// An object that was never stored is absent for `head`, an error to read,
/// and nothing to remove.
async fn nothing_is_there<S: BlobStore>(store: &S) -> Result<()> {
    assert_eq!(listed(store).await?, Vec::new());
    for key in keys()? {
        assert_eq!(store.head(&key).await?, None, "{key:?}");
        assert!(store.get(&key, None).await.is_err(), "{key:?}");
        assert!(store.get(&key, Some(0..0)).await.is_err(), "{key:?}");
        store.delete(&key).await?;
    }
    assert_eq!(listed(store).await?, Vec::new());

    Ok(())
}

/// Each key has an object of its own, of any size, and gives back the bytes
/// that were stored under it.
async fn each_kind_of_object_round_trips<S: BlobStore>(store: &S) -> Result<()> {
    let keys = keys()?;
    let content = |index: usize| -> Vec<u8> {
        // The first one is empty; the others differ in length and in bytes.
        (0..index * 1000)
            .map(|byte| u8::try_from((byte + index) % 251).unwrap_or_default())
            .collect()
    };

    for (index, key) in keys.iter().enumerate() {
        store.put(key, &content(index)).await?;
    }
    for (index, key) in keys.iter().enumerate() {
        let expected = content(index);
        assert_eq!(
            store.head(key).await?,
            Some(ObjectMeta {
                size: u64::try_from(expected.len())?
            }),
            "{key:?}"
        );
        assert_eq!(store.get(key, None).await?, expected, "{key:?}");
    }
    for key in &keys {
        store.delete(key).await?;
    }

    Ok(())
}

/// A second `put` under a key takes the place of the first, shorter or longer.
async fn put_replaces<S: BlobStore>(store: &S) -> Result<()> {
    for key in keys()? {
        for bytes in [&b"first"[..], b"a second one that is longer", b"3rd", b""] {
            store.put(&key, bytes).await?;
            assert_eq!(store.get(&key, None).await?, bytes, "{key:?}");
            assert_eq!(
                store.head(&key).await?,
                Some(ObjectMeta {
                    size: u64::try_from(bytes.len())?
                }),
                "{key:?}"
            );
        }
        store.delete(&key).await?;
    }

    Ok(())
}

/// A range gives exactly its bytes. One that is not within the object is an
/// error, never fewer bytes than were asked for.
async fn ranges_are_read_exactly<S: BlobStore>(store: &S) -> Result<()> {
    let bytes: Vec<u8> = (0..=u8::MAX).cycle().take(1000).collect();
    let size = u64::try_from(bytes.len())?;

    for key in [blob("0123abcd")?, ObjectKey::Catalog(2), ObjectKey::Head] {
        store.put(&key, &bytes).await?;

        let within = [
            0..size,
            0..1,
            0..0,
            1..1,
            10..300,
            size - 1..size,
            // Nothing, at the very end.
            size..size,
        ];
        for range in within {
            let expected = bytes
                .get(usize::try_from(range.start)?..usize::try_from(range.end)?)
                .unwrap_or_default();
            assert_eq!(
                store.get(&key, Some(range.clone())).await?,
                expected,
                "{key:?} {range:?}"
            );
        }

        let outside = [
            // Past the end, by one byte and by many.
            0..size + 1,
            size - 1..size + 1,
            size + 1..size + 1,
            0..u64::MAX,
            u64::MAX..u64::MAX,
            // Ending before it starts.
            reversed(300, 10),
            reversed(size, 0),
            reversed(1, 0),
        ];
        for range in outside {
            assert!(
                store.get(&key, Some(range.clone())).await.is_err(),
                "{key:?} {range:?}"
            );
        }

        // An empty object has one range: the empty one.
        store.put(&key, b"").await?;
        assert!(store.get(&key, Some(0..0)).await?.is_empty(), "{key:?}");
        assert!(store.get(&key, Some(0..1)).await.is_err(), "{key:?}");

        store.delete(&key).await?;
    }

    Ok(())
}

/// An object is read whole when it has the length that is given, and not at
/// all when it has another: neither its beginning nor more than was asked for.
async fn a_whole_object_is_read_by_its_length<S: BlobStore>(store: &S) -> Result<()> {
    let bytes: Vec<u8> = (0..=u8::MAX).cycle().take(1000).collect();
    let size = u64::try_from(bytes.len())?;

    for key in [blob("0123abcd")?, ObjectKey::Catalog(2), ObjectKey::Head] {
        // Nothing is there yet: an error, and not one that says that an
        // object of another length is.
        for len in [0, size] {
            let error = store.get_whole(&key, len).await.err();
            assert!(
                error.is_some_and(|error| error.downcast_ref::<OtherLength>().is_none()),
                "{key:?} {len}"
            );
        }

        store.put(&key, &bytes).await?;
        assert_eq!(store.get_whole(&key, size).await?, bytes, "{key:?}");
        for other in [0, 1, size - 1, size + 1, u64::MAX] {
            let error = store.get_whole(&key, other).await.err();
            assert_eq!(
                error.and_then(|error| error.downcast_ref::<OtherLength>().copied()),
                Some(OtherLength { wanted: other }),
                "{key:?} {other}"
            );
        }

        store.put(&key, b"").await?;
        assert!(store.get_whole(&key, 0).await?.is_empty(), "{key:?}");
        let error = store.get_whole(&key, 1).await.err();
        assert!(
            error.is_some_and(|error| error.downcast_ref::<OtherLength>().is_some()),
            "{key:?}"
        );

        store.delete(&key).await?;
    }

    Ok(())
}

/// A range from `start` back to `end`.
fn reversed(start: u64, end: u64) -> Range<u64> {
    Range { start, end }
}

/// A listing has every blob with its size, and no other kind of object.
async fn only_blobs_are_listed<S: BlobStore>(store: &S) -> Result<()> {
    // Two that share their first characters, one that shares only the first
    // two, and others.
    let ids = [
        "abcd0001".to_string(),
        "abcd0002".to_string(),
        "abef0003".to_string(),
        "0000".to_string(),
        "f".repeat(64),
    ];
    let mut expected = Vec::new();
    for (index, id) in ids.iter().enumerate() {
        let bytes = vec![7_u8; index * 3];
        store.put(&blob(id)?, &bytes).await?;
        expected.push((id.clone(), u64::try_from(bytes.len())?));
    }
    expected.sort();
    store.put(&ObjectKey::Catalog(1), b"catalog").await?;
    store.put(&ObjectKey::Catalog(2), b"catalog").await?;
    store.put(&ObjectKey::Head, b"head").await?;

    assert_eq!(listed(store).await?, expected);

    // A blob that is replaced is listed once, with its new size.
    store.put(&blob("abcd0001")?, b"replaced").await?;
    let replaced: Vec<(String, u64)> = listed(store)
        .await?
        .into_iter()
        .filter(|(id, _)| id == "abcd0001")
        .collect();
    assert_eq!(replaced, vec![("abcd0001".to_string(), 8)]);

    // One that is removed is not listed, and the others still are.
    store.delete(&blob("abcd0002")?).await?;
    let left = listed(store).await?;
    assert_eq!(left.len(), ids.len() - 1);
    assert!(left.iter().all(|(id, _)| id != "abcd0002"));

    for id in &ids {
        store.delete(&blob(id)?).await?;
    }
    assert_eq!(listed(store).await?, Vec::new());
    // The other objects were not blobs to remove.
    for key in [
        ObjectKey::Catalog(1),
        ObjectKey::Catalog(2),
        ObjectKey::Head,
    ] {
        assert!(store.head(&key).await?.is_some(), "{key:?}");
        store.delete(&key).await?;
    }

    Ok(())
}

/// A removed object is gone, its neighbours are not, and removing it again is
/// not an error.
async fn delete_removes_once<S: BlobStore>(store: &S) -> Result<()> {
    let (gone, kept) = (blob("abcd1234")?, blob("abcd1235")?);
    store.put(&gone, b"gone").await?;
    store.put(&kept, b"kept").await?;
    store.put(&ObjectKey::Catalog(1), b"one").await?;
    store.put(&ObjectKey::Catalog(2), b"two").await?;

    store.delete(&gone).await?;
    store.delete(&ObjectKey::Catalog(1)).await?;
    for key in [&gone, &ObjectKey::Catalog(1)] {
        assert_eq!(store.head(key).await?, None, "{key:?}");
        assert!(store.get(key, None).await.is_err(), "{key:?}");
        store.delete(key).await?;
    }
    assert_eq!(store.get(&kept, None).await?, b"kept");
    assert_eq!(store.get(&ObjectKey::Catalog(2), None).await?, b"two");

    store.delete(&kept).await?;
    store.delete(&ObjectKey::Catalog(2)).await?;
    assert_eq!(listed(store).await?, Vec::new());

    Ok(())
}
