//! What every backend has to do, as a test that each backend runs on a store of
//! its own that holds nothing yet.

use super::{
    AlreadyThere, BlobId, BlobStore, Generation, Numbered, ObjectKey, ObjectMeta, OtherLength,
    SinkFailed,
    spool::{Scratch, Spooled},
};
use anyhow::Result;
use std::{
    io::{self, Write},
    ops::Range,
};

/// Check `store`, which holds nothing, against what [`BlobStore`] promises.
pub(crate) async fn check<S: BlobStore>(store: &S) -> Result<()> {
    nothing_is_there(store).await?;
    each_kind_of_object_round_trips(store).await?;
    put_replaces(store).await?;
    ranges_are_read_exactly(store).await?;
    a_whole_object_is_read_by_its_length(store).await?;
    a_whole_object_goes_to_a_sink(store).await?;
    a_spooled_blob_is_stored_as_its_bytes(store).await?;
    only_blobs_are_listed(store).await?;
    delete_removes_once(store).await?;
    create_never_replaces(store).await?;
    the_highest_generation_is_found(store).await
}

pub(crate) fn generation(number: u64) -> Result<Generation> {
    Generation::new(number)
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
        ObjectKey::Catalog(generation(1)?),
        ObjectKey::Catalog(generation(Generation::MAX)?),
        ObjectKey::Head(generation(1)?),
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

    for key in [
        blob("0123abcd")?,
        ObjectKey::Catalog(generation(2)?),
        ObjectKey::Head(generation(1)?),
    ] {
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

    for key in [
        blob("0123abcd")?,
        ObjectKey::Catalog(generation(2)?),
        ObjectKey::Head(generation(1)?),
    ] {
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

/// Takes up to `room` bytes, and fails when more come.
struct Bounded {
    taken: Vec<u8>,
    room: usize,
}

impl Write for Bounded {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.taken.len() + bytes.len() > self.room {
            return Err(io::Error::other("the sink is full"));
        }
        self.taken.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A whole object is handed to a sink in its order and given back with it.
/// A sink that does not take it fails the read with an error that says so,
/// and not that the object is another one; an object of another length
/// leaves nothing to count on in the sink.
async fn a_whole_object_goes_to_a_sink<S: BlobStore>(store: &S) -> Result<()> {
    // Longer than a backend reads at a time.
    let bytes: Vec<u8> = (0..=250_u8).cycle().take(300_000).collect();
    let size = u64::try_from(bytes.len())?;
    let key = blob("4567abcd")?;
    let sink = |room: usize| Bounded {
        taken: Vec::new(),
        room,
    };
    store.put(&key, &bytes).await?;

    let filled = store.get_whole_into(&key, size, sink(bytes.len())).await?;
    assert_eq!(filled.taken, bytes);

    for room in [0, 1, bytes.len() - 1] {
        let error = store.get_whole_into(&key, size, sink(room)).await.err();
        assert!(
            error.as_ref().is_some_and(|error| {
                error.downcast_ref::<SinkFailed>().is_some()
                    && error.downcast_ref::<OtherLength>().is_none()
            }),
            "{room}: {error:?}"
        );
    }
    // Of another length: said so, and no more is handed over than the
    // length that was asked for, however long the object is.
    for other in [1, size - 1, size + 1] {
        let room = usize::try_from(other)?;
        let error = store.get_whole_into(&key, other, sink(room)).await.err();
        assert!(
            error
                .as_ref()
                .is_some_and(|error| error.downcast_ref::<OtherLength>().is_some()),
            "{other}: {error:?}"
        );
    }

    store.delete(&key).await
}

/// A blob that was spooled is stored as the bytes that were written to the
/// spool, whether it is in memory or in a file, in the place of what is
/// there; and the same blob can be stored under more than one key.
async fn a_spooled_blob_is_stored_as_its_bytes<S: BlobStore>(store: &S) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path()).keeping_in_memory(1000);
    let (first, second) = (blob("89abcdef")?, blob("89abcd00")?);

    for len in [0, 1000, 1001, 300_000] {
        let bytes: Vec<u8> = (0..=250_u8).cycle().take(len).collect();
        let mut spool = scratch.spool();
        for part in bytes.chunks(4096) {
            spool.write_all(part)?;
        }
        let spooled = spool.finish();
        assert_eq!(spooled.in_memory().is_some(), len <= 1000, "{len}");

        store.put(&first, b"what was there before").await?;
        for key in [&first, &second] {
            store.put_spooled(key, &spooled).await?;
            assert_eq!(
                store.head(key).await?,
                Some(ObjectMeta {
                    size: u64::try_from(len)?
                }),
                "{len}"
            );
            assert_eq!(store.get(key, None).await?, bytes, "{len}");
        }
    }
    store
        .put_spooled(&first, &Spooled::of(b"at hand".to_vec()))
        .await?;
    assert_eq!(store.get(&first, None).await?, b"at hand");

    store.delete(&first).await?;
    store.delete(&second).await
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
    store
        .put(&ObjectKey::Catalog(generation(1)?), b"catalog")
        .await?;
    store
        .put(&ObjectKey::Catalog(generation(2)?), b"catalog")
        .await?;
    store.put(&ObjectKey::Head(generation(1)?), b"head").await?;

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
        ObjectKey::Catalog(generation(1)?),
        ObjectKey::Catalog(generation(2)?),
        ObjectKey::Head(generation(1)?),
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
    store
        .put(&ObjectKey::Catalog(generation(1)?), b"one")
        .await?;
    store
        .put(&ObjectKey::Catalog(generation(2)?), b"two")
        .await?;

    store.delete(&gone).await?;
    store.delete(&ObjectKey::Catalog(generation(1)?)).await?;
    for key in [&gone, &ObjectKey::Catalog(generation(1)?)] {
        assert_eq!(store.head(key).await?, None, "{key:?}");
        assert!(store.get(key, None).await.is_err(), "{key:?}");
        store.delete(key).await?;
    }
    assert_eq!(store.get(&kept, None).await?, b"kept");
    assert_eq!(
        store.get(&ObjectKey::Catalog(generation(2)?), None).await?,
        b"two"
    );

    store.delete(&kept).await?;
    store.delete(&ObjectKey::Catalog(generation(2)?)).await?;
    assert_eq!(listed(store).await?, Vec::new());

    Ok(())
}

/// An object that is created is never replaced: the same bytes again are taken
/// for it, other bytes are [`AlreadyThere`] and leave it as it is, also when
/// they are as long. A spooled object of any size is created whole.
async fn create_never_replaces<S: BlobStore>(store: &S) -> Result<()> {
    let head = ObjectKey::Head(generation(3)?);
    let bytes = Spooled::of(b"the head".to_vec());
    store.create_spooled(&head, &bytes).await?;
    assert_eq!(store.get(&head, None).await?, b"the head");
    // Again, with the same bytes: taken.
    store.create_spooled(&head, &bytes).await?;

    for other in [&b"the hexd"[..], b"the head and more", b"the", b""] {
        let err = store
            .create_spooled(&head, &Spooled::of(other.to_vec()))
            .await
            .err()
            .ok_or_else(|| anyhow::anyhow!("{other:?} replaced the head"))?;
        let there = err
            .downcast_ref::<AlreadyThere>()
            .ok_or_else(|| anyhow::anyhow!("not AlreadyThere: {err:#}"))?;
        assert_eq!(there.key, head);
        assert_eq!(store.get(&head, None).await?, b"the head");
    }

    // An object as long as a spool keeps in a file.
    let scratch = tempfile::tempdir()?;
    let mut spool = Scratch::new(scratch.path()).keeping_in_memory(8).spool();
    let big: Vec<u8> = (0..300_000_u32).map(|index| (index % 251) as u8).collect();
    spool.write_all(&big)?;
    let spooled = spool.finish();
    assert!(spooled.in_memory().is_none());
    let catalog = ObjectKey::Catalog(generation(3)?);
    store.create_spooled(&catalog, &spooled).await?;
    store.create_spooled(&catalog, &spooled).await?;
    assert_eq!(store.get(&catalog, None).await?, big);
    let mut changed = big.clone();
    if let Some(last) = changed.last_mut() {
        *last ^= 1;
    }
    assert!(
        store
            .create_spooled(&catalog, &Spooled::of(changed))
            .await
            .is_err()
    );

    // The marker is one object like the others.
    store
        .create_spooled(&ObjectKey::Marker, &Spooled::of(b"marker".to_vec()))
        .await?;
    assert_eq!(store.get(&ObjectKey::Marker, None).await?, b"marker");

    for key in [head, catalog, ObjectKey::Marker] {
        store.delete(&key).await?;
    }
    Ok(())
}

/// The highest generation of the heads and of the catalogs, each apart: by
/// number, not by name (10 is above 9), and none when there is none.
async fn the_highest_generation_is_found<S: BlobStore>(store: &S) -> Result<()> {
    assert_eq!(store.highest(Numbered::Heads).await?, None);
    assert_eq!(store.highest(Numbered::Catalogs).await?, None);

    for number in [9, 10, 2] {
        store
            .create_spooled(&ObjectKey::Head(generation(number)?), &Spooled::of(vec![1]))
            .await?;
    }
    // A catalog above the newest head: one whose head was never written.
    store
        .create_spooled(&ObjectKey::Catalog(generation(11)?), &Spooled::of(vec![2]))
        .await?;
    // Blobs and the marker are not numbered.
    store.put(&blob("abcd0001")?, b"blob").await?;
    store.put(&ObjectKey::Marker, b"marker").await?;

    assert_eq!(store.highest(Numbered::Heads).await?, Some(generation(10)?));
    assert_eq!(
        store.highest(Numbered::Catalogs).await?,
        Some(generation(11)?)
    );

    for key in [
        ObjectKey::Head(generation(9)?),
        ObjectKey::Head(generation(10)?),
        ObjectKey::Head(generation(2)?),
        ObjectKey::Catalog(generation(11)?),
        blob("abcd0001")?,
        ObjectKey::Marker,
    ] {
        store.delete(&key).await?;
    }
    assert_eq!(store.highest(Numbered::Heads).await?, None);
    Ok(())
}
