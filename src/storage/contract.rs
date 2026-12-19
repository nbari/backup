//! What every backend has to do, as a test that each backend runs on a store of
//! its own that holds nothing yet.

use super::{
    AlreadyThere, BlobCopy, BlobStore, CatalogObjects, Generation, NotItsEncoding, ObjectFamily,
    ObjectKey, ObjectMeta, OtherLength, PackHash, SinkFailed, check_pack, read_pack, read_range,
    spool::{Scratch, Spooled},
    store_pack,
};
use crate::utils::hash::{BlobDigest, BlobDigester};
use anyhow::Result;
use std::{
    io::{self, Write},
    ops::Range,
};

/// Check `store`, which holds nothing, against what [`BlobStore`] promises.
/// `durable_on_read` is what the backend says of
/// [`BlobStore::complete_read_confirms_durable`].
pub(crate) async fn check<S: BlobStore>(store: &S, durable_on_read: bool) -> Result<()> {
    assert_eq!(store.complete_read_confirms_durable(), durable_on_read);
    nothing_is_there(store).await?;
    each_kind_of_object_round_trips(store).await?;
    put_replaces(store).await?;
    ranges_are_read_exactly(store).await?;
    a_whole_object_is_read_by_its_length(store).await?;
    a_whole_object_goes_to_a_sink(store).await?;
    a_spooled_object_is_stored_as_its_bytes(store).await?;
    only_packs_are_listed(store).await?;
    catalog_digest_objects(store).await?;
    pack_ranges_are_bounded(store).await?;
    delete_removes_once(store).await?;
    inventory_and_confirmed_delete(store).await?;
    create_never_replaces(store).await?;
    a_pack_is_only_its_encoding(store).await?;
    the_highest_generation_is_found(store).await
}

pub(crate) fn generation(number: u64) -> Result<Generation> {
    Generation::new(number)
}

pub(super) fn pack(bytes: &[u8]) -> (PackHash, u64) {
    let digest = BlobDigest::of(bytes);
    (PackHash::from_bytes(digest.hash), digest.len)
}

pub(super) fn pack_key(bytes: &[u8]) -> ObjectKey {
    let (hash, len) = pack(bytes);
    ObjectKey::Pack(hash, len)
}

/// The key for `bytes`: a pack has a key for its new bytes, and other
/// objects keep their keys.
fn holding(key: &ObjectKey, bytes: &[u8]) -> ObjectKey {
    match key {
        ObjectKey::Pack(..) => pack_key(bytes),
        ObjectKey::CatalogPiece(_) => ObjectKey::CatalogPiece(BlobDigest::of(bytes)),
        ObjectKey::CatalogManifest(_) => ObjectKey::CatalogManifest(BlobDigest::of(bytes)),
        other => other.clone(),
    }
}

/// Create a pack under the key that names its bytes, or put another object
/// at its key.
async fn store_bytes<S: BlobStore>(store: &S, key: &ObjectKey, bytes: &[u8]) -> Result<()> {
    match key {
        ObjectKey::Pack(..) | ObjectKey::CatalogPiece(_) | ObjectKey::CatalogManifest(_) => {
            store
                .create_spooled(key, &Spooled::of(bytes.to_vec()))
                .await
        }
        _ => store.put(key, bytes).await,
    }
}

/// The bytes the round trips put under the key of `index`: the first one is
/// empty; the others differ in length and in bytes.
fn content(index: usize) -> Vec<u8> {
    (0..index * 1000)
        .map(|byte| u8::try_from((byte + index) % 251).unwrap_or_default())
        .collect()
}

/// The keys the tests use, one or two of each kind. Pack keys name the
/// [`content`] of their index.
fn keys() -> Result<Vec<ObjectKey>> {
    Ok(vec![
        ObjectKey::Marker,
        pack_key(&content(1)),
        ObjectKey::Head(generation(Generation::MAX)?),
        ObjectKey::Head(generation(1)?),
        ObjectKey::CatalogManifest(BlobDigest::of(&content(4))),
        pack_key(&content(5)),
        ObjectKey::CatalogPiece(BlobDigest::of(&content(6))),
    ])
}

/// An object that was never stored is absent for `head`, an error to read,
/// and nothing to remove.
async fn nothing_is_there<S: BlobStore>(store: &S) -> Result<()> {
    assert_eq!(store.list_packs().await?, Vec::new());
    for key in keys()? {
        assert_eq!(store.head(&key).await?, None, "{key:?}");
        assert!(store.get(&key, None).await.is_err(), "{key:?}");
        assert!(store.get(&key, Some(0..0)).await.is_err(), "{key:?}");
        store.delete(&key).await?;
    }

    Ok(())
}

/// Each key has an object of its own, of any size, and gives back the bytes
/// that were stored under it.
async fn each_kind_of_object_round_trips<S: BlobStore>(store: &S) -> Result<()> {
    let keys = keys()?;
    for (index, key) in keys.iter().enumerate() {
        store_bytes(store, key, &content(index)).await?;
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
/// A pack is never replaced (its key names its bytes): only the other objects
/// are.
async fn put_replaces<S: BlobStore>(store: &S) -> Result<()> {
    let replaced = keys()?
        .into_iter()
        .filter(|key| key.encoding_digest().is_none());
    for key in replaced {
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
        pack_key(&bytes),
        ObjectKey::CatalogManifest(BlobDigest::of(&bytes)),
        ObjectKey::Head(generation(1)?),
    ] {
        store_bytes(store, &key, &bytes).await?;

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
        store.delete(&key).await?;
        let key = holding(&key, b"");
        store_bytes(store, &key, b"").await?;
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
        pack_key(&bytes),
        ObjectKey::CatalogManifest(BlobDigest::of(&bytes)),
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

        store_bytes(store, &key, &bytes).await?;
        assert_eq!(store.get_whole(&key, size).await?, bytes, "{key:?}");
        for other in [0, 1, size - 1, size + 1, u64::MAX] {
            let error = store.get_whole(&key, other).await.err();
            assert_eq!(
                error.and_then(|error| error.downcast_ref::<OtherLength>().copied()),
                Some(OtherLength { wanted: other }),
                "{key:?} {other}"
            );
        }

        store.delete(&key).await?;
        let key = holding(&key, b"");
        store_bytes(store, &key, b"").await?;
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
    let key = pack_key(&bytes);
    let sink = |room: usize| Bounded {
        taken: Vec::new(),
        room,
    };
    store_bytes(store, &key, &bytes).await?;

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

/// What was spooled is stored as the bytes that were written to the spool,
/// whether it is in memory or in a file: put in the place of what is there,
/// or created as a pack whose key names those bytes.
async fn a_spooled_object_is_stored_as_its_bytes<S: BlobStore>(store: &S) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let scratch = Scratch::new(dir.path()).keeping_in_memory(1000);
    let replaced = ObjectKey::Head(generation(5)?);

    for len in [0, 1000, 1001, 300_000] {
        let bytes: Vec<u8> = (0..=250_u8).cycle().take(len).collect();
        let mut spool = scratch.spool();
        for part in bytes.chunks(4096) {
            spool.write_all(part)?;
        }
        let spooled = spool.finish();
        assert_eq!(spooled.in_memory().is_some(), len <= 1000, "{len}");

        let created = pack_key(&bytes);
        store.put(&replaced, b"what was there before").await?;
        store.put_spooled(&replaced, &spooled).await?;
        store.create_spooled(&created, &spooled).await?;
        for key in [&replaced, &created] {
            assert_eq!(
                store.head(key).await?,
                Some(ObjectMeta {
                    size: u64::try_from(len)?
                }),
                "{len}"
            );
            assert_eq!(store.get(key, None).await?, bytes, "{len}");
        }
        store.delete(&created).await?;
    }
    store
        .put_spooled(&replaced, &Spooled::of(b"at hand".to_vec()))
        .await?;
    assert_eq!(store.get(&replaced, None).await?, b"at hand");

    store.delete(&replaced).await
}

/// A range from `start` back to `end`.
fn reversed(start: u64, end: u64) -> Range<u64> {
    Range { start, end }
}

/// A pack listing contains only packs, even when heads and catalogs are present.
async fn only_packs_are_listed<S: BlobStore>(store: &S) -> Result<()> {
    let head = ObjectKey::Head(generation(1)?);
    store.put(&head, b"head").await?;

    let mut expected = Vec::new();
    for payload in [b"one".as_slice(), b"two", b"three", b"last"] {
        let (hash, len) = pack(payload);
        store_pack(store, &Spooled::of(payload.to_vec())).await?;
        expected.push((hash, ObjectMeta { size: len }));
    }
    let mut listed_packs = store.list_packs().await?;
    listed_packs.sort_unstable_by_key(|(hash, _)| *hash);
    expected.sort_unstable_by_key(|(hash, _)| *hash);
    assert_eq!(listed_packs, expected);

    for (hash, meta) in expected {
        store.delete(&ObjectKey::Pack(hash, meta.size)).await?;
    }
    assert_eq!(store.list_packs().await?, Vec::new());
    store.delete(&head).await
}

async fn catalog_digest_objects<S: BlobStore>(store: &S) -> Result<()> {
    let sealed = Spooled::of(b"sealed object".to_vec());
    let digest = sealed.digest();
    let piece = ObjectKey::CatalogPiece(digest);
    let manifest = ObjectKey::CatalogManifest(digest);
    let pack = pack_key(b"sealed object");
    let head = ObjectKey::Head(generation(7)?);
    store.put(&head, b"head").await?;
    store.create_spooled(&pack, &sealed).await?;
    for (key, kind, other) in [
        (&piece, CatalogObjects::Pieces, CatalogObjects::Manifests),
        (&manifest, CatalogObjects::Manifests, CatalogObjects::Pieces),
    ] {
        assert_eq!(store.list_catalog_objects(kind).await?, Vec::new());
        assert_eq!(store.list_catalog_objects(other).await?, Vec::new());
        assert!(store.put(key, b"sealed object").await.is_err());
        assert!(store.put_spooled(key, &sealed).await.is_err());
        let wrong = Spooled::of(b"foreign bytes".to_vec());
        for bytes in [&wrong, &Spooled::of(b"short".to_vec())] {
            let err = store.create_spooled(key, bytes).await.err();
            assert_eq!(
                err.as_ref()
                    .and_then(|err| err.downcast_ref::<NotItsEncoding>())
                    .map(|err| &err.key),
                Some(key)
            );
        }
        assert_eq!(store.head(key).await?, None);
        store.create_spooled(key, &sealed).await?;
        store.create_spooled(key, &sealed).await?;
        assert_eq!(store.get_whole(key, digest.len).await?, b"sealed object");
        assert_eq!(store.list_catalog_objects(kind).await?, vec![digest]);
        assert_eq!(store.list_catalog_objects(other).await?, Vec::new());
        assert_eq!(
            store.list_packs().await?,
            vec![(
                PackHash::from_bytes(digest.hash),
                ObjectMeta { size: digest.len }
            )]
        );
        assert_eq!(store.highest().await?, Some(generation(7)?));
        store.delete(key).await?;
    }
    // Identical digests in all three directories can coexist.
    store.create_spooled(&piece, &sealed).await?;
    store.create_spooled(&manifest, &sealed).await?;
    assert_eq!(
        store.list_catalog_objects(CatalogObjects::Pieces).await?,
        vec![digest]
    );
    assert_eq!(
        store
            .list_catalog_objects(CatalogObjects::Manifests)
            .await?,
        vec![digest]
    );
    let mut expected = vec![digest];
    for bytes in [b"second".as_slice(), b"third"] {
        let sealed = Spooled::of(bytes.to_vec());
        let digest = sealed.digest();
        store
            .create_spooled(&ObjectKey::CatalogManifest(digest), &sealed)
            .await?;
        expected.push(digest);
    }
    let mut found = store
        .list_catalog_objects(CatalogObjects::Manifests)
        .await?;
    expected.sort_unstable_by_key(|digest| digest.hash);
    found.sort_unstable_by_key(|digest| digest.hash);
    assert_eq!(found, expected);
    for extra in expected.into_iter().filter(|item| *item != digest) {
        store.delete(&ObjectKey::CatalogManifest(extra)).await?;
    }
    for key in [piece, manifest, pack, head] {
        store.delete(&key).await?;
    }
    Ok(())
}

pub(super) async fn catalog_conflict<S: BlobStore>(store: &S, key: &ObjectKey) -> Result<()> {
    let err = store
        .create_spooled(key, &Spooled::of(b"good".to_vec()))
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("foreign bytes were confirmed as {key}"))?;
    assert_eq!(
        err.downcast_ref::<AlreadyThere>().map(|err| &err.key),
        Some(key)
    );
    assert_eq!(store.get(key, None).await?, b"evil");
    Ok(())
}

async fn pack_ranges_are_bounded<S: BlobStore>(store: &S) -> Result<()> {
    use crate::utils::chunk::{MAX_CHUNK_LEN, framed_len};

    let limit = framed_len(MAX_CHUNK_LEN);
    let mut bytes = vec![1; limit];
    bytes.extend_from_slice(b"end");
    let (hash, len) = pack(&bytes);
    store_pack(store, &Spooled::of(bytes)).await?;
    assert_eq!(read_range(store, hash, len, len - 3..len).await?, b"end");
    assert_eq!(read_range(store, hash, len, len..len).await?, b"");
    assert_eq!(
        read_range(store, hash, len, 0..limit as u64).await?.len(),
        limit
    );
    assert!(read_range(store, hash, len, len..len + 1).await.is_err());
    assert!(read_range(store, hash, len, reversed(2, 1)).await.is_err());
    assert!(
        read_range(store, hash, len, 0..limit as u64 + 1)
            .await
            .is_err()
    );
    // The named pack has fewer bytes than the read expects.
    assert!(
        read_range(store, hash, len + 1, len - 1..len + 1)
            .await
            .is_err()
    );
    let key = ObjectKey::Pack(hash, len);
    let streamed = store
        .get_range_into(&key, 0..len, BlobDigester::default())
        .await?;
    assert_eq!(streamed.digest().hash, *hash.as_bytes());
    assert_eq!(streamed.digest().len, len);
    assert!(
        store
            .get_range_into(&key, len..len + 1, io::sink())
            .await
            .is_err()
    );
    store.delete(&key).await
}

/// A foreign object at a pack's name blocks creation and remains in place.
pub(super) async fn pack_conflicts<S: BlobStore>(
    store: &S,
    bytes: &[u8],
    foreign: &[u8],
) -> Result<()> {
    let (hash, len) = pack(bytes);
    let key = ObjectKey::Pack(hash, len);
    let err = store_pack(store, &Spooled::of(bytes.to_vec()))
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("a foreign object was taken as {key}"))?;
    assert_eq!(
        err.downcast_ref::<AlreadyThere>().map(|err| &err.key),
        Some(&key)
    );
    assert_eq!(store.get(&key, None).await?, foreign);
    assert!(matches!(
        check_pack(store, hash, len).await?,
        BlobCopy::Damaged
    ));
    let scratch = tempfile::tempdir()?;
    assert!(matches!(
        read_pack(store, hash, len, &Scratch::new(scratch.path())).await?,
        BlobCopy::Damaged
    ));
    Ok(())
}

/// A removed object is gone, its neighbours are not, and removing it again is
/// not an error.
async fn delete_removes_once<S: BlobStore>(store: &S) -> Result<()> {
    let (gone, kept) = (pack_key(b"gone"), pack_key(b"kept"));
    store_bytes(store, &gone, b"gone").await?;
    store_bytes(store, &kept, b"kept").await?;
    store.put(&ObjectKey::Head(generation(1)?), b"one").await?;
    store.put(&ObjectKey::Head(generation(2)?), b"two").await?;

    store.delete(&gone).await?;
    store.delete(&ObjectKey::Head(generation(1)?)).await?;
    for key in [&gone, &ObjectKey::Head(generation(1)?)] {
        assert_eq!(store.head(key).await?, None, "{key:?}");
        assert!(store.get(key, None).await.is_err(), "{key:?}");
        store.delete(key).await?;
    }
    assert_eq!(store.get(&kept, None).await?, b"kept");
    assert_eq!(
        store.get(&ObjectKey::Head(generation(2)?), None).await?,
        b"two"
    );

    store.delete(&kept).await?;
    store.delete(&ObjectKey::Head(generation(2)?)).await?;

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
    let catalog = ObjectKey::CatalogManifest(spooled.digest());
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

    let (hash, len) = pack(&big);
    let pack = ObjectKey::Pack(hash, len);
    store_pack(store, &spooled).await?;
    store_pack(store, &spooled).await?;
    assert!(store.put(&pack, b"replacement").await.is_err());
    assert!(store.put_spooled(&pack, &bytes).await.is_err());
    assert!(matches!(
        check_pack(store, hash, len).await?,
        BlobCopy::Blob(())
    ));
    let scratch = Scratch::new(scratch.path()).keeping_in_memory(8);
    let BlobCopy::Blob(copy) = read_pack(store, hash, len, &scratch).await? else {
        anyhow::bail!("could not read the pack");
    };
    assert!(copy.in_memory().is_none());
    assert_eq!(copy.digest(), spooled.digest());

    // The marker is one object like the others.
    store
        .create_spooled(&ObjectKey::Marker, &Spooled::of(b"marker".to_vec()))
        .await?;
    assert_eq!(store.get(&ObjectKey::Marker, None).await?, b"marker");

    for key in [head, catalog, pack, ObjectKey::Marker] {
        store.delete(&key).await?;
    }
    Ok(())
}

/// The highest generation of the heads: by
/// number, not by name (10 is above 9), and none when there is none.
async fn the_highest_generation_is_found<S: BlobStore>(store: &S) -> Result<()> {
    assert_eq!(store.highest().await?, None);

    for number in [9, 10, 2] {
        store
            .create_spooled(&ObjectKey::Head(generation(number)?), &Spooled::of(vec![1]))
            .await?;
    }
    // A manifest whose head was never written does not affect the tip.
    let manifest = ObjectKey::CatalogManifest(BlobDigest::of(&[2]));
    store
        .create_spooled(&manifest, &Spooled::of(vec![2]))
        .await?;
    // Packs and the marker are not numbered.
    let numbered_not = pack_key(b"pack");
    store_bytes(store, &numbered_not, b"pack").await?;
    store.put(&ObjectKey::Marker, b"marker").await?;

    assert_eq!(store.highest().await?, Some(generation(10)?));

    for key in [
        ObjectKey::Head(generation(9)?),
        ObjectKey::Head(generation(10)?),
        ObjectKey::Head(generation(2)?),
        manifest,
        numbered_not,
        ObjectKey::Marker,
    ] {
        store.delete(&key).await?;
    }
    assert_eq!(store.highest().await?, None);
    Ok(())
}

/// A pack is created only with the bytes its key names: other bytes are
/// [`NotItsEncoding`], refused before anything is stored, and the same bytes
/// again are taken for it.
async fn a_pack_is_only_its_encoding<S: BlobStore>(store: &S) -> Result<()> {
    let bytes = b"the sealed blob";
    let (hash, len) = pack(bytes);
    let key = ObjectKey::Pack(hash, len);
    for other in [&b"the sealed blox"[..], b"the sealed blob, longer", b""] {
        let err = store
            .create_spooled(&key, &Spooled::of(other.to_vec()))
            .await
            .err()
            .ok_or_else(|| anyhow::anyhow!("{other:?} was stored under {key:?}"))?;
        assert!(err.downcast_ref::<NotItsEncoding>().is_some(), "{err:#}");
        assert_eq!(store.head(&key).await?, None);
    }

    let sealed = Spooled::of(bytes.to_vec());
    store.create_spooled(&key, &sealed).await?;
    store.create_spooled(&key, &sealed).await?;
    assert_eq!(store.get(&key, None).await?, bytes);
    store.delete(&key).await?;
    let wrong_length = ObjectKey::Pack(hash, len + 1);
    let err = store
        .create_spooled(&wrong_length, &Spooled::of(bytes.to_vec()))
        .await
        .err()
        .ok_or_else(|| anyhow::anyhow!("an incorrect pack length was accepted"))?;
    assert!(err.downcast_ref::<NotItsEncoding>().is_some());
    assert_eq!(store.head(&wrong_length).await?, None);
    Ok(())
}

async fn inventory_and_confirmed_delete<S: BlobStore>(store: &S) -> Result<()> {
    use std::sync::{Arc, Mutex};
    let before = jiff::Timestamp::from_second(1_700_000_000)?;
    let after = jiff::Timestamp::now().max(jiff::Timestamp::from_second(1_800_000_000)?);
    let samples = [
        (ObjectFamily::Packs, pack_key(&content(1)), content(1)),
        (ObjectFamily::Packs, pack_key(&content(5)), content(5)),
        (
            ObjectFamily::Heads,
            ObjectKey::Head(generation(17)?),
            content(3),
        ),
        (
            ObjectFamily::Catalog(CatalogObjects::Manifests),
            ObjectKey::CatalogManifest(BlobDigest::of(&content(4))),
            content(4),
        ),
        (
            ObjectFamily::Catalog(CatalogObjects::Pieces),
            ObjectKey::CatalogPiece(BlobDigest::of(&content(6))),
            content(6),
        ),
    ];
    for (_, key, bytes) in &samples {
        store_bytes(store, key, bytes).await?;
    }
    for (family, key, bytes) in &samples {
        let found = Arc::new(Mutex::new(false));
        store
            .inventory(*family, {
                let (key, size, found) = (key.clone(), u64::try_from(bytes.len())?, found.clone());
                move |entry| {
                    if entry.key == key {
                        assert_eq!(entry.size, size);
                        assert!(
                            (before..=after).contains(&entry.modified),
                            "{}",
                            entry.modified
                        );
                        *found
                            .lock()
                            .map_err(|_| anyhow::anyhow!("poisoned inventory"))? = true;
                    }
                    Ok(())
                }
            })
            .await?;
        assert!(
            *found
                .lock()
                .map_err(|_| anyhow::anyhow!("poisoned inventory"))?
        );
    }
    let keys: Vec<_> = samples.into_iter().map(|(_, key, _)| key).collect();
    let untouched = ObjectKey::Head(generation(18)?);
    store_bytes(store, &untouched, b"untouched").await?;
    store.delete_batch(&keys).await?;
    store.delete_batch(&keys).await?;
    for key in &keys {
        assert_eq!(store.head(key).await?, None);
    }
    assert_eq!(store.get(&untouched, None).await?, b"untouched");
    store.delete_batch(&[untouched]).await
}
