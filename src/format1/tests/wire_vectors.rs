use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    marker::PhantomData,
};

use serde::{
    Deserialize, Deserializer,
    de::{Error as _, MapAccess, Visitor},
};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{
    TestResult, bin, flag, get, hex, number, source,
    streams::{collect, open_inner, opened, sealed, wrap_inner},
    string, target, txt, vectors,
    vectors::group,
};
use crate::format1::{
    bytes,
    chunk::{ChunkSealer, Encoding, seal_payload},
    field,
    pack::{PackExtent, PackWriter},
    padding::padme,
    random::PackPadding,
    sealed_stream::{StreamContext, StreamLength, nonce},
    sign::BackupId,
    tree::{
        BrowseKey, ChunkIdKey, Codec, DestinationId, ExportId, Generation, KeyIdent, ManifestSalt,
        PackKey,
    },
};

fn expected(name: &str) -> TestResult<Vec<u8>> {
    hex(target(name)?)
}

fn fixture_hash(input: &Value, name: &str) -> TestResult<blake3::Hash> {
    Ok(blake3::Hash::from_bytes(*bytes(&bin(input, name)?)?))
}

fn assert_refused(result: io::Result<impl Sized>, reason: &str, name: &str) -> TestResult {
    let error = result.err().ok_or_else(|| format!("accepted {name}"))?;
    assert_eq!(error.to_string(), reason, "{name}");
    Ok(())
}

fn stream_case(name: &str) -> TestResult<(Vec<u8>, [u8; 32], Vec<u8>)> {
    let from = source(name)?;
    let key = *bytes(&expected(txt(from, "key")?)?)?;
    let aad = bin(from, "aad")?;
    Ok((sealed(&bin(from, "plaintext")?, &key, &aad)?, key, aad))
}

pub(super) fn flip(input: &mut [u8], change: &Value) -> TestResult {
    let offset = get(change, "offset")?.as_i64().ok_or("fixture offset")?;
    let index = if offset.is_negative() {
        input
            .len()
            .checked_sub(usize::try_from(offset.unsigned_abs())?)
            .ok_or("fixture negative offset")?
    } else {
        usize::try_from(offset)?
    };
    *input.get_mut(index).ok_or("fixture offset extent")? ^= u8::try_from(number(change, "xor")?)?;
    Ok(())
}

#[test]
fn frame_and_padding_vectors() -> TestResult {
    let scratch = tempfile::tempdir()?;
    let scratch = scratch.path();
    for name in group("frame", 4)? {
        let (wire, key, aad) = stream_case(name)?;
        let to = target(name)?;
        assert_eq!(wire.len() as u64, number(to, "encoded_length")?);
        assert_eq!(blake3::hash(&wire), fixture_hash(to, "digest")?);
        assert!(wire.starts_with(&bin(to, "first")?));
        assert!(wire.ends_with(&bin(to, "last")?));
        if !get(to, "wire")?.is_null() {
            assert_eq!(wire, bin(to, "wire")?);
        }
        assert_eq!(
            collect(opened(&wire, &key, &aad, scratch)?)?,
            bin(source(name)?, "plaintext")?
        );
    }
    let counter = source("nonce.counter")?;
    let actual = nonce(number(counter, "counter")?, flag(counter, "last")?);
    assert_eq!(actual.as_slice(), expected("nonce.counter")?);
    for name in group("frame_refusal", 4)? {
        let change = source(name)?;
        let (mut wire, key, aad) = stream_case(txt(change, "fixture")?)?;
        if let Some(keep) = change.get("keep").and_then(Value::as_u64) {
            wire.truncate(usize::try_from(keep)?);
        } else if let Some(bytes) = change.get("append") {
            wire.extend(hex(bytes)?);
        } else {
            flip(&mut wire, change)?;
        }
        assert!(opened(&wire, &key, &aad, scratch).is_err(), "{name}");
    }
    for name in group("padme", 22)? {
        assert_eq!(
            padme(number(source(name)?, "length")?)?,
            target(name)?.as_u64().ok_or("Padmé")?
        );
    }
    Ok(())
}

fn encoding_case(name: &str) -> TestResult<(Encoding, Vec<u8>, Vec<u8>)> {
    let input = source(name)?;
    let codec = Codec::try_from(u8::try_from(number(input, "codec")?)?)?;
    let sequence = u64::from_le_bytes(*field(&bin(source(txt(input, "key")?)?, "data")?, 14)?);
    let plaintext = bin(input, "plain")?;
    let wire = expected(name)?;
    let record = Encoding {
        id: fixture_hash(input, "id")?,
        sequence,
        codec,
        plain_len: plaintext.len(),
        sealed_len: wire.len(),
        hash: fixture_hash(input, "hash")?,
    };
    Ok((record, wire, plaintext))
}

#[test]
fn chunk_vectors() -> TestResult {
    let key = PackKey::from_bytes(bytes(&expected("pack.key")?)?);
    let naming = ChunkIdKey::from_bytes(bytes(&expected("chunk_id")?)?);
    let mut sequence = 0;
    let mut writer = ChunkSealer::new(
        KeyIdent::parse(&expected("random.pack key id")?)?,
        PackKey::from_bytes(key.bytes()),
        &mut sequence,
    );

    for name in group("chunk", 2)? {
        let (record, wire, plain) = encoding_case(name)?;
        let mut coded = bin(source(name)?, "coded")?;
        seal_payload(&mut coded, &key, record.sequence, &record.id, record.codec)?;
        assert_eq!(coded, wire);
        assert_eq!(record.open(&wire, &key, &naming)?.as_slice(), plain);
        let fresh = writer.seal(&plain, &naming)?;
        assert_eq!(fresh.encoding.id, record.id);
        assert_eq!(fresh.encoding.codec, record.codec);
        assert_eq!(fresh.encoding.sequence, record.sequence);
        assert_eq!(
            fresh.encoding.open(&fresh.bytes, &key, &naming)?.as_slice(),
            plain
        );
        if record.codec == Codec::Raw {
            assert_eq!(fresh.bytes, wire);
        }
    }
    let change = source("chunk.hash_mismatch")?;
    let (record, mut wire, _) = encoding_case(txt(change, "fixture")?)?;
    flip(&mut wire, change)?;
    let error = record
        .open(&wire, &key, &naming)
        .err()
        .ok_or("encoding hash")?;
    assert_eq!(error.to_string(), "chunk encoding hash does not match");

    let change = source("chunk.wrong_id")?;
    let (mut record, _, _) = encoding_case(txt(change, "fixture")?)?;
    record.id = fixture_hash(change, "binding_id")?;
    let mut wire = bin(change, "plain")?;
    seal_payload(&mut wire, &key, record.sequence, &record.id, record.codec)?;
    record.hash = blake3::hash(&wire);
    let error = record.open(&wire, &key, &naming).err().ok_or("chunk ID")?;
    assert_eq!(error.to_string(), "keyed chunk ID does not match");
    Ok(())
}

#[test]
fn chunk_boundary_vectors() -> TestResult {
    let naming = ChunkIdKey::from_bytes(bytes(&expected("chunk_id")?)?);
    let ident = KeyIdent::parse(&expected("random.pack key id")?)?;
    for name in group("chunk_boundary", 6)? {
        let input = source(name)?;
        let wire = bin(input, "wire")?;
        let record = Encoding {
            id: fixture_hash(input, "id")?,
            sequence: number(input, "sequence")?,
            codec: Codec::try_from(u8::try_from(number(input, "codec")?)?)?,
            plain_len: usize::try_from(number(input, "size")?)?,
            sealed_len: wire.len(),
            hash: fixture_hash(input, "hash")?,
        };
        let label = name
            .strip_prefix("chunk.boundary_")
            .ok_or("boundary label")?;
        let material = blake3::hash(format!("step1 chunk boundary {label}").as_bytes());
        let key = PackKey::from_bytes(material.as_bytes());
        let result = record.open(&wire, &key, &naming);
        let outcome = target(name)?;
        if let Some(refusal) = outcome.get("refuse") {
            let reason = match string(refusal)? {
                "chunk extent" => "invalid plaintext chunk length",
                "chunk sequence" => "invalid format number",
                other => return Err(format!("unexpected refusal {other} for {name}").into()),
            };
            assert_refused(result, reason, name)?;
        } else {
            let plain = result?;
            assert_eq!(plain.len() as u64, number(outcome, "size")?, "{name}");
            assert!(plain.iter().all(|&byte| byte == b'x'), "{name}");
            if record.codec == Codec::Raw {
                let mut next = record.sequence;
                let fresh = ChunkSealer::new(ident, key, &mut next).seal(&plain, &naming)?;
                assert_eq!(fresh.bytes, wire, "{name}");
            }
        }
    }
    Ok(())
}

#[test]
fn pack_vectors() -> TestResult {
    let input = source("pack")?;
    let salt = crate::format1::tree::PackSalt::parse(&bin(input, "salt")?)?;
    let padding = PackPadding::from_bytes(bytes(&expected(txt(input, "key")?)?)?);
    let mut writer = PackWriter::start(Vec::new(), &salt, padding)?;
    let mut ranges = Vec::new();
    let encodings = get(input, "encodings")?
        .as_array()
        .ok_or("fixture encodings")?;
    let offsets = get(input, "offsets")?.as_array().ok_or("fixture offsets")?;
    assert_eq!(encodings.len(), offsets.len());
    for (encoding, offset) in encodings.iter().zip(offsets) {
        let range = writer.append(&expected(string(encoding)?)?)?;
        assert_eq!(range.start, offset.as_u64().ok_or("fixture offset")?);
        ranges.push(range);
    }
    let (mut wire, digest) = writer.finish()?;
    assert_eq!(wire, expected("pack")?);
    assert_eq!(
        digest.extent,
        PackExtent::new(number(input, "body_len")?, number(input, "length")?)?
    );
    assert_eq!(digest.hash, fixture_hash(input, "hash")?);
    digest.extent.check_encodings(ranges)?;
    digest.verify(wire.as_slice())?;
    flip(&mut wire, source("pack.bad_padding")?)?;
    assert!(digest.verify(wire.as_slice()).is_err());

    let padding = PackPadding::from_bytes(bytes(&expected(txt(input, "key")?)?)?);
    let mut writer = PackWriter::start(Vec::new(), &salt, padding)?;
    writer.append(&[0; 3953])?;
    let (wire, digest) = writer.finish()?;
    let start = usize::try_from(digest.extent.body_len())?;
    let padding = wire.get(start..).ok_or("pack padding")?;
    assert!(padding.starts_with(&expected("pack.padding_keystream")?));
    Ok(())
}

#[test]
fn piece_and_zstd_vectors() -> TestResult {
    let scratch = tempfile::tempdir()?;
    let scratch = scratch.path();
    let backup = BackupId::parse(&expected("backup_id")?)?;
    let piece_aad = StreamContext::Piece(&backup).associated_data();
    for name in group("piece", 2)? {
        let input = source(name)?;
        let wire = expected(name)?;
        assert_eq!(wire.len() as u64, number(input, "length")?);
        assert_eq!(blake3::hash(&wire), fixture_hash(input, "hash")?);
        assert_eq!(piece_aad, bin(input, "aad")?);
        let key = expected(txt(input, "key")?)?;
        let plain = expected(txt(input, "image")?)?;
        let decoded = open_inner(
            wire.get(9..).ok_or("piece body")?,
            bytes(&key)?,
            &piece_aad,
            2 * 1024 * 1024,
            plain.len() as u64,
            scratch,
        )?;
        assert_eq!(collect(decoded)?, plain);
    }
    for (label, reason) in [
        ("window", "zstd window or content exceeds its limit"),
        (
            "dictionary",
            "invalid zstd frame descriptor or dictionary ID",
        ),
    ] {
        let name = format!("zstd.{label}");
        let input = source(&name)?;
        let wire = bin(input, "wire")?;
        assert_eq!(blake3::hash(&wire), fixture_hash(input, "hash")?);
        let key = blake3::hash(format!("step1 zstd refusal {label}").as_bytes());
        assert_refused(
            open_inner(
                wire.get(9..).ok_or("piece body")?,
                key.as_bytes(),
                &piece_aad,
                2 * 1024 * 1024,
                4096,
                scratch,
            ),
            reason,
            &name,
        )?;
    }
    Ok(())
}

#[test]
fn piece_outer_refusal_vector() -> TestResult {
    use crate::format1::{page_map::PieceRecord, random::PieceKey};
    let name = "piece.bad_magic";
    let change = source(name)?;
    let fixture = txt(change, "fixture")?;
    let input = source(fixture)?;
    let mut wire = expected(fixture)?;
    flip(&mut wire, change)?;
    assert!(flag(change, "refresh_hash")?);
    let key = PieceKey::parse(&expected(txt(input, "key")?)?)?;
    let record = PieceRecord::new(blake3::hash(&wire), wire.len() as u64, 1, key)?;
    let scratch = tempfile::tempdir()?;
    let backup = BackupId::parse(&expected("backup_id")?)?;
    assert_refused(
        record.open_piece(&wire, &backup, scratch.path()),
        txt(target(name)?, "refuse")?,
        name,
    )
}

#[test]
fn piece_inner_refusal_vectors() -> TestResult {
    let scratch = tempfile::tempdir()?;
    let scratch = scratch.path();
    let backup = BackupId::parse(&expected("backup_id")?)?;
    let aad = StreamContext::Piece(&backup).associated_data();
    for (name, reason) in [
        ("piece.bad_aead", "frame authentication failed"),
        ("piece.bad_pad", "invalid inner frame padding"),
        ("piece.bad_zstd", "bytes follow the zstd frame"),
    ] {
        let change = source(name)?;
        let fixture = txt(change, "fixture")?;
        let input = source(fixture)?;
        let key = expected(txt(input, "key")?)?;
        let key = bytes(&key)?;
        let mut wire = expected(fixture)?;
        if change.get("offset").is_some() {
            flip(&mut wire, change)?;
            wire.drain(..9);
        } else {
            let body = wire.get(9..).ok_or("piece body")?;
            let mut framed = collect(opened(body, key, &aad, scratch)?)?;
            let coded_len = usize::try_from(u64::from_be_bytes(*field(&framed, 0)?))?;
            if let Some(pad_byte) = change.get("pad_byte") {
                assert!(8 + coded_len < framed.len(), "{name}");
                *framed.last_mut().ok_or("piece padding")? =
                    u8::try_from(pad_byte.as_u64().ok_or("piece pad byte")?)?;
            } else {
                assert!(flag(change, "zstd_trailing")?, "{name}");
                let mut coded = framed.get(8..8 + coded_len).ok_or("piece zstd")?.to_vec();
                coded.push(0);
                framed = wrap_inner(&coded)?;
            }
            wire = sealed(&framed, key, &aad)?;
        }
        let plain = expected(txt(input, "image")?)?;
        assert_refused(
            open_inner(
                &wire,
                key,
                &aad,
                2 * 1024 * 1024,
                plain.len() as u64,
                scratch,
            ),
            reason,
            name,
        )?;
    }
    Ok(())
}

#[test]
fn manifest_inner_vectors() -> TestResult {
    let scratch = tempfile::tempdir()?;
    let scratch = scratch.path();
    let backup = BackupId::parse(&expected("backup_id")?)?;
    let manifest = expected("manifest")?;
    let input = source("manifest")?;
    let destination = DestinationId::parse(&bin(input, "dest")?)?;
    let generation = Generation::new(number(input, "gen")?)?;
    let slots = get(input, "slots")?
        .as_array()
        .ok_or("fixture slots")?
        .len();
    let extent_offset = 74 + 1241 * slots;
    let names_length = u64::from_be_bytes(*field(&manifest, extent_offset)?);
    let (names, content) = manifest
        .get(extent_offset + 8..)
        .ok_or("manifest body")?
        .split_at_checked(usize::try_from(names_length)?)
        .ok_or("part extents")?;
    for (kind, body, context) in [
        (
            "names",
            names,
            StreamContext::NamesManifest(&backup, &destination, generation),
        ),
        (
            "content",
            content,
            StreamContext::ContentManifest(&backup, &destination, generation),
        ),
    ] {
        let key = expected(&format!("manifest.{kind}_key"))?;
        let key = bytes(&key)?;
        let aad = context.associated_data();
        let plain = expected(&format!("map.{kind}"))?;
        let stage = open_inner(body, key, &aad, 1 << 40, plain.len() as u64, scratch)?;
        assert_eq!(collect(stage)?, plain);
        let framed = collect(opened(body, key, &aad, scratch)?)?;
        assert_eq!(sealed(&framed, key, &aad)?, body, "manifest {kind}");
    }

    let content_key = expected("manifest.content_key")?;
    let content_aad = StreamContext::ContentManifest(&backup, &destination, generation);
    let change = source("manifest.bad_stream")?;
    let mut damaged = expected(txt(change, "fixture")?)?;
    flip(&mut damaged, change)?;
    assert_refused(
        open_inner(
            damaged
                .get(extent_offset + 8 + names.len()..)
                .ok_or("content body")?,
            bytes(&content_key)?,
            &content_aad.associated_data(),
            1 << 40,
            1 << 40,
            scratch,
        ),
        "frame authentication failed",
        "manifest.bad_stream",
    )?;

    let change = source("manifest.bad_salt")?;
    let mut damaged = expected(txt(change, "fixture")?)?;
    flip(&mut damaged, change)?;
    assert_eq!(damaged.get(extent_offset..), manifest.get(extent_offset..));
    let salt = ManifestSalt::parse(field::<32>(&damaged, 41)?)?;
    let browse = expected(&format!("{}browse", txt(input, "key_prefix")?))?;
    let key =
        BrowseKey::from_bytes(bytes(&browse)?).manifest_key(&destination, generation, &salt)?;
    let aad = StreamContext::NamesManifest(&backup, &destination, generation);
    assert_refused(
        open_inner(
            names,
            bytes(key.expose_secret())?,
            &aad.associated_data(),
            1 << 40,
            1 << 40,
            scratch,
        ),
        "frame authentication failed",
        "manifest.bad_salt",
    )?;
    Ok(())
}

#[test]
fn export_inner_vectors() -> TestResult {
    const LIMIT: u64 = 1 << 40;
    const HEADER: usize = 1226;
    let scratch = tempfile::tempdir()?;
    let scratch = scratch.path();
    let backup = BackupId::parse(&expected("backup_id")?)?;
    let material = expected("random.export")?;
    let (ident, key) = material.split_at_checked(16).ok_or("export material")?;
    let ident = ExportId::parse(ident)?;
    let aad = StreamContext::Export(&backup, &ident).associated_data();
    let export = expected("local.export")?;
    let plain = bin(source("local.export")?, "plain")?;
    let staged = open_inner(
        export.get(HEADER..).ok_or("export body")?,
        bytes(key)?,
        &aad,
        LIMIT,
        LIMIT,
        scratch,
    )?;
    assert_eq!(collect(staged)?, plain);
    for name in group("export_extent", 2)? {
        let size = number(source(name)?, "file_len")? - HEADER as u64;
        let length = StreamLength::from_sealed(size)?.plain();
        if let Some(expected) = target(name)?.get("plaintext").and_then(Value::as_u64) {
            assert_eq!(length, expected);
            assert_eq!(length, LIMIT);
        } else {
            assert!(length > LIMIT);
        }
    }
    let oversize = bin(source("local.export_output_oversize")?, "wire")?;
    assert_refused(
        open_inner(
            oversize.get(HEADER..).ok_or("export body")?,
            bytes(key)?,
            &aad,
            LIMIT,
            LIMIT,
            scratch,
        ),
        "zstd window or content exceeds its limit",
        "local.export_output_oversize",
    )?;
    Ok(())
}

struct UniqueMap<T>(BTreeMap<String, T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for UniqueMap<T> {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        struct MapVisitor<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for MapVisitor<T> {
            type Value = UniqueMap<T>;

            fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.write_str("an object with unique keys")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
                let mut values = BTreeMap::new();
                while let Some((key, value)) = input.next_entry::<String, T>()? {
                    match values.entry(key) {
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            entry.insert(value);
                        }
                        std::collections::btree_map::Entry::Occupied(entry) => {
                            return Err(A::Error::custom(format!("duplicate key {}", entry.key())));
                        }
                    }
                }
                Ok(UniqueMap(values))
            }
        }
        input.deserialize_map(MapVisitor(PhantomData))
    }
}

#[derive(Deserialize)]
struct Bundle<T> {
    done: UniqueMap<T>,
}

#[derive(Deserialize)]
struct Omissions {
    original_names_sha256: String,
    omissions: UniqueMap<Vec<String>>,
}

fn bundles<T: for<'de> Deserialize<'de>>() -> TestResult<[Bundle<T>; 3]> {
    Ok([
        serde_json::from_str(include_str!("../../../tests/fixtures/format1/vectors.json"))?,
        serde_json::from_str(include_str!("../../../tests/fixtures/format1/sqlite.json"))?,
        serde_json::from_str(include_str!("../../../tests/fixtures/format1/codecs.json"))?,
    ])
}

fn omissions() -> TestResult<Omissions> {
    Ok(serde_json::from_str(include_str!(
        "../../../tests/fixtures/format1/omissions.json"
    ))?)
}

fn accounted_names<'a, T>(bundles: &'a [Bundle<T>], inventory: &'a Omissions) -> BTreeSet<&'a str> {
    for reason in inventory.omissions.0.keys() {
        assert!(!reason.trim().is_empty(), "missing reason for omissions");
    }
    let mut names = BTreeSet::new();
    for name in bundles
        .iter()
        .flat_map(|bundle| bundle.done.0.keys())
        .chain(inventory.omissions.0.values().flatten())
    {
        assert!(names.insert(name.as_str()), "duplicate vector name {name}");
    }
    names
}

#[test]
fn fixtures_account_for_every_vector() -> TestResult {
    let inventory = omissions()?;
    let bundles = bundles::<serde::de::IgnoredAny>()?;
    let mut digest = Sha256::new();
    for name in accounted_names(&bundles, &inventory) {
        digest.update(name.as_bytes());
        digest.update(b"\n");
    }
    assert_eq!(
        hex::encode(digest.finalize()),
        inventory.original_names_sha256,
        "bundled and explicitly omitted names must account for the original vectors"
    );
    Ok(())
}

#[test]
#[ignore = "requires BACKUP_FORMAT1_ORIGINAL_VECTORS pointing to the format draft"]
fn fixtures_match_original_subset() -> TestResult {
    let path = std::env::var_os("BACKUP_FORMAT1_ORIGINAL_VECTORS")
        .ok_or("set BACKUP_FORMAT1_ORIGINAL_VECTORS to the original vector path")?;
    let original: Value = serde_json::from_reader(std::fs::File::open(path)?)?;
    for field in ["format", "hex", "inputs"] {
        assert_eq!(get(vectors()?, field)?, get(&original, field)?, "{field}");
    }
    let original = get(&original, "done")?
        .as_object()
        .ok_or("original vectors")?;
    let bundles = bundles::<Value>()?;
    for bundle in &bundles {
        for (name, value) in &bundle.done.0 {
            assert_eq!(Some(value), original.get(name), "{name}");
        }
    }
    let original_names: BTreeSet<_> = original.keys().map(String::as_str).collect();
    let inventory = omissions()?;
    let accounted = accounted_names(&bundles, &inventory);
    assert!(
        accounted == original_names,
        "missing names: {:?}; unknown names: {:?}",
        original_names.difference(&accounted),
        accounted.difference(&original_names),
    );
    Ok(())
}
