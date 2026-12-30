use serde_json::Value;

use super::{
    TestResult, bin, flag, get, hex, number, source,
    streams::{collect, open_inner, opened, sealed},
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
    tree::{ChunkIdKey, Codec, DestinationId, ExportId, Generation, KeyIdent, PackKey},
};

fn expected(name: &str) -> TestResult<Vec<u8>> {
    hex(target(name)?)
}

fn fixture_hash(input: &Value, name: &str) -> TestResult<blake3::Hash> {
    Ok(blake3::Hash::from_bytes(*bytes(&bin(input, name)?)?))
}

fn stream_case(name: &str) -> TestResult<(Vec<u8>, [u8; 32], Vec<u8>)> {
    let from = source(name)?;
    let key = *bytes(&expected(txt(from, "key")?)?)?;
    let aad = bin(from, "aad")?;
    Ok((sealed(&bin(from, "plaintext")?, &key, &aad)?, key, aad))
}

fn flip(input: &mut [u8], change: &Value) -> TestResult {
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
            collect(opened(&wire, &key, &aad)?)?,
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
        assert!(opened(&wire, &key, &aad).is_err(), "{name}");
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
fn piece_and_manifest_inner_vectors() -> TestResult {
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
        )?;
        assert_eq!(collect(decoded)?, plain);
    }
    for label in ["window", "dictionary"] {
        let input = source(&format!("zstd.{label}"))?;
        let wire = bin(input, "wire")?;
        assert_eq!(blake3::hash(&wire), fixture_hash(input, "hash")?);
        let key = blake3::hash(format!("step1 zstd refusal {label}").as_bytes());
        assert!(
            open_inner(
                wire.get(9..).ok_or("piece body")?,
                key.as_bytes(),
                &piece_aad,
                2 * 1024 * 1024,
                4096,
            )
            .is_err()
        );
    }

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
        let plain = expected(&format!("map.{kind}"))?;
        let stage = open_inner(
            body,
            bytes(&key)?,
            &context.associated_data(),
            1 << 40,
            plain.len() as u64,
        )?;
        assert_eq!(collect(stage)?, plain);
    }
    Ok(())
}

#[test]
fn export_inner_vectors() -> TestResult {
    const LIMIT: u64 = 1 << 40;
    const HEADER: usize = 1226;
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
    assert!(
        open_inner(
            oversize.get(HEADER..).ok_or("export body")?,
            bytes(key)?,
            &aad,
            LIMIT,
            LIMIT
        )
        .is_err()
    );
    Ok(())
}

#[test]
#[ignore = "requires BACKUP_FORMAT1_ORIGINAL_VECTORS pointing to the format draft"]
fn fixtures_match_original_subset() -> TestResult {
    let original = std::env::var_os("BACKUP_FORMAT1_ORIGINAL_VECTORS")
        .ok_or("set BACKUP_FORMAT1_ORIGINAL_VECTORS to the original vector path")?;
    let original: Value = serde_json::from_reader(std::fs::File::open(original)?)?;
    for field in ["format", "hex", "inputs"] {
        assert_eq!(get(vectors()?, field)?, get(&original, field)?, "{field}");
    }
    let included = get(vectors()?, "done")?
        .as_object()
        .ok_or("bundled vectors")?;
    let original = get(&original, "done")?
        .as_object()
        .ok_or("original vectors")?;
    for (name, value) in included {
        assert_eq!(Some(value), original.get(name), "{name}");
    }
    Ok(())
}
