use std::io::{self, Write};

use rand::{Rng, SeedableRng, rngs::StdRng};

use super::{
    TestResult,
    streams::{corrupt_every_bit, reference_frames, wrap_inner},
};
use crate::format1::{
    chunk::{ChunkSealer, Encoding, MAX_CHUNK_LEN, MAX_ENCODING_LEN, seal_payload},
    hpke::{SessionWrap, new_session},
    inner_frame::InnerFrame,
    sign::BackupId,
    tree::{ChunkIdKey, Codec, KeyIdent, PackKey, Root, WrapSecret},
};

const KEY: [u8; 32] = [11; 32];
const NAMING: [u8; 32] = [12; 32];

fn sealer(next: &mut u64) -> TestResult<ChunkSealer<'_>> {
    Ok(ChunkSealer::new(
        KeyIdent::parse(&[0; 16])?,
        PackKey::from_bytes(&KEY),
        next,
    ))
}

#[test]
fn chunk_borders_across_both_codecs() -> TestResult {
    let mut random = StdRng::seed_from_u64(74);
    let mut next = 0;
    let mut writer = sealer(&mut next)?;
    let naming = ChunkIdKey::from_bytes(&NAMING);
    let key = PackKey::from_bytes(&KEY);
    let mut sequence = 0;
    for size in [1, 65_535, 65_536, 65_537, MAX_CHUNK_LEN] {
        let mut plain = vec![1; size];
        for codec in [Codec::Zstd, Codec::Raw] {
            if codec == Codec::Raw {
                random.fill_bytes(&mut plain);
            }
            let sealed = writer.seal(&plain, &naming)?;
            let encoding = sealed.encoding;
            assert_eq!(encoding.sequence, sequence);
            assert_eq!(encoding.codec, if size == 1 { Codec::Raw } else { codec });
            assert!(sealed.bytes.len() <= MAX_ENCODING_LEN);
            if encoding.codec == Codec::Raw {
                let seal_key = key.chunk_seal_key(sequence, &encoding.id, Codec::Raw)?;
                let aad = [encoding.id.as_bytes().as_slice(), &[4, 0]].concat();
                assert_eq!(
                    sealed.bytes,
                    reference_frames(&plain, seal_key.bytes(), &aad)?
                );
            }
            if codec == Codec::Raw && size == MAX_CHUNK_LEN {
                assert_eq!(sealed.bytes.len(), MAX_ENCODING_LEN);
            }
            assert_eq!(
                encoding.open(&sealed.bytes, &key, &naming)?.as_slice(),
                plain
            );
            sequence += 1;
        }
    }
    assert!(writer.seal(&vec![3; MAX_CHUNK_LEN + 1], &naming).is_err());
    assert!(Codec::try_from(2).is_err());
    Ok(())
}

#[test]
fn only_a_fresh_session_can_spend_sequences() -> TestResult {
    let backup = BackupId::parse(&[3; 32])?;
    let mut session = new_session(backup, WrapSecret::from_bytes(&[4; 32]))?;
    let naming = ChunkIdKey::from_bytes(&NAMING);
    let first_ident = {
        let mut first = session.chunk_sealer()?;
        assert!(first.seal(b"", &naming).is_err());
        assert_eq!(first.seal(b"one", &naming)?.encoding.sequence, 1);
        *first.key_ident()
    };
    let mut second = session.chunk_sealer()?;
    assert_ne!(first_ident.as_bytes(), second.key_ident().as_bytes());
    assert_eq!(second.seal(b"two", &naming)?.encoding.sequence, 2);

    let root = Root::from_words(super::vectors::phrase("founder.words")?)?;
    let wrapped = SessionWrap::seal_for(&root.recipient_key()?, &session)?;
    let mut opened = wrapped.open_with_seed(
        &root.kem_seed()?,
        &backup,
        session.ident(),
        &WrapSecret::from_bytes(&[4; 32]),
    )?;
    assert!(opened.chunk_sealer().is_err());
    let wrong_backup = BackupId::parse(&[7; 32])?;
    let seed = root.kem_seed()?;
    assert!(
        wrapped
            .open_with_seed(
                &seed,
                &wrong_backup,
                session.ident(),
                &WrapSecret::from_bytes(&[4; 32])
            )
            .is_err()
    );

    let mut next = i64::MAX.unsigned_abs();
    let mut sealer = sealer(&mut next)?;
    assert_eq!(
        sealer.seal(b"last", &naming)?.encoding.sequence,
        i64::MAX.unsigned_abs()
    );
    assert!(sealer.seal(b"no sequence", &naming).is_err());
    assert!(sealer.seal(b"still exhausted", &naming).is_err());
    Ok(())
}

fn rejected(error: io::Result<impl Sized>, expected: &str) -> TestResult {
    let error = error.err().ok_or("accepted invalid chunk")?;
    assert_eq!(error.to_string(), expected);
    Ok(())
}

#[test]
fn chunk_mutations_and_binding_order() -> TestResult {
    let mut next = 0;
    let naming = ChunkIdKey::from_bytes(&NAMING);
    let key = PackKey::from_bytes(&KEY);
    let sealed = sealer(&mut next)?.seal(b"tiny chunk", &naming)?;
    let info = sealed.encoding;
    let bytes = &sealed.bytes;
    corrupt_every_bit(bytes.clone(), |input| {
        info.open(input, &key, &naming).is_err()
    });
    assert!(
        Encoding {
            sealed_len: MAX_ENCODING_LEN + 1,
            ..info
        }
        .open(&vec![0; MAX_ENCODING_LEN + 1], &key, &naming)
        .is_err()
    );

    let bad_id = blake3::hash(b"bad id");
    let wrong_fields = [
        Encoding {
            sequence: 1,
            ..info
        },
        Encoding { id: bad_id, ..info },
        Encoding {
            codec: Codec::Zstd,
            ..info
        },
    ];
    for wrong in wrong_fields {
        rejected(
            wrong.open(bytes, &key, &naming),
            "frame authentication failed",
        )?;
    }
    let mut tampered = bytes.clone();
    *tampered.last_mut().ok_or("tag")? ^= 1;
    rejected(
        wrong_fields
            .first()
            .ok_or("wrong sequence")?
            .open(&tampered, &key, &naming),
        "chunk encoding hash does not match",
    )?;
    rejected(
        Encoding {
            hash: blake3::hash(&tampered),
            ..info
        }
        .open(&tampered, &key, &naming),
        "frame authentication failed",
    )?;
    rejected(
        info.open(bytes, &PackKey::from_bytes(&[13; 32]), &naming),
        "frame authentication failed",
    )?;
    rejected(
        Encoding {
            plain_len: 11,
            ..info
        }
        .open(bytes, &key, &naming),
        "decoded chunk length does not match",
    )?;
    rejected(
        info.open(bytes, &key, &ChunkIdKey::from_bytes(&[14; 32])),
        "keyed chunk ID does not match",
    )?;
    Ok(())
}

fn compress_with_flags(input: &[u8], content_size: bool, checksum: bool) -> TestResult<Vec<u8>> {
    let mut writer = zstd::stream::write::Encoder::new(Vec::new(), 3)?;
    writer.set_pledged_src_size(Some(input.len() as u64))?;
    writer.include_contentsize(content_size)?;
    writer.include_checksum(checksum)?;
    writer.write_all(input)?;
    Ok(writer.finish()?)
}

// One last RLE block with an explicit window and an optional one-byte dictionary ID.
fn rle_frame(window: u8, dictionary: Option<u8>) -> Vec<u8> {
    let mut bytes = vec![
        0x28,
        0xb5,
        0x2f,
        0xfd,
        u8::from(dictionary.is_some()),
        window,
    ];
    bytes.extend(dictionary);
    bytes.extend([3, 0x20, 0, b'a']);
    bytes
}

fn read_zstd_chunk(
    coded: &[u8],
    expected: &[u8],
) -> TestResult<io::Result<zeroize::Zeroizing<Vec<u8>>>> {
    let key = PackKey::from_bytes(&KEY);
    let naming = ChunkIdKey::from_bytes(&NAMING);
    let id = naming.identify(expected);
    let mut wire = coded.to_vec();
    seal_payload(&mut wire, &key, 0, &id, Codec::Zstd)?;
    let record = Encoding {
        id,
        sequence: 0,
        codec: Codec::Zstd,
        plain_len: expected.len(),
        sealed_len: wire.len(),
        hash: blake3::hash(&wire),
    };
    Ok(record.open(&wire, &key, &naming))
}

#[test]
fn both_zstd_readers_enforce_the_wire_rules_and_output_bounds() -> TestResult {
    let plain = vec![b'a'; 1024];
    let valid = compress_with_flags(&plain, true, true)?;
    let mut bad_checksum = valid.clone();
    *bad_checksum.last_mut().ok_or("checksum")? ^= 1;
    let no_size_bomb = compress_with_flags(&vec![b'a'; 2 * MAX_CHUNK_LEN], false, false)?;
    let declared_bomb = compress_with_flags(&vec![b'a'; 2 * MAX_CHUNK_LEN], true, false)?;
    let mut trailing = valid.clone();
    trailing.push(0);
    let concatenated = [valid.as_slice(), &valid].concat();
    let skippable = vec![0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0];

    let scratch = tempfile::tempdir()?;
    for coded in [
        valid.clone(),
        rle_frame(0x68, None),
        rle_frame(0x68, Some(0)),
    ] {
        assert_eq!(read_zstd_chunk(&coded, &plain)??.as_slice(), plain);
        let inner = wrap_inner(&coded)?;
        let out = InnerFrame::decode(
            inner.as_slice(),
            inner.len() as u64,
            plain.len() as u64,
            scratch.path(),
        )?;
        assert_eq!(super::streams::collect(out)?, plain);
    }
    for coded in [
        bad_checksum,
        no_size_bomb,
        declared_bomb,
        trailing,
        concatenated,
        skippable,
        rle_frame(0x69, None),
        rle_frame(0x68, Some(1)),
        valid
            .get(..valid.len() - 1)
            .ok_or("truncated frame")?
            .to_vec(),
    ] {
        assert!(read_zstd_chunk(&coded, &plain)?.is_err(), "{coded:02x?}");
        let inner = wrap_inner(&coded)?;
        assert!(
            InnerFrame::decode(
                inner.as_slice(),
                inner.len() as u64,
                plain.len() as u64,
                scratch.path(),
            )
            .is_err()
        );
    }

    let short = b"a";
    let longer = zstd::bulk::compress(short, 3)?;
    rejected(
        read_zstd_chunk(&longer, short)?,
        "zstd chunk encoding is not shorter than raw",
    )?;
    Ok(())
}
