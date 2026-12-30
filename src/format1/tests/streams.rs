use std::io::{self, Read};

use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{Aead, Payload},
};
use rand::{Rng, RngExt, SeedableRng, rngs::StdRng};

use super::TestResult;
use crate::format1::{
    chunk::MAX_CHUNK_LEN,
    inner_frame::InnerFrame,
    padding::padme,
    sealed_stream::{self, StagedPlaintext, StreamContext, StreamLength},
    sign::BackupId,
};

const KEY: [u8; 32] = [17; 32];
const AAD: &[u8] = b"test stream";
const FRAME: usize = 65_536;

pub(super) fn collect(staged: StagedPlaintext) -> TestResult<Vec<u8>> {
    let mut checked = Vec::new();
    let mut verified = staged.verify(|reader| {
        reader.read_to_end(&mut checked)?;
        Ok(())
    })?;
    let mut result = Vec::new();
    verified.read_to_end(&mut result)?;
    assert_eq!(result, checked);
    Ok(result)
}

pub(super) fn sealed(plain: &[u8], key: &[u8; 32], aad: &[u8]) -> TestResult<Vec<u8>> {
    let mut wire = Vec::new();
    let length = StreamLength::from_plain(plain.len() as u64)?;
    sealed_stream::seal(plain, &mut wire, length, key, aad)?;
    assert_eq!(wire.len() as u64, length.sealed());
    Ok(wire)
}

pub(super) fn opened(wire: &[u8], key: &[u8; 32], aad: &[u8]) -> io::Result<StagedPlaintext> {
    sealed_stream::open(
        wire,
        StreamLength::from_sealed(wire.len() as u64)?,
        key,
        aad,
    )
}

pub(super) fn open_inner(
    wire: &[u8],
    key: &[u8; 32],
    aad: &[u8],
    framed_limit: u64,
    output_limit: u64,
) -> io::Result<StagedPlaintext> {
    let length = StreamLength::from_sealed(wire.len() as u64)?;
    InnerFrame::open(wire, length, key, aad, framed_limit, output_limit)
}

fn reference_frames(plain: &[u8]) -> TestResult<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(&KEY.into());
    let mut out = Vec::new();
    let mut frames = plain.chunks(FRAME).peekable();
    let mut index = 0u128;
    loop {
        let data = frames.next().unwrap_or_default();
        let last = frames.peek().is_none();
        let full_nonce = ((index << 8) | u128::from(last)).to_be_bytes();
        let (_, nonce) = full_nonce.split_at(4);
        let nonce = <[u8; 12]>::try_from(nonce)?;
        out.extend(
            cipher
                .encrypt(
                    &nonce.into(),
                    Payload {
                        msg: data,
                        aad: AAD,
                    },
                )
                .map_err(|_| "reference encryption failed")?,
        );
        if last {
            return Ok(out);
        }
        index += 1;
    }
}

struct ShortReads<'a>(&'a [u8]);

impl Read for ShortReads<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let count = bytes.len().min(1049);
        self.0
            .read(bytes.get_mut(..count).ok_or(io::ErrorKind::InvalidInput)?)
    }
}

#[test]
fn stream_borders_and_reference() -> TestResult {
    let mut random = StdRng::seed_from_u64(5251);
    let sizes: Vec<_> = (0..20).map(|_| random.random_range(0..3 * FRAME)).collect();
    for size in [0, 1, FRAME - 1, FRAME, FRAME + 1, 2 * FRAME, MAX_CHUNK_LEN]
        .into_iter()
        .chain(sizes)
    {
        let mut plain = vec![0; size];
        random.fill_bytes(&mut plain);
        let wire = sealed(&plain, &KEY, AAD)?;
        assert_eq!(wire, reference_frames(&plain)?);
        let length = StreamLength::from_sealed(wire.len() as u64)?;
        assert_eq!(length.plain(), size as u64);
        let opened = sealed_stream::open(ShortReads(&wire), length, &KEY, AAD)?;
        assert_eq!(collect(opened)?, plain);
        let mut short_read_wire = Vec::new();
        sealed_stream::seal(ShortReads(&plain), &mut short_read_wire, length, &KEY, AAD)?;
        assert_eq!(short_read_wire, wire);
    }
    assert!(StreamLength::from_plain(u64::MAX).is_err());
    for tail in 1..=16 {
        assert!(StreamLength::from_sealed(65_552 + tail).is_err());
    }
    Ok(())
}

pub(super) fn corrupt_every_bit(mut small: Vec<u8>, mut refuses: impl FnMut(&[u8]) -> bool) {
    for index in 0..small.len() {
        for bit in 0..8 {
            if let Some(byte) = small.get_mut(index) {
                *byte ^= 1 << bit;
            }
            assert!(refuses(&small), "byte {index}, bit {bit}");
            if let Some(byte) = small.get_mut(index) {
                *byte ^= 1 << bit;
            }
        }
        assert!(
            small.get(..index).is_some_and(&mut refuses),
            "truncation {index}"
        );
    }
    for extra in 0..=255 {
        small.push(extra);
        assert!(refuses(&small), "extension {extra}");
        small.pop();
    }
}

#[test]
fn stream_needs_all_tags_exact_extent_and_the_object_check() -> TestResult {
    let plain = b"tiny";
    let wire = sealed(plain, &KEY, AAD)?;
    let length = StreamLength::from_plain(plain.len() as u64)?;
    corrupt_every_bit(wire.clone(), |bytes| {
        sealed_stream::open(bytes, length, &KEY, AAD).is_err() && opened(bytes, &KEY, AAD).is_err()
    });
    let backup = BackupId::parse(&[1; 32])?;
    let wrong_backup = BackupId::parse(&[2; 32])?;
    let aad = StreamContext::Piece(&backup).associated_data();
    let wrong_aad = StreamContext::Piece(&wrong_backup).associated_data();
    let bound = sealed(plain, &KEY, &aad)?;
    assert!(opened(&bound, &KEY, &wrong_aad).is_err());
    assert!(opened(&bound, &[2; 32], &aad).is_err());

    let mut wire = sealed(&vec![1; FRAME + 1], &KEY, AAD)?;
    *wire.last_mut().ok_or("last tag")? ^= 1;
    assert!(opened(&wire, &KEY, AAD).is_err());
    assert!(
        sealed_stream::seal(
            plain.as_slice(),
            io::sink(),
            StreamLength::from_plain(3)?,
            &KEY,
            AAD
        )
        .is_err()
    );
    assert!(
        sealed_stream::seal(
            plain.as_slice(),
            io::sink(),
            StreamLength::from_plain(5)?,
            &KEY,
            AAD
        )
        .is_err()
    );
    let rejected = opened(&bound, &KEY, &aad)?.verify(|reader| {
        let mut actual = Vec::new();
        reader.read_to_end(&mut actual)?;
        assert_eq!(actual, plain);
        Err(io::Error::other("caller rejected object"))
    });
    assert!(rejected.is_err());
    Ok(())
}

// Count powers by shifting, then round by counting which block contains L-1.
fn reference_padding(length: u64) -> u64 {
    let exponent = std::iter::successors(Some(length), |n| Some(n / 2))
        .take_while(|&n| n >= 2)
        .count();
    let used = std::iter::successors(Some(exponent), |n| Some(n / 2))
        .take_while(|&n| n != 0)
        .count();
    if length == 0 {
        return 0;
    }
    let quantum = 2u64.pow(u32::try_from(exponent - used).unwrap_or_default());
    ((length - 1) / quantum + 1) * quantum
}

#[test]
fn every_padme_length_through_the_chunk_limit() -> TestResult {
    for length in 0..=MAX_CHUNK_LEN as u64 {
        assert_eq!(padme(length)?, reference_padding(length), "{length}");
    }
    assert!(padme(u64::MAX).is_err());
    Ok(())
}

pub(super) fn wrap_inner(coded: &[u8]) -> TestResult<Vec<u8>> {
    let mut bytes = (coded.len() as u64).to_be_bytes().to_vec();
    bytes.extend_from_slice(coded);
    bytes.resize(usize::try_from(padme(bytes.len() as u64)?)?, 0);
    Ok(bytes)
}

#[test]
fn checked_inner_framing() -> TestResult {
    for size in [0, 1, 55, FRAME - 1, FRAME, FRAME + 1, MAX_CHUNK_LEN] {
        let plain = vec![4; size];
        let inner = InnerFrame::compress(plain.as_slice())?;
        let len = inner.framed_len();
        let mut wire = Vec::new();
        sealed_stream::seal(
            inner.into_reader(),
            &mut wire,
            StreamLength::from_plain(len)?,
            &KEY,
            AAD,
        )?;
        let decoded = open_inner(&wire, &KEY, AAD, len, size as u64)?;
        assert_eq!(collect(decoded)?, plain);
        assert!(open_inner(&wire, &KEY, AAD, len - 1, size as u64).is_err());
        if size > 0 {
            assert!(open_inner(&wire, &KEY, AAD, len, size as u64 - 1).is_err());
        }
    }
    let coded = zstd::bulk::compress(b"actual inner payload", 3)?;
    let inner = wrap_inner(&coded)?;
    let len = inner.len() as u64;
    for length in [0, 7, len - 1, len + 1] {
        assert!(InnerFrame::decode(inner.as_slice(), length, 100).is_err());
    }
    for cutoff in 0..inner.len() {
        assert!(InnerFrame::decode(inner.get(..cutoff).ok_or("cutoff")?, len, 100).is_err());
    }
    let mut extra = inner.clone();
    extra.push(0);
    assert!(InnerFrame::decode(extra.as_slice(), len, 100).is_err());
    let mut bad_length = inner.clone();
    bad_length
        .first_chunk_mut::<8>()
        .ok_or("inner length")?
        .fill(255);
    assert!(InnerFrame::decode(bad_length.as_slice(), len, 100).is_err());
    let padding = 8 + coded.len();
    assert!(padding < inner.len());
    let mut nonzero = inner;
    *nonzero.get_mut(padding).ok_or("inner pad")? = 1;
    assert!(InnerFrame::decode(nonzero.as_slice(), len, 100).is_err());
    Ok(())
}
