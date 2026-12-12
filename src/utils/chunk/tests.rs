use super::*;
use crate::utils::crypto::content_key_aad;
use hex::FromHex;
use rand::{SeedableRng, rngs::StdRng};

const NAMING: [u8; 32] = [11; 32];
const PACK: [u8; 32] = [29; 32];
const KEY_ID: KeyId = *b"fixed pack key!!";
const RAW: &[u8] = b"raw bytes";

fn key() -> PackKey {
    PackKey {
        bytes: Zeroizing::new(PACK),
        id: KEY_ID,
    }
}

fn sealer() -> Sealer {
    Sealer {
        key: key(),
        next: 0,
        compressor: None,
    }
}

#[test]
fn chunk_keys_are_the_known_answers() {
    for (seq, expected) in [
        (
            0,
            "1288a181088470a585fe2f43496829e5d87442a0df8bf5ff942fe206578d6c53",
        ),
        (
            1,
            "ccab4f1225b45d63d13d6b07966c670c608552799f5d5d9e81cd188c8ef90796",
        ),
        (
            1 << 32,
            "3e67214994be5e3dc64910f1fc9540af933fb4f8301f534009f6e64c4351af6c",
        ),
    ] {
        assert_eq!(
            hex::encode(key().chunk_key(seq).as_ref()),
            expected,
            "{seq}"
        );
    }
}

#[test]
fn known_encodings_open_with_the_fixed_recipient() -> Result<()> {
    const RAW_ENCODING: &str = "030029ee156f32890a34cb7d170b513daf3dd7269894ff8419069f";
    const ZSTD_ENCODING: &str = "030132b6435221dc4d55751bc625610c556a29fd88861d31666a3eb81a7d0546bb20df8d4c462cf24cb95f465e3a98c6de";
    let wrapped = PackKeyWrap {
        key_id: KEY_ID,
        // Independent X25519, HKDF and AEAD with ephemeral secret 41…41
        // and nonce 43…43 (decimal byte values).
        wrapped: hex::decode(
            "022b2b2b2b2b2b2b2b2b2b2b2b3ea8186229fda13c5f15532d38165811d75338447b70410cb23cab476420ecee184d2a2880bd61cf0cb9ba4bf8306ff6",
        )?,
        ephemeral_public_key: <[u8; 32]>::from_hex(
            "17d7e2acd30bf5e19d861ae80988d17fae8f662f5d80b0053f6cc73cdab1d264",
        )?,
    };
    let key = PackKey::unwrap(&wrapped, &StaticSecret::from([37; 32]))?;
    let compressed = b"chunk format\n".repeat(1024);
    for (seq, plain, vector, len, digest) in [
        (
            0,
            RAW,
            RAW_ENCODING,
            27,
            "53a77283281bf0e725ad3e386ac1bd9019af8b29ecd0453ba9073bff1543718d",
        ),
        (
            1,
            &compressed,
            ZSTD_ENCODING,
            49,
            "1fed1003f1f64af58084450c9bc1acf0062deb58da373fa91f391b7af041597a",
        ),
    ] {
        let encoding = hex::decode(vector)?;
        let opened = key.open(
            seq,
            &NAMING,
            ChunkHash::of(plain, &NAMING),
            plain.len(),
            &encoding,
        )?;
        assert_eq!(opened.plaintext.as_slice(), plain);
        assert_eq!(
            opened.digest,
            BlobDigest {
                len,
                hash: <[u8; 32]>::from_hex(digest)?
            }
        );
    }
    // zstd encoders may change their output, but the raw writer is exact.
    let raw = sealer().seal(RAW, &NAMING)?;
    assert_eq!(raw.codec, CODEC_RAW);
    assert_eq!(raw.key_id, KEY_ID);
    assert_eq!(hex::encode(raw.encoding), RAW_ENCODING);
    Ok(())
}

/// A raw chunk of several frames (incompressible bytes of a fixed seed) is
/// pinned by the digest of its encoding: the counter and the last flag of
/// every frame, not only of a single one.
#[test]
fn a_known_encoding_of_several_frames_is_pinned() -> Result<()> {
    let mut chunk = vec![0; 3 * FRAME_LEN + 17];
    blake3::Hasher::new()
        .update(b"several frames")
        .finalize_xof()
        .fill(&mut chunk);
    let sealed = sealer().seal(&chunk, &NAMING)?;
    assert_eq!(sealed.codec, CODEC_RAW);
    assert_eq!(
        hex::encode(sealed.digest.hash),
        "13c9bf9ca54f92930bafc74fc64564cec05baa2401e2d4ce6f54ac2548c120ff"
    );
    let opened = key().open(0, &NAMING, sealed.hash, chunk.len(), &sealed.encoding)?;
    assert_eq!(opened.plaintext.as_slice(), chunk.as_slice());
    Ok(())
}

#[test]
fn recipient_wraps_bind_key_kind_and_identifier() -> Result<()> {
    let secret = StaticSecret::from([37; 32]);
    let recipient = PublicKey::from(&secret);
    let sealer = sealer();
    let wrap = sealer.wrap_key(&recipient)?;
    let pack_aad = [b"backup pack key v1".as_slice(), KEY_ID.as_slice()].concat();
    let opened = unwrap_key(
        &wrap.wrapped,
        &wrap.ephemeral_public_key,
        &secret,
        &pack_aad,
    )?;
    assert_eq!(opened.as_slice(), PACK);
    let content_aad = content_key_aad("test content");
    assert!(
        unwrap_key(
            &wrap.wrapped,
            &wrap.ephemeral_public_key,
            &secret,
            &content_aad
        )
        .is_err()
    );
    let (wrapped, ephemeral_public_key) = encrypt(&PACK, &recipient, &content_aad)?;
    assert!(
        PackKey::unwrap(
            &PackKeyWrap {
                key_id: KEY_ID,
                wrapped,
                ephemeral_public_key
            },
            &secret
        )
        .is_err()
    );
    let mut relabeled = wrap;
    relabeled.key_id = [0; 16];
    assert!(PackKey::unwrap(&relabeled, &secret).is_err());
    Ok(())
}

#[test]
fn sequences_are_burned_on_error_and_stop_before_wraparound() -> Result<()> {
    let mut sealer = Sealer::new();
    assert_eq!(sealer.seal(RAW, &NAMING)?.seq, 0);
    assert!(sealer.seal(b"", &NAMING).is_err());
    assert_eq!(sealer.seal(RAW, &NAMING)?.seq, 2);
    sealer.next = u64::MAX - 1;
    assert_eq!(sealer.seal(RAW, &NAMING)?.seq, u64::MAX - 1);
    assert!(sealer.seal(RAW, &NAMING).is_err());
    assert!(sealer.seal(RAW, &NAMING).is_err());
    Ok(())
}

#[test]
fn every_byte_and_every_truncation_of_an_encoding_is_checked() -> Result<()> {
    let sealed = sealer().seal(RAW, &NAMING)?;
    let key = key();
    let open = |encoding: &[u8]| key.open(sealed.seq, &NAMING, sealed.hash, RAW.len(), encoding);
    assert_eq!(open(&sealed.encoding)?.plaintext.as_slice(), RAW);
    for offset in 0..sealed.encoding.len() {
        let mut changed = sealed.encoding.clone();
        let byte = changed
            .get_mut(offset)
            .ok_or_else(|| anyhow!("missing byte"))?;
        *byte ^= 1;
        assert!(open(&changed).is_err(), "changed byte {offset}");
        let short = sealed
            .encoding
            .get(..offset)
            .ok_or_else(|| anyhow!("missing prefix"))?;
        assert!(open(short).is_err(), "cut at byte {offset}");
    }
    assert!(
        key.open(
            sealed.seq,
            &NAMING,
            ChunkHash::of(b"other", &NAMING),
            RAW.len(),
            &sealed.encoding
        )
        .is_err()
    );
    assert!(
        key.open(
            sealed.seq,
            &[0; 32],
            sealed.hash,
            RAW.len(),
            &sealed.encoding
        )
        .is_err()
    );
    Ok(())
}

fn framed(payload: &[u8], codec: u8, hash: ChunkHash) -> Result<Vec<u8>> {
    let header = [VERSION, codec];
    seal_chunk_frames(
        payload.to_vec(),
        header,
        &key().chunk_key(0),
        &hash.aad(header),
    )
}

#[test]
fn frames_require_one_last_frame_at_the_end() -> Result<()> {
    let mut content = vec![0; FRAME_LEN + 1];
    StdRng::seed_from_u64(0).fill_bytes(&mut content);
    let sealed = sealer().seal(&content, &NAMING)?;
    assert_eq!(sealed.codec, CODEC_RAW);
    let cut = HEADER_LEN + FRAME_LEN + TAG_LEN;
    let (prefix, tail) = sealed.encoding.split_at(cut);
    let with_extra_frame = [&sealed.encoding, tail].concat();
    let key = key();
    for encoding in [prefix, &with_extra_frame] {
        // Use enough recorded space that the encoded-size bound does not
        // reject the extra bytes before STREAM checks its last frame.
        let error = key
            .open(
                0,
                &NAMING,
                sealed.hash,
                content.len() + tail.len(),
                encoding,
            )
            .err();
        assert_eq!(
            error.as_ref().map(ToString::to_string).as_deref(),
            Some("content decryption failed")
        );
    }
    Ok(())
}

#[test]
fn authenticated_zstd_must_declare_a_bounded_size_and_end_once() -> Result<()> {
    let content = vec![b'a'; 1024];
    let sealed = sealer().seal(&content, &NAMING)?;
    let key = key();
    assert_eq!(sealed.codec, CODEC_ZSTD);
    // The size is present in the bulk compressor's single-segment frame.
    let too_large = key
        .open(0, &NAMING, sealed.hash, 512, &sealed.encoding)
        .err();
    assert_eq!(
        too_large.as_ref().map(ToString::to_string).as_deref(),
        Some("the zstd frame declares more than the recorded length")
    );
    let mut compressor = zstd::bulk::Compressor::new(ZSTD_LEVEL)?;
    compressor.set_parameter(CParameter::WindowLog(10))?;
    let separate_window = compressor.compress(&vec![b'a'; 5000])?;
    let too_large = key
        .open(
            0,
            &NAMING,
            sealed.hash,
            1024,
            &framed(&separate_window, CODEC_ZSTD, sealed.hash)?,
        )
        .err();
    assert_eq!(
        too_large.as_ref().map(ToString::to_string).as_deref(),
        Some("the zstd frame declares more than the recorded length")
    );
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), ZSTD_LEVEL)?;
    encoder.include_contentsize(false)?;
    encoder.write_all(&content)?;
    let compressed = encoder.finish()?;
    let mut oversized_window = compressed.clone();
    *oversized_window
        .get_mut(5)
        .ok_or_else(|| anyhow!("missing window byte"))? = 13 << 3;
    let short = compressed
        .get(..compressed.len() - 1)
        .ok_or_else(|| anyhow!("bad fixture"))?;
    let twice = [&compressed[..], &compressed].concat();
    for (body, size, expected) in [
        (
            compressed.as_slice(),
            512,
            "chunk output exceeds recorded length",
        ),
        (
            oversized_window.as_slice(),
            1024,
            "the zstd frame asks for a window larger than allowed",
        ),
        (short, 1024, "the compressed content does not end"),
        (
            twice.as_slice(),
            1024,
            "something follows the compressed content",
        ),
    ] {
        let encoding = framed(body, CODEC_ZSTD, sealed.hash)?;
        let err = key.open(0, &NAMING, sealed.hash, size, &encoding).err();
        assert_eq!(
            err.as_ref().map(ToString::to_string).as_deref(),
            Some(expected)
        );
    }
    Ok(())
}

#[test]
fn exact_length_and_nonempty_bounds_are_checked() -> Result<()> {
    let sealed = sealer().seal(RAW, &NAMING)?;
    let key = key();
    let err = key
        .open(0, &NAMING, sealed.hash, RAW.len() + 1, &sealed.encoding)
        .err();
    assert_eq!(
        err.as_ref().map(ToString::to_string).as_deref(),
        Some("chunk has the wrong length")
    );
    let empty = ChunkHash::of(b"", &NAMING);
    let encoding = framed(b"", CODEC_RAW, empty)?;
    assert!(key.open(0, &NAMING, empty, 0, &encoding).is_err());
    assert!(
        key.open(0, &NAMING, empty, MAX_CHUNK_LEN + 1, &encoding)
            .is_err()
    );
    assert!(sealer().seal(&vec![0; MAX_CHUNK_LEN + 1], &NAMING).is_err());
    Ok(())
}

#[test]
fn full_size_chunk_round_trips_in_both_codecs() -> Result<()> {
    let mut content = vec![b'x'; MAX_CHUNK_LEN];
    let mut builder = sealer();
    for codec in [CODEC_ZSTD, CODEC_RAW] {
        if codec == CODEC_RAW {
            StdRng::seed_from_u64(1234).fill_bytes(&mut content);
        }
        let sealed = builder.seal(&content, &NAMING)?;
        assert_eq!(sealed.codec, codec);
        let opened = key().open(
            sealed.seq,
            &NAMING,
            sealed.hash,
            content.len(),
            &sealed.encoding,
        )?;
        assert_eq!(opened.plaintext.as_slice(), content);
        assert_eq!(opened.digest, sealed.digest);
    }
    Ok(())
}
