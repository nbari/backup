use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use shake::Shake128;
use shake::digest::{ExtendableOutput, Update, XofReader};
use x25519_dalek::{PublicKey, StaticSecret};

use super::{TestResult, bin, get, hex, number, source, target, txt, vectors};
use crate::format1::hpke::{labeled_expand, labeled_extract, schedule};
use crate::format1::random::{Kind, draw_for_test};
use crate::format1::tree::KemSeed;
use crate::format1::{bytes, hkdf};

#[test]
fn chacha_and_random_padding() -> TestResult {
    let case = source("published.chacha20")?;
    let key = bin(case, "key_bytes")?;
    let nonce = bin(case, "nonce")?;
    let mut cipher = ChaCha20::new(bytes::<32>(&key)?.into(), bytes::<12>(&nonce)?.into());
    cipher.seek(number(case, "counter")? * 64);
    let mut output = vec![0; usize::try_from(number(case, "length")?)?];
    cipher.apply_keystream(&mut output);
    assert_eq!(output, hex(target("published.chacha20")?)?);
    let case = source("pack.padding_keystream")?;
    let key = hex(target(txt(case, "key")?)?)?;
    let mut cipher = ChaCha20::new(bytes::<32>(&key)?.into(), (&[0; 12]).into());
    let mut output = vec![0; usize::try_from(number(case, "length")?)?];
    cipher.apply_keystream(&mut output);
    assert_eq!(output, hex(target("pack.padding_keystream")?)?);
    let case = source("piece.content.key")?;
    let draw = bin(get(vectors()?, "inputs")?, txt(case, "key")?)?;
    assert_eq!(
        draw_for_test(Kind::PieceKey, &draw)?,
        hex(target("piece.content.key")?)?
    );
    let case = source("published.aead")?;
    let cipher = ChaCha20Poly1305::new(bytes::<32>(&bin(case, "key")?)?.into());
    let nonce = bin(case, "nonce")?;
    let aad = bin(case, "aad")?;
    let msg = bin(case, "plaintext")?;
    let cipher_text = cipher
        .encrypt(
            bytes::<12>(&nonce)?.into(),
            Payload {
                msg: &msg,
                aad: &aad,
            },
        )
        .map_err(|_| "AEAD vector")?;
    assert_eq!(cipher_text, hex(target("published.aead")?)?);
    Ok(())
}

#[test]
fn additional_xwing_and_hpke_base_anchors() -> TestResult {
    let suite = b"HPKE\x64\x7a\x00\x01\x00\x03";
    for name in ["published.xwing_circl", "published.hpke_xwing_base"] {
        let case = source(name)?;
        let expected = target(name)?;
        let seed = KemSeed::from_bytes(bytes(&bin(case, "seed")?)?);
        let key = seed.public_key()?;
        let (enc, secret) = key.encapsulate_with_coins(bytes(&bin(case, "coins")?)?)?;
        assert_eq!(
            blake3::hash(key.as_bytes()).as_bytes().as_slice(),
            bin(expected, "public_hash")?
        );
        assert_eq!(
            blake3::hash(enc.as_bytes()).as_bytes().as_slice(),
            bin(expected, "enc_hash")?
        );
        assert_eq!(secret.bytes().as_slice(), bin(expected, "shared_secret")?);
        assert!(seed.decapsulate(&enc)?.matches(&secret));
        if name == "published.hpke_xwing_base" {
            let info = bin(case, "info")?;
            let state = schedule(suite, secret.bytes(), &info, 0, b"", b"")?;
            assert_eq!(state.key.as_ref(), bin(expected, "key")?);
            assert_eq!(state.nonce.as_ref(), bin(expected, "nonce")?);
            let id_hash = labeled_extract(suite, b"", b"psk_id_hash", b"")?;
            let info_hash = labeled_extract(suite, b"", b"info_hash", &info)?;
            let context = [&[0], id_hash.as_ref(), info_hash.as_ref()].concat();
            let extracted = labeled_extract(suite, secret.bytes(), b"secret", b"")?;
            let exporter = labeled_expand::<32>(suite, extracted.as_ref(), b"exp", &context)?;
            assert_eq!(exporter.as_ref(), bin(expected, "exporter_secret")?);
            let cipher = ChaCha20Poly1305::new((&*state.key).into());
            let aad = bin(case, "aad")?;
            let msg = bin(case, "plain")?;
            assert_eq!(
                cipher
                    .encrypt(
                        (&*state.nonce).into(),
                        Payload {
                            msg: &msg,
                            aad: &aad
                        }
                    )
                    .map_err(|_| "HPKE anchor")?,
                bin(expected, "ciphertext")?
            );
        }
    }
    Ok(())
}

#[test]
fn rfc9180_base_sequence_anchor() -> TestResult {
    let case = source("published.hpke_rfc9180_base")?;
    let expected = target("published.hpke_rfc9180_base")?;
    let sk = StaticSecret::from(*bytes(&bin(case, "recipient_sk")?)?);
    let pk = PublicKey::from(&sk);
    assert_eq!(pk.as_bytes().as_slice(), bin(case, "recipient_pk")?);
    let enc = PublicKey::from(*bytes(&bin(case, "enc")?)?);
    let dh = sk.diffie_hellman(&enc);
    let kem_suite = b"KEM\x00\x20";
    let prk = labeled_extract(kem_suite, b"", b"eae_prk", dh.as_bytes())?;
    let mut shared = [0; 32];
    hkdf::expand(
        prk.as_ref(),
        &[
            &32u16.to_be_bytes(),
            b"HPKE-v1",
            kem_suite,
            b"shared_secret",
            enc.as_bytes(),
            pk.as_bytes(),
        ],
        &mut shared,
    )?;
    assert_eq!(shared.as_slice(), bin(expected, "shared_secret")?);
    let state = schedule(
        b"HPKE\x00\x20\x00\x01\x00\x03",
        &shared,
        &bin(case, "info")?,
        0,
        b"",
        b"",
    )?;
    let cipher = ChaCha20Poly1305::new((&*state.key).into());
    let mut random = Shake128::default().finalize_xof();
    let mut aggregate = Shake128::default();
    assert_eq!(number(case, "iterations")?, 1000);
    for seq in 0..1000u128 {
        let mut length = [0u8; 1];
        random.read(&mut length);
        let [aad_len] = length;
        let mut aad = vec![0; usize::from(aad_len)];
        random.read(&mut aad);
        random.read(&mut length);
        let [msg_len] = length;
        let mut msg = vec![0; usize::from(msg_len)];
        random.read(&mut msg);
        let mut nonce = *state.nonce;
        for (a, b) in nonce.iter_mut().zip(seq.to_be_bytes().iter().skip(4)) {
            *a ^= b;
        }
        let wire = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: &msg,
                    aad: &aad,
                },
            )
            .map_err(|_| "HPKE sequence anchor")?;
        aggregate.update(&wire);
    }
    let mut output = [0; 16];
    aggregate.finalize_xof().read(&mut output);
    assert_eq!(output.as_slice(), bin(expected, "enc_aggregate")?);
    Ok(())
}
