use base64::Engine as _;
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use ed25519_dalek::Signer;
use ml_dsa::{ExpandedSigningKey, Keypair, MlDsa65, Signature, SigningKey, VerifyingKey};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use super::{TestResult, bin, cases, flag, get, hex, number, published, string, txt};
use crate::format1::hpke::{labeled_expand, labeled_extract, schedule};
use crate::format1::kem::{Encapsulation, RecipientKey};
use crate::format1::sign::{CompositeSignature, FounderPublicKey, SigningKeys, verify_for_test};
use crate::format1::text::SecretText;
use crate::format1::tree::KemSeed;
use crate::format1::words::{Entropy, Words, derive_seed, english};
use crate::format1::{bytes, field, hkdf};

#[test]
fn bip39() -> TestResult {
    let fixture = get(published()?, "bip39")?;
    let words = english();
    let mut canonical = words.join("\n");
    canonical.push('\n');
    assert_eq!(
        Sha256::digest(canonical).as_slice(),
        bin(fixture, "english_sha256")?
    );
    for (actual, wanted) in words.iter().zip(cases(fixture, "words", 2048)?) {
        assert_eq!(*actual, string(wanted)?);
    }
    assert_eq!(words.len(), 2048);
    for row in cases(fixture, "vectors", 8)? {
        let values = row.as_array().ok_or("expected a BIP-39 row")?;
        let [entropy, phrase, expected] = values.as_slice() else {
            return Err("wrong BIP-39 row extent".into());
        };
        let words = Words::from_entropy(Entropy::from_bytes(bytes(&hex(entropy)?)?));
        assert_eq!(words.to_text()?.expose(), string(phrase)?);
        let phrase = Words::parse(SecretText::new(string(phrase)?.to_owned()))?;
        assert_eq!(phrase.entropy_for_test().as_slice(), hex(entropy)?);
        assert_eq!(
            derive_seed(phrase.to_text()?.expose(), b"mnemonicTREZOR")
                .bytes()
                .as_slice(),
            hex(expected)?
        );
    }
    Ok(())
}

#[test]
fn blake3_modes() -> TestResult {
    let fixture = get(published()?, "blake3")?;
    let key = txt(fixture, "key")?.as_bytes();
    let context = txt(fixture, "context")?;
    for row in cases(fixture, "cases", 35)? {
        let length = usize::try_from(number(row, "input_len")?)?;
        let input: Vec<_> = (0..251u8).cycle().take(length).collect();
        for (mode, mut hasher) in [
            ("hash", blake3::Hasher::new()),
            ("keyed_hash", blake3::Hasher::new_keyed(bytes(key)?)),
            ("derive_key", blake3::Hasher::new_derive_key(context)),
        ] {
            let expected = bin(row, mode)?;
            let mut output = vec![0; expected.len()];
            hasher.update(&input).finalize_xof().fill(&mut output);
            assert_eq!(output, expected, "{mode} over {length} bytes");
        }
    }
    Ok(())
}

#[test]
#[allow(deprecated)]
fn ml_kem_acvp() -> TestResult {
    use ml_kem::{ExpandedDecapsulationKey, ExpandedKeyEncoding, MlKem768};

    let fixture = get(published()?, "acvp")?;
    for row in cases(fixture, "mlkem_keygen", 4)? {
        let seed = [bin(row, "d")?, bin(row, "z")?].concat();
        let key = DecapsulationKey::from_seed((*bytes::<64>(&seed)?).into());
        assert_eq!(
            key.encapsulation_key().to_bytes().as_slice(),
            bin(row, "ek")?
        );
    }
    for row in cases(fixture, "mlkem_encap", 4)? {
        let public = bin(row, "ek")?;
        let public = EncapsulationKey::new(bytes::<1184>(&public)?.into())?;
        let m = bin(row, "m")?;
        let (ct, secret) = public.encapsulate_deterministic(bytes::<32>(&m)?.into());
        assert_eq!(ct.as_slice(), bin(row, "c")?);
        assert_eq!(secret.as_slice(), bin(row, "k")?);
    }
    for row in cases(fixture, "mlkem_decap", 4)? {
        let expanded = bin(row, "dk")?;
        let expanded: &ExpandedDecapsulationKey<MlKem768> = bytes::<2400>(&expanded)?.into();
        let key = DecapsulationKey::from_expanded_bytes(expanded)?;
        let ct = bin(row, "c")?;
        let ct: &Ciphertext = bytes::<1088>(&ct)?.into();
        assert_eq!(key.decapsulate(ct).as_slice(), bin(row, "k")?);
    }
    for row in cases(fixture, "mlkem_ekcheck", 10)? {
        let key = bin(row, "ek")?;
        assert_eq!(
            EncapsulationKey::new(bytes::<1184>(&key)?.into()).is_ok(),
            flag(row, "passed")?
        );
    }
    Ok(())
}

#[test]
#[allow(deprecated)]
fn ml_dsa_acvp() -> TestResult {
    let fixture = get(published()?, "acvp")?;
    for row in cases(fixture, "mldsa_keygen", 4)? {
        let seed = bin(row, "seed")?;
        let secret = SigningKey::<MlDsa65>::from_seed(bytes::<32>(&seed)?.into());
        assert_eq!(secret.verifying_key().encode().as_slice(), bin(row, "pk")?);
    }
    for row in cases(fixture, "mldsa_siggen", 3)? {
        let key = bin(row, "sk")?;
        let key = ExpandedSigningKey::<MlDsa65>::from_expanded(bytes::<4032>(&key)?.into());
        let message = bin(row, "message")?;
        let ctx = bin(row, "context")?;
        let rnd = bin(row, "rnd")?;
        let domain = [0, u8::try_from(ctx.len())?];
        let signature = key.sign_internal(&[&domain, &ctx, &message], bytes::<32>(&rnd)?.into());
        assert_eq!(signature.encode().as_slice(), bin(row, "signature")?);
    }
    for row in cases(fixture, "mldsa_sigver", 8)? {
        let key = bin(row, "pk")?;
        let key = VerifyingKey::<MlDsa65>::decode(bytes::<1952>(&key)?.into());
        let encoded = bin(row, "signature")?;
        let sig = Signature::<MlDsa65>::decode(bytes::<3309>(&encoded)?.into());
        let message = bin(row, "message")?;
        let ctx = bin(row, "context")?;
        let valid = sig.is_some_and(|sig| key.verify_with_context(&message, &ctx, &sig));
        assert_eq!(valid, flag(row, "testPassed")?);
    }
    Ok(())
}

#[test]
fn x_wing() -> TestResult {
    for case in cases(get(published()?, "xwing")?, "cases", 3)? {
        let seed_bytes = bin(case, "seed")?;
        assert_eq!(seed_bytes, bin(case, "sk")?);
        let seed = KemSeed::from_bytes(bytes(&seed_bytes)?);
        let pk = seed.public_key()?;
        assert_eq!(pk.as_bytes(), bin(case, "pk")?);
        let pk = RecipientKey::parse(pk.as_bytes())?;
        let (enc, shared) = pk.encapsulate_with_coins(bytes(&bin(case, "eseed")?)?)?;
        assert_eq!(enc.as_bytes(), bin(case, "ct")?);
        assert_eq!(shared.bytes().as_slice(), bin(case, "ss")?);
        assert!(shared.matches(&seed.decapsulate(&enc)?));
    }
    Ok(())
}

fn check_hpke(
    case: &Value,
    suite: &[u8],
    shared: &[u8],
    psk: &[u8],
    psk_id: &[u8],
    mode: u8,
) -> TestResult {
    let info = bin(case, "info")?;
    let schedule = schedule(suite, shared, &info, mode, psk, psk_id)?;
    assert_eq!(schedule.key.as_ref(), bin(case, "key")?);
    assert_eq!(schedule.nonce.as_ref(), bin(case, "base_nonce")?);
    let a = labeled_extract(suite, b"", b"psk_id_hash", psk_id)?;
    let b = labeled_extract(suite, b"", b"info_hash", &info)?;
    let context = [&[mode], a.as_ref(), b.as_ref()].concat();
    let secret = labeled_extract(suite, shared, b"secret", psk)?;
    if mode == 1 {
        assert_eq!(context, bin(case, "key_schedule_context")?);
        assert_eq!(secret.as_ref(), bin(case, "secret")?);
    }
    let exporter = labeled_expand::<32>(suite, secret.as_ref(), b"exp", &context)?;
    assert_eq!(exporter.as_ref(), bin(case, "exporter_secret")?);
    let cipher = ChaCha20Poly1305::new((&*schedule.key).into());
    for (seq, enc) in cases(case, "encryptions", 2)?.iter().enumerate() {
        let mut nonce = *schedule.nonce;
        for (a, b) in nonce
            .iter_mut()
            .zip(u128::try_from(seq)?.to_be_bytes().iter().skip(4))
        {
            *a ^= b;
        }
        assert_eq!(nonce.as_slice(), bin(enc, "nonce")?);
        let msg = bin(enc, "pt")?;
        let aad = bin(enc, "aad")?;
        let expected = bin(enc, "ct")?;
        assert_eq!(
            cipher
                .encrypt(
                    (&nonce).into(),
                    Payload {
                        msg: &msg,
                        aad: &aad
                    }
                )
                .map_err(|_| "HPKE seal")?,
            expected
        );
        assert_eq!(
            cipher
                .decrypt(
                    (&nonce).into(),
                    Payload {
                        msg: &expected,
                        aad: &aad
                    }
                )
                .map_err(|_| "HPKE open")?,
            msg
        );
    }
    for export in cases(case, "exports", 2)? {
        let returned_len = usize::try_from(number(export, "L")?)?;
        let context = bin(export, "exporter_context")?;
        let mut output = vec![0; returned_len];
        hkdf::expand(
            exporter.as_ref(),
            &[
                &u16::try_from(returned_len)?.to_be_bytes(),
                b"HPKE-v1",
                suite,
                b"sec",
                &context,
            ],
            &mut output,
        )?;
        assert_eq!(output, bin(export, "exported_value")?);
    }
    Ok(())
}

#[test]
fn hpke_pq_base() -> TestResult {
    let case = get(get(published()?, "hpke_pq")?, "case")?;
    assert_eq!(number(case, "mode")?, 0);
    assert_eq!(number(case, "kem_id")?, 0x647a);
    assert_eq!(number(case, "kdf_id")?, 1);
    assert_eq!(number(case, "aead_id")?, 3);
    let seed = KemSeed::from_bytes(bytes(&bin(case, "skRm")?)?);
    assert_eq!(seed.public_key()?.as_bytes(), bin(case, "pkRm")?);
    let enc = Encapsulation::parse(&bin(case, "enc")?)?;
    let shared = seed.decapsulate(&enc)?;
    assert_eq!(shared.bytes().as_slice(), bin(case, "shared_secret")?);
    let suite = b"HPKE\x64\x7a\x00\x01\x00\x03";
    assert_eq!(suite.as_slice(), bin(case, "suite_id")?);
    check_hpke(case, suite, shared.bytes(), b"", b"", 0)
}

#[test]
fn hpke_psk() -> TestResult {
    let case = get(get(published()?, "hpke_psk")?, "case")?;
    assert_eq!(number(case, "mode")?, 1);
    assert_eq!(number(case, "kem_id")?, 0x20);
    assert_eq!(number(case, "kdf_id")?, 1);
    assert_eq!(number(case, "aead_id")?, 3);
    let sk = StaticSecret::from(*bytes(&bin(case, "skRm")?)?);
    let pk = PublicKey::from(&sk);
    let enc = PublicKey::from(*bytes(&bin(case, "enc")?)?);
    assert_eq!(enc.as_bytes().as_slice(), bin(case, "pkEm")?);
    assert_eq!(pk.as_bytes().as_slice(), bin(case, "pkRm")?);
    let suite = b"KEM\x00\x20";
    for (ikm, sk_name) in [("ikmE", "skEm"), ("ikmR", "skRm")] {
        let prk = labeled_extract(suite, b"", b"dkp_prk", &bin(case, ikm)?)?;
        let check = labeled_expand::<32>(suite, prk.as_ref(), b"sk", b"")?;
        assert_eq!(check.as_ref(), bin(case, sk_name)?);
    }
    assert_eq!(
        PublicKey::from(&StaticSecret::from(*bytes(&bin(case, "skEm")?)?)).as_bytes(),
        enc.as_bytes()
    );
    let mut shared = [0; 32];
    let dh = sk.diffie_hellman(&enc);
    let prk = labeled_extract(suite, b"", b"eae_prk", dh.as_bytes())?;
    hkdf::expand(
        prk.as_ref(),
        &[
            &32u16.to_be_bytes(),
            b"HPKE-v1",
            suite,
            b"shared_secret",
            enc.as_bytes(),
            pk.as_bytes(),
        ],
        &mut shared,
    )?;
    assert_eq!(shared.as_slice(), bin(case, "shared_secret")?);
    check_hpke(
        case,
        b"HPKE\x00\x20\x00\x01\x00\x03",
        &shared,
        &bin(case, "psk")?,
        &bin(case, "psk_id")?,
        1,
    )
}

#[test]
fn composite() -> TestResult {
    let case = get(published()?, "composite")?;
    let seeds = bin(case, "sk")?;
    let signing = SigningKeys::new(field(&seeds, 32)?, field(&seeds, 0)?);
    let key = FounderPublicKey::parse(&bin(case, "pk")?)?;
    assert_eq!(signing.public_bytes(), key.as_bytes());
    let decode = |name| {
        base64::engine::general_purpose::STANDARD.decode(txt(case, name).unwrap_or_default())
    };
    let message = decode("m")?;
    let context = decode("ctx")?;
    assert!(!message.is_empty() && !context.is_empty());
    let plain = CompositeSignature::parse(&bin(case, "s")?)?;
    let with_context = CompositeSignature::parse(&bin(case, "sWithContext")?)?;
    verify_for_test(key.as_bytes(), b"", &message, &plain)?;
    verify_for_test(key.as_bytes(), &context, &message, &with_context)?;
    assert!(verify_for_test(key.as_bytes(), &context, &message, &plain).is_err());
    verify_for_test(
        key.as_bytes(),
        &context,
        &message,
        &signing.sign(&context, &message)?,
    )?;
    Ok(())
}

#[test]
fn ed25519_anchor() -> TestResult {
    let fixture = super::source("published.ed25519")?;
    let expected = super::target("published.ed25519")?;
    let seed = bin(fixture, "seed")?;
    let key = ed25519_dalek::SigningKey::from_bytes(bytes(&seed)?);
    assert_eq!(
        key.verifying_key().as_bytes().as_slice(),
        bin(expected, "public")?
    );
    let message = bin(fixture, "message")?;
    let sig = key.sign(&message);
    assert_eq!(sig.to_bytes().as_slice(), bin(expected, "signature")?);
    key.verifying_key().verify_strict(&message, &sig)?;
    Ok(())
}
