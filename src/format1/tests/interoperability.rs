use aws_lc_rs::{agreement, digest, kem, signature};
use signature::KeyPair as _;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::TestResult;
use crate::format1::kem::{Encapsulation, key_pair};
use crate::format1::sign::{CompositeSignature, SigningKeys, verify_for_test};
use crate::format1::tree::KemSeed;

fn combine(mlkem: &[u8], x25519: &[u8], ephemeral: &[u8], recipient: &[u8]) -> digest::Digest {
    let mut hasher = digest::Context::new(&digest::SHA3_256);
    for input in [mlkem, x25519, ephemeral, recipient, b"\\.//^\\"] {
        hasher.update(input);
    }
    hasher.finish()
}

fn dh(secret: &agreement::PrivateKey, peer: &[u8]) -> TestResult<Zeroizing<Vec<u8>>> {
    agreement::agree(
        secret,
        agreement::UnparsedPublicKey::new(&agreement::X25519, peer),
        aws_lc_rs::error::Unspecified,
        |shared| Ok(Zeroizing::new(shared.to_vec())),
    )
    .map_err(Into::into)
}

#[test]
#[allow(deprecated)]
fn x_wing_interoperability() -> TestResult {
    use ml_kem::ExpandedKeyEncoding as _;

    for sample in 0..32u8 {
        let mut material = Zeroizing::new([0; 32]);
        for (byte, index) in material.iter_mut().zip(0..32u8) {
            *byte = index ^ sample;
        }
        let seed = KemSeed::from_bytes(&material);
        let private = seed.public_key()?;
        let (pq, x) = key_pair(&seed)?;
        let independent_pq =
            kem::DecapsulationKey::new(&kem::ML_KEM_768, pq.to_expanded_bytes().as_slice())?;
        let independent_x =
            agreement::PrivateKey::from_private_key(&agreement::X25519, x.as_bytes())?;
        let (public_pq, public_x) = private.as_bytes().split_at(1184);
        assert_eq!(independent_x.compute_public_key()?.as_ref(), public_x);
        let (encapsulated, secret) = private.encapsulate()?;
        let (ct_pq, ct_x) = encapsulated.as_bytes().split_at(1088);
        let ss_pq = independent_pq.decapsulate(kem::Ciphertext::from(ct_pq))?;
        let ss_x = dh(&independent_x, ct_x)?;
        let expected = combine(ss_pq.as_ref(), &ss_x, ct_x, public_x);
        assert!(
            bool::from(expected.as_ref().ct_eq(secret.bytes())),
            "decapsulation case {sample}"
        );

        let independent_public = kem::EncapsulationKey::new(&kem::ML_KEM_768, public_pq)?;
        let (ct_pq, ss_pq) = independent_public.encapsulate()?;
        let ephemeral = agreement::PrivateKey::generate(&agreement::X25519)?;
        let ct_x = ephemeral.compute_public_key()?;
        let ss_x = dh(&ephemeral, public_x)?;
        let expected = combine(ss_pq.as_ref(), &ss_x, ct_x.as_ref(), public_x);
        let wire = Encapsulation::parse(&[ct_pq.as_ref(), ct_x.as_ref()].concat())?;
        assert!(
            bool::from(seed.decapsulate(&wire)?.bytes().ct_eq(expected.as_ref())),
            "encapsulation case {sample}"
        );
    }
    Ok(())
}

#[test]
#[allow(deprecated)]
fn x_wing_rejection_matches_independent_decapsulation() -> TestResult {
    use ml_kem::ExpandedKeyEncoding as _;

    let seed = KemSeed::from_bytes(&[6; 32]);
    let recipient = seed.public_key()?;
    let (_, recipient_x) = recipient.as_bytes().split_at(1184);
    let (pq, x) = key_pair(&seed)?;
    let independent_pq =
        kem::DecapsulationKey::new(&kem::ML_KEM_768, pq.to_expanded_bytes().as_slice())?;
    let independent_x = agreement::PrivateKey::from_private_key(&agreement::X25519, x.as_bytes())?;
    let wire = [0; 1120];
    let (ct_pq, ct_x) = wire.split_at(1088);
    let ss_pq = independent_pq.decapsulate(kem::Ciphertext::from(ct_pq))?;
    // The independent DH interface rejects an all-zero result. X-Wing combines it.
    assert!(dh(&independent_x, ct_x).is_err());
    let expected = combine(ss_pq.as_ref(), &[0; 32], ct_x, recipient_x);
    let actual = seed.decapsulate(&Encapsulation::parse(&wire)?)?;
    assert!(bool::from(actual.bytes().ct_eq(expected.as_ref())));
    Ok(())
}

#[test]
fn composite_interoperability() -> TestResult {
    let label = b"COMPSIG-MLDSA65-Ed25519-SHA512";
    for sample in 0..32u8 {
        let ed_seed = [sample; 32];
        let pq_seed = [sample ^ 0xa5; 32];
        let context = vec![sample + 32; usize::from(sample) * 8];
        let message = vec![sample ^ 0x89; usize::from(sample) * 23];
        let length = u8::try_from(context.len())?;
        let hash = digest::digest(&digest::SHA512, &message);
        let prime = [
            b"CompositeAlgorithmSignatures2025".as_slice(),
            label,
            &[length],
            &context,
            hash.as_ref(),
        ]
        .concat();
        let our = SigningKeys::new(&ed_seed, &pq_seed);
        let public = our.public_bytes();
        let (pq_public, ed_public) = public.split_at(1952);
        let aws_pq = signature::PqdsaKeyPair::from_seed(&signature::ML_DSA_65_SIGNING, &pq_seed)?;
        let aws_ed = signature::Ed25519KeyPair::from_seed_unchecked(&ed_seed)?;
        assert_eq!(aws_pq.public_key().as_ref(), pq_public);
        assert_eq!(aws_ed.public_key().as_ref(), ed_public);
        let our_sig = our.sign(&context, &message)?;
        let (pq_sig, ed_sig) = our_sig.as_bytes().split_at(3309);
        let aws_pub = signature::ParsedPublicKey::new(&signature::ML_DSA_65, pq_public)?;
        signature::PqdsaVerifier::new(&aws_pub)?.verify_with_context(&prime, label, pq_sig)?;
        signature::UnparsedPublicKey::new(&signature::ED25519, ed_public).verify(&prime, ed_sig)?;
        let mut pq_sig = [0; 3309];
        assert_eq!(
            aws_pq.sign_with_context(&prime, label, &mut pq_sig)?,
            pq_sig.len()
        );
        let ed_sig = aws_ed.sign(&prime);
        let other_signature =
            CompositeSignature::parse(&[pq_sig.as_slice(), ed_sig.as_ref()].concat())?;
        verify_for_test(&public, &context, &message, &other_signature)?;
    }
    Ok(())
}
