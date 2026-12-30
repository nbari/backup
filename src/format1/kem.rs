use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256};
use shake::Shake256;
#[cfg(test)]
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::random;
use super::tree::KemSeed;
use super::{Error, Result, bytes, field, secret, self_check};

pub const PUBLIC_LEN: usize = 1216;
pub const ENCAPSULATION_LEN: usize = 1120;
const ML_PUBLIC_LEN: usize = 1184;
const ML_CIPHERTEXT_LEN: usize = 1088;

secret!(pub(super) SharedSecret, 32);

#[derive(Clone)]
pub struct RecipientKey([u8; PUBLIC_LEN]);

impl RecipientKey {
    /// # Errors
    /// Refuses incorrect lengths and invalid ML-KEM or X25519 encodings.
    pub fn parse(input: &[u8]) -> Result<Self> {
        let key = Self(*bytes(input)?);
        self_check()?;
        key.validated()?;
        Ok(key)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn validated(&self) -> Result<(EncapsulationKey, PublicKey)> {
        let ml = EncapsulationKey::new(field::<ML_PUBLIC_LEN>(&self.0, 0)?.into())
            .map_err(|_| Error::PublicKey)?;
        let x = field(&self.0, ML_PUBLIC_LEN)?;
        if !canonical_x25519(x) {
            return Err(Error::PublicKey);
        }
        let x = PublicKey::from(*x);
        // Every clamped scalar kills the small subgroup.
        let probe = StaticSecret::from([0; 32]);
        if !probe.diffie_hellman(&x).was_contributory() {
            return Err(Error::PublicKey);
        }
        Ok((ml, x))
    }

    /// # Errors
    /// Refuses invalid keys and reports a failure to obtain randomness.
    pub(super) fn encapsulate(&self) -> Result<(Encapsulation, SharedSecret)> {
        self_check()?;
        self.encapsulate_with_coins(random::encapsulation()?.bytes())
    }

    pub(super) fn encapsulate_with_coins(
        &self,
        coins: &[u8; 64],
    ) -> Result<(Encapsulation, SharedSecret)> {
        let (ml, public_x) = self.validated()?;
        let (ct_ml, ss_ml) = ml.encapsulate_deterministic(field::<32>(coins, 0)?.into());
        let ss_ml = Zeroizing::new(ss_ml);
        let ephemeral = StaticSecret::from(*field(coins, 32)?);
        let ct_x = PublicKey::from(&ephemeral);
        let ss_x = ephemeral.diffie_hellman(&public_x);
        let mut output = [0; ENCAPSULATION_LEN];
        let (head, tail) = output.split_at_mut(ML_CIPHERTEXT_LEN);
        head.copy_from_slice(ct_ml.as_slice());
        tail.copy_from_slice(ct_x.as_bytes());
        let shared = combine(ss_ml.as_slice(), ss_x.as_bytes(), &ct_x, &public_x);
        Ok((Encapsulation(output), shared))
    }
}

fn canonical_x25519(bytes: &[u8; 32]) -> bool {
    let mut modulus = [0xff; 32];
    if let (Some(first), Some(last)) = (modulus.first_mut(), bytes.last()) {
        *first = 0xed;
        if *last > 0x7f {
            return false;
        }
    }
    if let Some(last) = modulus.last_mut() {
        *last = 0x7f;
    }
    bytes.iter().rev().cmp(modulus.iter().rev()).is_lt()
}

pub(super) struct Encapsulation([u8; ENCAPSULATION_LEN]);

impl Encapsulation {
    /// # Errors
    /// Refuses any length other than the X-Wing ciphertext length.
    pub fn parse(input: &[u8]) -> Result<Self> {
        Ok(Self(*bytes(input)?))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl KemSeed {
    /// # Errors
    /// Returns an error if the expanded key has the wrong extent.
    pub(super) fn public_key(&self) -> Result<RecipientKey> {
        self_check()?;
        self.public_key_inner()
    }

    pub(super) fn public_key_inner(&self) -> Result<RecipientKey> {
        let (ml, x) = key_pair(self)?;
        let mut raw = [0; PUBLIC_LEN];
        let (head, tail) = raw.split_at_mut(ML_PUBLIC_LEN);
        head.copy_from_slice(ml.encapsulation_key().to_bytes().as_slice());
        tail.copy_from_slice(PublicKey::from(&x).as_bytes());
        Ok(RecipientKey(raw))
    }

    /// # Errors
    /// Returns an error if the expanded key has the wrong extent.
    #[cfg(test)]
    pub(super) fn decapsulate(&self, enc: &Encapsulation) -> Result<SharedSecret> {
        self_check()?;
        self.decapsulate_inner(enc)
    }

    pub(super) fn decapsulate_inner(&self, enc: &Encapsulation) -> Result<SharedSecret> {
        let (ml, x) = key_pair(self)?;
        let ct_ml: &Ciphertext = field::<ML_CIPHERTEXT_LEN>(&enc.0, 0)?.into();
        let ct_x = PublicKey::from(*field(&enc.0, ML_CIPHERTEXT_LEN)?);
        let ss_ml = Zeroizing::new(ml.decapsulate(ct_ml));
        let ss_x = x.diffie_hellman(&ct_x);
        // The authenticated wrap handles failure after implicit KEM rejection.
        Ok(combine(
            ss_ml.as_slice(),
            ss_x.as_bytes(),
            &ct_x,
            &PublicKey::from(&x),
        ))
    }
}

pub(super) fn key_pair(seed: &KemSeed) -> Result<(DecapsulationKey, StaticSecret)> {
    let mut expanded = Zeroizing::new([0; 96]);
    let mut shake = Shake256::default();
    Update::update(&mut shake, seed.bytes());
    shake.finalize_xof().read(expanded.as_mut());
    let ml_seed: &ml_kem::Seed = field::<64>(expanded.as_ref(), 0)?.into();
    let ml = DecapsulationKey::from_seed(*ml_seed);
    Ok((ml, StaticSecret::from(*field(expanded.as_ref(), 64)?)))
}

fn combine(ss_ml: &[u8], ss_x: &[u8], ct_x: &PublicKey, pk_x: &PublicKey) -> SharedSecret {
    let mut hasher = Sha3_256::new();
    for part in [ss_ml, ss_x, ct_x.as_bytes(), pk_x.as_bytes(), b"\\.//^\\"] {
        Digest::update(&mut hasher, part);
    }
    let result = Zeroizing::new(hasher.finalize());
    SharedSecret::from_bytes(result.as_ref())
}

#[cfg(test)]
impl SharedSecret {
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        bool::from(self.bytes().ct_eq(other.bytes()))
    }
}
