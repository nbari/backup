use hmac::digest::FixedOutput;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::{Error, Result};

fn hmac(key: &[u8], parts: &[&[u8]], out: &mut [u8; 32]) -> Result<()> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Error::KeyDerivation)?;
    for part in parts {
        mac.update(part);
    }
    mac.finalize_into(out.into());
    Ok(())
}

pub(super) fn extract(salt: &[u8], parts: &[&[u8]]) -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0; 32]);
    hmac(
        if salt.is_empty() { &[0; 32] } else { salt },
        parts,
        &mut out,
    )?;
    Ok(out)
}

pub(super) fn expand(key: &[u8], info: &[&[u8]], out: &mut [u8]) -> Result<()> {
    let mut previous = Zeroizing::new([0; 32]);
    if out.len() > 255 * previous.len() {
        return Err(Error::KeyDerivation);
    }
    for (counter, block) in (1u8..=255).zip(out.chunks_mut(32)) {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Error::KeyDerivation)?;
        if counter > 1 {
            mac.update(previous.as_ref());
        }
        for item in info {
            mac.update(item);
        }
        mac.update(&[counter]);
        mac.finalize_into((&mut *previous).into());
        block.copy_from_slice(previous.get(..block.len()).ok_or(Error::KeyDerivation)?);
    }
    Ok(())
}
