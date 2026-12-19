#[cfg(test)]
use super::sealing::wrapped_key_context;
use super::tag::CatalogKey;
use anyhow::{Result, anyhow};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, Generate, KeyInit, Payload},
};
use hkdf::Hkdf;
use rand::Rng;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey, SharedSecret, StaticSecret};
use zeroize::Zeroizing;

/// HKDF label for the X25519 content keypair derived from the mnemonic seed.
const CONTENT_KEY_INFO: &[u8] = b"backup x25519 content v1";
/// HKDF label for the naming key, which keys the content ids.
const NAMING_KEY_INFO: &[u8] = b"backup naming key v1";
/// HKDF label for the key that authenticates the catalogs of a backup.
const CATALOG_KEY_INFO: &[u8] = b"backup catalog key v1";

/// Codec tag (header byte 1): stored uncompressed.
pub(super) const CODEC_RAW: u8 = 0;
/// Codec tag (header byte 1): zstd-compressed.
pub(super) const CODEC_ZSTD: u8 = 1;
/// zstd compression level.
pub(super) const ZSTD_LEVEL: i32 = 3;
/// ChaCha20-Poly1305 nonce length.
const NONCE_LEN: usize = 12;
/// Both wrap bodies contain a nonce, an encrypted 32-byte key, and a 16-byte tag.
const WRAP_BODY_LEN: usize = NONCE_LEN + 32 + 16;

/// ChaCha20-Poly1305 keyed with a 32-byte key.
pub(super) fn cipher_for(key: &[u8]) -> Result<ChaCha20Poly1305> {
    ChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("Invalid encryption key length"))
}

/// A fresh random nonce from the operating system's CSPRNG.
fn random_nonce() -> Result<Nonce> {
    Nonce::try_generate().map_err(|err| anyhow!("Failed to generate a nonce: {err}"))
}

pub(super) fn nonce_from(bytes: &[u8]) -> Result<Nonce> {
    Nonce::try_from(bytes).map_err(|_| anyhow!("Invalid nonce length"))
}

#[must_use]
pub fn generate_file_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);

    // `rand::rng()` is an OS-seeded CSPRNG; adequate for one-shot key material.
    rand::rng().fill_bytes(key.as_mut());

    key
}

/// What every keyholder of a backup shares: the founding public key, which
/// is the backup's identity (its namespace at a destination, the catalog's
/// `public_key`, the binding of the key cache), and the two keys that name
/// content and authenticate catalogs. None of it opens a pack or a catalog.
pub struct Identity {
    /// The founding recipient's public key.
    pub public_key: PublicKey,
    /// Keys the BLAKE3 content and chunk ids. Cached in `{name}.wkey`, never uploaded.
    pub naming_key: Zeroizing<[u8; 32]>,
    /// Authenticates the catalogs of the backup. Cached in `{name}.wkey`,
    /// never uploaded.
    pub catalog_key: CatalogKey,
}

/// The keys a founding phrase gives: the identity of its backup, and apart
/// from it the private key of the founding recipient, which unwraps pack and
/// catalog keys and is never stored.
pub struct BackupKeys {
    /// The backup's identity.
    pub identity: Identity,
    /// The founding recipient's X25519 private key; its public key is the
    /// identity's.
    pub private_key: StaticSecret,
}

impl std::ops::Deref for BackupKeys {
    type Target = Identity;

    fn deref(&self) -> &Identity {
        &self.identity
    }
}

/// Derive the keys of a backup from its BIP-39 mnemonic.
///
/// The full 64-byte seed (with an empty passphrase) is extracted once with
/// HKDF-SHA256, and each key is expanded from it under a label of its own, so
/// the entire seed entropy is used and the keys are independent of each other:
/// one of them tells nothing about another.
///
/// # Errors
/// Returns an error if key derivation fails.
pub fn backup_keys(mnemonic: &bip39::Mnemonic) -> Result<BackupKeys> {
    let expand = seed_keys(mnemonic);
    let private_key = StaticSecret::from(*expand(CONTENT_KEY_INFO)?);
    let public_key = PublicKey::from(&private_key);

    Ok(BackupKeys {
        identity: Identity {
            public_key,
            naming_key: expand(NAMING_KEY_INFO)?,
            catalog_key: CatalogKey::from(expand(CATALOG_KEY_INFO)?),
        },
        private_key,
    })
}

/// The keys a mnemonic gives, each by its label, from its seed extracted once.
fn seed_keys(mnemonic: &bip39::Mnemonic) -> impl Fn(&[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let seed = Zeroizing::new(mnemonic.to_seed(""));
    let hkdf = Hkdf::<Sha256>::new(None, seed.as_slice());
    move |info: &[u8]| {
        let mut key = Zeroizing::new([0u8; 32]);
        hkdf.expand(info, key.as_mut())
            .map_err(|err| anyhow!("Error during key HKDF expansion: {err}"))?;
        Ok(key)
    }
}

/// Derive the X25519 content keypair from a BIP-39 mnemonic (see
/// [`backup_keys`]), and nothing else: this is all a recipient's phrase
/// gives, which never derives the keys of the backups it is a recipient of.
///
/// # Errors
/// Returns an error if key derivation fails.
pub fn content_keypair(mnemonic: &bip39::Mnemonic) -> Result<(StaticSecret, PublicKey)> {
    let private_key = StaticSecret::from(*seed_keys(mnemonic)(CONTENT_KEY_INFO)?);
    let public_key = PublicKey::from(&private_key);
    Ok((private_key, public_key))
}

/// The version byte a wrap starts with. A wrap of another version (the
/// untagged 60-byte wrap of 0.1.x included) is not read.
const WRAP_VERSION: u8 = 2;

/// Derive the key-encryption key from the X25519 shared secret with HKDF-SHA256,
/// with `b"backup wrap v2"` followed by the ephemeral and recipient public keys
/// as info. Returns an error if the shared secret is non-contributory.
fn wrap_kek(
    shared: &SharedSecret,
    ephemeral: &PublicKey,
    recipient: &PublicKey,
) -> Result<Zeroizing<[u8; 32]>> {
    if !shared.was_contributory() {
        return Err(anyhow!("non-contributory X25519 shared secret"));
    }

    let hkdf = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut kek = Zeroizing::new([0u8; 32]);
    hkdf.expand_multi_info(
        &[
            b"backup wrap v2",
            ephemeral.as_bytes(),
            recipient.as_bytes(),
        ],
        kek.as_mut(),
    )
    .map_err(|err| anyhow!("Error during KEK HKDF expansion: {err}"))?;
    Ok(kek)
}

/// Encrypt (wrap) a 32-byte key for the provided public key.
///
/// `aad` is bound as associated data so the wrapped key is cryptographically tied
/// to its context (e.g. its content id), and must be supplied identically to
/// [`decrypt`]. Returns the 61-byte payload (`0x02 || nonce(12) || ciphertext(48)`)
/// and the ephemeral public key needed to unwrap it.
///
/// # Errors
/// Returns an error if key derivation or encryption fails.
pub fn encrypt(key: &[u8; 32], public_key: &PublicKey, aad: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    let e_secret = EphemeralSecret::random();
    let e_public = PublicKey::from(&e_secret);
    let shared_secret = e_secret.diffie_hellman(public_key);
    let kek = wrap_kek(&shared_secret, &e_public, public_key)?;
    let cipher = cipher_for(kek.as_ref())?;
    let nonce = random_nonce()?;

    let ciphertext = cipher
        .encrypt(&nonce, Payload { msg: key, aad })
        .map_err(|_| anyhow!("Failed to encrypt data"))?;
    let mut wrapped = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
    wrapped.push(WRAP_VERSION);
    wrapped.extend_from_slice(&nonce);
    wrapped.extend_from_slice(&ciphertext);
    Ok((wrapped, e_public.to_bytes()))
}

/// Decrypt (unwrap) a wrapped key using the recovery mnemonic.
///
/// `aad` must match the associated data passed to [`encrypt`] when the key was
/// wrapped, otherwise authentication fails.
///
/// # Errors
/// Returns an error if the encrypted payload is malformed or key unwrapping fails.
pub fn decrypt(
    encrypted_data: &[u8],
    eph_pub_bytes: &[u8; 32],
    mnemonic: &bip39::Mnemonic,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let (private_key, _) = content_keypair(mnemonic)?;
    unwrap_key(encrypted_data, eph_pub_bytes, &private_key, aad)
}

/// Decrypt (unwrap) a wrapped key with the private key that
/// [`content_keypair`] derives from the mnemonic.
///
/// This is [`decrypt`] for whoever unwraps many keys: deriving the private key
/// from the mnemonic is slow by design, and is done once.
///
/// # Errors
/// Returns an error if the encrypted payload is malformed or key unwrapping fails.
pub fn unwrap_key(
    encrypted_data: &[u8],
    eph_pub_bytes: &[u8; 32],
    private_key: &StaticSecret,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let body = match encrypted_data {
        [version, body @ ..] if body.len() == WRAP_BODY_LEN => {
            if *version != WRAP_VERSION {
                return Err(anyhow!("unsupported key-wrap version {version}"));
            }
            body
        }
        _ => {
            return Err(anyhow!(
                "invalid key-wrap length {} (expected 61 bytes)",
                encrypted_data.len()
            ));
        }
    };
    let recipient = PublicKey::from(private_key);
    let eph_pub = PublicKey::from(*eph_pub_bytes);
    let shared = private_key.diffie_hellman(&eph_pub);
    let kek = wrap_kek(&shared, &eph_pub, &recipient)?;
    let cipher = cipher_for(kek.as_ref())?;
    let (nonce_bytes, ciphertext) = body.split_at(NONCE_LEN);
    let nonce = nonce_from(nonce_bytes)?;

    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow!("Failed to decrypt data"))?;

    Ok(Zeroizing::new(plaintext))
}

/// Associated data binding the blob to its content id, format version and codec
/// (prevents a tampering store from swapping a blob or forcing a codec downgrade).
pub(super) fn content_aad(content_id: &str, version: u8, codec: u8) -> Vec<u8> {
    let mut aad = Vec::with_capacity(content_id.len() + 2);
    aad.extend_from_slice(content_id.as_bytes());
    aad.push(version);
    aad.push(codec);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use bip39::{Language, Mnemonic, WordCount};

    #[test]
    fn test_encrypt_decrypt() -> Result<()> {
        let mnemonic = Mnemonic::generate_in(Language::English, WordCount::Words24)?;
        let (_, public_key) = content_keypair(&mnemonic)?;

        let message = generate_file_key();
        let aad = b"backup:content-key:v1:abcd";

        let (encrypted_data, eph_pub_bytes) = encrypt(&message, &public_key, aad)?;
        assert_eq!(encrypted_data.len(), 61);
        assert_eq!(encrypted_data.first(), Some(&0x02));

        let decrypted_message = decrypt(&encrypted_data, &eph_pub_bytes, &mnemonic, aad)?;

        assert_eq!(
            hex::encode(*message),
            hex::encode(decrypted_message.as_slice())
        );

        Ok(())
    }

    #[test]
    fn test_decrypt_with_wrong_aad_fails() -> Result<()> {
        let mnemonic = Mnemonic::generate_in(Language::English, WordCount::Words24)?;
        let (_, public_key) = content_keypair(&mnemonic)?;

        let message = generate_file_key();
        let (encrypted_data, eph_pub_bytes) =
            encrypt(&message, &public_key, &wrapped_key_context(TEST_ID))?;

        // A different content id -> different AAD -> the wrapped key won't unwrap.
        let wrong = wrapped_key_context("0000000000000000");
        assert!(decrypt(&encrypted_data, &eph_pub_bytes, &mnemonic, &wrong).is_err());

        Ok(())
    }

    #[test]
    fn the_keys_of_a_backup_are_its_phrases_and_independent() -> Result<()> {
        let mnemonic = Mnemonic::generate_in(Language::English, WordCount::Words12)?;
        let (one, again) = (backup_keys(&mnemonic)?, backup_keys(&mnemonic)?);
        assert_eq!(one.public_key, again.public_key);
        assert_eq!(*one.naming_key, *again.naming_key);
        assert_eq!(one.catalog_key.as_bytes(), again.catalog_key.as_bytes());

        let private = one.private_key.to_bytes();
        let three = [&private, &*one.naming_key, one.catalog_key.as_bytes()];
        for (at, key) in three.iter().enumerate() {
            for other in three.iter().skip(at + 1) {
                assert_ne!(key, other);
            }
        }

        let other = backup_keys(&Mnemonic::generate_in(
            Language::English,
            WordCount::Words12,
        )?)?;
        assert_ne!(one.public_key, other.public_key);
        assert_ne!(*one.naming_key, *other.naming_key);
        assert_ne!(one.catalog_key.as_bytes(), other.catalog_key.as_bytes());
        Ok(())
    }

    /// The keys of the all-"abandon" phrase, computed apart from this crate
    /// (Python's `hashlib.pbkdf2_hmac` for the BIP-39 seed, then HKDF-SHA256
    /// with `hmac`: extract with 32 zero bytes, expand one block per label).
    #[test]
    fn the_keys_are_the_known_answers() -> Result<()> {
        let keys = backup_keys(&Mnemonic::parse_in_normalized(
            Language::English,
            known_answers::PHRASE,
        )?)?;
        assert_eq!(
            hex::encode(keys.private_key.to_bytes()),
            "c482071cba4e454033f1e1916d2ce6dacadac52c13a6f98eeffe54f11acbe5e2"
        );
        assert_eq!(
            hex::encode(keys.public_key.as_bytes()),
            known_answers::PUBLIC_KEY
        );
        assert_eq!(
            hex::encode(keys.naming_key.as_slice()),
            "98f649d1c40079bbba81acdddcb47707430c218bbb2669bd23c8d06ed7882183"
        );
        assert_eq!(
            hex::encode(keys.catalog_key.as_bytes()),
            "8bf2d3ff83bf14103e8c8b2b8b11e5d606d8582386482bf3e5f3b12c5a8c2753"
        );
        Ok(())
    }

    #[test]
    fn test_content_keypair_is_deterministic() -> Result<()> {
        let mnemonic = Mnemonic::generate_in(Language::English, WordCount::Words12)?;

        let (_, pub_a) = content_keypair(&mnemonic)?;
        let (secret, pub_b) = content_keypair(&mnemonic)?;

        assert_eq!(pub_a.to_bytes(), pub_b.to_bytes());
        // The keypair of the phrase as a recipient is the one it founds a
        // backup with.
        let keys = backup_keys(&mnemonic)?;
        assert_eq!(keys.public_key.to_bytes(), pub_b.to_bytes());
        assert_eq!(keys.private_key.to_bytes(), secret.to_bytes());

        Ok(())
    }

    const TEST_ID: &str = "abcd1234deadbeefabcd1234deadbeefabcd1234deadbeefabcd1234deadbeef";

    mod known_answers {
        pub const PHRASE: &str = "abandon abandon abandon abandon abandon abandon \
                                  abandon abandon abandon abandon abandon about";
        pub const PUBLIC_KEY: &str =
            "f8a59c8106fa4f592661c3ba48f77ccc2956dae5a87e559202fa9fbd76905852";
        /// A key wrapped as 0.1.x wrapped it: 60 bytes, untagged.
        pub const RAW_WRAPPED_KEY: &str = concat!(
            "238b861118e24a31c22f071691d7d7bf5c7f4dd3fc5dad6a9d55bcc544a5ca78",
            "11b43b8feb6503066fbfab617bbc55f168eacca1cb6ea71eb03b8564",
        );
        pub const RAW_EPHEMERAL: &str =
            "a86427695fc942b75dd6986a90439bb79e9787e8a4078c274ca006c0c261f978";
    }

    /// The phrase of the known answers still gives its public key, and a
    /// wrap of 0.1.x (untagged, 60 bytes) is refused by its length.
    #[test]
    fn a_wrap_of_an_earlier_release_is_refused() -> Result<()> {
        use hex::FromHex;
        use known_answers as ka;

        let mnemonic = Mnemonic::parse_in_normalized(Language::English, ka::PHRASE)?;
        let (_, public_key) = content_keypair(&mnemonic)?;
        assert_eq!(hex::encode(public_key.to_bytes()), ka::PUBLIC_KEY);
        let wrapped = hex::decode(ka::RAW_WRAPPED_KEY)?;
        assert_eq!(wrapped.len(), 60);
        let err = decrypt(
            &wrapped,
            &<[u8; 32]>::from_hex(ka::RAW_EPHEMERAL)?,
            &mnemonic,
            &wrapped_key_context(TEST_ID),
        )
        .err()
        .ok_or_else(|| anyhow!("a wrap of 0.1.x was opened"))?;
        assert_eq!(
            err.to_string(),
            "invalid key-wrap length 60 (expected 61 bytes)"
        );
        Ok(())
    }

    mod wrap_v2 {
        use super::*;
        use hex::FromHex;

        // Generated once with the issue #31 implementation for known_answers::PHRASE.
        const WRAPPED_KEY: &str = concat!(
            "0257f71f09b23cf8fe5b562cae38817858938ad04a11208ca3ee994dc221ffa589",
            "0e1e8c02a33cf95d914c32aa35ad5952623643760a43b53eaca95d95",
        );
        const EPHEMERAL: &str = "b76a21a60609b747810c8d1ae72e5f30533b346bb399b234a60156e738f6a879";
        const CONTENT_KEY: &str =
            "633814cbccc9c3fef6c9de5f117c9f4d437e18abe2b7e0f9ab4894c19f6f5b0a";

        fn mnemonic() -> Result<Mnemonic> {
            Ok(Mnemonic::parse_in_normalized(
                Language::English,
                known_answers::PHRASE,
            )?)
        }

        #[test]
        fn opens_v2_known_answers() -> Result<()> {
            let mnemonic = mnemonic()?;
            let content = decrypt(
                &hex::decode(WRAPPED_KEY)?,
                &FromHex::from_hex(EPHEMERAL)?,
                &mnemonic,
                &wrapped_key_context(TEST_ID),
            )?;
            assert_eq!(hex::encode(content.as_slice()), CONTENT_KEY);
            Ok(())
        }

        #[test]
        fn independent_hkdf_opens_v2_wrap() -> Result<()> {
            let (secret, recipient) = content_keypair(&mnemonic()?)?;
            let ephemeral = PublicKey::from(<[u8; 32]>::from_hex(EPHEMERAL)?);
            let shared = secret.diffie_hellman(&ephemeral);
            let mut info = b"backup wrap v2".to_vec();
            info.extend_from_slice(ephemeral.as_bytes());
            info.extend_from_slice(recipient.as_bytes());
            let mut kek = Zeroizing::new([0u8; 32]);
            Hkdf::<Sha256>::new(None, shared.as_bytes()).expand(&info, kek.as_mut())?;

            let wrapped = hex::decode(WRAPPED_KEY)?;
            let (nonce, ciphertext) = wrapped
                .strip_prefix(&[0x02])
                .and_then(<[u8]>::split_first_chunk::<12>)
                .ok_or_else(|| anyhow!("invalid v2 fixture"))?;
            let plaintext = Zeroizing::new(cipher_for(kek.as_ref())?.decrypt(
                nonce.into(),
                Payload {
                    msg: ciphertext,
                    aad: &wrapped_key_context(TEST_ID),
                },
            )?);
            assert_eq!(hex::encode(plaintext.as_slice()), CONTENT_KEY);
            Ok(())
        }

        #[test]
        fn public_key_substitution_fails() -> Result<()> {
            let mnemonic = mnemonic()?;
            let other = Mnemonic::generate_in(Language::English, WordCount::Words12)?;
            let aad = wrapped_key_context(TEST_ID);
            let wrapped = hex::decode(WRAPPED_KEY)?;
            let ephemeral = <[u8; 32]>::from_hex(EPHEMERAL)?;
            let other_ephemeral = <[u8; 32]>::from_hex(known_answers::RAW_EPHEMERAL)?;
            assert_error(
                decrypt(&wrapped, &other_ephemeral, &mnemonic, &aad),
                "Failed to decrypt data",
            );
            assert_error(
                decrypt(&wrapped, &ephemeral, &other, &aad),
                "Failed to decrypt data",
            );
            Ok(())
        }

        #[test]
        fn kek_changes_when_either_public_key_changes() -> Result<()> {
            let (secret, recipient) = content_keypair(&mnemonic()?)?;
            let ephemeral = PublicKey::from(<[u8; 32]>::from_hex(EPHEMERAL)?);
            let shared = secret.diffie_hellman(&ephemeral);
            let replacement = PublicKey::from(<[u8; 32]>::from_hex(known_answers::RAW_EPHEMERAL)?);
            let kek = wrap_kek(&shared, &ephemeral, &recipient)?;
            let changed_recipient = wrap_kek(&shared, &ephemeral, &replacement)?;
            let changed_ephemeral = wrap_kek(&shared, &replacement, &recipient)?;
            assert_ne!(*kek, *changed_recipient);
            assert_ne!(*kek, *changed_ephemeral);
            Ok(())
        }

        fn assert_error<T>(result: Result<T>, expected: &str) {
            assert_eq!(
                result.err().map(|e| e.to_string()).as_deref(),
                Some(expected)
            );
        }

        #[test]
        fn retagged_wraps_fail_authentication() -> Result<()> {
            let mnemonic = mnemonic()?;
            let aad = wrapped_key_context(TEST_ID);
            let v2 = hex::decode(WRAPPED_KEY)?;
            let stripped = v2
                .strip_prefix(&[0x02])
                .ok_or_else(|| anyhow!("missing version in fixture"))?;
            assert_error(
                decrypt(stripped, &FromHex::from_hex(EPHEMERAL)?, &mnemonic, &aad),
                "invalid key-wrap length 60 (expected 61 bytes)",
            );

            let mut tagged = vec![0x02];
            tagged.extend(hex::decode(known_answers::RAW_WRAPPED_KEY)?);
            assert_error(
                decrypt(
                    &tagged,
                    &FromHex::from_hex(known_answers::RAW_EPHEMERAL)?,
                    &mnemonic,
                    &aad,
                ),
                "Failed to decrypt data",
            );
            Ok(())
        }

        #[test]
        fn rejects_unknown_version_and_wrong_lengths() -> Result<()> {
            let mnemonic = mnemonic()?;
            let ephemeral = <[u8; 32]>::from_hex(EPHEMERAL)?;
            assert_error(
                decrypt(&[3; 61], &ephemeral, &mnemonic, b""),
                "unsupported key-wrap version 3",
            );
            for length in [0, 59, 60, 62] {
                assert_error(
                    decrypt(&vec![2; length], &ephemeral, &mnemonic, b""),
                    &format!("invalid key-wrap length {length} (expected 61 bytes)"),
                );
            }
            Ok(())
        }

        #[test]
        fn rejects_non_contributory_shared_secrets() -> Result<()> {
            let mnemonic = mnemonic()?;
            let aad = wrapped_key_context(TEST_ID);
            let expected = "non-contributory X25519 shared secret";
            assert_error(encrypt(&[7; 32], &PublicKey::from([0; 32]), &aad), expected);
            assert_error(
                decrypt(&hex::decode(WRAPPED_KEY)?, &[0; 32], &mnemonic, &aad),
                expected,
            );
            Ok(())
        }
    }
}
