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
/// AAD bound when wrapping the naming key (domain-separated from content keys).
const NAMING_KEY_AAD: &[u8] = b"backup:naming-key:v1";

/// Associated data binding a wrapped content/file key to its content id, so a
/// wrapped-key row in the catalog can't be reused under a different content id.
/// Domain-separated from [`NAMING_KEY_AAD`] by the label prefix.
#[must_use]
pub fn content_key_aad(content_id: &str) -> Vec<u8> {
    let label = b"backup:content-key:v1:";
    let mut aad = Vec::with_capacity(label.len() + content_id.len());
    aad.extend_from_slice(label);
    aad.extend_from_slice(content_id.as_bytes());
    aad
}

/// Content blob format version (header byte 0).
const BLOB_VERSION: u8 = 1;
/// Codec tag (header byte 1): stored uncompressed.
const CODEC_RAW: u8 = 0;
/// Codec tag (header byte 1): zstd-compressed.
const CODEC_ZSTD: u8 = 1;
/// zstd compression level.
const ZSTD_LEVEL: i32 = 3;
/// ChaCha20-Poly1305 nonce length.
const NONCE_LEN: usize = 12;
/// Both wrap bodies contain a nonce, an encrypted 32-byte key, and a 16-byte tag.
const WRAP_BODY_LEN: usize = NONCE_LEN + 32 + 16;
/// Blob header length: `version || codec`.
const BLOB_HEADER_LEN: usize = 2;

/// ChaCha20-Poly1305 keyed with a 32-byte key.
fn cipher_for(key: &[u8]) -> Result<ChaCha20Poly1305> {
    ChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("Invalid encryption key length"))
}

/// A fresh random nonce from the operating system's CSPRNG.
fn random_nonce() -> Result<Nonce> {
    Nonce::try_generate().map_err(|err| anyhow!("Failed to generate a nonce: {err}"))
}

fn nonce_from(bytes: &[u8]) -> Result<Nonce> {
    Nonce::try_from(bytes).map_err(|_| anyhow!("Invalid nonce length"))
}

#[must_use]
pub fn generate_file_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);

    // `rand::rng()` is an OS-seeded CSPRNG; adequate for one-shot key material.
    rand::rng().fill_bytes(key.as_mut());

    key
}

/// Generate a random 32-byte naming key used to key content identifiers.
#[must_use]
pub fn generate_naming_key() -> Zeroizing<[u8; 32]> {
    generate_file_key()
}

/// Derive the X25519 content keypair from a BIP-39 mnemonic.
///
/// The full 64-byte seed is run through HKDF-SHA256 with a domain-separation
/// label, so the entire seed entropy is used (rather than truncating it) and
/// other subkeys can be derived from the same seed without collision.
///
/// # Errors
/// Returns an error if key derivation fails.
pub fn content_keypair(mnemonic: &bip39::Mnemonic) -> Result<(StaticSecret, PublicKey)> {
    let seed = Zeroizing::new(mnemonic.to_seed(""));

    let mut sk_bytes = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, seed.as_slice())
        .expand(CONTENT_KEY_INFO, sk_bytes.as_mut())
        .map_err(|err| anyhow!("Error during content key HKDF expansion: {err}"))?;

    let secret = StaticSecret::from(*sk_bytes);
    let public = PublicKey::from(&secret);

    Ok((secret, public))
}

/// V1 is the untagged 0.1.x format. V2 starts with a `0x02` version byte.
#[derive(Clone, Copy)]
enum WrapVersion {
    V1 = 1,
    V2 = 2,
}

/// Derive the key-encryption key from the X25519 shared secret with HKDF-SHA256.
/// V1 uses `b"backup wrap"` as info. V2 uses `b"backup wrap v2"` followed by the
/// ephemeral and recipient public keys. Returns an error if the shared secret is non-contributory.
fn wrap_kek(
    version: WrapVersion,
    shared: &SharedSecret,
    ephemeral: &PublicKey,
    recipient: &PublicKey,
) -> Result<Zeroizing<[u8; 32]>> {
    if !shared.was_contributory() {
        return Err(anyhow!("non-contributory X25519 shared secret"));
    }

    let hkdf = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut kek = Zeroizing::new([0u8; 32]);
    match version {
        WrapVersion::V1 => hkdf.expand(b"backup wrap", kek.as_mut()),
        WrapVersion::V2 => hkdf.expand_multi_info(
            &[
                b"backup wrap v2",
                ephemeral.as_bytes(),
                recipient.as_bytes(),
            ],
            kek.as_mut(),
        ),
    }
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
    let kek = wrap_kek(WrapVersion::V2, &shared_secret, &e_public, public_key)?;
    let cipher = cipher_for(kek.as_ref())?;
    let nonce = random_nonce()?;

    let ciphertext = cipher
        .encrypt(&nonce, Payload { msg: key, aad })
        .map_err(|_| anyhow!("Failed to encrypt data"))?;
    let mut wrapped = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
    wrapped.push(WrapVersion::V2 as u8);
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
    // Legacy wraps start with an arbitrary nonce byte, so check length first.
    let (version, body) = match encrypted_data {
        body if body.len() == WRAP_BODY_LEN => (WrapVersion::V1, body),
        [version, body @ ..] if body.len() == WRAP_BODY_LEN => {
            if *version != WrapVersion::V2 as u8 {
                return Err(anyhow!("unsupported key-wrap version {version}"));
            }
            (WrapVersion::V2, body)
        }
        _ => {
            return Err(anyhow!(
                "invalid key-wrap length {} (expected 60 or 61 bytes)",
                encrypted_data.len()
            ));
        }
    };
    let recipient = PublicKey::from(private_key);
    let eph_pub = PublicKey::from(*eph_pub_bytes);
    let shared = private_key.diffie_hellman(&eph_pub);
    let kek = wrap_kek(version, &shared, &eph_pub, &recipient)?;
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

/// Seal a naming key to the backup public key.
///
/// The 93-byte catalog value is `ephemeral_public_key(32) || wrapped_key(61)`,
/// where [`encrypt`] supplies the version 2 wrapped key.
///
/// # Errors
/// Returns an error if sealing fails.
pub fn seal_naming_key(naming_key: &[u8; 32], public_key: &PublicKey) -> Result<Vec<u8>> {
    let (wrapped, eph_pub) = encrypt(naming_key, public_key, NAMING_KEY_AAD)?;

    let mut sealed = Vec::with_capacity(eph_pub.len() + wrapped.len());
    sealed.extend_from_slice(&eph_pub);
    sealed.extend_from_slice(&wrapped);

    Ok(sealed)
}

/// Recover a naming key sealed with [`seal_naming_key`] using the recovery mnemonic.
///
/// # Errors
/// Returns an error if the sealed blob is malformed or unsealing fails.
pub fn unseal_naming_key(sealed: &[u8], mnemonic: &bip39::Mnemonic) -> Result<Zeroizing<[u8; 32]>> {
    let (private_key, _) = content_keypair(mnemonic)?;
    unseal_naming_key_with(sealed, &private_key)
}

/// Recover a naming key sealed with [`seal_naming_key`] with the private key
/// that [`content_keypair`] derives from the mnemonic (see [`unwrap_key`]).
///
/// # Errors
/// Returns an error if the sealed blob is malformed or unsealing fails.
pub fn unseal_naming_key_with(
    sealed: &[u8],
    private_key: &StaticSecret,
) -> Result<Zeroizing<[u8; 32]>> {
    let eph_pub: [u8; 32] = sealed
        .get(..32)
        .ok_or_else(|| anyhow!("Sealed naming key too short"))?
        .try_into()
        .map_err(|_| anyhow!("Invalid ephemeral public key length"))?;

    let wrapped = sealed
        .get(32..)
        .ok_or_else(|| anyhow!("Sealed naming key missing payload"))?;

    let plaintext = unwrap_key(wrapped, &eph_pub, private_key, NAMING_KEY_AAD)?;

    let key: [u8; 32] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("Unsealed naming key has unexpected length"))?;

    Ok(Zeroizing::new(key))
}

/// A compressed + encrypted content blob plus the wrapped key to record.
pub struct SealedContent {
    /// `version || codec || nonce || ciphertext` — stored opaque in the blob store.
    pub blob: Vec<u8>,
    /// The content key wrapped to the backup public key (`0x02 || nonce(12) || ciphertext(48)`).
    pub wrapped_key: Vec<u8>,
    /// Ephemeral public key needed to unwrap `wrapped_key`.
    pub ephemeral_public_key: [u8; 32],
}

/// Associated data binding the blob to its content id, format version and codec
/// (prevents a tampering store from swapping a blob or forcing a codec downgrade).
fn content_aad(content_id: &str, codec: u8) -> Vec<u8> {
    let mut aad = Vec::with_capacity(content_id.len() + 2);
    aad.extend_from_slice(content_id.as_bytes());
    aad.push(BLOB_VERSION);
    aad.push(codec);
    aad
}

/// Compress then encrypt `plaintext` into a storable blob, and wrap a fresh
/// per-content key to `public_key`. The content key is single-use, so a random
/// nonce stored in the blob is safe; `content_id` is bound as associated data.
///
/// # Errors
/// Returns an error if compression, encryption, or key wrapping fails.
pub fn seal_content(
    plaintext: &[u8],
    public_key: &PublicKey,
    content_id: &str,
) -> Result<SealedContent> {
    let content_key = generate_file_key();

    // Compress; keep the raw bytes if zstd doesn't actually shrink them.
    let compressed = zstd::encode_all(plaintext, ZSTD_LEVEL)
        .map_err(|err| anyhow!("compression failed: {err}"))?;
    let (codec, payload): (u8, &[u8]) = if compressed.len() < plaintext.len() {
        (CODEC_ZSTD, &compressed)
    } else {
        (CODEC_RAW, plaintext)
    };

    let cipher = cipher_for(content_key.as_ref())?;
    let nonce = random_nonce()?;
    let aad = content_aad(content_id, codec);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: payload,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("content encryption failed"))?;

    let mut blob = Vec::with_capacity(BLOB_HEADER_LEN + NONCE_LEN + ciphertext.len());
    blob.push(BLOB_VERSION);
    blob.push(codec);
    blob.extend_from_slice(nonce.as_slice());
    blob.extend_from_slice(&ciphertext);

    let (wrapped_key, ephemeral_public_key) =
        encrypt(&content_key, public_key, &content_key_aad(content_id))?;

    Ok(SealedContent {
        blob,
        wrapped_key,
        ephemeral_public_key,
    })
}

/// Decrypt and decompress a blob produced by [`seal_content`], given the
/// already-unwrapped content key (see [`decrypt`]) and the blob's `content_id`.
///
/// # Errors
/// Returns an error if the blob is malformed or authentication/decompression fails.
pub fn open_content(
    blob: &[u8],
    content_id: &str,
    content_key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>> {
    let version = *blob.first().ok_or_else(|| anyhow!("blob too short"))?;
    if version != BLOB_VERSION {
        return Err(anyhow!("unsupported blob version {version}"));
    }
    let codec = *blob.get(1).ok_or_else(|| anyhow!("blob too short"))?;

    let nonce_bytes = blob
        .get(BLOB_HEADER_LEN..BLOB_HEADER_LEN + NONCE_LEN)
        .ok_or_else(|| anyhow!("blob missing nonce"))?;
    let ciphertext = blob
        .get(BLOB_HEADER_LEN + NONCE_LEN..)
        .ok_or_else(|| anyhow!("blob missing ciphertext"))?;

    let cipher = cipher_for(content_key)?;
    let nonce = nonce_from(nonce_bytes)?;
    let aad = content_aad(content_id, codec);
    let payload = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("content decryption failed"))?;

    let plaintext = match codec {
        CODEC_RAW => payload,
        CODEC_ZSTD => {
            zstd::decode_all(&payload[..]).map_err(|err| anyhow!("decompression failed: {err}"))?
        }
        other => return Err(anyhow!("unknown codec tag {other}")),
    };

    Ok(Zeroizing::new(plaintext))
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
            encrypt(&message, &public_key, &content_key_aad(TEST_ID))?;

        // A different content id -> different AAD -> the wrapped key won't unwrap.
        let wrong = content_key_aad("0000000000000000");
        assert!(decrypt(&encrypted_data, &eph_pub_bytes, &mnemonic, &wrong).is_err());

        Ok(())
    }

    #[test]
    fn test_seal_unseal_naming_key() -> Result<()> {
        let mnemonic = Mnemonic::generate_in(Language::English, WordCount::Words12)?;
        let (_, public_key) = content_keypair(&mnemonic)?;

        let naming_key = generate_naming_key();
        let sealed = seal_naming_key(&naming_key, &public_key)?;
        assert_eq!(sealed.len(), 93);
        assert_eq!(sealed.get(32), Some(&0x02));

        let recovered = unseal_naming_key(&sealed, &mnemonic)?;

        assert_eq!(*naming_key, *recovered);

        Ok(())
    }

    #[test]
    fn test_unseal_with_wrong_mnemonic_fails() -> Result<()> {
        let mnemonic = Mnemonic::generate_in(Language::English, WordCount::Words12)?;
        let (_, public_key) = content_keypair(&mnemonic)?;

        let naming_key = generate_naming_key();
        let sealed = seal_naming_key(&naming_key, &public_key)?;

        let wrong = Mnemonic::generate_in(Language::English, WordCount::Words12)?;
        assert!(unseal_naming_key(&sealed, &wrong).is_err());

        Ok(())
    }

    #[test]
    fn test_content_keypair_is_deterministic() -> Result<()> {
        let mnemonic = Mnemonic::generate_in(Language::English, WordCount::Words12)?;

        let (_, pub_a) = content_keypair(&mnemonic)?;
        let (_, pub_b) = content_keypair(&mnemonic)?;

        assert_eq!(pub_a.to_bytes(), pub_b.to_bytes());

        Ok(())
    }

    const TEST_ID: &str = "abcd1234deadbeefabcd1234deadbeefabcd1234deadbeefabcd1234deadbeef";

    /// Unwrap the content key from a sealed blob and open it (mirrors restore).
    fn open_sealed(
        sealed: &SealedContent,
        content_id: &str,
        mnemonic: &Mnemonic,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let key_vec = decrypt(
            &sealed.wrapped_key,
            &sealed.ephemeral_public_key,
            mnemonic,
            &content_key_aad(content_id),
        )?;
        let key: [u8; 32] = key_vec
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("bad content key length"))?;
        open_content(&sealed.blob, content_id, &key)
    }

    /// Values produced by the 0.1.0 dependency set (chacha20poly1305 0.10, hkdf 0.12,
    /// sha2 0.10, x25519-dalek 2, bip39 2, zstd 0.13) for the standard all-"abandon"
    /// test mnemonic. A dependency upgrade must keep deriving the same keypair and
    /// keep opening these, or existing backups become unreadable.
    mod known_answers {
        pub const PHRASE: &str = "abandon abandon abandon abandon abandon abandon \
                                  abandon abandon abandon abandon abandon about";
        pub const PUBLIC_KEY: &str =
            "f8a59c8106fa4f592661c3ba48f77ccc2956dae5a87e559202fa9fbd76905852";
        /// Naming key `[7; 32]` sealed with `seal_naming_key`.
        pub const SEALED_NAMING_KEY: &str = concat!(
            "8617986f7cdbe8c3ed7171722167b6ddd26ead60360324624a934de0e1fefc09",
            "0901eaec7845d461683d411d060150d81a607aefe943cd569e8e5d4ea4c21fe4",
            "f71d24d3e7b8d6693692d1955babe58d1c166c07b5f35728d3eb3fbc",
        );
        /// `b"hello world ".repeat(20)` sealed with `seal_content` (zstd codec).
        pub const ZSTD_BLOB: &str = concat!(
            "0101b90bd76dbb3d263f9b3ed7437065e268c1dfd0ed408d100db7c1e8c37378",
            "81b17433c0d7b96c9749d49fec68f1f62badce3d8a0cac54226c",
        );
        pub const ZSTD_WRAPPED_KEY: &str = concat!(
            "6209696b34599235a4ac3f19be1a6849dee711a51e096a1b595e5cef86a5d9c1",
            "d0e361e021957022e989d8fe52b12bc3c37bbaf11b9a74d66d16e488",
        );
        pub const ZSTD_EPHEMERAL: &str =
            "9762941bbac31cd64f736633e20aad384a3199633e62f08b262f2c2107163b7a";
        /// `b"payload"` sealed with `seal_content` (raw codec).
        pub const RAW_BLOB: &str = concat!(
            "01008e3b3c997853a0e8193c0d68c1b547ab8bcfe52dcc1668ae01652e1ea658",
            "cb08176b9b",
        );
        pub const RAW_WRAPPED_KEY: &str = concat!(
            "238b861118e24a31c22f071691d7d7bf5c7f4dd3fc5dad6a9d55bcc544a5ca78",
            "11b43b8feb6503066fbfab617bbc55f168eacca1cb6ea71eb03b8564",
        );
        pub const RAW_EPHEMERAL: &str =
            "a86427695fc942b75dd6986a90439bb79e9787e8a4078c274ca006c0c261f978";
    }

    #[test]
    fn test_opens_data_sealed_by_earlier_dependencies() -> Result<()> {
        use known_answers as ka;

        let mnemonic = Mnemonic::parse_in_normalized(Language::English, ka::PHRASE)?;
        let (_, public_key) = content_keypair(&mnemonic)?;
        assert_eq!(hex::encode(public_key.to_bytes()), ka::PUBLIC_KEY);

        let naming_key = unseal_naming_key(&hex::decode(ka::SEALED_NAMING_KEY)?, &mnemonic)?;
        assert_eq!(*naming_key, [7u8; 32]);

        for (blob, wrapped_key, ephemeral, codec, plaintext) in [
            (
                ka::ZSTD_BLOB,
                ka::ZSTD_WRAPPED_KEY,
                ka::ZSTD_EPHEMERAL,
                CODEC_ZSTD,
                b"hello world ".repeat(20),
            ),
            (
                ka::RAW_BLOB,
                ka::RAW_WRAPPED_KEY,
                ka::RAW_EPHEMERAL,
                CODEC_RAW,
                b"payload".to_vec(),
            ),
        ] {
            let sealed = SealedContent {
                blob: hex::decode(blob)?,
                wrapped_key: hex::decode(wrapped_key)?,
                ephemeral_public_key: hex::decode(ephemeral)?
                    .try_into()
                    .map_err(|_| anyhow!("bad ephemeral key length"))?,
            };
            assert_eq!(sealed.blob.get(1).copied(), Some(codec));
            let opened = open_sealed(&sealed, TEST_ID, &mnemonic)?;
            assert_eq!(opened.as_slice(), plaintext.as_slice());
        }

        Ok(())
    }

    mod wrap_v2 {
        use super::*;
        use hex::FromHex;

        // Generated once with the issue #31 implementation for known_answers::PHRASE:
        // seal_naming_key(&[7; 32], ...) and seal_content(b"payload", ..., TEST_ID).
        const SEALED_NAMING_KEY: &str = concat!(
            "902c4ae1502852b98a6802babd590f56a42426cc499d314a3a9d7a23127fa85d",
            "023648994588cf9091bd8095d14008973c3e5bfa7ee6e56d99afeac1eb5247a9bb",
            "80e64dd7d2ec6fd4c1d3a178f9f637785a1f3b0fd60f3dc8550d81b9",
        );
        const BLOB: &str =
            "0100e1e6f47e01d4897da7d115adc134810390448fff821179bfd8c3bbcca4b70975f5042a";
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
            let naming = unseal_naming_key(&hex::decode(SEALED_NAMING_KEY)?, &mnemonic)?;
            assert_eq!(*naming, [7; 32]);

            let content = decrypt(
                &hex::decode(WRAPPED_KEY)?,
                &FromHex::from_hex(EPHEMERAL)?,
                &mnemonic,
                &content_key_aad(TEST_ID),
            )?;
            assert_eq!(hex::encode(content.as_slice()), CONTENT_KEY);
            let blob = open_content(&hex::decode(BLOB)?, TEST_ID, content.as_slice().try_into()?)?;
            assert_eq!(blob.as_slice(), b"payload");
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
                    aad: &content_key_aad(TEST_ID),
                },
            )?);
            assert_eq!(hex::encode(plaintext.as_slice()), CONTENT_KEY);
            Ok(())
        }

        #[test]
        fn public_key_substitution_fails() -> Result<()> {
            let mnemonic = mnemonic()?;
            let other = Mnemonic::generate_in(Language::English, WordCount::Words12)?;
            let aad = content_key_aad(TEST_ID);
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
            let kek = wrap_kek(WrapVersion::V2, &shared, &ephemeral, &recipient)?;
            let changed_recipient = wrap_kek(WrapVersion::V2, &shared, &ephemeral, &replacement)?;
            let changed_ephemeral = wrap_kek(WrapVersion::V2, &shared, &replacement, &recipient)?;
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
            let aad = content_key_aad(TEST_ID);
            let v2 = hex::decode(WRAPPED_KEY)?;
            let stripped = v2
                .strip_prefix(&[0x02])
                .ok_or_else(|| anyhow!("missing version in fixture"))?;
            assert_error(
                decrypt(stripped, &FromHex::from_hex(EPHEMERAL)?, &mnemonic, &aad),
                "Failed to decrypt data",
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
            for length in [0, 59, 62] {
                assert_error(
                    decrypt(&vec![2; length], &ephemeral, &mnemonic, b""),
                    &format!("invalid key-wrap length {length} (expected 60 or 61 bytes)"),
                );
            }
            Ok(())
        }

        #[test]
        fn rejects_non_contributory_shared_secrets() -> Result<()> {
            let mnemonic = mnemonic()?;
            let aad = content_key_aad(TEST_ID);
            let expected = "non-contributory X25519 shared secret";
            assert_error(encrypt(&[7; 32], &PublicKey::from([0; 32]), &aad), expected);
            for wrapped in [known_answers::RAW_WRAPPED_KEY, WRAPPED_KEY] {
                assert_error(
                    decrypt(&hex::decode(wrapped)?, &[0; 32], &mnemonic, &aad),
                    expected,
                );
            }
            Ok(())
        }
    }

    #[test]
    fn test_seal_open_roundtrip_compressible() -> Result<()> {
        let mnemonic = Mnemonic::generate_in(Language::English, WordCount::Words12)?;
        let (_, public_key) = content_keypair(&mnemonic)?;

        let plaintext = b"hello world ".repeat(1000); // very compressible
        let sealed = seal_content(&plaintext, &public_key, TEST_ID)?;
        assert_eq!(sealed.blob.get(1).copied(), Some(CODEC_ZSTD));

        let opened = open_sealed(&sealed, TEST_ID, &mnemonic)?;
        assert_eq!(opened.as_slice(), plaintext.as_slice());

        Ok(())
    }

    #[test]
    fn test_seal_open_roundtrip_incompressible() -> Result<()> {
        let mnemonic = Mnemonic::generate_in(Language::English, WordCount::Words12)?;
        let (_, public_key) = content_keypair(&mnemonic)?;

        let mut plaintext = vec![0u8; 4096];
        rand::rng().fill_bytes(&mut plaintext); // random -> won't compress
        let sealed = seal_content(&plaintext, &public_key, TEST_ID)?;
        assert_eq!(sealed.blob.get(1).copied(), Some(CODEC_RAW));

        let opened = open_sealed(&sealed, TEST_ID, &mnemonic)?;
        assert_eq!(opened.as_slice(), plaintext.as_slice());

        Ok(())
    }

    #[test]
    fn test_open_with_wrong_content_id_fails() -> Result<()> {
        let mnemonic = Mnemonic::generate_in(Language::English, WordCount::Words12)?;
        let (_, public_key) = content_keypair(&mnemonic)?;

        let sealed = seal_content(b"payload", &public_key, TEST_ID)?;
        // Same key, different content id -> AAD mismatch -> auth failure.
        assert!(open_sealed(&sealed, "0000000000000000", &mnemonic).is_err());

        Ok(())
    }

    #[test]
    fn test_open_with_wrong_key_fails() -> Result<()> {
        let mnemonic = Mnemonic::generate_in(Language::English, WordCount::Words12)?;
        let (_, public_key) = content_keypair(&mnemonic)?;

        let sealed = seal_content(b"payload", &public_key, TEST_ID)?;
        let wrong_key = [9u8; 32];
        assert!(open_content(&sealed.blob, TEST_ID, &wrong_key).is_err());

        Ok(())
    }
}
