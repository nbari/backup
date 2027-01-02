use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signer, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey};
use ml_dsa::{Keypair, MlDsa65, SigningKey as PqSigningKey, VerifyingKey as PqVerifyingKey};
use rand::{TryCryptoRng, TryRng};
use sha2::{Digest, Sha512};
use std::{cell::RefCell, collections::HashSet};
use subtle::ConstantTimeEq;

use super::kem::RecipientKey;
use super::tree::{FounderRoot, Generation, Owner, Term, TermSalt};
use super::{Error, Result, bytes, field, known_bytes, known_digest, self_check};

pub const PUBLIC_LEN: usize = 1984;
pub const SIGNATURE_LEN: usize = 3373;
const CERTIFICATE_MESSAGE_LEN: usize = 2060;
pub(super) const HEAD_WRITER_OFFSET: usize = 194;
pub(super) const HEAD_TERM_OFFSET: usize = 146;
pub(super) const HEAD_SALT_OFFSET: usize = 150;
pub(super) const HEAD_FIRST_OFFSET: usize = 182;
pub(super) const HEAD_CERT_OFFSET: usize = HEAD_WRITER_OFFSET + PUBLIC_LEN;
pub(super) const HEAD_SIGNED_LEN: usize = HEAD_CERT_OFFSET + SIGNATURE_LEN;
const ML_PUBLIC_LEN: usize = 1952;
const ML_SIGNATURE_LEN: usize = 3309;
const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
const CERTIFICATE_CONTEXT: &[u8] = b"backup 1 term";
const HEAD_CONTEXT: &[u8] = b"backup 1 head";

#[derive(Clone)]
struct CompositePublic([u8; PUBLIC_LEN]);
#[derive(Clone)]
pub struct CompositeSignature([u8; SIGNATURE_LEN]);
pub(super) struct FounderSigningKey {
    keys: SigningKeys,
    identity: FounderIdentity,
}
pub(super) struct WriterSigningKey(SigningKeys);

pub(super) struct SigningKeys {
    pq: PqSigningKey<MlDsa65>,
    ed: EdSigningKey,
}

impl SigningKeys {
    pub(super) fn new(ed: &[u8; 32], pq: &[u8; 32]) -> Self {
        Self {
            pq: PqSigningKey::from_seed(pq.into()),
            ed: EdSigningKey::from_bytes(ed),
        }
    }

    fn public_key(&self) -> CompositePublic {
        let mut output = [0; PUBLIC_LEN];
        let (pq, ed) = output.split_at_mut(ML_PUBLIC_LEN);
        pq.copy_from_slice(self.pq.verifying_key().encode().as_slice());
        ed.copy_from_slice(self.ed.verifying_key().as_bytes());
        CompositePublic(output)
    }

    pub(super) fn sign(&self, context: &[u8], message: &[u8]) -> Result<CompositeSignature> {
        self.sign_with_rng(context, message, &mut getrandom::SysRng)
    }

    fn sign_with_rng(
        &self,
        context: &[u8],
        message: &[u8],
        rng: &mut impl TryCryptoRng,
    ) -> Result<CompositeSignature> {
        let prime = composite_input(context, message)?;
        let pq = self
            .pq
            .expanded_key()
            .sign_randomized(&prime, LABEL, rng)
            .map_err(|_| Error::Random)?;
        Ok(encode_signature(&pq, self.ed.sign(&prime)))
    }
}

pub(super) fn encode_signature(
    pq: &ml_dsa::Signature<MlDsa65>,
    ed: ed25519_dalek::Signature,
) -> CompositeSignature {
    let mut output = [0; SIGNATURE_LEN];
    let (dst_pq, dst_ed) = output.split_at_mut(ML_SIGNATURE_LEN);
    dst_pq.copy_from_slice(pq.encode().as_slice());
    dst_ed.copy_from_slice(&ed.to_bytes());
    CompositeSignature(output)
}

pub(super) fn composite_input(context: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let len = u8::try_from(context.len()).map_err(|_| Error::Context)?;
    let digest = Sha512::digest(message);
    Ok([
        b"CompositeAlgorithmSignatures2025".as_slice(),
        LABEL,
        &[len],
        context,
        digest.as_slice(),
    ]
    .concat())
}

fn strict_point(encoded: &[u8; 32]) -> bool {
    let compressed = CompressedEdwardsY(*encoded);
    compressed
        .decompress()
        .is_some_and(|point| point.compress() == compressed && !point.is_small_order())
}

// Prune judges every head again at each fence. Remember the successful
// signature checks of this invocation, in memory only: no file can add one.
// Path, marker, term, tag and line checks still run each time.
tokio::task_local! {
    static VERIFIED: RefCell<HashSet<[u8; 32]>>;
}

/// A head has two signatures. Past this many, check again instead.
const REMEMBERED: usize = 1 << 16;

pub(crate) async fn with_signature_cache<T>(work: impl Future<Output = T>) -> T {
    VERIFIED.scope(RefCell::default(), work).await
}

impl CompositePublic {
    fn parse(encoded: &[u8]) -> Result<Self> {
        let encoded = bytes(encoded)?;
        if !strict_point(field(encoded, ML_PUBLIC_LEN)?) {
            return Err(Error::PublicKey);
        }
        Ok(Self(*encoded))
    }

    fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn verify_publication(
        &self,
        context: &[u8],
        message: &[u8],
        signature: &CompositeSignature,
    ) -> Result<()> {
        // Both keys and signatures have fixed lengths. Separate the
        // certificate and head contexts from the message explicitly.
        let key = blake3::Hasher::new()
            .update(&self.0)
            .update(&signature.0)
            .update(context)
            .update(&[0])
            .update(message)
            .finalize();
        if matches!(
            VERIFIED.try_with(|seen| seen.borrow().contains(key.as_bytes())),
            Ok(true)
        ) {
            return Ok(());
        }
        self.verify(context, message, signature)?;
        let _ = VERIFIED.try_with(|seen| {
            let mut seen = seen.borrow_mut();
            if seen.len() < REMEMBERED {
                seen.insert(*key.as_bytes());
            }
        });
        Ok(())
    }

    fn verify(&self, context: &[u8], message: &[u8], signature: &CompositeSignature) -> Result<()> {
        let prime = composite_input(context, message)?;
        let ed_public = EdVerifyingKey::from_bytes(field(&self.0, ML_PUBLIC_LEN)?)
            .map_err(|_| Error::PublicKey)?;
        let ed_signature =
            ed25519_dalek::Signature::from_bytes(field(&signature.0, ML_SIGNATURE_LEN)?);
        ed_public
            .verify_strict(&prime, &ed_signature)
            .map_err(|_| Error::Signature)?;
        let pq_public =
            PqVerifyingKey::<MlDsa65>::decode(field::<ML_PUBLIC_LEN>(&self.0, 0)?.into());
        let pq_signature = ml_dsa::Signature::<MlDsa65>::decode(
            field::<ML_SIGNATURE_LEN>(&signature.0, 0)?.into(),
        )
        .ok_or(Error::Signature)?;
        if !pq_public.verify_with_context(&prime, LABEL, &pq_signature) {
            return Err(Error::Signature);
        }
        Ok(())
    }
}

macro_rules! signing_public_key {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name(CompositePublic);

        impl $name {
            /// # Errors
            /// Refuses wrong lengths and a non-canonical or small-order Ed25519 point.
            pub(crate) fn parse(encoded: &[u8]) -> Result<Self> {
                self_check()?;
                Ok(Self(CompositePublic::parse(encoded)?))
            }

            #[must_use]
            pub fn as_bytes(&self) -> &[u8] {
                self.0.as_bytes()
            }
        }
    };
}

signing_public_key!(
    /// The public key that certifies a backup's writers.
    ///
    /// ```
    /// # use backup::format1::sign::FounderPublicKey;
    /// # fn bytes(key: &FounderPublicKey) -> &[u8] {
    /// key.as_bytes()
    /// # }
    /// ```
    ///
    /// ```compile_fail,E0308
    /// # use backup::format1::sign::{FounderPublicKey, WriterPublicKey};
    /// # fn founder_bytes(key: &FounderPublicKey) -> &[u8] { key.as_bytes() }
    /// # fn bytes(key: &WriterPublicKey) -> &[u8] {
    /// founder_bytes(key)
    /// # }
    /// ```
    FounderPublicKey
);
signing_public_key!(WriterPublicKey);

impl FounderPublicKey {
    /// # Errors
    /// Refuses any signature that does not certify this message.
    pub(super) fn verify_certificate(
        &self,
        certificate: &CertificateMessage,
        signature: &CompositeSignature,
    ) -> Result<()> {
        self_check()?;
        self.0
            .verify_publication(CERTIFICATE_CONTEXT, certificate.as_bytes(), signature)
    }
}

impl WriterPublicKey {
    /// # Errors
    /// Refuses any signature that does not authenticate the signed head bytes.
    pub(super) fn verify_head(
        &self,
        message: &HeadMessage<'_>,
        signature: &CompositeSignature,
    ) -> Result<()> {
        self_check()?;
        self.0
            .verify_publication(HEAD_CONTEXT, message.0, signature)
    }
}

#[cfg(test)]
pub(super) fn verify_for_test(
    public: &[u8],
    context: &[u8],
    message: &[u8],
    signature: &CompositeSignature,
) -> Result<()> {
    CompositePublic::parse(public)?.verify(context, message, signature)
}

#[cfg(test)]
impl SigningKeys {
    pub(super) fn public_bytes(&self) -> [u8; PUBLIC_LEN] {
        self.public_key().0
    }
}

impl CompositeSignature {
    /// # Errors
    /// Refuses wrong lengths and invalid RFC 8032 R or S encodings.
    pub fn parse(encoded: &[u8]) -> Result<Self> {
        let encoded = bytes(encoded)?;
        let r = field(encoded, ML_SIGNATURE_LEN)?;
        let s = *field(encoded, ML_SIGNATURE_LEN + 32)?;
        if !strict_point(r) || !bool::from(Scalar::from_canonical_bytes(s).is_some()) {
            return Err(Error::Signature);
        }
        Ok(Self(*encoded))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The public keys of a backup and the identity they determine.
///
/// ```
/// # use backup::format1::{Error, sign::FounderIdentity, tree::FounderRoot};
/// # fn identity(root: &FounderRoot) -> Result<FounderIdentity, Error> {
/// root.identity()
/// # }
/// ```
///
/// ```compile_fail,E0451
/// # use backup::format1::{Error, sign::FounderIdentity, tree::{FounderRoot, Root}};
/// # fn identity(root: &FounderRoot, reader: &Root) -> Result<FounderIdentity, Error> {
/// Ok(FounderIdentity { recipient: reader.recipient_key()?, ..root.identity()? })
/// # }
/// ```
#[derive(Clone)]
pub struct FounderIdentity {
    backup: BackupId,
    signing: FounderPublicKey,
    recipient: RecipientKey,
}

impl FounderIdentity {
    pub(super) fn new(signing: FounderPublicKey, recipient: RecipientKey) -> Self {
        Self {
            backup: BackupId::derive(&signing, &recipient),
            signing,
            recipient,
        }
    }

    /// Check the two marker keys against the pinned backup ID.
    ///
    /// # Errors
    /// Refuses invalid keys or keys that identify a different backup.
    pub fn parse(pinned: &BackupId, signing: &[u8], recipient: &[u8]) -> Result<Self> {
        let signing = bytes::<PUBLIC_LEN>(signing)?;
        let recipient = bytes::<{ super::kem::PUBLIC_LEN }>(recipient)?;
        let backup = BackupId::derive_wire(signing, recipient);
        if !backup.matches(pinned) {
            return Err(Error::Binding);
        }
        Ok(Self {
            backup,
            signing: FounderPublicKey::parse(signing)?,
            recipient: RecipientKey::parse(recipient)?,
        })
    }

    pub(super) fn from_marker_keys(
        signing: &[u8; PUBLIC_LEN],
        recipient: &[u8; super::kem::PUBLIC_LEN],
    ) -> Result<Self> {
        Self::parse(
            &BackupId::derive_wire(signing, recipient),
            signing,
            recipient,
        )
    }

    pub(super) fn matches_words(&self, founder: &FounderRoot) -> Result<bool> {
        let ed = EdSigningKey::from_bytes(founder.founder_ed_seed()?.bytes()).verifying_key();
        let (_, marker_ed) = self.signing.as_bytes().split_at(ML_PUBLIC_LEN);
        Ok(bool::from(marker_ed.ct_eq(ed.as_bytes()))
            && self.recipient.as_bytes() == founder.recipient_root().recipient_key()?.as_bytes())
    }

    #[must_use]
    pub fn backup(&self) -> &BackupId {
        &self.backup
    }

    #[must_use]
    pub fn signing_key(&self) -> &FounderPublicKey {
        &self.signing
    }

    #[must_use]
    pub fn recipient_key(&self) -> &RecipientKey {
        &self.recipient
    }

    /// Verify the term certificate carried by a head. This proves the term.
    ///
    /// # Errors
    /// Refuses invalid term fields, writer keys, or certificates.
    pub fn verify_term(&self, head: &HeadMessage<'_>) -> Result<CertifiedTerm> {
        CertifiedTerm::verify_fields(
            self.clone(),
            u32::from_be_bytes(*field(head.0, HEAD_TERM_OFFSET)?),
            head.salt()?,
            u64::from_be_bytes(*field(head.0, HEAD_FIRST_OFFSET)?),
            WriterPublicKey::parse(field::<PUBLIC_LEN>(head.0, HEAD_WRITER_OFFSET)?)?,
            CompositeSignature::parse(head.certificate_signature()?)?,
        )
    }
}

impl FounderRoot {
    pub(super) fn signing_key(&self) -> Result<FounderSigningKey> {
        self_check()?;
        let keys = SigningKeys::new(
            self.founder_ed_seed()?.bytes(),
            self.founder_pq_seed()?.bytes(),
        );
        let identity = FounderIdentity::new(
            FounderPublicKey(keys.public_key()),
            self.recipient_root().recipient_key()?,
        );
        Ok(FounderSigningKey { keys, identity })
    }

    /// # Errors
    /// Returns an error if derivation or the cryptographic self-check fails.
    pub fn identity(&self) -> Result<FounderIdentity> {
        Ok(self.signing_key()?.identity)
    }

    /// Compute the tag with the founder's term key, including for a head whose
    /// certificate or writer signature has yet to be checked.
    ///
    /// # Errors
    /// Refuses invalid term fields or failed derivation.
    pub fn head_tag(&self, head: &HeadMessage<'_>) -> Result<blake3::Hash> {
        Ok(self
            .owner(head.term()?, &head.salt()?)?
            .head_key()?
            .tag(head))
    }
}

impl FounderSigningKey {
    pub(super) fn certify(
        self,
        term: Term,
        salt: TermSalt,
        first: Generation,
        writer: WriterPublicKey,
    ) -> Result<CertifiedTerm> {
        let message = CertificateMessage::new(self.identity.backup(), term, &salt, first, &writer);
        let signature = self.keys.sign(CERTIFICATE_CONTEXT, message.as_bytes())?;
        CertifiedTerm::verify(self.identity, term, salt, first, writer, signature)
    }
}

/// A verified founder certificate and the identity and writer it binds.
#[derive(Clone)]
pub struct CertifiedTerm {
    identity: FounderIdentity,
    term: Term,
    salt: TermSalt,
    first: Generation,
    writer: WriterPublicKey,
    signature: CompositeSignature,
}

impl CertifiedTerm {
    // Hedged signatures can differ for the very same term. Evidence of a
    // term binds the message, not the signature that authenticated it.
    pub(crate) fn description_digest(&self) -> blake3::Hash {
        let message = CertificateMessage::new(
            self.identity.backup(),
            self.term,
            &self.salt,
            self.first,
            &self.writer,
        );
        blake3::hash(message.as_bytes())
    }

    pub(crate) fn verify(
        identity: FounderIdentity,
        term: Term,
        salt: TermSalt,
        first: Generation,
        writer: WriterPublicKey,
        signature: CompositeSignature,
    ) -> Result<Self> {
        Self::verify_fields(identity, term.get(), salt, first.get(), writer, signature)
    }

    fn verify_fields(
        identity: FounderIdentity,
        term: u32,
        salt: TermSalt,
        first: u64,
        writer: WriterPublicKey,
        signature: CompositeSignature,
    ) -> Result<Self> {
        let certificate =
            CertificateMessage::with_numbers(identity.backup(), term, &salt, first, &writer);
        identity
            .signing
            .verify_certificate(&certificate, &signature)?;
        Ok(Self {
            identity,
            term: Term::new(term)?,
            salt,
            first: Generation::new(first)?,
            writer,
            signature,
        })
    }

    #[must_use]
    pub fn identity(&self) -> &FounderIdentity {
        &self.identity
    }

    #[must_use]
    pub fn term(&self) -> Term {
        self.term
    }

    #[must_use]
    pub fn salt(&self) -> &TermSalt {
        &self.salt
    }

    #[must_use]
    pub fn first_generation(&self) -> Generation {
        self.first
    }

    #[must_use]
    pub fn writer_key(&self) -> &WriterPublicKey {
        &self.writer
    }

    #[must_use]
    pub fn signature(&self) -> &CompositeSignature {
        &self.signature
    }

    fn check_head_binding(&self, head: &HeadMessage<'_>) -> Result<()> {
        if head.term()? != self.term
            || &head.salt()? != self.salt()
            || u64::from_be_bytes(*field(head.0, HEAD_FIRST_OFFSET)?) != self.first.get()
            || !bool::from(
                self.writer
                    .as_bytes()
                    .ct_eq(field::<PUBLIC_LEN>(head.0, HEAD_WRITER_OFFSET)?),
            )
        {
            return Err(Error::Binding);
        }
        Ok(())
    }

    fn has_same_signature(&self, head: &HeadMessage<'_>) -> Result<bool> {
        Ok(bool::from(
            self.signature
                .as_bytes()
                .ct_eq(head.certificate_signature()?),
        ))
    }

    pub(super) fn check_head_for_signing(&self, head: &HeadMessage<'_>) -> Result<()> {
        self.check_head_binding(head)?;
        if !self.has_same_signature(head)? {
            return Err(Error::Binding);
        }
        Ok(())
    }

    /// Verify a head for this term, checking any newly supplied certificate.
    ///
    /// # Errors
    /// Refuses a different term description or a failed founder or writer signature.
    pub fn verify_head(
        &self,
        head: &HeadMessage<'_>,
        signature: &CompositeSignature,
    ) -> Result<()> {
        self.check_head_binding(head)?;
        if !self.has_same_signature(head)? {
            let message = CertificateMessage::new(
                self.identity.backup(),
                self.term,
                &self.salt,
                self.first,
                &self.writer,
            );
            let certificate = CompositeSignature::parse(head.certificate_signature()?)?;
            self.identity
                .signing
                .verify_certificate(&message, &certificate)?;
        }
        self.writer.verify_head(head, signature)
    }
}

impl WriterSigningKey {
    pub(super) fn new(owner: &Owner) -> Result<Self> {
        self_check()?;
        Ok(Self(SigningKeys::new(
            owner.writer_ed_seed()?.bytes(),
            owner.writer_pq_seed()?.bytes(),
        )))
    }

    #[must_use]
    pub(super) fn public_key(&self) -> WriterPublicKey {
        WriterPublicKey(self.0.public_key())
    }

    pub(super) fn sign_head(&self, message: &HeadMessage<'_>) -> Result<CompositeSignature> {
        let public = self.public_key();
        let sig = self.0.sign(HEAD_CONTEXT, message.0)?;
        public.verify_head(message, &sig)?;
        Ok(sig)
    }
}

pub struct HeadMessage<'a>(&'a [u8; HEAD_SIGNED_LEN]);

impl<'a> HeadMessage<'a> {
    /// # Errors
    /// Refuses an input of the wrong length.
    pub fn parse(input: &'a [u8]) -> Result<Self> {
        Ok(Self(bytes(input)?))
    }

    pub(super) fn term(&self) -> Result<Term> {
        Term::new(u32::from_be_bytes(*field(self.0, HEAD_TERM_OFFSET)?))
    }

    pub(super) fn salt(&self) -> Result<TermSalt> {
        TermSalt::parse(field::<32>(self.0, HEAD_SALT_OFFSET)?)
    }

    fn certificate_signature(&self) -> Result<&[u8; SIGNATURE_LEN]> {
        field(self.0, HEAD_CERT_OFFSET)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0
    }
}

pub(super) struct CertificateMessage([u8; CERTIFICATE_MESSAGE_LEN]);

impl CertificateMessage {
    #[must_use]
    pub fn new(
        backup: &BackupId,
        term: Term,
        salt: &TermSalt,
        first: Generation,
        writer: &WriterPublicKey,
    ) -> Self {
        Self::with_numbers(backup, term.get(), salt, first.get(), writer)
    }

    fn with_numbers(
        backup: &BackupId,
        term: u32,
        salt: &TermSalt,
        first: u64,
        writer: &WriterPublicKey,
    ) -> Self {
        let mut output = [0; CERTIFICATE_MESSAGE_LEN];
        let (id, tail) = output.split_at_mut(32);
        let (term_bytes, tail) = tail.split_at_mut(4);
        let (salt_bytes, tail) = tail.split_at_mut(32);
        let (first_bytes, writer_bytes) = tail.split_at_mut(8);
        id.copy_from_slice(backup.as_bytes());
        term_bytes.copy_from_slice(&term.to_be_bytes());
        salt_bytes.copy_from_slice(salt.as_bytes());
        first_bytes.copy_from_slice(&first.to_be_bytes());
        writer_bytes.copy_from_slice(writer.as_bytes());
        Self(output)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone, Copy)]
pub struct BackupId([u8; 32]);

impl BackupId {
    #[must_use]
    fn derive(founder: &FounderPublicKey, recipient: &RecipientKey) -> Self {
        Self::derive_wire(founder.as_bytes(), recipient.as_bytes())
    }

    fn derive_wire(founder: &[u8], recipient: &[u8]) -> Self {
        let mut digest = blake3::Hasher::new_derive_key("backup 1 id");
        digest
            .update(&[1])
            .update(founder)
            .update(&[1])
            .update(recipient);
        Self(*digest.finalize().as_bytes())
    }

    /// # Errors
    /// Refuses an ID of the wrong length.
    pub fn parse(input: &[u8]) -> Result<Self> {
        Ok(Self(*bytes(input)?))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }

    #[must_use]
    pub fn namespace(&self) -> String {
        let (prefix, _) = self.0.split_at(16);
        hex::encode(prefix)
    }
}

// Only the known answer uses fixed hedging bytes.
struct KnownAnswerEntropy([u8; 32]);

impl TryRng for KnownAnswerEntropy {
    type Error = Error;

    fn try_next_u32(&mut self) -> Result<u32> {
        Err(Error::SelfCheck)
    }

    fn try_next_u64(&mut self) -> Result<u64> {
        Err(Error::SelfCheck)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<()> {
        if dst.len() != self.0.len() {
            return Err(Error::SelfCheck);
        }
        dst.copy_from_slice(&self.0);
        Ok(())
    }
}

impl TryCryptoRng for KnownAnswerEntropy {}

pub(super) fn known_answer() -> Result<()> {
    // The founder's seeds and hedging bytes from cert.1 sign a fixed short message.
    let keys = SigningKeys::new(
        &known_bytes("a47d302074c5ae877c8965f201eefed2028b89aa51647f0944e8d907294504cb")?,
        &known_bytes("c2c168300c47648e0ba9b69868846a286b55ac9f80f741d116dcf9919a3aec41")?,
    );
    let public = keys.public_key();
    known_digest(
        public.as_bytes(),
        "3f3f7b0d74c256e4ccb3dd8c47fb29882c9286030a2ee9caa8e0109857a16335",
    )?;
    let mut entropy = KnownAnswerEntropy(known_bytes(
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
    )?);
    let message = b"backup 1 self-check";
    let sig = keys.sign_with_rng(CERTIFICATE_CONTEXT, message, &mut entropy)?;
    known_digest(
        sig.as_bytes(),
        "2b7b47466f06e56e1f8caf59721c2d7179325c917256293c23223d033871a862",
    )?;
    public.verify(CERTIFICATE_CONTEXT, message, &sig)
}

#[cfg(test)]
#[tokio::test]
async fn a_remembered_signature_is_good_for_exactly_what_it_signed() -> anyhow::Result<()> {
    let keys = SigningKeys::new(&[1; 32], &[2; 32]);
    let (key, foreign) = (
        keys.public_key(),
        SigningKeys::new(&[3; 32], &[4; 32]).public_key(),
    );
    let good = keys.sign(HEAD_CONTEXT, b"head")?;
    let other = keys.sign(HEAD_CONTEXT, b"other")?;
    with_signature_cache(async {
        // Twice: a refusal is not remembered as a success either.
        for _ in 0..2 {
            key.verify_publication(HEAD_CONTEXT, b"head", &good)?;
            assert!(
                key.verify_publication(HEAD_CONTEXT, b"heaf", &good)
                    .is_err()
            );
            assert!(
                key.verify_publication(HEAD_CONTEXT, b"head", &other)
                    .is_err()
            );
            let certificate = key.verify_publication(CERTIFICATE_CONTEXT, b"head", &good);
            assert!(certificate.is_err());
            assert!(
                foreign
                    .verify_publication(HEAD_CONTEXT, b"head", &good)
                    .is_err()
            );
        }
        assert_eq!(VERIFIED.with(|seen| seen.borrow().len()), 1);
        anyhow::Ok(())
    })
    .await?;
    // Nothing is left for the next prune.
    with_signature_cache(async { assert!(VERIFIED.with(|seen| seen.borrow().is_empty())) }).await;
    assert!(
        key.verify_publication(HEAD_CONTEXT, b"heaf", &good)
            .is_err()
    );
    Ok(())
}
