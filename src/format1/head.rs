//! Head construction and authentication, independent of destination selection.

use subtle::ConstantTimeEq;

use super::{
    Error, Result, field,
    manifest::{ManifestBinding, ManifestExtent, SealedManifest},
    marker::Marker,
    object_name::{self, HeadName},
    sign::{
        BackupId, CertifiedTerm, CompositeSignature, HEAD_CERT_OFFSET, HEAD_FIRST_OFFSET,
        HEAD_SALT_OFFSET, HEAD_SIGNED_LEN, HEAD_TERM_OFFSET, HEAD_WRITER_OFFSET, HeadMessage,
        PUBLIC_LEN, SIGNATURE_LEN, WriterPublicKey, WriterSigningKey,
    },
    text::{BrowseCredential, CatalogCode, WriterCredential},
    tree::{DestinationId, Epoch, FounderRoot, Generation, Term, TermSalt},
};

const MAGIC: &[u8; 8] = b"backuph\0";
const FORMAT: u8 = 4;
const SUITE: u8 = 1;
const TAG_OFFSET: usize = HEAD_SIGNED_LEN;
const SIGNATURE_OFFSET: usize = TAG_OFFSET + 32;
pub const HEAD_LEN: usize = SIGNATURE_OFFSET + SIGNATURE_LEN;

#[derive(Clone, Copy)]
pub struct Publication {
    /// Greatest completed version, or zero if the names image has none.
    pub version: u64,
    pub commitment: blake3::Hash,
    /// Commitment of the newest acknowledged publication, if there is one.
    pub parent: Option<blake3::Hash>,
}

/// The actual bytes a writer may publish. Retries can resend these bytes.
pub struct SealedHead {
    wire: Box<[u8]>,
    name: HeadName,
}

impl SealedHead {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.wire
    }

    #[must_use]
    pub fn name(&self) -> HeadName {
        self.name
    }
}

/// A single head signing operation, already bound to its writer and message.
///
/// ```compile_fail,E0382
/// # use backup::format1::head::HeadDraft;
/// # fn retry(draft: HeadDraft<'_>) {
/// let _ = draft.sign();
/// let _ = draft.sign();
/// # }
/// ```
pub struct HeadDraft<'a> {
    writer: &'a WriterCredential,
    wire: Box<[u8]>,
    name: HeadName,
}

impl<'a> HeadDraft<'a> {
    /// # Errors
    /// Refuses a manifest for a different backup, destination or term, a
    /// generation before the term, an out-of-range version or a zero parent.
    pub fn new(
        writer: &'a WriterCredential,
        marker: &Marker,
        manifest: &SealedManifest,
        publication: Publication,
    ) -> Result<Self> {
        if !writer.backup().matches(marker.identity().backup()) {
            return Err(Error::Binding);
        }
        let term = writer.certificate();
        let binding = manifest.binding();
        if !manifest.backup().matches(writer.backup())
            || binding.destination != *marker.destination()
            || binding.term != term.term()
            || manifest.term_salt() != term.salt()
        {
            return Err(Error::Binding);
        }
        if binding.generation < term.first_generation() {
            return Err(Error::Wire("first generation"));
        }
        check_version(publication.version)?;
        let parent = publication.parent.unwrap_or(ZERO);
        if publication.parent == Some(ZERO) {
            return Err(Error::Wire("head parent"));
        }
        let mut wire = Vec::with_capacity(HEAD_LEN);
        wire.extend_from_slice(MAGIC);
        wire.extend_from_slice(&[FORMAT, SUITE]);
        wire.extend_from_slice(&binding.generation.get().to_be_bytes());
        wire.extend_from_slice(&publication.version.to_be_bytes());
        wire.extend_from_slice(marker.destination().as_bytes());
        let extent = manifest.extent();
        wire.extend_from_slice(&extent.length().to_be_bytes());
        wire.extend_from_slice(extent.hash().as_bytes());
        wire.extend_from_slice(publication.commitment.as_bytes());
        wire.extend_from_slice(parent.as_bytes());
        wire.extend_from_slice(&term.term().get().to_be_bytes());
        wire.extend_from_slice(term.salt().as_bytes());
        wire.extend_from_slice(&term.first_generation().get().to_be_bytes());
        wire.extend_from_slice(&binding.epoch.get().to_be_bytes());
        wire.extend_from_slice(term.writer_key().as_bytes());
        wire.extend_from_slice(term.signature().as_bytes());
        // Keep the unused signature and tag space private until signing succeeds.
        wire.resize(HEAD_LEN, 0);
        Ok(Self {
            writer,
            wire: wire.into_boxed_slice(),
            name: HeadName::new(term.term(), term.salt(), binding.generation),
        })
    }

    /// Spend the draft and verify the generated composite signature.
    ///
    /// # Errors
    /// Returns a derivation, signing or verification failure.
    pub fn sign(mut self) -> Result<SealedHead> {
        let (signed, trailer) = self.wire.split_at_mut(TAG_OFFSET);
        let message = HeadMessage::parse(signed)?;
        let (tag, signature) = trailer.split_at_mut(32);
        tag.copy_from_slice(self.writer.head_tag(&message)?.as_bytes());
        signature.copy_from_slice(self.writer.sign_head(&message)?.as_bytes());
        Ok(SealedHead {
            wire: self.wire,
            name: self.name,
        })
    }
}

impl FounderRoot {
    /// Sign with the existing certified term after deriving its writer from words.
    ///
    /// # Errors
    /// Refuses an unrelated certificate or an invalid publication.
    pub fn seal_head(
        &self,
        term: &CertifiedTerm,
        marker: &Marker,
        manifest: &SealedManifest,
        publication: Publication,
    ) -> Result<SealedHead> {
        HeadDraft::new(&self.recover_writer(term)?, marker, manifest, publication)?.sign()
    }
}

const ZERO: blake3::Hash = blake3::Hash::from_bytes([0; 32]);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    ReadOnly,
    Strict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureWarning {
    Certificate,
    Head,
    CertificateAndHead,
}

impl SignatureWarning {
    fn error(self) -> Error {
        Error::Wire(match self {
            Self::Certificate => "certificate",
            Self::Head => "head signature",
            Self::CertificateAndHead => "certificate and head signature",
        })
    }
}

#[derive(Clone, Copy)]
pub enum Authority<'a> {
    /// The marker's pinned founder key and the head's certified writer key.
    Public,
    Browse(&'a BrowseCredential),
    Founder(&'a FounderRoot),
    /// Uses the tag only for a pre-existing credential of this term and salt.
    Writer(&'a WriterCredential),
}

/// Certificate and tag evidence are independent of admission and placement.
/// A future selector can count either proof for its own certified fields.
pub struct Inspection<'a> {
    pub certificate: Result<CertifiedTerm>,
    pub tag_evidence: Option<TagEvidence<'a>>,
    pub admission: Result<Admission<'a>>,
}

/// Authentication of one candidate. Selection still has to establish which
/// head to use. A signature warning is admissible only for a read-only operation.
pub enum Admission<'a> {
    Clean(AdmittedHead<'a>),
    Warned(AdmittedHead<'a, SignatureWarning>),
}

impl<'a> Admission<'a> {
    /// Require an admitted head with both signatures verified.
    ///
    /// # Errors
    /// Returns the signature failures carried by a warned admission.
    pub fn require_clean(self) -> Result<AdmittedHead<'a>> {
        match self {
            Self::Clean(head) => Ok(head),
            Self::Warned(head) => Err(head.warning.error()),
        }
    }
}

pub struct TagEvidence<'a> {
    pub term: Term,
    pub salt: TermSalt,
    pub first: Generation,
    pub writer_key: &'a [u8; PUBLIC_LEN],
}

impl TagEvidence<'_> {
    #[must_use]
    pub fn directory(&self) -> object_name::TermDirectory {
        object_name::TermDirectory::new(self.term, &self.salt)
    }
}

/// A candidate that passed admission. It may be old, superseded or on a
/// different line. Obtain a [`SelectedHead`] before parsing its manifest.
/// The default warning type `()` denotes a clean admission.
pub struct AdmittedHead<'a, W = ()> {
    fields: HeadFields<'a>,
    warning: W,
}

struct HeadFields<'a> {
    backup: BackupId,
    binding: ManifestBinding,
    salt: TermSalt,
    publication: Publication,
    manifest_extent: ManifestExtent,
    wire: &'a [u8],
}

impl<W: Copy> AdmittedHead<'_, W> {
    #[must_use]
    pub fn backup(&self) -> &BackupId {
        &self.fields.backup
    }

    #[must_use]
    pub fn binding(&self) -> ManifestBinding {
        self.fields.binding
    }

    #[must_use]
    pub fn term_salt(&self) -> &TermSalt {
        &self.fields.salt
    }

    #[must_use]
    pub fn publication(&self) -> Publication {
        self.fields.publication
    }

    #[must_use]
    pub(crate) fn warning(&self) -> W {
        self.warning
    }

    #[must_use]
    pub fn manifest_extent(&self) -> ManifestExtent {
        self.fields.manifest_extent
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.fields.wire
    }

    /// Check the greatest completed version in the authenticated names image.
    ///
    /// # Errors
    /// Refuses a mismatch, including a zero version with a completed version.
    pub fn check_version(&self, greatest_completed: u64) -> Result<()> {
        if greatest_completed != self.publication().version {
            return Err(Error::Wire("head version"));
        }
        Ok(())
    }

    /// Check against the acknowledged parent when that history is available.
    ///
    /// # Errors
    /// Refuses a mismatch with the caller's established ancestry.
    pub fn check_parent(&self, acknowledged: Option<blake3::Hash>) -> Result<()> {
        if acknowledged != self.publication().parent {
            return Err(Error::Wire("head parent"));
        }
        Ok(())
    }

    pub(super) fn certificate(&self, marker: &Marker) -> Result<CertifiedTerm> {
        if !self.backup().matches(marker.identity().backup())
            || self.binding().destination != *marker.destination()
        {
            return Err(Error::Binding);
        }
        marker
            .identity()
            .verify_term(&signed_message(self.as_bytes())?)
    }

    pub(super) fn check_founder(&self, founder: &FounderRoot) -> Result<()> {
        if !founder.identity()?.backup().matches(self.backup()) {
            return Err(Error::Binding);
        }
        self.check_founder_tag(founder)
    }

    pub(super) fn check_founder_tag(&self, founder: &FounderRoot) -> Result<()> {
        founder_tag(self.as_bytes(), &signed_message(self.as_bytes())?, founder)
    }

    pub(super) fn check_tag(&self, writer: &WriterCredential) -> Result<()> {
        if !self.backup().matches(writer.backup()) {
            return Err(Error::Binding);
        }
        let wire = self.as_bytes();
        check_tag(wire, &writer.head_tag(&signed_message(wire)?)?)
    }
}

impl AdmittedHead<'_, SignatureWarning> {
    #[must_use]
    pub fn signature_warning(&self) -> SignatureWarning {
        self.warning
    }
}

/// An admitted head chosen for manifest access. A signature warning survives
/// selection. Ordinary selection will also check term, placement and floors.
///
/// ```compile_fail,E0308
/// # use backup::format1::head::{SelectedHead, SignatureWarning};
/// # fn recover(_: SelectedHead<'_>) {}
/// # fn attempt(head: SelectedHead<'_, SignatureWarning>) {
/// recover(head);
/// # }
/// ```
pub struct SelectedHead<'a, W = ()> {
    head: AdmittedHead<'a, W>,
}

impl<'a, W: Copy> SelectedHead<'a, W> {
    /// Select an admitted candidate by the user's exact catalog code.
    /// The caller still handles directory search and term evidence.
    ///
    /// # Errors
    /// Refuses a code for a different generation or commitment.
    pub fn select_by_exact_code(head: AdmittedHead<'a, W>, code: &CatalogCode) -> Result<Self> {
        if head.binding().generation != code.generation
            || !bool::from(
                head.publication()
                    .commitment
                    .as_bytes()
                    .ct_eq(code.commitment()),
            )
        {
            return Err(Error::Wire("head commitment"));
        }
        Ok(Self { head })
    }

    pub(crate) fn from_selected(
        wire: &'a [u8],
        path: &str,
        marker: &Marker,
        warning: W,
    ) -> Result<Self> {
        Ok(Self {
            head: AdmittedHead {
                fields: fields(wire, path, marker)?,
                warning,
            },
        })
    }

    #[must_use]
    pub fn admitted(&self) -> &AdmittedHead<'a, W> {
        &self.head
    }

    /// Bypass selection only for codec tests that have no destination listing.
    #[cfg(test)]
    pub(super) fn assume_selected_for_codec_test(head: AdmittedHead<'a, W>) -> Self {
        Self { head }
    }
}

fn u32_at(input: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_be_bytes(*field(input, offset)?))
}

fn u64_at(input: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_be_bytes(*field(input, offset)?))
}

fn hash_at(input: &[u8], offset: usize) -> Result<blake3::Hash> {
    Ok(blake3::Hash::from_bytes(*field(input, offset)?))
}

fn check_version(version: u64) -> Result<()> {
    if version > i64::MAX.unsigned_abs() {
        return Err(Error::Wire("head number"));
    }
    Ok(())
}

fn fields<'a>(wire: &'a [u8], path: &str, marker: &Marker) -> Result<HeadFields<'a>> {
    if wire.len() != HEAD_LEN {
        return Err(Error::Wire("head length"));
    }
    if field::<8>(wire, 0)? != MAGIC {
        return Err(Error::Wire("head magic"));
    }
    if *field::<1>(wire, 8)? != [FORMAT] {
        return Err(Error::Wire("head format"));
    }
    if *field::<1>(wire, 9)? != [SUITE] {
        return Err(Error::Wire("head suite"));
    }
    let generation = u64_at(wire, 10)?;
    let term = u32_at(wire, HEAD_TERM_OFFSET)?;
    let salt = field::<32>(wire, HEAD_SALT_OFFSET)?;
    if !object_name::matches_head(path, term, salt, generation) {
        return Err(Error::Wire("head path"));
    }
    let destination = DestinationId::parse(field::<16>(wire, 26)?)?;
    if destination != *marker.destination() {
        return Err(Error::Wire("destination"));
    }
    let first = u64_at(wire, HEAD_FIRST_OFFSET)?;
    if generation < first {
        return Err(Error::Wire("first generation"));
    }
    let number = |_| Error::Wire("head number");
    Generation::new(first).map_err(number)?;
    let generation = Generation::new(generation).map_err(number)?;
    let term = Term::new(term).map_err(number)?;
    let epoch = Epoch::new(u32_at(wire, 190)?).map_err(number)?;
    let version = u64_at(wire, 18)?;
    check_version(version)?;
    let manifest_extent = ManifestExtent::new(u64_at(wire, 42)?, hash_at(wire, 50)?)?;
    let parent = hash_at(wire, 114)?;
    Ok(HeadFields {
        backup: *marker.identity().backup(),
        binding: ManifestBinding {
            destination,
            generation,
            term,
            epoch,
        },
        salt: TermSalt::parse(salt)?,
        publication: Publication {
            version,
            commitment: hash_at(wire, 82)?,
            parent: (parent != ZERO).then_some(parent),
        },
        manifest_extent,
        wire,
    })
}

fn signed_message(wire: &[u8]) -> Result<HeadMessage<'_>> {
    if wire.len() != HEAD_LEN {
        return Err(Error::Wire("head length"));
    }
    HeadMessage::parse(field::<HEAD_SIGNED_LEN>(wire, 0)?)
}

fn check_tag(wire: &[u8], tag: &blake3::Hash) -> Result<()> {
    if !bool::from(tag.as_bytes().ct_eq(field::<32>(wire, TAG_OFFSET)?)) {
        return Err(Error::Wire("head tag"));
    }
    Ok(())
}

fn founder_tag(wire: &[u8], message: &HeadMessage<'_>, root: &FounderRoot) -> Result<()> {
    let owner = root.owner(message.term()?, &message.salt()?)?;
    check_tag(wire, &owner.head_key()?.tag(message))?;
    let actual = WriterSigningKey::new(&owner)?.public_key();
    if !bool::from(
        actual
            .as_bytes()
            .ct_eq(field::<PUBLIC_LEN>(wire, HEAD_WRITER_OFFSET)?),
    ) {
        return Err(Error::Wire("head writer"));
    }
    Ok(())
}

fn tag_proof<'a>(
    wire: &'a [u8],
    marker: &Marker,
    authority: &Authority<'_>,
    operation: Operation,
) -> Result<Option<TagEvidence<'a>>> {
    let message = signed_message(wire)?;
    let writer = match authority {
        Authority::Public | Authority::Browse(_) => return Ok(None),
        Authority::Founder(root) => {
            if operation == Operation::Strict {
                if !root
                    .identity()?
                    .backup()
                    .matches(marker.identity().backup())
                {
                    return Err(Error::Binding);
                }
            } else if !marker.identity().matches_words(root)? {
                return Err(Error::Binding);
            }
            None
        }
        Authority::Writer(writer) => {
            if !writer.backup().matches(marker.identity().backup()) {
                return Err(Error::Binding);
            }
            if !writer.has_trusted_head_key() {
                return Ok(None);
            }
            Some(*writer)
        }
    };
    let term = message.term()?;
    let salt = message.salt()?;
    let writer_key = field::<PUBLIC_LEN>(wire, HEAD_WRITER_OFFSET)?;
    if let Some(writer) = writer {
        let certified = writer.certificate();
        if term != certified.term() || &salt != certified.salt() {
            return Ok(None);
        }
        check_tag(wire, &writer.head_tag(&message)?)?;
    }
    if let Authority::Founder(root) = authority {
        founder_tag(wire, &message, root)?;
    }
    let first = Generation::new(u64_at(wire, HEAD_FIRST_OFFSET)?)?;
    Ok(Some(TagEvidence {
        term,
        salt,
        first,
        writer_key,
    }))
}

fn verify_signature(wire: &[u8], key: &WriterPublicKey) -> Result<()> {
    key.verify_head(
        &signed_message(wire)?,
        &CompositeSignature::parse(field::<SIGNATURE_LEN>(wire, SIGNATURE_OFFSET)?)?,
    )
}

fn signature_warning(
    wire: &[u8],
    certificate: &Result<CertifiedTerm>,
    trusted: Option<&TagEvidence<'_>>,
) -> Option<SignatureWarning> {
    if let Ok(certified) = certificate {
        return verify_signature(wire, certified.writer_key())
            .err()
            .map(|_| SignatureWarning::Head);
    }
    if let Some(proof) = trusted {
        // The checked tag binds the writer key even when the certificate fails.
        let signature =
            WriterPublicKey::parse(proof.writer_key).and_then(|key| verify_signature(wire, &key));
        if signature.is_err() {
            return Some(SignatureWarning::CertificateAndHead);
        }
    }
    Some(SignatureWarning::Certificate)
}

/// Check a candidate at its exact relative path. Certificate evidence is
/// attempted even when another check refuses the candidate. A slot-derived
/// writer never supplies trusted-tag evidence.
///
/// Credential identity is checked against the marker before using secret
/// material. Exact browse term and epoch binding is checked at manifest open,
/// after the head has been selected.
#[must_use]
pub fn inspect<'a>(
    wire: &'a [u8],
    path: &str,
    marker: &Marker,
    authority: Authority<'_>,
    operation: Operation,
) -> Inspection<'a> {
    let structural = fields(wire, path, marker);
    let tag = tag_proof(wire, marker, &authority, operation);
    let certificate =
        signed_message(wire).and_then(|message| marker.identity().verify_term(&message));
    let admission = structural.and_then(|fields| {
        let trusted = tag.as_ref().map_err(|error| *error)?.as_ref();
        if let Authority::Browse(browse) = authority
            && !browse.backup().matches(&fields.backup)
        {
            return Err(Error::Binding);
        }
        match signature_warning(wire, &certificate, trusted) {
            None => Ok(Admission::Clean(AdmittedHead {
                fields,
                warning: (),
            })),
            Some(warning) if trusted.is_some() && operation == Operation::ReadOnly => {
                Ok(Admission::Warned(AdmittedHead { fields, warning }))
            }
            Some(warning) => Err(warning.error()),
        }
    });
    Inspection {
        certificate,
        tag_evidence: tag.ok().flatten(),
        admission,
    }
}

// Keep head construction and raw certificate verification on the same layout.
const _: () = assert!(HEAD_CERT_OFFSET == HEAD_WRITER_OFFSET + PUBLIC_LEN && HEAD_LEN == 8956);

/// What somebody without the writer's key can make of a genuine head: another
/// generation, signed with a key of their own, which the head names with
/// `own_key`.
#[cfg(test)]
pub(crate) fn forged(
    genuine: &[u8],
    generation: Generation,
    own: &FounderRoot,
    own_key: bool,
) -> Result<Box<[u8]>> {
    let mut wire: Box<[u8]> = genuine.into();
    let message = signed_message(genuine)?;
    let key = WriterSigningKey::new(&own.owner(message.term()?, &message.salt()?)?)?;
    let start = MAGIC.len() + 2;
    wire.get_mut(start..start + 8)
        .ok_or(Error::Wire("head"))?
        .copy_from_slice(&generation.get().to_be_bytes());
    if own_key {
        wire.get_mut(HEAD_WRITER_OFFSET..HEAD_CERT_OFFSET)
            .ok_or(Error::Wire("head"))?
            .copy_from_slice(key.public_key().as_bytes());
    }
    let tag = own.head_tag(&signed_message(&wire)?)?;
    wire.get_mut(TAG_OFFSET..SIGNATURE_OFFSET)
        .ok_or(Error::Wire("head"))?
        .copy_from_slice(tag.as_bytes());
    let signature = key.sign_head(&signed_message(&wire)?)?;
    wire.get_mut(SIGNATURE_OFFSET..)
        .ok_or(Error::Wire("head"))?
        .copy_from_slice(signature.as_bytes());
    Ok(wire)
}
