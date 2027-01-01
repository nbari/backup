use std::fmt;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::hpke::{BackupKeys, Role, Session, SessionWrap, Slot, SlotBinding, new_session};
use super::kem::{PUBLIC_LEN as KEM_LEN, RecipientKey};
use super::sign::{
    BackupId, CertifiedTerm, CompositeSignature, FounderIdentity, FounderPublicKey, HeadMessage,
    PUBLIC_LEN as SIG_KEY_LEN, SIGNATURE_LEN, WriterSigningKey,
};
use super::tree::{
    BrowseKey, ContentManifestKey, DestinationId, Epoch, FounderRoot, Generation, ManifestSalt,
    NamesManifestKey, Owner, Root, SessionIdent, Shared, Term, TermSalt,
};
use super::words::ascii_space;
use super::{Error, Result, field};

const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
const RECIPIENT: &str = "backup-recipient-1";
const REFERENCE: &str = "backup-ref-1";
const BROWSE: &str = "backup-browse-1";
pub(crate) const WRITER_PREFIX: &str = "backup-writer-1";
const CATALOG: &str = "backup-catalog-";
const WRITER_PAYLOAD: usize = 6683;
const WRITER_LEN: usize = 10715;
const CHECK_LEN: usize = 4;

/// An owned buffer for credentials or words that are deliberately shown to the user.
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    #[must_use]
    pub fn new(text: String) -> Self {
        Self(Zeroizing::new(text))
    }

    pub(super) fn from_buffer(text: Zeroizing<String>) -> Self {
        Self(text)
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("SecretText([redacted])")
    }
}

fn trim(text: &str) -> &str {
    text.trim_matches(|ch: char| ch.is_ascii() && ascii_space(ch as u8))
}

pub(super) fn base32_encode(
    input: impl Iterator<Item = u8>,
    mut emit: impl FnMut(char),
) -> Result<()> {
    let mut bits = Zeroizing::new(0u16);
    let mut available = 0;
    for byte in input {
        *bits = (*bits << 8) | u16::from(byte);
        available += 8;
        while available >= 5 {
            available -= 5;
            let index = usize::from((*bits >> available) & 31);
            emit(char::from(*ALPHABET.get(index).ok_or(Error::Base32)?));
        }
    }
    if available != 0 {
        let index = usize::from((*bits << (5 - available)) & 31);
        emit(char::from(*ALPHABET.get(index).ok_or(Error::Base32)?));
    }
    Ok(())
}

pub(super) fn base32_decode(encoded: &[u8], decoded: &mut [u8]) -> Result<()> {
    if encoded.len() != (decoded.len() * 8).div_ceil(5) {
        return Err(Error::Length);
    }
    let mut bytes = decoded.iter_mut();
    let mut bits = Zeroizing::new(0u16);
    let mut available = 0;
    for &ch in encoded {
        let value = match ch {
            b'a'..=b'z' => ch - b'a',
            b'2'..=b'7' => ch - b'2' + 26,
            _ => return Err(Error::Base32),
        };
        *bits = (*bits << 5) | u16::from(value);
        available += 5;
        if available >= 8 {
            available -= 8;
            *bytes.next().ok_or(Error::Length)? = (*bits >> available)
                .to_le_bytes()
                .first()
                .copied()
                .ok_or(Error::Base32)?;
        }
    }
    if *bits & ((1 << available) - 1) != 0 {
        return Err(Error::Base32);
    }
    Ok(())
}

fn text_checksum(prefix: &str, parts: &[&[u8]]) -> blake3::Hash {
    let mut digest = Zeroizing::new(blake3::Hasher::new());
    digest.update(prefix.as_bytes());
    for part in parts {
        digest.update(part);
    }
    digest.finalize()
}

fn encode(prefix: &str, parts: &[&[u8]]) -> Result<SecretText> {
    let len = parts.iter().map(|part| part.len()).sum::<usize>();
    let extent = prefix.len() + ((len + CHECK_LEN) * 8).div_ceil(5);
    let mut text = SecretText::new(String::with_capacity(extent));
    encode_into(prefix, parts, &mut text)?;
    Ok(text)
}

fn encode_into(prefix: &str, parts: &[&[u8]], text: &mut SecretText) -> Result<()> {
    text.0.push_str(prefix);
    let sum = Zeroizing::new(text_checksum(prefix, parts));
    base32_encode(
        parts
            .iter()
            .copied()
            .flatten()
            .chain(sum.as_bytes().iter().take(CHECK_LEN))
            .copied(),
        |ch| text.0.push(ch),
    )
}

fn decode<const TOTAL: usize>(input: &str, prefix: &str) -> Result<Zeroizing<[u8; TOTAL]>> {
    let text = trim(input);
    if text.len() != prefix.len() + (TOTAL * 8).div_ceil(5) {
        return Err(Error::Length);
    }
    let encoded = text.strip_prefix(prefix).ok_or(Error::Prefix)?;
    let mut raw = Zeroizing::new([0; TOTAL]);
    base32_decode(encoded.as_bytes(), raw.as_mut())?;
    let (payload, check) = raw.split_at(TOTAL - CHECK_LEN);
    let digest = Zeroizing::new(text_checksum(prefix, &[payload]));
    if !bool::from(check.ct_eq(field::<CHECK_LEN>(digest.as_bytes(), 0)?)) {
        return Err(Error::Checksum);
    }
    Ok(raw)
}

fn version<const N: usize>(raw: &[u8]) -> Result<()> {
    if *field::<N>(raw, 0)? != [1; N] {
        return Err(Error::Suite);
    }
    Ok(())
}

impl RecipientKey {
    /// # Errors
    /// Refuses a malformed recipient string or invalid key.
    pub fn from_recipient_text(input: &str) -> Result<Self> {
        let raw = decode::<{ 1 + KEM_LEN + CHECK_LEN }>(input, RECIPIENT)?;
        version::<1>(raw.as_ref())?;
        Self::parse(field::<KEM_LEN>(raw.as_ref(), 1)?)
    }

    /// # Errors
    /// Returns an error if the encoding alphabet cannot represent the key.
    pub fn to_recipient_text(&self) -> Result<String> {
        Ok(encode(RECIPIENT, &[&[1], self.as_bytes()])?
            .expose()
            .to_owned())
    }

    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        let mut digest = blake3::Hasher::new();
        digest.update(&[1]).update(self.as_bytes());
        let mut value = [0; 16];
        for (byte, source) in value.iter_mut().zip(digest.finalize().as_bytes()) {
            *byte = *source;
        }
        Fingerprint(value)
    }
}

pub struct Fingerprint([u8; 16]);

impl Fingerprint {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, group) in self.0.as_chunks::<2>().0.iter().enumerate() {
            if index != 0 {
                out.write_str("-")?;
            }
            out.write_str(&hex::encode(group))?;
        }
        Ok(())
    }
}

impl BackupId {
    /// # Errors
    /// Refuses a malformed reference or unsupported format.
    pub fn from_reference_text(input: &str) -> Result<Self> {
        let raw = decode::<{ 1 + 32 + CHECK_LEN }>(input, REFERENCE)?;
        version::<1>(raw.as_ref())?;
        Self::parse(field::<32>(raw.as_ref(), 1)?)
    }

    /// # Errors
    /// Returns an error if the encoding alphabet cannot represent the ID.
    pub fn to_reference_text(&self) -> Result<String> {
        Ok(encode(REFERENCE, &[&[1], self.as_bytes()])?
            .expose()
            .to_owned())
    }
}

/// The names key bound to a backup, term and epoch.
///
/// ```
/// # use backup::format1::{Error, text::{BrowseCredential, WriterCredential}, tree::Epoch};
/// # fn rotate(writer: &WriterCredential, next: Epoch) -> Result<BrowseCredential, Error> {
/// writer.browse_credential(next)
/// # }
/// ```
///
/// ```compile_fail,E0451
/// # use backup::format1::{text::BrowseCredential, tree::Epoch};
/// # fn relabel(credential: BrowseCredential, next: Epoch) -> BrowseCredential {
/// BrowseCredential { epoch: next, ..credential }
/// # }
/// ```
pub struct BrowseCredential {
    backup: BackupId,
    term: Term,
    epoch: Epoch,
    key: BrowseKey,
}

impl BrowseCredential {
    pub(super) fn from_owner(backup: BackupId, owner: &Owner, epoch: Epoch) -> Result<Self> {
        Ok(Self::from_slot(
            backup,
            owner.term(),
            epoch,
            owner.browse_key(epoch)?,
        ))
    }

    pub(super) fn from_slot(backup: BackupId, term: Term, epoch: Epoch, key: BrowseKey) -> Self {
        Self {
            backup,
            term,
            epoch,
            key,
        }
    }

    #[must_use]
    pub fn backup(&self) -> &BackupId {
        &self.backup
    }

    #[must_use]
    pub fn term(&self) -> Term {
        self.term
    }

    #[must_use]
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// # Errors
    /// Returns an error if key derivation fails.
    pub fn manifest_key(
        &self,
        destination: &DestinationId,
        generation: Generation,
        salt: &ManifestSalt,
    ) -> Result<NamesManifestKey> {
        self.key.manifest_key(destination, generation, salt)
    }

    /// # Errors
    /// Returns an error if key derivation fails.
    pub fn commit(
        &self,
        generation: Generation,
        names: &blake3::Hash,
        content: &blake3::Hash,
    ) -> Result<blake3::Hash> {
        Ok(self
            .key
            .commitment_key()?
            .commit(generation, names, content))
    }

    /// # Errors
    /// Refuses malformed text and invalid format, term, or epoch.
    pub fn parse(input: SecretText) -> Result<Self> {
        let raw = decode::<{ 73 + CHECK_LEN }>(input.expose(), BROWSE)?;
        drop(input);
        let raw = raw.as_ref();
        version::<1>(raw)?;
        Ok(Self {
            backup: BackupId::parse(field::<32>(raw, 1)?)?,
            term: Term::new(u32::from_be_bytes(*field(raw, 33)?))?,
            epoch: Epoch::new(u32::from_be_bytes(*field(raw, 37)?))?,
            key: BrowseKey::from_bytes(field(raw, 41)?),
        })
    }

    /// # Errors
    /// Refuses an identity, term, or epoch different from the credential's binding.
    pub fn check_binding(&self, backup: &BackupId, term: Term, epoch: Epoch) -> Result<()> {
        if !self.backup.matches(backup) || self.term != term || self.epoch != epoch {
            return Err(Error::Binding);
        }
        Ok(())
    }

    /// # Errors
    /// Returns an error if the encoding alphabet cannot represent the payload.
    pub fn to_text(&self) -> Result<SecretText> {
        encode(
            BROWSE,
            &[
                &[1],
                self.backup.as_bytes(),
                &self.term.get().to_be_bytes(),
                &self.epoch.get().to_be_bytes(),
                self.key.bytes(),
            ],
        )
    }
}

/// A writer for one certified term. The founder issues it, a co-owner opens
/// it from a slot, or the host imports it from a checked writer string.
///
/// ```
/// # use backup::format1::{Error, text::WriterCredential, tree::{FounderRoot, Generation, Term, TermSalt}};
/// # fn issue(root: &FounderRoot, term: Term, salt: TermSalt, first: Generation) -> Result<WriterCredential, Error> {
/// root.issue_writer(term, salt, first)
/// # }
/// ```
///
/// ```compile_fail,E0451
/// # use backup::format1::{Error, text::WriterCredential, tree::{FounderRoot, Generation, Term, TermSalt}};
/// # fn mix(root: &FounderRoot, other: &FounderRoot, term: Term, salt: TermSalt, first: Generation) -> Result<WriterCredential, Error> {
/// let writer = root.issue_writer(term, salt, first)?;
/// Ok(WriterCredential { keys: other.backup_keys()?, ..writer })
/// # }
/// ```
pub struct WriterCredential {
    certificate: CertifiedTerm,
    trusted_head_key: bool,
    owner: Owner,
    keys: BackupKeys,
}

impl FounderRoot {
    /// Issue a new writer credential and its founder certificate.
    ///
    /// # Errors
    /// Returns an error if derivation, signing, or verification fails.
    pub fn issue_writer(
        &self,
        term: Term,
        salt: TermSalt,
        first: Generation,
    ) -> Result<WriterCredential> {
        let owner = self.owner(term, &salt)?;
        let writer = WriterSigningKey::new(&owner)?.public_key();
        let certificate = self.signing_key()?.certify(term, salt, first, writer)?;
        Ok(WriterCredential::new(certificate, owner, self.shared()?))
    }

    /// Recreate credentials for an existing certificate from the founding words.
    ///
    /// # Errors
    /// Refuses a certificate for different words or a different derived writer.
    pub fn recover_writer(&self, certificate: &CertifiedTerm) -> Result<WriterCredential> {
        if !self
            .identity()?
            .backup()
            .matches(certificate.identity().backup())
        {
            return Err(Error::Binding);
        }
        let owner = self.owner(certificate.term(), certificate.salt())?;
        let mut writer = WriterCredential::from_slot(certificate.clone(), owner, self.shared()?)?;
        writer.trusted_head_key = true;
        Ok(writer)
    }
}

impl WriterCredential {
    fn new(certificate: CertifiedTerm, owner: Owner, shared: Shared) -> Self {
        let keys = BackupKeys::new(*certificate.identity().backup(), shared);
        Self {
            certificate,
            trusted_head_key: true,
            owner,
            keys,
        }
    }

    pub(super) fn from_slot(
        certificate: CertifiedTerm,
        owner: Owner,
        shared: Shared,
    ) -> Result<Self> {
        if !owner.matches_binding(certificate.term(), certificate.salt())
            || !bool::from(
                WriterSigningKey::new(&owner)?
                    .public_key()
                    .as_bytes()
                    .ct_eq(certificate.writer_key().as_bytes()),
            )
        {
            return Err(Error::Binding);
        }
        let mut writer = Self::new(certificate, owner, shared);
        writer.trusted_head_key = false;
        Ok(writer)
    }

    /// # Errors
    /// Refuses malformed text, invalid keys, or a failed certificate check.
    pub fn parse(input: SecretText) -> Result<Self> {
        let result = Self::parse_line(input.expose());
        drop(input);
        result
    }

    fn parse_line(line: &str) -> Result<Self> {
        let raw = decode::<{ WRITER_PAYLOAD + CHECK_LEN }>(line, WRITER_PREFIX)?;
        let raw = raw.as_ref();
        version::<2>(raw)?;
        let term = Term::new(u32::from_be_bytes(*field(raw, 2)?))?;
        let salt = TermSalt::parse(field::<32>(raw, 6)?)?;
        let first = Generation::new(u64::from_be_bytes(*field(raw, 38)?))?;
        let owner = Owner::from_bytes(field(raw, 46)?, term, salt);
        let identity = FounderIdentity::new(
            FounderPublicKey::parse(field::<SIG_KEY_LEN>(raw, 110)?)?,
            RecipientKey::parse(field::<KEM_LEN>(raw, 2094)?)?,
        );
        let certificate = CertifiedTerm::verify(
            identity,
            term,
            salt,
            first,
            WriterSigningKey::new(&owner)?.public_key(),
            CompositeSignature::parse(field::<SIGNATURE_LEN>(raw, 3310)?)?,
        )?;
        Ok(Self::new(
            certificate,
            owner,
            Shared::from_bytes(field(raw, 78)?),
        ))
    }

    #[must_use]
    pub fn certificate(&self) -> &CertifiedTerm {
        &self.certificate
    }

    #[must_use]
    pub fn backup(&self) -> &BackupId {
        self.keys.backup()
    }

    #[must_use]
    pub fn term(&self) -> Term {
        self.certificate.term()
    }

    #[must_use]
    pub fn backup_keys(&self) -> &BackupKeys {
        &self.keys
    }

    /// # Errors
    /// Returns an error if session generation fails.
    pub fn new_session(&self) -> Result<Session> {
        new_session(*self.backup(), self.keys.shared().wrap_secret()?)
    }

    /// # Errors
    /// Refuses sessions from a different backup or failed sealing.
    pub fn seal_session(&self, recipient: &RecipientKey, session: &Session) -> Result<SessionWrap> {
        self.keys.seal_session(recipient, session)
    }

    /// Open a wrap with a recipient's words and seal it to the supplied new recipient.
    ///
    /// # Errors
    /// Returns an error if authentication, derivation, or sealing fails.
    pub fn rewrap_session(
        &self,
        root: &Root,
        recipient: &RecipientKey,
        ident: &SessionIdent,
        wrap: &SessionWrap,
    ) -> Result<SessionWrap> {
        self.seal_session(recipient, &self.keys.open_session(root, ident, wrap)?)
    }

    /// # Errors
    /// Returns an error if derivation, recipient key validation, or sealing fails.
    pub fn seal_slot(&self, recipient: &RecipientKey, role: Role, epoch: Epoch) -> Result<Slot> {
        let binding = SlotBinding {
            backup: *self.backup(),
            role,
            term: self.term(),
            salt: *self.certificate.salt(),
            epoch,
        };
        Slot::seal(recipient, &binding, &self.owner, self.keys.shared())
    }

    /// # Errors
    /// Returns an error if browse key derivation fails.
    pub fn browse_credential(&self, epoch: Epoch) -> Result<BrowseCredential> {
        BrowseCredential::from_owner(*self.backup(), &self.owner, epoch)
    }

    /// Derive the opening keys for a stored manifest.
    ///
    /// ```compile_fail,E0599
    /// # use backup::format1::{sealed_stream::StreamLength, text::WriterCredential,
    /// #     tree::{DestinationId, Epoch, Generation, ManifestSalt}};
    /// # fn reseal(writer: &WriterCredential, epoch: Epoch, dest: &DestinationId,
    /// #     generation: Generation, salt: &ManifestSalt, length: StreamLength)
    /// #     -> Result<(), backup::format1::Error> {
    /// let (names, _) = writer.manifest_keys(epoch, dest, generation, salt)?;
    /// let _ = names.seal(&b"names"[..], std::io::sink(), length);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// ```compile_fail,E0599
    /// # use backup::format1::{sealed_stream::StreamLength, text::WriterCredential,
    /// #     tree::{DestinationId, Epoch, Generation, ManifestSalt}};
    /// # fn reseal(writer: &WriterCredential, epoch: Epoch, dest: &DestinationId,
    /// #     generation: Generation, salt: &ManifestSalt, length: StreamLength)
    /// #     -> Result<(), backup::format1::Error> {
    /// let (_, content) = writer.manifest_keys(epoch, dest, generation, salt)?;
    /// let _ = content.seal(&b"content"[..], std::io::sink(), length);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    /// Returns an error if key derivation fails.
    pub fn manifest_keys(
        &self,
        epoch: Epoch,
        destination: &DestinationId,
        generation: Generation,
        salt: &ManifestSalt,
    ) -> Result<(NamesManifestKey, ContentManifestKey)> {
        Ok((
            self.browse_credential(epoch)?
                .manifest_key(destination, generation, salt)?,
            self.content_manifest_key(epoch, destination, generation, salt)?,
        ))
    }

    pub(super) fn content_manifest_key(
        &self,
        epoch: Epoch,
        destination: &DestinationId,
        generation: Generation,
        salt: &ManifestSalt,
    ) -> Result<ContentManifestKey> {
        self.owner
            .content_key(epoch)?
            .manifest_key(destination, generation, salt)
    }

    pub(super) fn has_trusted_head_key(&self) -> bool {
        self.trusted_head_key
    }

    /// Compute a tag for a head of this term and salt, independently of its signature checks.
    ///
    /// # Errors
    /// Refuses a head of a different term or salt and reports derivation failures.
    pub fn head_tag(&self, head: &HeadMessage<'_>) -> Result<blake3::Hash> {
        if !self.owner.matches_binding(head.term()?, &head.salt()?) {
            return Err(Error::Binding);
        }
        Ok(self.owner.head_key()?.tag(head))
    }

    /// # Errors
    /// Refuses a head outside this certificate or a signing or verification failure.
    pub(super) fn sign_head(&self, head: &HeadMessage<'_>) -> Result<CompositeSignature> {
        self.certificate.check_head_for_signing(head)?;
        WriterSigningKey::new(&self.owner)?.sign_head(head)
    }

    /// # Errors
    /// Returns an error if the encoding alphabet cannot represent the payload.
    pub fn to_text(&self) -> Result<SecretText> {
        let mut text = SecretText::new(String::with_capacity(WRITER_LEN));
        self.write_text(&mut text)?;
        Ok(text)
    }

    fn write_text(&self, text: &mut SecretText) -> Result<()> {
        encode_into(
            WRITER_PREFIX,
            &[
                &[1, 1],
                &self.term().get().to_be_bytes(),
                self.certificate.salt().as_bytes(),
                &self.certificate.first_generation().get().to_be_bytes(),
                self.owner.bytes(),
                self.keys.shared().bytes(),
                self.certificate.identity().signing_key().as_bytes(),
                self.certificate.identity().recipient_key().as_bytes(),
                self.certificate.signature().as_bytes(),
            ],
            text,
        )
    }
}

pub struct KeyFile {
    current: WriterCredential,
    previous: Option<WriterCredential>,
}

impl KeyFile {
    /// # Errors
    /// Refuses an earlier credential in the wrong order or for incompatible backup keys.
    pub fn new(current: WriterCredential, previous: Option<WriterCredential>) -> Result<Self> {
        if let Some(earlier) = &previous
            && (earlier.term() >= current.term()
                || !earlier.backup().matches(current.backup())
                || !bool::from(
                    earlier
                        .keys
                        .shared()
                        .bytes()
                        .ct_eq(current.keys.shared().bytes()),
                ))
        {
            return Err(Error::KeyFile);
        }
        Ok(Self { current, previous })
    }

    #[must_use]
    pub fn current(&self) -> &WriterCredential {
        &self.current
    }

    #[must_use]
    pub fn previous(&self) -> Option<&WriterCredential> {
        self.previous.as_ref()
    }

    #[must_use]
    pub fn into_current(self) -> WriterCredential {
        self.current
    }

    pub(crate) fn into_credentials(self) -> (WriterCredential, Option<WriterCredential>) {
        (self.current, self.previous)
    }

    /// # Errors
    /// Refuses invalid writer strings, wrong order, or lines that disagree on the backup or shared key.
    pub fn parse(input: SecretText) -> Result<Self> {
        let result = Self::parse_text(input.expose());
        drop(input);
        result
    }

    fn parse_text(input: &str) -> Result<Self> {
        let mut lines = input.strip_suffix('\n').ok_or(Error::KeyFile)?.split('\n');
        let current = lines
            .next()
            .filter(|line| !trim(line).is_empty())
            .ok_or(Error::KeyFile)?;
        let previous = lines.next();
        if lines.next().is_some() || previous.is_some_and(|line| trim(line).is_empty()) {
            return Err(Error::KeyFile);
        }
        let current = WriterCredential::parse_line(current)?;
        let previous = previous.map(WriterCredential::parse_line).transpose()?;
        Self::new(current, previous)
    }

    /// # Errors
    /// Returns an error if encoding fails.
    pub fn to_text(&self) -> Result<SecretText> {
        let mut result = SecretText::new(String::with_capacity(2 * (WRITER_LEN + 1)));
        for key in std::iter::once(&self.current).chain(self.previous.as_ref()) {
            key.write_text(&mut result)?;
            result.0.push('\n');
        }
        Ok(result)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CatalogCode {
    pub generation: Generation,
    commitment: [u8; 32],
}

impl CatalogCode {
    /// # Errors
    /// Refuses a commitment of the wrong extent.
    pub fn new(generation: Generation, commitment: &[u8]) -> Result<Self> {
        Ok(Self {
            generation,
            commitment: *super::bytes(commitment)?,
        })
    }

    #[must_use]
    pub fn commitment(&self) -> &[u8] {
        &self.commitment
    }

    /// # Errors
    /// Refuses a malformed generation, grouping, alphabet, or checksum.
    pub fn parse(input: &str) -> Result<Self> {
        let mut normalized = Zeroizing::new([0; 104]);
        let mut length = 0;
        for ch in input.bytes().filter(|ch| !ascii_space(*ch)) {
            *normalized.get_mut(length).ok_or(Error::Length)? = ch.to_ascii_lowercase();
            length += 1;
        }
        let normalized = normalized.get(..length).ok_or(Error::Length)?;
        let text = std::str::from_utf8(normalized).map_err(|_| Error::Base32)?;
        let rest = text.strip_prefix(CATALOG).ok_or(Error::Prefix)?;
        let (generation, encoded) = rest.split_once('-').ok_or(Error::Length)?;
        let generation = parse_generation(generation)?;
        let mut base32 = Zeroizing::new([0; 56]);
        let mut count = 0;
        let mut separated = false;
        for ch in encoded.bytes() {
            if ch == b'-' {
                if separated || count == 0 || count == 56 || count % 4 != 0 {
                    return Err(Error::Base32);
                }
                separated = true;
            } else {
                *base32.get_mut(count).ok_or(Error::Length)? = ch;
                count += 1;
                separated = false;
            }
        }
        if count != 56 {
            return Err(Error::Length);
        }
        let mut raw = Zeroizing::new([0; 35]);
        base32_decode(base32.as_ref(), raw.as_mut())?;
        let (commitment, check) = raw.split_at(32);
        let result = Self::new(generation, commitment)?;
        if !bool::from(check.ct_eq(field::<3>(result.checksum().as_bytes(), 0)?)) {
            return Err(Error::Checksum);
        }
        Ok(result)
    }

    fn checksum(&self) -> blake3::Hash {
        blake3::Hasher::new_derive_key("backup 1 catalog code")
            .update(&self.generation.get().to_be_bytes())
            .update(&self.commitment)
            .finalize()
    }

    /// # Errors
    /// Returns an error if the encoding alphabet cannot represent the code.
    pub fn to_text(&self) -> Result<String> {
        let mut text = format!("{CATALOG}{}-", self.generation.get());
        let mut count = 0;
        let digest = self.checksum();
        base32_encode(
            self.commitment
                .iter()
                .chain(digest.as_bytes().iter().take(3))
                .copied(),
            |ch| {
                if count != 0 && count % 4 == 0 {
                    text.push('-');
                }
                text.push(ch);
                count += 1;
            },
        )?;
        Ok(text)
    }
}

fn parse_generation(text: &str) -> Result<Generation> {
    if text.starts_with('0') || !text.bytes().all(|ch| ch.is_ascii_digit()) {
        return Err(Error::Number);
    }
    Generation::new(text.parse().map_err(|_| Error::Number)?)
}

#[cfg(unix)]
impl KeyFile {
    /// Open the private key file and validate each credential.
    ///
    /// # Errors
    /// Refuses inaccessible files, wrong permissions, or invalid credentials.
    pub fn load(path: &std::path::Path) -> Result<Self> {
        use std::io::Read as _;
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

        let refused = |err: std::io::Error| {
            err.raw_os_error()
                .map_or(Error::KeyFile, Error::KeyFileRead)
        };
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(refused)?;
        let metadata = file.metadata().map_err(refused)?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o7777 != 0o600 {
            return Err(Error::KeyFile);
        }
        let mut buffer = Zeroizing::new([0; 4096]);
        let mut text = SecretText::new(String::with_capacity(2 * (WRITER_LEN + 1)));
        let mut lines = 0;
        let mut length = 0;
        let mut trailing = false;
        let mut ended_with_lf = false;
        loop {
            let count = file.read(buffer.as_mut()).map_err(refused)?;
            if count == 0 {
                break;
            }
            let received = buffer.get_mut(..count).ok_or(Error::KeyFile)?;
            for byte in received {
                let value = *byte;
                zeroize::Zeroize::zeroize(byte);
                ended_with_lf = value == b'\n';
                if ended_with_lf {
                    if length == 0 || lines == 2 {
                        return Err(Error::KeyFile);
                    }
                    text.0.push('\n');
                    lines += 1;
                    length = 0;
                    trailing = false;
                } else if ascii_space(value) {
                    trailing = length != 0;
                } else {
                    if trailing || lines == 2 || length == WRITER_LEN || !value.is_ascii() {
                        return Err(Error::KeyFile);
                    }
                    text.0.push(char::from(value));
                    length += 1;
                }
            }
        }
        if !ended_with_lf {
            return Err(Error::KeyFile);
        }
        Self::parse(text)
    }

    pub(crate) fn temporary_path(path: &std::path::Path) -> Result<std::path::PathBuf> {
        let mut name = std::ffi::OsString::from(".");
        name.push(path.file_stem().ok_or(Error::KeyFile)?);
        name.push(".tmp.writer");
        Ok(key_file_directory(path).join(name))
    }

    /// Replace the private key file under the backup lock with a synced file.
    ///
    /// # Errors
    /// Returns an error if validation, writing, replacement, or syncing fails.
    pub fn save(&self, path: &std::path::Path) -> Result<()> {
        use std::io::{ErrorKind, Write as _};
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

        let content = self.to_text()?;
        let temporary = Self::temporary_path(path)?;
        match temporary.symlink_metadata() {
            Ok(metadata) => {
                if metadata.uid() != rustix::process::geteuid().as_raw() {
                    return Err(Error::KeyFile);
                }
                std::fs::remove_file(&temporary).map_err(|_| Error::KeyFile)?;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(Error::KeyFile),
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|_| Error::KeyFile)?;
        let written = file
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .and_then(|()| file.write_all(content.expose().as_bytes()))
            .and_then(|()| file.sync_all())
            .and_then(|()| std::fs::rename(&temporary, path));
        drop(content);
        if written.is_err() {
            let _ = std::fs::remove_file(&temporary);
            return Err(Error::KeyFile);
        }
        Self::sync_parent(path)
    }

    pub(crate) fn sync_parent(path: &std::path::Path) -> Result<()> {
        std::fs::File::open(key_file_directory(path))
            .and_then(|file| file.sync_all())
            .map_err(|_| Error::KeyFile)
    }
}

#[cfg(unix)]
fn key_file_directory(path: &std::path::Path) -> &std::path::Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."))
}
