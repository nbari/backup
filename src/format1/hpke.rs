use std::{
    io::{self, Read, Write},
    path::Path,
};

use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::chunk::ChunkSealer;
use super::kem::{ENCAPSULATION_LEN, Encapsulation, RecipientKey, SharedSecret};
use super::random;
use super::sealed_stream::{self, StagedPlaintext, StreamContext, StreamLength};
use super::sign::{BackupId, CertifiedTerm};
use super::text::{BrowseCredential, WriterCredential};
use super::tree::{
    BrowseKey, ChunkIdKey, ContentIdKey, ContentKey, ContentManifestKey, DestinationId, Epoch,
    ExportId, ExportKey, FounderRoot, GearTable, Generation, KemSeed, KeyIdent, ManifestSalt,
    NamesManifestKey, Owner, PackKey, Root, SessionIdent, SessionKey, Shared, Term, TermSalt,
    WrapSecret,
};
use super::{Error, Result, bytes, field, hkdf, known_bytes, known_digest, self_check};

const SUITE: &[u8] = b"HPKE\x64\x7a\x00\x01\x00\x03";
const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;
const SLOT_PLAIN_LEN: usize = 105;
pub const KEY_WRAP_LEN: usize = ENCAPSULATION_LEN + KEY_LEN + TAG_LEN;
pub const SLOT_LEN: usize = ENCAPSULATION_LEN + SLOT_PLAIN_LEN + TAG_LEN;

#[derive(Clone, Copy)]
pub(super) enum Mode<'a> {
    Base,
    Psk(&'a WrapSecret, &'a BackupId),
}

pub(super) struct Schedule {
    pub(super) key: Zeroizing<[u8; 32]>,
    pub(super) nonce: Zeroizing<[u8; 12]>,
    #[cfg(test)]
    pub(super) context: Zeroizing<[u8; 65]>,
    #[cfg(test)]
    pub(super) secret: Zeroizing<[u8; 32]>,
    #[cfg(test)]
    pub(super) exporter_secret: Zeroizing<[u8; 32]>,
}

pub(super) fn labeled_extract(
    suite: &[u8],
    salt: &[u8],
    label: &[u8],
    input: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    hkdf::extract(salt, &[b"HPKE-v1", suite, label, input])
}

pub(super) fn labeled_expand<const N: usize>(
    suite: &[u8],
    secret: &[u8],
    label: &[u8],
    input: &[u8],
) -> Result<Zeroizing<[u8; N]>> {
    let mut out = Zeroizing::new([0; N]);
    let len = u16::try_from(N).map_err(|_| Error::Length)?.to_be_bytes();
    hkdf::expand(
        secret,
        &[&len, b"HPKE-v1", suite, label, input],
        out.as_mut(),
    )?;
    Ok(out)
}

pub(super) fn schedule(
    suite: &[u8],
    shared: &[u8],
    info: &[u8],
    mode: u8,
    psk: &[u8],
    psk_id: &[u8],
) -> Result<Schedule> {
    let mut context = Zeroizing::new([0; 65]);
    let (mode_bytes, hashes) = context.split_at_mut(1);
    let (psk_id_hash, info_hash) = hashes.split_at_mut(32);
    mode_bytes.copy_from_slice(&[mode]);
    psk_id_hash.copy_from_slice(labeled_extract(suite, b"", b"psk_id_hash", psk_id)?.as_ref());
    info_hash.copy_from_slice(labeled_extract(suite, b"", b"info_hash", info)?.as_ref());
    let secret = labeled_extract(suite, shared, b"secret", psk)?;
    let key = labeled_expand(suite, secret.as_ref(), b"key", context.as_ref())?;
    let nonce = labeled_expand(suite, secret.as_ref(), b"base_nonce", context.as_ref())?;
    let exporter_secret = labeled_expand::<32>(suite, secret.as_ref(), b"exp", context.as_ref())?;
    #[cfg(not(test))]
    drop(exporter_secret);
    Ok(Schedule {
        key,
        nonce,
        #[cfg(test)]
        context,
        #[cfg(test)]
        secret,
        #[cfg(test)]
        exporter_secret,
    })
}

impl Mode<'_> {
    fn schedule(&self, shared: &SharedSecret, info: &[u8]) -> Result<Schedule> {
        let (mode, psk, id) = match self {
            Self::Base => (0, b"".as_slice(), b"".as_slice()),
            Self::Psk(secret, id) => (1, secret.bytes().as_slice(), id.as_bytes()),
        };
        schedule(SUITE, shared.bytes(), info, mode, psk, id)
    }
}

pub(super) fn seal<const WIRE: usize, const PLAIN: usize>(
    encapsulated: (Encapsulation, SharedSecret),
    mode: Mode<'_>,
    info: &[u8],
    plain: &[u8; PLAIN],
) -> Result<[u8; WIRE]> {
    let (encapsulation, shared) = encapsulated;
    let schedule = mode.schedule(&shared, info)?;
    let mut buffer = Zeroizing::new(*plain);
    let tag = ChaCha20Poly1305::new((&*schedule.key).into())
        .encrypt_inout_detached((&*schedule.nonce).into(), b"", buffer.as_mut().into())
        .map_err(|_| Error::Authentication)?;
    let mut wire = [0; WIRE];
    let (enc, ciphertext) = wire
        .split_at_mut_checked(ENCAPSULATION_LEN)
        .ok_or(Error::Length)?;
    let (body, tag_bytes) = ciphertext
        .split_at_mut_checked(PLAIN)
        .ok_or(Error::Length)?;
    if tag_bytes.len() != TAG_LEN {
        return Err(Error::Length);
    }
    enc.copy_from_slice(encapsulation.as_bytes());
    body.copy_from_slice(buffer.as_ref());
    tag_bytes.copy_from_slice(tag.as_slice());
    Ok(wire)
}

fn open<const PLAIN: usize>(
    recipient: &KemSeed,
    mode: Mode<'_>,
    info: &[u8],
    wire: &[u8],
) -> Result<Zeroizing<[u8; PLAIN]>> {
    self_check()?;
    open_inner(recipient, mode, info, wire)
}

fn open_inner<const PLAIN: usize>(
    recipient: &KemSeed,
    mode: Mode<'_>,
    info: &[u8],
    wire: &[u8],
) -> Result<Zeroizing<[u8; PLAIN]>> {
    if wire.len() != ENCAPSULATION_LEN + PLAIN + TAG_LEN {
        return Err(Error::Length);
    }
    let enc = Encapsulation::parse(field::<ENCAPSULATION_LEN>(wire, 0)?)?;
    let secret = recipient.decapsulate_inner(&enc)?;
    let schedule = mode.schedule(&secret, info)?;
    let mut plaintext = Zeroizing::new(*field(wire, ENCAPSULATION_LEN)?);
    let tag = field::<TAG_LEN>(wire, ENCAPSULATION_LEN + PLAIN)?;
    ChaCha20Poly1305::new((&*schedule.key).into())
        .decrypt_inout_detached(
            (&*schedule.nonce).into(),
            b"",
            plaintext.as_mut().into(),
            tag.into(),
        )
        .map_err(|_| Error::Authentication)?;
    Ok(plaintext)
}

macro_rules! wire {
    ($name:ident, $len:ident) => {
        pub struct $name([u8; $len]);

        impl $name {
            /// # Errors
            /// Refuses missing or trailing bytes.
            pub fn parse(input: &[u8]) -> Result<Self> {
                Ok(Self(*bytes(input)?))
            }

            #[must_use]
            pub fn as_bytes(&self) -> &[u8] {
                &self.0
            }
        }
    };
}

wire!(SessionWrap, KEY_WRAP_LEN);
wire!(ExportWrap, KEY_WRAP_LEN);
wire!(Slot, SLOT_LEN);

/// A session identifier and the key it names.
///
/// ```
/// # use backup::format1::{Error, hpke::Session, text::WriterCredential};
/// # fn create(writer: &WriterCredential) -> Result<Session, Error> {
/// writer.new_session()
/// # }
/// ```
///
/// ```compile_fail,E0451
/// # use backup::format1::hpke::Session;
/// # fn mix(a: &Session, b: Session) -> Session {
/// Session { ident: *a.ident(), ..b }
/// # }
/// ```
pub struct Session {
    backup: BackupId,
    psk: WrapSecret,
    ident: SessionIdent,
    key: SessionKey,
    sealing: Option<SessionSealing>,
}

pub(crate) const MAX_SESSION_KEYS: usize = 1024;

#[derive(Default)]
struct SessionSealing {
    keys: std::collections::HashSet<[u8; 16]>,
}

impl Session {
    #[must_use]
    pub fn ident(&self) -> &SessionIdent {
        &self.ident
    }

    /// Derive a fresh pack key with its own sequences from zero.
    ///
    /// # Errors
    /// Refuses a session opened from a wrap, an exhausted session, or
    /// failed randomness or derivation.
    pub fn chunk_sealer(&mut self) -> Result<ChunkSealer> {
        self.chunk_sealer_with(random::pack_key_id)
    }

    fn chunk_sealer_with(
        &mut self,
        draw: impl FnOnce() -> Result<KeyIdent>,
    ) -> Result<ChunkSealer> {
        let sealing = self.sealing.as_mut().ok_or(Error::Binding)?;
        if sealing.keys.len() == MAX_SESSION_KEYS {
            return Err(Error::Number);
        }
        let ident = draw()?;
        if !sealing.keys.insert(*super::bytes(ident.as_bytes())?) {
            return Err(Error::Random);
        }
        let key = self.key.pack_key(&ident)?;
        Ok(ChunkSealer::new(ident, key, 0))
    }

    #[cfg(test)]
    pub(super) fn key(&self) -> &SessionKey {
        &self.key
    }

    /// # Errors
    /// Returns an error if key derivation fails.
    pub fn pack_key(&self, ident: &KeyIdent) -> Result<PackKey> {
        self.key.pack_key(ident)
    }
}

/// The export key recovered from an authenticated wrap.
///
/// ```compile_fail,E0599
/// # use backup::format1::{hpke::Export, sealed_stream::StreamLength};
/// # fn reseal(export: Export, length: StreamLength) {
/// let _ = export.seal_stream(&b"body"[..], std::io::sink(), length);
/// # }
/// ```
pub struct Export {
    backup: BackupId,
    id: ExportId,
    key: ExportKey,
}

impl Export {
    #[must_use]
    pub fn id(&self) -> &ExportId {
        &self.id
    }

    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        self.key.bytes()
    }

    /// Open the export body using the binding authenticated by the wrap.
    ///
    /// # Errors
    /// Returns an error for a wrong length, I/O failure or invalid tag.
    pub fn open_stream(
        &self,
        input: impl Read,
        length: StreamLength,
        scratch: &Path,
    ) -> io::Result<StagedPlaintext> {
        sealed_stream::open(
            input,
            length,
            self.key.bytes(),
            &StreamContext::Export(&self.backup, &self.id).associated_data(),
            scratch,
        )
    }
}

/// Fresh material for one export body, created by [`new_export`].
///
/// ```compile_fail,E0599
/// # use backup::format1::hpke::ExportSealer;
/// # fn duplicate(export: ExportSealer) {
/// let _ = export.clone();
/// # }
/// ```
///
/// ```compile_fail,E0423
/// # use backup::format1::hpke::{Export, ExportSealer};
/// # fn recreate(opened: Export) {
/// let _ = ExportSealer(opened);
/// # }
/// ```
pub struct ExportSealer(Export);

impl ExportSealer {
    #[must_use]
    pub fn id(&self) -> &ExportId {
        self.0.id()
    }

    /// Seal the export body with freshly drawn material after wrapping its
    /// key. This spends the export material even if sealing fails.
    ///
    /// ```compile_fail,E0382
    /// # use backup::format1::{hpke::ExportSealer, sealed_stream::StreamLength};
    /// # fn retry(export: ExportSealer, length: StreamLength) {
    /// let _ = export.seal_stream(&b"a"[..], std::io::sink(), length);
    /// let _ = export.seal_stream(&b"b"[..], std::io::sink(), length);
    /// # }
    /// ```
    ///
    /// # Errors
    /// Returns an error for a wrong length, I/O failure or encryption failure.
    pub fn seal_stream(
        self,
        input: impl Read,
        output: impl Write,
        length: StreamLength,
    ) -> io::Result<()> {
        let Export { backup, id, key } = self.0;
        sealed_stream::seal(
            input,
            output,
            length,
            key.bytes(),
            &StreamContext::Export(&backup, &id).associated_data(),
        )
    }
}

/// # Errors
/// Returns an error if system randomness or expansion fails.
pub(super) fn new_session(backup: BackupId, psk: WrapSecret) -> Result<Session> {
    let material = random::session()?;
    let raw = material.bytes();
    Ok(Session {
        backup,
        psk,
        ident: SessionIdent::parse(field::<16>(raw, 0)?)?,
        key: SessionKey::from_bytes(field(raw, 16)?),
        sealing: Some(SessionSealing::default()),
    })
}

/// # Errors
/// Returns an error if system randomness or expansion fails.
pub fn new_export(backup: BackupId) -> Result<ExportSealer> {
    let material = random::export()?;
    let raw = material.bytes();
    Ok(ExportSealer(Export {
        backup,
        id: ExportId::parse(field::<16>(raw, 0)?)?,
        key: ExportKey::from_bytes(field(raw, 16)?),
    }))
}

fn session_info(backup: &BackupId, ident: &SessionIdent) -> Vec<u8> {
    [
        b"backup 1 session".as_slice(),
        backup.as_bytes(),
        ident.as_bytes(),
    ]
    .concat()
}

/// The backup-wide operations common to writers and readers.
pub struct BackupKeys {
    backup: BackupId,
    shared: Shared,
}

impl BackupKeys {
    #[cfg(test)]
    pub(crate) fn naming_secrets(&self) -> Result<[[u8; 32]; 2]> {
        Ok([
            *self.content_id_key()?.bytes(),
            *self.chunk_id_key()?.bytes(),
        ])
    }

    pub(super) fn new(backup: BackupId, shared: Shared) -> Self {
        Self { backup, shared }
    }

    pub(super) fn shared(&self) -> &Shared {
        &self.shared
    }

    #[must_use]
    pub fn backup(&self) -> &BackupId {
        &self.backup
    }

    /// # Errors
    /// Returns an error if key derivation fails.
    pub fn content_id_key(&self) -> Result<ContentIdKey> {
        self.shared.content_id_key()
    }

    /// # Errors
    /// Returns an error if key derivation fails.
    pub fn chunk_id_key(&self) -> Result<ChunkIdKey> {
        self.shared.chunk_id_key()
    }

    /// # Errors
    /// Returns an error if key derivation fails.
    pub fn gear_table(&self) -> Result<GearTable> {
        Ok(self.shared.chunker_key()?.gear_words())
    }

    /// Open a session with the words of the wrap's recipient.
    ///
    /// # Errors
    /// Refuses a wrap whose authentication tag fails.
    pub fn open_session(
        &self,
        root: &Root,
        ident: &SessionIdent,
        wrap: &SessionWrap,
    ) -> Result<Session> {
        wrap.open_with_seed(
            &root.kem_seed()?,
            &self.backup,
            ident,
            &self.shared.wrap_secret()?,
        )
    }

    pub(super) fn seal_session(
        &self,
        recipient: &RecipientKey,
        session: &Session,
    ) -> Result<SessionWrap> {
        if !self.backup.matches(&session.backup)
            || !bool::from(
                self.shared
                    .wrap_secret()?
                    .bytes()
                    .ct_eq(session.psk.bytes()),
            )
        {
            return Err(Error::Binding);
        }
        SessionWrap::seal_for(recipient, session)
    }
}

impl FounderRoot {
    /// # Errors
    /// Returns an error if derivation or the cryptographic self-check fails.
    pub fn backup_keys(&self) -> Result<BackupKeys> {
        Ok(BackupKeys::new(*self.identity()?.backup(), self.shared()?))
    }

    /// Use the same phrase for the backup's founder wraps or a personal export.
    #[must_use]
    pub fn as_recipient(&self) -> &Root {
        self.recipient_root()
    }

    /// Open a founder wrap and rewrap it to the supplied recipient.
    ///
    /// # Errors
    /// Returns an error if authentication, derivation, or sealing fails.
    pub fn rewrap_session(
        &self,
        recipient: &RecipientKey,
        ident: &SessionIdent,
        wrap: &SessionWrap,
    ) -> Result<SessionWrap> {
        let keys = self.backup_keys()?;
        keys.seal_session(
            recipient,
            &keys.open_session(self.as_recipient(), ident, wrap)?,
        )
    }
}

impl SessionWrap {
    pub(super) fn seal_for(recipient: &RecipientKey, session: &Session) -> Result<Self> {
        Ok(Self(seal(
            recipient.encapsulate()?,
            Mode::Psk(&session.psk, &session.backup),
            &session_info(&session.backup, &session.ident),
            session.key.bytes(),
        )?))
    }

    pub(super) fn open_with_seed(
        &self,
        recipient: &KemSeed,
        backup: &BackupId,
        ident: &SessionIdent,
        psk: &WrapSecret,
    ) -> Result<Session> {
        let plain = open(
            recipient,
            Mode::Psk(psk, backup),
            &session_info(backup, ident),
            &self.0,
        )?;
        Ok(Session {
            backup: *backup,
            psk: WrapSecret::from_bytes(psk.bytes()),
            ident: *ident,
            key: SessionKey::from_bytes(&plain),
            sealing: None,
        })
    }
}

fn export_info(backup: &BackupId, id: &ExportId) -> Vec<u8> {
    [
        b"backup 1 export".as_slice(),
        backup.as_bytes(),
        id.as_bytes(),
    ]
    .concat()
}

impl ExportWrap {
    /// # Errors
    /// Returns an error if key validation, randomness, or sealing fails.
    pub fn seal(recipient: &RecipientKey, export: &ExportSealer) -> Result<Self> {
        let export = &export.0;
        Ok(Self(seal(
            recipient.encapsulate()?,
            Mode::Base,
            &export_info(&export.backup, &export.id),
            export.key.bytes(),
        )?))
    }

    /// # Errors
    /// Refuses a wrap whose authentication tag fails.
    pub fn open(&self, recipient: &Root, backup: &BackupId, id: &ExportId) -> Result<Export> {
        self.open_with_seed(&recipient.kem_seed()?, backup, id)
    }

    pub(super) fn open_with_seed(
        &self,
        recipient: &KemSeed,
        backup: &BackupId,
        id: &ExportId,
    ) -> Result<Export> {
        let plain = open(recipient, Mode::Base, &export_info(backup, id), &self.0)?;
        Ok(Export {
            backup: *backup,
            id: *id,
            key: ExportKey::from_bytes(&plain),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Role {
    CoOwner = 1,
    Reader = 2,
}

pub(super) enum SlotKeys {
    CoOwner {
        owner: Owner,
        shared: Shared,
    },
    Reader {
        shared: Shared,
        browse: BrowseKey,
        content: ContentKey,
    },
}

pub(super) struct SlotBinding {
    pub backup: BackupId,
    pub role: Role,
    pub term: Term,
    pub salt: TermSalt,
    pub epoch: Epoch,
}

impl SlotBinding {
    pub(super) fn info(&self) -> Vec<u8> {
        [
            b"backup 1 slot".as_slice(),
            self.backup.as_bytes(),
            &[self.role as u8],
            &self.term.get().to_be_bytes(),
            self.salt.as_bytes(),
            &self.epoch.get().to_be_bytes(),
        ]
        .concat()
    }

    pub(super) fn plaintext(
        &self,
        owner: &Owner,
        shared: &Shared,
    ) -> Result<Zeroizing<[u8; SLOT_PLAIN_LEN]>> {
        if !owner.matches_binding(self.term, &self.salt) {
            return Err(Error::SlotBinding);
        }
        let browse;
        let content;
        let (a, b, c) = match self.role {
            Role::CoOwner => (owner.bytes(), shared.bytes(), &[0; 32]),
            Role::Reader => {
                browse = owner.browse_key(self.epoch)?;
                content = owner.content_key(self.epoch)?;
                (shared.bytes(), browse.bytes(), content.bytes())
            }
        };
        let mut result = Zeroizing::new([0; SLOT_PLAIN_LEN]);
        let values = [
            &[self.role as u8][..],
            &self.term.get().to_be_bytes(),
            &self.epoch.get().to_be_bytes(),
            a,
            b,
            c,
        ];
        for (byte, value) in result
            .iter_mut()
            .zip(values.iter().flat_map(|part| part.iter()))
        {
            *byte = *value;
        }
        Ok(result)
    }

    fn read_plaintext(&self, plain: &[u8; SLOT_PLAIN_LEN]) -> Result<SlotKeys> {
        let role = *field::<1>(plain, 0)? == [self.role as u8];
        let term = u32::from_be_bytes(*field(plain, 1)?) == self.term.get();
        let epoch = u32::from_be_bytes(*field(plain, 5)?) == self.epoch.get();
        if !(role && term && epoch) {
            return Err(Error::SlotBinding);
        }
        let a = field(plain, 9)?;
        let b = field(plain, 41)?;
        let c = field(plain, 73)?;
        match self.role {
            Role::CoOwner => {
                if !bool::from(c.ct_eq(&[0; 32])) {
                    return Err(Error::SlotReserved);
                }
                Ok(SlotKeys::CoOwner {
                    owner: Owner::from_bytes(a, self.term, self.salt),
                    shared: Shared::from_bytes(b),
                })
            }
            Role::Reader => Ok(SlotKeys::Reader {
                shared: Shared::from_bytes(a),
                browse: BrowseKey::from_bytes(b),
                content: ContentKey::from_bytes(c),
            }),
        }
    }
}

impl Slot {
    /// # Errors
    /// Refuses an owner for a different term or salt and reports sealing failures.
    pub(super) fn seal(
        recipient: &RecipientKey,
        binding: &SlotBinding,
        owner: &Owner,
        shared: &Shared,
    ) -> Result<Self> {
        let plain = binding.plaintext(owner, shared)?;
        Ok(Self(seal(
            recipient.encapsulate()?,
            Mode::Base,
            &binding.info(),
            &plain,
        )?))
    }

    /// # Errors
    /// Refuses failed authentication or inconsistent authenticated slot fields.
    pub(super) fn open_with_seed(
        &self,
        recipient: &KemSeed,
        binding: &SlotBinding,
    ) -> Result<SlotKeys> {
        let plain = open(recipient, Mode::Base, &binding.info(), &self.0)?;
        binding.read_plaintext(&plain)
    }
}

/// The capabilities delivered by an authenticated member slot.
pub enum Member {
    CoOwner(Box<WriterCredential>),
    Reader(ReaderCredential),
}

/// Session and catalog access for one reader epoch.
pub struct ReaderCredential {
    keys: BackupKeys,
    browse: BrowseCredential,
    content: ContentKey,
}

impl ReaderCredential {
    #[must_use]
    pub fn backup_keys(&self) -> &BackupKeys {
        &self.keys
    }

    #[must_use]
    pub fn browse(&self) -> &BrowseCredential {
        &self.browse
    }

    /// # Errors
    /// Returns an error if key derivation fails.
    pub fn manifest_keys(
        &self,
        destination: &DestinationId,
        generation: Generation,
        salt: &ManifestSalt,
    ) -> Result<(NamesManifestKey, ContentManifestKey)> {
        Ok((
            self.browse.manifest_key(destination, generation, salt)?,
            self.content_manifest_key(destination, generation, salt)?,
        ))
    }

    pub(super) fn content_manifest_key(
        &self,
        destination: &DestinationId,
        generation: Generation,
        salt: &ManifestSalt,
    ) -> Result<ContentManifestKey> {
        self.content.manifest_key(destination, generation, salt)
    }
}

impl FounderRoot {
    /// Derive the catalog keys of an epoch from the founding words. The caller
    /// checks the head tag before using the catalog.
    ///
    /// # Errors
    /// Returns an error if derivation or the cryptographic self-check fails.
    pub fn read_epoch(
        &self,
        term: Term,
        salt: &TermSalt,
        epoch: Epoch,
    ) -> Result<ReaderCredential> {
        self.read_epoch_for(*self.identity()?.backup(), term, salt, epoch)
    }

    pub(super) fn read_epoch_for(
        &self,
        backup: BackupId,
        term: Term,
        salt: &TermSalt,
        epoch: Epoch,
    ) -> Result<ReaderCredential> {
        let keys = BackupKeys::new(backup, self.shared()?);
        let owner = self.owner(term, salt)?;
        Ok(ReaderCredential {
            browse: BrowseCredential::from_owner(*keys.backup(), &owner, epoch)?,
            content: owner.content_key(epoch)?,
            keys,
        })
    }
}

impl Root {
    /// Open a slot from the manifest of an admitted head. Use the certificate
    /// and epoch of that head, and check a co-owner's tag before adoption.
    ///
    /// # Errors
    /// Refuses failed authentication, inconsistent slot fields, or a co-owner
    /// secret that derives a different writer than the certified one.
    pub fn open_slot(
        &self,
        slot: &Slot,
        term: &CertifiedTerm,
        epoch: Epoch,
        role: Role,
    ) -> Result<Member> {
        let binding = SlotBinding {
            backup: *term.identity().backup(),
            role,
            term: term.term(),
            salt: *term.salt(),
            epoch,
        };
        match slot.open_with_seed(&self.kem_seed()?, &binding)? {
            SlotKeys::CoOwner { owner, shared } => {
                let writer = WriterCredential::from_slot(term.clone(), owner, shared)?;
                Ok(Member::CoOwner(Box::new(writer)))
            }
            SlotKeys::Reader {
                shared,
                browse,
                content,
            } => Ok(Member::Reader(ReaderCredential {
                keys: BackupKeys::new(binding.backup, shared),
                browse: BrowseCredential::from_slot(binding.backup, binding.term, epoch, browse),
                content,
            })),
        }
    }
}

pub(super) fn known_answer() -> Result<()> {
    // The founder's session wrap in the format 1 vectors.
    let seed = KemSeed::from_bytes(&known_bytes(
        "46ea0eb1380f73be26472035b937d730a5d815a462fe1193f7f863b07549b208",
    )?);
    let recipient = seed.public_key_inner()?;
    known_digest(
        recipient.as_bytes(),
        "766139b92ad69dc2e4440da29f81bee766f0d478c694b802823a1c7355a2fb73",
    )?;
    let backup = BackupId::parse(&known_bytes::<32>(
        "65418fd546843d843bbdbd31f9dc0103372ed6b448d8f2ba2a272b80e7067810",
    )?)?;
    let ident = SessionIdent::parse(&known_bytes::<16>("6b88238587578cf3aea7672a2fd76ffc")?)?;
    let info = session_info(&backup, &ident);
    let psk = WrapSecret::from_bytes(&known_bytes(
        "e0f363b91cda05b25a055c09e3d4fe92d899d2e529e4b1e251c01cb8d194dfd4",
    )?);
    let plain =
        known_bytes::<KEY_LEN>("67f1a38e2a4bead5742f8a3db5b3b68f582978668f3f22fdc43a58ee66b377a2")?;
    let coins = known_bytes(concat!(
        "b5721a62b7134c695ba13aa556b6ecd80ebd65bb017a5c5b3c5d939c3ce75c597",
        "714481817b842ea321d4d6229ca5f30457457c06fa4d1af72dfcd3cf2c7a1a2",
    ))?;
    let mode = Mode::Psk(&psk, &backup);
    let wire = seal::<KEY_WRAP_LEN, KEY_LEN>(
        recipient.encapsulate_with_coins(&coins)?,
        mode,
        &info,
        &plain,
    )?;
    known_digest(
        &wire,
        "8c7187ca891712aafa16968c0782b9252b23a7c690bc5db65e1313f7b50f5e52",
    )?;
    if *open_inner(&seed, mode, &info, &wire)? == plain {
        Ok(())
    } else {
        Err(Error::SelfCheck)
    }
}

#[cfg(test)]
#[test]
fn a_draw_repeating_an_abandoned_pack_key_is_refused() -> anyhow::Result<()> {
    let root = FounderRoot::from_words(super::words::Words::generate()?)?;
    let mut session = root
        .issue_writer(Term::new(1)?, random::term_salt()?, Generation::new(1)?)?
        .new_session()?;
    let ident = KeyIdent::parse(&[6; 16])?;
    session.chunk_sealer_with(|| Ok(ident))?;
    assert!(matches!(
        session.chunk_sealer_with(|| Ok(ident)),
        Err(Error::Random)
    ));
    Ok(())
}
