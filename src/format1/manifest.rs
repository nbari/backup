//! The authenticated manifest envelope and its separately sealed page maps.

use std::{
    fs::File,
    io::{self, Read, Seek, Write},
    path::Path,
};

use subtle::ConstantTimeEq;

use super::{
    Error, Result, field,
    head::{AdmittedHead, SelectedHead, SignatureWarning},
    hpke::{Member, ReaderCredential, Role, SLOT_LEN, Slot},
    inner_frame::InnerFrame,
    marker::Marker,
    object_name::{ArchiveName, ArchiveObject},
    page_map::{MapKind, PageMap},
    sealed_stream::{StreamContext, StreamLength, invalid, staging_file},
    sign::BackupId,
    text::{BrowseCredential, WriterCredential},
    tree::{
        ContentManifestKey, DestinationId, Epoch, FounderRoot, Generation, ManifestSalt, Root,
        Term, TermSalt,
    },
};

const MAGIC: &[u8; 8] = b"backupM\0";
const FORMAT: u8 = 3;
const SLOT_START: usize = 74;
const MAX_SLOTS: usize = 15;
const MIN_LEN: u64 = 114;
const MAX_LEN: u64 = 1 << 40;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ManifestBinding {
    pub destination: DestinationId,
    pub generation: Generation,
    pub term: Term,
    pub epoch: Epoch,
}

#[derive(Clone, Copy)]
pub struct ManifestExtent {
    length: u64,
    hash: blake3::Hash,
}

impl ManifestExtent {
    /// # Errors
    /// Refuses lengths outside the format's framing bounds.
    pub fn new(length: u64, hash: blake3::Hash) -> Result<Self> {
        if !(MIN_LEN..=MAX_LEN).contains(&length) {
            return Err(Error::Wire("manifest extent"));
        }
        Ok(Self { length, hash })
    }

    #[must_use]
    pub fn length(self) -> u64 {
        self.length
    }

    #[must_use]
    pub fn hash(self) -> blake3::Hash {
        self.hash
    }

    #[must_use]
    pub fn name(self) -> ArchiveName {
        ArchiveObject::Manifest.name(self.hash)
    }

    fn check(self, wire: &[u8]) -> Result<()> {
        if self.length != wire.len() as u64 {
            return Err(Error::Wire("manifest extent"));
        }
        if !self.name().matches_bytes(wire) {
            return Err(Error::Wire("manifest hash"));
        }
        Ok(())
    }
}

pub(super) struct Envelope<'a> {
    binding: ManifestBinding,
    salt: ManifestSalt,
    slots: &'a [[u8; SLOT_LEN]],
    names: SealedPart<'a>,
    content: SealedPart<'a>,
}

struct SealedPart<'a> {
    wire: &'a [u8],
    length: StreamLength,
}

impl<'a> SealedPart<'a> {
    fn new(wire: &'a [u8]) -> Result<Self> {
        let length = stream_length(wire.len() as u64)?;
        Ok(Self { wire, length })
    }

    fn open(
        &self,
        key: &[u8; 32],
        context: &StreamContext<'_>,
        kind: MapKind,
        scratch: &Path,
    ) -> io::Result<PageMap> {
        open_part(self.wire, self.length, key, context, kind, scratch)
    }
}

fn open_part(
    wire: impl Read,
    length: StreamLength,
    key: &[u8; 32],
    context: &StreamContext<'_>,
    kind: MapKind,
    scratch: &Path,
) -> io::Result<PageMap> {
    if length.plain() < 8 {
        return Err(invalid("manifest extent"));
    }
    let (file, length) = InnerFrame::open(
        wire,
        length,
        key,
        &context.associated_data(),
        MAX_LEN,
        kind.max_plain_len(),
        scratch,
    )?
    .into_parts();
    PageMap::read(file, length, kind)
}

fn stream_length(length: u64) -> Result<StreamLength> {
    StreamLength::from_sealed(length).map_err(|_| Error::Wire("manifest extent"))
}

impl<'a> Envelope<'a> {
    pub(super) fn parse(
        input: &'a [u8],
        expected: ManifestBinding,
        extent: ManifestExtent,
    ) -> Result<Self> {
        extent.check(input)?;
        let (salt, count) = Self::parse_prefix(input, expected)?;
        Self::parse_body(input, expected, salt, count)
    }

    fn parse_prefix(input: &[u8], expected: ManifestBinding) -> Result<(ManifestSalt, usize)> {
        if field::<8>(input, 0)? != MAGIC {
            return Err(Error::Wire("manifest magic"));
        }
        if *field::<1>(input, 8)? != [FORMAT] {
            return Err(Error::Wire("manifest format"));
        }
        if field::<16>(input, 9)?.as_slice() != expected.destination.as_bytes()
            || u64::from_be_bytes(*field(input, 25)?) != expected.generation.get()
            || u32::from_be_bytes(*field(input, 33)?) != expected.term.get()
            || u32::from_be_bytes(*field(input, 37)?) != expected.epoch.get()
        {
            return Err(Error::Wire("manifest binding"));
        }
        let [count] = *field(input, 73)?;
        let count = usize::from(count);
        if count > MAX_SLOTS {
            return Err(Error::Wire("slot count"));
        }
        Ok((ManifestSalt::parse(field::<32>(input, 41)?)?, count))
    }

    fn parse_body(
        input: &'a [u8],
        binding: ManifestBinding,
        salt: ManifestSalt,
        count: usize,
    ) -> Result<Self> {
        let extent_offset = SLOT_START + count * SLOT_LEN;
        let bad_extent = || Error::Wire("manifest extent");
        let slots = input
            .get(SLOT_START..extent_offset)
            .ok_or_else(bad_extent)?;
        let (slots, _) = slots.as_chunks::<SLOT_LEN>();
        let names_length =
            u64::from_be_bytes(*field(input, extent_offset).map_err(|_| bad_extent())?);
        // Check this before converting to the platform's slice width.
        stream_length(names_length)?;
        let names_length = usize::try_from(names_length).map_err(|_| bad_extent())?;
        let (names, content) = input
            .get(extent_offset + 8..)
            .and_then(|body| body.split_at_checked(names_length))
            .ok_or_else(bad_extent)?;
        Ok(Self {
            binding,
            salt,
            slots,
            names: SealedPart::new(names)?,
            content: SealedPart::new(content)?,
        })
    }

    pub(super) fn encode(&self, mut output: impl Write) -> io::Result<()> {
        write_header(&mut output, self.binding, &self.salt, self.slots.len())?;
        for slot in self.slots {
            output.write_all(slot)?;
        }
        output.write_all(&self.names.length.sealed().to_be_bytes())?;
        output.write_all(self.names.wire)?;
        output.write_all(self.content.wire)
    }
}

fn write_header(
    mut output: impl Write,
    binding: ManifestBinding,
    salt: &ManifestSalt,
    slots: usize,
) -> io::Result<()> {
    output.write_all(MAGIC)?;
    output.write_all(&[FORMAT])?;
    output.write_all(binding.destination.as_bytes())?;
    output.write_all(&binding.generation.get().to_be_bytes())?;
    output.write_all(&binding.term.get().to_be_bytes())?;
    output.write_all(&binding.epoch.get().to_be_bytes())?;
    output.write_all(salt.as_bytes())?;
    output.write_all(&[u8::try_from(slots).map_err(io::Error::other)?])
}

/// A manifest whose stored bytes and header match a selected head.
///
/// ```compile_fail,E0308
/// # use backup::format1::{head::AdmittedHead, manifest::Manifest};
/// # fn attempt(bytes: &[u8], admitted: &AdmittedHead<'_>) {
/// let _ = Manifest::parse(bytes, admitted);
/// # }
/// ```
pub struct Manifest<'wire, 'head, W = ()> {
    envelope: Envelope<'wire>,
    head: &'head AdmittedHead<'head, W>,
}

impl<'wire, 'head, W: Copy> Manifest<'wire, 'head, W> {
    /// # Errors
    /// Refuses a mismatched hash or bound field, or invalid framing.
    pub fn parse(input: &'wire [u8], selected: &'head SelectedHead<'head, W>) -> Result<Self> {
        let head = selected.admitted();
        Ok(Self {
            envelope: Envelope::parse(input, head.binding(), head.manifest_extent())?,
            head,
        })
    }

    /// Serialize these same sealed bytes for a retry.
    ///
    /// # Errors
    /// Returns an output I/O error.
    pub fn encode(&self, output: impl Write) -> io::Result<()> {
        self.envelope.encode(output)
    }

    /// Try both roles for every slot using the added person's words.
    ///
    /// # Errors
    /// Refuses no match, multiple matches, invalid authenticated bindings and
    /// co-owner keys that do not match the head.
    pub fn open_member(&self, marker: &Marker, recipient: &Root) -> Result<Member> {
        let term = self.head.certificate(marker)?;
        let mut matched = None;
        for bytes in self.envelope.slots {
            let slot = Slot::parse(bytes)?;
            for role in [Role::CoOwner, Role::Reader] {
                let member =
                    match recipient.open_slot(&slot, &term, self.envelope.binding.epoch, role) {
                        Ok(member) => member,
                        Err(Error::Authentication) => continue,
                        Err(error) => return Err(error),
                    };
                if matched.is_some() {
                    return Err(Error::Wire("multiple manifest slots open"));
                }
                matched = Some(member);
            }
        }
        let member = matched.ok_or(Error::Wire("no manifest slot opens"))?;
        if let Member::CoOwner(writer) = &member {
            self.head.check_tag(writer)?;
        }
        Ok(member)
    }

    /// Compare against the active added recipients' slots in recipient ID order.
    ///
    /// # Errors
    /// Refuses a difference in slot bytes, count or order.
    pub fn check_slots(&self, active: &[Slot]) -> Result<()> {
        if active.len() != self.envelope.slots.len() {
            return Err(Error::Wire("manifest slots"));
        }
        let mut matches = subtle::Choice::from(1);
        for (slot, wire) in active.iter().zip(self.envelope.slots) {
            matches &= slot.as_bytes().ct_eq(wire);
        }
        if !bool::from(matches) {
            return Err(Error::Wire("manifest slots"));
        }
        Ok(())
    }

    /// Check and open the names map using only browse authority.
    ///
    /// # Errors
    /// Refuses a credential mismatch, invalid stream, map or image commitment.
    pub fn open_as_browser(
        &self,
        browse: &BrowseCredential,
        scratch: &Path,
    ) -> io::Result<PageMap> {
        let names = self.open_names(browse, scratch)?;
        self.check_commitment(browse, &names)?;
        Ok(names)
    }

    /// After opening the content image, call [`Self::check_slots`] with its
    /// active added recipients' slots in recipient ID order.
    ///
    /// # Errors
    /// Refuses mismatched keys, invalid streams or maps, or a failed commitment check.
    pub fn open_as_reader(
        &self,
        reader: &ReaderCredential,
        scratch: &Path,
    ) -> io::Result<ManifestMaps<W>> {
        self.check_browse(reader.browse())?;
        let binding = self.envelope.binding;
        let content = reader
            .content_manifest_key(
                &binding.destination,
                binding.generation,
                &self.envelope.salt,
            )
            .map_err(io::Error::other)?;
        self.open_both(reader.browse(), &content, scratch)
    }

    /// After opening the content image, call [`Self::check_slots`] with its
    /// active added recipients' slots in recipient ID order.
    ///
    /// # Errors
    /// Refuses mismatched keys, invalid streams or maps, or a failed commitment check.
    pub fn open_as_writer(
        &self,
        writer: &WriterCredential,
        scratch: &Path,
    ) -> io::Result<ManifestMaps<W>> {
        self.head.check_tag(writer).map_err(io::Error::other)?;
        let binding = self.envelope.binding;
        let browse = writer
            .browse_credential(binding.epoch)
            .map_err(io::Error::other)?;
        let content = writer
            .content_manifest_key(
                binding.epoch,
                &binding.destination,
                binding.generation,
                &self.envelope.salt,
            )
            .map_err(io::Error::other)?;
        self.open_both(&browse, &content, scratch)
    }

    /// After opening the content image, call [`Self::check_slots`] with its
    /// active added recipients' slots in recipient ID order.
    ///
    /// # Errors
    /// Refuses mismatched words, tag, streams, maps, or commitment.
    pub fn open_as_founder(
        &self,
        founder: &FounderRoot,
        scratch: &Path,
    ) -> io::Result<ManifestMaps<W>> {
        self.head.check_founder(founder).map_err(io::Error::other)?;
        let binding = self.envelope.binding;
        let reader = founder
            .read_epoch(binding.term, self.head.term_salt(), binding.epoch)
            .map_err(io::Error::other)?;
        self.open_as_reader(&reader, scratch)
    }

    fn check_browse(&self, browse: &BrowseCredential) -> io::Result<()> {
        let binding = self.envelope.binding;
        browse
            .check_binding(self.head.backup(), binding.term, binding.epoch)
            .map_err(io::Error::other)
    }

    fn open_names(&self, browse: &BrowseCredential, scratch: &Path) -> io::Result<PageMap> {
        self.check_browse(browse)?;
        let ManifestBinding {
            destination,
            generation,
            ..
        } = self.envelope.binding;
        let key = browse
            .manifest_key(&destination, generation, &self.envelope.salt)
            .map_err(io::Error::other)?;
        let context = StreamContext::NamesManifest(self.head.backup(), &destination, generation);
        self.envelope
            .names
            .open(key.bytes(), &context, MapKind::Names, scratch)
    }

    fn open_both(
        &self,
        browse: &BrowseCredential,
        key: &ContentManifestKey,
        scratch: &Path,
    ) -> io::Result<ManifestMaps<W>> {
        let names = self.open_names(browse, scratch)?;
        let ManifestBinding {
            destination,
            generation,
            ..
        } = self.envelope.binding;
        let aad = StreamContext::ContentManifest(self.head.backup(), &destination, generation);
        let content = self
            .envelope
            .content
            .open(key.bytes(), &aad, MapKind::Content, scratch)?;
        let maps = ManifestMaps::checked(names, content, self.head.warning())?;
        self.check_commitment(browse, maps.names())?;
        Ok(maps)
    }

    fn check_commitment(&self, browse: &BrowseCredential, names: &PageMap) -> io::Result<()> {
        let expected = browse
            .commit(
                self.envelope.binding.generation,
                &names.digest(),
                &names.content_digest(),
            )
            .map_err(io::Error::other)?;
        if expected != self.head.publication().commitment {
            return Err(invalid("head commitment"));
        }
        Ok(())
    }
}

impl Manifest<'_, '_, SignatureWarning> {
    #[must_use]
    pub fn signature_warning(&self) -> SignatureWarning {
        self.head.signature_warning()
    }
}

/// Both parts, after cross-image checks. When opening an existing manifest,
/// call [`Manifest::check_slots`] once the content image is available. Compare
/// with its active added recipients' slots in recipient ID order before using
/// the catalog.
pub struct ManifestMaps<W = ()> {
    names: PageMap,
    content: PageMap,
    warning: W,
}

impl ManifestMaps {
    /// # Errors
    /// Refuses swapped parts, disagreeing content digests or shared pieces.
    pub fn new(names: PageMap, content: PageMap) -> io::Result<Self> {
        Self::checked(names, content, ())
    }
}

impl<W> ManifestMaps<W> {
    fn checked(names: PageMap, content: PageMap, warning: W) -> io::Result<Self> {
        if names.kind() != MapKind::Names || content.kind() != MapKind::Content {
            return Err(invalid("manifest map kind"));
        }
        if names.content_digest() != content.digest() {
            return Err(invalid("content digest"));
        }
        let mut others = content.pieces().iter().peekable();
        for piece in names.pieces() {
            let hash = piece.hash();
            while others
                .peek()
                .is_some_and(|other| other.hash().as_bytes() < hash.as_bytes())
            {
                others.next();
            }
            if others.peek().is_some_and(|other| other.hash() == hash) {
                return Err(invalid("piece in two images"));
            }
        }
        Ok(Self {
            names,
            content,
            warning,
        })
    }

    #[must_use]
    pub fn names(&self) -> &PageMap {
        &self.names
    }

    #[must_use]
    pub fn content(&self) -> &PageMap {
        &self.content
    }
}

impl ManifestMaps<SignatureWarning> {
    #[must_use]
    pub fn signature_warning(&self) -> SignatureWarning {
        self.warning
    }
}

/// Staged immutable manifest bytes with the binding and extent for the head.
pub struct SealedManifest {
    file: File,
    backup: BackupId,
    binding: ManifestBinding,
    term_salt: TermSalt,
    extent: ManifestExtent,
}

impl SealedManifest {
    pub(crate) fn backup(&self) -> &BackupId {
        &self.backup
    }

    #[must_use]
    pub fn binding(&self) -> ManifestBinding {
        self.binding
    }

    pub(crate) fn term_salt(&self) -> &TermSalt {
        &self.term_salt
    }

    #[must_use]
    pub fn extent(&self) -> ManifestExtent {
        self.extent
    }

    /// Copy the same sealed bytes from the start, including on retries.
    ///
    /// # Errors
    /// Returns a scratch or output I/O error.
    pub fn encode(&mut self, mut output: impl Write) -> io::Result<()> {
        self.file.rewind()?;
        io::copy(&mut self.file, &mut output)?;
        Ok(())
    }

    // Read the exact envelope staged for the head. Its contents have yet to
    // be compared with the writer's expected maps.
    pub(crate) fn reopen(
        &mut self,
        writer: &WriterCredential,
        slots: &[Slot],
        scratch: &Path,
    ) -> io::Result<ManifestMaps> {
        let binding = self.binding;
        if !writer.backup().matches(&self.backup)
            || writer.term() != binding.term
            || writer.certificate().salt().as_bytes() != self.term_salt.as_bytes()
        {
            return Err(invalid("manifest writer binding"));
        }
        self.file.rewind()?;
        let length = self.file.metadata()?.len();
        if length != self.extent.length
            || blake3::Hasher::new()
                .update_reader(&mut self.file)?
                .finalize()
                != self.extent.hash
        {
            return Err(invalid("manifest stored bytes"));
        }
        self.file.rewind()?;
        let mut header = [0; SLOT_START];
        self.file.read_exact(&mut header)?;
        let (salt, count) =
            Envelope::parse_prefix(&header, binding).map_err(|_| invalid("manifest header"))?;
        if count != slots.len() {
            return Err(invalid("manifest slots"));
        }
        for slot in slots {
            let mut wire = [0; SLOT_LEN];
            self.file.read_exact(&mut wire)?;
            if !bool::from(wire.ct_eq(slot.as_bytes())) {
                return Err(invalid("manifest slots"));
            }
        }
        let mut names_length = [0; 8];
        self.file.read_exact(&mut names_length)?;
        let names_length = u64::from_be_bytes(names_length);
        let content_length = length
            .checked_sub(self.file.stream_position()?)
            .and_then(|body| body.checked_sub(names_length))
            .ok_or_else(|| invalid("manifest extent"))?;
        let names_len = stream_length(names_length).map_err(|_| invalid("manifest extent"))?;
        let content_len = stream_length(content_length).map_err(|_| invalid("manifest extent"))?;
        let (names, content) = writer
            .manifest_keys(
                binding.epoch,
                &binding.destination,
                binding.generation,
                &salt,
            )
            .map_err(io::Error::other)?;
        let names = open_part(
            (&mut self.file).take(names_length),
            names_len,
            names.bytes(),
            &StreamContext::NamesManifest(&self.backup, &binding.destination, binding.generation),
            MapKind::Names,
            scratch,
        )?;
        let content = open_part(
            &mut self.file,
            content_len,
            content.bytes(),
            &StreamContext::ContentManifest(&self.backup, &binding.destination, binding.generation),
            MapKind::Content,
            scratch,
        )?;
        ManifestMaps::new(names, content)
    }
}

impl WriterCredential {
    /// Seal both checked maps with fresh material and write them to a private
    /// scratch file. Supply the active added slots in increasing recipient ID order.
    ///
    /// # Errors
    /// Refuses mismatched identity, generation before the term or too many
    /// slots. It also reports derivation, sealing and scratch failures.
    pub fn seal_manifest(
        &self,
        marker: &Marker,
        generation: Generation,
        epoch: Epoch,
        slots: &[Slot],
        maps: &ManifestMaps,
        scratch: &Path,
    ) -> io::Result<SealedManifest> {
        if !self.backup().matches(marker.identity().backup()) {
            return Err(io::Error::other(Error::Binding));
        }
        if generation < self.certificate().first_generation() {
            return Err(invalid("first generation"));
        }
        if slots.len() > MAX_SLOTS {
            return Err(invalid("slot count"));
        }
        let binding = ManifestBinding {
            destination: *marker.destination(),
            generation,
            term: self.term(),
            epoch,
        };
        let names = InnerFrame::compress_with(scratch, |out| maps.names.encode(out))?;
        let content = InnerFrame::compress_with(scratch, |out| maps.content.encode(out))?;
        let names_len = StreamLength::from_plain(names.framed_len())?;
        let content_len = StreamLength::from_plain(content.framed_len())?;
        let header_len = (SLOT_START + slots.len() * SLOT_LEN + 8) as u64;
        let total = header_len
            .checked_add(names_len.sealed())
            .and_then(|len| len.checked_add(content_len.sealed()))
            .filter(|len| (MIN_LEN..=MAX_LEN).contains(len))
            .ok_or_else(|| invalid("manifest extent"))?;
        let (salt, names_sealer, content_sealer) = self
            .new_manifest(epoch, marker.destination(), generation)
            .map_err(io::Error::other)?;
        let mut file = staging_file(scratch)?;
        write_header(&mut file, binding, &salt, slots.len())?;
        for slot in slots {
            file.write_all(slot.as_bytes())?;
        }
        file.write_all(&names_len.sealed().to_be_bytes())?;
        names_sealer.seal(names.into_reader(), &mut file, names_len)?;
        content_sealer.seal(content.into_reader(), &mut file, content_len)?;
        file.rewind()?;
        let mut hash = blake3::Hasher::new();
        hash.update_reader(&mut file)?;
        let extent = ManifestExtent::new(total, hash.finalize()).map_err(io::Error::other)?;
        Ok(SealedManifest {
            file,
            backup: *self.backup(),
            binding,
            term_salt: *self.certificate().salt(),
            extent,
        })
    }
}
