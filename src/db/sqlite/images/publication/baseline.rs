use std::io::{self, Read, Seek as _, Write};

use zeroize::Zeroizing;

use crate::format1::{
    manifest::{ManifestBinding, ManifestExtent, ManifestMaps, SealedManifest},
    page_map::{MapKind, PageMap},
    sign::BackupId,
    tree::TermSalt,
};

use super::{ImageKind, plan::PieceEvidence};
use crate::db::sqlite::images::mark::Revision;

/// Identity of the manifest confirmed by a destination.
#[derive(Clone, Copy)]
pub struct BaselineBinding {
    pub backup: BackupId,
    pub manifest: ManifestBinding,
    pub term_salt: TermSalt,
    pub extent: ManifestExtent,
}

impl From<&SealedManifest> for BaselineBinding {
    fn from(manifest: &SealedManifest) -> Self {
        Self {
            backup: *manifest.backup(),
            manifest: manifest.binding(),
            term_salt: *manifest.term_salt(),
            extent: manifest.extent(),
        }
    }
}

/// Plain fields for destination-local storage alongside the acknowledgement.
/// Each map uses its existing manifest part encoding and contains piece keys.
/// Keep owned copies of the map bytes in zeroizing storage.
/// Slot hashes are in piece order and then slot order, omitting unused slots.
#[derive(Clone, Copy)]
pub struct BaselineData<'a> {
    pub revision: i64,
    pub rebuild_id: [u8; 16],
    pub names_map: &'a [u8],
    pub content_map: &'a [u8],
    pub names_slots: &'a [[u8; 32]],
    pub content_slots: &'a [[u8; 32]],
}

/// Exported baseline fields with zeroizing storage for the encoded piece keys.
pub struct BaselineExport {
    revision: i64,
    rebuild_id: [u8; 16],
    maps: [Zeroizing<Vec<u8>>; 2],
    slots: [Vec<[u8; 32]>; 2],
    binding: BaselineBinding,
}

impl BaselineExport {
    #[must_use]
    pub fn data(&self) -> BaselineData<'_> {
        let [names, content] = &self.maps;
        let [names_slots, content_slots] = &self.slots;
        BaselineData {
            revision: self.revision,
            rebuild_id: self.rebuild_id,
            names_map: names,
            content_map: content,
            names_slots,
            content_slots,
        }
    }

    pub(crate) fn write(&self, mut file: impl Write) -> io::Result<()> {
        file.write_all(&self.revision.to_be_bytes())?;
        file.write_all(&self.rebuild_id)?;
        for map in &self.maps {
            write_part(&mut file, map)?;
        }
        for hashes in &self.slots {
            file.write_all(&(hashes.len() as u64).to_be_bytes())?;
            file.write_all(hashes.as_flattened())?;
        }
        Ok(())
    }

    /// Store this with the acknowledgement and use it to check the loaded fields.
    #[must_use]
    pub fn commitment(&self) -> blake3::Hash {
        commitment(self.binding, self.data())
    }
}

/// Reuse evidence for one checked publication. It carries no image files.
pub struct Baseline {
    pub(super) binding: BaselineBinding,
    pub(super) revision: i64,
    pub(super) rebuild_id: [u8; 16],
    pub(super) maps: ManifestMaps,
    slots: [Vec<PieceEvidence>; 2],
}

impl Baseline {
    pub(super) fn new(
        manifest: &SealedManifest,
        revision: Revision,
        maps: ManifestMaps,
        slots: [Vec<PieceEvidence>; 2],
    ) -> Self {
        Self {
            binding: manifest.into(),
            revision: revision.number,
            rebuild_id: revision.rebuild.id,
            maps,
            slots,
        }
    }

    #[must_use]
    pub fn binding(&self) -> BaselineBinding {
        self.binding
    }

    /// Export the fields and the commitment to record with the acknowledgement.
    ///
    /// # Errors
    /// Returns an error if the canonical map encodings cannot be formed.
    pub fn export(&self) -> io::Result<BaselineExport> {
        Ok(BaselineExport {
            revision: self.revision,
            rebuild_id: self.rebuild_id,
            maps: [encode(self.maps.names())?, encode(self.maps.content())?],
            slots: self.slots.each_ref().map(|pieces| {
                pieces
                    .iter()
                    .flatten()
                    .flatten()
                    .map(|hash| *hash.as_bytes())
                    .collect()
            }),
            binding: self.binding,
        })
    }

    /// Load reuse evidence against the binding and commitment saved with the
    /// acknowledgement. Seek a fresh seal when the fields are absent or fail
    /// either the commitment check or structural checks.
    #[must_use]
    pub fn load(
        acknowledged: BaselineBinding,
        expected: blake3::Hash,
        data: BaselineData<'_>,
    ) -> Option<Self> {
        if data.revision <= 0 || commitment(acknowledged, data) != expected {
            return None;
        }
        let names = PageMap::decode(data.names_map, MapKind::Names).ok()?;
        let content = PageMap::decode(data.content_map, MapKind::Content).ok()?;
        let slots = [
            bind_slots(&names, data.names_slots)?,
            bind_slots(&content, data.content_slots)?,
        ];
        Some(Self {
            binding: acknowledged,
            revision: data.revision,
            rebuild_id: data.rebuild_id,
            maps: ManifestMaps::new(names, content).ok()?,
            slots,
        })
    }

    pub(crate) fn read(
        binding: BaselineBinding,
        expected: blake3::Hash,
        mut file: std::fs::File,
    ) -> io::Result<Option<Self>> {
        const MAX_SLOTS: u64 = 1 << 28;
        const MAX_LEN: u64 =
            56 + MapKind::Names.max_plain_len() + MapKind::Content.max_plain_len() + 64 * MAX_SLOTS;
        let length = file.metadata()?.len();
        if !(56..=MAX_LEN).contains(&length) {
            return Ok(None);
        }
        let mut hash = binding_hasher(binding);
        hash.update_reader((&mut file).take(length))?;
        if hash.finalize() != expected || file.stream_position()? != length {
            return Ok(None);
        }
        file.rewind()?;
        let mut revision = [0; 8];
        let mut rebuild_id = [0; 16];
        file.read_exact(&mut revision)?;
        file.read_exact(&mut rebuild_id)?;
        let mut left = length.checked_sub(24).ok_or(io::ErrorKind::InvalidData)?;
        let names_map = read_part(&mut file, &mut left, MapKind::Names.max_plain_len(), 1)?;
        let content_map = read_part(&mut file, &mut left, MapKind::Content.max_plain_len(), 1)?;
        let names_slots = read_part(&mut file, &mut left, MAX_SLOTS, 32)?;
        let content_slots = read_part(&mut file, &mut left, MAX_SLOTS, 32)?;
        let (names_slots, names_trailing) = names_slots.as_chunks::<32>();
        let (content_slots, content_trailing) = content_slots.as_chunks::<32>();
        if left != 0 || !names_trailing.is_empty() || !content_trailing.is_empty() {
            return Ok(None);
        }
        Ok(Self::load(
            binding,
            expected,
            BaselineData {
                revision: i64::from_be_bytes(revision),
                rebuild_id,
                names_map: &names_map,
                content_map: &content_map,
                names_slots,
                content_slots,
            },
        ))
    }

    pub(crate) fn matches_maps(&self, maps: &ManifestMaps<impl Copy>) -> bool {
        self.maps.names().same_map(maps.names()) && self.maps.content().same_map(maps.content())
    }

    pub(super) fn image(&self, kind: ImageKind) -> (&PageMap, &[PieceEvidence]) {
        let [names, content] = &self.slots;
        match kind {
            ImageKind::Names => (self.maps.names(), names),
            ImageKind::Content => (self.maps.content(), content),
        }
    }
}

fn write_part(mut file: impl Write, part: &[u8]) -> io::Result<()> {
    file.write_all(&(part.len() as u64).to_be_bytes())?;
    file.write_all(part)
}

fn read_part(
    mut input: impl Read,
    left: &mut u64,
    limit: u64,
    unit: u64,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut length = [0; 8];
    input.read_exact(&mut length)?;
    let count = u64::from_be_bytes(length);
    let length = count.checked_mul(unit).ok_or(io::ErrorKind::InvalidData)?;
    *left = left
        .checked_sub(8)
        .and_then(|left| left.checked_sub(length))
        .filter(|_| count <= limit)
        .ok_or(io::ErrorKind::InvalidData)?;
    let mut data = Zeroizing::new(Vec::new());
    input.take(length).read_to_end(&mut data)?;
    if data.len() as u64 != length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(data)
}

fn encode(map: &PageMap) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(usize::try_from(map.encoded_len()).map_err(io::Error::other)?)
        .map_err(io::Error::other)?;
    map.encode(&mut *bytes)?;
    Ok(bytes)
}

fn binding_hasher(binding: BaselineBinding) -> Zeroizing<blake3::Hasher> {
    let mut hash = Zeroizing::new(blake3::Hasher::new());
    hash.update(b"backup image publication baseline")
        .update(binding.backup.as_bytes())
        .update(binding.manifest.destination.as_bytes())
        .update(&binding.manifest.term.get().to_be_bytes())
        .update(binding.term_salt.as_bytes())
        .update(&binding.manifest.epoch.get().to_be_bytes())
        .update(&binding.manifest.generation.get().to_be_bytes())
        .update(&binding.extent.length().to_be_bytes())
        .update(binding.extent.hash().as_bytes());
    hash
}

fn commitment(binding: BaselineBinding, data: BaselineData<'_>) -> blake3::Hash {
    let mut hash = binding_hasher(binding);
    hash.update(&data.revision.to_be_bytes())
        .update(&data.rebuild_id);
    for bytes in [data.names_map, data.content_map] {
        hash.update(&(bytes.len() as u64).to_be_bytes())
            .update(bytes);
    }
    for slots in [data.names_slots, data.content_slots] {
        hash.update(&(slots.len() as u64).to_be_bytes())
            .update(slots.as_flattened());
    }
    hash.finalize()
}

fn bind_slots(map: &PageMap, hashes: &[[u8; 32]]) -> Option<Vec<PieceEvidence>> {
    let mut slots: Vec<_> = map
        .pieces()
        .iter()
        .map(|piece| vec![false; usize::from(piece.pages())])
        .collect();
    for run in map.runs() {
        let start = usize::from(run.first_slot);
        let end = start + usize::from(run.pages);
        slots
            .get_mut(run.piece as usize)?
            .get_mut(start..end)?
            .fill(true);
    }
    let mut hashes = hashes.iter().copied();
    let evidence = slots
        .into_iter()
        .map(|piece| {
            piece
                .into_iter()
                .map(|used| {
                    if used {
                        Some(Some(blake3::Hash::from_bytes(hashes.next()?)))
                    } else {
                        Some(None)
                    }
                })
                .collect::<Option<PieceEvidence>>()
        })
        .collect::<Option<Vec<_>>>()?;
    hashes.next().is_none().then_some(evidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format1::{
        page_map::{PageRun, PieceRecord},
        random::PieceKey,
        tree::{DestinationId, Epoch, Generation, Term},
    };

    #[test]
    fn load_rejects_structural_errors_with_a_matching_commitment() -> anyhow::Result<()> {
        let digest = blake3::hash(b"image");
        let map = |piece: &[u8], content| -> anyhow::Result<PageMap> {
            Ok(PageMap::new(
                1,
                digest,
                content,
                vec![PieceRecord::new(
                    blake3::hash(piece),
                    128,
                    1,
                    PieceKey::parse(&[7; 32])?,
                )?],
                vec![PageRun {
                    piece: 0,
                    first_slot: 0,
                    pages: 1,
                }],
            )?)
        };
        let names = encode(&map(b"names", Some(digest))?)?;
        let content = encode(&map(b"content", None)?)?;
        let hash = *digest.as_bytes();
        let binding = BaselineBinding {
            backup: BackupId::parse(&[1; 32])?,
            manifest: ManifestBinding {
                destination: DestinationId::parse(&[2; 16])?,
                generation: Generation::new(1)?,
                term: Term::new(1)?,
                epoch: Epoch::new(1)?,
            },
            term_salt: TermSalt::parse(&[3; 32])?,
            extent: ManifestExtent::new(128, digest)?,
        };
        let data = BaselineData {
            revision: 1,
            rebuild_id: [4; 16],
            names_map: &names,
            content_map: &content,
            names_slots: &[hash],
            content_slots: &[hash],
        };
        let load = |data| Baseline::load(binding, commitment(binding, data), data);
        assert!(load(data).is_some());
        let (truncated, _) = content.split_at(content.len() - 1);
        for (label, invalid) in [
            (
                "truncated map",
                BaselineData {
                    content_map: truncated,
                    ..data
                },
            ),
            (
                "one slot hash too few",
                BaselineData {
                    names_slots: &[],
                    ..data
                },
            ),
            (
                "one slot hash too many",
                BaselineData {
                    content_slots: &[hash, hash],
                    ..data
                },
            ),
        ] {
            assert!(load(invalid).is_none(), "{label}");
        }
        Ok(())
    }
}
