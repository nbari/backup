//! Prepare a format 1 publication from the same working revision as the images.

mod assemble;
mod baseline;
mod build_map;
mod plan;
mod staged;

use std::{
    io::{self, Write},
    path::Path,
};

use anyhow::{Result, ensure};
use rusqlite::Connection;

use super::{
    Files,
    mark::{Fingerprint, Revision},
    verify,
};
use crate::{
    format1::{
        hpke::Slot,
        image::ImageKind,
        manifest::{ManifestMaps, SealedManifest},
        marker::Marker,
        page_map::PageMap,
        sign::BackupId,
        text::WriterCredential,
        tree::{Epoch, Generation},
    },
    storage::spool::Scratch,
};

pub use self::{
    baseline::{Baseline, BaselineBinding, BaselineData, BaselineExport},
    staged::StagedPiece,
};
use self::{
    plan::PieceEvidence,
    staged::{StagedPieces, Staging},
};

/// The publication binding and the destination's previously checked evidence.
/// Use a reserved generation for a new publication. Supply a previous
/// publication only after its objects have been confirmed at this destination,
/// under the same writer lock as the image build.
pub struct PublicationRequest<'a> {
    pub marker: &'a Marker,
    pub writer: &'a WriterCredential,
    pub generation: Generation,
    pub epoch: Epoch,
    pub previous: Option<&'a Baseline>,
    pub now: i64,
    pub compact: bool,
}

/// A checked manifest and the exact spooled bytes of its new pieces. The
/// baseline retains the maps and per-slot hashes for later reuse.
pub struct CheckedPublication {
    manifest: SealedManifest,
    stored: StagedPieces,
    baseline: Baseline,
    #[cfg(test)]
    images: [std::fs::File; 2],
    #[cfg(test)]
    pub(super) evictions: [plan::Evictions; 2],
}

impl CheckedPublication {
    #[must_use]
    pub fn manifest(&self) -> &SealedManifest {
        &self.manifest
    }

    /// Read the exact checked manifest from the beginning.
    ///
    /// # Errors
    /// Returns an error if the manifest cannot be read or the output fails.
    pub fn encode_manifest(&mut self, output: impl Write) -> io::Result<()> {
        self.manifest.encode(output)
    }

    #[must_use]
    pub fn maps(&self) -> &ManifestMaps {
        &self.baseline.maps
    }

    /// The new objects in hash order. Read the same staged bytes on a retry.
    pub fn pieces(&self) -> impl Iterator<Item = StagedPiece<'_>> {
        self.stored.objects()
    }

    #[must_use]
    pub fn baseline(&self) -> &Baseline {
        &self.baseline
    }

    /// Take the reuse evidence after the destination confirms the publication.
    #[must_use]
    pub fn into_baseline(self) -> Baseline {
        self.baseline
    }

    #[cfg(test)]
    pub(super) fn checked_image(&self, kind: ImageKind) -> &std::fs::File {
        let [names, content] = &self.images;
        match kind {
            ImageKind::Names => names,
            ImageKind::Content => content,
        }
    }
}

#[cfg(test)]
thread_local! {
    /// How many publications are sealed before one finds no space.
    pub(crate) static SEALING_FAILS: std::cell::Cell<Option<u32>> =
        const { std::cell::Cell::new(None) };
}

pub(super) fn seal(
    working: &Connection,
    files: &Files,
    fingerprints: [Fingerprint; 2],
    revision: Revision,
    request: &PublicationRequest<'_>,
) -> Result<CheckedPublication> {
    #[cfg(test)]
    if let Some(left) = SEALING_FAILS.get() {
        SEALING_FAILS.set(left.checked_sub(1));
        if left == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::StorageFull).into());
        }
    }
    seal_with(
        working,
        files,
        fingerprints,
        revision,
        request,
        |_, _, _, _| Ok(()),
    )
}

pub(super) fn seal_with(
    working: &Connection,
    files: &Files,
    fingerprints: [Fingerprint; 2],
    revision: Revision,
    request: &PublicationRequest<'_>,
    after_manifest: impl FnOnce(&mut SealedManifest, &ManifestMaps, &[Slot], &Path) -> Result<()>,
) -> Result<CheckedPublication> {
    let backup = request.marker.identity().backup();
    let previous = request.previous.filter(|previous| {
        previous.binding.backup.matches(backup)
            && previous.binding.manifest.destination == *request.marker.destination()
            && previous.binding.manifest.generation < request.generation
            && (revision.rebuild.revision..revision.number).contains(&previous.revision)
            && previous.rebuild_id == revision.rebuild.id
    });
    let directory = files.staging()?;
    let scratch = directory.path();
    let mut stage = Staging::new(&Scratch::new(scratch));
    let inputs = Inputs {
        files,
        fingerprints,
        previous,
        backup,
    };
    let names = inputs.seal(ImageKind::Names, &mut stage, scratch)?;
    let content = inputs.seal(ImageKind::Content, &mut stage, scratch)?;
    #[cfg(test)]
    let evictions = [names.evictions, content.evictions];
    let expected = ManifestMaps::new(names.map, content.map)?;
    let stored = stage.finish();
    let assembled = Files(scratch.to_path_buf());
    let names = inputs.assemble(&assembled, expected.names(), ImageKind::Names, &stored)?;
    let content = inputs.assemble(&assembled, expected.content(), ImageKind::Content, &stored)?;
    let (_, pair) = verify::pair(
        working,
        &assembled,
        backup.as_bytes().try_into()?,
        fingerprints,
        request.now,
    )?;
    let slots = pair.publication_slots(request.marker.identity().recipient_key())?;
    let mut manifest = request.writer.seal_manifest(
        request.marker,
        request.generation,
        request.epoch,
        &slots,
        &expected,
        scratch,
    )?;
    after_manifest(&mut manifest, &expected, &slots, scratch)?;
    let maps = manifest.reopen(request.writer, &slots, scratch)?;
    ensure!(
        maps.names().same_map(expected.names()) && maps.content().same_map(expected.content()),
        "Sealed manifest maps differ from the verified images"
    );
    Ok(CheckedPublication {
        baseline: Baseline::new(&manifest, revision, maps, [names, content]),
        manifest,
        stored,
        #[cfg(test)]
        evictions,
        #[cfg(test)]
        images: [
            std::fs::File::open(assembled.path(ImageKind::Names))?,
            std::fs::File::open(assembled.path(ImageKind::Content))?,
        ],
    })
}

struct Inputs<'a> {
    files: &'a Files,
    fingerprints: [Fingerprint; 2],
    previous: Option<&'a Baseline>,
    backup: &'a BackupId,
}

impl Inputs<'_> {
    fn fingerprint(&self, kind: ImageKind) -> (u64, blake3::Hash) {
        let [names, content] = self.fingerprints;
        let fingerprint = match kind {
            ImageKind::Names => names,
            ImageKind::Content => content,
        };
        (
            fingerprint.length.unsigned_abs(),
            blake3::Hash::from_bytes(fingerprint.digest),
        )
    }

    fn seal(
        &self,
        kind: ImageKind,
        stage: &mut Staging,
        scratch: &Path,
    ) -> Result<build_map::SealedMap> {
        let (length, digest) = self.fingerprint(kind);
        let content = (kind == ImageKind::Names).then(|| self.fingerprint(ImageKind::Content).1);
        build_map::seal(
            &self.files.path(kind),
            (length, digest),
            content,
            self.previous.map(|old| old.image(kind)),
            stage,
            scratch,
            self.backup,
        )
    }

    fn assemble(
        &self,
        assembled: &Files,
        map: &PageMap,
        kind: ImageKind,
        stored: &StagedPieces,
    ) -> Result<Vec<PieceEvidence>> {
        assemble::image(
            &assembled.path(kind),
            self.fingerprint(kind),
            map,
            stored,
            (
                self.previous.map(|old| old.image(kind)),
                &self.files.path(kind),
            ),
            self.backup,
            &assembled.0,
        )
    }
}

#[cfg(test)]
mod tests;
