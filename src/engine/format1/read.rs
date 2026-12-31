//! Open checked catalog images from a selected format 1 head.

use std::{
    fs::{OpenOptions, Permissions},
    io::Read as _,
    os::unix::fs::{FileExt as _, OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, bail, ensure};

use super::{Destination, HeadSelection};
use crate::{
    format1::{
        head::{Authority, SignatureWarning},
        hpke::Member,
        image::{HeadBinding, ImageFile, ImagePair, NamesImage},
        manifest::{Manifest, ManifestMaps},
        page_map::{PAGE_SIZE, PageMap},
        sign::BackupId,
        text::{BrowseCredential, WriterCredential},
        tree::{FounderRoot, Root},
    },
    storage::{
        BlobCopy, BlobStore as _, ObjectKey, Store, read_object,
        spool::{Scratch, Spooled},
    },
    utils::hash::BlobDigest,
};

/// The credentials used before head admission and during catalog opening.
#[derive(Clone, Copy)]
pub enum ReadCredential<'a> {
    Founder(&'a FounderRoot),
    Browse(&'a BrowseCredential),
    Member(&'a Root),
    Writer(&'a WriterCredential),
}

impl<'a> ReadCredential<'a> {
    #[must_use]
    pub fn authority(self) -> Authority<'a> {
        match self {
            Self::Founder(root) => Authority::Founder(root),
            Self::Browse(key) => Authority::Browse(key),
            Self::Member(_) => Authority::Public,
            Self::Writer(key) => Authority::Writer(key),
        }
    }
}

/// The checked images available to the credential.
pub enum CatalogImages {
    Names(NamesImage),
    Both(ImagePair),
}

/// Checked catalog images and the signature warning, when admission relied
/// on a trusted tag alone.
#[must_use]
pub struct OpenCatalog {
    pub images: CatalogImages,
    pub signature_warning: Option<SignatureWarning>,
}

impl Destination {
    /// Fetch and authenticate the selected catalog before releasing any rows.
    ///
    /// # Errors
    /// Refuses missing or invalid objects, mismatched credentials, and invalid
    /// image digests, schemas, bounds or references.
    pub async fn open_catalog(
        &self,
        head: &HeadSelection,
        credential: ReadCredential<'_>,
        scratch: &Path,
    ) -> Result<OpenCatalog> {
        if let ReadCredential::Writer(writer) = credential {
            self.check_writer_head(head, writer)?;
        }
        let dir = tempfile::Builder::new()
            .prefix(super::super::scratch::SCRATCH_PREFIX)
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(scratch)?;
        let staging = Scratch::new(dir.path());
        let selected = head.selected(self.marker())?;
        let admitted = selected.admitted();
        let extent = admitted.manifest_extent();
        let digest = BlobDigest {
            hash: *extent.hash().as_bytes(),
            len: extent.length(),
        };
        let wire = fetch(
            &self.store,
            &ObjectKey::CatalogManifest(digest),
            digest,
            &staging,
        )
        .await?;
        let manifest = Manifest::from_spooled(&wire, &selected)?;
        let (names, content) = match credential {
            ReadCredential::Browse(browse) => (manifest.open_as_browser(browse, dir.path())?, None),
            ReadCredential::Founder(founder) if self.used_founder_fallback() => {
                both(manifest.open_as_founder_fallback(founder, self.marker(), dir.path())?)
            }
            ReadCredential::Founder(founder) => {
                both(manifest.open_as_founder(founder, dir.path())?)
            }
            ReadCredential::Writer(writer) => both(manifest.open_as_writer(writer, dir.path())?),
            ReadCredential::Member(root) => {
                let maps = match manifest.open_member(self.marker(), root)? {
                    Member::Reader(reader) => manifest.open_as_reader(&reader, dir.path())?,
                    Member::CoOwner(writer) => manifest.open_as_writer(&writer, dir.path())?,
                };
                both(maps)
            }
        };
        let authenticated = admitted.publication();
        let binding = HeadBinding {
            generation: admitted.binding().generation.get(),
            version: authenticated.version,
            parent: *authenticated
                .parent
                .unwrap_or(blake3::Hash::from_bytes([0; 32]))
                .as_bytes(),
            commitment: *authenticated.commitment.as_bytes(),
        };
        let backup = admitted.backup();
        let names_file = assemble(&self.store, &staging, "names", &names, backup).await?;
        let names = NamesImage::open(
            image(&names_file, &names),
            scratch,
            backup.as_bytes().try_into()?,
            &binding,
        )?;
        let images = if let Some(content) = content {
            let content_file = assemble(&self.store, &staging, "content", &content, backup).await?;
            CatalogImages::Both(names.with_content(
                image(&content_file, &content),
                self.marker().identity().recipient_key(),
                &manifest.slots(),
            )?)
        } else {
            CatalogImages::Names(names)
        };
        Ok(OpenCatalog {
            images,
            signature_warning: head.signature_warning(),
        })
    }
}

fn both<W>(maps: ManifestMaps<W>) -> (PageMap, Option<PageMap>) {
    let (names, content) = maps.into_maps();
    (names, Some(content))
}

fn image<'a>(path: &'a Path, map: &PageMap) -> ImageFile<'a> {
    ImageFile {
        path,
        digest: *map.digest().as_bytes(),
    }
}

async fn fetch(
    store: &Store,
    key: &ObjectKey,
    digest: BlobDigest,
    scratch: &Scratch,
) -> Result<Spooled> {
    match read_object(store, key, digest, scratch).await? {
        BlobCopy::Blob(bytes) => Ok(bytes),
        BlobCopy::Damaged => bail!("{key} has an invalid length or hash"),
        BlobCopy::Gone => bail!("{key} is missing"),
        BlobCopy::Unread(_) => bail!("Cannot read {key}"),
    }
}

async fn assemble(
    store: &Store,
    scratch: &Scratch,
    name: &str,
    map: &PageMap,
    backup: &BackupId,
) -> Result<PathBuf> {
    let path = scratch.directory().join(name);
    let output = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&path)?;
    for (piece, placements) in map.pieces().iter().zip(map.placements()?) {
        let digest = BlobDigest {
            hash: *piece.hash().as_bytes(),
            len: piece.length(),
        };
        let wire = store
            .get_whole_into(&ObjectKey::CatalogPiece(digest), digest.len, Vec::new())
            .await
            .with_context(|| format!("Cannot read {}", piece.name()))?;
        let mut opened = piece.open_piece(&wire, backup, scratch.directory())?;
        let mut pages = Vec::new();
        opened.read_to_end(&mut pages)?;
        for (position, run) in placements {
            let page = u64::from(PAGE_SIZE);
            let start = usize::from(run.first_slot) * PAGE_SIZE as usize;
            let end = start + usize::from(run.pages) * PAGE_SIZE as usize;
            output.write_all_at(
                pages
                    .get(start..end)
                    .context("Invalid catalog piece placement")?,
                u64::from(position) * page,
            )?;
        }
    }
    ensure!(
        output.metadata()?.len() == map.image_len(),
        "Catalog image has an invalid length"
    );
    Ok(path)
}
