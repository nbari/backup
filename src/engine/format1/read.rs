//! Open checked catalog images from a selected format 1 head.

use std::{
    fs::{OpenOptions, Permissions},
    io::{Read as _, Write as _},
    os::unix::fs::{FileExt as _, OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, bail, ensure};

use super::{Destination, HeadSelection};
use crate::engine::progress::{Phase, Progress};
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
    pub(crate) pieces: Vec<BlobDigest>,
    pub(crate) member: Option<Member>,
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
        self.open_catalog_reporting(head, credential, scratch, None)
            .await
    }

    pub(crate) async fn open_catalog_reporting(
        &self,
        head: &HeadSelection,
        credential: ReadCredential<'_>,
        scratch: &Path,
        progress: Option<&Progress>,
    ) -> Result<OpenCatalog> {
        self.open_with_cache(head, credential, scratch, progress, None)
            .await
    }

    /// Reuse ciphertext already read at this marker in *this* prune proof.
    /// Every map reference still passes the ordinary piece and image checks.
    pub(crate) async fn open_catalog_for_prune(
        &self,
        head: &HeadSelection,
        credential: ReadCredential<'_>,
        scratch: &Path,
        proof: &tempfile::TempDir,
    ) -> Result<OpenCatalog> {
        self.open_with_cache(head, credential, scratch, None, Some(proof.path()))
            .await
    }

    async fn open_with_cache(
        &self,
        head: &HeadSelection,
        credential: ReadCredential<'_>,
        scratch: &Path,
        progress: Option<&Progress>,
        cache: Option<&Path>,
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
            cache,
        )
        .await?;
        let manifest = Manifest::from_spooled(&wire, &selected)?;
        let (names, content, member) = self.maps_for(&manifest, credential, dir.path())?;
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
        if let Some(p) = progress {
            let maps = std::iter::once(&names).chain(content.iter());
            p.start(
                Phase::Recover,
                Some(maps.clone().map(|m| m.pieces().len() as u64).sum()),
                Some(maps.map(PageMap::image_len).sum()),
            );
        }
        let names_file = assemble(
            &self.store,
            &staging,
            "names",
            &names,
            backup,
            progress,
            cache,
        )
        .await?;
        let checked_names = NamesImage::open(
            image(&names_file, &names),
            scratch,
            backup.as_bytes().try_into()?,
            &binding,
        )?;
        let pieces = piece_digests(&names, content.as_ref())?;
        let images = if let Some(content) = content {
            let content_file = assemble(
                &self.store,
                &staging,
                "content",
                &content,
                backup,
                progress,
                cache,
            )
            .await?;
            CatalogImages::Both(checked_names.with_content(
                image(&content_file, &content),
                self.marker().identity().recipient_key(),
                &manifest.slots(),
            )?)
        } else {
            CatalogImages::Names(checked_names)
        };
        Ok(OpenCatalog {
            images,
            signature_warning: head.signature_warning(),
            pieces,
            member,
        })
    }

    /// The pieces the catalog of `head` needs, by its manifest, as a writer or
    /// the holder of the recovery words opens it. None when the manifest is
    /// proven gone or damaged.
    ///
    /// # Errors
    /// Refuses a manifest that could not be read or does not open, and a
    /// credential that cannot open the map of the content.
    pub(in crate::engine) async fn manifest_pieces(
        &self,
        head: &HeadSelection,
        credential: ReadCredential<'_>,
        scratch: &Path,
        cache: Option<&Path>,
    ) -> Result<Option<Vec<BlobDigest>>> {
        let dir = tempfile::Builder::new()
            .prefix(super::super::scratch::SCRATCH_PREFIX)
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(scratch)?;
        let staging = Scratch::new(dir.path());
        let selected = head.selected(self.marker())?;
        let extent = selected.admitted().manifest_extent();
        let digest = BlobDigest {
            hash: *extent.hash().as_bytes(),
            len: extent.length(),
        };
        let key = ObjectKey::CatalogManifest(digest);
        let wire = match read_object(&self.store, &key, digest, &staging).await? {
            BlobCopy::Blob(wire) => wire,
            BlobCopy::Gone | BlobCopy::Damaged => return Ok(None),
            BlobCopy::Unread(error) => return Err(error.context(format!("Cannot read {key}"))),
        };
        let manifest = Manifest::from_spooled(&wire, &selected)?;
        let (names, content, _) = self.maps_for(&manifest, credential, dir.path())?;
        let content = content.context("The content map of the catalog stays closed")?;
        if let Some(dir) = cache {
            wire.write_to(&mut std::fs::File::create_new(manifest_path(dir, digest))?)?;
        }
        piece_digests(&names, Some(&content)).map(Some)
    }

    fn maps_for(
        &self,
        manifest: &Manifest<'_, '_, Option<SignatureWarning>>,
        credential: ReadCredential<'_>,
        scratch: &Path,
    ) -> Result<(PageMap, Option<PageMap>, Option<Member>)> {
        let mut member = None;
        let (names, content) = match credential {
            ReadCredential::Browse(browse) => (manifest.open_as_browser(browse, scratch)?, None),
            ReadCredential::Founder(founder) if self.used_founder_fallback() => {
                both(manifest.open_as_founder_fallback(founder, self.marker(), scratch)?)
            }
            ReadCredential::Founder(founder) => both(manifest.open_as_founder(founder, scratch)?),
            ReadCredential::Writer(writer) => both(manifest.open_as_writer(writer, scratch)?),
            ReadCredential::Member(root) => {
                let opened = manifest.open_member(self.marker(), root)?;
                let maps = match &opened {
                    Member::Reader(reader) => manifest.open_as_reader(reader, scratch)?,
                    Member::CoOwner(writer) => manifest.open_as_writer(writer, scratch)?,
                };
                member = Some(opened);
                both(maps)
            }
        };
        Ok((names, content, member))
    }
}

fn piece_digests(names: &PageMap, content: Option<&PageMap>) -> Result<Vec<BlobDigest>> {
    let mut pieces = std::collections::BTreeMap::new();
    for map in std::iter::once(names).chain(content) {
        for p in map.pieces() {
            let previous = pieces.insert(*p.hash().as_bytes(), p.length());
            ensure!(
                previous.is_none_or(|len| len == p.length()),
                "Conflicting catalog piece lengths"
            );
        }
    }
    Ok(pieces
        .into_iter()
        .map(|(hash, len)| BlobDigest { len, hash })
        .collect())
}

fn both<W>(maps: ManifestMaps<W>) -> (PageMap, Option<PageMap>) {
    let (names, content) = maps.into_maps();
    (names, Some(content))
}

#[cfg(not(test))]
fn image<'a>(path: &'a Path, map: &PageMap) -> ImageFile<'a> {
    ImageFile {
        path,
        digest: *map.digest().as_bytes(),
    }
}

#[cfg(test)]
tokio::task_local! {
    /// SQL for the image `names` or `content` once it is assembled: what the
    /// check then sees is an image a faulty writer published, with the digest
    /// of its changed bytes. Both the changes and the opened images count.
    pub(crate) static WRITTEN_AS: (&'static str, &'static str);
}

#[cfg(test)]
fn image<'a>(path: &'a Path, map: &PageMap) -> ImageFile<'a> {
    let digest = WRITTEN_AS
        .try_with(|(image, sql)| {
            if path.file_stem().is_none_or(|stem| stem != *image) {
                return None;
            }
            let db = rusqlite::Connection::open(path).ok()?;
            db.execute_batch(sql).ok()?;
            db.close().ok()?;
            Some(*blake3::hash(&std::fs::read(path).ok()?).as_bytes())
        })
        .ok()
        .flatten();
    ImageFile {
        path,
        digest: digest.unwrap_or(*map.digest().as_bytes()),
    }
}

pub(in crate::engine) fn manifest_path(dir: &Path, digest: BlobDigest) -> PathBuf {
    dir.join(format!("manifest-{}", hex::encode(digest.hash)))
}

async fn fetch(
    store: &Store,
    key: &ObjectKey,
    digest: BlobDigest,
    scratch: &Scratch,
    cache: Option<&Path>,
) -> Result<Spooled> {
    // The closure check may already have read this exact manifest.
    if let Some(dir) = cache {
        let path = manifest_path(dir, digest);
        if path.try_exists()? {
            let file = std::fs::File::open(path)?;
            ensure!(
                file.metadata()?.len() == digest.len,
                "Prune manifest length changed"
            );
            let mut spool = scratch.spool();
            std::io::copy(&mut file.take(digest.len), &mut spool)?;
            let wire = spool.finish();
            ensure!(wire.digest() == digest, "Prune manifest changed");
            return Ok(wire);
        }
    }
    match read_object(store, key, digest, scratch).await? {
        BlobCopy::Blob(bytes) => Ok(bytes),
        BlobCopy::Damaged => bail!("{key} has an invalid length or hash"),
        BlobCopy::Gone => bail!("{key} is missing"),
        BlobCopy::Unread(_) => bail!("Cannot read {key}"),
    }
}

async fn piece_bytes(
    store: &Store,
    digest: BlobDigest,
    cache: Option<&Path>,
) -> Result<(Vec<u8>, Option<PathBuf>)> {
    let path = cache.map(|dir| dir.join(hex::encode(digest.hash)));
    if let Some(path) = &path {
        match std::fs::File::open(path) {
            Ok(mut input) => {
                ensure!(
                    input.metadata()?.len() == digest.len,
                    "Prune scratch piece length changed"
                );
                let mut wire = vec![0; usize::try_from(digest.len)?];
                input.read_exact(&mut wire)?;
                return Ok((wire, None));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    let wire = store
        .get_whole_into(&ObjectKey::CatalogPiece(digest), digest.len, Vec::new())
        .await?;
    Ok((wire, path))
}

async fn assemble(
    store: &Store,
    scratch: &Scratch,
    name: &str,
    map: &PageMap,
    backup: &BackupId,
    progress: Option<&Progress>,
    cache: Option<&Path>,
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
        let (wire, save) = piece_bytes(store, digest, cache)
            .await
            .with_context(|| format!("Cannot read {}", piece.name()))?;
        let mut opened = piece.open_piece(&wire, backup, scratch.directory())?;
        if let Some(path) = save {
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path)?
                .write_all(&wire)?;
        }
        let mut pages = Vec::new();
        opened.read_to_end(&mut pages)?;
        #[cfg(test)]
        if let Ok(pause) = crate::engine::recover::READER_PIECE_PAUSE.try_with(Clone::clone) {
            pause.started.notify_one();
            pause.resume.notified().await;
        }
        let mut placed = 0;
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
            placed += u64::from(run.pages) * page;
        }
        if let Some(p) = progress {
            p.advance(1, placed);
        }
    }
    ensure!(
        output.metadata()?.len() == map.image_len(),
        "Catalog image has an invalid length"
    );
    Ok(path)
}
