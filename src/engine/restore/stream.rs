//! Stream one file in manifest order through restore's encoding checks.

use super::{
    AttributeFailure, ReadBackup, RestoreEntry, Selection, Source, SourceHealth, keys_of,
    packs::PackKeys, restore_sources,
};
use crate::{
    db::sqlite::{EncodingSource, ManifestChunk, SqliteCatalog},
    storage::{BlobStore, ObjectKey, Store, s3::error::Kind},
    utils::{
        chunk::{MAX_CHUNK_LEN, framed_len},
        crypto::Identity,
        format::escaped_path,
    },
};
use anyhow::{Context as _, Result, anyhow, ensure};
use bip39::Mnemonic;
use std::{
    fs::File,
    io::{self, Write},
    sync::OnceLock,
};
use tokio::sync::{mpsc, oneshot};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

impl Selection {
    pub(crate) fn regular_file(&self) -> Result<&RestoreEntry> {
        match (self.files.as_slice(), self.exact_file) {
            ([file], true) => Ok(file),
            _ => Err(anyhow!("--stdout requires a single regular file")),
        }
    }
}

pub(crate) async fn restore_to_writer<W: Write + Send + 'static>(
    selection: &Selection,
    mnemonic: Option<&Mnemonic>,
    publication: Option<&ReadBackup>,
    output: W,
) -> Result<W> {
    let file = selection.regular_file()?;
    let (identity, private_key, own) = if let Some(backup) = publication {
        (
            &*backup.identity,
            &backup.private_key,
            PublicKey::from(&backup.private_key),
        )
    } else {
        let mnemonic = mnemonic.context("a recovery phrase is required")?;
        let (identity, private_key, own) = keys_of(&selection.catalog, mnemonic, &selection.name)?;
        return stream_file(selection, file, &identity, &private_key, own, None, output).await;
    };
    stream_file(
        selection,
        file,
        identity,
        private_key,
        own,
        publication,
        output,
    )
    .await
}

async fn stream_file<W: Write + Send + 'static>(
    selection: &Selection,
    file: &RestoreEntry,
    identity: &Identity,
    private_key: &StaticSecret,
    own: PublicKey,
    publication: Option<&ReadBackup>,
    output: W,
) -> Result<W> {
    let (sources, unread) = restore_sources(&selection.catalog, identity, publication)?;
    let keys = PackKeys::new(own);
    let reader = ChunkReader {
        catalog: &selection.catalog,
        key_material: (private_key, &identity.naming_key),
        sources: &sources,
        unread: &unread,
        keys: &keys,
        bindings: None,
        scratch: None,
        health: &SourceHealth::default(),
        existing: None,
    };
    write_in_order(&reader, file, output)
        .await
        .with_context(|| {
            format!(
                "Cannot restore {}: standard output is incomplete",
                escaped_path(&file.path)
            )
        })
}

async fn write_in_order<W: Write + Send + 'static>(
    reader: &ChunkReader<'_>,
    file: &RestoreEntry,
    mut output: W,
) -> Result<W> {
    let (send, mut chunks) = mpsc::channel::<Zeroizing<Vec<u8>>>(1);
    let (done, mut written) = oneshot::channel();
    // A pipe can block indefinitely. This thread owns only the output and
    // verified bytes, so cancellation can drop the catalog and scratch and
    // exit without waiting for the pipe.
    std::thread::Builder::new()
        .name("restore-stdout".into())
        .spawn(move || {
            let result = (|| {
                while let Some(bytes) = chunks.blocking_recv() {
                    if done.is_closed() {
                        return Ok(output);
                    }
                    output
                        .write_all(&bytes)
                        .context("cannot write to standard output")?;
                    output.flush().context("cannot flush standard output")?;
                }
                output.flush().context("cannot flush standard output")?;
                Ok::<_, anyhow::Error>(output)
            })();
            let _ = done.send(result);
        })?;
    tokio::select! {
        // A closed pipe is reported as soon as the writer sees it.
        result = &mut written => result?,
        result = reader.send(file, &send) => {
            drop(send);
            // Even if a later chunk failed, finish writing the verified prefix.
            let output = written.await??;
            result?;
            Ok(output)
        }
    }
}

pub(super) struct ChunkReader<'a> {
    pub(super) catalog: &'a SqliteCatalog,
    pub(super) key_material: (&'a StaticSecret, &'a [u8; 32]),
    pub(super) sources: &'a [Source],
    pub(super) unread: &'a [String],
    pub(super) keys: &'a PackKeys,
    pub(super) bindings: Option<&'a [(i64, i64)]>,
    pub(super) scratch: Option<(
        &'a crate::engine::ownership::ReaderBase,
        Option<&'a SharedAttributeScratch>,
    )>,
    pub(super) health: &'a SourceHealth,
    pub(super) existing: Option<&'a File>,
}

#[derive(Default)]
pub(super) struct SharedAttributeScratch(OnceLock<File>);

impl SharedAttributeScratch {
    pub(super) fn prepare(&self, base: &crate::engine::ownership::ReaderBase) -> Result<&File> {
        if let Some(file) = self.0.get() {
            return Ok(file);
        }
        let file = create_attribute_scratch(base)?;
        Ok(self.0.get_or_init(|| file))
    }
}

#[derive(Debug)]
pub(super) struct ScratchWrite(io::Error);

impl std::fmt::Display for ScratchWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cannot write attribute scratch: {}", self.0)
    }
}

impl std::error::Error for ScratchWrite {}

#[cfg(test)]
tokio::task_local! {
    pub(super) static FAIL_FIRST_ATTRIBUTE_SCRATCH_CREATE: std::cell::Cell<bool>;
    pub(super) static FAIL_ATTRIBUTE_SCRATCH_WRITE: ();
    pub(super) static BEFORE_CHUNK_READ: Box<dyn Fn(i64) -> Result<()> + Send + Sync>;
}

impl ChunkReader<'_> {
    pub(super) async fn attribute(
        &self,
        id: crate::utils::hash::ContentId,
        size: u64,
        mut output: impl Write,
    ) -> Result<Option<AttributeFailure>> {
        let manifest = self.catalog.content_manifest(&id)?;
        ensure!(
            size == manifest.size,
            "Attribute size disagrees with its content"
        );
        let mut hasher = id.hasher(self.key_material.1);
        let (mut accepted, mut missing) = (false, false);
        let (mut seq, mut offset) = (0, 0_u64);
        while seq < manifest.chunks {
            let page = self.catalog.manifest_page(&manifest, seq)?;
            ensure!(!page.is_empty(), "Incomplete attribute manifest");
            for chunk in page {
                ensure!(
                    chunk.seq == seq
                        && seq < manifest.chunks
                        && chunk.offset == offset
                        && chunk.size <= size - offset,
                    "Invalid attribute manifest"
                );
                match self.fetch(chunk).await? {
                    Ok(bytes) if !accepted && !missing => {
                        if let Some(hasher) = &mut hasher {
                            hasher.update(&bytes);
                        }
                        #[cfg(test)]
                        if FAIL_ATTRIBUTE_SCRATCH_WRITE.try_with(|()| ()).is_ok() {
                            output
                                .write_all(bytes.split_at(bytes.len() / 2).0)
                                .map_err(ScratchWrite)?;
                            return Err(
                                ScratchWrite(io::Error::from_raw_os_error(libc::ENOSPC)).into()
                            );
                        }
                        output.write_all(&bytes).map_err(ScratchWrite)?;
                    }
                    // Keep checking after an accepted loss so a later
                    // unaccepted gap in the same attribute is reported too.
                    Ok(_) => {}
                    Err(_) if self.catalog.chunk_has_accepted_loss(chunk.hash)? => accepted = true,
                    Err(_) => missing = true,
                }
                offset += chunk.size;
                seq += 1;
            }
        }
        ensure!(offset == size, "Wrong attribute length");
        match (accepted, missing) {
            (true, true) => Ok(Some(AttributeFailure::AcceptedLossAndMissing)),
            (true, false) => Ok(Some(AttributeFailure::AcceptedLoss)),
            (false, true) => Ok(Some(AttributeFailure::Missing)),
            (false, false) => {
                ensure!(id.matches(hasher.as_ref()), "Wrong attribute content");
                Ok(None)
            }
        }
    }

    pub(super) fn attribute_scratch(&self) -> Result<File> {
        let (base, shared) = self.scratch.context("No attribute scratch directory")?;
        if let Some(shared) = shared {
            let file = shared.prepare(base)?;
            file.set_len(0)
                .context("cannot truncate attribute scratch")?;
            return file
                .try_clone()
                .context("cannot duplicate attribute scratch");
        }
        create_attribute_scratch(base)
    }

    async fn send(
        &self,
        file: &RestoreEntry,
        output: &mpsc::Sender<Zeroizing<Vec<u8>>>,
    ) -> Result<()> {
        let manifest = self.catalog.content_manifest(&file.hash)?;
        ensure!(
            manifest.size == file.size,
            "file size disagrees with the content manifest"
        );
        let mut hasher = file.hash.hasher(self.key_material.1);
        let (mut seq, mut offset) = (0, 0_u64);
        while seq < manifest.chunks {
            let page = self.catalog.manifest_page(&manifest, seq)?;
            ensure!(!page.is_empty(), "incomplete content manifest");
            for chunk in page {
                let end = offset
                    .checked_add(chunk.size)
                    .context("manifest offset overflow")?;
                ensure!(
                    chunk.seq == seq
                        && seq < manifest.chunks
                        && chunk.offset == offset
                        && (1..=MAX_CHUNK_LEN).contains(&usize::try_from(chunk.size)?)
                        && end <= file.size,
                    "invalid content manifest at chunk {seq}"
                );
                let bytes = match self.fetch(chunk).await? {
                    Ok(bytes) => bytes,
                    Err(err) if self.catalog.chunk_has_accepted_loss(chunk.hash)? => {
                        return Err(crate::cli::exit::IncompleteRestore(format!(
                            "Cannot read chunk {seq} with accepted loss: {err:#}"
                        ))
                        .into());
                    }
                    Err(err) => {
                        return Err(err).with_context(|| format!("cannot read chunk {seq}"));
                    }
                };
                if let Some(hasher) = &mut hasher {
                    hasher.update(&bytes);
                }
                seq += 1;
                offset = end;
                if seq == manifest.chunks {
                    check_file(file, offset, hasher.as_ref())?;
                }
                output
                    .send(bytes)
                    .await
                    .map_err(|_| anyhow!("standard output writer stopped"))?;
            }
        }
        check_file(file, offset, hasher.as_ref())
    }

    async fn fetch(&self, chunk: ManifestChunk) -> Result<Result<Zeroizing<Vec<u8>>>> {
        let mut failed = None;
        let mut down = self.health.down();
        // Prefer reachable sources and counted copies before spending ordinary retries.
        for (was_down, priorities, patient) in [
            (false, &[true][..], false),
            (false, &[false][..], false),
            (true, &[true][..], false),
            (true, &[false][..], false),
            (true, &[true, false][..], true),
        ] {
            'source: for source in self.sources {
                if down.contains(&source.id) != was_down {
                    continue;
                }
                let source_id = if let Some(bindings) = self.bindings {
                    let Some(&(id, _)) = bindings.iter().find(|(_, old)| *old == source.id) else {
                        continue;
                    };
                    id
                } else {
                    source.id
                };
                let mut patient = patient;
                for &counted in priorities {
                    let mut after = (0, 0);
                    loop {
                        let locations = self.catalog.encoding_sources(chunk.hash, after)?;
                        if locations.is_empty() {
                            break;
                        }
                        for location in locations {
                            after = location.cursor;
                            if location.holders.contains(&source_id) != counted {
                                continue;
                            }
                            if patient && !self.health.take_patient_round(source.id) {
                                continue 'source;
                            }
                            let err = match self.open(source, chunk, &location, patient).await {
                                Ok(bytes) => return Ok(Ok(bytes)),
                                Err(err) => err,
                            };
                            patient = false;
                            let disconnected = super::packs::connection_failed(&err);
                            failed = Some(
                                err.context(format!("{}: pack {}", source.name, location.pack)),
                            );
                            if disconnected {
                                self.health.mark_down(source.id);
                                down.insert(source.id);
                                continue 'source;
                            }
                        }
                    }
                }
            }
        }
        Ok(Err(failed.unwrap_or_else(|| {
            if self.unread.is_empty() {
                anyhow!("no readable pack supplies the chunk")
            } else {
                anyhow!(
                    "no readable pack supplies the chunk ({})",
                    self.unread.join(", ")
                )
            }
        })))
    }

    async fn open(
        &self,
        source: &Source,
        chunk: ManifestChunk,
        location: &EncodingSource,
        patient: bool,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let size = usize::try_from(chunk.size)?;
        let end = location
            .offset
            .checked_add(location.digest.len)
            .context("encoding offset overflow")?;
        ensure!(
            end <= location.pack_len && location.digest.len <= framed_len(size) as u64,
            "invalid encoding extent"
        );
        let key = ObjectKey::Pack(location.pack, location.pack_len);
        let range = Some(location.offset..end);
        #[cfg(test)]
        if let Ok(result) = BEFORE_CHUNK_READ.try_with(|before| before(source.id)) {
            result?;
        }
        let reply = match (&source.store, patient) {
            (Store::S3(store), false) => {
                Box::pin(store.clone().for_restore().get(&key, range)).await
            }
            (store, _) => store.get(&key, range).await,
        };
        if match &reply {
            Ok(_) => true,
            Err(err) => super::packs::s3_kind(err).is_some_and(|kind| {
                !matches!(
                    kind,
                    Kind::Unreachable | Kind::Transport | Kind::Timeout | Kind::Local
                )
            }),
        } {
            self.health.answered(source.id);
        }
        self.keys.open_encoding(
            self.catalog,
            self.key_material,
            (location.key_id, location.seq),
            (chunk.hash, size),
            location.digest,
            &reply?,
        )
    }
}

fn create_attribute_scratch(base: &crate::engine::ownership::ReaderBase) -> Result<File> {
    #[cfg(test)]
    if FAIL_FIRST_ATTRIBUTE_SCRATCH_CREATE
        .try_with(|failed| !failed.replace(true))
        .unwrap_or(false)
    {
        return Err(io::Error::from_raw_os_error(libc::ENOSPC))
            .context("cannot create attribute scratch");
    }
    let (mut directory, scratch) = base.scratch().context("cannot create attribute scratch")?;
    directory.remove_on_drop = true;
    let file = scratch.file().context("cannot open attribute scratch")?;
    directory.close()?;
    Ok(file)
}

fn check_file(file: &RestoreEntry, size: u64, hasher: Option<&blake3::Hasher>) -> Result<()> {
    ensure!(
        size == file.size && file.hash.matches(hasher),
        "file length or content digest does not match"
    );
    Ok(())
}
