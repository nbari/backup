//! Stream one file in manifest order through restore's encoding checks.

use super::{
    ReadBackup, RestoreEntry, Selection, Source, keys_of, packs::PackKeys, restore_sources,
};
use crate::{
    db::sqlite::{EncodingSource, ManifestChunk, SqliteCatalog},
    storage::{BlobStore, ObjectKey},
    utils::{
        chunk::{MAX_CHUNK_LEN, framed_len},
        crypto::Identity,
        format::escaped_path,
        hash::ContentId,
    },
};
use anyhow::{Context as _, Result, anyhow, ensure};
use bip39::Mnemonic;
use std::io::Write;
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
    let reader = ChunkReader {
        catalog: &selection.catalog,
        key_material: (private_key, &identity.naming_key),
        sources: &sources,
        unread: &unread,
        keys: PackKeys::new(own),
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

struct ChunkReader<'a> {
    catalog: &'a SqliteCatalog,
    key_material: (&'a StaticSecret, &'a [u8; 32]),
    sources: &'a [Source],
    unread: &'a [String],
    keys: PackKeys,
}

impl ChunkReader<'_> {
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
        let mut hasher = blake3::Hasher::new_keyed(self.key_material.1);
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
                let bytes = self
                    .fetch(chunk)
                    .await
                    .with_context(|| format!("cannot read chunk {seq}"))?;
                hasher.update(&bytes);
                seq += 1;
                offset = end;
                if seq == manifest.chunks {
                    check_file(file, offset, &hasher)?;
                }
                output
                    .send(bytes)
                    .await
                    .map_err(|_| anyhow!("standard output writer stopped"))?;
            }
        }
        check_file(file, offset, &hasher)
    }

    async fn fetch(&self, chunk: ManifestChunk) -> Result<Zeroizing<Vec<u8>>> {
        let mut failed = None;
        // Prefer counted copies; an off-record copy can still give verified bytes.
        for counted in [true, false] {
            for source in self.sources {
                let mut after = (0, 0);
                loop {
                    let locations = self.catalog.encoding_sources(chunk.hash, after)?;
                    if locations.is_empty() {
                        break;
                    }
                    for location in locations {
                        after = location.cursor;
                        if location.holders.contains(&source.id) == counted {
                            match self.open(source, chunk, &location).await {
                                Ok(bytes) => return Ok(bytes),
                                Err(err) => {
                                    failed = Some(err.context(format!(
                                        "{}: pack {}",
                                        source.name, location.pack
                                    )));
                                }
                            }
                        }
                    }
                }
            }
        }
        Err(failed.unwrap_or_else(|| {
            if self.unread.is_empty() {
                anyhow!("no readable pack supplies the chunk")
            } else {
                anyhow!(
                    "no readable pack supplies the chunk ({})",
                    self.unread.join(", ")
                )
            }
        }))
    }

    async fn open(
        &self,
        source: &Source,
        chunk: ManifestChunk,
        location: &EncodingSource,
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
        let bytes = source.store.get(&key, Some(location.offset..end)).await?;
        self.keys.open_encoding(
            self.catalog,
            self.key_material,
            (location.key_id, location.seq),
            (chunk.hash, size),
            location.digest,
            &bytes,
        )
    }
}

fn check_file(file: &RestoreEntry, size: u64, hasher: &blake3::Hasher) -> Result<()> {
    ensure!(
        size == file.size && ContentId::from_bytes(*hasher.finalize().as_bytes()) == file.hash,
        "file length or content digest does not match"
    );
    Ok(())
}
