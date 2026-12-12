//! Restore one content in manifest order, with bounded range reads.

use super::{Context, NotFilled, Staged};
use crate::{
    db::sqlite::{EncodingSource, ManifestChunk},
    storage::read_range,
    utils::{
        chunk::{MAX_CHUNK_LEN, MIN_ENCODING_LEN, PackKey, framed_len},
        hash::{BlobDigest, ContentId},
    },
};
use anyhow::{Result, anyhow, ensure};
use std::{collections::VecDeque, io::Write, ops::Range, sync::Mutex};
use zeroize::Zeroizing;

const KEY_CACHE_LEN: usize = 16;

/// The most recently used key is at the front. Dropping a key, including
/// on eviction, zeroizes it.
#[derive(Default)]
pub(super) struct PackKeys(Mutex<VecDeque<(i64, PackKey)>>);

impl PackKeys {
    fn open(
        &self,
        context: &Context<'_>,
        encoding: &EncodingSource,
        chunk: ManifestChunk,
        bytes: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut keys = self
            .0
            .lock()
            .map_err(|_| anyhow!("pack key cache failed"))?;
        let id = encoding.key_id;
        let cached = keys.iter().position(|(key_id, _)| *key_id == id);
        let key = if let Some((_, key)) = cached.and_then(|at| keys.remove(at)) {
            key
        } else {
            let wrap = context.catalog.pack_key_wrap(id)?;
            let key = PackKey::unwrap(&wrap, context.private_key)?;
            if keys.len() == KEY_CACHE_LEN {
                keys.pop_back();
            }
            key
        };
        let opened = key.open(
            encoding.seq,
            &context.naming_key,
            chunk.hash,
            usize::try_from(chunk.size)?,
            bytes,
        );
        keys.push_front((id, key));
        Ok(opened?.plaintext)
    }
}

pub(super) async fn fetch(
    context: &Context<'_>,
    id: &ContentId,
    staged: &Staged,
    keys: &PackKeys,
) -> Result<(u64, bool), NotFilled> {
    let not_had = |err: anyhow::Error| NotFilled::NotHad(format!("{err:#}"));
    let manifest = context.catalog.content_manifest(id).map_err(not_had)?;
    let mut hasher = blake3::Hasher::new_keyed(&context.naming_key);
    let (mut seq, mut len, mut unrecorded) = (0, 0, false);
    loop {
        let page = context
            .catalog
            .manifest_page(&manifest, seq)
            .map_err(not_had)?;
        if page.is_empty() {
            break;
        }
        for chunk in page {
            let end = len + chunk.size;
            if chunk.seq != seq
                || chunk.offset != len
                || seq >= manifest.chunks
                || end > manifest.size
            {
                return Err(NotFilled::NotHad(
                    "the content manifest is out of order or exceeds its recorded size".into(),
                ));
            }
            let (plain, from_unrecorded) =
                fetch_chunk(context, keys, chunk).await.map_err(not_had)?;
            hasher.update(&plain);
            let file = staged.file();
            tokio::task::spawn_blocking(move || (&**file).write_all(&plain))
                .await
                .map_err(|err| NotFilled::NotWritten(format!("cannot write it: {err}")))?
                .map_err(|err| NotFilled::NotWritten(format!("cannot write it: {err}")))?;
            seq += 1;
            len = end;
            unrecorded |= from_unrecorded;
        }
    }
    if seq != manifest.chunks || len != manifest.size {
        return Err(NotFilled::NotHad(
            "the content manifest is incomplete".into(),
        ));
    }
    if ContentId::from_bytes(*hasher.finalize().as_bytes()) != *id {
        return Err(NotFilled::NotHad(
            "what is in the packs is not the content on record".into(),
        ));
    }
    Ok((len, unrecorded))
}

async fn fetch_chunk(
    context: &Context<'_>,
    keys: &PackKeys,
    chunk: ManifestChunk,
) -> Result<(Zeroizing<Vec<u8>>, bool)> {
    let mut reason = anyhow!("no encoding is available");
    for recorded in [true, false] {
        let mut after = (0, 0);
        loop {
            let page = context.catalog.encoding_sources(chunk.hash, after)?;
            if page.is_empty() {
                break;
            }
            for encoding in page {
                after = encoding.cursor;
                let range = match encoding_range(&encoding) {
                    Ok(range) => range,
                    Err(err) => {
                        reason = err;
                        continue;
                    }
                };
                for source in context.sources {
                    if encoding.holders.contains(&source.id) != recorded {
                        continue;
                    }
                    let result = async {
                        let bytes = read_range(
                            &source.store,
                            encoding.pack,
                            encoding.pack_len,
                            range.clone(),
                        )
                        .await?;
                        ensure!(
                            BlobDigest::of(&bytes) == encoding.digest,
                            "encoding hash does not match"
                        );
                        keys.open(context, &encoding, chunk, &bytes)
                    }
                    .await;
                    match result {
                        Ok(plain) => return Ok((plain, !recorded)),
                        Err(err) => {
                            reason =
                                err.context(format!("{}: pack {}", source.name, encoding.pack));
                        }
                    }
                }
            }
        }
    }
    Err(reason.context(format!("no destination gave chunk {}", chunk.seq)))
}

fn encoding_range(encoding: &EncodingSource) -> Result<Range<u64>> {
    let len = encoding.digest.len;
    ensure!(
        (MIN_ENCODING_LEN as u64..=framed_len(MAX_CHUNK_LEN) as u64).contains(&len),
        "invalid encoding length {len} in pack {}",
        encoding.pack
    );
    let end = encoding
        .offset
        .checked_add(len)
        .filter(|&end| end <= encoding.pack_len)
        .ok_or_else(|| anyhow!("encoding range is outside pack {}", encoding.pack))?;
    Ok(encoding.offset..end)
}
