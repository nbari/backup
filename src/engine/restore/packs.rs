//! Restore one content in manifest order, with bounded range reads.

use super::{Context, NotFilled, Staged};
use crate::{
    db::sqlite::{EncodingSource, ManifestChunk, SqliteCatalog},
    storage::read_range,
    utils::{
        chunk::{MAX_CHUNK_LEN, MIN_ENCODING_LEN, PackKey, framed_len},
        hash::{BlobDigest, ContentId},
    },
};
use anyhow::{Result, anyhow, ensure};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    io::Write,
    ops::Range,
    sync::{Arc, Mutex, MutexGuard, OnceLock},
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const KEY_CACHE_LEN: usize = 16;

type SharedKey = Arc<Box<PackKey>>;
type UnwrapResult = std::result::Result<SharedKey, Arc<str>>;

/// The most recently used key is at the front. A key stays at the same address
/// until its last reference drops and zeroizes it.
#[derive(Default)]
struct KeyCache {
    ready: VecDeque<(i64, SharedKey)>,
    failed: HashMap<i64, Arc<str>>,
    loading: HashMap<i64, Arc<OnceLock<UnwrapResult>>>,
}

#[derive(Clone)]
pub(super) struct PackKeys {
    recipient: PublicKey,
    cache: Arc<Mutex<KeyCache>>,
}

impl PackKeys {
    pub(super) fn new(recipient: PublicKey) -> Self {
        Self {
            recipient,
            cache: Arc::default(),
        }
    }

    fn cache(&self) -> Result<MutexGuard<'_, KeyCache>> {
        self.cache
            .lock()
            .map_err(|_| anyhow!("pack key cache failed"))
    }

    fn key(
        &self,
        catalog: &SqliteCatalog,
        private_key: &StaticSecret,
        id: i64,
    ) -> Result<SharedKey> {
        let loading = {
            let mut cache = self.cache()?;
            let cached = cache.ready.iter().position(|(key_id, _)| *key_id == id);
            if let Some(entry) = cached.and_then(|at| cache.ready.remove(at)) {
                let key = entry.1.clone();
                cache.ready.push_front(entry);
                return Ok(key);
            }
            if let Some(reason) = cache.failed.get(&id) {
                return Err(anyhow!("{reason}"));
            }
            // Workers that miss on the same key share one unwrap.
            cache.loading.entry(id).or_default().clone()
        };
        loading
            .get_or_init(|| self.load(catalog, private_key, id))
            .clone()
            .map_err(|reason| anyhow!("{reason}"))
    }

    fn load(&self, catalog: &SqliteCatalog, private_key: &StaticSecret, id: i64) -> UnwrapResult {
        let key = catalog
            .pack_key_wrap(id, &self.recipient)
            .map_err(|err| Arc::<str>::from(format!("{err:#}")))
            .map(|wrap| {
                PackKey::unwrap(&wrap, private_key)
                    .map(|key| Arc::new(Box::new(key)))
                    .map_err(|err| Arc::<str>::from(format!("cannot unwrap pack key: {err:#}")))
            });
        let mut cache = self
            .cache()
            .map_err(|err| Arc::<str>::from(err.to_string()))?;
        cache.loading.remove(&id);
        // A catalog read error can be retried by the next source.
        let key = key?;
        match &key {
            Ok(key) => {
                if cache.ready.len() == KEY_CACHE_LEN {
                    cache.ready.pop_back();
                }
                cache.ready.push_front((id, key.clone()));
            }
            Err(reason) => {
                cache.failed.insert(id, reason.clone());
            }
        }
        key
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
    let mut reason = None;
    let mut failures = BTreeMap::new();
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
                        reason.get_or_insert(err);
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
                        open_chunk(context, keys, &encoding, chunk, bytes).await
                    }
                    .await;
                    match result {
                        Ok(plain) => return Ok((plain, !recorded)),
                        Err(err) => {
                            // Recorded holders are tried first. Keep their error
                            // if the unrecorded locations cannot supply the chunk.
                            failures.entry(source.id).or_insert_with(|| {
                                format!("{}: pack {}: {err:#}", source.name, encoding.pack)
                            });
                        }
                    }
                }
            }
        }
    }
    let reason = if failures.is_empty() {
        reason.unwrap_or_else(|| anyhow!("no encoding is available"))
    } else {
        let mut failures = failures.into_values().collect::<Vec<_>>();
        failures.extend(reason.map(|err| format!("{err:#}")));
        anyhow!(failures.join("; "))
    };
    Err(reason.context(format!("no destination gave chunk {}", chunk.seq)))
}

async fn open_chunk(
    context: &Context<'_>,
    keys: &PackKeys,
    encoding: &EncodingSource,
    chunk: ManifestChunk,
    bytes: Vec<u8>,
) -> Result<Zeroizing<Vec<u8>>> {
    let keys = keys.clone();
    let catalog = context.catalog.clone();
    let private_key = context.private_key.clone();
    let naming_key = context.naming_key.clone();
    let (id, seq, digest) = (encoding.key_id, encoding.seq, encoding.digest);
    tokio::task::spawn_blocking(move || {
        ensure!(
            BlobDigest::of(&bytes) == digest,
            "encoding hash does not match"
        );
        let key = keys.key(&catalog, &private_key, id)?;
        let opened = key.open(
            seq,
            &naming_key,
            chunk.hash,
            usize::try_from(chunk.size)?,
            &bytes,
        )?;
        Ok(opened.plaintext)
    })
    .await?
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
