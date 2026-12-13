//! Read a pack's needed bytes and authenticate each encoding before use.

use super::{
    Context, Source,
    plan::{Encoding, Pack, Plan},
};
use crate::{
    db::sqlite::SqliteCatalog,
    storage::{
        BlobStore, ObjectKey, OtherLength,
        spool::{Scratch, Spooled},
    },
    utils::{chunk::PackKey, hash::BlobDigest},
};
use anyhow::{Result, ensure};
use std::{collections::VecDeque, ops::Range, sync::Mutex};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Two requested ranges this close go in one request.
const RANGE_GAP: u64 = 256 * 1024;
const KEY_CACHE_LEN: usize = 16;

type CachedKey = (i64, Result<Box<PackKey>, String>);

pub(super) struct PackKeys {
    recipient: PublicKey,
    recent: Mutex<VecDeque<CachedKey>>,
}

impl PackKeys {
    pub fn new(recipient: PublicKey) -> Self {
        Self {
            recipient,
            recent: Mutex::default(),
        }
    }

    fn with_key<T>(
        &self,
        catalog: &SqliteCatalog,
        private_key: &StaticSecret,
        id: i64,
        open: impl FnOnce(&PackKey) -> Result<T>,
    ) -> Result<T> {
        let mut recent = self
            .recent
            .lock()
            .map_err(|_| anyhow::anyhow!("pack key cache failed"))?;
        let entry = recent
            .iter()
            .position(|(key, _)| *key == id)
            .and_then(|at| recent.remove(at));
        let entry = if let Some(entry) = entry {
            entry
        } else {
            let wrap = catalog.pack_key_wrap(id, &self.recipient)?;
            let key = PackKey::unwrap(&wrap, private_key)
                .map(Box::new)
                .map_err(|err| format!("cannot unwrap pack key: {err:#}"));
            (id, key)
        };
        let result = match &entry.1 {
            Ok(key) => open(key),
            Err(err) => Err(anyhow::anyhow!("{err}")),
        };
        recent.push_front(entry);
        recent.truncate(KEY_CACHE_LEN);
        result
    }
}

/// Choose the next merged range without retaining the ranges of the pack.
fn next_range(plan: &Plan, pack: &Pack, start: u64) -> Result<Option<Range<u64>>> {
    let mut after = (i64::try_from(start)? - 1, 0);
    let mut merged: Option<Range<u64>> = None;
    loop {
        let encodings = plan.encodings(pack.id, after, pack.len)?;
        let mut more = false;
        for encoding in encodings {
            let encoding = encoding?;
            after = (encoding.offset, encoding.id);
            more = true;
            let start = u64::try_from(encoding.offset)?;
            let range = start..start + encoding.digest.len;
            match merged.as_mut() {
                None => merged = Some(range),
                Some(previous) if range.start <= previous.end.saturating_add(RANGE_GAP) => {
                    previous.end = previous.end.max(range.end);
                }
                Some(_) => return Ok(merged),
            }
        }
        if !more {
            return Ok(merged);
        }
    }
}

async fn fetch(
    source: &Source,
    pack: &Pack,
    range: Range<u64>,
    whole: bool,
    scratch: &Scratch,
) -> Result<Spooled> {
    let key = ObjectKey::Pack(pack.hash, pack.len);
    let pending = scratch.spool();
    let spool = if whole {
        source
            .store
            .get_whole_into(&key, pack.len, pending)
            .await
            .map_err(|err| {
                if err.is::<OtherLength>() {
                    err.context("cannot read bytes of the expected pack")
                } else {
                    err
                }
            })?
    } else {
        source.store.get_range_into(&key, range, pending).await?
    };
    Ok(spool.finish())
}

/// Try recorded holders before the remaining destinations. Each source sees
/// only ranges still needed after the previous source. Valid encodings from a
/// damaged pack can still be used because each is authenticated independently.
pub(super) async fn read_pack(
    context: &Context<'_>,
    plan: &Plan,
    scratch: &Scratch,
    pack: &Pack,
    mut consume: impl FnMut(i64, &[u8], bool) -> Result<()>,
) -> Result<()> {
    plan.remove_invalid(pack)?;
    for recorded in [true, false] {
        let priority = u8::from(!recorded);
        for source in context.sources {
            if plan.holder(pack.id, source.id)? != recorded {
                continue;
            }
            let needed = plan.bytes_needed(pack.id)?;
            if needed == 0 {
                return Ok(());
            }
            let whole = needed > pack.len / 2;
            let mut end = 0;
            while end < pack.len {
                let range = if whole {
                    0..pack.len
                } else if let Some(range) = next_range(plan, pack, end)? {
                    range
                } else {
                    break;
                };
                end = range.end;
                match fetch(source, pack, range.clone(), whole, scratch).await {
                    Ok(blob) => {
                        let damaged = whole && blob.digest().hash != *pack.hash.as_bytes();
                        decode(
                            context,
                            plan,
                            pack,
                            source,
                            range,
                            &blob,
                            priority,
                            damaged,
                            &mut consume,
                        )?;
                    }
                    Err(err) => {
                        plan.range_error(
                            pack.id,
                            range,
                            priority,
                            &format!("{}: pack {}: {err:#}", source.name, pack.hash),
                        )?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn decode(
    context: &Context<'_>,
    plan: &Plan,
    pack: &Pack,
    source: &Source,
    range: Range<u64>,
    blob: &Spooled,
    priority: u8,
    damaged: bool,
    consume: &mut impl FnMut(i64, &[u8], bool) -> Result<()>,
) -> Result<()> {
    let mut after = (i64::try_from(range.start)? - 1, 0);
    loop {
        let mut more = false;
        for encoding in plan.encodings(pack.id, after, range.end)? {
            let encoding = encoding?;
            after = (encoding.offset, encoding.id);
            more = true;
            if plan.done(encoding.chunk)? {
                continue;
            }
            match open(context, blob, range.start, &encoding) {
                Ok(bytes) => {
                    consume(encoding.chunk, &bytes, priority != 0)?;
                    plan.complete(encoding.chunk)?;
                }
                Err(err) => {
                    let err = if damaged {
                        err.context("pack digest does not match")
                    } else {
                        err
                    };
                    plan.chunk_error(
                        encoding.chunk,
                        priority,
                        &format!("{}: pack {}: {err:#}", source.name, pack.hash),
                    )?;
                }
            }
        }
        if !more {
            return Ok(());
        }
    }
}

fn open(
    context: &Context<'_>,
    blob: &Spooled,
    start: u64,
    encoding: &Encoding,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = vec![0; usize::try_from(encoding.digest.len)?];
    let offset = u64::try_from(encoding.offset)? - start;
    let mut filled = 0;
    while let Some(rest) = bytes.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        let got = blob.read_at(rest, offset + filled as u64)?;
        ensure!(got != 0, "encoding is missing from the fetched range");
        filled += got;
    }
    ensure!(
        BlobDigest::of(&bytes) == encoding.digest,
        "encoding hash does not match"
    );
    context.keys.with_key(
        &context.catalog,
        &context.private_key,
        encoding.key,
        |key| {
            let opened = key.open(
                encoding.seq,
                &context.naming_key,
                encoding.hash,
                encoding.size,
                &bytes,
            )?;
            Ok(opened.plaintext)
        },
    )
}
