//! Assemble a salted pack from authenticated encodings without opening them.

use super::{CHECK_BUFFER, PACK_MAX, SALT_LEN, merge_range, start_pack};
use crate::{
    db::sqlite::{PackEntry, PackProposal, Supply},
    engine::write::Recorder,
    storage::{
        BlobCopy, BlobStore, ObjectKey, OtherLength, PackHash, SinkFailed, check_pack,
        s3::error::{Kind, S3Error},
        spool::{Scratch, Spool, Spooled},
    },
};
use anyhow::{Context, Result, ensure};
use std::{io::Write, ops::Range};

pub(crate) type Repacked = (Spooled, PackProposal);

pub(crate) fn covers_pack(entries: &[PackEntry], len: u64) -> bool {
    let mut end = SALT_LEN as u64;
    entries.iter().all(|entry| {
        if entry.offset != end {
            return false;
        }
        end += entry.digest.len;
        true
    }) && end == len
}

struct Repack {
    spool: Spool,
    entries: Vec<PackEntry>,
    len: u64,
    buffer: Vec<u8>,
}

impl Repack {
    fn new(scratch: &Scratch) -> Result<Self> {
        Ok(Self {
            spool: start_pack(scratch.pack_spool(PACK_MAX)?)?,
            entries: Vec::new(),
            len: SALT_LEN as u64,
            buffer: vec![0; CHECK_BUFFER],
        })
    }

    fn append(&mut self, entry: PackEntry, bytes: &Spooled, base: u64) -> Result<bool> {
        let offset = entry
            .offset
            .checked_sub(base)
            .context("Encoding precedes the range")?;
        if let Some(bytes) = bytes.in_memory() {
            let end = usize::try_from(offset + entry.digest.len)?;
            let encoding = bytes
                .get(usize::try_from(offset)?..end)
                .context("Short encoding")?;
            if blake3::hash(encoding).as_bytes() != &entry.digest.hash {
                return Ok(false);
            }
            self.spool.write_all(encoding)?;
        } else if !self.append_spooled(entry, bytes, offset)? {
            return Ok(false);
        }
        self.entries.push(PackEntry {
            offset: self.len,
            ..entry
        });
        self.len += entry.digest.len;
        Ok(true)
    }

    fn append_spooled(&mut self, entry: PackEntry, bytes: &Spooled, offset: u64) -> Result<bool> {
        let mut position = 0;
        let mut hash = blake3::Hasher::new();
        while position < entry.digest.len {
            let len = usize::try_from(entry.digest.len - position)?.min(self.buffer.len());
            let out = self
                .buffer
                .get_mut(..len)
                .context("Missing encoding buffer")?;
            let n = bytes.read_at(out, offset + position)?;
            ensure!(n != 0, "Short encoding at offset {}", entry.offset);
            hash.update(out.get(..n).context("Invalid encoding read length")?);
            position += n as u64;
        }
        if hash.finalize().as_bytes() != &entry.digest.hash {
            return Ok(false);
        }
        let mut position = 0;
        while position < entry.digest.len {
            let len = usize::try_from(entry.digest.len - position)?.min(self.buffer.len());
            let out = self
                .buffer
                .get_mut(..len)
                .context("Missing encoding buffer")?;
            let n = bytes.read_at(out, offset + position)?;
            ensure!(n != 0, "Short encoding at offset {}", entry.offset);
            self.spool
                .write_all(out.get(..n).context("Invalid encoding read length")?)?;
            position += n as u64;
        }
        Ok(true)
    }

    fn finish(self) -> Option<Repacked> {
        if self.entries.is_empty() {
            return None;
        }
        let spool = self.spool.finish();
        let digest = spool.digest();
        Some((
            spool,
            PackProposal {
                hash: PackHash::from_bytes(digest.hash),
                len: digest.len,
                entries: self.entries,
                wraps: Vec::new(),
            },
        ))
    }
}

/// Give verified bytes a different name after a create-only conflict.
pub(crate) async fn resalt(
    scratch: Scratch,
    spool: Spooled,
    entries: Vec<PackEntry>,
) -> Result<Repacked> {
    tokio::task::spawn_blocking(move || {
        let mut pack = Repack::new(&scratch)?;
        for entry in entries {
            ensure!(
                pack.append(entry, &spool, 0)?,
                "Invalid encoding in a verified pack"
            );
        }
        pack.finish().context("No encodings to repack")
    })
    .await?
}

pub(crate) async fn salvage(
    recorder: &Recorder,
    scratch: &Scratch,
    store: &impl BlobStore,
    pack: i64,
    key: &ObjectKey,
) -> Result<BlobCopy<Option<Repacked>>> {
    let entries = recorder
        .call(move |catalog| catalog.pack_entries(pack, 0, Supply::All))
        .await?;
    fetch(store, key, &entries, scratch, true).await
}

/// Fetch only the selected ranges. When salvaging confirmed damage, read
/// each surviving extent separately so a bad neighbor cannot hide it.
pub(crate) async fn fetch(
    store: &impl BlobStore,
    key: &ObjectKey,
    entries: &[PackEntry],
    scratch: &Scratch,
    salvage: bool,
) -> Result<BlobCopy<Option<Repacked>>> {
    let mut entries = entries.iter().copied().peekable();
    let mut pack = None;
    while let Some(first) = entries.next() {
        let mut range = extent(first);
        let mut group = vec![first];
        if !salvage {
            while entries
                .peek()
                .is_some_and(|next| merge_range(&mut range, &extent(*next)))
            {
                group.extend(entries.next());
            }
        }
        let read = store
            .get_range_into(key, range.clone(), scratch.spool())
            .await;
        let spool = match read {
            Ok(spool) => spool.finish(),
            Err(err) if err.is::<SinkFailed>() => return Err(err),
            Err(err) if salvage => match salvage_range_error(store, key, range.end, err).await {
                ShortRead::Outside => continue,
                ShortRead::Gone => break,
                ShortRead::Unread(err) => return Ok(BlobCopy::Unread(err)),
            },
            Err(err) => return classify(store, key, err).await,
        };
        let scratch = scratch.clone();
        let (next, valid) = tokio::task::spawn_blocking(move || {
            append_range(pack, &scratch, &spool, range, group, salvage)
        })
        .await??;
        if !valid {
            return Ok(BlobCopy::Damaged);
        }
        pack = Some(next);
    }
    Ok(BlobCopy::Blob(pack.and_then(Repack::finish)))
}

fn extent(entry: PackEntry) -> Range<u64> {
    entry.offset..entry.offset + entry.digest.len
}

fn append_range(
    pack: Option<Repack>,
    scratch: &Scratch,
    spool: &Spooled,
    range: Range<u64>,
    group: Vec<PackEntry>,
    salvage: bool,
) -> Result<(Repack, bool)> {
    ensure!(
        spool.digest().len == range.end - range.start,
        "Incomplete encoding range"
    );
    let mut pack = match pack {
        Some(pack) => pack,
        None => Repack::new(scratch)?,
    };
    for entry in group {
        if !pack.append(entry, spool, range.start)? && !salvage {
            return Ok((pack, false));
        }
    }
    Ok((pack, true))
}

enum ShortRead {
    Outside,
    Gone,
    Unread(anyhow::Error),
}

async fn salvage_range_error(
    store: &impl BlobStore,
    key: &ObjectKey,
    end: u64,
    err: anyhow::Error,
) -> ShortRead {
    if err.is::<OtherLength>() {
        return ShortRead::Outside;
    }
    // A short S3 object can reject the range or reply with a shorter one.
    // The whole-object check has already established that the pack changed.
    let short_range = err
        .downcast_ref::<S3Error>()
        .is_some_and(|err| matches!(err.kind, Kind::Status(416, _) | Kind::Protocol(_)));
    match store.head(key).await {
        Ok(None) => ShortRead::Gone,
        Ok(Some(meta)) if short_range && meta.size < end => ShortRead::Outside,
        _ => ShortRead::Unread(err),
    }
}

async fn classify(
    store: &impl BlobStore,
    key: &ObjectKey,
    err: anyhow::Error,
) -> Result<BlobCopy<Option<Repacked>>> {
    let ObjectKey::Pack(hash, len) = *key else {
        return Ok(BlobCopy::Unread(err));
    };
    match store.head(key).await {
        Ok(None) => Ok(BlobCopy::Gone),
        Ok(Some(meta)) if meta.size != len => Ok(match check_pack(store, hash, len).await? {
            BlobCopy::Gone => BlobCopy::Gone,
            BlobCopy::Damaged => BlobCopy::Damaged,
            BlobCopy::Blob(()) | BlobCopy::Unread(_) => BlobCopy::Unread(err),
        }),
        _ => Ok(BlobCopy::Unread(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{pack::PackBuilder, testing::TempRoot},
        storage::{
            Namespace,
            s3::{S3Store, mock, target::S3Target},
            store_pack,
        },
    };
    use rand::RngExt;
    use std::sync::{Arc, Mutex, PoisonError};
    use x25519_dalek::{PublicKey, StaticSecret};

    #[tokio::test]
    async fn s3_backfill_merges_only_nearby_requested_extents_and_spills() -> Result<()> {
        let root = TempRoot::new()?;
        let scratch = Scratch::with_pack_budget(root.path(), 0).keeping_in_memory(0);
        let (mock, config) = mock::shared();
        let prefix = format!("repack-{:016x}", rand::random::<u64>());
        let recipient = PublicKey::from(&StaticSecret::from([42; 32]));
        let store = S3Store::open(
            &S3Target::parse(&format!("s3://mock/bucket/{prefix}"))?,
            &Namespace::of(&recipient),
            config,
        )?;
        let mut builder = PackBuilder::new(&scratch)?;
        let filler: Vec<u8> = rand::rng().random_iter().take(300 * 1024).collect();
        for bytes in [
            b"first".as_slice(),
            b"small gap",
            b"third",
            &filler,
            b"last",
        ] {
            builder.push(bytes, &[13; 32])?;
        }
        let (pack, original) = builder.finish(&recipient)?;
        let [first, _, third, _, last] = original.entries.as_slice() else {
            anyhow::bail!("expected five encodings");
        };
        store_pack(&store, &pack).await?;
        let key = ObjectKey::Pack(original.hash, original.len);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let watched = Arc::downgrade(&requests);
        mock.add_hook(move |req, _| {
            if req.method == "GET" && req.key.starts_with(&prefix) {
                watched
                    .upgrade()?
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(req.headers.get("range").cloned());
            }
            None
        });
        let BlobCopy::Blob(Some((spool, proposal))) =
            fetch(&store, &key, &[*first, *third, *last], &scratch, false).await?
        else {
            anyhow::bail!("expected a repack");
        };
        assert!(spool.in_memory().is_none());
        assert_ne!(proposal.hash, original.hash);
        assert_eq!(proposal.wraps.len(), 0);
        assert_eq!(
            proposal
                .entries
                .iter()
                .map(|entry| entry.digest)
                .collect::<Vec<_>>(),
            [first.digest, third.digest, last.digest]
        );
        assert_eq!(
            *requests.lock().unwrap_or_else(PoisonError::into_inner),
            [
                Some(format!("bytes={}-{}", first.offset, extent(*third).end - 1)),
                Some(format!("bytes={}-{}", last.offset, extent(*last).end - 1)),
            ]
        );
        Ok(())
    }
}
