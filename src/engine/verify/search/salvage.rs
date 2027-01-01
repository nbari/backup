use super::{Search, SearchedSite};
use crate::{
    db::sqlite::{Destination, SearchEntry},
    engine::{
        format1,
        lock::CatalogLock,
        pack::PackBuilder,
        restore::Sealed,
        write::{Place, Recorder, try_save_recovered},
    },
    storage::{Store, spool::Spooled},
};
use anyhow::{Context, Result};
use std::sync::Arc;
use zeroize::Zeroizing;

#[derive(Default)]
pub(super) struct Outputs {
    pub sites: std::collections::VecDeque<Destination>,
    pub ready: Option<Store>,
    pub failure: Option<String>,
    pub saved: u64,
}

impl Outputs {
    /// Write to this destination only after all others have refused.
    pub(super) fn put_last(&mut self, id: i64) {
        let Some(at) = self.sites.iter().position(|site| site.id == id) else {
            return;
        };
        if at == 0 {
            self.ready = None;
        }
        if let Some(site) = self.sites.remove(at) {
            self.sites.push_back(site);
        }
    }
}

impl Search<'_> {
    pub(super) fn inspect_bytes(
        &self,
        blob: &Spooled,
        base: u64,
        entries: &[SearchEntry],
        site: &mut SearchedSite,
    ) -> Result<()> {
        let mut buffer = Vec::new();
        for entry in entries {
            let offset = entry
                .offset
                .checked_sub(base)
                .context("Encoding precedes the read")?;
            if offset + entry.digest.len > blob.digest().len {
                continue;
            }
            let bytes =
                crate::engine::pack::read_encoding(blob, offset, entry.digest.len, &mut buffer)?;
            if blake3::hash(bytes).as_bytes() != &entry.digest.hash {
                continue;
            }
            // A matching stored digest with unusable key evidence is not
            // evidence that the content has disappeared.
            match self.open(entry, bytes) {
                Ok(_) => self.work.with(|db| db.stage_chunk(entry, bytes))?,
                Err(err) => {
                    site.reason.get_or_insert_with(|| {
                        format!("Cannot open chunk {}: {err:#}. The words of another active recipient may open it.", entry.chunk)
                    });
                    self.work.with(|db| db.uncertain_chunk(entry.chunk))?;
                }
            }
        }
        Ok(())
    }

    fn open(&self, e: &SearchEntry, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.keys.open_encoding(
            self.catalog,
            self.reader,
            Sealed {
                key_id: e.key,
                seq: u64::try_from(e.seq)?,
                codec: e.codec,
            },
            (e.hash, usize::try_from(e.size)?),
            e.digest,
            bytes,
        )
    }

    /// Reopen the staged ciphertext as it is sealed. No plaintext is kept
    /// in the work database. One recorded copy lets normal repair fan out.
    pub(super) async fn save(&self, outputs: &mut Outputs) -> Result<()> {
        if self.work.with(crate::db::sqlite::PackWork::staged_bytes)? == 0 {
            return Ok(());
        }
        let lock = &self.lock;
        let mut failures = Vec::new();
        while let Some(site) = outputs.sites.front() {
            if outputs.ready.is_none() {
                match self.output(lock, site).await {
                    Ok(store) => outputs.ready = Some(store),
                    Err(err) => {
                        failures.push(format!("{}: {err:#}", site.display_label()));
                        outputs.sites.pop_front();
                        continue;
                    }
                }
            }
            let place = Place {
                dest_id: site.id,
                name: &site.display_label(),
                store: outputs.ready.as_ref().context("Missing recovery store")?,
            };
            let recorder = Recorder::new(self.catalog.clone(), lock.clone());
            let sessions = self
                .catalog
                .format1_writer(lock)?
                .session_sealer(lock, jiff::Timestamp::now().as_second())?;
            loop {
                let mut next = self.work.with(|db| db.next_saved(0))?;
                if next.is_none() {
                    return Ok(());
                }
                let mut pack = PackBuilder::new(&self.scratch, sessions.pack_key()?)?;
                let mut through = 0;
                let mut count = 0;
                while let Some((entry, bytes)) = next.take() {
                    through = entry.chunk;
                    count += 1;
                    if pack.push(&self.open(&entry, &bytes)?, entry.hash)? {
                        break;
                    }
                    next = self.work.with(|db| db.next_saved(through))?;
                }
                if let Err(why) =
                    try_save_recovered(&recorder, std::slice::from_ref(&place), &self.scratch, pack)
                        .await?
                {
                    failures.push(why);
                    break;
                }
                outputs.saved += count;
                self.work.with(|db| db.release_bytes(through))?;
            }
            outputs.ready = None;
            outputs.sites.pop_front();
        }
        outputs.failure = Some(if failures.is_empty() {
            "No destination for recovered chunks".to_owned()
        } else {
            failures.join("; ")
        });
        self.work.with(|db| db.release_bytes(i64::MAX))
    }

    async fn output(&self, lock: &Arc<CatalogLock>, site: &Destination) -> Result<Store> {
        let admitted = Box::pin(format1::admit(self.catalog, lock.clone(), site)).await?;
        let store = admitted.store.with_write_settings(site.retention).await?;
        if let Store::S3(bucket) = &store {
            bucket.prove_recovery_put().await?;
        }
        Ok(store)
    }
}
