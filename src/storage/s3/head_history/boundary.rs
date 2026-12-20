//! A server can echo both cursors but skip versions. Check each key
//! split across pages once its run ends, without relying on either cursor.

use super::{Entry, ListObjectVersions, Listing, MAX_KEYS, Result, S3Store, ensure};

#[derive(Default)]
pub(super) struct Boundary(Vec<Entry>);

impl Boundary {
    pub(super) async fn check(
        &mut self,
        store: &S3Store,
        entries: &[Entry],
        next: Option<&str>,
    ) -> Result<()> {
        // One more row than the check page can hold proves a mismatch.
        let limit = usize::from(MAX_KEYS) + 1;
        if let Some(last) = self.0.last() {
            let key = last.item().key.as_str();
            if next != Some(key) {
                let listing = Listing {
                    bucket: &store.inner.bucket,
                    prefix: key,
                    max_keys: MAX_KEYS,
                    purpose: super::Purpose::Reclaim,
                };
                let mut request = ListObjectVersions::new(key);
                let rows = listing.fetch(store, &mut request).await?;
                ensure!(
                    request.key_marker.as_deref() != Some(key),
                    "truncated head history boundary"
                );
                let resumed = entries.iter().take_while(|row| row.item().key == key);
                let seen = self.0.iter().chain(resumed).take(limit);
                ensure!(
                    rows.iter().take_while(|row| row.item().key == key).eq(seen),
                    "head history boundary mismatch"
                );
                self.0.clear();
            }
        }
        if let Some(key) = next {
            self.0.extend(
                entries
                    .iter()
                    .filter(|row| row.item().key == key)
                    .take(limit - self.0.len())
                    .cloned(),
            );
        }
        Ok(())
    }
}
