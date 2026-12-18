//! Resume archival deletes from the synced catalog journal.

use crate::{
    db::sqlite::{Destination, SqliteCatalog},
    engine::destination,
    storage::{BlobStore, Store},
    utils::tag::CatalogKey,
};
use anyhow::{Result, ensure};

/// Dispatch one page at a time. A failure preserves every intent whose
/// absence the store has not proved.
pub(crate) async fn resume(
    catalog: &SqliteCatalog,
    dest: &Destination,
    store: &Store,
    key: &CatalogKey,
) -> Result<()> {
    let ident = dest
        .ident
        .ok_or_else(|| anyhow::anyhow!("destination has no marker"))?;
    let held = store.pinned().await?;
    let mut after = 0;
    loop {
        let page = catalog.delete_intents_page(ident, "pending", true, after, 1000)?;
        if page.is_empty() {
            return Ok(());
        }
        let pinned = fence(catalog, dest, &held, key).await?;
        let keys: Vec<_> = page.iter().map(|intent| intent.key.clone()).collect();
        let outcomes = match pinned.delete_batch_confirmed(&keys).await {
            Ok(outcomes) => outcomes,
            Err(error) => {
                let reason = format!("{error:#}");
                for intent in &page {
                    catalog.note_delete_failure(intent.id, &reason)?;
                }
                return Err(error);
            }
        };
        ensure!(
            outcomes.len() == page.len(),
            "store returned the wrong number of delete results"
        );
        fence(catalog, dest, &pinned, key).await?;
        let mut denied = false;
        for (intent, confirmed) in page.into_iter().zip(outcomes) {
            if confirmed {
                catalog.settle_delete_intent(dest.id, ident, intent.id)?;
            } else {
                catalog
                    .note_delete_failure(intent.id, "the delete was denied or unacknowledged")?;
                denied = true;
            }
            after = intent.id;
        }
        ensure!(
            !denied,
            "{}: one or more deletes remain pending",
            dest.label()
        );
    }
}

async fn fence(
    catalog: &SqliteCatalog,
    dest: &Destination,
    store: &Store,
    key: &CatalogKey,
) -> Result<Store> {
    let (pinned, tip) = destination::pin_and_fence(catalog, dest, store, key).await?;
    let found = tip.map(|tip| tip.digest);
    let expected = dest.heads.floor.map(|(_, digest)| digest);
    ensure!(
        found == expected,
        "{}: the tip moved during deletion",
        dest.label()
    );
    Ok(pinned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{
            create::{CreateBackupRequest, created},
            testing::TempRoot,
            wkey,
        },
        storage::{Namespace, ObjectKey, spool::Spooled},
        utils::hash::BlobDigest,
    };
    use anyhow::Context;

    #[tokio::test]
    async fn a_stopped_delete_resumes_from_each_durable_boundary() -> Result<()> {
        for stop in 0..3 {
            let root = TempRoot::new()?;
            let cfg = root.path().join("cfg");
            let src = root.path().join("src");
            let disk = root.path().join("disk");
            std::fs::create_dir(&cfg)?;
            std::fs::create_dir(&src)?;
            created(CreateBackupRequest {
                name: "t".into(),
                config_dir: cfg.clone(),
                directories: vec![src],
                files: Vec::new(),
                destinations: vec![disk.to_str().context("disk path")?.into()],
            })?;
            let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
            let dest = catalog
                .destinations()?
                .into_iter()
                .next()
                .context("destination")?;
            let ident = dest.ident.context("marker")?;
            let namespace = Namespace::of(&catalog.public_key()?);
            let store = Store::open(dest.kind, &dest.target, &namespace)?.context("store")?;
            let bytes = b"old sealed piece";
            let object = ObjectKey::CatalogPiece(BlobDigest::of(bytes));
            store
                .create_spooled(&object, &Spooled::of(bytes.to_vec()))
                .await?;
            catalog.record_delete_intents(dest.id, ident, std::slice::from_ref(&object), 1, 0)?;
            if stop > 0 {
                store.delete_batch(std::slice::from_ref(&object)).await?;
            }
            if stop > 1 {
                assert!(store.head(&object).await?.is_none());
                assert_eq!(
                    catalog
                        .delete_intents_page(ident, "pending", true, 0, 10)?
                        .len(),
                    1
                );
            }
            let keys = wkey::cached_keys(&cfg, "t")?;
            resume(&catalog, &dest, &store, &keys.catalog_key).await?;
            assert!(store.head(&object).await?.is_none());
            assert!(
                catalog
                    .delete_intents_page(ident, "pending", true, 0, 10)?
                    .is_empty()
            );
            assert_eq!(
                catalog
                    .delete_intents_page(ident, "settled", true, 0, 10)?
                    .len(),
                1
            );
        }
        Ok(())
    }
}
