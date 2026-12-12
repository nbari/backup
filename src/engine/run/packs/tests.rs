use super::*;
use crate::{
    db::sqlite::Layout,
    engine::{lock::CatalogLock, run::Stop},
    storage::{Store, local::LocalStore, spool::Scratch},
    utils::{
        hash::blake3_keyed_bytes,
        stat::{Observed, Unchecked},
        tag::CatalogKey,
    },
};
use std::fs;
use x25519_dalek::PublicKey;
use zeroize::Zeroizing;

#[tokio::test]
async fn losing_a_sealed_pack_fails_every_target_of_the_store_phase() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let catalog = SqliteCatalog::initialize_with_layout(&root.join("pack.db"), Layout::Packs)?;
    // A non-contributory public key lets the worker seal chunks, but prevents
    // it from finishing the pack and handing its claims to the writer.
    let public_key = PublicKey::from([0; 32]);
    catalog.save_public_key(&public_key)?;
    let source = root.join("file");
    let bytes = b"contents";
    fs::write(&source, bytes)?;
    let naming_key = Arc::new(Zeroizing::new([7; 32]));
    let files = [ScannedFile {
        path: source,
        hash: blake3_keyed_bytes(bytes, &naming_key),
        observed: Observed::default(),
        racy: false,
        torn: false,
        weak: Unchecked::NONE,
    }];
    let scratch = Scratch::new(root);
    let lock = Arc::new(CatalogLock::try_acquire(root, "pack")?);
    let ctx = UploadCtx {
        catalog: &catalog,
        config_dir: root,
        name: "pack",
        public_key,
        naming_key: &naming_key,
        catalog_key: &Arc::new(CatalogKey::from(Zeroizing::new([8; 32]))),
        scratch: &scratch,
        files: &files,
        others: &[],
        version: 1,
        unread: &[],
        mounts: &[],
        let_go: &[],
        skipped_files_log: &root.join("skipped"),
        progress: None,
        stop: &Stop::default(),
        lock: &lock,
    };
    let targets = Arc::new(
        (1..=2)
            .map(|id| Target {
                id,
                name: format!("target {id}"),
                store: Store::Local(LocalStore::new(root.join(id.to_string()))),
                ident: None,
                seen: 0,
            })
            .collect(),
    );
    let failures = Failures::default();
    let outcome = store(
        &ctx,
        &targets,
        &failures,
        &Recorder::new(catalog.clone(), lock.clone()),
    )
    .await?;
    assert_eq!(outcome.stored_packs, 0);
    assert_eq!(outcome.storable.len(), 1);
    let failures = failures.lock().unwrap_or_else(PoisonError::into_inner);
    assert_eq!(failures.failed.len(), 2);
    assert!(
        failures
            .failed
            .values()
            .all(|reason| reason.contains("lost sealed chunks"))
    );
    assert_eq!(
        rusqlite::Connection::open(root.join("pack.db"))?.query_row(
            "SELECT count(*) FROM PackCopies",
            [],
            |row| row.get::<_, i64>(0)
        )?,
        0
    );
    Ok(())
}
