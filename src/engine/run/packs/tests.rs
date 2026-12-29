use super::*;
use crate::engine::testing::TempRoot;
use crate::{
    engine::lock::CatalogLock,
    storage::{Store, local::LocalStore, spool::Scratch},
};
use std::fs;
use x25519_dalek::PublicKey;
use zeroize::Zeroizing;

#[tokio::test]
async fn a_pack_finalization_error_fails_the_store_phase() -> Result<()> {
    let dir = TempRoot::new()?;
    let root = dir.path();
    let catalog = SqliteCatalog::initialize(&root.join("pack.db"))?;
    // A non-contributory public key lets the worker seal chunks, but prevents
    // it from finishing the pack and handing its claims to the writer.
    let public_key = PublicKey::from([0; 32]);
    catalog.save_public_key(&public_key)?;
    let source = root.join("file");
    let bytes = b"contents";
    fs::write(&source, bytes)?;
    let naming_key = Arc::new(Zeroizing::new([7; 32]));
    let scratch = Scratch::new(root);
    let lock = Arc::new(CatalogLock::try_acquire(root, "pack")?);
    let targets = Arc::new(
        (1..=2)
            .map(|id| Target {
                id,
                name: format!("target {id}"),
                store: Store::Local(LocalStore::new(root.join(id.to_string()))),
                ident: None,
                seen: 0,
                admitted_tip: None,
            })
            .collect(),
    );
    let run = Arc::new(PackRun::new(
        Recorder::new(catalog.clone(), lock),
        targets,
        Sealing {
            naming_key,
            scratch,
        },
        Failures::default(),
        catalog,
        &[1, 2],
        None,
    ));
    let stop = Stop::default();
    let writers = run.start_scan(&stop)?;
    writers
        .files()
        .read(move |packing| {
            let file = fs::File::open(source)?;
            assert!(packing.chunk_opened(&file, &stop)?.is_ok());
            Ok(())
        })
        .await?;
    assert!(writers.finish().await.is_err());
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
