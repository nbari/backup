use super::*;
use crate::{
    engine::pack::testing::Writing,
    storage::{Store, local::LocalStore, spool::Scratch},
};
use std::fs;

/// A pack sealed under a session that ended before its proposal is never
/// recorded: the store phase fails and nothing is counted.
#[tokio::test]
async fn a_pack_of_an_ended_session_fails_the_store_phase() -> Result<()> {
    let Writing {
        dir,
        catalog,
        lock,
        sessions,
        keys,
        ..
    } = Writing::new()?;
    let root = dir.path();
    let source = root.join("file");
    fs::write(&source, b"contents")?;
    let targets = Arc::new(
        (1..=2)
            .map(|id| Target {
                id,
                name: format!("target {id}"),
                store: Store::Local(LocalStore::new(root.join(id.to_string()))),
                ident: None,
            })
            .collect(),
    );
    let run = Arc::new(PackRun::new(
        Recorder::new(catalog.clone(), Arc::clone(&lock)),
        targets,
        (
            Sealing {
                keys,
                scratch: Scratch::new(root),
            },
            sessions,
        ),
        Failures::default(),
        catalog.clone(),
        &[1, 2],
        None,
    ));
    let stop = Stop::default();
    let writers = run.start_scan(&stop)?;
    let scan_stop = stop.clone();
    writers
        .files()
        .read(move |packing| {
            let file = fs::File::open(source)?;
            assert!(packing.chunk_opened(&file, &scan_stop)?.is_ok());
            Ok(())
        })
        .await?;
    catalog.format1_writer(&lock)?.rotate_epoch()?;
    let err = writers
        .finish()
        .await
        .err()
        .context("A stale pack was recorded")?;
    assert!(format!("{err:#}").contains("session has ended"));
    let db = rusqlite::Connection::open(catalog.db_path())?;
    for table in ["PackCopies", "Keys", "Packs", "WriteIntents"] {
        assert_eq!(
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                .get::<_, i64>(0))?,
            0,
            "{table}"
        );
    }
    Ok(())
}
