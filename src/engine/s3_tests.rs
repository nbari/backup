//! A backup at an S3 destination, from `new` to `verify`, against the
//! bucket on loopback that the tests' s3m config names `mock`.
use crate::{
    db::sqlite::{CATALOG_FORMAT, SqliteCatalog},
    engine::{
        create::{CreateBackupRequest, created},
        edit::{EditBackupRequest, edit},
        lock::CatalogLock,
        run::{IgnoreRules, RunBackupRequest, run},
        verify::verify,
        wkey,
    },
    storage::s3::mock,
};
use anyhow::{Result, anyhow};
use std::path::PathBuf;

/// A prefix no other test writes under.
fn prefix() -> String {
    format!("t{:016x}", rand::random::<u64>())
}

/// The names in the bucket under `prefix`.
fn names_under(prefix: &str) -> Vec<String> {
    mock::shared()
        .0
        .state()
        .objects
        .keys()
        .filter(|name| name.starts_with(&format!("{prefix}/")))
        .cloned()
        .collect()
}

fn user_version(db: &std::path::Path) -> Result<i64> {
    Ok(rusqlite::Connection::open(db)?.query_row("PRAGMA user_version", [], |row| row.get(0))?)
}

/// `new` enrolls an S3 destination as it does a disk: the provider proves
/// that it refuses a second create, the marker is written, the catalog
/// records the identity under the target's canonical spelling, and takes
/// the format with S3. A run stores and publishes there, and `verify`
/// finds it all.
#[tokio::test]
async fn a_backup_is_kept_at_an_s3_destination() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&cfg)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a.txt"), b"hello world")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");

    created(CreateBackupRequest {
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        // One trailing slash is not part of the target.
        destinations: vec![format!("{target}/")],
    })?;
    let db = cfg.join("t.db");
    assert_eq!(user_version(&db)?, CATALOG_FORMAT);
    let destinations = SqliteCatalog::open_to_read(&db)?.destinations()?;
    let [destination] = destinations.as_slice() else {
        return Err(anyhow!("{destinations:?}"));
    };
    assert_eq!(destination.target, target);
    assert!(destination.ident.is_some());
    let names = names_under(&prefix);
    assert!(
        matches!(names.as_slice(), [marker] if marker.ends_with("/destination")),
        "{names:?}"
    );

    let keys = wkey::cached_keys(&cfg, "t")?;
    let result = run(RunBackupRequest {
        name: "t".to_string(),
        config_dir: cfg.clone(),
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        temp_dir: None,
        progress: None,
        naming_key: keys.naming_key.clone(),
        catalog_key: keys.catalog_key.clone(),
        lock: CatalogLock::try_acquire(&cfg, "t")?,
    })
    .await?;
    let [report] = result.destinations.as_slice() else {
        return Err(anyhow!("{:?}", result.destinations));
    };
    assert_eq!(report.target, target);
    assert!(report.held && report.sealed, "{report:?}");
    assert_eq!(report.stored, 1);

    let checked = verify(&cfg, "t", None, None).await?;
    assert!(checked.troubles.is_empty(), "{:?}", checked.troubles);
    assert_eq!((checked.missing, checked.damaged), (0, 0));
    Ok(())
}

/// A destination in another of the backup, or with one in it, is refused
/// before anything is sent or recorded, whatever its spelling; a value that
/// may name S3 and is not a target is refused without being shown.
#[test]
fn an_s3_destination_in_the_way_of_another_is_refused() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    created(CreateBackupRequest {
        name: "t".to_string(),
        config_dir: tmp.path().to_path_buf(),
        directories: vec![PathBuf::from("/data")],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?;
    let before = mock::shared().0.state().log.len();
    let add = |value: String| {
        edit(EditBackupRequest {
            name: "t".to_string(),
            config_dir: tmp.path().to_path_buf(),
            add_directories: Vec::new(),
            add_files: Vec::new(),
            add_destinations: vec![value],
            remove_directories: Vec::new(),
            remove_files: Vec::new(),
            remove_destinations: Vec::new(),
            remove_destination_ids: Vec::new(),
            ask_phrase: None,
        })
    };
    for inside in [format!("{target}/in"), "s3://mock/bucket".to_string()] {
        let Err(error) = add(inside.clone()) else {
            return Err(anyhow!("{inside} was added"));
        };
        assert!(
            error.to_string().contains("is in the destination"),
            "{error}"
        );
    }
    for secret in ["s3://AKIA:SECRET@mock/bucket/x", "S3://mock/SECRET"] {
        let Err(error) = add(secret.to_string()) else {
            return Err(anyhow!("a value that is not a target was added"));
        };
        let shown = format!("{error:#} {error:?}");
        assert!(!shown.contains("SECRET"), "{shown}");
    }
    let catalog = SqliteCatalog::open_to_read(&tmp.path().join("t.db"))?;
    assert_eq!(catalog.destinations()?.len(), 1);
    // The requests of other tests may come meanwhile: none of these is
    // under this prefix.
    let log = mock::shared().0.state().log.clone();
    assert!(
        log.iter()
            .skip(before)
            .all(|request| !request.contains(&prefix)),
        "{log:?}"
    );
    Ok(())
}
