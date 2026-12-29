use super::*;
use crate::db::sqlite::migrate::fixture::prepare_fixtures;
use std::{
    fs::FileTimes,
    os::unix::{ffi::OsStrExt, fs::symlink},
    time::{Duration, SystemTime},
};

#[tokio::test]
#[ignore = "write the catalog migration fixture"]
async fn migration_write_catalog_fixture() -> Result<()> {
    let output = std::env::var_os("BACKUP_CATALOG_FIXTURE_DIR")
        .context("Set BACKUP_CATALOG_FIXTURE_DIR to an empty directory")?;
    let pair = prepare_fixtures(Path::new(&output))?;
    let backup = Backup::new(&[false, false])?;
    make_history(&backup).await?;
    stop_second_pack_delete(&backup).await?;
    let conn = backup.db()?;
    check_interrupted_cleanup(&conn)?;
    drop(conn);
    pair.write_catalog_fixture(&backup.cfg.join("t.db"))
}

async fn make_history(backup: &Backup) -> Result<()> {
    let src = &backup.src;
    let mount = src.join("mount");
    fs::create_dir(&mount)?;
    fs::create_dir(src.join("sub"))?;
    fs::write(mount.join("carried"), b"on the other volume")?;
    fs::write(
        src.join("sub")
            .join(std::ffi::OsStr::from_bytes(b"name-\xff")),
        b"arbitrary path bytes",
    )?;
    fs::write(src.join("prune-only"), b"only version one")?;
    fs::write(src.join("deleted"), b"removed after version two")?;
    fs::write(src.join("changed"), b"original")?;
    fs::write(src.join("unchanged"), b"same content")?;
    fs::write(src.join("duplicate"), b"same content")?;
    fs::hard_link(src.join("unchanged"), src.join("hard-link"))?;
    symlink("changed", src.join("symlink"))?;
    assert_eq!(run(backup).await?, 1);

    fs::remove_file(src.join("prune-only"))?;
    assert_eq!(run(backup).await?, 2);
    // Give the directory the previous version's mount point. Removing its
    // files then exercises the run's unread-root logic even under root.
    backup.db()?.execute(
        "INSERT INTO MountPoints(version_id, path, dev, ino) VALUES (2, ?1, 7, 0)",
        [mount.as_os_str().as_encoded_bytes()],
    )?;
    fs::remove_file(mount.join("carried"))?;
    fs::remove_file(src.join("deleted"))?;
    fs::write(src.join("changed"), b"modified")?;
    assert_eq!(run(backup).await?, 3);

    fs::write(src.join("changed"), b"original")?;
    assert_eq!(run(backup).await?, 4);

    fs::write(src.join("highest-a"), b"only version five")?;
    fs::hard_link(src.join("highest-a"), src.join("highest-b"))?;
    assert_eq!(run(backup).await?, 5);
    fs::remove_file(src.join("highest-a"))?;
    fs::remove_file(src.join("highest-b"))?;
    assert_eq!(run(backup).await?, 6);

    // Two pairs share a day. Daily retention keeps versions 2, 3, 4 and 6,
    // freeing version 5's entry and link IDs while its pack is still on disk.
    backup.db()?.execute_batch(
        "UPDATE Versions SET timestamp = CASE version_id
        WHEN 1 THEN 172801 WHEN 2 THEN 172802 WHEN 3 THEN 259201
        WHEN 4 THEN 345601 WHEN 5 THEN 432001 WHEN 6 THEN 432002 END;
        UPDATE Versions SET completed_at = timestamp;",
    )?;
    Ok(())
}

async fn run(backup: &Backup) -> Result<i64> {
    // Changes to the source names do not create a later directory entry
    // above the IDs of the two links that retention will remove.
    let time = SystemTime::UNIX_EPOCH + Duration::from_hours(120);
    fs::File::open(&backup.src)?.set_times(FileTimes::new().set_modified(time))?;
    backup.run().await
}

async fn stop_second_pack_delete(backup: &Backup) -> Result<()> {
    let requests = AtomicUsize::new(0);
    let result = HOOK
        .scope(
            Box::new(move |point| {
                if point == Point::BeforePackRequest && requests.fetch_add(1, Relaxed) != 0 {
                    anyhow::bail!("stopped the second disk's pack request");
                }
                Ok(())
            }),
            crate::engine::prune::run(
                &Request {
                    config: &backup.cfg,
                    name: "t",
                    admin: None,
                    deep: false,
                    allow_large: None,
                    limits: LIMITS,
                    policy: &Retention {
                        daily: 4,
                        ..Retention::default()
                    },
                },
                Arc::new(CatalogLock::try_acquire(&backup.cfg, "t")?),
                || Ok(Zeroizing::new(backup.mnemonic.to_string())),
                |_| Ok(()),
            ),
        )
        .await;
    let err = result
        .err()
        .context("Prune should leave a pending pack delete")?;
    assert_eq!(exit::status(&err), 1);
    Ok(())
}

fn check_interrupted_cleanup(conn: &Connection) -> Result<()> {
    let states = conn.query_row(
        "SELECT (SELECT count(*) FROM Versions WHERE pruned=1),
                (SELECT count(*) FROM UnreadRoots WHERE version_id=6),
                EXISTS(SELECT 1 FROM PackCopies WHERE state='retiring'),
                EXISTS(SELECT 1 FROM PackCopies WHERE state='deleted'),
                EXISTS(SELECT 1 FROM DeleteIntents WHERE kind='pack' AND state='pending' AND active),
                (SELECT count(DISTINCT dest_id) FROM PublicationHeads WHERE retained),
                (SELECT seq FROM sqlite_sequence WHERE name='Entries') > (SELECT max(entry_id) FROM Entries),
                (SELECT seq FROM sqlite_sequence WHERE name='LinkGroups') > (SELECT max(link_group) FROM LinkGroups)",
        [],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, bool>(2)?,
            r.get::<_, bool>(3)?, r.get::<_, bool>(4)?, r.get::<_, i64>(5)?,
            r.get::<_, bool>(6)?, r.get::<_, bool>(7)?)),
    )?;
    assert_eq!(states, (2, 1, true, true, true, 2, true, true));
    Ok(())
}
