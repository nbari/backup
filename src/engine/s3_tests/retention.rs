//! Retention edits must authenticate the destination before writing anything.
use super::{
    CreateBackupRequest, EditBackupRequest, created, edit, mock, prefix, retention_edit,
    retentions, run, run_request, stored_under,
};
use crate::{
    engine::testing::TempRoot,
    storage::{retention::Retention, s3::protection::RetentionMode},
};
use anyhow::{Result, anyhow};
use std::path::Path;

fn retained(root: &Path, name: &str) -> Result<CreateBackupRequest> {
    crate::engine::create::make_config_dir(&root.join("cfg"))?;
    let src = root.join("src");
    std::fs::create_dir(&src)?;
    std::fs::write(src.join("file"), b"before")?;
    let target = format!("s3://retained/bucket/{name}");
    Ok(CreateBackupRequest {
        retention: vec![(
            target.clone(),
            Retention::new(RetentionMode::Compliance, 60)?,
        )],
        name: "t".into(),
        config_dir: root.join("cfg"),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![target],
    })
}

#[tokio::test]
async fn clear_requires_marker() -> Result<()> {
    let tmp = TempRoot::new()?;
    let name = prefix();
    let request = retained(tmp.path(), &name)?;
    let cfg = request.config_dir.clone();
    created(request)?;
    run(run_request(&cfg)?).await?;
    let db = cfg.join("t.db");
    let before = retentions(&db)?;
    let marker = stored_under(&name)
        .into_keys()
        .find(|key| key.ends_with("/destination"))
        .ok_or_else(|| anyhow!("no marker"))?;
    let bytes = mock::retained()
        .state()
        .objects
        .remove(&marker)
        .ok_or_else(|| anyhow!("missing marker"))?;
    let cleared = retention_edit(&cfg, vec![(format!("s3://retained/bucket/{name}"), None)]);
    mock::retained().state().objects.insert(marker, bytes);
    let error = cleared
        .err()
        .ok_or_else(|| anyhow!("clear accepted: {:?}", retentions(&db)))?;
    assert!(
        format!("{error:#}").contains("holds no marker"),
        "{error:#}"
    );
    assert_eq!(retentions(&db)?, before);
    Ok(())
}

#[tokio::test]
async fn move_override_requires_floor() -> Result<()> {
    check_override(false).await
}

#[tokio::test]
async fn reattachment_override_requires_floor() -> Result<()> {
    check_override(true).await
}

async fn check_override(detached: bool) -> Result<()> {
    let tmp = TempRoot::new()?;
    let (old, new) = (prefix(), prefix());
    let request = retained(tmp.path(), &old)?;
    let cfg = request.config_dir.clone();
    created(request)?;
    run(run_request(&cfg)?).await?;
    let db = cfg.join("t.db");
    let remove_destinations = if detached {
        rusqlite::Connection::open(&db)?.execute(
            "UPDATE Destinations SET kind = 'detached', target = 'detached-s3:' || lower(hex(ident))",
            [],
        )?;
        Vec::new()
    } else {
        vec![format!("s3://retained/bucket/{old}")]
    };
    let before = retentions(&db)?;
    let to = format!("s3://retained/bucket/{new}");
    let move_to = || {
        edit(EditBackupRequest {
            retention: vec![(
                to.clone(),
                Some(Retention::new(RetentionMode::Compliance, 30)?),
            )],
            name: "t".into(),
            config_dir: cfg.clone(),
            add_directories: Vec::new(),
            add_files: Vec::new(),
            add_destinations: vec![to.clone()],
            remove_directories: Vec::new(),
            remove_files: Vec::new(),
            remove_destinations: remove_destinations.clone(),
            remove_destination_ids: Vec::new(),
            size_limits: Vec::new(),
            version_edits: Vec::new(),
            ask_phrase: None,
        })
    };
    // Copy just the authentic marker, not the publication it must still hold.
    let objects = stored_under(&old);
    for (key, (bytes, _)) in &objects {
        if key.ends_with("/destination") {
            mock::retained()
                .state()
                .objects
                .insert(key.replacen(&old, &new, 1), bytes.clone());
        }
    }
    let result = move_to();
    let writes: Vec<_> = mock::retained()
        .state()
        .log
        .iter()
        .filter(|line| {
            line.starts_with(&format!("PUT {new}/")) || line.starts_with(&format!("POST {new}/"))
        })
        .cloned()
        .collect();
    assert!(writes.is_empty(), "{writes:?}");
    let error = result
        .err()
        .ok_or_else(|| anyhow!("missing head accepted"))?;
    assert!(
        format!("{error:#}").contains("holds no head, below generation 1"),
        "{error:#}"
    );
    assert_eq!(retentions(&db)?, before);
    for (key, (bytes, _)) in objects {
        mock::retained()
            .state()
            .objects
            .insert(key.replacen(&old, &new, 1), bytes);
    }
    move_to()?;
    assert_eq!(
        retentions(&db)?,
        [(to, Some(Retention::new(RetentionMode::Compliance, 30)?))]
    );
    Ok(())
}

#[test]
fn marker_missing_etag_reports_the_possible_leftover() -> Result<()> {
    let tmp = TempRoot::new()?;
    let name = prefix();
    let watched = format!("{name}/");
    mock::retained().add_hook(move |request, state| {
        if !request.key.starts_with(&watched) || !request.key.ends_with("/destination") {
            return None;
        }
        match request.method.as_str() {
            "PUT" => {
                let mut reply = state.answer(request);
                reply.headers.clear();
                Some(reply.into())
            }
            // A refused DELETE would leave the same object behind. The
            // request itself must be absent, even with no delete grant.
            "DELETE" => Some(mock::Reply::error(403, "AccessDenied").into()),
            _ => None,
        }
    });
    let err = created(retained(tmp.path(), &name)?)
        .err()
        .ok_or_else(|| anyhow!("new succeeded"))?;
    let marker = stored_under(&name)
        .into_keys()
        .find(|key| key.ends_with("/destination"))
        .ok_or_else(|| anyhow!("no marker left"))?;
    let shown = format!("{err:#}");
    assert!(shown.contains(&marker), "{marker}: {shown}");
    assert!(
        !mock::retained()
            .state()
            .log
            .iter()
            .any(|line| line.starts_with(&format!("DELETE {marker}?")))
    );
    Ok(())
}
