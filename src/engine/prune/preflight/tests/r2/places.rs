use super::*;
use crate::engine::edit::{EditBackupRequest, edit};

#[tokio::test]
async fn new_and_edit_keep_other_destinations_out_of_the_temporary_prefix() -> Result<()> {
    let _guard = BUCKET.lock().await;
    answers(|request, state| state.r2_rule(request, |_| true));
    let tmp = TempRoot::new()?;
    let config = tmp.path();
    let target = format!("s3://cloud/bucket/home/{:032x}", rand::random::<u128>());
    let make = |destinations| {
        created(CreateBackupRequest {
            name: "t".into(),
            config_dir: config.to_owned(),
            directories: vec![PathBuf::from("/data")],
            files: Vec::new(),
            destinations,
            retention: Vec::new(),
        })
    };
    cloud().state().log.clear();
    let error = make(vec![format!("{target}.tmp"), target.clone()])
        .err()
        .context("new accepted an archive at another target's temporary prefix")?;
    assert!(error.to_string().contains("temporary prefix"), "{error}");
    assert_eq!(cloud().state().log, Vec::<String>::new());

    let backup = make(vec![target.clone()])?;
    assert!(matches!(backup.warnings.as_slice(), [text] if text.contains(&target)));
    let add = |other| {
        edit(EditBackupRequest {
            name: "t".into(),
            config_dir: config.to_owned(),
            add_destinations: vec![other],
            add_directories: Vec::new(),
            add_files: Vec::new(),
            remove_directories: Vec::new(),
            remove_files: Vec::new(),
            remove_destinations: Vec::new(),
            remove_destination_ids: Vec::new(),
            size_limits: Vec::new(),
            version_edits: Vec::new(),
            retention: Vec::new(),
            ask_phrase: None,
        })
    };
    cloud().state().log.clear();
    let error = add(format!("{target}.tmp/other"))
        .err()
        .context("edit accepted an archive inside the temporary prefix")?;
    assert!(error.to_string().contains("temporary prefix"), "{error}");
    assert_eq!(cloud().state().log, Vec::<String>::new());
    let apart = format!("{target}.tmp-other");
    let edited = add(apart.clone())?;
    assert!(matches!(edited.warnings.as_slice(), [text] if text.contains(&apart)));
    Ok(())
}
