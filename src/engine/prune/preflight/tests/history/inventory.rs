use super::*;
use crate::engine::prune::preflight::history::inventory;

fn remote(sites: &Admitted) -> Result<&S3Store> {
    sites
        .entries
        .iter()
        .find_map(|(_, _, store, _)| match store {
            Store::S3(s3) => Some(s3),
            Store::Local(_) => None,
        })
        .context("missing S3")
}

#[tokio::test]
async fn diagnostic_markers_are_counted_but_cannot_hide_a_real_generation() -> Result<()> {
    let mock = Mock::start().await;
    let (_root, staging, sites) = versioned_sites(&[&mock])?;
    let scratch = scratch_directory(staging.parent().context("staging parent")?)?;
    let s3 = remote(&sites)?;
    let prefix = format!(
        "{}/heads/",
        s3.name(&ObjectKey::Format1Marker)
            .strip_suffix("/destination")
            .context("namespace")?
    );
    let hidden_path = format!(
        "{}{}",
        prefix.strip_suffix("heads/").context("heads prefix")?,
        crate::engine::prune::testing::name(&sites.catalog, 7)?
    );
    let named = hidden_path.clone();
    let mut probe = None;
    let hidden = Arc::new(AtomicUsize::new(0));
    let mode = hidden.clone();
    mock.hook(move |r, _| {
        if r.query.contains_key("versioning") {
            return Some(enabled());
        }
        if r.method == "DELETE" && r.key.starts_with(&prefix) {
            probe = Some(r.key.clone());
            return Some(Reply::new(204).header("x-amz-delete-marker", "true")
                .header("x-amz-version-id", "z").into());
        }
        if !r.query.contains_key("versions") { return None; }
        let name = probe.as_ref()?;
        let case = mode.load(Ordering::Relaxed);
        let mut rows = marker(name, "a", false);
        if case == 1 {
            rows += &marker(name, "z", false);
        }
        if r.query.get("prefix") == Some(name) {
            return Some(page(name, &(marker(name, "z", true) + &rows)));
        }
        if r.query.get("prefix") != Some(&prefix) { return None; }
        if !r.query.contains_key("key-marker") {
            let hidden = if case == 2 { marker(&hidden_path, "deleted", true) } else { String::new() };
            return Some(Reply::new(200).body(format!(
                "<ListVersionsResult><Name>bucket</Name><Prefix>{prefix}</Prefix><KeyMarker/>\
                 <VersionIdMarker/><NextKeyMarker>{name}</NextKeyMarker><NextVersionIdMarker>z</NextVersionIdMarker>\
                 <IsTruncated>true</IsTruncated><MaxKeys>1000</MaxKeys>{hidden}{}</ListVersionsResult>",
                marker(name, "z", true)
            )).into());
        }
        if r.query.get("key-marker") != Some(name)
            || r.query.get("version-id-marker").map(String::as_str) != Some("z")
        {
            return Some(Reply::error(400, "InvalidRequest").into());
        }
        Some(Reply::new(200).body(format!(
            "<ListVersionsResult><Name>bucket</Name><Prefix>{prefix}</Prefix><KeyMarker>{name}</KeyMarker>\
             <VersionIdMarker>z</VersionIdMarker><IsTruncated>false</IsTruncated><MaxKeys>1000</MaxKeys>\
             {rows}</ListVersionsResult>"
        )).into())
    });
    s3.protection().await;
    let count = inventory(s3, scratch.path()).await?;
    hidden.store(1, Ordering::Relaxed);
    let repeated = inventory(s3, scratch.path()).await;
    hidden.store(2, Ordering::Relaxed);
    // Observe the open inventory during the request, before RAII cleanup
    // would hide a file misplaced beside the catalog.
    let work = scratch.path().to_owned();
    let in_scratch = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed = in_scratch.clone();
    mock.add_hook(move |r, _| {
        if r.query.contains_key("versions") {
            observed.store(
                fs::read_dir(&work).is_ok_and(|mut dir| matches!(dir.next(), Some(Ok(_)))),
                Ordering::Relaxed,
            );
        }
        None
    });
    let clock: Clock = Arc::new(|| SystemTime::UNIX_EPOCH + Duration::from_hours(500_000));
    let result = qualified::prove(&sites, &staging, scratch.path(), &clock).await;
    assert_eq!(
        (
            count,
            repeated.is_err_and(|e| e.to_string().contains("duplicate")),
            result.is_err_and(|e| format!("{e:#}").contains(&named)),
            in_scratch.load(Ordering::Relaxed),
            staging.try_exists()?
        ),
        (2, true, true, true, false)
    );
    Ok(())
}

#[tokio::test]
async fn same_count_does_not_prove_the_same_current_heads() -> Result<()> {
    let mock = Mock::start().await;
    let (root, _, sites) = versioned_sites(&[&mock])?;
    let s3 = remote(&sites)?;
    let key = s3.name(&ObjectKey::Format1Head(
        crate::engine::prune::testing::name(&sites.catalog, 1)?.into(),
    ));
    let entry = data(&key, b"abc", true);
    mock.state().objects.insert(key.clone(), b"abc".to_vec());
    let replies = [
        entry.clone(),
        String::new(),
        entry.replace("<Size>3", "<Size>4"),
        entry.replace(&etag(b"abc"), "different"),
        entry.replace(OLD, "2001-01-02T00:00:00Z"),
        entry.replace(&key, &format!("{key}0")),
        entry.clone() + &entry.replace(&key, &format!("{key}0")),
    ];
    let mut outcomes = Vec::new();
    for rows in replies {
        mock.hook(move |r, state| {
            if r.query.contains_key("versions") {
                return Some(page(r.query.get("prefix")?, &rows));
            }
            aged(r, state)
        });
        outcomes.push(inventory(s3, root.path()).await.is_ok());
    }
    assert_eq!(outcomes, [true, false, false, false, false, false, false]);
    Ok(())
}
