//! A prune reads an old head once, and again only when its listing changes.

use super::*;
use std::collections::BTreeMap;

/// A bucket with `old` heads to delete below the two that stay.
async fn with_old_heads(old: usize) -> Result<Backup> {
    let backup = Backup::new(&[true])?;
    backup.history().await?;
    while usize::try_from(newest_pair(&backup)?.into_iter().max().context("tip")?)? < old + 2 {
        backup.run().await?;
    }
    Ok(backup)
}

fn head_keys(backup: &Backup) -> Result<Vec<String>> {
    let prefix = backup.remote_object(0, "heads/")?;
    let bucket = mock::shared().0.state();
    Ok(bucket
        .objects
        .keys()
        .filter(|key| key.starts_with(&prefix))
        .cloned()
        .collect())
}

/// Without this each delete read every head that was left: a first prune of a
/// year of daily versions sent more than 60,000 requests for the heads alone.
#[tokio::test]
async fn more_old_heads_do_not_mean_more_reads_of_each() -> Result<()> {
    let (mut most, mut witnesses) = (Vec::new(), Vec::new());
    for old in [4, 12] {
        let backup = with_old_heads(old).await?;
        let kept = newest_pair(&backup)?;
        let keys = head_keys(&backup)?;
        let reads = Arc::new(std::sync::Mutex::new(BTreeMap::<String, usize>::new()));
        let (count, listed) = (reads.clone(), keys.clone());
        mock::shared().0.add_hook(move |r, _| {
            if r.method == "GET"
                && listed.contains(&r.key)
                && let Ok(mut count) = count.lock()
            {
                *count.entry(r.key.clone()).or_default() += 1;
            }
            None
        });
        backup.prune(None, 0).await.0?;
        assert_eq!(head_keys(&backup)?.len(), 2, "the old heads are gone");
        let reads = reads.lock().map_err(|_| anyhow::anyhow!("poisoned"))?;
        let of =
            |key: &String, heads: &[u64]| heads.iter().any(|g| key.ends_with(&format!("{g:020}")));
        most.push(
            reads
                .iter()
                .filter(|(key, _)| !of(key, &kept))
                .map(|(_, n)| *n)
                .max(),
        );
        // The search for the newest head reads the tip, but not this one.
        let witness = kept.iter().copied().min().context("older witness")?;
        witnesses.push(
            reads
                .iter()
                .find(|(key, _)| of(key, &[witness]))
                .map(|(_, n)| *n),
        );
    }
    assert!(most.iter().all(Option::is_some), "no old head was read");
    assert_eq!(most.first(), most.last(), "reads of one old head: {most:?}");
    // What is kept is read at each delete all the same.
    assert!(
        witnesses.first() < witnesses.last(),
        "reads of the older witness: {witnesses:?}"
    );
    Ok(())
}

/// What the pass judged stands for those bytes only.
#[tokio::test]
async fn an_old_head_that_changes_between_two_deletes_stops_the_rest() -> Result<()> {
    let backup = with_old_heads(6).await?;
    let keys = head_keys(&backup)?;
    let (first, last) = (
        keys.first().context("first")?.clone(),
        keys.get(5).context("last old head")?.clone(),
    );
    let (victim, seen) = (last.clone(), Arc::new(AtomicBool::new(false)));
    let changed = seen.clone();
    mock::shared().0.add_hook(move |r, s| {
        if r.method == "POST"
            && String::from_utf8_lossy(&r.body).contains(&first)
            && !changed.swap(true, Relaxed)
        {
            // The same length, as only the tag and the bytes can tell.
            let answer = s.answer(r);
            if let Some(byte) = s.objects.get_mut(&victim).and_then(|b| b.last_mut()) {
                *byte ^= 1;
            }
            return Some(answer.into());
        }
        None
    });
    let (result, summary) = backup.prune(None, 0).await;
    assert!(seen.load(Relaxed), "the first old head was not deleted");
    assert!(result.is_err(), "{summary:?}");
    let left = head_keys(&backup)?;
    assert!(left.contains(&last), "the changed head was deleted");
    assert_eq!(left.len(), keys.len() - 1, "deletes went on: {left:?}");
    Ok(())
}

/// A disk shows no stamp: the file is read at each look, and other bytes are
/// judged anew.
#[tokio::test]
async fn an_old_head_that_changes_on_a_disk_stops_the_rest() -> Result<()> {
    let backup = Backup::new(&[false])?;
    backup.history().await?;
    while newest_pair(&backup)?.into_iter().max().context("tip")? < 8 {
        backup.run().await?;
    }
    let before = head_files(&backup, 0)?;
    let namespace = namespace_dir(backup.disk()?)?;
    let name =
        |n| -> Result<_> { Ok(namespace.join(testing::name(&backup.catalog()?, n)?.to_string())) };
    let (first, last) = (name(1)?, name(6)?);
    let (victim, seen) = (last.clone(), Arc::new(AtomicBool::new(false)));
    let changed = seen.clone();
    let (result, summary) = HOOK
        .scope(
            Box::new(move |at| {
                if at == Point::BeforeHeadNames && !first.exists() && !changed.swap(true, Relaxed) {
                    let mut bytes = fs::read(&victim)?;
                    *bytes.last_mut().context("empty head")? ^= 1;
                    fs::write(&victim, bytes)?;
                }
                Ok(())
            }),
            backup.prune(None, 0),
        )
        .await;
    assert!(seen.load(Relaxed), "the first old head was not deleted");
    assert!(result.is_err(), "{summary:?}");
    assert!(last.exists(), "the changed head was deleted");
    assert_eq!(
        head_files(&backup, 0)?.len(),
        before.len() - 1,
        "deletes went on"
    );
    Ok(())
}
