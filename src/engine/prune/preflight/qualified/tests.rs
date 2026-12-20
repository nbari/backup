use super::{super::tests::versioned_sites, *};
use crate::storage::s3::mock::{Answer, DEFAULT_RETENTION, Mock, Reply, Request, State};
use journal::Send;
use std::{fs, sync::Arc};

mod cohort;
mod metadata;
mod recovery;
mod wire;

const ID: &str = "data+/=1";
const START: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(START + seconds)
}

async fn pass(admitted: &Admitted, staging: &Path, seconds: u64) -> Result<Vec<Outcome>> {
    let clock: Clock = Arc::new(move || at(seconds));
    let scratch = crate::engine::prune::live::scratch_directory(
        staging.parent().context("missing staging parent")?,
    )?;
    let (_, report) = prove(admitted, staging, scratch.path(), &clock).await?;
    report.into_iter().map(|(_, result)| result).collect()
}

fn row(staging: &Path) -> Result<Record> {
    let dir = fs::File::open(staging)?;
    let path = fs::read_dir(staging)?
        .next()
        .context("missing journal")??
        .path();
    Journal { path, dir: &dir }
        .read()?
        .context("missing record")
}

fn counts(mock: &Mock) -> (usize, usize, usize) {
    let state = mock.state();
    let count = |method: &str, suffix: &str| {
        state
            .log
            .iter()
            .filter(|line| line.starts_with(method) && line.ends_with(suffix))
            .count()
    };
    (
        count("PUT ", ".canary?"),
        count("POST ", ".canary?uploadId"),
        count("DELETE ", ".canary?versionId"),
    )
}

// Use the normal checksum, multipart and conditional-write authority. Model
// only a single version: a second create must be refused, never hidden.
async fn bucket(locked: bool) -> Mock {
    let mock = Mock::start().await;
    mock.state().lock = locked.then(|| DEFAULT_RETENTION.to_owned());
    mock.hook(|r, s| versioned(r, s).map(Answer::from));
    mock
}

pub(in crate::engine::prune::preflight) fn versioned(r: &Request, s: &mut State) -> Option<Reply> {
    let q = &r.query;
    if q.contains_key("versioning") {
        return Some(
            Reply::new(200).body(
                "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
            ),
        );
    }
    if q.contains_key("versions") {
        let prefix = q.get("prefix")?;
        let item = if s.objects.contains_key(prefix) {
            format!(
                "<Version><Key>{prefix}</Key><VersionId>{ID}</VersionId><IsLatest>true</IsLatest>\
                <LastModified>2026-12-20T00:00:00Z</LastModified><Size>16</Size></Version>"
            )
        } else {
            String::new()
        };
        return Some(Reply::new(200).body(format!(
            "<ListVersionsResult><Name>bucket</Name><Prefix>{prefix}</Prefix><KeyMarker/>\
            <VersionIdMarker/><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>{item}</ListVersionsResult>"
        )));
    }
    if !r.key.ends_with(".canary") {
        return None;
    }
    let invalid = || Reply::error(400, "InvalidRequest");
    if r.headers.contains_key("x-amz-bypass-governance-retention") {
        return Some(invalid());
    }
    if !q.contains_key("uploadId") && matches!(r.method.as_str(), "PUT" | "POST") {
        let short = r
            .headers
            .get("x-amz-object-lock-mode")
            .is_some_and(|m| m == "COMPLIANCE")
            && r.headers
                .contains_key("x-amz-object-lock-retain-until-date");
        if short != (s.lock.as_deref() == Some(DEFAULT_RETENTION)) {
            return Some(invalid());
        }
    }
    if q.contains_key("uploadId") || q.contains_key("uploads") {
        return None;
    }
    if matches!(r.method.as_str(), "GET" | "DELETE")
        && (q.get("versionId").map(String::as_str) != Some(ID) || !s.objects.contains_key(&r.key))
    {
        return Some(invalid());
    }
    if q.contains_key("retention") {
        let (Some(mode), Some(date)) = s.held.get(&r.key)? else {
            return Some(invalid());
        };
        return Some(Reply::new(200).body(format!(
            "<Retention><Mode>{mode}</Mode><RetainUntilDate>{date}</RetainUntilDate></Retention>"
        )));
    }
    if q.contains_key("legal-hold") {
        return Some(Reply::new(200).body("<LegalHold><Status>OFF</Status></LegalHold>"));
    }
    let reply = s.answer(r);
    Some(if reply.status < 300 {
        reply.header("x-amz-version-id", ID)
    } else {
        reply
    })
}

#[tokio::test]
async fn expiry_rechecks_the_same_bound_version_and_both_locks() -> Result<()> {
    let mock = bucket(true).await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    let first = pass(&sites, &dir, 0).await?;
    let before = row(&dir)?;
    let second = pass(&sites, &dir, 59).await?;
    let untouched = counts(&mock);
    let last = pass(&sites, &dir, 60).await?;
    assert_eq!(
        (
            first,
            second,
            untouched,
            last,
            counts(&mock),
            row(&dir)?.name
        ),
        (
            vec![Outcome::Wait(at(60))],
            vec![Outcome::Wait(at(60))],
            (2, 1, 0),
            vec![Outcome::Proved],
            (2, 1, 1),
            before.name
        )
    );
    Ok(())
}
