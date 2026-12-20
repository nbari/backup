//! `verify --protection` against the bucket on loopback: what each answer
//! of the provider makes of a probe, the requests the probes send, and the
//! summary of every combination of answers.

use super::super::{
    error::Kind,
    mock::{Answer, Mock, Reply},
    tests::store,
};
use super::{FAMILIES, Lock, LockRead, Period, Probe, Protection, Retention, RetentionMode};
use crate::storage::{Generation, ObjectKey};
use anyhow::Result;
use std::sync::{Arc, Mutex};

const COMPLIANCE_30: &str = "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>\
     <Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule>\
     </ObjectLockConfiguration>";

/// A policy's denial, as `RustFS` and AWS S3 answer it.
const DENIED: (u16, &str) = (403, "AccessDenied");

/// How the provider answers each probe: the Object Lock configuration
/// (`None`: none, as the bucket answers), and a status and code for every
/// delete and for a PUT without `If-None-Match` (`None`: the bucket's own
/// answer).
#[derive(Clone, Copy, Default)]
struct Answers {
    lock: Option<(u16, &'static str)>,
    deletes: Option<(u16, &'static str)>,
    overwrite: Option<(u16, &'static str)>,
}

fn error((status, code): (u16, &'static str)) -> Answer {
    Reply::error(status, code).into()
}

/// What the probes find when the provider answers as `answers` says, and
/// the bucket they were sent to.
async fn found(answers: Answers) -> Result<(Protection, Mock)> {
    let (mock, store) = store().await?;
    mock.hook(move |request, _| {
        if request.query.contains_key("object-lock") {
            return answers.lock.map(|(code, body)| match code {
                200 => Reply::new(200).body(body).into(),
                _ => error((code, body)),
            });
        }
        match request.method.as_str() {
            "DELETE" => answers.deletes.map(error),
            "PUT" if !request.headers.contains_key("if-none-match") => answers.overwrite.map(error),
            _ => None,
        }
    });
    Ok((store.protection().await, mock))
}

/// The summary when a delete was accepted in every family and the PUT too.
const DELETED_ALL: &str = "WARNING: a delete at a new name under each of packs/, catalog-pieces/, \
     catalog-manifests/ and heads/ was accepted. The objects that are there were not tried. A PUT without the create-only condition at a new name under \
     .tmp/ was accepted. Whether this key can write over an object that is there was not tried.";

/// The summary when the deletes were refused and the PUT accepted.
const PUT_ONLY: &str = "the four deletes at new names were refused. The objects that are there, \
     and the marker, were not tried. A PUT without the create-only condition at a new name under \
     .tmp/ was accepted. Whether this key can write over an object that is there was not tried.";

/// The end of every lock line.
const VERSIONS_UNREAD: &str = "; the retention of each version is not read by this command";

/// A key that may delete is warned of, as an observation at the names
/// tried; each family is probed at a name of its own directory that no
/// object has, and nothing of the backup is touched.
#[tokio::test]
async fn keys_that_may_delete_are_warned_of() -> Result<()> {
    let (mock, store) = store().await?;
    let head = store.name(&ObjectKey::Head(Generation::new(1)?));
    mock.state().objects.insert(head.clone(), b"head".to_vec());
    let sent = Arc::new(Mutex::new(Vec::new()));
    let seen = sent.clone();
    mock.hook(move |request, _| {
        seen.lock()
            .map(|mut seen| seen.push(request.clone()))
            .ok()?;
        None
    });
    let found = store.protection().await;
    assert_eq!(found.lock, LockRead::Read(Lock::Off));
    assert!(
        found
            .deletes
            .iter()
            .all(|(_, probe)| *probe == Probe::Allowed)
    );
    assert_eq!(found.overwrite, Probe::Allowed);
    assert_eq!(found.summary().as_deref(), Some(DELETED_ALL));
    assert_eq!(
        found.delete_lines().first().map(String::as_str),
        Some("a delete at one new name under packs/ was ACCEPTED")
    );
    assert_eq!(
        found.overwrite_line(),
        "a PUT without the create-only condition at one new name under .tmp/ was ACCEPTED"
    );
    assert_eq!(found.left_behind().len(), 2);
    assert_eq!(
        found.versioning_words(),
        "not read (this check does not request bucket versioning)"
    );
    assert_eq!(mock.state().objects.get(&head), Some(&b"head".to_vec()));

    let sent = sent
        .lock()
        .map_err(|_| anyhow::anyhow!("poisoned"))?
        .clone();
    let deletes: Vec<&String> = sent
        .iter()
        .filter(|request| request.method == "DELETE")
        .map(|request| &request.key)
        .collect();
    assert_eq!(deletes.len(), FAMILIES.len());
    for (name, dir) in deletes.iter().zip(FAMILIES) {
        assert!(name.contains(&format!("/{dir}/")), "{name}");
        assert!(name.contains("/protection-"), "{name}");
    }
    let puts: Vec<_> = sent
        .iter()
        .filter(|request| request.method == "PUT")
        .collect();
    assert_eq!(puts.len(), 1);
    assert!(puts.iter().all(|put| {
        put.key.contains("/.tmp/probe-")
            && !put.headers.contains_key("if-none-match")
            && put.body == b"probe"
    }));
    Ok(())
}

/// One family that the keys may delete in is named alone, and two are
/// listed as a sentence lists them; a refused PUT is told as refused.
#[tokio::test]
async fn one_family_open_to_deletes_is_named() -> Result<()> {
    let (mock, store) = store().await?;
    mock.hook(|request, _| {
        (request.method == "DELETE" && !request.key.contains("/heads/")).then(|| error(DENIED))
    });
    let found = store.protection().await;
    assert_eq!(
        found.summary().as_deref(),
        Some(
            "WARNING: a delete at a new name under heads/ was accepted. The objects that are \
             there were not tried. A PUT without the \
             create-only condition at a new name under .tmp/ was accepted. Whether this key can \
             write over an object that is there was not tried."
        )
    );
    let two = Protection {
        lock: LockRead::Read(Lock::Off),
        deletes: FAMILIES
            .into_iter()
            .zip([
                Probe::Allowed,
                Probe::Refused,
                Probe::Refused,
                Probe::Allowed,
            ])
            .collect(),
        overwrite: Probe::Refused,
    };
    assert_eq!(
        two.summary().as_deref(),
        Some(
            "WARNING: a delete at a new name under each of packs/ and heads/ was accepted. The \
             objects that are there were not tried. The PUT \
             without the create-only condition at a new name under .tmp/ was refused."
        )
    );
    Ok(())
}

/// Only a 403 `AccessDenied` refuses a probe. Keys, a signature, a token
/// or a clock that are not taken, a missing bucket and a 404 are a probe
/// that could not be made, for a delete as for the PUT: no summary.
#[tokio::test]
async fn only_a_policy_denial_refuses_a_probe() -> Result<()> {
    for answer in [
        (403, "SignatureDoesNotMatch"),
        (403, "InvalidAccessKeyId"),
        (403, "ExpiredToken"),
        (400, "ExpiredToken"),
        (403, "RequestTimeTooSkewed"),
        (401, "Unauthorized"),
        (403, "Unknown"),
        (404, "NoSuchBucket"),
        (404, "NoSuchKey"),
    ] {
        for (deletes, overwrite) in [(answer, DENIED), (DENIED, answer)] {
            let (found, _) = found(Answers {
                deletes: Some(deletes),
                overwrite: Some(overwrite),
                ..Answers::default()
            })
            .await?;
            let failed = |probe: Probe| matches!(probe, Probe::Failed(_));
            assert!(
                found
                    .deletes
                    .iter()
                    .all(|(_, probe)| failed(*probe) == (deletes == answer)),
                "{answer:?}"
            );
            assert_eq!(failed(found.overwrite), overwrite == answer, "{answer:?}");
            assert_eq!(found.summary(), None, "{answer:?}");
        }
    }
    let (found, _) = found(Answers {
        deletes: Some(DENIED),
        overwrite: Some(DENIED),
        ..Answers::default()
    })
    .await?;
    assert!(
        found
            .deletes
            .iter()
            .all(|(_, probe)| *probe == Probe::Refused)
    );
    assert_eq!(found.overwrite, Probe::Refused);
    assert_eq!(found.left_behind(), [] as [String; 0]);
    Ok(())
}

/// A probe that could not be made may have taken effect if its answer was
/// lost, and the report says so.
#[tokio::test]
async fn a_probe_not_made_may_have_taken_effect() -> Result<()> {
    let (failed, _) = found(Answers {
        deletes: Some(DENIED),
        overwrite: Some((404, "NoSuchBucket")),
        ..Answers::default()
    })
    .await?;
    assert_eq!(
        failed.left_behind(),
        [
            "a probe that could not be made may still have taken effect if its answer was lost: \
          a delete marker at its new name on a versioned bucket, or a 5-byte object under .tmp/"
        ]
    );
    Ok(())
}

/// The default retention is told as what was read: the bucket's default,
/// with the retention of each version not read.
#[tokio::test]
async fn a_default_retention_is_told_as_a_default() -> Result<()> {
    let (found, _) = found(Answers {
        lock: Some((200, COMPLIANCE_30)),
        deletes: Some(DENIED),
        ..Answers::default()
    })
    .await?;
    assert_eq!(
        found.lock,
        LockRead::Read(Lock::On(Some(Retention {
            mode: RetentionMode::Compliance,
            period: Period::Days(30),
        })))
    );
    assert_eq!(
        found.lock_words(),
        format!("on, default retention COMPLIANCE, 30 days{VERSIONS_UNREAD}")
    );
    assert_eq!(found.versioning_words(), "on (Object Lock needs it)");
    assert_eq!(found.summary().as_deref(), Some(PUT_ONLY));
    Ok(())
}

/// Object Lock without a default retention is told as read, with no word
/// of what is locked.
#[tokio::test]
async fn a_lock_without_a_default_locks_nothing() -> Result<()> {
    let (found, _) = found(Answers {
        lock: Some((
            200,
            "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>\
             </ObjectLockConfiguration>",
        )),
        deletes: Some(DENIED),
        ..Answers::default()
    })
    .await?;
    assert_eq!(
        found.lock_words(),
        format!("on: no default retention was read{VERSIONS_UNREAD}")
    );
    Ok(())
}

/// The lock is refused only by a policy's denial; keys that are not taken
/// leave it not read for that reason.
#[tokio::test]
async fn an_unreadable_lock_is_not_read() -> Result<()> {
    let (refused, _) = found(Answers {
        lock: Some(DENIED),
        deletes: Some(DENIED),
        ..Answers::default()
    })
    .await?;
    assert_eq!(refused.lock, LockRead::Refused);
    assert_eq!(
        refused.lock_words(),
        format!("not read (this key may not read the bucket's settings){VERSIONS_UNREAD}")
    );
    let (unsigned, _) = found(Answers {
        lock: Some((403, "SignatureDoesNotMatch")),
        deletes: Some(DENIED),
        ..Answers::default()
    })
    .await?;
    assert_eq!(
        unsigned.lock,
        LockRead::Failed(Kind::NotAccepted(403, Some("SignatureDoesNotMatch")))
    );
    Ok(())
}

/// What each combination of [`every_combination_is_summed_up_as_observed`]
/// is summed up as: its whole summary, or none.
fn expected_summaries() -> [(
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
); 36] {
    const REFUSED: &str = "the four deletes at new names and the PUT without the create-only \
         condition at a new name under .tmp/ were refused. The objects that are there, and the \
         marker, were not tried.";
    const DELETED: &str = "WARNING: a delete at a new name under heads/ was accepted. The objects \
         that are there were not tried. The PUT without the \
         create-only condition at a new name under .tmp/ was refused.";
    const BOTH: &str = "WARNING: a delete at a new name under heads/ was accepted. The objects \
         that are there were not tried. A PUT without the \
         create-only condition at a new name under .tmp/ was accepted. Whether this key can \
         write over an object that is there was not tried.";
    [
        ("off", "refused", "refused", Some(REFUSED)),
        ("off", "refused", "accepted", Some(PUT_ONLY)),
        ("off", "refused", "failed", None),
        ("off", "accepted", "refused", Some(DELETED)),
        ("off", "accepted", "accepted", Some(BOTH)),
        ("off", "accepted", "failed", None),
        ("off", "failed", "refused", None),
        ("off", "failed", "accepted", None),
        ("off", "failed", "failed", None),
        ("none", "refused", "refused", Some(REFUSED)),
        ("none", "refused", "accepted", Some(PUT_ONLY)),
        ("none", "refused", "failed", None),
        ("none", "accepted", "refused", Some(DELETED)),
        ("none", "accepted", "accepted", Some(BOTH)),
        ("none", "accepted", "failed", None),
        ("none", "failed", "refused", None),
        ("none", "failed", "accepted", None),
        ("none", "failed", "failed", None),
        ("default", "refused", "refused", Some(REFUSED)),
        ("default", "refused", "accepted", Some(PUT_ONLY)),
        ("default", "refused", "failed", None),
        ("default", "accepted", "refused", Some(DELETED)),
        ("default", "accepted", "accepted", Some(BOTH)),
        ("default", "accepted", "failed", None),
        ("default", "failed", "refused", None),
        ("default", "failed", "accepted", None),
        ("default", "failed", "failed", None),
        ("unread", "refused", "refused", Some(REFUSED)),
        ("unread", "refused", "accepted", Some(PUT_ONLY)),
        ("unread", "refused", "failed", None),
        ("unread", "accepted", "refused", Some(DELETED)),
        ("unread", "accepted", "accepted", Some(BOTH)),
        ("unread", "accepted", "failed", None),
        ("unread", "failed", "refused", None),
        ("unread", "failed", "accepted", None),
        ("unread", "failed", "failed", None),
    ]
}

/// Every combination of a lock (off, on without a default, on with one, not
/// read), the delete probes (all refused, one accepted, one failed) and the
/// PUT (refused, accepted, failed): the summary each gives, the same
/// whatever the lock, none when a probe failed, never a word that speaks
/// for the objects that were not tried, and a lock line that always says
/// the retention of each version was not read.
#[test]
fn every_combination_is_summed_up_as_observed() -> Result<()> {
    let compliance = Lock::On(Some(Retention {
        mode: RetentionMode::Compliance,
        period: Period::Days(30),
    }));
    let locks = [
        ("off", LockRead::Read(Lock::Off)),
        ("none", LockRead::Read(Lock::On(None))),
        ("default", LockRead::Read(compliance)),
        ("unread", LockRead::Refused),
    ];
    let failed = Probe::Failed(Kind::Status(400, None));
    let deletes = [
        ("refused", [Probe::Refused; 4]),
        (
            "accepted",
            [
                Probe::Refused,
                Probe::Refused,
                Probe::Refused,
                Probe::Allowed,
            ],
        ),
        (
            "failed",
            [Probe::Refused, failed, Probe::Refused, Probe::Refused],
        ),
    ];
    let puts = [
        ("refused", Probe::Refused),
        ("accepted", Probe::Allowed),
        ("failed", failed),
    ];
    let expected = expected_summaries();
    let mut seen = 0;
    for (lock_name, lock) in locks {
        for (deletes_name, probes) in deletes {
            for (put_name, overwrite) in puts {
                let found = Protection {
                    lock,
                    deletes: FAMILIES.into_iter().zip(probes).collect(),
                    overwrite,
                };
                let want = expected
                    .iter()
                    .find(|(l, d, p, _)| (*l, *d, *p) == (lock_name, deletes_name, put_name))
                    .map(|(_, _, _, want)| *want);
                let Some(want) = want else {
                    anyhow::bail!("no row for {lock_name} {deletes_name} {put_name}");
                };
                let summary = found.summary();
                let case = format!("{lock_name} {deletes_name} {put_name}: {summary:?}");
                assert_eq!(summary.as_deref(), want, "{case}");
                assert!(found.lock_words().ends_with(VERSIONS_UNREAD), "{case}");
                let said = format!(
                    "{} {} {}",
                    summary.unwrap_or_default(),
                    found.lock_words(),
                    found.left_behind().join(" ")
                )
                .to_lowercase();
                for overclaim in [
                    "append-only",
                    "not protected",
                    "replace current objects",
                    "is not locked",
                    "kept as locked",
                    "could not write over",
                    "earlier version",
                    "all objects",
                    "allowed to delete",
                    " removes ",
                ] {
                    assert!(!said.contains(overclaim), "{case}: {overclaim}");
                }
                seen += 1;
            }
        }
    }
    assert_eq!(seen, expected.len());
    Ok(())
}
