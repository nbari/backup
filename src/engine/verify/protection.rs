//! `verify --protection`: what the keys of each S3 destination were allowed
//! to do there just now, at a few names (see [`S3Store::protection`]). It
//! reads the destinations from the catalog (the shared reader lock for a
//! moment, no writer lock, no mnemonic; the key cache when it is there) and
//! lets the catalog go before it sends a request. Before any probe it shows
//! that the keys work at that destination: the marker read whole, the one
//! on record when the key cache can tell (`destination::judge_marker`), of a
//! marker's length when it cannot. Where that read fails for any reason, no
//! probe is sent. A disk is not checked: what may be deleted there is the
//! OS's to say.

use super::open_catalog;
use crate::{
    engine::{
        destination::{MarkerVerdict, judge_marker},
        published::MARKER_LEN,
        wkey,
    },
    storage::{
        BlobStore, DestinationKind, Namespace, ObjectKey, OtherLength,
        retention::Retention,
        s3::{S3Store, open::config_file, protection::Protection, target::S3Target},
    },
    utils::tag::CatalogKey,
};
use anyhow::Result;
use std::path::Path;

/// What `verify --protection` found at each destination, in the order of
/// the catalog.
pub struct ProtectionReport {
    pub destinations: Vec<Protected>,
}

/// One destination, by its label, and what was found there.
pub struct Protected {
    pub label: String,
    /// The retention recorded for an S3 destination, as the catalog has it:
    /// told apart from the bucket's default, which the probes read.
    pub retention: Option<Retention>,
    pub found: Found,
}

/// How the marker was shown to be the destination's before the probes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MarkerRead {
    /// Read whole and judged with the key cache: the one on record.
    OnRecord,
    /// Read whole, of a marker's length; not judged, for want of a usable
    /// key cache (why, when there is one that could not be read).
    OfItsLength(Option<String>),
}

pub enum Found {
    /// The marker was read, and the probes were sent.
    S3(MarkerRead, Protection),
    /// A disk: not checked.
    Disk,
    /// At no place: not checked.
    Detached,
    /// An S3 destination that was never enrolled: what is there is not
    /// known to be the backup's, and nothing is sent there.
    NotEnrolled,
    /// The store could not be opened: why.
    Unopened(String),
    /// The marker could not be read with these keys, and no probe was sent:
    /// why.
    Unread(String),
    /// The marker read is not the one on record, and no probe was sent: why.
    NotOnRecord(String),
}

impl Found {
    /// Whether the destination could not be checked: a probe that could not
    /// be made, a store not opened, a marker not read or not on record.
    #[must_use]
    pub fn not_checked(&self) -> bool {
        match self {
            Self::S3(_, found) => found.summary().is_none(),
            Self::Unopened(_) | Self::Unread(_) | Self::NotOnRecord(_) => true,
            Self::Disk | Self::Detached | Self::NotEnrolled => false,
        }
    }
}

/// Probe each S3 destination of the backup `name`.
///
/// # Errors
/// Returns an error if the backup is missing or its catalog cannot be read.
/// What a probe finds, a failure included, is in the report.
pub async fn protection(config_dir: &Path, name: &str) -> Result<ProtectionReport> {
    let (catalog, _) = open_catalog(config_dir, name, None)?;
    let public_key = catalog.public_key()?;
    let namespace = Namespace::of(&public_key);
    let configured = catalog.destinations()?;
    drop(catalog);
    // The catalog key from the key cache, which is never asked for: none
    // when there is none, or why it could not be read.
    let key = wkey::load_keys(config_dir, name, &public_key)
        .map(|keys| keys.map(|keys| keys.catalog_key))
        .map_err(|err| format!("{err:#}"));
    let mut destinations = Vec::with_capacity(configured.len());
    for destination in configured {
        let found = match (destination.kind, destination.ident) {
            (DestinationKind::Filesystem, _) => Found::Disk,
            (DestinationKind::Detached, _) => Found::Detached,
            (DestinationKind::S3, None) => Found::NotEnrolled,
            (DestinationKind::S3, Some(ident)) => match S3Target::parse(&destination.target) {
                Err(err) => Found::Unopened(format!("its target is not a valid S3 target: {err}")),
                Ok(target) => match S3Store::open(&target, &namespace, &config_file()) {
                    Ok(store) => probed(&store, ident, &key).await,
                    Err(err) => Found::Unopened(err.to_string()),
                },
            },
        };
        destinations.push(Protected {
            label: destination.label(),
            retention: destination.retention,
            found,
        });
    }
    Ok(ProtectionReport { destinations })
}

/// The marker of `store` read whole and judged with `key` when there is
/// one; then, and only then, the probes.
async fn probed(
    store: &S3Store,
    ident: [u8; 16],
    key: &Result<Option<CatalogKey>, String>,
) -> Found {
    let len = u64::try_from(MARKER_LEN).unwrap_or(u64::MAX);
    let bytes = match store.get_whole(&ObjectKey::Marker, len).await {
        Ok(bytes) => bytes,
        Err(err) if err.is::<OtherLength>() => {
            return Found::NotOnRecord(format!(
                "its marker is of another length than a marker: {err:#}"
            ));
        }
        Err(err) => return Found::Unread(format!("{err:#}")),
    };
    let read = match key {
        Ok(Some(key)) => match judge_marker(key, ident, &bytes) {
            MarkerVerdict::Same => MarkerRead::OnRecord,
            MarkerVerdict::NotThisBackup(err) => {
                return Found::NotOnRecord(format!(
                    "its marker is not one of this backup: {err:#}"
                ));
            }
            MarkerVerdict::Another => {
                return Found::NotOnRecord(
                    "its marker is that of another destination of this backup".to_string(),
                );
            }
        },
        Ok(None) => MarkerRead::OfItsLength(None),
        Err(why) => MarkerRead::OfItsLength(Some(why.clone())),
    };
    Found::S3(read, store.protection().await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{
            create::{CreateBackupRequest, created},
            testing::TempRoot,
        },
        storage::s3::{mock, protection::Probe},
    };
    use std::{
        fs,
        path::PathBuf,
        sync::{Arc, Mutex},
    };

    /// A backup `t` in a fresh configuration directory, with a disk and a
    /// prefix of the shared mock bucket: the configuration directory and the
    /// prefix.
    fn backup(tmp: &TempRoot) -> Result<(PathBuf, String)> {
        let (cfg, src, disk) = (
            tmp.path().join("cfg"),
            tmp.path().join("src"),
            tmp.path().join("disk"),
        );
        crate::engine::create::make_config_dir(&cfg)?;
        for dir in [&src, &disk] {
            fs::create_dir_all(dir)?;
        }
        let prefix = format!("p{:016x}", rand::random::<u64>());
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![
                disk.to_string_lossy().into_owned(),
                format!("s3://mock/bucket/{prefix}"),
            ],
        })?;
        Ok((cfg, prefix))
    }

    /// The requests under `prefix` from now on, as `METHOD key`; each is
    /// answered as `answer` says (`None`: as the bucket answers).
    fn answered(
        prefix: &str,
        answer: impl Fn(&mock::Request) -> Option<mock::Answer> + Send + Sync + 'static,
    ) -> Arc<Mutex<Vec<String>>> {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let seen = sent.clone();
        let ours = format!("{prefix}/");
        mock::shared().0.add_hook(move |request, _| {
            if !request.key.starts_with(&ours) {
                return None;
            }
            seen.lock()
                .map(|mut seen| seen.push(format!("{} {}", request.method, request.key)))
                .ok()?;
            answer(request)
        });
        sent
    }

    fn probes_sent(sent: &Arc<Mutex<Vec<String>>>) -> usize {
        sent.lock().map_or(usize::MAX, |sent| {
            sent.iter()
                .filter(|line| line.starts_with("DELETE ") || line.starts_with("PUT "))
                .count()
        })
    }

    /// A backup with a disk and an S3 destination whose key is refused
    /// every delete and unconditional PUT: the disk is not checked, the marker is read
    /// whole and judged with the key cache before the probes, every probe is
    /// refused, and neither destination is a failure.
    #[tokio::test]
    async fn each_destination_is_told_and_a_disk_is_not_checked() -> Result<()> {
        let tmp = TempRoot::new()?;
        let (cfg, prefix) = backup(&tmp)?;
        answered(&prefix, |request| {
            let unconditional = request.method == "PUT"
                && !request.headers.contains_key("if-none-match")
                && !request.query.contains_key("uploadId");
            (request.method == "DELETE" || unconditional)
                .then(|| mock::Reply::error(403, "AccessDenied").into())
        });

        let report = protection(&cfg, "t").await?;
        let [disk_found, bucket] = report.destinations.as_slice() else {
            anyhow::bail!("not two destinations");
        };
        assert!(matches!(disk_found.found, Found::Disk) && !disk_found.found.not_checked());
        let Found::S3(marker, found) = &bucket.found else {
            anyhow::bail!("the bucket was not probed");
        };
        assert_eq!(*marker, MarkerRead::OnRecord);
        assert!(
            found
                .deletes
                .iter()
                .all(|(_, probe)| *probe == Probe::Refused)
        );
        assert_eq!(found.overwrite, Probe::Refused);
        assert!(!bucket.found.not_checked());

        // Without the key cache the marker is read, and only its length told.
        fs::remove_file(wkey::wkey_path(&cfg, "t"))?;
        let report = protection(&cfg, "t").await?;
        assert!(matches!(
            report.destinations.get(1).map(|bucket| &bucket.found),
            Some(Found::S3(MarkerRead::OfItsLength(None), _))
        ));
        assert!(protection(&cfg, "missing").await.is_err());
        Ok(())
    }

    /// Keys the provider does not take (a wrong secret) cannot read the
    /// marker: the destination could not be checked, and no probe is sent.
    #[tokio::test]
    async fn keys_that_cannot_read_the_marker_send_no_probe() -> Result<()> {
        let tmp = TempRoot::new()?;
        let (cfg, prefix) = backup(&tmp)?;
        let sent = answered(&prefix, |_| {
            Some(mock::Reply::error(403, "SignatureDoesNotMatch").into())
        });
        let report = protection(&cfg, "t").await?;
        let found = report.destinations.get(1).map(|bucket| &bucket.found);
        assert!(matches!(found, Some(Found::Unread(_))));
        assert!(found.is_some_and(Found::not_checked));
        assert_eq!(probes_sent(&sent), 0);
        Ok(())
    }

    /// A marker that is not the one on record (here other bytes of a
    /// marker's length in its place) is not checked further: no probe is
    /// sent.
    #[tokio::test]
    async fn a_marker_not_on_record_sends_no_probe() -> Result<()> {
        let tmp = TempRoot::new()?;
        let (cfg, prefix) = backup(&tmp)?;
        {
            let mut state = mock::shared().0.state();
            let marker = state
                .objects
                .keys()
                .find(|name| {
                    name.starts_with(&format!("{prefix}/")) && name.ends_with("/destination")
                })
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("no marker in the bucket"))?;
            state.objects.insert(marker, vec![7_u8; MARKER_LEN]);
        }
        let sent = answered(&prefix, |_| None);
        let report = protection(&cfg, "t").await?;
        let found = report.destinations.get(1).map(|bucket| &bucket.found);
        assert!(matches!(found, Some(Found::NotOnRecord(_))));
        assert_eq!(probes_sent(&sent), 0);
        Ok(())
    }
}
