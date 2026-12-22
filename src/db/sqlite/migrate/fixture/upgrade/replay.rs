//! Only the live catalog moves. Recovery reads the addresses in the publication.

use super::{UPGRADE, compare, data, replace};
use crate::{engine::testing::tree, storage::s3::mock};
use anyhow::{Context as _, Result};
use rusqlite::{Connection, params};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    io::Write as _,
    os::unix::fs::DirBuilderExt as _,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

#[derive(Deserialize)]
pub(super) struct Capture {
    pub(super) destinations: [Site; 2],
    pub(super) source_hex: String,
    pub(super) reference: String,
    modified: u64,
}

#[derive(Deserialize)]
pub(super) struct Site {
    pub(super) id: i64,
    pub(super) target: String,
    namespace: String,
    pub(super) heads: Vec<Publication>,
    kind: String,
}

#[derive(Deserialize)]
pub(super) struct Publication {
    pub(super) generation: u64,
    pub(super) image_commitment: String,
}

impl Capture {
    pub(super) fn read() -> Result<Self> {
        let capture: Self = serde_json::from_slice(&fs::read(data().join("address.json"))?)?;
        let [disk, remote] = &capture.destinations;
        assert_eq!(disk.kind, "filesystem");
        assert_eq!(remote.kind, "s3");
        // The loopback bucket lists all its objects at this fixed time.
        assert_eq!(capture.modified, 1_796_083_200);
        Ok(capture)
    }

    fn put(&self, from: &Path, to: &Path) -> Result<()> {
        let time = SystemTime::UNIX_EPOCH + Duration::from_secs(self.modified);
        for (name, bytes) in tree(from)? {
            let path = to.join(name);
            fs::create_dir_all(path.parent().context("object directory")?)?;
            let mut file = fs::File::create_new(path)?;
            file.write_all(&bytes)?;
            file.set_modified(time)?;
        }
        Ok(())
    }

    pub(super) fn disk(&self, target: &Path) -> Result<()> {
        let [site, _] = &self.destinations;
        self.put(&site.current(), &target.join(&site.namespace))
    }

    pub(super) fn relocate(
        &self,
        cfg: &Path,
        original: &Path,
        mut listing: String,
    ) -> Result<String> {
        let path = cfg.join("t.db");
        fs::copy(original, &path)?;
        let state = cfg.join(".t.publish");
        fs::DirBuilder::new().mode(0o700).create(&state)?;
        self.put(&data().join(".t.publish"), &state)?;
        let disk = cfg.join("disk");
        let remote = format!("s3://mock/bucket/upgrade-{:016x}", rand::random::<u64>());
        let targets = [disk.to_str().context("disk target")?, &remote];
        let db = Connection::open(&path)?;
        for (site, target) in self.destinations.iter().zip(targets) {
            assert_eq!(
                db.execute(
                    "UPDATE Destinations SET target=? WHERE dest_id=? AND target=?",
                    params![target, site.id, site.target],
                )?,
                1
            );
            let row = format!("  {} {:?} ", site.id, site.kind);
            replace(
                &mut listing,
                &format!("{row}{:?}", site.target),
                &format!("{row}{target:?}"),
            )?;
        }
        drop(db);
        compare(&path, &listing, UPGRADE)?;
        Ok(remote)
    }
}

impl Site {
    fn current(&self) -> PathBuf {
        data().join("current").join(self.id.to_string())
    }

    pub(super) fn serve(&self, target: &str) -> Result<Remote> {
        let prefix = target
            .strip_prefix("s3://mock/bucket/")
            .context("loopback target")?;
        let prefix = format!("{prefix}/{}/", self.namespace);
        let objects = tree(&self.current())?;
        let mut state = mock::shared().0.state();
        anyhow::ensure!(
            !state.objects.keys().any(|key| key.starts_with(&prefix)),
            "loopback prefix already in use"
        );
        for (name, bytes) in objects {
            let name = name.to_str().context("object key")?;
            state.objects.insert(format!("{prefix}{name}"), bytes);
        }
        Ok(Remote(prefix))
    }
}

pub(super) struct Remote(String);

impl Remote {
    pub(super) fn objects(&self) -> BTreeMap<String, Vec<u8>> {
        mock::shared()
            .0
            .state()
            .objects
            .iter()
            .filter(|(key, _)| key.starts_with(&self.0))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        mock::shared()
            .0
            .state()
            .objects
            .retain(|key, _| !key.starts_with(&self.0));
    }
}
