//! Compare with the capture's observations of the source, never a previous restore.

use super::{SqliteCatalog, data, replay::Capture};
use crate::engine::{
    restore::{RestoreOptions, RestoreReport, Selection, restore, select_in},
    testing::{REFUSED_NAME, check_name},
    view::Reading,
};
use anyhow::{Context as _, Result};
use bip39::Mnemonic;
use rustix::process::{getegid, geteuid, getgroups};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs, io,
    os::unix::{ffi::OsStrExt as _, fs::MetadataExt as _},
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
struct Entry {
    kind: String,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: (i64, i64),
    bytes_hex: String,
    links: Vec<String>,
}

type Tree = BTreeMap<String, Entry>;

const BYTE_NAME: &[u8] = b"name-\xff";

// Test the volume we actually restore into. A failed cleanup, even with
// EILSEQ, is not evidence that the volume refuses the name.
fn accepts_byte_names(into: &Path) -> io::Result<bool> {
    let name = OsStr::from_bytes(BYTE_NAME);
    let path = into.join(name);
    match check_name(name).and_then(|()| fs::File::create_new(&path)) {
        Ok(file) => {
            drop(file);
            fs::remove_file(path)?;
            Ok(true)
        }
        Err(err) if err.raw_os_error() == Some(libc::EILSEQ) => Ok(false),
        Err(err) => Err(err),
    }
}

fn recorded_owners(
    catalog: &SqliteCatalog,
    version: i64,
    source: &Path,
) -> Result<BTreeMap<String, (u32, u32)>> {
    let files = catalog.restore_entries(version)?;
    let others = catalog.other_entries(version)?;
    let entries = files
        .iter()
        .map(|e| (&e.path, e.attributes))
        .chain(others.iter().map(|e| (&e.path, e.attributes)));
    let mut owners = BTreeMap::new();
    for (path, attr) in entries {
        let name = hex::encode(path.strip_prefix(source)?.as_os_str().as_bytes());
        assert!(owners.insert(name, (attr.uid, attr.gid)).is_none());
    }
    Ok(owners)
}

fn applied_owner(entry: &Entry, default_group: u32) -> Result<(u32, u32)> {
    let user = geteuid();
    if user.is_root() {
        return Ok((entry.uid, entry.gid));
    }
    // Non-root keeps its own UID and can give the recorded group only
    // when a member. Otherwise the group is the one new files inherit.
    let member = getegid().as_raw() == entry.gid
        || getgroups()?.iter().any(|group| group.as_raw() == entry.gid);
    Ok((
        user.as_raw(),
        if member { entry.gid } else { default_group },
    ))
}

fn check_tree(into: &Path, source: &Path, expected: &Tree) -> Result<()> {
    let mut root = into.to_owned();
    for component in source.strip_prefix("/")? {
        let children = fs::read_dir(&root)?
            .map(|e| e.map(|e| e.file_name()))
            .collect::<std::io::Result<Vec<_>>>()?;
        assert_eq!(children, [component]);
        root.push(component);
        assert!(root.symlink_metadata()?.is_dir());
    }
    let group = into.metadata()?.gid();
    let mut files = BTreeMap::<_, Vec<String>>::new();
    let mut pending = vec![PathBuf::new()];
    let mut seen = 0;
    while let Some(relative) = pending.pop() {
        let name = hex::encode(relative.as_os_str().as_bytes());
        let entry = expected
            .get(&name)
            .with_context(|| format!("unexpected name {name}"))?;
        let path = root.join(&relative);
        let m = path.symlink_metadata()?;
        assert_eq!((m.uid(), m.gid()), applied_owner(entry, group)?, "{name}");
        assert_eq!(m.mode() & 0o7777, entry.mode, "{name}");
        assert_eq!((m.mtime(), m.mtime_nsec()), entry.mtime, "{name}");
        let bytes = match entry.kind.as_str() {
            "dir" => {
                assert!(m.is_dir(), "{name}");
                for child in fs::read_dir(path)? {
                    pending.push(relative.join(child?.file_name()));
                }
                Vec::new()
            }
            "symlink" => {
                assert!(m.is_symlink(), "{name}");
                fs::read_link(path)?.as_os_str().as_bytes().to_vec()
            }
            "file" => {
                assert!(m.is_file(), "{name}");
                assert_eq!(
                    usize::try_from(m.nlink())?,
                    entry.links.len().max(1),
                    "{name}"
                );
                files
                    .entry((m.dev(), m.ino()))
                    .or_default()
                    .push(name.clone());
                fs::read(path)?
            }
            kind => anyhow::bail!("unexpected kind {kind}"),
        };
        assert_eq!(hex::encode(bytes), entry.bytes_hex, "{name}");
        seen += 1;
    }
    assert_eq!(seen, expected.len());
    for names in files.values_mut() {
        names.sort();
        for name in names.iter() {
            let entry = expected.get(name).context("file")?;
            if names.len() == 1 {
                assert!(entry.links.is_empty(), "{name}");
            } else {
                assert_eq!(&entry.links, names, "{name}");
            }
        }
    }
    Ok(())
}

impl Capture {
    pub(super) async fn restore(&self, cfg: &Path, version: i64, phrase: &str) -> Result<()> {
        self.saved_snapshot(version)?.restore(cfg, phrase).await
    }

    pub(super) fn saved_snapshot(&self, version: i64) -> Result<Snapshot> {
        let source = hex::decode(&self.source_hex)?;
        Ok(Snapshot {
            source: PathBuf::from(OsStr::from_bytes(&source)),
            version,
            entries: serde_json::from_slice(&fs::read(data().join(format!("{version}.json")))?)?,
        })
    }
}

pub(super) struct Snapshot {
    source: PathBuf,
    version: i64,
    entries: Tree,
}

impl Snapshot {
    pub(super) fn new_source(root: &Path) -> Result<Self> {
        let mut entries = Tree::new();
        for (name, kind) in [("", "dir"), ("new", "file")] {
            let path = root.join(name);
            let m = path.symlink_metadata()?;
            entries.insert(
                hex::encode(name),
                Entry {
                    kind: kind.into(),
                    mode: m.mode() & 0o7777,
                    uid: m.uid(),
                    gid: m.gid(),
                    mtime: (m.mtime(), m.mtime_nsec()),
                    bytes_hex: if m.is_file() {
                        hex::encode(fs::read(path)?)
                    } else {
                        String::new()
                    },
                    links: Vec::new(),
                },
            );
        }
        Ok(Self {
            source: root.to_owned(),
            version: 7,
            entries,
        })
    }

    pub(super) async fn restore(self, cfg: &Path, phrase: &str) -> Result<()> {
        let catalog = SqliteCatalog::open_to_read(&cfg.join("t.db"))?;
        let mnemonic = Mnemonic::parse(phrase)?;
        self.restore_with(cfg, catalog, async |selection, options| {
            restore(selection, &mnemonic, options).await
        })
        .await
    }

    pub(super) async fn restore_with(
        self,
        cfg: &Path,
        catalog: SqliteCatalog,
        restore: impl AsyncFnOnce(Selection, &RestoreOptions) -> Result<RestoreReport>,
    ) -> Result<()> {
        let source = self.source.as_path();
        let version = self.version;
        let mut expected = self.entries;
        let owners = recorded_owners(&catalog, version, source)?;
        assert_eq!(owners.len(), expected.len());
        for (name, entry) in &expected {
            assert_eq!(owners.get(name), Some(&(entry.uid, entry.gid)), "{name}");
        }
        let selection = select_in(catalog, cfg, "t", None, Some(version), Reading::AsListed)?
            .context("missing version")?;
        assert_eq!(selection.entry_count(), expected.len());
        let into = tempfile::tempdir()?;
        let byte_names = accepts_byte_names(into.path())?;
        let report = restore(
            selection,
            &RestoreOptions {
                into: into.path().to_owned(),
                overwrite: false,
                wider_modes: false,
                temp_dir: None,
            },
        )
        .await?;
        assert_eq!(report.version, version);
        let relative = Path::new("sub").join(OsStr::from_bytes(BYTE_NAME));
        let byte_name = hex::encode(relative.as_os_str().as_bytes());
        if byte_names || !expected.contains_key(&byte_name) {
            assert!(report.is_complete(), "{report:?}");
        } else {
            let [(path, reason)] = report.failed.as_slice() else {
                anyhow::bail!("expected one refused name: {report:?}");
            };
            assert_eq!(path, &source.join(&relative));
            // The lookup can fail directly, or the final rename can add context.
            let refusal = io::Error::from_raw_os_error(libc::EILSEQ);
            assert!(reason.ends_with(&refusal.to_string()), "{reason}");
            assert!(!report.is_complete(), "{report:?}");
            assert!(
                report.existing.is_empty() && report.left_behind.is_empty(),
                "{report:?}"
            );
            assert!(report.left_out.is_empty(), "{report:?}");
            assert_eq!(report.restored + 1, report.selected);
            assert_eq!(report.others_made, report.others_selected);
            expected.remove(&byte_name).context("missing byte name")?;
        }
        check_tree(into.path(), source, &expected)
    }
}

#[tokio::test(flavor = "current_thread")]
async fn release_051_reports_only_the_unrepresentable_name() -> Result<()> {
    let _formats = super::test_formats(super::UPGRADE);
    let (original, listing) =
        super::migrated(&data().join("t.db"), super::UPGRADE, super::CHANGES)?;
    let capture = Capture::read()?;
    let cfg = super::temp_config()?;
    capture.relocate(
        cfg.path(),
        (&original.path().join("t.db"), listing),
        super::Bucket::Shared,
    )?;
    capture.disk(&cfg.path().join("disk"))?;
    REFUSED_NAME
        .scope(
            OsStr::from_bytes(BYTE_NAME),
            capture.restore(cfg.path(), 2, super::FOUNDING_PHRASE),
        )
        .await
}
