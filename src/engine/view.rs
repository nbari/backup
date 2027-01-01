//! Render the backed-up file tree of a snapshot.
//!
//! Surfaces the versioned metadata (`SqliteCatalog::view_entries`) as a
//! directory tree so a user can browse what a backup contains before restoring.
//! Files carry their stable id (`Entries.entry_id`) for addressing; directories
//! are navigated by path. Tree construction is pure and unit-tested here; the
//! CLI action only prints.

use crate::db::sqlite::history::{LABEL_LIMIT, VersionRequest, unknown_label};
use crate::{
    db::sqlite::{DestinationSeal, SqliteCatalog, ViewEntry},
    utils::format::{escaped_path, unescaped_path},
};
use anyhow::{Result, anyhow};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    os::unix::ffi::OsStrExt,
    path::{Component, Path, PathBuf},
};

/// A point-in-time snapshot of the files tracked by a backup.
pub struct Snapshot {
    pub version: i64,
    pub timestamp: Option<i64>,
    pub history: Option<crate::db::sqlite::VersionDetails>,
    pub entries: Vec<ViewEntry>,
    /// For each configured destination, whether it holds this version in full.
    pub seals: Vec<DestinationSeal>,
    /// The directory listed, as the backup has it: the one typed, or the one
    /// its escapes spell (see [`path_named`]).
    pub root: Option<PathBuf>,
}

/// How a `view` target addresses the snapshot.
#[derive(Debug, Eq, PartialEq)]
pub enum ViewTarget {
    /// A file id (`Entries.entry_id`).
    Id(i64),
    /// A directory path to drill into.
    Path(PathBuf),
}

/// A node in the backed-up file tree.
///
/// Children are keyed by their exact name, so names that would look alike once
/// decoded stay separate entries; text is made only when a line is rendered.
#[derive(Debug, Default)]
pub struct TreeNode {
    children: BTreeMap<OsString, TreeNode>,
    is_file: bool,
    torn: bool,
    /// File id (`entry_id`) for leaf files; `None` for directories.
    id: Option<i64>,
    /// Number of file leaves contained anywhere beneath this node.
    file_count: usize,
}

/// Classify a `view` target argument as a file id or a directory path.
///
/// Accepts `7` or `#7` for ids and an absolute path (`/home/user`) for drill-down.
/// A path is taken as the bytes it was typed with, valid UTF-8 or not.
///
/// # Errors
/// Returns an error if the argument is neither a numeric id nor an absolute path.
pub fn parse_target(raw: &OsStr) -> Result<ViewTarget> {
    if raw.as_bytes().starts_with(b"/") {
        return Ok(ViewTarget::Path(PathBuf::from(raw)));
    }

    if let Some(text) = raw.to_str() {
        let digits = text.strip_prefix('#').unwrap_or(text);
        if let Ok(id) = digits.parse::<i64>() {
            return Ok(ViewTarget::Id(id));
        }
    }

    Err(anyhow!(
        "expected a numeric id (e.g. 7 or #7) or an absolute path (e.g. /home/user); got \"{}\"",
        escaped_path(Path::new(raw))
    ))
}

/// How a path typed for `view` or `restore` is read.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Reading {
    /// As typed, or as a listing spells it (see [`path_named`]).
    #[default]
    AsListed,
    /// As its bytes alone (`--literal`).
    Literal,
}

impl Reading {
    /// `Literal` when `literal`, `AsListed` otherwise.
    #[must_use]
    pub fn from_literal(literal: bool) -> Self {
        if literal {
            Self::Literal
        } else {
            Self::AsListed
        }
    }
}

/// The path of the backup that the path `typed` names. A path is taken as
/// typed, bytes and all; one with a backslash may also be the spelling that
/// [`escaped_path`] gives (`\xE9`, `\\`), which a listing or a message
/// printed. `has` tells whether the backup has something at a path. The
/// path as typed is taken when it has something or when its escapes spell
/// nothing; the path its escapes spell when only that one has something.
///
/// # Errors
/// Returns an error if both have something (two entries answer, and neither is
/// guessed: both are shown), if `typed` has nothing and its escapes are
/// malformed (what is wrong is told), or if `has` fails. Read
/// [`Reading::Literal`], `typed` is the path, as its bytes have it.
pub fn path_named(
    typed: &Path,
    reading: Reading,
    has: impl Fn(&Path) -> Result<bool>,
) -> Result<PathBuf> {
    if reading == Reading::Literal {
        return Ok(typed.to_path_buf());
    }
    let spelled = match unescaped_path(typed.as_os_str()) {
        Ok(None) => return Ok(typed.to_path_buf()),
        Ok(Some(spelled)) if spelled == typed => return Ok(spelled),
        Ok(Some(spelled)) => spelled,
        Err(wrong) => {
            return if has(typed)? {
                Ok(typed.to_path_buf())
            } else {
                Err(anyhow!(
                    "Nothing is at {} as typed, and it is not a path as listings spell one: \
                     {wrong}",
                    escaped_path(typed)
                ))
            };
        }
    };
    match (has(typed)?, has(&spelled)?) {
        (true, true) => Err(anyhow!(
            "Two entries answer to the path given: {}, whose name has the characters as \
             they were typed, and {}, which they spell as a listing does. Nothing was \
             chosen: give the path of the one meant with --literal, as its raw bytes \
             ($'…' in bash or zsh), which takes it as those bytes alone, or, for a file, \
             give its id",
            escaped_path(typed),
            escaped_path(&spelled)
        )),
        (false, true) => Ok(spelled),
        (true | false, false) => Ok(typed.to_path_buf()),
    }
}

/// Load a snapshot for a backup, optionally scoped to a directory subtree.
///
/// Returns `Ok(None)` when the backup exists but has no recorded versions yet.
///
/// # Errors
/// Returns an error if the backup database is missing or cannot be read, or if
/// `version` is not a completed version of the backup.
pub fn load_snapshot(
    config_dir: &Path,
    name: &str,
    version: impl Into<VersionRequest>,
    root: Option<(&Path, Reading)>,
) -> Result<Option<Snapshot>> {
    let Some((catalog, version)) = open_at_version(config_dir, name, version)? else {
        return Ok(None);
    };

    Ok(Some(snapshot_in(&catalog, version, root)?))
}

pub(crate) fn snapshot_in(
    catalog: &SqliteCatalog,
    version: i64,
    root: Option<(&Path, Reading)>,
) -> Result<Snapshot> {
    let root = root
        .map(|(typed, reading)| {
            path_named(typed, reading, |path| {
                Ok(!catalog.view_entries(version, Some(path))?.is_empty())
            })
        })
        .transpose()?;
    let entries = catalog.view_entries(version, root.as_deref())?;
    let history = catalog.version_details(version)?;
    let timestamp = history
        .as_ref()
        .map(|row| row.as_of.unwrap_or(row.completed_at));
    let seals = catalog.version_seals(version)?;

    Ok(Snapshot {
        version,
        timestamp,
        history,
        entries,
        seals,
        root,
    })
}

/// List only the names authenticated by a browse credential. A names image
/// contains neither destination holdings nor any path to a usable pack key.
pub(crate) fn browse_snapshot(
    names: &crate::format1::image::NamesImage,
    wanted: impl Into<VersionRequest>,
    scope: Option<(&Path, Reading)>,
    file_id: Option<i64>,
) -> Result<Snapshot> {
    use anyhow::Context as _;
    let wanted = wanted.into();
    let mut selected = None;
    let mut known = std::collections::VecDeque::new();
    for version in names.versions()?.rows() {
        let version = version?;
        if version.completed_at.is_none() {
            continue;
        }
        match &wanted {
            VersionRequest::Latest => selected = Some(version),
            VersionRequest::Number(id) if *id != version.id => {}
            VersionRequest::Label(text) if version.label.as_ref() != Some(text) => {
                if let Some(label) = version.label {
                    if known.len() == LABEL_LIMIT {
                        known.pop_back();
                    }
                    known.push_front(label);
                }
            }
            VersionRequest::Number(_) | VersionRequest::Label(_) => {
                selected = Some(version);
                break;
            }
        }
    }
    if selected.is_none()
        && let VersionRequest::Label(text) = wanted
    {
        return Err(unknown_label(&text, known.into_iter()));
    }
    let v = selected.context("The names image has no such completed version")?;
    let mut entries = Vec::new();
    for item in names.entries(v.id)?.rows() {
        let item = item?;
        if item.kind == "file" && file_id.is_none_or(|id| id == item.id) {
            entries.push(ViewEntry {
                id: item.id,
                path: item.path,
                state: item.state,
                torn: matches!(item.state, 1 | 3),
                size: i64::try_from(item.size.context("File has no size")?)?,
            });
            if file_id.is_some() {
                break;
            }
        }
    }
    let root = scope
        .map(|(typed, reading)| {
            path_named(typed, reading, |path| {
                Ok(entries
                    .iter()
                    .any(|e| e.path.parent().is_some_and(|p| p.starts_with(path))))
            })
        })
        .transpose()?;
    if let Some(path) = &root {
        entries.retain(|e| e.path.parent().is_some_and(|p| p.starts_with(path)));
    }
    let timestamp = v.effective_time();
    Ok(Snapshot {
        version: v.id,
        timestamp,
        history: Some(crate::db::sqlite::VersionDetails {
            started_at: v.started_at,
            scanned_at: v.scanned_at.context("Completed version not scanned")?,
            completed_at: v.completed_at.context("Version not completed")?,
            as_of: v.as_of,
            label: v.label,
            pinned: v.pinned,
            system: v.system,
            files_read: v.files_read.try_into()?,
            files_carried: v.files_carried.try_into()?,
            files_unread: v.files_unread.try_into()?,
            files_torn: v.files_torn.try_into()?,
            meta_omitted: v.meta_omitted.try_into()?,
        }),
        entries,
        seals: Vec::new(),
        root,
    })
}

/// Whether each configured destination holds all the data of a version and
/// has a published catalog that can restore it. `version` defaults to the
/// latest completed one.
///
/// Returns `Ok(None)` when the backup has no completed version yet, otherwise
/// the resolved version with the state of each destination.
///
/// # Errors
/// Returns an error if the backup database is missing or cannot be read, or if
/// `version` is not a completed version of the backup.
pub fn version_seals(
    config_dir: &Path,
    name: &str,
    version: Option<i64>,
) -> Result<Option<(i64, Vec<DestinationSeal>)>> {
    let Some((catalog, version)) = open_at_version(config_dir, name, version)? else {
        return Ok(None);
    };

    Ok(Some((version, catalog.version_seals(version)?)))
}

/// Resolve a file id to its full path at a version.
///
/// Returns `Ok(None)` when the backup has no recorded versions. Otherwise returns
/// the resolved version paired with the file's path, or `None` for that path when
/// no file with the id is active at that version.
///
/// # Errors
/// Returns an error if the backup database is missing or cannot be read, or if
/// `version` is not a completed version of the backup.
pub fn resolve_file(
    config_dir: &Path,
    name: &str,
    version: Option<i64>,
    id: i64,
) -> Result<Option<(i64, Option<PathBuf>)>> {
    Ok(resolve_entry(config_dir, name, version, id)?
        .map(|(version, entry)| (version, entry.map(|entry| entry.path))))
}

pub(crate) fn resolve_entry(
    config_dir: &Path,
    name: &str,
    version: impl Into<VersionRequest>,
    id: i64,
) -> Result<Option<(i64, Option<ViewEntry>)>> {
    let Some((catalog, version)) = open_at_version(config_dir, name, version)? else {
        return Ok(None);
    };
    Ok(Some((version, catalog.view_entry_at_version(id, version)?)))
}

/// Build a tree from snapshot entries; leaf files keep their id.
#[must_use]
pub fn build_tree(entries: &[ViewEntry]) -> TreeNode {
    let mut root = TreeNode::default();

    for entry in entries {
        let mut node = &mut root;
        for component in path_segments(&entry.path) {
            node = node.children.entry(component).or_default();
        }
        node.is_file = true;
        node.torn = entry.torn;
        node.id = Some(entry.id);
    }

    root.finalize();
    root
}

/// Render a tree as box-drawing lines with a left id gutter for files.
///
/// `depth` limits how many levels are shown; directories at the limit are
/// summarized with their file count. `depth == 0` renders the full tree.
#[must_use]
pub fn render_lines(root: &TreeNode, depth: usize) -> Vec<String> {
    let mut rows: Vec<(Option<i64>, String)> = Vec::new();
    let entries: Vec<(&OsString, &TreeNode)> = root.children.iter().collect();
    let total = entries.len();

    for (index, (name, node)) in entries.into_iter().enumerate() {
        render_node(name, node, depth, 1, "", index + 1 == total, &mut rows);
    }

    let id_width = rows
        .iter()
        .filter_map(|(id, _)| id.map(|id| id.to_string().len()))
        .max()
        .unwrap_or(0);

    rows.into_iter()
        .map(|(id, line)| {
            if id_width == 0 {
                return line;
            }
            let gutter = match id {
                Some(id) => format!("[{id:>id_width$}]"),
                None => " ".repeat(id_width + 2),
            };
            format!("{gutter} {line}")
        })
        .collect()
}

/// Open the catalog of backup `name` at a version: the one given, which has to
/// be a completed one, or the latest completed one. `None` when the backup has
/// no completed version yet.
pub(crate) fn open_at_version(
    config_dir: &Path,
    name: &str,
    version: impl Into<VersionRequest>,
) -> Result<Option<(SqliteCatalog, i64)>> {
    let db_file = config_dir.join(format!("{name}.db"));

    if !db_file.exists() {
        return Err(anyhow!(
            "No backup named \"{name}\" found. Create a new backup first."
        ));
    }

    // Looking at a version changes nothing.
    let catalog = SqliteCatalog::open_to_read(&db_file)?;

    Ok(catalog
        .selected_version(name, &version.into())?
        .map(|version| (catalog, version)))
}

impl TreeNode {
    /// Populate `file_count` for every node; returns the file leaves beneath self.
    fn finalize(&mut self) -> usize {
        if self.children.is_empty() {
            self.file_count = 0;
            return usize::from(self.is_file);
        }

        let total = self.children.values_mut().map(TreeNode::finalize).sum();
        self.file_count = total;
        total
    }
}

fn path_segments(path: &Path) -> Vec<OsString> {
    path.components()
        .map(|component| match component {
            Component::RootDir => OsString::from("/"),
            Component::Prefix(prefix) => prefix.as_os_str().to_os_string(),
            Component::Normal(segment) => segment.to_os_string(),
            Component::CurDir => OsString::from("."),
            Component::ParentDir => OsString::from(".."),
        })
        .collect()
}

/// Collapse a chain of single-child directories into one display segment, e.g.
/// `/` → `home` → `user1` becomes `/home/user1`. Stops at a branch or a file so
/// the contents stay listable.
///
/// The display segment is text, spelled by [`escaped_path`]: one line per entry,
/// and never the same text for two different names.
fn collapse<'a>(name: &OsStr, node: &'a TreeNode) -> (String, &'a TreeNode) {
    let mut display = escaped_path(Path::new(name));
    let mut current = node;

    while !current.is_file && current.children.len() == 1 {
        let Some((child_name, child)) = current.children.iter().next() else {
            break;
        };
        if child.is_file {
            break;
        }

        // Avoid a leading "//" when collapsing the filesystem root.
        if display != "/" {
            display.push('/');
        }
        display.push_str(&escaped_path(Path::new(child_name)));
        current = child;
    }

    (display, current)
}

fn render_node(
    name: &OsStr,
    node: &TreeNode,
    depth: usize,
    level: usize,
    prefix: &str,
    is_last: bool,
    rows: &mut Vec<(Option<i64>, String)>,
) {
    let (display, target) = collapse(name, node);
    let connector = if is_last { "└── " } else { "├── " };

    if target.is_file {
        let warning = if target.torn {
            " [changed while being read]"
        } else {
            ""
        };
        rows.push((target.id, format!("{prefix}{connector}{display}{warning}")));
        return;
    }

    if depth != 0 && level >= depth {
        let count = target.file_count;
        let unit = if count == 1 { "file" } else { "files" };
        rows.push((
            None,
            format!("{prefix}{connector}{display}/ ({count} {unit})"),
        ));
        return;
    }

    rows.push((None, format!("{prefix}{connector}{display}/")));

    let child_prefix = format!("{prefix}{}", if is_last { "    " } else { "│   " });
    let entries: Vec<(&OsString, &TreeNode)> = target.children.iter().collect();
    let total = entries.len();

    for (index, (child_name, child)) in entries.into_iter().enumerate() {
        render_node(
            child_name,
            child,
            depth,
            level + 1,
            &child_prefix,
            index + 1 == total,
            rows,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A typed path is taken as typed when something is there, or as its
    /// escapes spell it when only that is there; when both are, nothing is
    /// chosen; a malformed escape is told only when nothing is there as typed.
    #[test]
    fn a_path_is_named_as_typed_or_as_listed() -> Result<()> {
        let raw = |bytes: &[u8]| PathBuf::from(OsStr::from_bytes(bytes));
        let at = |there: Vec<PathBuf>| move |path: &Path| Ok(there.iter().any(|p| p == path));

        // Without a backslash, as typed, whether or not something is there.
        assert_eq!(
            path_named(&raw(b"/a/b"), Reading::AsListed, at(vec![]))?,
            raw(b"/a/b")
        );
        // As listed, when that is what is there.
        let listed = raw(b"/caf\\xE9");
        assert_eq!(
            path_named(&listed, Reading::AsListed, at(vec![raw(b"/caf\xe9")]))?,
            raw(b"/caf\xe9")
        );
        assert_eq!(
            path_named(&raw(b"/a\\\\b"), Reading::AsListed, at(vec![raw(b"/a\\b")]))?,
            raw(b"/a\\b")
        );
        // As typed, when that is there.
        assert_eq!(
            path_named(&listed, Reading::AsListed, at(vec![listed.clone()]))?,
            listed
        );
        // As typed, when nothing is there either way: the caller says so.
        assert_eq!(path_named(&listed, Reading::AsListed, at(vec![]))?, listed);
        // Both there: nothing is chosen, and both are shown.
        let Err(err) = path_named(
            &listed,
            Reading::AsListed,
            at(vec![listed.clone(), raw(b"/caf\xe9")]),
        ) else {
            return Err(anyhow!("one of two entries was chosen"));
        };
        let told = err.to_string();
        assert!(
            told.contains("/caf\\\\xE9") && told.contains("/caf\\xE9"),
            "{told}"
        );
        // A malformed escape, with something there as typed or not.
        let malformed = raw(b"/a\\b");
        assert_eq!(
            path_named(&malformed, Reading::AsListed, at(vec![malformed.clone()]))?,
            malformed
        );
        let Err(err) = path_named(&malformed, Reading::AsListed, at(vec![])) else {
            return Err(anyhow!("a malformed escape named something"));
        };
        assert!(err.to_string().contains("followed by `b`"), "{err:#}");
        // Literal, the bytes alone, whatever is there.
        for there in [
            vec![],
            vec![listed.clone(), raw(b"/caf\xe9")],
            vec![raw(b"/caf\xe9")],
        ] {
            assert_eq!(path_named(&listed, Reading::Literal, at(there))?, listed);
        }
        assert_eq!(
            path_named(&malformed, Reading::Literal, at(vec![]))?,
            malformed
        );
        Ok(())
    }

    fn entries(items: &[(i64, &str)]) -> Vec<ViewEntry> {
        items
            .iter()
            .map(|(id, path)| ViewEntry {
                torn: false,
                state: 0,
                size: 0,
                id: *id,
                path: PathBuf::from(path),
            })
            .collect()
    }

    fn tree(items: &[(i64, &str)]) -> TreeNode {
        build_tree(&entries(items))
    }

    fn child<'a>(node: &'a TreeNode, key: &str) -> Result<&'a TreeNode> {
        node.children
            .get(OsStr::new(key))
            .ok_or_else(|| anyhow!("missing child {key}"))
    }

    #[test]
    fn parse_target_classifies_ids_and_paths() -> Result<()> {
        assert_eq!(parse_target(OsStr::new("7"))?, ViewTarget::Id(7));
        assert_eq!(parse_target(OsStr::new("#7"))?, ViewTarget::Id(7));
        assert_eq!(
            parse_target(OsStr::new("/a/b"))?,
            ViewTarget::Path(PathBuf::from("/a/b"))
        );
        assert!(parse_target(OsStr::new("nope")).is_err());

        // A path is taken byte for byte; anything else must be a number.
        let raw = OsStr::from_bytes(b"/a/caf\xE9");
        assert_eq!(parse_target(raw)?, ViewTarget::Path(PathBuf::from(raw)));
        let error = parse_target(OsStr::from_bytes(b"7\xFF"))
            .err()
            .ok_or_else(|| anyhow!("an id with an invalid byte was accepted"))?;
        assert!(error.to_string().ends_with("got \"7\\xFF\""));
        Ok(())
    }

    #[test]
    fn names_that_are_not_utf8_stay_separate_and_are_spelled_out() {
        let raw = |bytes: &[u8]| PathBuf::from(OsStr::from_bytes(bytes));
        let entries = [
            ViewEntry {
                torn: false,
                state: 0,
                size: 0,
                id: 1,
                path: raw(b"/r/a\xFE"),
            },
            ViewEntry {
                torn: false,
                state: 0,
                size: 0,
                id: 2,
                path: raw(b"/r/a\xFF"),
            },
            // What both would have been stored as by a lossy conversion.
            ViewEntry {
                torn: false,
                state: 0,
                size: 0,
                id: 3,
                path: PathBuf::from("/r/a\u{FFFD}"),
            },
            ViewEntry {
                torn: false,
                state: 0,
                size: 0,
                id: 4,
                path: raw(b"/r/d\xFF/sub/in.txt"),
            },
            // Text that looks like the spelling of id 2, and a name with a line
            // break in it.
            ViewEntry {
                torn: false,
                state: 0,
                size: 0,
                id: 5,
                path: PathBuf::from("/r/a\\xFF"),
            },
            ViewEntry {
                torn: false,
                state: 0,
                size: 0,
                id: 6,
                path: PathBuf::from("/r/two\nlines"),
            },
        ];

        let lines = render_lines(&build_tree(&entries), 0);

        assert_eq!(
            lines,
            vec![
                "    └── /r/",
                "[5]     ├── a\\\\xFF",
                "[3]     ├── a\u{FFFD}",
                "[1]     ├── a\\xFE",
                "[2]     ├── a\\xFF",
                "        ├── d\\xFF/sub/",
                "[4]     │   └── in.txt",
                "[6]     └── two\\x0Alines",
            ]
        );
    }

    #[test]
    fn build_tree_assigns_ids_and_counts_files() -> Result<()> {
        let root = tree(&[(1, "/a/b/f1"), (2, "/a/b/f2"), (3, "/a/c/f3")]);

        let slash = child(&root, "/")?;
        assert_eq!(slash.file_count, 3);

        let a = child(slash, "a")?;
        assert_eq!(a.file_count, 3);
        assert_eq!(child(child(a, "b")?, "f1")?.id, Some(1));
        assert_eq!(child(child(a, "c")?, "f3")?.id, Some(3));
        // Directories carry no id.
        assert_eq!(a.id, None);

        Ok(())
    }

    #[test]
    fn render_shows_id_gutter_for_files_and_blanks_for_dirs() {
        let lines = render_lines(
            &tree(&[
                (1, "/home/user1/docs/a.txt"),
                (12, "/home/user1/docs/b.txt"),
            ]),
            0,
        );

        // Gutter is sized to the widest id (12 -> width 2): "[ 1]" / "[12]";
        // the directory line gets a blank, aligned gutter.
        assert_eq!(
            lines,
            vec![
                "     └── /home/user1/docs/".to_string(),
                "[ 1]     ├── a.txt".to_string(),
                "[12]     └── b.txt".to_string(),
            ]
        );
    }

    #[test]
    fn depth_truncates_directories_with_counts() {
        let root = tree(&[
            (1, "/srv/data/logs/a.log"),
            (2, "/srv/data/logs/b.log"),
            (3, "/srv/data/conf/app.toml"),
        ]);

        // depth 2: only directory summaries remain, so there is no id gutter.
        let lines = render_lines(&root, 2);
        assert_eq!(
            lines,
            vec![
                "└── /srv/data/".to_string(),
                "    ├── conf/ (1 file)".to_string(),
                "    └── logs/ (2 files)".to_string(),
            ]
        );

        // depth 0: full tree, files listed with their ids.
        let full = render_lines(&root, 0);
        assert!(full.iter().any(|line| line.contains("app.toml")));
        assert!(
            full.iter()
                .any(|line| line.contains("[1]") || line.contains("[2]") || line.contains("[3]"))
        );
    }

    // --- DB-backed integration tests ---

    use crate::db::sqlite::{ScanRecord, ScannedFile};
    fn save_identity(catalog: &SqliteCatalog) -> Result<()> {
        let db = rusqlite::Connection::open(catalog.db_path())?;
        crate::db::sqlite::save_backup_id_in(&db, &crate::format1::sign::BackupId::parse(&[7; 32])?)
    }

    fn scanned(catalog: &SqliteCatalog, path: &str, hash: &str) -> Result<ScannedFile> {
        let file = ScannedFile::of(
            PathBuf::from(path),
            crate::utils::hash::ContentId::named(hash),
        );
        crate::engine::testing::record_test_contents(catalog, std::slice::from_ref(&file))?;
        Ok(file)
    }

    #[test]
    fn view_entries_returns_ids_and_scopes_to_subtree() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
        save_identity(&catalog)?;

        let version = catalog.create_version()?;
        catalog.record_scan(
            &ScanRecord {
                version,
                scanned_files: &[
                    scanned(&catalog, "/srv/a/x.txt", "h1")?,
                    scanned(&catalog, "/srv/a/y.txt", "h2")?,
                    scanned(&catalog, "/srv/b/z.txt", "h3")?,
                ],
                others: &[],
                unread: &[],
                mounts: &[],
                let_go: &[],
                read_again: &[],
                admitted: None,
            },
            None,
        )?;

        let all = catalog.view_entries(version, None)?;
        assert_eq!(all.len(), 3);
        assert!(all.iter().all(|entry| entry.id > 0));

        let scoped = catalog.view_entries(version, Some(Path::new("/srv/a")))?;
        assert_eq!(scoped.len(), 2);
        assert!(scoped.iter().all(|entry| entry.path.starts_with("/srv/a")));

        Ok(())
    }

    /// Looking at a version writes nothing, so it works where nothing can be
    /// written (this is how `view` and `restore` get to a version).
    #[test]
    fn a_version_is_looked_at_where_nothing_can_be_written() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
        save_identity(&catalog)?;
        let version = catalog.create_version()?;
        catalog.record_scan(
            &ScanRecord {
                version,
                scanned_files: &[scanned(&catalog, "/srv/a/x.txt", "h1")?],
                others: &[],
                unread: &[],
                mounts: &[],
                let_go: &[],
                read_again: &[],
                admitted: None,
            },
            None,
        )?;
        drop(catalog);
        let _unwritable = crate::engine::testing::Unwritable::new(dir.path())?;

        let Some((catalog, at)) = open_at_version(dir.path(), "t", None)? else {
            return Err(anyhow!("no version"));
        };
        assert_eq!(at, version);
        assert_eq!(catalog.view_entries(version, None)?.len(), 1);
        Ok(())
    }

    #[test]
    fn file_path_at_version_is_version_aware() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
        save_identity(&catalog)?;

        // v1: the file exists.
        let v1 = catalog.create_version()?;
        catalog.record_scan(
            &ScanRecord {
                version: v1,
                scanned_files: &[scanned(&catalog, "/srv/a/x.txt", "h1")?],
                others: &[],
                unread: &[],
                mounts: &[],
                let_go: &[],
                read_again: &[],
                admitted: None,
            },
            None,
        )?;

        let id = catalog
            .view_entries(v1, None)?
            .first()
            .ok_or_else(|| anyhow!("expected one entry"))?
            .id;

        // v2: the file is gone, so it is closed at v1.
        let v2 = catalog.create_version()?;
        catalog.record_scan(
            &ScanRecord {
                version: v2,
                scanned_files: &[],
                others: &[],
                unread: &[],
                mounts: &[],
                let_go: &[],
                read_again: &[],
                admitted: None,
            },
            None,
        )?;

        assert_eq!(
            catalog.file_path_at_version(id, v1)?,
            Some(PathBuf::from("/srv/a/x.txt"))
        );
        assert_eq!(catalog.file_path_at_version(id, v2)?, None);

        Ok(())
    }

    /// A version that a run began and did not complete has no files of its own:
    /// asked for by number, it is no version, where the files of the version
    /// before it would otherwise show under its number.
    #[test]
    fn a_version_that_was_not_completed_is_not_shown() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
        save_identity(&catalog)?;
        let v1 = catalog.create_version()?;
        catalog.record_scan(
            &ScanRecord {
                version: v1,
                scanned_files: &[scanned(&catalog, "/srv/a/x.txt", "h1")?],
                others: &[],
                unread: &[],
                mounts: &[],
                let_go: &[],
                read_again: &[],
                admitted: None,
            },
            None,
        )?;
        // A run that was stopped.
        let begun = catalog.create_version()?;
        let id = catalog
            .view_entries(v1, None)?
            .first()
            .ok_or_else(|| anyhow!("expected one entry"))?
            .id;

        let refused = |result: Result<bool>| {
            result.is_err_and(|err| err.to_string().contains("has no version"))
        };
        let (cfg, absent) = (dir.path(), begun + 1);
        for version in [begun, absent] {
            let version = Some(version);
            assert!(refused(
                load_snapshot(cfg, "t", version, None).map(|shown| shown.is_some())
            ));
            assert!(refused(
                resolve_file(cfg, "t", version, id).map(|shown| shown.is_some())
            ));
            assert!(refused(
                version_seals(cfg, "t", version).map(|shown| shown.is_some())
            ));
        }

        // The completed one is shown, by number and as the latest.
        for version in [Some(v1), None] {
            let shown =
                load_snapshot(cfg, "t", version, None)?.ok_or_else(|| anyhow!("no snapshot"))?;
            assert_eq!((shown.version, shown.entries.len()), (v1, 1));
            assert_eq!(
                resolve_file(cfg, "t", version, id)?,
                Some((v1, Some(PathBuf::from("/srv/a/x.txt"))))
            );
        }

        Ok(())
    }
}
