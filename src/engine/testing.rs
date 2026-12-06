//! Helpers shared by the engine's tests.

use anyhow::Result;
use std::path::{Path, PathBuf};

/// A temporary directory addressed by its canonical path.
///
/// Sources must be canonical paths, and the system's temporary directory can sit
/// behind a symlink (on macOS, `/var` is one).
pub(crate) struct TempRoot {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

impl TempRoot {
    pub(crate) fn new() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let path = std::fs::canonicalize(dir.path())?;
        Ok(Self { _dir: dir, path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}
