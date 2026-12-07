# Changelog

This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Until 1.0.0 a minor version may change the catalog format; there are no
migrations yet, so when the format changes a backup made by an earlier version
has to be created again.

Record changes under `## Unreleased`. Each version bump dates that section, and
the GitHub release uses it for its notes. Notes for 0.2.0 and earlier are on
[GitHub Releases](https://github.com/nbari/backup/releases).

## Unreleased

### Added
- `backup restore NAME [TARGET] --into DIR [--version N] [--overwrite]` restores the files of a version from the filesystem destinations (file contents; attributes are not recorded yet). The recovery mnemonic is checked before a blob is fetched or anything is created in the output, a file is written only when its content matches the catalog, nothing that exists is replaced without `--overwrite`, and the exit status is 0 only when every selected file is in place.
- The catalog records which destination holds which blob. A destination added to a backup receives the current snapshot on the next run (blobs used only by earlier versions are skipped), a destination that fails does not stop the others (the run then exits with status 1), and `view` shows the destinations a version can be restored from.
- A run that was stopped keeps the copies it recorded: the next run stores each blob only at the destinations that lack a recorded copy of it.
- A backup is locked while a command changes it. A second command that would change the same backup exits with status 75; `run` and `verify --repair` can wait instead with `--wait`.

### Changed
- The catalog format is 3. A backup created by 0.2.0 or earlier is refused and has to be created again.
- `verify` exits with status 1 when a blob copy is missing, also with `-q`. `verify --repair` exits with status 1 for content it could not recover, and as before for a copy it could not check, read or write.
- `view`, `show`, `restore`, `verify` without `--repair` and an `edit` that changes nothing open the catalog read-only, so it can be on a volume that cannot be written.
- A blob's directory is synced to disk before its copy is recorded, so that a record does not outlast its blob in a power failure (on filesystems that can sync a directory).
- Filesystem destinations are stored as absolute paths.
- Version bumps date this changelog, and GitHub releases use it for their notes.

### Fixed
- A process that opened many catalogs kept each one's helper threads for half a minute after it was closed.
