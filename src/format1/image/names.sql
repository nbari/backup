CREATE TABLE Meta (
    name TEXT PRIMARY KEY, value ANY NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE Versions (
    version_id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at INTEGER NOT NULL, scanned_at INTEGER, completed_at INTEGER,
    as_of INTEGER, label TEXT, pinned INTEGER NOT NULL, system TEXT NOT NULL,
    files_read INTEGER NOT NULL, files_carried INTEGER NOT NULL,
    files_unread INTEGER NOT NULL, files_torn INTEGER NOT NULL,
    meta_omitted INTEGER NOT NULL
) STRICT;
CREATE TABLE Paths (
    path_id INTEGER PRIMARY KEY AUTOINCREMENT, path BLOB NOT NULL
) STRICT;
CREATE TABLE Names (
    name_id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, name BLOB NOT NULL
) STRICT;
CREATE TABLE Ends (
    last_version INTEGER NOT NULL, entry_id INTEGER NOT NULL,
    PRIMARY KEY (last_version, entry_id)
) STRICT, WITHOUT ROWID;
CREATE TABLE Entries (
    entry_id INTEGER PRIMARY KEY AUTOINCREMENT, path_id INTEGER NOT NULL,
    name BLOB NOT NULL, kind TEXT NOT NULL, content_id INTEGER, size INTEGER,
    target BLOB, rdev_major INTEGER, rdev_minor INTEGER, first_version INTEGER NOT NULL,
    mode INTEGER NOT NULL, uid INTEGER NOT NULL, gid INTEGER NOT NULL,
    user_name_id INTEGER, group_name_id INTEGER, mtime_sec INTEGER NOT NULL,
    mtime_nsec INTEGER NOT NULL, btime_sec INTEGER, btime_nsec INTEGER, flags INTEGER,
    state INTEGER NOT NULL, link_group INTEGER, attrs_id INTEGER,
    attrs_state INTEGER NOT NULL, acl_state INTEGER NOT NULL, flags_state INTEGER NOT NULL
) STRICT;
CREATE TABLE UnreadRoots (
    version_id INTEGER NOT NULL, path BLOB NOT NULL, subtree INTEGER NOT NULL,
    reason_code INTEGER NOT NULL, detail TEXT,
    PRIMARY KEY (version_id, path)
) STRICT, WITHOUT ROWID;
CREATE TABLE LinkGroups (
    link_group INTEGER PRIMARY KEY AUTOINCREMENT, first_version INTEGER NOT NULL
) STRICT;
CREATE TABLE MountPoints (
    version_id INTEGER NOT NULL, path BLOB NOT NULL, dev INTEGER NOT NULL,
    ino INTEGER NOT NULL, volume_id INTEGER,
    PRIMARY KEY (version_id, path)
) STRICT, WITHOUT ROWID;
CREATE TABLE Publications (
    gen INTEGER PRIMARY KEY, image_commitment BLOB NOT NULL, parent BLOB NOT NULL,
    latest_version INTEGER NOT NULL, published_at INTEGER NOT NULL,
    term INTEGER NOT NULL, epoch INTEGER NOT NULL
) STRICT;
