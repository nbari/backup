CREATE TABLE About (
  one            INTEGER PRIMARY KEY CHECK (one = 1),
  format         INTEGER NOT NULL,   -- the export format, as user_version
  catalog_format INTEGER NOT NULL,   -- informational only
  made_at        INTEGER NOT NULL,   -- Unix seconds
  tool           TEXT NOT NULL,      -- the release that made it
  first_version  INTEGER NOT NULL,   -- the range exported
  last_version   INTEGER NOT NULL
) STRICT;
CREATE TABLE Versions (
  version      INTEGER PRIMARY KEY,
  started_at   INTEGER NOT NULL,
  completed_at INTEGER NOT NULL
) STRICT;
CREATE TABLE Dirs (
  dir   INTEGER PRIMARY KEY,
  path  BLOB NOT NULL UNIQUE,   -- the bytes, as in the catalog
  shown TEXT                    -- NULL when path is its own spelling
) STRICT;
CREATE TABLE Entries (
  dir           INTEGER NOT NULL REFERENCES Dirs (dir),
  name          BLOB NOT NULL,           -- empty: a source root's own entry
  first_version INTEGER NOT NULL,
  last_version  INTEGER NOT NULL,        -- clamped; never NULL
  id            INTEGER NOT NULL UNIQUE, -- the file id of view and restore
  shown         TEXT,
  kind          TEXT NOT NULL CHECK (kind IN ('file','dir','symlink','fifo','socket','char','block')),
  size          INTEGER,                 -- files only
  link          BLOB,                    -- symlinks only
  link_shown    TEXT,
  mode          INTEGER NOT NULL,
  mtime_sec     INTEGER NOT NULL,
  mtime_nsec    INTEGER NOT NULL,
  torn          INTEGER NOT NULL CHECK (torn IN (0, 1)),
  PRIMARY KEY (dir, name, first_version),
  CHECK (first_version <= last_version),
  CHECK ((kind = 'file') = (size IS NOT NULL)),
  CHECK ((kind = 'symlink') = (link IS NOT NULL))
) STRICT, WITHOUT ROWID;
CREATE TABLE Unread (
  version INTEGER NOT NULL REFERENCES Versions (version),
  path    BLOB NOT NULL,
  shown   TEXT,
  subtree INTEGER NOT NULL CHECK (subtree IN (0, 1)),
  PRIMARY KEY (version, path)
) STRICT, WITHOUT ROWID;
CREATE TABLE Destinations (
  dest  INTEGER PRIMARY KEY,           -- the catalog's number, destination #N
  kind  TEXT NOT NULL CHECK (kind IN ('filesystem', 's3', 'detached')),
  packs INTEGER NOT NULL,              -- counted copies on record
  bytes INTEGER NOT NULL               -- their total length
) STRICT;
CREATE TABLE Holdings (
  version INTEGER NOT NULL REFERENCES Versions (version),
  dest    INTEGER NOT NULL REFERENCES Destinations (dest),
  held_at INTEGER NOT NULL,
  sealed  INTEGER NOT NULL CHECK (sealed IN (0, 1)),
  PRIMARY KEY (version, dest)
) STRICT, WITHOUT ROWID;
