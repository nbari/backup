# Exporting the history

How to share or query the list of files without their contents.
See the [overview](../README.md) and the [command reference](commands.md).

Browse a backup's history in a SQLite export:

```bash
# Sealed to the 24-word export phrase in a key file, made readable by you alone when missing
backup export mybackup mybackup.bkv --key-file ~/.backup/mybackup.view
# Look at what you are about to share: the SQLite file the sealed one holds
backup unseal mybackup.bkv mybackup.db --key-file ~/.backup/mybackup.view
backup export mybackup v3.bkv --version 3 --key-file ~/.backup/mybackup.view
backup export mybackup mybackup-plain.db --plain   # use a new path; never overwrites
```

The last command reports, for example:

```text
Exported versions 1 to 3 of mybackup (3 versions, 4 entries) to mybackup-plain.db: 40960 bytes.
```

The export is a new SQLite file (its own `application_id`, `bckv`, and format
number, `PRAGMA user_version = 1`) made from one snapshot of the catalog. It
holds, for every completed version (or the one given with `--version`), the
paths and names of the entries as their bytes, with the spelling a listing
gives beside those that are not plain UTF-8, their kinds, sizes, permissions,
modification times (to the nanosecond) and file ids (those of `view` and
`restore`), the targets of symbolic links, what a run could not read, when
each version was started and completed, when the export was made, and which
destinations (by number and kind) hold each version and whether it is sealed
there. A destination is `#N` and its kind; an export of every version also
gives the number and total length of the packs on record there, which are
those of the whole backup as it is now, not of the versions; an export of one
version gives 0 for both, so that they tell nothing of the history it leaves
out. An entry is in version `v` when `first_version <= v <= last_version`;
its path is `Dirs.path`, then `/` and `Entries.name` (the empty name is the
directory itself); show `shown` where it is set, the bytes otherwise.

What it does not hold: file content, owners, inode or device numbers, and
**nothing of what the catalog records of destinations' addresses, of keys and
their wraps, of markers and namespaces, or of chunk, content and pack
identities**. What it does hold, as it is: **the names, paths and link targets
of your files**. Whatever they spell is in the file — a source path with a user
or host name in it, a file named after a project, a symbolic link to a
destination (whose target is that destination's path). And beyond the tree
itself: sizes, times to the nanosecond, the shape of the tree and its changes
between versions tell when the machine is used and can identify known files (a
stock file is recognised by its path and size), and the times of the runs and
of the export are in it.

Open the unsealed copy read-only. The queries below use export format 1.

```sh
sqlite3 -readonly -header -column mybackup.db
```

List the exported versions and their dates in UTC.

```sql
SELECT version, datetime(started_at, 'unixepoch') AS started_utc,
       datetime(completed_at, 'unixepoch') AS completed_utc
FROM Versions
ORDER BY version;
```

List the regular files of version 2. Change `2` to a version from the list.

```sql
SELECT coalesce(d.shown, CAST(d.path AS TEXT)) AS directory,
       coalesce(e.shown, CAST(e.name AS TEXT)) AS name,
       e.size, e.id, hex(d.path) AS dir_hex, hex(e.name) AS name_hex
FROM Versions AS v
JOIN Entries AS e ON v.version BETWEEN e.first_version AND e.last_version
JOIN Dirs AS d ON d.dir = e.dir
WHERE v.version = 2 AND e.kind = 'file'
ORDER BY d.path, e.name;
```

`path` and `name` are BLOBs. The listing uses `shown` for names that need
escaping. For example, `name-` followed by byte `FF` appears as `name-\xFF`.
The hex columns give the exact bytes for a lookup.

Show one path's history, with an `absent` row for each exported version that
lacks the path. Replace the example directory with its absolute stored path
and the name with its bytes. Copy either hex column into an `X'...'` literal
for an exact match, or use `CAST('notes.txt' AS BLOB)` for a UTF-8 name.

```sql
WITH path_entries AS (
    SELECT e.first_version, e.last_version, e.kind, e.size, e.id
    FROM Entries AS e
    JOIN Dirs AS d ON d.dir = e.dir
    WHERE d.path = CAST('/home/alice/docs' AS BLOB)
      AND e.name = X'6E616D652DFF'
)
SELECT v.version, coalesce(e.kind, 'absent') AS kind, e.size, e.id
FROM Versions AS v
LEFT JOIN path_entries AS e ON v.version BETWEEN e.first_version AND e.last_version
ORDER BY v.version;
```

The file is made new, readable and writable by you alone (mode 0600), and
never replaces one that exists. A command that fails removes it, and says so
when it could not (it is removed only while its name still names the file the
command made: what took its name meanwhile is left); use the file only after
exit status 0. A sealed export is first built as a plain SQLite file in a
private scratch directory (`.backup-scratch-*`, yours alone). Unless you
specify `--temp-dir`, it uses the configuration directory if you own both
that directory and the catalog, and the system's temporary directory
otherwise. The command removes the scratch directory when it ends, but
killing it can leave the export there, unsealed. `export` only reads the
catalog: it can run alongside an ordinary backup and leaves out its unfinished
version. If its first read still finds a catalog left with a rollback journal,
`export` exits 1 with rollback advice; if it reaches the reader lock while a
writer holds it exclusively for rollback or the work that follows, it
exits 75. Neither case creates the export.

By default `export` makes a **24-word export phrase**, independent of the
backup's recovery words. Without `--key-file`, those words are printed once
on stdout, even with `-q`; do not log that output. With `--key-file PATH`,
`export` uses the phrase in that file, or creates it owner-only with fresh
words if absent. It refuses links, non-regular files, and files accessible
to group or others. Reusing the file lets one phrase open several exports.
Use a separate export phrase, never your backup recovery words.

Each sealed file has its own random export ID and data key. The data key is
wrapped with X-Wing to the export recipient; the database is compressed,
padded and encrypted. The header exposes the **public backup ID** even without
the phrase, so a store can associate exports from the same backup. The listing
is not signed: anyone with the public recipient key can seal a file to it.

`backup unseal SEALED FILE` asks for the export phrase on the terminal, or
reads it from an existing private `--key-file`. It authenticates and
decompresses into anonymous staging beside the output, checks the SQLite
application mark and export format, then copies the listing to a new mode-0600
file. Only those header marks, not the database's contents or its author, are
checked. No backup, configuration directory or lock is needed. Existing files
are never replaced. On error the command removes the file it made or tells you
why it could not. A killed command may leave an empty or partial output: use
it only after exit status 0.

An export is **not** a recovery catalog or either archive image. Its phrase
opens listings made for that export recipient, not the backed-up files. Check
the unsealed database before sharing it. A site given the phrase can read
every name in the export; someone who copied a phrase and sealed file can
still open them after you switch to another phrase. `--plain` offers no
confidentiality. Write exports outside the backup's sources.
