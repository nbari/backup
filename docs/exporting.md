# Exporting the history

How to share or query the list of files without their contents.
See the [overview](../README.md) and the [command reference](commands.md).

Browse a backup's history in a SQLite export:

```bash
# Sealed to the view key in a key file, made readable by you alone when missing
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
writer holds it exclusively (for a migration, or after finishing a rollback),
it exits 75. Neither case creates the export.

By default the export is **sealed to a view key**: 32 random bytes, unrelated
to the recovery mnemonic. With `--key-file PATH` the key is kept in that file:
a missing one is made, readable by you alone, with a fresh key, and one that
group or others can reach, or that is a link, is refused; one key file can seal
every export. Without it, a key is made for the export and printed once as 43
characters of base64url on standard output (also with `-q`; the summary and a
warning go to standard error). To keep a key in a file, use `--key-file`: a
file you redirect the printed key to is made by the shell, not by `backup`,
with your umask (commonly 022: anyone on the machine can read it), and one
that exists keeps the mode it has.

The sealed file is `backupV\0`, a version byte (1) and a 32-byte salt, then
the export compressed as one zstd frame and sealed in ChaCha20-Poly1305 frames
of 64 KiB, as blobs are, under HKDF-SHA256 of the view key with that salt and
the label `backup browse export v1`; every frame's associated data is the
41-byte header. `tests/fixtures/export/sealed-1.kat` is a known answer to test
another implementation against.

`backup unseal SEALED FILE [--key-file PATH]` writes the SQLite file a sealed
export holds to `FILE`, byte for byte what `--plain` would have written. It
reads the view key from the key file (which has to exist), or asks for it on
the terminal without showing it. It reads the sealed file a frame at a time,
so memory does not grow with the export. `FILE` is made as `export` makes its
output (new, mode 0600, never over what exists), and it is removed again, or
the error says it could not be, when the key does not open the file, the file
is damaged, cut short or longer than what was sealed, or what it holds is not
marked as an export of a format this release reads. It reads those marks in the header of the
file and nothing else of the database: the view key seals as well as it
opens, so a sealed file tells a holder of the key nothing about who made it,
and a program that reads an export treats it as input from any holder of the
key. `FILE` is written as the frames open, as `export` writes its output as
it goes: a command that is killed leaves what it wrote so far (readable by
you alone), and only one that exits with 0 made a whole file. It needs no
backup, no configuration directory and no lock; it exits with 0, 1 when it
fails, and 2 for a command line it cannot parse.

What sealing does and does not do: whoever stores the sealed file (a hosted
dashboard, its backups, its logs) cannot read it without the key, but **a web
page you give the key to can read all of it** — sealing protects the file
where it is stored, not from the page that opens it. `--plain` writes a file
that whoever stores or receives it can read. Either way, look at what you share
with `sqlite3` first (`backup unseal` for a sealed one). Nothing in a view key
opens content or a catalog the tool trusts: the export is the only thing it
opens. It also seals: whoever you give it to can seal a file of their own
that opens with it. A key that leaked keeps opening what was sealed to it for as long as a
copy exists, so delete old uploads where they are stored and seal new exports
to a new key (a new key file, or the fresh key of each export). Write exports
outside the backup's sources: the next run would back them up.
