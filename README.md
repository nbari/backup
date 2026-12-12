# backup

`backup` is an early-stage Rust CLI for building a secure, content-addressable
backup system.

The implementation covers the metadata engine, key management, and the write
path: scanning files, computing keyed content identifiers, detecting
changes, tracking versions, and **compressing, encrypting, and writing
content-addressed blobs** to one or more destinations (local directories and
S3-compatible buckets), and restoring the files of a version from them.

## Current status

Implemented:

- create named backup definitions
- generate a BIP-39 recovery mnemonic and derive the backup's keys from it
  (the catalog stores only the public key; the mnemonic recovers everything)
- track configured files and directories
- scan the filesystem
- compute **keyed** BLAKE3 content identifiers (opaque without the naming key)
- a random key for each file content, wrapped (sealed) to the backup public key
- detect new, changed, unchanged, and deleted files; a file whose size, times
  and inode are as the last run saw them is not read again (see `--rehash`)
- record each file's mode, owner and modification time with its content, and
  directories (empty ones too), symlinks (not followed), pipes, sockets and
  devices as what they are
- store version history in SQLite
- keep enough metadata to query historical snapshots
- compress (zstd) + encrypt (ChaCha20-Poly1305) each new file's content and write
  the blob to every configured destination, deduplicated by content id
  (one blob per file content, sealed as the file is read: a file of any size
  takes the same memory)
- record which destination holds which blob: a destination that is added later,
  or that failed during a run, is brought up to date by the next run, and each
  version says which destinations it can be restored from
- S3-compatible destinations (`s3://host/bucket/prefix`), reached through a host
  of [s3m](https://github.com/s3m/s3m)'s configuration
- verify stored blobs against the catalog and repair missing copies
  (copy from a healthy destination, or re-seal from the source file)
- lock a backup while a command changes it (`run`, `verify --repair`, `edit`,
  `new`, `recover`), so overlapping runs cannot interleave
- restore the files of a version (all of them, a directory or one file) into a
  directory, with their content checked against the catalog
- keep hard links: the names of one file in the backup are restored as one
  file again (see below)

Not implemented yet:

- access control lists and extended attributes
- chunking / pack files (a file's content is one blob: a large file that
  changes is stored again in full)
- pruning: content that no version needs any more stays stored

## Usage

Create a backup definition:

```bash
backup new mybackup -d /home/user1 -d /home/user2
```

Creating a backup prints a **12-word recovery mnemonic once**. Write it down and
store it offline: it is the only secret that can recover the backup, and it is
never written to disk: the keys of the backup are derived from it. Creation
also writes a `<name>.wkey` cache of the two keys that routine runs need (see
[Security model](#security-model)). The backup counts only once the mnemonic is
printed and `new` has finished: if `new` stops before that (or cannot print it),
no command uses the backup, and running `backup new` with the same name again
makes it anew. Only the mnemonic that the `new` which finished printed applies.

Change what a backup covers later with `edit` — add or remove directories and
files without recreating it:

```bash
backup edit mybackup -d /home/user3            # add a directory
backup edit mybackup -f /etc/hosts             # add a file
backup edit mybackup --rm-dir /home/user2      # remove a directory
backup edit mybackup --rm-file /etc/hosts      # remove a file
```

Added paths must exist (same checks as `new`) and are stored as canonical
absolute paths, with symlinks, `.` and `..` resolved, so a backup scans the same
files wherever `run` is started from. A source given through a symlink is
therefore stored as what the link pointed to at that moment; if the link is later
pointed somewhere else, add the new target with `edit`.

Removed paths are matched against the stored form that `show` prints, so you can
drop entries that no longer exist on disk. A path that still exists also matches
through its canonical form (`--rm-dir ./src`, or the symlink you added). A
removal that matches nothing is reported and changes nothing. After editing,
directories are collapsed to non-overlapping parents and any file now covered by
a directory is dropped — the same rules `new` applies. Running `edit mybackup`
with no flags just prints the current configuration.

Run a backup:

```bash
backup run mybackup
```

`run` scans the configured paths and, for each new file content, **compresses
(zstd), encrypts (ChaCha20-Poly1305), and writes a blob** to every configured
destination, keyed by its content id (so identical content is stored once). With
no destination set it records metadata only. Current limit: one blob per
file content.

A file is read only when it may have changed. The catalog keeps, for each file
of the latest version, its size, modification and change times, inode and
device as the last run saw them; a file that has them all as they were is taken
with the content on record, and is not read. A file seen less than three
seconds after it last changed (or dated later than the clock), or that changed
while it was read, is read again by the next run, since another change in the
same tick of its filesystem's clock may not show. The change time moves with
any write, also one that puts the modification time back, so a file has to be
read when either time moved. The device tells another volume mounted at the
same place (a clone of a disk, a snapshot) from the one that was read; a
volume that is mounted again under another device number is read in full,
once. Where those times cannot be trusted, read every file: on a filesystem
without a change time of its own (FAT, exFAT), where putting the modification
time back puts both back; on a network filesystem whose server has a clock of
its own; for a file changed through a mapping that does not move its times;
and after the clock was set back:

```bash
backup run mybackup --rehash
```

The other way round, a run can compare less. `--ignore-inode` leaves the inode
out, for a filesystem that makes inode numbers up (some network and FUSE
filesystems give a file another one on each mount, and every file would be
read). `--ignore-ctime` leaves the change time out, for a run after a
`chown -R` or a `chmod -R`, which moves the change time of every file without
touching what is in it:

```bash
backup run mybackup --ignore-ctime
```

The guarantee is weaker: a file replaced by another of the same size and
modification time (with `--ignore-inode`), or rewritten with its modification
time put back (with `--ignore-ctime`), is taken with the content on record, and
the version has the old content. The mode, owner and times of a file are
recorded as they are now either way. A file taken as unchanged without a field
is marked so in the catalog, and the next run that compares that field reads
it, so a run without the option does not take it as checked. A volume of FAT
or exFAT, which keep no change time, is always compared without one.

Each run records the identity of each volume with its mount point, and a
volume found there with another identity than the one on record has all its
files read. On Linux the identity is the filesystem's own `f_fsid` where it
has one (ext4, btrfs and most others), and otherwise the UUID or serial that
udev reads from the filesystem, in `/dev/disk/by-uuid`: FAT, exFAT and XFS
give the device number as their `f_fsid`, and another stick in the same port
has the same one. That directory is read once per run, and only when a volume
needs it. On macOS and FreeBSD no identity is told, nor on Linux for a
filesystem without a block device (NFS, FUSE) or a system without udev.
Where a volume is compared without a change time (FAT, exFAT, or
`--ignore-ctime`) and it has no identity to compare, now or on record, all
its files are read, every run: a volume swapped in under the same device
number would otherwise be taken for it. So on macOS and FreeBSD every run
reads all the files of a FAT or exFAT volume, and `--ignore-ctime` reads every
file. On FreeBSD an exFAT volume mounted through `fusefs` is not told as
exFAT, and the change time it shows is taken for one; back it up with
`--ignore-ctime` (which, with no identity there, reads its files).

A file is sealed as it is read, 64 KiB at a time, so the memory a run takes
does not grow with the size of the files. The sealed blob of a file is kept
until every destination has it: in memory up to 4 MiB, and past that in a
file of the temporary directory that has no name, so nothing is left of it
when a run ends or is killed. (Where a filesystem cannot make a file without a
name, it is made with a name that is removed before anything is written to it:
a process killed in that instant leaves an empty `.backup-spool.*` file. Some
NFS clients keep an open file that was removed under a `.nfs*` name until it
is closed.) It holds sealed bytes only. The temporary
directory is the configuration directory (`~/.backup`, or where `--config`
says) unless `--temp-dir` names another one, for `run` and for
`verify --repair`:

```bash
backup run mybackup --temp-dir /mnt/nfs/backup-tmp
```

Its filesystem needs room for the blobs that are on their way: at most one per
worker, each no longer than its file (plus a little when the file does not
compress). A run or a repair that cannot make a file there fails before it
records or stores anything; one that fills the directory up later fails like
on any other write error.

**Each destination is kept up to date on its own.** The catalog records which
destination holds which blob, and every run stores, at each destination, the
blobs of the current files that it does not hold yet:

- A destination added with `backup edit mybackup -t <path>` is filled by the next
  run with everything that is backed up now, copied from a destination that
  already holds it (the same bytes, so one key opens every copy).
- Content that was recorded while the backup had no destination is stored once
  it has one.
- A destination that cannot be written to (a disk that is full, a mount that is
  gone) does not stop the run. The other destinations are supplied, the version
  is recorded, and the run then **exits with status 1** and names the destination
  that failed. Once it can be used again, the next run stores there what is
  missing. The same goes for a destination that did not get a blob because no
  copy of it could be read.
- A file that could not be read stays in the version as it was backed up last,
  and so does a directory that could not be listed, or whose ignore rules could
  not be read, with everything below it.
  An entry is recorded as deleted only when the listing of its directory ran to
  its end without it, whatever else could not be read in that run. The blob of
  a file that is carried is copied to a destination that lacks it like any
  other. If no destination holds that blob (it was recorded while the backup had
  none), there is nothing to store it from: the destination is reported as not
  supplied and the run exits with status 1, until the file can be read again.
- A directory that a volume is mounted on is remembered as a mount point, and
  so is the mount point of the volume each source and each configured file is
  on. When the volume is not mounted in a later run, what was on it stays in the
  version, and the skipped-files log says so. That holds whether its mount point
  is left as an empty directory, removed with it, or replaced, and whether a
  directory on the way to it is. Once the volume is gone for good,
  `backup run <name> --accept-unmounted <path>` lets go every mount point at or
  below the path, and what was on them ends. A path with no mount point at or
  below it is reported, and the run goes on.
- Another volume mounted where one was is not told apart from it: the next run
  backs up what is on the new one, and what was only on the old one ends.
- A volume mounted on a single file (a bind mount of a file) is not remembered:
  once it is unmounted, the file under it is backed up in its place.

A version can be restored from a destination once that destination holds every
blob of it. It can be recovered from that destination alone, without this
host's catalog, once a catalog that has the version is published there too (the
version is then sealed there). `run` prints this for each destination, and
`view` and `restore` show it for the version they are asked about:

```text
Stored 2 object(s).
  /mnt/disk-a: 2 stored, version 3 can be recovered from here alone
  /mnt/disk-b: 0 stored, version 3 can be recovered from here alone
```

Every run publishes the catalog at each destination it could use, once the
version is recorded: the catalog is sealed to the backup's public key and
stored in the backup's directory there (`catalog/<n>`), with a small tagged
head that names it (`heads/<n>`); `<n>` grows with each publication. A
`verify --repair` that changed something publishes too. Nothing that is
there is written over. A publication that did not reach a destination (a disk
that filled up or went away half way) is kept, sealed, in `.<name>.publish/`
in the configuration directory, and the next `run` or `verify --repair`
finishes it there before it does anything else; that destination is reported
as failed until then. Leave that directory alone: a kept catalog that is gone
is given up, and the next command publishes a new one in its place. A run
never stores what is in it (the skipped-files log says "Catalog being
published left out"). `backup verify` checks the published catalog at each
destination too (its size, or with `--deep` its bytes): one that is gone or
damaged, or a destination where no catalog published there has the latest
version (a publication there did not go through), makes the check fail, and
`verify --repair` publishes it there.

A run fills a destination with what is backed up *now*. Files that only earlier
versions have are not copied to a destination that was added later, so those
versions stay restorable only from the destinations that had them.

Removing a destination (`backup edit mybackup --rm-to <path>`) forgets what it holds.
Added again, it counts as empty and the next run fills it again. The files
already there are not trusted: one that is exactly what the catalog has on
record is taken, and anything else is left as it is and reported (move it away
for the next run to store the file's content there).

A destination path is stored as an absolute path (`-t store` means `store` below
the directory you are in when you add it), so it is the same place wherever
`run` is started from. `new` and `edit` make the directory when the destination
is added, with the backup's own directory in it (see below); a run never does.
They also write a small marker there that names the destination, tagged with a
key of the backup: `edit` takes it from the key cache, or asks for the recovery
phrase when the cache is not there (and fails where it cannot ask). A disk that
holds the marker of a destination of the backup (a copy of one) is not added as
another destination; a disk that was a destination before and is added again
keeps its marker.

A run, and `verify --repair`, checks each destination before it uses it: its
directory and the backup's directory in it are there, and the marker is the
one on record. A run that finds either directory missing takes it for a disk
that is not mounted (an unmounted disk leaves its empty mount point); one that
finds no marker, or another one, takes it for another disk (or two disks
swapped). Either way it writes nothing there, reports the destination as
failed and exits with status 1, and `verify` leaves what it holds on record.
For a new disk in its place, remove the destination and add it again (`backup
edit mybackup --rm-to <path>`, then `-t <path>`): the record of what the old
disk held is forgotten, and the next run fills the new one. A
destination that is the directory of another one (a link to it), lies inside it
or holds it is refused, like one whose path goes through a link to what is not
there or goes up (`..`) below what is not there. The names of the directories
made for a destination are put on disk; nothing is made in a directory that can
be written to and not read (mode `0300`).
Run `backup verify` after a destination was away.

Each backup keeps its objects in a directory of its own at a destination, named
after its public key (`b` and 32 hex digits), so several backups can share one
destination, and a machine that has only the recovery phrase finds its backup
there.

### S3 destinations

A destination can be a bucket of an S3-compatible service, with a prefix or
without:

```bash
backup new mybackup -d /home/user1 -t /mnt/disk-a -t s3://aws/my-bucket/backups
backup edit mybackup --to s3://rustfs/backups
```

`aws` and `rustfs` are hosts of s3m's configuration (`config.yml` in
`$S3M_HOME`, otherwise `~/.config/s3m`): the endpoint or region, and the access
key and secret key. `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, when they
are set, take the place of the keys of every host. Keys are never part of a
target. An endpoint is reached over `https`; `http` is
taken only for a loopback address. A target is kept in one spelling (no
trailing `/`), and its prefix has only letters, digits, `.`, `_`, `-` and `/`.

When an S3 destination is added, `new` and `edit` first check that the service
refuses to create an object where one is (`If-None-Match: *`, for a PUT and
for the completion of an upload in parts): every write that must not replace
what is there rests on it, and a service that ignores it is refused. They
then write the marker, as at a disk. A destination that is in another of the
backup, or has one in it (the same bucket of the same endpoint, whatever the
hosts are called, with one prefix inside the other), is refused, and so is
one inside the objects of the backup.

A destination is never printed with what was typed for it: messages, `show`
and the reports of a run name an S3 destination by its target as it is kept
(`s3://aws/my-bucket/backups`). A value that may name an S3 target (it has
`://` or `s3:` in it) is refused where a command takes a local path, and is
not shown. A destination kept by an earlier release in a form that cannot be
shown is named by its number (`S3 destination #3`), and is removed by it:
`backup edit mybackup --rm-id 3`. A disk kept at a path that looks like an S3
target is not used: mount or link it at another path and move it there with
its records, `backup edit mybackup --rm-id 3 --to /mnt/disk-a` (the marker on
the disk says it is that destination).

What backup assumes of a bucket, and what to set on it:

- **One writer.** As with a disk, a backup has one writer: stop the former
  host's runs before a recovered backup runs.
- **The same place.** The endpoint and bucket of a host stay what they were
  while a command runs; a host moved to another place is another destination
  (its marker is not there).
- **https.** A service on the local network that speaks only `http` (a NAS)
  is reached through a TLS proxy, or on a loopback address.
- **Stopped uploads.** A write stopped half way leaves an upload in parts,
  which the next run or repair aborts. A lifecycle rule that aborts incomplete
  multipart uploads after a few days keeps a bucket clean of those that
  nothing comes back for.
- **Versioned buckets.** backup never replaces or deletes a blob, a head or a
  catalog, so versioning keeps nothing more of them; what a repair writes again
  is a new object. Objects that no catalog records (a run stopped before it
  recorded them) stay until they are removed by hand. Each run, repair and enrollment
  writes a small probe under `.tmp/probe-` in the backup's objects and
  deletes it; in a versioned bucket every probe leaves a noncurrent version
  and a delete marker. A lifecycle rule for that prefix (`<prefix>/<namespace>/.tmp/`)
  that expires noncurrent versions and expired delete markers keeps them
  from adding up.

### Recovering a backup

When the catalog is lost with the host or the configuration directory, one
destination and the recovery phrase are enough to get the backup back:

```bash
backup recover mybackup --from /mnt/disk-a
backup recover mybackup --from /mnt/disk-a --generation 4   # an older publication
backup recover mybackup --from s3://aws/my-bucket/backups   # needs the host in s3m's config
```

`recover` asks for the recovery mnemonic on the terminal, reads the catalog
that the last run (or repair) published at that destination, and checks it
before it uses it: the destination's marker and the head are tagged with a key
that only the phrase gives, and the head names the sealed catalog by its
length and hash. A catalog that is damaged, cut short, of another backup or of
another destination is refused, and nothing is installed. The recovered
catalog is put in place as the backup's, with its key cache, under a name that
must be free in the configuration directory, and only if no catalog there is of
the same backup under another name (it would be a second writer); nothing is
written at the destination. `restore` works at once.

`recover` says which version the destination holds whole. A catalog published
there can name a version whose blobs did not all get there (a run that could
not store one, for example): those files are restored from the other
destinations if they have them, and the files of the version the disk holds
whole are restored from it alone.

The disk may be mounted somewhere else than before: the destination takes the
path given with `--from` (or keeps the path on record, when that path leads to
the same directory). A destination on record at that directory, under any
spelling or through a link, is **detached** (`detached:<id>`): it keeps its
records and is skipped. Adding its disk where it is now, `backup edit
mybackup --to <path>`, makes it that destination again (its marker says which
one it is), with its records; `--rm-to detached:<id>` forgets it. (A directory
whose name looks like that is given as a path: `./detached:<id>`.) An S3
destination recovered from is where its target is now. Every other S3
destination on record is looked at: one whose marker is the recovered one's
(another host name for the same place) is detached as `detached-s3:<id>`, one
that is the same place and was never enrolled is removed, and one that cannot
be looked at is reported and kept. A detached destination is taken back only
at a place of its own kind: a disk at a path, an S3 destination at a target.

A backup recovered from an older publication (`--generation`) restores what
that publication has; runs and repairs leave the destination it came from
alone, since it holds catalogs newer than the recovered one.

Before the recovered backup runs, stop the former host's scheduled runs: a
backup has one writer. The destination recovered from is not counted as
holding a recoverable copy until the next `run` or `verify --repair` publishes
the catalog there again. Run `backup verify mybackup` (with `--deep` to read
every blob) before relying on the other destinations.

A version is marked **complete** only when its metadata is committed (after the
run has stored what it could), so an **interrupted run is safe**: it leaves an
unfinished version that `view` ignores (showing the last completed snapshot; it
cannot be asked for by number either).

An interrupted run also **keeps what it stored**. Each copy of a blob is
recorded in the catalog, together with the blob's key, as soon as it is at its
destination, before the next copy of that blob is written. The next run stores only what is not recorded yet, records
the version, and marks every version that a destination now holds in full. Only
a blob that was written and not yet recorded when the run was stopped (at most
one for each upload that was under way) is written again. Content that was
stored for a file that is gone by the next run stays recorded and unused; a
future `prune` will reclaim it.

Routine runs read the local `<name>.wkey` cache and need no secret, so they work
unattended (for example from `cron`). If that cache file is missing, `run` (and
`verify --repair`) asks for the recovery mnemonic, takes it only if it is the
backup's, and writes the cache again. A cache that is damaged or belongs to
another backup, or one that others can read, is refused with a message that
says to remove it (the phrase gives it again). A run
never stores a `.wkey` file of the configuration directory, even when that
directory is below a source: the skipped-files log says "Key cache left out".

**One command at a time.** Every command that changes a backup (`run`,
`verify --repair`, an `edit` that adds or removes something, `new`,
`recover`) locks it
while it works (an advisory lock on `~/.backup/<name>.lock`), so two of them can
never write to the same catalog or mix their work. If you start one while another
is still at work on the same backup, it changes nothing, asks for nothing, and
exits at once with status **75**. `run` and `verify --repair` can wait for the
other command instead:

```bash
backup run mybackup --wait
```

| Exit status | Meaning |
|---|---|
| `0` | The command succeeded. |
| `1` | The command failed. |
| `2` | The command line was not understood. |
| `75` | Another command is at work on this backup; nothing was changed. |

75 is `EX_TEMPFAIL` ("try again later"), so a `cron` job can tell a run that
overlapped the previous one from a run that failed. The lock is released when
the process that holds it exits, however it ends, so a crashed or killed run
never leaves a backup locked and there is nothing to clean up: leave the
`.lock` file where it is. Different backups do not block each other, and
commands that only read (`show`, `view`, `restore`, `verify` without
`--repair`, `edit` without changes) do not take the lock.

Runs show scan progress by default, including active hashing workers and the
SQLite metadata write phase. Use `-q` or `--quiet` to suppress progress and
summary output.

Preview a run without updating metadata:

```bash
backup run mybackup --dry-run
```

### Consistency — what to back up

`backup run` takes a **fast, point-in-time snapshot of the filesystem state**,
and the data is uploaded afterwards. Each file is captured as a coherent read,
but the snapshot is **not an atomic image of the whole set** at one instant (no
filesystem/LVM/ZFS snapshot is taken). What this means in practice:

- **Databases and other live, multi-file state:** take an application-level dump
  or backup **first**, then point `backup` at the result. For example run
  `pg_dump` / `mariadb-backup` (or `mariadbbackup`) to a directory, and back up
  that directory — backing up live data files directly is not guaranteed
  consistent.
- **Prefer directories with stable / infrequently-changing data.** That is the
  intended target.
- **Files that change during a run** (e.g. busy logs) are captured as they exist
  **at the moment they are read** — a coherent snapshot of that file at that
  time, just not necessarily the instant `run` started. The next run picks up
  any later changes.

Check that every stored blob is still in place:

```bash
backup verify mybackup
```

`run` trusts the catalog when deciding what to upload, so a blob deleted directly
from a destination (e.g. a botched sync, bit-rot cleanup, or an accidental `rm`)
would otherwise go unnoticed. `verify` re-checks every destination against the
catalog and reports any blob copy that is missing or that does not have the
size it was stored with. It reads no secrets and does not update backup records
or blobs.

The catalog keeps, with the key of each blob, the length and the BLAKE3 hash of
the blob as it was stored. That is a hash of encrypted data: it says nothing
about your files, and comparing a copy with it needs no mnemonic. To read every
copy and compare its bytes, which also finds a copy that changed without
changing size (bit rot), add `--deep`:

```bash
backup verify mybackup --deep
```

`verify` **exits with status 1 when a copy is missing or damaged**, also with
`-q`, so a scheduled check can be relied on to say so. `verify --repair` exits with status
1 only for what it could not put right: content that is gone from every
destination and from the source, a destination that could not be read or
written, or a destination where another file is at the name of a blob (it is
left as it is; move it away for the blob to be stored there).

A destination holds a blob when the catalog records the copy **and** the file is
in place as a regular file of the recorded size (a directory, a pipe or a
device at its path is not one, and is not read). A file that is there without a
record (left by a run that was stopped between writing it and recording it, or
by a destination that was removed and added again) does not count for a check
or a run. A repair looks at it when it has no recorded copy to work from: if
its bytes are those of the blob on record, it is the copy the repair works from.
It is put on disk again where it is (compared, and synced with its directory),
and counts from then on (a file that was only found is not known to be safely
on disk). A run does the same for content that no destination has a counted
copy of, before it seals the content again: a destination that was removed
and added again keeps the blobs it had.

Every destination is expected to hold the blobs of the versions, old ones
included. A blob that an interrupted run stored for a file that no version has
is expected nowhere: it is not reported as missing where a destination lacks
it, and `--repair` does not copy it there. Its recorded copy is checked all the
same, because the next run that finds the file goes by that record: if the copy
is gone or damaged, `verify` says so and `--repair` drops the record, so that
run stores the content again.

Repair missing blobs with `--repair` (with `--deep` to find the damaged ones by
their bytes first; a damaged file is reported and left where it is, and the
blob is stored there once it is moved away):

```bash
backup verify mybackup --repair
```

For each blob that a destination lacks, repair restores it the cheapest safe way:

- **copy from a healthy destination** when another destination still has the blob
  (the content key is unchanged, so all copies stay byte-identical). The copy
  is read and compared with the catalog before it is written anywhere, with or
  without `--deep`: a damaged copy is never passed on. It stops counting, and
  it is not written over: the damaged file is left where it is, and reported,
  until it is moved away; then the blob is written there like one that is
  gone. `run` checks a copy the same way before it brings it to a destination
  that was added.
- **work from a copy that has no record** when no recorded copy is good and a
  destination has the blob all the same, with the bytes on record. Something of
  the blob's size there that cannot be read is reported, and the blob is not
  sealed again while it may be that copy. Otherwise
- **re-seal from the source file** when the blob is gone from *every* destination:
  the original file is re-read, checked against its content id, re-encrypted with a
  fresh content key and written to the destinations; a repair replaces the
  content key on record once the first of them has the new blob, together with the record of that
  copy. Re-sealing reads the source files and may prompt for the recovery
  mnemonic.

A blob that is gone from every destination **and** whose source file is missing or
has changed cannot be recovered; `verify --repair` tells how many there are and
lists the first hundred of those content ids.

A repair also brings the catalog in line with what it found: a copy that is in
place is marked verified, one that it wrote is marked uploaded, and one that is
lost for good no longer counts as stored. The versions that need a lost blob are
then no longer shown as restorable from that destination, and a version that a
destination now holds in full is.

A repair records each copy that is gone as it finds it and each copy as it
writes it, so one that fails or is stopped half way (a destination that cannot
be written to) has on record what it found and wrote up to then. Which versions
a destination now holds in full is worked out at the end of a repair, and only
for a destination where that repair got an answer for every blob: after one
that was stopped, or that could not look at, read or write something there, a
version may be shown as not restorable from a destination that holds all of it,
until the next `verify --repair` that gets through.

A recorded copy that cannot be looked at or read right now (a permission, an
I/O error) is not treated as lost: its record stays and the blob is not sealed
again while that copy may still be good. Such a copy, and a destination that
does not take a blob, hold back nothing else: every other blob is checked and
repaired, and the command then lists what it could not check or repair and
exits with status 1. Run it again once the destination can be read and written.

"In place" means that the blob is there with the size it was stored with, not
that its bytes are intact: only `verify --deep` reads every blob. A repair
without `--deep` reads only the copies it tries to work from, so it never
passes a damaged copy on, but a copy with other bytes of the same size goes
unnoticed where the repair never reads it. After `verify --deep` found damage,
repair with `--repair --deep`, move the damaged files it reports away, and
repair again.

Show configured backups:

```bash
backup show
```

Browse the backed-up file tree of a snapshot (alias: `browse`):

```bash
backup view mybackup
```

`view` reads the versioned metadata and prints the actual captured file tree,
below a header that says which destinations the version can be restored from.
By default it shows the latest snapshot to a depth of 2, annotating deeper
directories with their file count. Each file is shown with a stable id (`[N]`)
in the left gutter. Use `-d`/`--depth N` (`0` for the full tree) and
`--version V` to change what is shown:

```bash
backup view mybackup -d 0               # full tree, with file ids
backup view mybackup --version 3        # an older snapshot
```

Pass a target to act on a specific entry:

```bash
backup view mybackup 7                   # resolve file id 7 (also "#7")
backup view mybackup /home/user/docs     # drill into a directory subtree
```

A numeric target is a **file id** — `view` prints its full path, and `restore`
takes the same id. The id is the file's stable database key, so it
stays valid across listings and depths for that version. An absolute-path target
lists that directory's subtree. (Directories are addressed by path, not id.)

The path must be the **full absolute path** as stored (e.g.
`/home/nbari/projects/rust`, not `/rust`); matching is exact, with no partial or
fuzzy resolution — use the file ids for a shorter handle.

Restore files into a directory:

```bash
backup restore mybackup --into /tmp/restored                  # everything, latest version
backup restore mybackup --version 3 --into /tmp/restored      # an older snapshot
backup restore mybackup 7 --into /tmp/restored                # one file, by id
backup restore mybackup /home/user/docs --into /tmp/restored  # a directory, or a file, by path
```

`restore` asks for the recovery mnemonic, on the terminal. It needs nothing else
that is secret: not the naming-key cache, and nothing that is not in the catalog
and at the destinations. A mnemonic that is not the backup's is refused before
a blob is read or anything is created in the directory restored into.

Each file is written below the directory given with `--into` (`-C`) at its
**whole original path**: `/home/user/docs/a.txt` becomes
`/tmp/restored/home/user/docs/a.txt`. The directory is created if it is missing.
A target selects by the same rules as `view`: a file id, or the full absolute
path of a file or of a directory (every file below it). A file id is that file
and no other.

What a restore writes is what was backed up, and it checks that:

- A blob is opened with the key the catalog has for it, and the content is
  written only if its keyed digest is the content id on record. A blob that was
  changed, or that holds something else, is never written out.
- A blob is looked for first at the destinations that are recorded to hold it,
  in the order they were configured, and then at the others. So a version that
  no single destination holds in full is restored as long as each of its blobs
  is somewhere. When a blob had to come from a destination that is not recorded
  to hold it, the summary says so. It means that no recorded copy of it could be
  used, so that copy may be the only good one. `verify --repair --deep` is the
  way to put that right: it compares a copy with the catalog before it uses it,
  works from the good one, and writes the others again from it.
- A file whose content no destination gives, or that cannot be written, is
  reported on stderr with the reason (also with `-q`), and the other files are
  restored. The first 50 files that were not restored are listed, the ones that
  failed before the ones that exist, and the rest are counted. The command
  **exits with status 0 only when every selected file is in place**, and with 1
  otherwise.

What is in the way stays, unless you say otherwise:

- Whatever has the name of a restored file is left alone, the file is reported
  as not restored, and the exit status is 1. With `--overwrite`, a file or a
  link is replaced: by a new file, so the old one's mode, owner and links are
  gone.
- A directory that has the name of a restored file is never replaced, and
  neither is a device, a pipe or a socket.
- Below the directory given, a link is not followed: a file whose path would go
  through one is not restored. (The directory given may itself be a link.)
- Nothing is written into the backup's own directories, the configuration
  directory and the destinations, or over the catalog where the configuration
  has a link to it, and a link that leads to one of them is not replaced. They
  are recognized by what they are, so also through a link or under another
  spelling of their name; what is not there (a destination whose disk is not
  mounted) is known by its path alone, as it is written. The names of the files
  SQLite makes next to the catalog (`-wal`, `-shm`, `-journal`) are kept free
  in its directory, whether the files are there or not, under any spelling that
  a volume may take for the same name: one that differs in case, in Unicode
  normalization (`é` composed or as `e` and an accent), or by characters a
  volume does not see (such as a zero-width joiner), as APFS, HFS+ and a
  casefolded ext4 may. When the catalog's own file name is not ASCII (a
  catalog reached through a link), those rules go beyond what can be told, and
  every name in that directory that ends as the side file does (`.db-wal`) is
  kept free. A restored file or directory with such a name is reported, not
  written. Two things are not recognized: a part of
  such a directory that is mounted a second time somewhere else, and what a
  link *inside* a destination leads to. Do not restore over those.
- Two files whose names are the same to the filesystem restored into (`A` and
  `a` on a volume that ignores case) are not written over each other: the
  second is reported.

Current limits of `restore`:

- **Entries and their attributes.** Files, directories (empty ones too),
  links (the bytes they hold, whatever they lead to) and pipes are made with
  the mode and the modification time they had, as precisely as the
  filesystem keeps a time (a volume with whole seconds keeps whole seconds).
  A file is written for its owner alone (`0600`) and takes its mode only once
  it is whole; a link or a pipe is made in a directory of the restore's own
  next to its place (`.backup-restore.<random>.<n>.tmp`, mode `0700`), given
  its attributes there and moved into place; a directory takes its attributes
  after what is in it, so a read-only one is filled first.
- **Owners.** Owners and groups are given back when root restores. Anyone
  else gets their own entries, with the recorded group where they are one of
  it; the bits on record are for those on record, so an entry that is not
  its recorded owner's has no set-user-id bit, one that is not its recorded
  group's has no set-group-id bit, and the mode is narrowed so that nobody
  gains access by the change (the group it has now and everyone else get
  only what both the recorded group and everyone else had). A set-id or
  sticky bit the system refuses is left off, keeping as many of the others
  as it allows. Each such entry is listed, also with `-q`.
- **Volumes without modes.** A volume that gives what is made more access
  than asked (FAT mounted with a mask that lets others read) is refused
  before anything is written to it: mount it with a private mask
  (`umask=077`), or pass `--wider-modes`, and each entry that has more
  access than on record is listed. Without it, a file or a pipe whose mode
  comes out wider is not put in place, and a directory that does is left to
  its owner alone and told as failed. With it, a directory above what is
  selected that exists with more access than on record is taken as it is,
  and listed; without it, nothing is restored into it. An entry that has
  less than on record, or another owner, is listed with what it has and
  what is on record. A directory that cannot be made or prepared fails what
  is below it as well. On a volume that gives
  every client one owner (NFS `all_squash`), nothing the restore makes is
  its own alone, so links and pipes made there are only as safe as that
  volume.
- **What is left as it is.** Sockets and devices are recorded and listed as
  left out, not made (a program makes its socket), and pipes are not made on
  macOS. A directory that exists keeps its attributes unless `--overwrite` is
  given, and is reported when its mode (or, for root, its owner) is not the
  one on record; one that gives others more than on record (a permission, or
  a sticky bit it lacks) is not restored into at all without `--overwrite`.
  With `--overwrite` it gives nobody but its owner more than the recorded
  mode while it is filled, and takes that mode at the end; a
  restore that is stopped can leave it writable by its owner. The directories of the backup above what is
  selected come with it (a single file is restored with the directories it
  was in, made with their attributes, or checked when they exist); one made
  on the way that is not in the backup (`--into` itself, the directories
  above a source) is its owner's alone (`0700`). A directory that exists and
  that the restoring user may not read (`0300` for its owner) is not restored
  into, even with `--overwrite`: give that user read access first. Access
  control lists and extended attributes are not restored.
- Hard links: the names in the backup of one file (one device and file
  number, read with the same content and attributes) are recorded as a set,
  and a restore gives the second and later names of a set as links to the
  first one it put in place. A name whose other names are not in the backup
  (outside the sources, or ignored) is a file of its own, as is one restored
  alone. Where a link cannot be made (another volume, a filesystem without
  hard links, too many links), or the file in place is no longer the one
  restored, the name is written as a file of its own; the summary tells how
  many names were linked.
- There is no restore to the original paths by default: `--into` is required.
  (`--into /` writes each file where it was, with the limits above.)
- A file is written, and given its mode, owner and time, in a directory of
  the restore that only the restorer may open, made in the directory the file
  goes to (`.backup-restore.<random>.<n>.tmp`), and then put in place, so
  under its own name a file is whole or absent, and nobody else can open it
  before it has its own mode. Such a directory is removed when its last
  file is done; a restore that is killed can leave the ones of the files it
  was writing. One exception: a filesystem that gives every file a
  second, short name, as FAT does. There such a directory can be opened under
  its short name while files are written in it, and an entry of the backup
  that is named like that short name is reported and not restored.
  Without `--overwrite`, the filesystem restored into has to support hard links
  (that is how a file is put in place without replacing anything).
- Leave the directory restored into alone while a restore runs. Someone else who
  can write there can move a directory or swap a file under the restore; it does
  not follow links and reports a file that is not the one it wrote, but it
  cannot hold the tree still.
- A restore opens the catalog read-only, and so do `view`, `show`, `verify`
  without `--repair` and an `edit` that changes nothing: nothing in the catalog
  changes. (Where its directory can be written, SQLite may make its two helper
  files next to it, `-shm` and an empty `-wal`; they hold nothing of the
  backup.) The catalog can be on a volume that cannot be written. There it is
  read as the file it is, on the understanding that no other command writes to
  it meanwhile, and it is refused if a change is still waiting in the
  write-ahead log or the rollback journal next to it (a copy taken while a run
  was at work): take the copy when no command runs.
- A file is opened as its blob is read and written straight to its temporary
  file, so a restore takes the same memory for a file of any size. What a
  blob gives is not trusted until all of it was read: the file is put in place
  only when the blob ended as it was sealed and its content is the one on
  record, and its temporary file is removed otherwise.
- A file that exists is left alone (without `--overwrite`) before its content
  is fetched, so a restore that is run again into the same directory reads
  only what is still missing.

Metadata is stored in SQLite under `~/.backup/<name>.db`, with the naming-key
cache alongside it as `~/.backup/<name>.wkey`. Scan errors and skipped entries
are written to `~/.backup/<name>-skipped_files.log` when needed.
`~/.backup/<name>.lock` is the file that commands lock while they change the
backup.

The catalog carries a format number. This version opens its own format (18)
only. A catalog in another format is refused with a message and left
untouched: that includes the catalogs of 0.4.1 and earlier (0.1.x stored names
as text, 0.2.0 did not record what each destination holds, 0.3.0 kept a random
naming key and wrote its objects at the top of a destination, 0.4.0 and 0.4.1
wrote formats 12 and 13).
There are no migrations yet: remove `~/.backup/<name>.db` and
`~/.backup/<name>.wkey` and create the backup again with `backup new`. The
objects that 0.3.0 and earlier wrote at a destination are not read, and can be
removed once the backup is made again. An earlier release cannot open a
catalog made by this version.

Files added with `-f/--file` are scanned together with the directories. If one
no longer exists, the run still completes and lists it in the skipped log:

- `Missing configured file`: the file is gone and its directory is still there.
  It is recorded as deleted in the new version.
- `Configured file not reachable`: its directory is gone too (for example a
  volume that is not mounted). The file may still exist, so, as with any entry
  that could not be read, it stays in the version as it was.
- `Configured file is reached through a symlink`: a directory on the way to the
  file has been replaced by a symlink, so what is there now is not the file that
  was added. It is not read and stays in the version as it was; add the file
  again with `edit -f` and remove the old entry.
- `Relative configured file skipped`: a relative path stored by an earlier
  version, which would name a different file in every working directory. It is
  not scanned; add the file again with `edit -f` and remove the relative entry
  with `edit --rm-file`.

Remove the file from the backup with `edit --rm-file` to stop the report.

**Symlinks are not followed.** A symlink found during the scan, whether it points
to a file or a directory, inside or outside the backed-up tree, is recorded as a
link, with the bytes it holds; its target is not read or descended into. A path
that an earlier version recorded as a file and that is a symlink now ends the
file there and starts the link. Directories (empty ones too), pipes, sockets and
devices are recorded the same way, with their mode, owner and modification time.
A restore makes them again, with their attributes (see `restore` below).

The directories and files you add with `-d` and `-f` are resolved once, when they
are added (see `edit` above), and `run` checks that they still are what was
added. If a source directory has since become a symlink, or leads through one,
`run` stops and tells you which path to add instead, as it does for a source
directory that no longer exists.

Each file is checked again just before it is read, so a path that turns into a
symlink while the backup runs is skipped (`Changed during backup`). `backup` does
not take a snapshot of the tree: on files that are being replaced during a run
this check narrows the window, it does not close it.

**File names are kept exactly as they are on disk.** The catalog records the
path of every source and of every file found under it as raw bytes. A name that
is not valid UTF-8 (one left in a legacy encoding such as Latin-1, Shift-JIS or
GBK) is backed up under exactly those bytes, so a restore can recreate it, and
two names that differ only in such bytes stay two files. Where a name is printed
(`view`, `show`, `edit`, the skipped log, error messages), each byte that is not
valid UTF-8 and each control character, such as a line break, is written as
`\xNN`, and a literal backslash as `\\`: every name takes one line and no two
names look the same.

`view` and `restore` take a path of the backup back as it was printed: a path
that a message or the `Path:` line of `view` showed, or one put together from
the names `view` lists, can be given as it is.

```bash
backup view mybackup                                   # lists /data/caf\xE9.txt
backup restore mybackup '/data/caf\xE9.txt' --into /tmp/restored
backup restore mybackup '/data/a\\b' --into /tmp/restored    # a name with a backslash
```

A path is looked up as it is typed first, so one typed with a single backslash
of a name (`/data/a\b`) still finds it. When nothing is there as typed, it is
read as a listing spells it (`\xNN` a byte, `\\` a backslash), and a malformed
escape there (`\x4`, a backslash at the end, `\x2F`, which is never a name's)
is an error that says what is wrong. When both readings find something (a name
with the characters `\xE9` in it, and one with that byte), nothing is chosen:
both are shown, as a listing spells them. Give the one meant with `--literal`
and its raw bytes, or, for a file, by its id: `--literal` takes the path as its
bytes alone, never as a listing spells one, and always reaches the entry those
bytes name:

```bash
backup restore mybackup --literal $'/data/caf\xe9.txt' --into /tmp/restored
```

Raw bytes, as `$'…'` in bash or zsh, are also the way to give such a path to
`-d`, `-f`, `--rm-dir` or `--rm-file`.
Destinations (`-t`) are text: the path of a local destination has to be valid
UTF-8.

## Ignore rules

By default, `backup run` reads `.backupignore` files using **gitignore-style
patterns** to exclude paths from the scan. Put a `.backupignore` in a backed-up
directory; like `.gitignore`, it applies to that directory and everything below
it (nested `.backupignore` files in subdirectories also apply). One in a
directory above a backed-up directory applies to it too (and, with
`--gitignore`, a `.gitignore` there). Ignore rules
apply to directory scans only: a file added with `-f/--file` that lies outside
every configured directory is always backed up. A file inside a configured
directory is not kept as a separate entry (see `edit` above), so that
directory's ignore rules decide. An ignore file that is itself a symlink is still
read as an ignore file. `.ignore` files, which other tools use, are not read.

Syntax (same as `.gitignore`):

- `name/` — a **trailing slash** matches directories only.
- `target/` — **no leading slash** matches anywhere in the tree (every `target/`
  at any depth).
- `/target/` — a **leading slash anchors** to the directory containing the
  `.backupignore` (only the top-level `target/`).
- `*.log`, `**/cache/` — glob (`*`) and recursive (`**`) wildcards.
- `# ...` — comment; blank lines are ignored.
- `!keep.log` — `!` **negates** a previous pattern (re-include).

### Example: Rust + Terraform

A `.backupignore` that skips Rust build output and Terraform's local state and
plugin cache:

```gitignore
# Rust build artifacts (any crate, any depth)
target/

# Terraform's regenerable plugin/module cache (re-created by `terraform init`)
.terraform/

# common regenerable noise
node_modules/
*.tmp
*.log
```

Use `target/` (no leading slash) so it matches every crate's build dir in a
workspace; use `/target/` if you only want to skip the one at the root. For a
single project rooted at the repo, both behave the same.

Only ignore things you can **regenerate**. For example, don't blanket-ignore
Terraform `*.tfstate` (it can be the source of truth for a local backend) or
`.terraform.lock.hcl` (pins provider versions) — those are usually worth backing
up.

The `.backupignore` file itself is included in the scan unless a pattern
explicitly ignores it.

Also apply `.gitignore` rules on top of `.backupignore`:

```bash
backup run mybackup --gitignore
```

Disable all ignore files (back up everything):

```bash
backup run mybackup --no-ignore
```

## Security model

Backups are designed around an untrusted remote store: the backup host holds
the public key and the cached naming and catalog keys, never the
content-decryption (private) key.

- **Recovery root:** a 12-word BIP-39 mnemonic. Three independent keys are
  derived from it with HKDF-SHA256, each under a label of its own: the X25519
  content keypair, the naming key and the catalog key. Only the public key is
  stored in the catalog; the private key is derived transiently from the
  mnemonic and never persisted.
- **Naming key:** keys the BLAKE3 content identifiers, so the ids stored in the
  catalog are opaque to anyone without it (no known-file confirmation, no
  cross-backup correlation).
- **Catalog key:** tags the catalogs of the backup, so that a new machine with
  only the mnemonic can tell a genuine catalog published at a destination from
  one made by the store or by anyone who holds the public key.
- **Key cache:** the naming key and the catalog key are cached in
  `<name>.wkey` (owner-only, never uploaded) so routine runs stay unattended.
  It is bound to the backup's public key, so the cache of another backup is
  refused. Deleting `<name>.wkey` forces a one-time mnemonic prompt, which
  doubles as a recovery-phrase self-test.
- **What stays plaintext (by design):** file paths and names in the catalog, to
  keep the metadata browsable as a map. Content download/decrypt is gated behind
  the mnemonic.
- **Limitation:** because `<name>.wkey` is a persistent plaintext cache, a local
  root user can read the naming key and de-anonymize the identifiers, and could
  tag a catalog for the backup. Content is
  still never decryptable without the mnemonic. Keyring/TPM-backed key storage
  is future work.

Primitives: X25519, ChaCha20-Poly1305 (AEAD), HKDF-SHA256, BLAKE3 (keyed), and
BIP-39. Keys, and the program's own buffers that plaintext passes through, are
wiped from memory when they are dropped (`Zeroizing`); the buffers inside zstd
and the state of the keyed hash are not.

## Design direction

The goal is to support:

- encryption with a key of its own for each file content
- content-addressable encrypted blobs
- deduplication by keyed content identifier
- complete version history
- deleted-file tracking
- point-in-time restore
- storage backends: local filesystems and S3-compatible services today

SQLite is currently the authoritative metadata store. Storage backends should be
blob repositories only; metadata should remain the source of truth.

## Platform support

`backup` targets **unix only — Linux, macOS, and FreeBSD**. It relies on unix file
semantics (owner-only mode bits for the key cache and the sealed catalogs kept for
publication, and unix file and directory handling at the destinations and in a restore), so Windows is not supported and the build fails there by
design. Windows users can run it under WSL.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features
cargo test
```

The project uses Rust 2024 and strict lint settings. Warnings, `unwrap()`,
`expect()`, panics, unchecked indexing, and large stack arrays are denied.

Diagnostic tracing is disabled by default. Use `RUST_LOG`, for example
`RUST_LOG=backup=debug cargo run -- run mybackup`, when debugging internals.

`backup --version` prints the version with the commit it was built from, for
example `backup 0.1.1 (8ba707eac 2026-11-28)`; `backup -V` prints the version
alone.

## Releasing

A release publishes the exact commit that **Test & Build** passed on `develop`:

```bash
just bump        # on a clean sandbox: test, bump the version, update Cargo.lock, test, signed commit
just release     # after CI OK on develop: build, verify and publish, then fast-forward main
```

Use `just bump-minor` or `just bump-major` for a minor or major version. The
release notes are the commit subjects since the previous version; once the
project keeps a `CHANGELOG.md`, the bump dates its `## Unreleased` section and
the release uses that instead.

The Release workflow builds static Linux binaries (x86_64, aarch64), macOS
binaries (x86_64, aarch64), `.deb` and `.rpm` packages and the crate, writes
`SHA256SUMS`, attests the files, publishes the GitHub release and the crate on
crates.io. Package metadata for `.deb` and `.rpm` output is defined in
`Cargo.toml`. See [RELEASING.md](RELEASING.md) for the full procedure, recovery
steps and the repository settings it needs.
