# backup

`backup` is an early-stage Rust CLI for building a secure, content-addressable
backup system. It scans files, computes keyed content identifiers, tracks
versions, and **compresses, encrypts, and writes deduplicated chunks in packs**
to one or more local directories or S3-compatible buckets. It can restore
files from any backed-up version.

## How it works

Each `backup run` records a new version. It reads the files that may have
changed and splits them into chunks. Chunks it has not stored before are
compressed, encrypted and written in packs to each destination that can be used.
The catalog on your machine records names, versions and where each chunk is. An
encrypted copy of it goes to each of those destinations too. The run tells which
files it could not read, and `backup verify` checks the copies.

![Backup flow from files through chunks and the catalog to encrypted packs and an encrypted catalog copy at each destination](.github/diagrams/overview/backup.svg)

[D2 source](.github/diagrams/overview/backup.d2)

<details>
<summary>Mermaid version</summary>

```mermaid
flowchart TD
    subgraph machine["Your machine"]
        source["Files and directories"] --> scan["Scan<br/>Read what may have changed"]
        scan --> split["Split into chunks<br/>Keep each one once"]
        split --> seal["Compress and encrypt<br/>new chunks into packs"]
        split -->|record| catalog[("Catalog<br/>Names, versions and<br/>where each chunk is")]
    end
    subgraph destinations["Each usable destination: a disk or S3"]
        packs["Encrypted packs"]
        copy["Encrypted copy<br/>of the catalog"]
    end
    seal -->|store| packs
    catalog -->|publish| copy
```

</details>

So one destination that holds a whole version and its catalog, and the 12 words
`backup new` printed, are enough to get the files back on another machine that
can read that destination. (An added [recipient](#recipients) uses their own
words and the backup reference, with a catalog that includes them.)

![Recovery flow from one destination and the 12 words through backup recover and backup restore to the files](.github/diagrams/overview/recovery.svg)

[D2 source](.github/diagrams/overview/recovery.d2)

<details>
<summary>Mermaid version</summary>

```mermaid
flowchart TD
    subgraph destination["One destination with a whole version"]
        copy["Encrypted copy<br/>of the catalog"]
        packs["Encrypted packs"]
    end
    words["The 12 words of backup new<br/>They open the catalog<br/>and the packs"]
    subgraph machine["Another machine"]
        recover["backup recover"] --> catalog[("Catalog")]
        catalog --> restore["backup restore"]
        restore --> files["Your files<br/>From a version you choose"]
    end
    copy --> recover
    packs --> restore
    words --> recover
    words --> restore
```

</details>

## Quick start

**Write down the 12 words `backup new` prints and keep them off this machine.**
Every restore of file contents needs a recipient's phrase; the configuration
directory alone cannot open the backup's files, but it lets you read file names
and history and lets scheduled backups continue without the words. With the
founding phrase and a destination that holds a complete published version, you
can recover that version on another machine. An added recipient also needs the
[backup reference](#recovering-as-a-recipient) and a publication that includes them.

Release archives are available for Linux (static musl) and macOS, both x86_64
and arm64. [Verify the download](RELEASING.md#verify-a-download) before extracting
it; the checksum command there needs GNU `sha256sum`. On FreeBSD, build from the
release source with `cargo build --release` and use `target/release/backup`.

In a terminal, from the directory with the extracted `./backup` (or from
`target/release` after building), paste this five-minute rehearsal. It stops
at the first failure and uses only a new private directory, not your default
configuration. An ordinary destination directory is fine for a rehearsal,
not for protecting files from disk failure.

At recovery, enter the words you wrote down, check the version, and type `yes`.
Enter the words again at restore. `run` stores the version and reports whether
it can be recovered from the destination alone; `status` shows what is on record
without opening a destination; `verify --deep` reads and checks the stored
copies. `recover` + `restore` + `cmp` test the words and the selected file
without using the original catalog (`cmp` is silent if the bytes match).

```sh
backup_bin=./backup &&
demo=$(mktemp -d) &&
demo=$(CDPATH= cd "$demo" && pwd -P) &&
source_dir="$demo/source" &&
destination="$demo/destination" &&
mkdir "$source_dir" "$demo/destination" &&
mkdir -m 700 "$demo/recovered" &&
printf 'hello from backup\n' > "$source_dir/note.txt" &&
(
    export TMPDIR="$demo" &&
    "$backup_bin" --config "$demo/config" new first -d "$source_dir" -t "$destination" &&
    "$backup_bin" --config "$demo/config" run first &&
    "$backup_bin" --config "$demo/config" status first &&
    "$backup_bin" --config "$demo/config" verify first --deep &&
    "$backup_bin" --config "$demo/recovered" recover first --from "$destination" &&
    "$backup_bin" --config "$demo/recovered" restore first "$source_dir/note.txt" --into "$demo/restored" &&
    cmp "$source_dir/note.txt" "$demo/restored$source_dir/note.txt"
)
```

`"$demo/recovered"` is for this restore only. Never run, repair, or prune from
it. For a real handoff, [stop the original writer](#recovering-a-backup) first.

**S3 instead:** Set up a host in [s3m's configuration](#s3-destinations) and
create a disposable bucket for the rehearsal. Replace only the `destination=`
line with `destination="s3://lab/my-bucket/${demo##*/}" &&`, using your rehearsal
host and bucket. This gives the rehearsal its own prefix. When finished, remove
the disposable bucket and its contents.

To remove just the local rehearsal directory created above: `test -n "$demo" && rm -r -- "$demo"`.

### Your first real backup

To use `backup` on your `PATH`, install it separately (this replaces any
existing `backup` at that path), then add `$HOME/.local/bin` to your `PATH`:

```sh
mkdir -p "$HOME/.local/bin" &&
install -m 755 ./backup "$HOME/.local/bin/backup"
```

Use your real source and a writable destination on **another disk** (or an
S3 bucket); a failed disk can take both the source and a copy on that disk.
Check that your backup disk is mounted first: `backup new` creates missing
directories, so otherwise it could write to the disk underneath the mount point.

```sh
backup new mybackup -d /path/to/your/files -t /mnt/backup-disk/mybackup &&
backup run mybackup &&
backup verify mybackup --deep
```

These are different recovery words. Save them offline and test them the same
way by recovering into a separate empty configuration directory, then
restoring and comparing a file. See [Usage](#usage) for more.

## Commands

The [command reference](docs/commands.md) lists every option of every command,
with its default.

| Command | What it does | Options you will use most |
|---|---|---|
| [`new`](docs/commands.md#backup-new) | Makes a backup and prints its 12 words | `-d` directory, `-f` file, `-t` destination |
| [`edit`](docs/commands.md#backup-edit) | Changes sources, destinations and recipients | `-d`, `-f`, `-t`, `--rm-dir`, `--rm-to`, `--add-recipient` |
| [`run`](docs/commands.md#backup-run) | Records and stores a new version | `--dry-run`, `--gitignore`, `--allow-absent` |
| [`show`](docs/commands.md#backup-show) | Lists the backups | |
| [`view`](docs/commands.md#backup-view) | Browses the files of a version | `--version`, `--depth` |
| [`status`](docs/commands.md#backup-status) | Tells whether every destination has the latest version, and any trouble on record | `--max-age`, `--json` |
| [`verify`](docs/commands.md#backup-verify) | Checks the copies, and supplies missing ones | `--deep`, `--repair` |
| [`restore`](docs/commands.md#backup-restore) | Writes files of a version into a directory | `--into`, `--version`, `--overwrite` |
| [`recover`](docs/commands.md#backup-recover) | Brings a backup back from a destination | `--from`, `--reference` |
| [`prune`](docs/commands.md#backup-prune) | Removes old versions and frees space | `--keep-last`, `--keep-daily`, `--dry-run` |
| [`recipient`](docs/commands.md#backup-recipient) | Prints the line that lets an owner add you | `--new` |
| [`export`](docs/commands.md#backup-export) | Writes a sealed file listing without contents | `--key-file`, `--version` |
| [`unseal`](docs/commands.md#backup-unseal) | Opens such a listing | `--key-file` |

Every command takes `-c DIR` for another configuration directory than
`~/.backup`, and `-q` for no progress or summary output.

## Current status

Scans record extended attributes of regular files and directories: `user.*`
except `user.overlay.*` on Linux, ordinary attributes (including resource
forks) on macOS, and the user namespace on FreeBSD. Linux access and default
ACLs are also recorded. Each value and ACL is limited to 64 KiB; ordinary
attributes share a limit of 256 names and 256 KiB per entry. Values are in
clear in the private local catalog and sealed in catalog publications.
Exports contain neither names nor values. Restore gives ordinary attributes
on the same kind of system and restores Linux POSIX access and default ACLs.

Scans report missing attributes by kind, with a count and up to four affected
paths, never values. This includes oversize and unreadable attributes, file
capabilities, and ACL kinds not kept (including NFSv4, macOS and FreeBSD ACLs).
Each recorded version also reports how many of its entries have missing
attributes or ACLs, including entries reused from earlier runs.
On Linux a readable NFSv4 ACL with only non-inheriting allow/deny entries for
`OWNER@`, `GROUP@` and `EVERYONE@` is treated as mode-only, with no omission.
NFSv4 ACLs are not saved or restored. Other or unreadable NFSv4 ACLs are
recorded as unknown; restore makes those entries private
to their owner rather than trust the recorded mode alone.
Scans silently ignore security labels (`security.selinux`, `security.ima`,
`security.evm`, Smack and others), `trusted.*`, `user.overlay.*`,
system-managed macOS names such as `com.apple.provenance`, and file flags.
Attributes of links and special files are not queried.

On Linux an attribute-only change can invalidate the content cache, so the next
run reads the file again; held chunks need not be packed again. On ZFS,
network volumes and others not known to show a change of attributes in a file's
times, each run opens every file to look at them. On macOS a resource fork
within the size limit may update the file's access time when read.

Implemented:

- create named backup definitions
- generate a BIP-39 recovery mnemonic and derive the backup's keys from it
  (the catalog stores the recipient public key and wrapped pack keys)
- more than one recipient (at most 16): co-owners with phrases of their own,
  each of whom can recover and restore the backup alone (see
  [Recipients](#recipients))
- track configured files and directories
- scan the filesystem
- compute **keyed** BLAKE3 content identifiers (opaque without the naming key)
- a random key for each pack, wrapped (sealed) to the backup public key
- detect new, changed, unchanged, and deleted files; a file whose size, times
  and inode are as the last run saw them is not read again (see `--rehash`)
- record each file's mode, owner and modification time with its content, and
  directories (empty ones too), symlinks (not followed), pipes, sockets and
  devices as what they are
- store version history in SQLite
- keep enough metadata to query historical snapshots
- split new file content with keyed FastCDC, deduplicate by keyed chunk id,
  and compress (zstd) and encrypt (ChaCha20-Poly1305) new chunks into packs
- record each file content as an ordered list of chunks and each destination's
  pack copies, so each version says where it can be restored from
- S3-compatible destinations (`s3://host/bucket/prefix`), reached through a host
  of [s3m](https://github.com/s3m/s3m)'s configuration
- verify stored packs against the catalog and repair missing chunks
  (copy from a healthy destination, or re-seal from the source file)
- lock a backup while a command changes it (`run`, `verify --repair`, `prune`,
  `edit`, `new`, `recover`), so overlapping writers cannot interleave
- restore the files of a version (all of them, a directory or one file) into a
  directory, with their content checked against the catalog
- keep hard links: the names of one file in the backup are restored as one
  file again (see below)
- apply retention with `prune` and reclaim unused packs and old catalogs
- tell whether the latest version is sealed at every destination, and what
  is missing where, with `status` (text or JSON, and an exit status for cron)
- export a browse-only copy of a backup's history, sealed to a view key by
  default (`export`), and browse the SQLite copy written by `unseal`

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
with no flags prints the current configuration, with the recipients and the
backup reference (see [Recipients](#recipients)).

Run a backup:

```bash
backup run mybackup
```

`run` scans the configured paths and records each new file content as an
ordered list of chunks. It deduplicates chunks across files and versions and
compresses and encrypts new chunks into packs. A pack can hold chunks from
several files. With no destination set, a run records metadata only.

The scan reads a file when it may have changed. The catalog keeps, for each file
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

Files are chunked as they are read, so the memory a run takes does not grow
with the size of the files. Ordinary spools, including packs copied between
destinations, spill to disk above 4 MiB by default. New packs target 32 MiB.
Their builders reserve space from a shared 256 MiB budget for pack bodies or
start on disk. Spools on disk use unnamed files in the temporary directory,
so nothing is left of them when a run ends or is killed. (Where a filesystem
cannot make a file without a name, the name is removed before the first write:
a process killed in that instant leaves an empty `.backup-spool.*` file. Some
NFS clients keep an open file that was removed under a `.nfs*` name until it
is closed.) The temporary directory holds sealed pack data and unencrypted
chunk hashes and lengths for manifests. It defaults to the configuration
directory (`~/.backup`, or where `--config` says). If either that directory
or the catalog belongs to someone else, readers use private scratch in
the system's temporary directory by default. `prune --dry-run` also uses
system temp for root and when the configuration directory isn't writable.
A killed reader can leave private scratch in the chosen base. If either
owner differs from the reader, the base (including an explicit `--temp-dir`
for restore or export) must be outside the configuration directory.
`backup` compares the base and its ancestors with the configuration directory
by device and file number. It refuses that directory even through a second
mount of it, but cannot recognize a separately mounted subdirectory of it
(for example, an administrator's bind mount). Trust the base and its
ancestors and keep them stable (a sticky `/tmp` is fine): scratch is created
through the checked directory, but SQLite opens by path.
Use `--temp-dir` to set
another directory for `run` or
`verify --repair`:

```bash
backup run mybackup --temp-dir /mnt/nfs/backup-tmp
```

Its filesystem needs room for pack and manifest spools. A run or a repair
that cannot make a file there fails before it records or stores anything.
Running out of space later is handled like any other write error.

A run, a repair (`verify --repair`), a restore and a prune also make a
private scratch directory there, `.backup-scratch-*` (yours alone), for the
plans they work from, and remove it when they end. A command that is killed
(or whose machine stops) leaves its directory behind. The next run, repair
or restore says so once, naming each directory it found there whose name
starts with `.backup-scratch-`: temporary directories that look like those
of a backup command (a file or a link of such a name is not counted). The
command goes on without them. Only the name tells them, and one of them
may be the scratch of a backup command that is still at work: remove one
(`rm -r` the directory named) once you know it is a backup command's scratch
and no `backup` command is running; no command removes them itself. A run does not back them up when they are in the configuration
directory or in its `--temp-dir`.

In the configuration directory only, `.backup-scratch-prune-<name>` is
the [prune canary journal](#prune-canary-journal). Prune keeps it on purpose: it records
unfinished deletion tests and reuses successful receipts for up to 48
hours. Run, repair and restore skip it silently.

**Each destination is kept up to date on its own.** The catalog records which
destination holds each pack, and every run supplies the chunks of the current
version to each destination that lacks them:

- A destination added with `backup edit mybackup -t <path>` is filled by the next
  run with everything that is backed up now, copied from a destination that
  already holds it. A whole-pack transfer gets a fresh name and keeps the
  encodings and their keys.
- Content that was recorded while the backup had no destination is stored once
  it has one. Backfill can read an unchanged file when existing packs cannot
  supply its chunks.
- A destination that cannot be written to (a disk that is full, a mount that is
  gone) does not stop the run. The other destinations are supplied, the version
  is recorded, and the run then **exits with status 1** and names the destination
  that failed. Once it can be used again, the next run stores there what is
  missing. A destination can also be incomplete when a pack it needs could
  not be read and the missing chunks could not be obtained from the source.
- A file that could not be read stays in the version as it was backed up last,
  and so does a directory that could not be listed, or whose ignore rules could
  not be read, with everything below it.
  An entry is recorded as deleted only when the listing of its directory ran to
  its end without it, whatever else could not be read in that run. The chunks
  of a carried file can reach a new destination in packs copied from another
  one. If neither a destination nor a readable source can supply those chunks,
  the run reports the destination as incomplete and exits with status 1.
- A directory that a volume is mounted on is remembered as a mount point, and
  so is the mount point of the volume each source and each configured file is
  on. When the volume is not mounted in a later run, what was on it stays in the
  version. The run warns once per missing mount point (also in a dry run,
  unless `-q`), and the skipped-files log says what was left unread.
  `status` reports it from the latest version, even if it is sealed. That
  holds if the mount point or a directory on the way to it is missing or
  replaced, or if the mount point is left as an empty directory.
  Once the volume is gone for good,
  `backup run <name> --accept-unmounted <path>` lets go every mount point at or
  below the path, and what was on them ends. A path with no mount point at or
  below it is reported, and the run goes on.
- Until a run records a version after recovery, it refuses a source with a
  missing recorded mount at or above it (for a configured file, at or above
  the directory it is in). It also refuses a source directory
  with a missing mount below it if its walk finds no file to scan; if it
  finds a file, the run only warns. A dry run warns of the same refusals.
  Use `backup show NAME` to check the recorded mount points. Mount the
  volume, let go of a mount that is gone for good, or use `--carry-unmounted`
  to keep the old content on purpose.
- Another volume mounted where one was is not told apart from it: the next run
  backs up what is on the new one, and what was only on the old one ends.
- A volume mounted on a single file (a bind mount of a file) is not remembered:
  once it is unmounted, the file under it is backed up in its place.

A version can be restored from a destination once that destination holds all
its chunks. It can be recovered from that destination alone, without this
host's catalog, once the destination has credit for a published catalog with the version and
the pack maps and keys needed to restore it. The version is then sealed there. `run` prints this for each destination, and
`view` and `restore` show it for the version they are asked about:

```text
Stored 1 pack(s).
  /mnt/disk-a: 1 pack(s) stored, version 1 can be recovered from here alone, catalog generation 1
  /mnt/disk-b: 1 pack(s) stored, version 1 can be recovered from here alone, catalog generation 1
```

Every run publishes the catalog at each destination it could use, once the
version is recorded. It uploads the SQLite pages that changed since that
destination's last confirmed publication, sometimes repacking unchanged pages
to keep recovery bounded. A first publication sends every page.
`verify --repair` publishes when needed too.

The pages are batched into pieces under `catalog-pieces/<shard>/<hash>`. A
manifest under `catalog-manifests/<shard>/<hash>` maps the whole catalog to
its pieces. Both are sealed to the backup's public key. A tagged head at
`heads/<n>` names the manifest, and `<n>` grows with each publication. The
head is written last and every object keeps its original bytes. Publication
credit relies on the prior confirmation of inherited pieces.

In the configuration directory, `.<name>.publish/` keeps the page maps used
to decide what each destination needs, and the sealed pieces and manifests
of unfinished publications. Leave it alone. The next `run`, `verify --repair`
or `prune` takes up an unfinished publication before writing anything new
there. Missing kept bytes mean a new publication, and a missing
confirmed map means sending every page again. A run skips this directory
when backing up a source.

`backup verify` checks the credited head by its bytes (every head has the
same length), and the manifest and pieces by size, or reads and checks their
bytes with `--deep`. This includes inherited pieces
lost or damaged since their confirmation. The check also fails when the
latest version lacks publication credit.
`verify --repair` publishes again where it can.

A run fills a destination with what is backed up *now*. A copied pack can
also supply chunks needed by older versions. Use `verify --repair` to supply
what earlier versions still need.

Removing a destination (`backup edit mybackup --rm-to <path>`) forgets what it
holds. If you add it again, `verify --repair` can use checked, unrecorded
packs to supply missing chunks in packs with fresh names. A stopped write
with an intent on record can count the pack at its original name after
confirming its bytes.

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
With `run --allow-absent`, a disk is reported as absent instead when nothing
is at its path, or when its directory is an empty mount point (nothing
mounted on it, no directory of the backup in it), and is no failure while
another destination seals the version (see [Rotating disks](#rotating-disks)). For a new disk in its place, remove the destination and add it again (`backup
edit mybackup --rm-to <path>`, then `-t <path>`): the record of what the old
disk held is forgotten, and the next run fills the new one.

The heads there are checked too, against the newest one this catalog took or
published there. No head, or an older one, means the destination was rolled
back or an older copy of it was put in its place; another head at that
generation means it was replaced. Find out why before anything else (run
`backup verify`, look at the other destinations and, where the provider keeps
versions of objects, at their history there); only for a disk known to be
lost or replaced, remove the destination and add it again, which takes it as
it is. A head newer than this catalog knows of is authentic for this backup,
and this catalog did not publish it. Either **this catalog is stale** (another
host, or this one before it was recovered from an older publication,
published there), or someone who holds the backup's keys wrote it. The
destination is refused like any other and the run goes on with the others; a
run that can write at **no** destination, one at least for such a head, stops
before its scan and says why (status 1): nothing is scanned, no version is
recorded, and no pack or catalog is published at any destination. What ran
before the stop still ran: the command's setup (its lock, the key cache) and
an attempt to admit each destination, which, as far as it got there (a disk
that is not mounted has nothing read, and a refused head ends it before the
probe), read its marker and newest head and, at S3, made the create-only
probe.
Most likely another host writes this backup now. Never run two hosts on one
backup: they stop each other, and each one's versions are lost to the other.
If you know which host published it and that host is yours and sound, then
to go on from this host, recover the newer catalog (`backup recover NAME
--from DEST`, in an empty configuration directory: it shows the generation,
latest version and time before it installs anything) and stop the runs of
the other host for good; to go on from the other host, stop the runs of this
one. If you do not know, do not recover it: code on a compromised host has
the backup's keys and publishes heads that authenticate too; see "After an
attack" under [A protected S3 bucket](#a-protected-s3-bucket). After a
deliberate recovery of an older generation (`recover --generation`), each
destination that holds a newer head stays refused until those heads (the
objects `heads/<generation>` above the recovered one, in the backup's
directory there) are gone: removed by hand on a disk, or hidden by an
administrator at S3 (a delete without a version ID, which on a versioned
bucket writes a delete marker and keeps the version; "After an attack", step
9). A backup whose every destination holds one stops its runs. Removing the
destination and adding it again does not help: the head stays unknown to this
catalog. Something in the place of a head that is not one (of another
length, or a tag that does not authenticate) makes `run` and `verify
--repair` refuse the destination too, with the error of the read or of the
tag, until that object is removed or the right head is back in its place:
first find out what put it there, from the provider's history where it keeps
one (`backup verify` shows it as `NOT A HEAD`). A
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
key and secret key. For routine commands, `AWS_ACCESS_KEY_ID` and
`AWS_SECRET_ACCESS_KEY` take the place of the keys of every host when set.
Keys are never part of a target. An endpoint is reached over `https`.
Plain `http` is taken only for a loopback address. A target is kept in one
spelling (no trailing `/`), and its prefix has only letters, digits, `.`,
`_`, `-` and `/`.

When an S3 destination is added, `new` and `edit` first check that the service
honors the create-only condition on a PUT (`If-None-Match: *`). A service
that overwrites on a conditional PUT is refused. Some S3-compatible
providers honor it on PUT but ignore it on multipart upload completion.
Backup uses multipart upload only for objects larger than 128 MiB and only
after the destination refuses a completion challenge in the current command.
Otherwise it uses one conditional PUT, up to 5 GiB minus 5 MiB. Only
manifests from very large catalogs can need this fallback; a failed PUT
must be sent again in full, and the service must accept the whole request.
If the service takes more than a minute to answer after a very long PUT,
backup sends it again; the create-only condition lets backup check whether
the first PUT already stored the right bytes.

After `run` or `verify --repair` admits an S3 destination, a lost connection
can start extra attempts for up to three minutes. All requests to that
destination share the same outage window; ordinary server answers end it
(a request-timeout answer and the diagnostic HEAD do not). The last
attempt can run past the deadline; the deadline does not cancel it. After the
window expires, a request already past its ordinary tries stops retrying
if the connection is still lost; new requests still get their ordinary tries.
Backup writes a pack to its destinations in batches of up to four at the same
time. The next batch waits for the whole batch before it, and the next pack until all destinations for this one have stored it or failed,
so a retry still slows the run. The run records the version after the pack
writes. Admission, other commands, and errors other than connection loss
keep their ordinary retries.
Without `-q`, the command warns once per outage, when it grants the first
retry beyond the ordinary tries.

An unclear probe answer is an error. `new` and `edit` then write the marker,
as at a disk. A destination that is in another of the
backup, or has one in it (the same bucket of the same endpoint, whatever the
hosts are called, with one prefix inside the other), is refused, and so is
one inside the objects of the backup. At [R2](#pruning-at-cloudflare-r2)
this also reserves `<prefix>.tmp/` for temporary writes: `home` and
`home.tmp` (or `home.tmp/other`) cannot be destinations of the same backup
in the same bucket.

A destination is never printed with what was typed for it: messages, `show`
and the reports of a run name an S3 destination by its target as it is kept
(`s3://aws/my-bucket/backups`). A value that may name an S3 target (it has
`://` or `s3:` in it) is refused where a command takes a local path, and is
not shown.

What backup assumes of a bucket, and what to set on it:

- **One writer.** As with a disk, a backup has one writer: stop the former
  host's runs before a recovered backup runs.
- **The same place.** The endpoint and bucket of a host stay what they were
  while a command runs; a host moved to another place is another destination
  (its marker is not there).
- **Reads of what is there now.** A read gives the object that is at a name
  now, as the service has committed it (as AWS S3 does): no cache or replica
  in front of the bucket that can answer with an object that was removed
  since. A pack that a stopped run had put and not yet recorded is counted
  once it reads back whole, without being sent again, and that rests on it.
  Nothing but backup writes or removes below the backup's prefix.
- **https.** A service on the local network that speaks only `http` (a NAS)
  is reached through a TLS proxy, or on a loopback address.
- **Stopped uploads.** A write stopped half way leaves an upload in parts,
  which the next run or repair aborts. A lifecycle rule that aborts incomplete
  multipart uploads after a few days keeps a bucket clean of those that
  nothing comes back for.
- **Versioned buckets.** Packs, catalog pieces, manifests and heads stay at
  their original names with their original bytes. A replacement from a
  repair gets a new object name. Prune removes only individually proved
  versions, never ambiguous history. See
  [Pruning a backup](#pruning-a-backup). Each run, repair and enrollment
  writes a small probe under `.tmp/probe-` in the backup's objects
  (at [R2](#pruning-at-cloudflare-r2), under `<prefix>.tmp/<namespace>/`) and
  deletes it when the key is allowed to. A key without delete rights
  leaves it there, which is no error. Versioned prune also writes a probe
  before a new canary, and before going on with one whose completion was not
  refused yet; it leaves the probe under the temporary prefix for the
  lifecycle rule. In a versioned bucket, deleting a probe by name leaves a
  noncurrent version and a delete marker. A lifecycle rule for that prefix
  (`<prefix>/<namespace>/.tmp/`) that expires its objects, noncurrent
  versions and expired delete markers keeps them from adding up. See
  [A protected S3 bucket](#a-protected-s3-bucket).

### A protected S3 bucket

Backup reads the bucket's Object Lock configuration before enrollment or
write admission. When Object Lock is on, with or without a default
retention, it sends signed SHA-256 checksums on single PUTs and on parts of
multipart uploads, with the part checksums also named at completion.
The examples assume SSE-S3; SSE-KMS also needs grants on the KMS key and
must be qualified separately. Plain `verify`, `restore`, `recover` and `status` do
not write to destinations or read bucket lock settings.

Without a recorded retention, `403 AccessDenied` (as R2 answers) and
`501 NotImplemented` permit ordinary writes without checksums. Neither
answer proves Object Lock is off: a bucket that requires a checksum can
reject those writes. A 404 means no lock configuration only with
`ObjectLockConfigurationNotFoundError`; a 404 with `AccessDenied` or
any other code refuses writes. A recorded retention instead requires a successful
lock read and a compatible bucket before any write, including a probe.
R2 bucket locks are not S3 Object Lock. See
[Pruning at Cloudflare R2](#pruning-at-cloudflare-r2).

This setup gives the key that `run` uses no delete right: whoever steals
the backup host's S3 keys has their deletes refused, by that key's policy.
With the routine policy alone they can still *replace* the current object
at any name; the bucket keeps the earlier version as a noncurrent version
(see "How long an original stays" below), and someone other than the
backup host sets those rules. backup creates its archival objects with the
create-only condition: packs, catalog pieces and manifests are named by
their hash, heads by a generation that only goes up, and the marker is
written once. A retry or a confirmation at a name that already holds the
object reads it and does not write over it. The probe of
`verify --protection` is a PUT without that condition, at a new name under
`.tmp/`. A run, a stopped run and the run after it, `verify --repair`,
`recover` and `restore` all work with that key, and none of them wrote over
an object or left a delete marker when `scripts/test-s3-protected.sh` ran
them against RustFS. Packs (32 MiB) are sent as a single-part PUT at the
default part threshold (a request can still be sent again after a lost
answer), so that script stops single-part uploads, never a multipart upload
of a pack.

**Default-only routine key** (bucket `BUCKET`, prefix `PREFIX`; drop
`/PREFIX` for a whole bucket). An administrator sets the bucket default
and the destination setting is left unset. This is the key's whole policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "Objects", "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload"],
      "Resource": "arn:aws:s3:::BUCKET/PREFIX/*" },
    { "Sid": "Listing", "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads",
                 "s3:GetBucketObjectLockConfiguration"],
      "Resource": "arn:aws:s3:::BUCKET" }
  ]
}
```

The `BUCKET/PREFIX/*` scope holds for the object grants only.
`s3:ListBucket` on the bucket lets the key list names anywhere in the
bucket. To keep its listings to the prefix, the prefix condition has to
*replace* that grant: move `s3:ListBucket` out of the "Listing" statement
into a conditional statement of its own. A conditional Allow added beside
the unconditional one changes nothing. The two statements become:

```json
    { "Sid": "Listing", "Effect": "Allow",
      "Action": ["s3:ListBucketMultipartUploads",
                 "s3:GetBucketObjectLockConfiguration"],
      "Resource": "arn:aws:s3:::BUCKET" },
    { "Sid": "ListPrefix", "Effect": "Allow", "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::BUCKET",
      "Condition": { "StringLike": { "s3:prefix": "PREFIX/*" } } }
```

With a prefix-limited key, the tool's absence checks still have to get
"not found" answers (a 404 for a name that is not there, not a 403). That
was checked on RustFS only: check it at your provider before relying on it.

`s3:ListBucketMultipartUploads` takes no such condition: with it the key can
see the names of unfinished uploads anywhere in the bucket.

It has no `s3:DeleteObject`, not even under `.tmp/`. Each enrollment
(`new` or `edit --to`), `run` and `verify --repair` proves that the bucket refuses a second create
with a 5-byte object under `<prefix>/<namespace>/.tmp/`, about one per
command, which this key cannot delete; the lifecycle rule below makes them
eligible for removal. `s3:AbortMultipartUpload` is optional: without it the tool cannot
clean up the uploads of its stopped writes, which stay until the lifecycle
rule aborts them, and runs still work. Never give this key
`s3:DeleteObjectVersion`, `s3:PutObjectRetention`, `s3:PutObjectLegalHold`,
`s3:BypassGovernanceRetention`, `s3:PutBucketVersioning`,
`s3:PutLifecycleConfiguration`, `s3:PutBucketObjectLockConfiguration`,
`s3:PutBucketPolicy`, `s3:DeleteBucketPolicy` or `s3:DeleteBucket`. It does
not need `s3:GetBucketVersioning`, `s3:ListBucketVersions` or `s3:GetObjectVersion`.

Where the provider supports it (AWS S3 does, RustFS does not), a bucket
policy can also refuse any PUT from the routine key that lacks the
create-only condition. Without that, the key can replace the current
object at any name, and the earlier version has to be put back by hand
(see "After an attack"):

```json
{ "Sid": "CreateOnly", "Effect": "Deny",
  "Principal": { "AWS": "arn:aws:iam::ACCOUNT:user/backup-routine" },
  "Action": "s3:PutObject", "Resource": "arn:aws:s3:::BUCKET/PREFIX/*",
  "Condition": { "Null": { "s3:if-none-match": "true" },
                 "Bool": { "s3:ObjectCreationOperation": "true" } } }
```

Even then, a holder of the routine key can add new names, take the names
of future heads (which blocks the backup's next publications) and fill the
bucket.

**An optional key for prune** is useful with AWS IAM or another policy that
allows routine writes without archival deletes. Keep that delete-capable key
off the backup host and supply it with `--s3-admin-config` when pruning a
supported bucket (see [Deletion access](#deletion-access)).
If a provider's write keys can all delete, a second key adds no protection.
Prune waits for protected objects. Noncurrent versions and
delete markers are removed automatically by nothing but the lifecycle rules
below; an administrator who may delete versions can remove them by hand.
The uploads of stopped writes are aborted by the tool's own sweep at the
next admission when its key may abort them (the routine policy grants
it), and by the lifecycle rule otherwise.

**Object Lock.** Turn it on when you create the bucket (AWS S3 lets you
enable it later on an existing bucket; other providers may not). Then set
a default retention: it applies to objects written from then on, not to
those already there. Use COMPLIANCE mode: at a provider that honors it,
nobody can delete a locked version or shorten its lock during the
retention, the account's root user included. What COMPLIANCE holds against
depends on the provider; AWS documents closing the account as an
exception. GOVERNANCE is weaker: a key with
`s3:BypassGovernanceRetention` can remove the lock, so neither the routine
key nor the prune key may have that right. With the default-only profile,
every version written while the default is in force inherits its retention
and is stored for at least that long, and you pay for it.

```xml
<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <ObjectLockEnabled>Enabled</ObjectLockEnabled>
  <Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule>
</ObjectLockConfiguration>
```

**How long an original stays.** An original that is replaced or deleted
becomes a noncurrent version. The lifecycle rules shown below make a
noncurrent version eligible for removal only once *both* its retain-until
date, if it has one, has passed (and no legal hold is on it) and their
`NoncurrentDays` have gone by since it became noncurrent. With the
default-only profile, uploads carry no retention of their own: a
version's retain-until date is the one it inherits from the default
retention in force when it is written, and a version written while no
default was in force inherits none. An administrator can give a version a
retention or a legal hold of its own. A version keeps the retention it
inherited when the default is later removed or changed.

Those two conditions are what the lifecycle rules wait for. They are not a
minimum lifetime: a principal allowed to delete versions
(`s3:DeleteObjectVersion`) can remove a version as soon as its retention
has expired and no legal hold is on it (at any time if it has neither),
lifecycle delay or not. Keep that
right off every key but an administrator's. Make the retention and
`NoncurrentDays` each at least twice the interval between your
`backup verify --deep` checks, so the lifecycle rules still keep the
original when you notice a replacement.

**Lifecycle.** One rule makes the create-only proofs under `.tmp/` eligible
for removal. The other makes old versions eligible once they have been
noncurrent long enough, along with delete markers left with nothing behind
them, and aborts the uploads of stopped writes that the tool's sweep did
not. When the provider runs its lifecycle is the provider's. A lifecycle filter takes a plain prefix, so the first rule names
the backup's namespace: the one directory `backup new` makes under the
prefix (list it with `aws s3 ls s3://BUCKET/PREFIX/`). Never put an
`Expiration` with `Days` on the whole prefix: it would expire the current
packs and heads.

```xml
<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Rule>
    <ID>backup-probes</ID>
    <Filter><Prefix>PREFIX/NAMESPACE/.tmp/</Prefix></Filter>
    <Status>Enabled</Status>
    <Expiration><Days>1</Days></Expiration>
    <NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration>
    <AbortIncompleteMultipartUpload><DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload>
  </Rule>
  <Rule>
    <ID>backup-old-versions</ID>
    <Filter><Prefix>PREFIX/</Prefix></Filter>
    <Status>Enabled</Status>
    <Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>
    <NoncurrentVersionExpiration><NoncurrentDays>30</NoncurrentDays></NoncurrentVersionExpiration>
    <AbortIncompleteMultipartUpload><DaysAfterInitiation>7</DaysAfterInitiation></AbortIncompleteMultipartUpload>
  </Rule>
</LifecycleConfiguration>
```

**Checking it.** `backup verify mybackup --protection` asks each S3
destination how its key is answered there right now, at a few new names.
Before any probe it reads the destination marker whole: the one on record
(judged with the key cache when there is one), or, without a key cache, a
marker's length only (the report says it was read whole and has a marker's
length, and that it was not judged). Reading the marker shows that the key
can read there, not that it can run a backup. If that read fails for any
reason (a wrong secret, an unknown or expired key, a clock too far off, a
bucket that is not there), nothing is probed and the destination "could
not be checked". When S3 reports clock skew, set the clock on the machine
running backup. Then the check reads the bucket's default Object Lock retention,
sends a delete to four distinct new names, one in each archival directory
(`packs/`, `catalog-pieces/`, `catalog-manifests/`, `heads/`), and a PUT
without the create-only condition to one new name under `.tmp/`. A denied
or failed lock read skips the PUT, not the deletes. `501 NotImplemented`
allows the ordinary PUT. A probe
is refused when the provider answers it with 403 `AccessDenied`, accepted
when it answers 2xx, and "could not be probed" for any other answer. On the
bucket above, with RustFS, it says:

```
  s3://rustfs/BUCKET/PREFIX:
    marker: read whole, the one on record
    configured retention: none recorded: new objects inherit the bucket default, if any
    Object Lock: on, default retention COMPLIANCE, 30 days; the retention of each version is not read by this command
    versioning: on (Object Lock needs it)
    deletes:
      a delete at one new name under packs/ was refused
      a delete at one new name under catalog-pieces/ was refused
      a delete at one new name under catalog-manifests/ was refused
      a delete at one new name under heads/ was refused
    overwrite: a PUT without the create-only condition at one new name under .tmp/ was ACCEPTED
    summary: the four deletes at new names were refused. The objects that are there, and the marker, were not tried. A PUT without the create-only condition at a new name under .tmp/ was accepted. Whether this key can write over an object that is there was not tried.
    left there: a 5-byte object under .tmp/ (more than one if a request was sent again after a lost answer), locked only where the bucket has a default retention; a lifecycle rule for .tmp/ makes it eligible for removal by its age and, where it is locked, once its retention has passed (when the provider runs its lifecycle is the provider's); the admission sweep of a key that may delete sends a delete for it, which on a versioned bucket writes a delete marker in front of it
```

These are samples: the summary says what was sent and how it was answered,
and nothing about the objects that are there. With the create-only bucket
policy as well, it is "the four deletes at new names and the PUT without
the create-only condition at a new name under .tmp/ were refused. The
objects that are there, and the marker, were not tried." A delete that was
accepted gives "WARNING: a delete at a new name under heads/ was accepted.
The objects that are there were not tried." A policy that names objects one by one, or another prefix, can
answer these samples differently from the real objects, and the report
ends by saying so, and that it cannot show who else can change the
bucket's settings or whether the provider keeps its promises.

**This command writes to the destination**: it is not a read-only check,
and it should not be scheduled. The delete probes are sent in the archival
directories on purpose: a policy may allow deletes under `.tmp/` only, so a
probe there would show nothing about the archive. Where a delete is
accepted on a versioned bucket, it may leave a delete marker at its name,
which never held an object, and more than one where a request was sent
again after a lost answer. No ordinary listing shows them. A lifecycle rule
that expires delete markers makes a marker eligible for removal when it is
the only version left at its name, which does not hold while the name has
more than one marker; an administrator can delete them by version id. An
accepted PUT leaves a 5-byte object under `.tmp/` (more than one after a
request sent again), locked only where the bucket has a default retention.
The lifecycle rule for `.tmp/` makes it eligible for removal by its age
and, where it is locked, once its retention has passed. The admission
sweep of a key that may delete sends a delete for it, which on a versioned
bucket writes a delete marker in front of it and removes nothing. When the
provider runs its lifecycle is the provider's. A request whose answer was lost may have taken effect though the report says
it could not be probed. The marker's own name is never probed: a delete
there, if allowed, would hide it.

The command takes the catalog's reader lock for a moment (no writer lock),
needs no recovery phrase, and does not check a disk. A backup that does not
exist is exit 1 before any probe. Otherwise it exits 0 whatever the probes
show, because it is a report, and 1 when a destination could not be
checked (the marker could not be read or is not the one on record, or a
probe could not be made). Versioning is shown only as Object Lock implies
it; this check does not request bucket versioning.

**After an attack.** backup never reads earlier versions of an object
itself; that is done with an administrator's key. Before you need it,
write down, somewhere other than the backup host, a generation you know to
be good: `run` reports the generation on record at each destination it
supplied, and one after which `backup verify mybackup --deep` passed is a
good one. Write it down with the version ID of its head object
(`PREFIX/NAMESPACE/heads/N` in the version listing), not the number alone:
a number can be published a second time after a rollback (step 9). The
steps below start from that generation, N, because the note
is evidence that does not come from the attacked host. If code may have
run on the backup host, it had the catalog key (`NAME.wkey`), and every
head it published authenticates: the newest generation is not to be
trusted because it authenticates, and you need not recover it. Going on
from generation N loses the versions recorded after it.

1. Revoke the routine key (and any other key that could write there), and
   stop the runs until you are done.
2. Work on a machine you trust, from a catalog and key cache you trust.
   If code may have run on the backup host, its catalog and key cache are
   not: code that ran there could change them. Then use a copy from
   before the attack or none (step 7 recovers one from the recovery
   phrase, into an empty configuration directory).
3. On that machine, give backup a new key that can read the destination
   (the read and list grants of the routine policy) in s3m's `config.yml`.
   With the revoked key every read is refused and `verify` checks nothing.
4. Find what was replaced. backup writes each archival name once, so list
   the versions under `PREFIX/NAMESPACE/` (outside `.tmp/`) with the
   administrator's key: a name there with more than one version was
   written over by someone else. With a catalog, `backup verify mybackup
   --deep` also names each damaged or gone pack copy by its object
   (`TARGET: PREFIX/NAMESPACE/packs/xx/HASH (damaged)`, the first 20, then
   how many more) and tells a replaced newest head
   (`REPLACED: head G there is not the one on record`). It does not name
   catalog pieces or manifests one by one, a replaced marker shows as a
   destination that is not the one on record, and it reads no head but
   the newest and the credited one.
5. Reinstate the packs, catalog pieces and catalog manifests that were
   replaced. Each is named by the plain BLAKE3 of its stored bytes: the
   right version is the one whose `b3sum` equals the last part of its
   name. To reinstate a version, GET it (`?versionId=`) and PUT it back at
   its name, or use CopyObject with its `versionId`, with a key no policy
   stops from writing there (at AWS S3 with `Content-MD5` or a checksum,
   which a bucket with a default retention requires). Leave the attacker's
   versions; they may be locked.
6. Reinstate the marker (`PREFIX/NAMESPACE/destination`) if it was
   replaced, the same way, with its newest version written before the
   attack. With a catalog, run `backup verify mybackup`: until the marker
   is the one on record, `verify` does not compare the newest head; if
   the marker is still not the one on record, put back the version before
   it. Without a catalog, the recovery of step 7 checks that the marker is
   one of this backup.
7. Test generation N. If its head (`PREFIX/NAMESPACE/heads/N`) was
   replaced, put back the version whose version ID is in your note (with
   only the number noted: its newest version written before the attack,
   which is a guess, since another publication can have had that name).
   Then
   recover that generation into an empty configuration directory and
   restore some files from it:
   `backup -c /tmp/check recover mybackup --from TARGET --generation N`,
   then `backup -c /tmp/check restore mybackup --into /tmp/check-out`.
   The recovery authenticates the marker, that head, and the manifest and
   pieces it names. If it is refused, read what it names before you change
   anything: only a head that does not authenticate (or is not a head) is
   a reason to empty `/tmp/check`, put back the version of the head before
   the one you tried, and recover again. A refusal that names the marker,
   a manifest, a piece or an access error leaves the head as it is: that
   object is the one to reinstate (steps 5 and 6) or that key the one to
   fix (step 3). Never take the earliest version just because it is the
   earliest. `backup verify` cannot tell which version of an older head is
   right: it reads no head but the newest and the credited one, so it can
   pass with head N damaged.
8. Choose the catalog the runs go on with: the backup host's own if no
   code ran there, else generation N recovered into the configuration
   directory the runs will use (as in step 7). Put a new routine key in
   s3m's `config.yml` there.
9. Only when you go on from generation N and heads above N are at the
   destination: decide about them before anything is written. A head
   newer than any the chosen catalog published or was recovered from
   makes `run`, `verify --repair` and `verify` refuse that destination
   (`NEWER`, not admitted; a run with no other destination admitted stops
   before its scan) for as long as it is the current object at its name. Two ways on:
   - Hide each head above N with the administrator's key: a DELETE at its
     name without a version ID. On a versioned bucket that writes a delete
     marker and removes nothing; the version stays, locked as it was, and
     can be read by its version ID. This is a rollback you decide: what
     was recorded after N is not in the catalog the runs go on with, and
     the next publications can take numbers used before (N+1 and above),
     so from then on a generation number alone does not tell an old
     publication from a new one (their version IDs do). Deleting a version for good is
     another request (with its version ID) and is refused while it is
     retained or on legal hold.
   - Or leave this destination as it is, for restores and as evidence,
     and make a new backup at another prefix with `backup new`.
10. From the chosen catalog, publish and check before the runs resume. A
   catalog just recovered has no publication credit at the destination
   yet: `backup verify mybackup --repair` publishes it (after step 9, not
   before: it is refused while a newer head is there). Then `backup
   verify mybackup --deep` must exit 0. It checks the marker, the newest
   head, the credited catalog (its head, manifest and pieces; the
   credited head can be another than the newest) and the pack copies; it
   reads no other head. Before resuming runs, use `backup show mybackup` and a
   dry run to check the source mounts. Repair publishes the catalog but does
   not lift the source-mount check on the first run after recovery.
11. Write down the generation the repair reports, with the version ID of
   its head, in place of the note you started from.

`backup recover NAME --from TARGET --generation N` selects head N by its name
and reads the *current* version of that head and of what it names: it
works only once those are the originals again (steps 5 to 7).
`scripts/test-s3-protected.sh` runs part of this against RustFS, with the
backup host's own catalog: it replaces a pack and the newest head, sees
`verify --deep` fail and name both, finds the versions written before the
replacement in the version listing, reinstates them with plain S3 requests,
sees `verify --deep` pass, and recovers the newest generation into an empty
configuration directory with the routine key (which can read) and restores
from it. It does not revoke a key, replace or reinstate the marker, or
recover an older generation.

**What this does not guarantee.**
- RustFS tests do not establish that AWS accepts the checksummed requests
  or that its policies enforce the intended retention bounds. Qualify
  each profile at the deployed provider. Locked B2 needs separate qualification.
- Without a provider that enforces create-only writes, the routine key can
  replace the current object at any name. The original survives only as a
  noncurrent version (see "How long an original stays"), and you restore
  it by hand.
- With create-only writes enforced, a holder of the routine key can still
  add new names, take the names of future heads and fill the bucket.
  Locked garbage costs money for the whole retention; only provider quotas
  or billing alarms help there.
- Someone who runs code on the backup host also has the catalog key (in
  `NAME.wkey`). They can publish a forged but authentic newer catalog. The
  true host's next `run` and `verify` refuse it as newer than they know of.
  The older heads stay in the bucket, and
  `backup recover NAME --from TARGET --generation <a known good one>` works
  as long as the current versions of that head and of what it names are the
  originals (else reinstate them first, as above); going on from it loses
  the versions recorded after it.
- Whoever can change the bucket's settings (the account's root user, the
  provider's administrators), and whether the provider honors its own
  locks, are outside what backup can check.
- A disk destination gets whatever its OS permissions give the user
  running backup.
- Prune does not remove ambiguous history, including reinstated heads.
  Noncurrent versions and delete markers are removed automatically by
  nothing but the lifecycle rules; an administrator who may delete
  versions can remove them by hand.

### Retention at an S3 destination

A bucket with Object Lock can give every new object a retention of its own, set where the backup is made or changed later, once per S3 destination:

```sh
backup new mybackup -d ~/data --to s3://s3host/bucket/prefix \
    --s3-retention s3://s3host/bucket/prefix compliance 30
backup edit mybackup --s3-retention s3://s3host/bucket/prefix governance 90
backup edit mybackup --clear-s3-retention s3://s3host/bucket/prefix
```

Use the `--to` spelling of the destination, `compliance` (recommended) or
`governance`, and 1 to 365 whole days. Repeat the option once per
destination. A duplicate target, a disk or a destination absent from the
result is refused before any marker is written. Setting retention requires
Object Lock; backup never turns it on. A default in days requires the same
mode and at least that many days. A default in years is used alone.

Before changing or clearing retention, `edit` checks the destination's
marker and newest head against the catalog. On a move or reattachment it
checks them at the new location before any probe or marker write. The
setting follows the marker unless you override it. Clearing restores
inheritance without requiring the old setting to agree with today's
bucket default. It changes nothing at the bucket.

The saved mode and a retain-until date computed once per single PUT or
fresh multipart initiation go with every archival create there: the marker,
packs, heads, catalog manifests and pieces. Retries keep that date. The time
spent uploading parts uses some of the window, and completing an upload
does not extend it. Keep the host clock synchronized. A refusal of the
selected date is not a reason to retry with a later date or without retention.

The `.tmp/` probes get no explicit retention; they inherit the bucket
default, if any. Backup never changes retention on an object already
there, including inherited pieces and retry matches. Clearing a setting
does not change the bucket default, cancel a pending publication or relock
its objects: resumed creates use the current setting. A setting change
owes a fresh catalog publication at every enrolled, attached destination;
repeating the same setting changes nothing. A live object can be older
than its lock.

`show` and `status` report the recorded setting without contacting S3
(`status --json` uses `s3_retention`). Unset means inherit, not unlocked.
`verify --protection` reports the recorded setting separately from the
bucket default and the probe results; it does not read any object's
retention. If `new` fails before installation, it names any S3 marker it
left or may have left, even when the write response was incomplete.
It never sends a DELETE for that marker. Check the version's retention
before cleanup. Live prune refuses a
destination with recorded retention whose bucket no longer has Object Lock.

**Explicit-retention routine key.** Use this profile only when the
destination needs its own window. The following identity policy gives
the routine reads and writes and allows explicit COMPLIANCE dates from
7 through 91 remaining days, only on the archival families and marker
under a dedicated `PREFIX`. The `*` in the namespace position allows the
initial `new`, which generates the namespace. Narrow it to the actual
namespace after enrollment. Pair this policy with the create-only bucket
policy above. Do not grant wider retention permissions elsewhere.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "Objects", "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload"],
      "Resource": "arn:aws:s3:::BUCKET/PREFIX/*" },
    { "Sid": "Listing", "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads",
                 "s3:GetBucketObjectLockConfiguration"],
      "Resource": "arn:aws:s3:::BUCKET" },
    { "Sid": "FixedRetention", "Effect": "Allow", "Action": "s3:PutObjectRetention",
      "Resource": [
        "arn:aws:s3:::BUCKET/PREFIX/*/destination",
        "arn:aws:s3:::BUCKET/PREFIX/*/packs/*",
        "arn:aws:s3:::BUCKET/PREFIX/*/heads/*",
        "arn:aws:s3:::BUCKET/PREFIX/*/catalog-pieces/*",
        "arn:aws:s3:::BUCKET/PREFIX/*/catalog-manifests/*"
      ],
      "Condition": {
        "StringEquals": { "s3:object-lock-mode": "COMPLIANCE" },
        "NumericGreaterThanEquals": { "s3:object-lock-remaining-retention-days": 7 },
        "NumericLessThanEquals": { "s3:object-lock-remaining-retention-days": 91 }
      } },
    { "Sid": "NoEventHold", "Effect": "Deny",
      "Action": ["s3:PutObject", "s3:PutObjectRetention"],
      "Resource": "arn:aws:s3:::BUCKET/PREFIX/*",
      "Condition": { "Null": { "s3:object-lock-event-hold": "false" } } },
    { "Sid": "NoEventHoldDuration", "Effect": "Deny",
      "Action": ["s3:PutObject", "s3:PutObjectRetention"],
      "Resource": "arn:aws:s3:::BUCKET/PREFIX/*",
      "Condition": { "Null": { "s3:object-lock-event-hold-duration-days": "false" } } },
    { "Sid": "NoLegalHold", "Effect": "Deny", "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::BUCKET/PREFIX/*",
      "Condition": { "Null": { "s3:object-lock-legal-hold": "false" } } },
    { "Sid": "NoLegalHoldApi", "Effect": "Deny", "Action": "s3:PutObjectLegalHold",
      "Resource": "arn:aws:s3:::BUCKET/PREFIX/*" }
  ]
}
```

An [event hold](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html)
can keep moving the retention date beyond 91 days. The two separate
denials reject either an event hold status or its duration, even alongside
an allowed fixed date. Legal holds are separate: the policy denies them
on uploads and denies the legal-hold API. Test the deployed policy with
and without an event hold on a single PUT, multipart initiation and a
direct retention update. Test legal holds on both upload paths and through
`PutObjectLegalHold`.

The 91 days bound each request, not the object's lifetime. The grant is
not create-only: it can allow repeated direct retention extensions within
that window, although backup never sends them. Active
COMPLIANCE cannot be shortened; shortening active GOVERNANCE needs bypass,
which this policy does not grant. Prefer a bucket default set by a separate
administrator for a baseline on all writers. Do not change bucket rules
during a write; discovery is not atomic with an upload. Keep noncurrent
versions for your response window, independent of their lock dates.

### Pruning a backup

`backup prune` applies retention to a backup and reclaims space at its
destinations. Preview the policy first, then run it with every configured
destination available. For S3, see [Deletion access](#deletion-access).

```bash
backup prune mybackup --keep-last 3 --keep-daily 7 --dry-run
backup prune mybackup --keep-last 3 --keep-daily 7
```

Live prune locks the backup, checks every destination's marker and latest
head, and proves deletion rights before making changes. It uses the key
cache, or asks for the recovery mnemonic (the founding one, or that of an
active recipient) if the cache is missing. It
settles stopped pack writes, publications and earlier prune work first. It checks that
each destination has enough data for the versions to keep. If retiring a
pack would leave it short, prune copies the needed chunks into new packs
and confirms the replacements. It publishes a current catalog if needed,
then removes expired versions from the history and marks the selected pack
copies for retirement. A prune with a retention rule also reclaims orphaned
packs (those a recovery left behind, and those kept on record after a loss
or after their destination was removed) once it identifies their copies and
proves that counted copies cover the kept data.
Prune examines at most 64 candidate heads at or above the recorded floor
and requires manual removal if all 64 are conclusively invalid and more
candidates remain.

Prune publishes catalogs that cover the kept versions and their surviving
copies. At each destination it checks both retained catalogs before removing
older authenticated heads. It then removes old manifests and pieces that no
retained or pending catalog needs once it can account for all remaining
heads. Before deleting a retiring pack, it reads back and checks the
surviving data needed from that pack at the same destination. Both retained
catalogs there must describe surviving copies the backup counts as held.
Prune keeps a pack when it cannot prove the survivors. A stopped first run
with no completed version or catalog head can leave packs with nothing to
preserve. Prune checks that there is no history or head before
reclaiming them. It syncs a record of every deletion intent before sending
the delete. `run` and `verify --repair` never delete packs, heads, manifests
or catalog pieces.

#### Retention rules

A completed version stays if any rule keeps it. Each rule counts on its own,
so a version kept by two rules uses a place in both. Count rules default to
`0`, which disables the rule. The highest completed version ID always stays,
even if a clock change gave it an older completion time.

- `--keep-last N` keeps the N most recently completed versions. A tie in
  completion time goes to the higher version ID.
- `--keep-hourly N`, `--keep-daily N`, `--keep-weekly N`,
  `--keep-monthly N` and `--keep-yearly N` each keep the newest completion
  in each of the N newest occupied buckets. Buckets use UTC. ISO weeks
  start on Monday, including the week that crosses New Year. Empty buckets
  take no places.
- `--keep-within DURATION` keeps every version completed at or after the
  cutoff, including future-dated completions. Prune reads the current time
  once. Give a positive integer followed by `s`, `m`, `h`, `d` or `w`.
  A day is 24 hours and a week is seven days. This rule is off by default.

`backup prune mybackup --keep-last 2 --keep-daily 3 --dry-run` keeps Tuesday
18:00 and Tuesday 09:00 if those are the last two completions. If the
other occupied days are Sunday and Friday, it also keeps the last completion
of each of those days. Tuesday 18:00 fills Tuesday's daily place.

`backup prune mybackup --keep-weekly 2 --dry-run` keeps the latest completion
in each of the last two occupied ISO weeks. If the only completions were
Sunday 2025-01-05, Monday 2025-01-06 and Sunday 2025-01-12, it keeps both
Sundays. The Monday belongs to the same week as the second Sunday.

`backup prune mybackup --keep-within 48h --dry-run` at Wednesday 12:00 UTC
keeps versions completed from Monday 12:00 UTC onward, including one
completed at exactly Monday 12:00. It also keeps the highest completed ID
even if that version falls outside the window.

`--dry-run` reads one catalog snapshot. It lists the IDs and completion times
of versions that would expire, pack keys and byte counts by destination,
repack input costs, packs pinned by the repack limits, pending writes,
publications, retirements and deletes. It also shows recorded catalog
credit, publication barriers, unreferenced metadata the policy would
clear, the number of known orphan packs to look for, and the objects
pinned by available local catalog evidence. The
policy estimate is for the work after settlement. Reconciling a stopped
write can change the estimate. The preview takes no
writer lock and opens no destination.

#### Repacking and resuming

- `--min-dead-percent PERCENT` takes a value from `0` to `100` and defaults
  to `50`. A mixed pack qualifies when the percentage of its encoding
  bytes that no kept version uses exceeds that threshold. Lower it to
  reclaim space from more mixed packs, or raise it to write fewer
  replacements. Packs with no needed encodings qualify at any threshold.
- `--max-repack BYTES` defaults to `0`. Give it an input byte allowance to
  include mixed packs at or below the threshold. Each selected copy must
  fit by its full pack length. The allowance is shared across destinations
  for this invocation and goes to packs with the highest dead fraction
  first. Packs above the threshold do not use it.
- `--deep` reads and checks the whole digest of each existing pack used to
  prove retention. By default a matching inventory size suffices for that
  check. Use it to check for damage that leaves the size unchanged. The
  survivor check before deletion reads and checks bytes either way.
- `--wait` waits for the backup's writer lock. By default prune exits when
  another writer holds it. Use `--wait` when prune should run after the
  current writer finishes.

`backup prune mybackup` with no positive rule only settles work. It can
finish retirements and clean up old catalog objects without expiring any more
versions. If a prune stops or leaves work pending, run it again to resume.
It checks the evidence again before deleting. An invocation that starts with
recorded prune work settles it first. Pass the retention rules in a later
invocation to apply them.

The live summary counts versions removed from history and, for each
destination, pack copies confirmed gone (with their bytes), heads removed,
and catalog manifests and pieces swept. Witness heads are the retained
catalogs used as evidence. Other heads are left in place, and pinned catalog
objects still have a catalog that needs them. Young objects wait for the
24-hour staging window. Kept or deferred retiring packs still await a
deletion check or completion. `Retention pending` and `Pending` give the
reasons work remains.

- Status `0` includes waits, not just finished cleanup. Young catalog objects,
  timed canaries, and archival deletes deferred by dated retention or
  an R2 bucket lock are not errors. Repeat the command after the wait ends.
- Status `1` means an error or work that needs attention, including a legal
  hold (even alongside a dated wait) and deletes that will be rechecked.
  Prune lists holds and dated waits separately, naming the first held
  object and counting any others. Read the reason, correct the problem
  and retry. If prune reports missing or damaged data
  needed by the kept versions, use `backup verify mybackup --repair` before
  trying again. The first prune can already have removed versions or objects.
- Status `75` means another writer holds the lock and prune changed nothing.
  Retry later or use `--wait`.

#### Deletion access

For S3, give routine runs permission to put, get and list objects, and to
list and abort multipart uploads. They need no delete at all: deleting
their own probes under the temporary prefix is optional, and a
probe delete refused by an access denial of the key is no error (an
authentication failure or a missing bucket still is; see
[A protected S3 bucket](#a-protected-s3-bucket) for the exact policy).
Prune uses each destination's ordinary s3m config by default. On a
never-versioned bucket or R2 the key needs the routine grants plus archival deletes (`DeleteObjects`, IAM
`s3:DeleteObject`, including the canary under `packs/` or, at R2,
`<prefix>.tmp/<namespace>/`, or `<namespace>.tmp/` without a prefix). Except at
[Cloudflare R2](#pruning-at-cloudflare-r2), it also needs the bucket
versioning check (`s3:GetBucketVersioning`), version listing
(`ListObjectVersions`, IAM `s3:ListBucketVersions`) and the bucket Object
Lock configuration check (`GetObjectLockConfiguration`, IAM
`s3:GetBucketObjectLockConfiguration`). An unsupported S3 operation prevents the
proof; a different key does not make the provider implement it.

**Local rehearsal profile.** Use a disposable RustFS bucket with versioning
never set, MFA Delete absent and Object Lock off. Its local endpoint is
literal loopback; the drill starts its own service without publishing a port.
Use one key with the routine grants (including `s3:ListBucketMultipartUploads`
and `s3:AbortMultipartUpload`) and the never-versioned prune grants above.
This profile does not qualify an external provider.

**One config.** For a supported bucket, put a key with
the required grants in the ordinary s3m config. For example, for the
destination `s3://store/backups`:

```yaml
# ~/.config/s3m/config.yml (or $S3M_HOME/config.yml)
hosts:
  store:
    endpoint: https://s3.example.net
    access_key: KEY-ID
    secret_key: secret
```

```sh
env -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY \
    backup prune mybackup --keep-last 30
```

Live S3 prune refuses either AWS credential override even if set to an
empty value, with or without a separate config.

**Two configs (AWS IAM, for example).** If the provider can grant writes
without archival deletes, keep the delete-capable key off the backup host.
A “write-only” routine key here means no archival delete; it still needs
get and list permissions. With a provider whose only choices
are read-only and read/write, a second key adds no protection: a stolen
write key can delete directly. A stolen S3 key can read encrypted backup
data but cannot decrypt it without a recovery phrase. Metadata such as
object sizes, counts and publication times remains visible. Bucket Object Lock,
not the number of keys, protects retained versions from deletion; use
COMPLIANCE for retention that a key cannot bypass.

For an AWS destination such as `s3://aws/backups`, keep the routine key in
s3m's `config.yml` on the backup host:

```yaml
# ~/.config/s3m/config.yml (or $S3M_HOME/config.yml): the routine key
hosts:
  aws:
    region: us-east-1
    access_key: ROUTINE-KEY-ID
    secret_key: routine-secret
```

The trusted pruning host needs access to the catalog, its lock and configuration
directory **and** its own copy of the routine s3m `config.yml` with usable
keys for every S3 host. Prune compares that file's endpoints and access key
IDs with those in `--s3-admin-config FILE`. The private regular file must
have an entry for every configured S3 host, at the same place as the
routine configuration, with a different access key ID and a nonempty
secret. A bad override never falls back to the routine key:

```yaml
# prune-admin.yml: the admin key, brought for the prune only
hosts:
  aws:
    region: us-east-1
    access_key: ADMIN-KEY-ID
    secret_key: admin-secret
```

Make the file private from the start, so the key is never readable by
others, not even for a moment: write it in a directory made new for it
(`mktemp -d` makes one that only you can enter, mode `0700`), under a
restrictive umask, and stop if the directory cannot be made or entered:

```sh
dir=$(mktemp -d) && cd "$dir" || exit 1
umask 077
# write prune-admin.yml here (from a password manager, for example)
env -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY \
    backup prune mybackup --keep-last 30 --s3-admin-config prune-admin.yml
rm prune-admin.yml && cd && rmdir "$dir"
```

Do not write the key into a path that is there already (a directory made
with `mkdir -p`, a file you write over) unless you have checked what it is
and its mode: `mkdir -p` and a umask leave an existing directory or file
with the mode it had, which may let others read the key.

Prune refuses the file when group or others have any permission bit on it,
when its name is a link (it is opened without following one), or when it is
not a regular file; `0600` and `0400` pass. It also refuses a file that has
no entry for the host of the target. Do not keep the admin key on the backup host: the
routine runs there never need it, and a key kept there gives whoever takes
that host the deletion it is meant to withhold. Bring the file for the prune
(from a password manager, for example) and remove it when the command ends.

Except at R2, key-only deletion requires versioning never set, no MFA Delete
field and Object Lock off. Even with nothing to reclaim, live prune checks
every bucket before testing deletion anywhere. Suspended versioning, enabled MFA Delete,
contradictory settings or an unreadable check stop prune. Keep these settings
and permissions stable throughout prune and suspend other administrative
writes and deletes: a check and a delete are separate requests. During a prune
that changes the backup, the command creates, reads and deletes a test
object and checks it for versions and delete markers. Never resume an
old key-only canary as a versioned delete.

An ordinary writable disk is the exception. Its filesystem permissions grant
deletion, so the routine user usually has the same deletion access as prune.
To separate those rights on disk, use OS policy to make the routine user's
access append-only and run prune with access that lifts the restriction.

#### Pruning a versioned S3 bucket

Use **Enabled** versioning with MFA Delete absent or disabled. Object Lock
can be on or off. One key is enough; a separate prune key is optional.
If the provider ignores the create-only condition on multipart upload
completion, a versioned bucket there prevents pruning the backup, even
when ordinary backup writes succeed. Prune checks a temporary name before
starting its versioned canary so this refusal does not leave a second
canary version under `packs/`. The temporary probe stays for the lifecycle
rule; the prune key does not need key-only delete permission.
In addition to the routine grants and bucket checks above, allow
`s3:ListBucketVersions` on the bucket and `s3:GetObjectVersion` and
`s3:DeleteObjectVersion` on the backup's objects, including the canary.
With Object Lock, allow `s3:GetObjectRetention` and `s3:GetObjectLegalHold`.
Explicit retention on new packs and catalogs needs the same `s3:PutObjectRetention`
grant as routine writes. No key-only archive delete, hold change or
governance bypass is needed or requested.

For the optional separate prune key at a bucket with Object Lock and no
default retention, this is the policy prune ran under at AWS (bucket
`BUCKET`, prefix `PREFIX`; drop `/PREFIX` for a whole bucket). It has no
`s3:DeleteObject`, no `s3:BypassGovernanceRetention` and no
`s3:PutObjectLegalHold`. Its bucket grants let the key list the whole
bucket, not only the prefix:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "Bucket", "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads",
                 "s3:ListBucketVersions", "s3:GetBucketVersioning",
                 "s3:GetBucketObjectLockConfiguration"],
      "Resource": "arn:aws:s3:::BUCKET" },
    { "Sid": "Objects", "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload",
                 "s3:GetObjectVersion", "s3:DeleteObjectVersion",
                 "s3:GetObjectRetention", "s3:GetObjectLegalHold"],
      "Resource": "arn:aws:s3:::BUCKET/PREFIX/*" }
  ]
}
```

With a bucket default, add the canary's `s3:PutObjectRetention` described
next; with explicit retention on the destination, add the same
`s3:PutObjectRetention` grant as the routine key.

With a bucket default, allow **60-second COMPLIANCE** retention for
`s3:PutObject` and `s3:PutObjectRetention` **only at the test name**
`<namespace>/packs/<shard>/<hash>.canary` under the destination prefix.
Keep ordinary retention bounds on the archive. Use a synchronized clock.
The short lock prevents the canary from inheriting a days-long default.
Prune records the attempt locally; repeat the same command at the reported
UTC time. A lost create reply can require a 24-hour wait. Each successful
proof is reusable for 48 hours, only for the same destinations, marker,
location, key and settings. A refused or unexpectedly locked canary fails
the proof. Do not discard its journal or shorten a lock.

Prune checks all head histories even on a no-op. For each archive object it
requires a single current data version with a real ID, checks its bytes and
any locks, and deletes **only that ID**. It confirms absence independently
of the delete reply. For a version delete, prune accepts the single
`x-amz-delete-marker: false` header RustFS sends, or no marker header.
Neither proves removal. A future date or legal hold parks the attempt. A hold
takes precedence: there is no retry date for that object while the hold is
in force. Run prune again after expiry or release; it checks again, never bypasses.
A waiting head holds back its catalog sweep and pack cleanup at every site.
Repeat the same policy at the reported recheck time. If the only work
was unsent dated deletes and the pack cleanup prune recorded as waiting
on those heads, the pass that finishes it also applies the policy. This
includes packs waiting on a disk or another bucket. R2 locks do not
prevent that selection if the only deletes still pending are the exact
ones R2 refused because of a lock on this pass. A stopped mark or a
previously dispatched delete can still require a separate pass. If prune
says the policy was not applied, repeat it.

If you release a legal hold after the version's retention date, the first
prune after release settles the delete but exits 1 with `Retention pending
(apply the policy in a later invocation after earlier work settles)`.
Repeat the same command. The next pass applies the policy.

A `null` ID (for example, an object from before versioning), a delete marker
or extra versions can hide originals or incident evidence. **Prune never
clears ambiguous history.** Inspect the named versions off-host before
deciding what to keep. An unresolved retiring pack holds back new retention.
Once all versions and markers at that pack name have been removed by hand,
the next prune can settle confirmed absence without sending a delete or
claiming removed bytes. If prune already sent a versioned delete, it counts
the pack and bytes when it confirms removal, even on a later run.
A failed read is not absence: retry the check.

For a permanently ineligible parked attempt, use the numbers in the report:

```bash
backup prune mybackup --abandon-delete 2 17
backup prune mybackup --json
```

`--abandon-delete` runs the usual admission and head history checks.
If **any** S3 destination has ambiguous head history, inspect and clean
it up by hand first, even when cancelling at a different destination.
The command checks and cancels parked rows of that attempt at the named
destination, possibly a batch from before versioning. It sends no delete,
does not release retiring copies, and cannot redirect an old attempt to
a replacement. An absent dispatched version needs ordinary prune to settle
it. The second command resumes with fresh proof. Live `--json` (schema 2)
prints `ok`, `error` and `summary` (null on early failure). Per destination
it includes counts, example names and `earliest_retry` in UTC Unix seconds.
`uncertain` counts deletes that were sent, were not confirmed and are to be
rechecked, refused ones included, but not canaries, dated waits or known
bucket locks. Those that need attention first are in `blockers`.
An ordinary pending confirmation is not a refusal. A delete that ends
uncertain gives exit 1 and is rechecked on the next prune. A prune that a
canary or a dated head holds back can exit 0 before it rechecks one, and so
can `--abandon-delete` for another attempt: the count then stays above 0.
A legal hold, denial, failed proof or ambiguous name also gives exit 1
alongside any dated waits.
`status` reports only catalog observations, not canary waits; none changes
backup health.

**What we checked on RustFS.** With Object Lock and a bucket default,
`scripts/test-s3-protected.sh` pruned with one key and with a separate
prune key. It compared version IDs before and after, found no new delete
marker, ran `verify --deep`, then recovered and restored the kept version
from the bucket alone. A held pack stayed while another was removed. A
held older head kept retiring packs on both disk and S3. Each hold gave
exit 1. Releasing it before the GOVERNANCE date gave exit 0 and the exact
retry time. After expiry the same `--keep-last 1` command finished cleanup
and applied the policy in one pass. In a separate backup, a head's hold
outlasted its date. The first pass after release removed the head and
exited 1 with `Retention pending`. Repeating `--keep-last 1 --keep-within 3m`
expired two versions and exited 0. A denied
preflight and the reinstated head in the incident drill each left versions,
delete markers, uploads and the catalog unchanged.

On RustFS we observed an empty `Retention` element with HTTP 200 for
unset retention. Without a bucket default we observed prune refuse
that answer even for the canary. The script uses explicit dates on the
candidates rather than assuming empty means unlocked. RustFS returned
HTTP 204 with `x-amz-delete-marker: false` on version deletes. Prune
confirmed absence in the same pass. These results do not qualify AWS
policies, lifecycle timing or protection against administrators.

**What we checked at AWS** (sandbox builds before 0.5.1, in a disposable
bucket with Enabled versioning, MFA Delete disabled, Object Lock on and
no default retention):

- With one key, an administrator set GOVERNANCE dates of a few minutes on
  three packs and a legal hold on the oldest head. A version-qualified
  delete of a retained pack version was refused (403) without bypass.
  Prune exited 1 naming the held head. Released while two packs were
  still retained, the head went and prune exited 0 with the retry time.
  After expiry the two packs went. The inventory by key showed exactly
  two packs and three heads removed and no delete marker added. That
  build's pass after expiry still exited 1 with the policy pending. The
  drill was not repeated with the later build of the next item.
- With one key, and again with the separate prune key and the policy
  above (no `s3:DeleteObject`, no bypass), an administrator dated the
  new pack, head and catalog versions with GOVERNANCE retention of a few
  minutes in three batches (12, 13 and 3 versions): after three runs,
  after the first prune and a fourth run, and after the second prune. The same
  `prune --keep-last 1` exited 0 three times: it parked the dated heads
  with the retry time, held the policy back while newer dates were
  pending, then settled the earlier work and expired one more backup
  version in the same pass. Those runs report counts, not a
  version-by-version inventory. Each gained one delete marker over a span
  that included the fourth run; a separate check found that `new` and
  each `run` leave one at their probe under `.tmp/` when their key may
  delete (a key that cannot delete leaves the probe object instead).
- `verify --deep` and a restore from the bucket alone passed, with the
  catalog the backup already had.
- An unset retention and an unset legal hold read by version ID answered
  404 `NoSuchObjectLockConfiguration`, the answer prune takes as unset. A
  key-only delete wrote a delete marker.

Not checked at AWS: retention the tool requests on upload
(`--s3-retention`) or that objects take from a bucket default, as
opposed to dates an administrator adds; the 60-second canary under a
bucket default, on PUT and multipart initiation, and the IAM grants for
it and for explicit retention; administrator limits under COMPLIANCE; a
held object with its own date, released before or after that date
(checked on RustFS and in tests); a settling pass after a hold with the
later build; a version-by-version comparison in the scheduled runs;
`recover` followed by a restore; MFA Delete enabled (prune refuses it
before any canary or change at a destination; covered by tests); and
lifecycle rules over days. Items 5, 7, 8 and 9 of the AWS checklist
below are the related release checks.

#### Prune canary journal

Leave `.backup-scratch-prune-<name>` in the configuration directory for
retries. If prune says it is waiting for a canary, keep the journal
and retry at the reported time, even though the command succeeded.

To tell whether you can remove it, run `backup prune <name>` normally
(not `-q`, `--json`, `--dry-run` or `--abandon-delete`). If it succeeds
without a canary wait or an unfinished or unreadable canary notice, the
journal holds at most completed receipts. Only then, with no command
running and no intervening attempt, is it safe to remove: the next prune
that needs proof will test again and may have to wait.

Discarding an unfinished attempt can leave a stray `.canary` version
under `packs/`. A create can even arrive late. Neither the `.tmp/`
lifecycle rule nor ordinary prune reclaims that stray version. Retry
prune with the journal intact. If it cannot resume, follow the
[manual canary procedure](docs/design/design-39b.md#admin-proof): inspect
versions and uploads off-host, allow for late creates, wait out locks,
clean only verified canaries and confirm absence before retiring the
affected journal entry under the backup's writer lock.

#### Pruning at Cloudflare R2

Use the account endpoint `https://<account-id>.r2.cloudflarestorage.com`
on the standard port in s3m's config. Prune goes by that endpoint, not
the host name you give it in the config. No extra flag or token is needed.
Other endpoints, including custom domains, still need the S3 checks above,
even in the same backup. That includes R2's [jurisdiction endpoints](https://developers.cloudflare.com/r2/api/tokens/#specify-jurisdiction-specific-endpoints):
`<account-id>.eu.r2.cloudflarestorage.com`,
`<account-id>.fedramp.r2.cloudflarestorage.com` and
`<account-id>.us.r2.cloudflarestorage.com`. They cannot pass those checks,
so live prune does not run there yet.

`R2: deletes are final; bucket rules not read.` is a notice, not a result.
It appears before prune tests deletion, so a refusal can follow it.
Prune relies on [R2 deletes being final](https://developers.cloudflare.com/r2/objects/delete-objects/):
an upload ID does not mean there is an S3 version history to check.
At the account endpoint alone, both
[unsupported S3 reads](https://developers.cloudflare.com/r2/api/s3/api/)
(`GetObjectLockConfiguration` and `GetBucketVersioning`) must answer
`403 AccessDenied`. Any other answer or a recorded `--s3-retention` stops
prune. With nothing to reclaim, prune succeeds and says deletion was not
tested. Otherwise it still creates a test object (the canary), challenges
the create condition, reads it back, deletes it and checks the listing
for absence, as it checks each archival deletion.

**Protect the backup with an R2 [bucket lock](https://developers.cloudflare.com/r2/buckets/bucket-locks/).**
Set the rule on `<prefix>/`, **including the trailing slash**. For example,
for `s3://cloud/bucket/backups/home`, protect `backups/home/` and leave
`backups/home.tmp/` outside the rule. Allow access to both. The first holds
the backup; the second holds temporary probes and the prune canary under
`<prefix>.tmp/<namespace>/`. Target `<prefix>.tmp/` with a lifecycle rule
for leftover probes and unfinished probe uploads. With no configured
prefix, protect `<namespace>/` and use `<namespace>.tmp/` for cleanup.

While the rule protects an object, a leaked S3 key cannot delete or
overwrite it or lift the rule. Runs still work: they create new objects
and check the bytes already there when a write is retried after a lost
answer. Anyone with Cloudflare account access to manage bucket locks can
remove the rule, which lifts protection immediately. This is not S3
Object Lock. Keep the rules stable during prune.

Prune can expire versions before it can free their space. It skips locked
objects, reports the destination, an object name and how many remain
locked, and continues with other eligible deletes. Keep the same command
on your schedule, for example `backup prune mybackup --keep-last 7`.
Each prune retries earlier deletes first. If only R2 had earlier work,
prune can then apply the policy even if the rule still protects some
objects. Those locks alone give exit `0`. If a disk or another S3 provider
also had earlier work, prune settles it and asks you to run the policy
again (exit `1`). A locked canary, a denied or unacknowledged delete or
a failed proof also gives exit `1`. Space returns when a prune confirms
deletion after the lock expires or the rule is lifted.

A locked old head keeps its manifest and every catalog piece it names.
Prune reports how many such heads it pinned. It can still reclaim unlocked
manifests and pieces more than 24 hours old that no retained, pending or
locked catalog or pending reuse base needs. Once prune deletes an old head,
it can reclaim those objects in the same pass, subject to the same checks.
Keeping a catalog does not keep file data from expired versions.

Under a standing rule, each scheduled prune can publish up to four
barrier heads per destination: two to settle the previous policy and two
for the new one. The rule locks each new head, manifest and catalog piece
for its full term. Budget for catalog storage that grows with how often
you prune times the length of the lock period.

For unattended pruning, the configuration directory keeps a local page
map for each R2 publication until prune accounts for the remaining heads.
Each publication adds 38 bytes per catalog page, plus a header and a
list of pieces, even when most pages are unchanged.
If a map is missing or invalid, prune needs a recovery phrase that can
open that head's sealed manifest. If it cannot authenticate a locked head
or determine everything it names, it withholds the catalog sweep at that
destination, reports why and exits `1`.
If a locked head authenticates but what it names cannot be read, the
catalog sweep is withheld there and pack cleanup continues at all
destinations: pack cleanup never depends on an old head.

A rule without the slash or on the whole bucket can also lock
`<prefix>.tmp/`. While that rule holds, enrollment and every admission
by a run or repair leave one probe and one unfinished upload behind.
Each later admission retries cleanup of the leftovers; lifecycle rules
do not override a lock. A locked canary means prune cannot prove
deletion there. It reports the name, keeps its journal and defers a new
retention policy, but independent cleanup elsewhere can proceed. Narrow the
rule before retrying: even a short retention can lock every new canary.
A locked canary, a denied delete or a failed proof means status `1`, even
if other deletes were deferred only by an archival lock.

### Recovering a backup

When the catalog is lost with the host or the configuration directory, one
destination and the founding recovery phrase are enough to get the backup
back. An [added recipient](#recovering-as-a-recipient) also needs the
backup reference.
An explicit generation must still have its head at the destination. Prune
can remove older heads.

```bash
backup recover mybackup --from /mnt/disk-a
backup recover mybackup --from /mnt/disk-a --generation 4   # an older publication
backup recover mybackup --from s3://aws/my-bucket/backups   # needs the host in s3m's config
```

`recover` asks for the recovery mnemonic on the terminal and checks the
destination's marker and the latest head (or the generation you ask for).
The head names one manifest by length and hash. The manifest tells which
pieces to fetch from that destination and where their pages go. Recovery
checks the pieces and the assembled catalog before opening it. Missing,
damaged or mismatched objects stop recovery before installation.

A genuine catalog is not necessarily the newest: a destination can serve an
older one, which hides the versions after it. So before anything is
installed, `recover` prints what it is about to trust, and asks:

```text
About to install the catalog of "mybackup" from s3://rustfs/backups:
  catalog generation 42, latest version 17, completed 2026-12-17 02:14:09 UTC (by the backup host's clock)
  completed versions: 15
  other destinations on record:
    /mnt/disk-b: not checked: not reachable from here, or no namespace of this backup there: …
    s3://aws/b/p: newest head generation 42 (the same catalog)
Nothing here proves this is the newest catalog: a destination can show an older one.
If you noted a generation while the backup was healthy, recover with --at-least GENERATION.
Install it? Type yes to continue:
```

The time is the one the backup host recorded when the version completed, not
one the store gives. Only `yes`, typed on the terminal the mnemonic was asked
on, installs the catalog; anything else installs nothing and exits with
status 1. There is no flag that answers for you. What it trusts is written to
that terminal right before the question (and to standard output too, unless
standard output is a terminal, where it is not repeated even when that is
another terminal than the question's), also with `-q`; what was typed before
the question is
discarded, so the answer counts only once the report is shown. A report that
cannot be written to the terminal installs nothing.

`--at-least GENERATION` takes a generation that `run` or `verify` printed
while the backup was healthy. A catalog below it is refused before anything is
fetched beyond its head, with status 1 and nothing installed; one that reaches
it is installed without asking (what it trusts is printed, unless `-q`). A
`--generation` below `--at-least` is a usage error (status 2).

```bash
backup recover mybackup --from /mnt/disk-a --at-least 42
```

Recovery also reads, without writing anything, the newest head of the other
destinations, its **witnesses**: the destinations on record in the recovered
catalog that were enrolled and are attached (not detached), each at its
recorded place (an S3 destination by its target, a disk at its path on record
when that path holds the backup's directory), with the marker on record
there, whose newest head authenticates. They are read before the question and
again after the answer (not with `--generation`). One that holds a **newer**
catalog, or **another catalog of the same generation** (two catalogs of this
backup were published at that generation), refuses a recovery without `--generation`, also when
`--at-least` is reached. First find out which host writes this backup now;
then take one of the catalogs: recover from that destination (`--from`), or
take this one with `--generation`, which takes that side knowingly. One that
cannot be reached, holds nothing of the backup, does not authenticate or gives
no answer within 30 seconds is shown as not checked (a fresh host usually
lacks the old disks). One below what the recovered catalog knows of it
(rolled back), or with another head at that generation (replaced), does not
refuse the recovery, and is told on standard error, also with `-q`, before
any refusal; the next run refuses it. One found so only in the look after
the answer is told there too, whether the catalog is then installed or not
(also when installing it then fails);
one told before the answer, and found as it was, is not told twice. A
recorded path that now holds another destination of this backup is shown as
not checked (its marker is another one's): its heads are not compared. A store that controls every destination
you can reach can still serve one consistent older catalog: only
`--at-least`, or a time you know is too old, tells.

The 30 seconds bound the wait for a witness, not the process: a read stuck
on a hung mount keeps its thread, and the command may not end after it has
reported. By then it has installed the catalog or refused, and printed which
(its report, or the error); only its exit, and its status, wait for the read
to return.

Once the answer is `yes` (or nothing is asked), what was confirmed is looked
at again, each at its own time. First the destination recovered from is
opened afresh from where the recovered catalog records it (its path, or its
S3 target), not through anything the recovery held open: on a disk the
backup's directory found there must be the very directory that was read, and
its marker, read whole (one read, no other request), must be the one read.
Then, without `--generation`, the witnesses' newest heads, without asking
again; and last the selected head, read through that fresh opening, right
before the catalog is installed, with nothing that waits on a destination in
between. Nothing is installed, and the error says why and that the recovery
is to be run again, when:

- the destination recovered from cannot be opened afresh or its marker cannot
  be read, or it is another directory or holds another marker (the error
  tells which; check that it is the destination the recovery read and that
  its marker can be read);
- another destination on record now leads to the disk read, or no longer
  does, or another S3 destination's marker answers otherwise than it did;
- without `--generation`, a witness now holds a newer catalog, or another one
  of the same generation;
- the selected head is gone or is another one, or (without `--generation`) a
  newer head is there;
- the selected head is there but cannot be read or confirmed (the error of
  the read says why), with `--generation` too;
- without `--generation`, the final listing of the heads cannot be read, or
  shows no head or a newest one below the selected head, or lists a newer
  head that does not authenticate (and no newer one after it), or the
  catalog went on to a newer head more than three times during the recovery.

A witness that became rolled back or replaced meanwhile is told, and does not
refuse; one that cannot be checked any more is not checked, as before the
question. These looks are observations at different times: there is no
single view of the stores and the local install at once, and a head
published after its look is found by the next run, which refuses what this
catalog does not know.

The recovered catalog and key cache are installed under a free name in the
configuration directory. If the same backup is already there under another
name, recovery refuses it. Recovery reads catalog data only from the selected
destination and leaves destinations unchanged. `restore` works at once.

`recover` says which version the destination holds whole. A catalog published
there can name a version whose chunks did not all get there (a run that could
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
destination is rebound to the target given with `--from`. Recovery checks
the markers of other S3 destinations on record. A destination with the
source's marker (another host name for the same place) is detached as
`detached-s3:<id>`. A row for the same place that was never enrolled is
removed. A destination that cannot be checked is reported and kept. A
detached destination is taken back only at a place of its own kind: a disk
at a path, an S3 destination at a target.

A backup recovered from an older publication (`--generation`) restores what
that publication has. Runs and repairs leave the destination it came from
alone while it holds a newer head, and so every destination that holds one:
each stays refused until those heads are removed by hand, and a backup whose
every destination holds one stops its runs (see the heads a run checks,
above).

Before running, repairing or pruning from the recovered backup, stop the
original writer, including scheduled jobs: a backup has one writer. The
destination recovered from is not counted as
holding a recoverable copy until the next `run` or `verify --repair` publishes
the catalog there again. Run `backup verify mybackup` (with `--deep` to read
every pack) before relying on the other destinations, and **before the first
`prune`**: a catalog that is older than one a store hides knows nothing of the
newer versions, and a prune with it could retire packs that only they still
need. Right after the recovery, `Catalog heads` shows the destination
recovered from `as on record` when it still shows the head that was
recovered and its marker and head could be read (the digest of that head is
the floor the recovery adopted), yet the check fails: the catalog has no
credit there until it is published there again. After a recovery of an older
generation chosen with `--generation`, the newer head still there is not
this catalog's: the check refuses it, and so does a run. Another destination can show `of this catalog,
newer than the head on record` (the catalog it was recovered from published
there after the generation the recovered one knows of), or `as on record`.
The check passes only once a `run` (or `verify --repair`) of the recovered
backup has admitted and published to every destination that owes it.

#### Recovering on a new machine

Keep the recovery phrase offline, the destination address and a catalog
generation printed while the backup was healthy. An added recipient also
needs the backup reference. Keep a record of the source paths **and where
their volumes were mounted**, including mounts within a source. For S3,
keep the host settings and access to credentials separately. Start with an
empty configuration directory (`CONFIG` below), separate from the source
and destination.

Install the release archive for the new machine's architecture. On Linux,
put the archive and `SHA256SUMS` in an otherwise empty working directory.
Authenticate the exact asset independently before bringing it offline (see
[Verify a download](RELEASING.md#verify-a-download)). Replace the quoted
placeholders in the commands below with your values. Compare the first
digest with the trusted digest you obtained separately, not just with the
accompanying file. Stop on any mismatch. `EXTRACTED_BINARY` is the path to
`backup` inside the directory unpacked from the archive.

<!-- drill:archive-digest -->
```bash
sha256sum -- "{ARCHIVE}"
```

<!-- drill:checksums -->
```bash
sha256sum --check --ignore-missing SHA256SUMS
```

<!-- drill:extract -->
```bash
tar -xzf "{ARCHIVE}"
```

With permission to install to `/usr/local/bin`:

<!-- drill:install -->
```bash
install -m 0755 "{EXTRACTED_BINARY}" /usr/local/bin/backup
```

<!-- drill:version -->
```bash
/usr/local/bin/backup --version
```

For a disk, mount it and use the directory of the destination as `ADDRESS`.
For S3, `ADDRESS` is `s3://HOST/BUCKET/PREFIX`. Add the host to s3m's
`config.yml`, with the permissions and provider settings described under
[S3 destinations](#s3-destinations). Recovery and restore need read and list
access. Runs need the routine read/write grants; prune also needs deletion.
One read/write key with all the needed grants suffices. A separate
delete-capable key kept only on the pruning machine is optional hardening
where the provider can scope it; see [Deletion access](#deletion-access).
The following is configuration data, not a command. Quote and escape the
actual values as YAML scalars and keep the file mode `0600`.

<!-- drill:s3-host -->
```yaml
hosts:
  "{HOST}":
    endpoint: "{ENDPOINT}"
    region: "{REGION}"
    access_key: "{ACCESS_KEY}"
    secret_key: "{SECRET_KEY}"
```

Before enabling a writer here, stop the old host's scheduled runs and
make sure none is still running. Use the founder's command or the
recipient's command, not both:

<!-- drill:recover -->
```bash
/usr/local/bin/backup -c "{CONFIG}" recover "{NAME}" --from "{ADDRESS}"
```

<!-- drill:recover-recipient -->
```bash
/usr/local/bin/backup -c "{CONFIG}" recover "{NAME}" --from "{ADDRESS}" --reference "{REFERENCE}"
```

Enter your phrase on the terminal. Compare the name, destination, generation,
latest version, completed count and the other destinations with what you
expect before typing `yes`. Stop on a mismatch. If you noted a generation
while the backup was healthy, use `--at-least` as described above.

<!-- drill:verify -->
```bash
/usr/local/bin/backup -c "{CONFIG}" verify "{NAME}"
```

<!-- drill:verify-deep -->
```bash
/usr/local/bin/backup -c "{CONFIG}" verify "{NAME}" --deep
```

On a recovered single-destination backup, both checks should still list
the packs checked and the recovered head `as on record`. They exit 1 before
the first publication: the expected reason is missing publication credit,
or `Retention publication is pending` if the recovered image carries a
retention barrier. There should be no other deficiency. In particular,
this does not verify the uncredited catalog objects. Stop on damage,
missing packs, a rolled-back or replaced head, a newer head this catalog
does not know, or any other unexpected result.

Restore the chosen version into a fresh directory with room for the tree.
Use the latest version for the tree that will be put back into service.

<!-- drill:restore -->
```bash
/usr/local/bin/backup -c "{CONFIG}" restore "{NAME}" --version "{VERSION}" --into "{OUTPUT}"
```

Check the restored tree against your inventory or other independent records,
including contents, links and attributes. Inspect the configured sources:

<!-- drill:show -->
```bash
/usr/local/bin/backup -c "{CONFIG}" show "{NAME}"
```

`show NAME` lists all recorded mounts at or above each configured source (for
a file, at or above the directory it is in), nearest first, and those below
each source directory. `mounted` means a volume or the recorded directory is
there, not that it is the same volume; a link on the way is followed here,
but not when a run walks a source directory to a mount below it.
Check the full layout against the old host's mount records if available.

If a source was on the root filesystem, no new mount is needed: create the
parent directories. Otherwise mount fresh storage at the recorded mount point, not
necessarily at the source's parent. For example, if `SOURCE` was
`/mnt/data/source` on the volume mounted at `/mnt`, mount at `/mnt` and
create `data` on that volume. A mount at `/mnt/data` alone does not satisfy
the record for `/mnt`. Recreate any mounts within the source too, and put
their restored data on those volumes, not under unmounted placeholders.

If you do not know the old layout, do not start with a live run. Preview
with `backup run NAME --dry-run` and read its warnings and skipped-files log.
Until a run records a version after recovery, it refuses before admitting
destinations if a recorded mount at or above a source directory, or at or
above the directory a configured file is in, is missing. It checks
again after the scan, and also refuses a source directory with a missing mount
below it if its walk found no file to scan. If the walk found a file, there is
only a warning for a missing mount below. A refusal records no version, though
packs already sent during the scan can remain. A preview warns instead of
refusing. Use `--accept-unmounted` for the reported path only if
the old mount is gone for good and the replacement layout and its data
are ready. It tells the scan to stop carrying entries just because that
mount is missing: paths now absent can be recorded as deletions. Preview
again before writing. Use `--carry-unmounted` only to seal a version with
the old content on purpose. Once a version is recorded, the ordinary rule
applies even if publication of that version failed: a run can succeed without
scanning what was on the missing mount. Repair, prune and destination edits
do not record a version and do not end this check.

For a single directory below the mount, make sure `SOURCE` does not exist;
never use `/`, copy over a live source, or copy into an unmounted
placeholder. If the source was itself the mount point, mount there and
copy the restored contents onto the empty mounted filesystem, preserving
the source root's attributes as well. `RESTORED_SOURCE` is the restored tree
below `OUTPUT`, including its full original path. For a source below its
mount, on Linux, with permission to preserve the recorded owners:

<!-- drill:place -->
```bash
cp -aT -- "{RESTORED_SOURCE}" "{SOURCE}"
```

Check that tree again at `SOURCE` before scanning it. For multiple sources,
check and place each one separately. Allow space for temporary files in
the configuration directory (or the directory selected with `--temp-dir`).

<!-- drill:first-run -->
```bash
/usr/local/bin/backup -c "{CONFIG}" run "{NAME}"
```

With the recovered key cache, the run should not ask for a phrase. Check
that it scanned the placed files (not zero for a tree with files), skipped
nothing, reported no files changed while read, and published a catalog
from which the new version can be recovered. A successful exit alone does
not prove the source was scanned. The check must now pass before this
backup is handed off again or pruned:

<!-- drill:verify-published -->
```bash
/usr/local/bin/backup -c "{CONFIG}" verify "{NAME}"
```

#### Rehearse recovery at a shared S3 bucket

The recovery drill is not a backup command. Start an AWS or R2 drill only
after the bucket owner approves the exact scope and traffic limits. Give
`scripts/drill-recovery.sh` `--destination aws` or `--destination r2` and
`--remote-profile FILE`, in addition to the trusted archive inputs. Keep
the approval outside the checkout, as a private `0600` JSON file. The
[drill design](docs/design/design-62.md#remote-drill-correction-december-23-2026)
lists its fields and what the ceilings measure.

Use a dedicated, scoped key. Enter it at the private terminal or through
`--credentials-in-fd`; don't put it in the approval. Keep the new recovery
phrases and reference from `--credentials-out-fd` in a separate private
channel. On resume repeat the approval and supply the phrases, reference
and key again. A fenced run or pending cleanup after a remote claim may
leave objects that cost storage. Retry `--teardown RUN_ID` with the
same key and private state base. A refused read-only resume keeps the
pause: the objects stay and cost storage until you resume or run
`--teardown RUN_ID`. The plan states the owner's current-object lifecycle
limit; check the latest safe resume time printed at the pause. After that
time or approval expiry, only teardown is available. If teardown has
used up its allowance, pass `--remote-profile FILE` to teardown with a
new approval differing only in ceilings and expiry. Don't remove the
ownership record before absence is proved.

### Runs, interruption and locking

A version is marked **complete** only when its metadata is committed (after the
run has stored what it could), so an **interrupted run is safe**: it leaves an
unfinished version that `view` ignores (showing the last completed snapshot; it
cannot be asked for by number either).

An interrupted run also **keeps what it stored**. Each pack write is recorded
before it starts, and its copy counts as soon as the write is confirmed. The
next run checks unfinished writes before storing anything else and can take up
a complete pack that a stopped run left in place. Content stored for a file
that is gone by the next run can remain unused until `prune` applies a
retention rule.

Routine runs read the local `<name>.wkey` cache and need no secret, so they work
unattended (for example from `cron`). If that cache file is missing, `run` (and
`verify --repair`) asks for the recovery mnemonic, takes it only if it is the
phrase of a recipient of the backup (the founding one, or one that is active;
see [Recipients](#recipients)), and writes the cache again. If the catalog's owner can read their
cache but it is damaged, belongs to another backup, or has any group or
other permission bit set, it is refused with a message that says to remove
it (the phrase gives it again); one the owner cannot read is refused with
its path; a cache of another user beside the catalog is
refused with whose it is and the path to give back, before its mode or
content is looked at. A run
never stores a `.wkey` file of the configuration directory, even when that
directory is below a source: the skipped-files log says "Key cache left out".

**One command at a time.** Every command that changes a backup (`run`,
`verify --repair`, live `prune`, an `edit` that adds or removes something,
`new`, `recover`) locks it
while it works (an advisory lock on `~/.backup/<name>.lock`), so two of them can
never write to the same catalog or mix their work. If you start one while another
is still at work on the same backup, it changes nothing, asks for nothing, and
exits at once with status **75**. `run`, `verify --repair` and `prune` can wait
for the other command with `--wait`:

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
read-only commands such as `show`, `status`, `view`, `restore`, `verify`
without `--repair`, `prune --dry-run` and `edit` without changes share a separate
`.read` lock. They can run while another command backs up or checks the same
catalog. A [catalog migration](#catalog-format) needs exclusive use of the
reader lock, as does a writer finishing a rollback. After rollback the writer
keeps that lock until its command ends. Readers blocked by the lock must wait
or try again (exit 75); `show` instead lists that catalog as busy. A reader
whose first probe still finds a hot journal exits 1 with rollback advice.
If a reader holds the lock, the writer needing exclusive use exits
with status 75, or waits with `--wait` on `run`, `verify --repair` or
`prune`. Overlapping readers can prolong the wait. Leave both lock files in
place.

`run`, `verify --deep`, `restore`, and `recover` show a progress line on
foreground terminal stderr. The estimate is for the current phase. A first
run shows what it has read and the rate; it learns the file total only near
the end of the walk, so time left appears late. Read bytes include rereads,
and the scan shows a slow file's path and takes open files into account in
its estimate.

Deep verify shows copies and their expected bytes **checked**, including
checks that end with a damaged, missing, or unreadable copy. Restore
shows files and logical bytes **done**. Retries can count staged bytes
again; if the byte total is reached with files left, only file progress
continues. Recovery
shows catalog bytes **staged**, not installed. The line switches to an
untimed phase for work such as repair or publication.

Redirected stderr, JSON output, `TERM=dumb`, and background jobs never
draw progress. Use `-q` or `--quiet` to suppress progress and summaries.
Ctrl-C behaves as usual; the last progress line may remain on screen.

Preview a run without updating metadata:

```bash
backup run mybackup --dry-run
```

### Recipients

A backup can have more than one recipient: at most 16, the founding one
(whose phrase `backup new` printed) included. Each recipient has a phrase
of their own, and any one of them can recover the backup's catalog from a
destination and restore its files alone, without anyone else's phrase.

A recipient is a co-owner of the backup, not a reader. Every recipient
holds the backup's catalog key and naming key: the founding phrase derives
them, and every other recipient gets them in a **slot** sealed to their
phrase. With their phrase a recipient can restore, recover, run the
backup, repair it, prune it, change its destinations, and add or remove
recipients. Nothing of it is read-only. The founding recipient differs in
two ways only: its public key is the backup's identity (it names the
backup's directory at every destination, and the key cache is bound to
it), and it cannot be removed.

#### Adding a recipient

The recipient makes their phrase and their recipient string on their own
machine:

```bash
backup recipient --new
```

```text
Your recovery phrase is:

[ desert palm evil short another nasty minimum filter flame cake endorse cup ]
...
Write these words down and keep them off this machine. You need them to use this recipient's access.

backup-recipient-d1e0188067b7ed55bee3692582194ebf68814e1736f9e1873af08ba89cad484b1ce58186
Give this line to the owner of the backup. Keep your phrase offline; never type it on their machine.
```

`--new` makes a new 12-word phrase, prints it once, then prints its
recipient string. Without `--new`, `backup recipient` asks for a phrase
the recipient already has, on the terminal (it is not shown as it is
typed), and prints its recipient string. It needs no backup, no
configuration directory and no lock, and writes nothing. The recipient
string tells only the public key of the phrase, and carries a check that
catches a mistyped string. With `-q` the advice line is left out.

The owner adds the recipient by that string:

```bash
backup edit docs --add-recipient backup-recipient-d1e0188067b7ed55bee3692582194ebf68814e1736f9e1873af08ba89cad484b1ce58186
```

```text
Enter the recovery phrase of an active recipient of "docs" (yours, not the new recipient's):
Recipient added: backup-recipient-d1e0188067b7ed55bee3692582194ebf68814e1736f9e1873af08ba89cad484b1ce58186
A recipient is a co-owner of the backup: with their phrase and the reference below, they can recover and restore it, run it, and add or remove recipients.
Pack objects were not changed. The recipient can recover from a destination after a fresh catalog publication succeeds there (about 308.00 KiB). `backup run`, `backup verify --repair` or a live `backup prune` can publish it.
They keep their own phrase. Send them only this reference:
backup-ref-3c50845e3b76f3caaf258130eaa875108da404f3b610b7c1512254a2a39f34424420b284d1aa8eb0130f231cbecf3fbee8b21c0c
```

The phrase asked for is that of an active recipient (the founding one, or
another one that is active), never the new recipient's: it opens the pack
keys so that they can be wrapped to the new recipient. The phrase of a
recipient that is still being added or is being removed is refused, and so
is one that gives other keys than the key cache holds. The add works
under the backup's lock, so a `run` started meanwhile exits with status
75, as with any other writer. It does three things, each committed on its
own:

1. It makes the recipient's row, with the slot sealed to them, as being
   added. From then on a run wraps its new pack keys to that recipient
   too, but its heads do not carry the slot yet.
2. It wraps every live pack key to the recipient, 1,024 keys per
   transaction, and shows how many it has wrapped. No pack object is read
   or sent again: the wraps are rows of the catalog.
3. It makes the recipient active. Every destination is then owed a fresh
   publication, one that inherits no catalog piece from an earlier one,
   and a publication that was pending (sealed without the recipient) is
   given up.

An add that is stopped (killed, a power cut) keeps what it committed.
`backup edit NAME` lists the recipient as `(being added, unfinished: run
the same edit again)`, and the same command, with a phrase again, goes on
where it stopped: keys that already have a wrap for the recipient are
skipped.

The slot becomes available at each destination only after a fresh catalog
publication succeeds there. Use `backup run` or `backup verify --repair`
to publish it; a live `backup prune` can also publish it. A disk that is
away gets the slot after it is admitted and the publication succeeds.
Send the recipient only the backup reference. They keep their own phrase
and never need to share it with you.

`--add-recipient` and `--rm-recipient` are commands of their own: given
with another change of `edit`, or together, they are a usage error
(status 2). A backup has at most 16 recipients, counting those being added
or removed; a 17th is refused.

`backup edit NAME` with no change lists the recipients, each by its
recipient string and its state, and the backup reference:

```text
  Recipients:
  ├── backup-recipient-3c50845e3b76f3caaf258130eaa875108da404f3b610b7c1512254a2a39f34421fecdce3 (founding)
  └── backup-recipient-d1e0188067b7ed55bee3692582194ebf68814e1736f9e1873af08ba89cad484b1ce58186 (active)
  Reference: backup-ref-3c50845e3b76f3caaf258130eaa875108da404f3b610b7c1512254a2a39f34424420b284d1aa8eb0130f231cbecf3fbee8b21c0c
```

The reference is read from the key cache. Without the cache it says
`Reference: needs the key cache (run the backup once)`. `backup show`
prints the number of recipients of each backup (`Recipients: 2`).

#### Recovering as a recipient

A recipient keeps, apart from any host of the backup:

- their phrase, offline;
- the backup reference (`backup-ref-...`) the owner gave them, which
  `backup edit NAME --add-recipient` and `backup edit NAME` print. It is
  not secret: it names the backup (its founding public key) and commits to
  its catalog key and naming key without telling them;
- a destination of the backup: a disk they can mount, or its S3 target
  (`s3://host/bucket/prefix`) and, for S3, an entry for that host in s3m's
  `config.yml` with keys that can read the bucket. Recovery and restore
  write nothing at a destination.

To recover, give the name to recover under, the destination and the
reference, then the phrase when it is asked for:

```bash
backup recover docs --from /tmp/recipients-demo/disk-b --reference backup-ref-3c50845e3b76f3caaf258130eaa875108da404f3b610b7c1512254a2a39f34424420b284d1aa8eb0130f231cbecf3fbee8b21c0c
```

```text
Enter the recovery phrase of a recipient of "docs":
About to install the catalog of "docs" from /tmp/recipients-demo/disk-b:
  catalog generation 2, latest version 2, completed 2026-12-19 18:08:00 UTC (by the backup host's clock)
  completed versions: 2
  other destinations on record:
    /tmp/recipients-demo/disk-a: newest head generation 2 (the same catalog)
Nothing here proves this is the newest catalog: a destination can show an older one.
If you noted a generation while the backup was healthy, recover with --at-least GENERATION.
Install it? Type yes to continue:
```

Before anything is installed, the recovery checks, in this order:

1. The reference: a recipient string given in its place, or a malformed
   reference, is refused before the phrase is asked for.
2. The head: the backup's directory at the destination is found from the
   founding public key in the reference, and its newest head (or the one
   of `--generation N`) is read. The phrase has to open one of the slots
   it carries. When none opens, recovery is refused:

   ```text
   Error: Head 1 at /tmp/recipients-demo/disk-b has no slot this phrase opens: it was published before this recipient was added, the recipient was removed, or this phrase is for a different backup. If the publication predates the add, a successful new publication there can help; running again will not help with a different backup's phrase
   ```

3. The keys: the catalog key and the naming key the slot gives have to be
   those the reference commits to. Otherwise: `The keys ... offers for
   this phrase do not match the reference: refusing (another backup's
   keys, or a destination that was tampered with)`. A slot can be sealed
   to a public key by anyone; only the reference tells the backup's own.
4. Then everything a founding recovery checks, with those keys: the
   marker, the head's tag (which covers every slot), the manifest and the
   pieces (whose key is wrapped to each active recipient), the assembled
   catalog, and that its public key is the one in the reference.
5. The recovered catalog has to list the recipient as active, with a slot
   that gives the same keys. Otherwise: `Head N names a catalog this
   phrase cannot open: ...`.
6. The witnesses are checked before the report and question. After the
   answer, they are checked again unless you chose `--generation`.
   With `--at-least` there is no question, but the second check still
   runs when no generation was specified. See
   [Recovering a backup](#recovering-a-backup) for the source rechecks.

The recovery installs the catalog and the same key cache a founding
recovery installs. `restore` then asks for the recipient's phrase, and the
backup can be run from there once the former host's scheduled runs are
stopped (a backup has one writer). The founding phrase is taken with
`--reference` too, and is then checked against the reference. Without
`--reference` the phrase is taken as the founding one: a recipient's phrase
is then refused, since the backup it would name is not at the
destination.

#### Removing a recipient

```bash
backup edit docs --rm-recipient backup-recipient-d1e0188067b7ed55bee3692582194ebf68814e1736f9e1873af08ba89cad484b1ce58186
```

```text
Removed: backup-recipient-d1e0188067b7ed55bee3692582194ebf68814e1736f9e1873af08ba89cad484b1ce58186. It is no longer given new keys.
Newly sealed chunks and new catalogs are not sealed to that phrase. Reused pack keys and inherited catalog pieces can still be readable. Removing is not revocation: the recipient keeps what they could read before and the keys that authenticate catalogs. Use a new phrase for a separate backup with different keys.
```

No phrase is needed. The recipient is set as being removed, and from then
on no new pack key, catalog piece, manifest or head is sealed to it, and a
publication that was pending (sealed with its slot) is given up. Then its
wraps are deleted, 1,024 keys per transaction, and last its row. A removal
that is stopped goes on when the same command is given again. Removing a
recipient that is still being added abandons the add. The founding
recipient cannot be removed (its phrase is the backup's identity). A
removal owes no publication: the next run publishes as usual, and its
heads carry no slot for the removed recipient.

**Removing a recipient is not revocation.** It does not take back
anything the recipient could read, nor the keys they hold:

- They keep the catalog key and the naming key. With the catalog key they
  can still tag heads and catalogs that every other recipient's `recover`
  accepts (see [Security model](#security-model)).
- They can still recover from heads published while they were active:
  those heads carry their slot, the catalogs those heads name are wrapped
  to them, and those catalogs hold a wrap of every live pack key of that
  time for them. A chunk sealed before the removal keeps its pack key when
  a repair or a prune copies it into another pack, so they can open that
  chunk wherever it goes. Anything they copied stays theirs: a catalog
  they recovered earlier still restores its versions from the destinations
  while the packs are there.
- What the removal does give: new pack keys are not wrapped to them, so
  chunks first sealed after it, and catalogs published after it, are not
  readable with their phrase. A catalog piece that a later publication
  inherits from an earlier one stays wrapped to them, but holds only pages
  of that earlier catalog.

A run never deletes a head. At each destination, `prune` checks the two
retained publications before deleting eligible older heads and counts a
head as removed only after it confirms deletion. It then sweeps old
catalog objects that no kept head needs. As long as a head with the
removed recipient's slot and the catalog objects it names are still
available, they can recover it with `--generation`. In the example above,
after the removal and one more run:

```bash
backup recover docs --from /tmp/recipients-demo/disk-a --reference backup-ref-3c50845e3b76f3caaf258130eaa875108da404f3b610b7c1512254a2a39f34424420b284d1aa8eb0130f231cbecf3fbee8b21c0c
```

```text
Error: Head 3 at /tmp/recipients-demo/disk-a has no slot this phrase opens: it was published before this recipient was added, the recipient was removed, or this phrase is for a different backup. If the publication predates the add, a successful new publication there can help; running again will not help with a different backup's phrase
```

while the same command with `--generation 2` installs the catalog of
generation 2.

To exclude someone from future backups, make a separate backup with a new
phrase (`backup new`) and run it. The new backup has different keys. If
you no longer need the old backup, remove it by hand: its files in the
configuration directory and what it holds at each destination. The old
keys still work on any copies the recipient made and on retained objects
they could read and can still fetch.

#### Recipient commands

| Command | What it does |
|---|---|
| `backup recipient` | Asks for your phrase and prints its recipient string. Writes nothing. |
| `backup recipient --new` | Makes a new 12-word phrase, prints it once, then its recipient string. |
| `backup edit NAME --add-recipient RECIPIENT` | Adds a recipient by their string; asks for the phrase of an active recipient. Goes on with a stopped add. |
| `backup edit NAME --rm-recipient RECIPIENT` | Removes a recipient by their string; asks for no phrase. Not revocation. Goes on with a stopped removal. |
| `backup edit NAME` | Lists the recipients with their states, and the backup reference while the key cache is there. |
| `backup recover NAME --from DEST --reference REFERENCE` | Recovers as a recipient, with their own phrase. |
| `backup show` | Prints `Recipients: N` for each backup. |

### Rotating disks

Two (or more) disks can be destinations of one backup and be attached in
turn, one at home and one off site. Each disk holds its own packs, with what
was stored there while it was attached, and restores on its own the versions
sealed there.

**Give each disk its own fixed mount point**, for example by its filesystem
UUID in `/etc/fstab`: `/mnt/backup-a` and `/mnt/backup-b`. A destination is a
path; a disk mounted at the path of the other disk is refused ("its marker is
that of another destination of this backup (are two disks swapped?)").

**Add every disk while it is attached:**

```bash
backup new mybackup -d /home/user1 -t /mnt/backup-a -t /mnt/backup-b
backup edit mybackup -t /mnt/backup-b     # a disk added later
```

**Run with `--allow-absent`, in cron too:**

```bash
backup run mybackup --allow-absent
```

A disk is then reported as absent in two cases only: nothing is at its path,
or its path is a directory with nothing mounted on it and no directory of the
backup in it (the empty mount point an unmounted disk leaves). Anything else
there fails the run as before: a file at the path, a link at the path that
leads nowhere or to a directory without the backup's directory in it (a link
there is never taken for a disk that is away; one that leads to the disk's
own directory is used as the destination), a file or a link in place of the
backup's directory, and a volume
mounted at the path that holds no directory of this backup ("a volume is
mounted at PATH but holds no directory of this backup: a blank or another
disk?"). What absent cannot tell: a destination that is a plain directory on
the same filesystem as its parent (not a mount point of its own) and whose
backup directory was removed looks like an empty mount point. So
`--allow-absent` is for destinations that are mount points of their own:
with `/mnt/usb/backups` as the destination and `/mnt/usb` as the mount
point, a missing `backups` is absent whether the disk is unmounted or
another disk without that directory is mounted in its place. Keep the
mount point a directory that stays when the disk is away (an entry in
`/etc/fstab`): where an automounter removes it, the missing path is absent
too, but a link left pointing at the removed directory fails the run (a
link that leads nowhere), while a missing directory on the way to the path
is absent like a missing path. Whether something is mounted is told by the
system's mount root flag on Linux (a kernel that does not give it fails the
destination: it is never taken for unmounted); on macOS and FreeBSD by the
name of the mount and, for a path through a link, by the device of the
directory against the one above it, which does not tell a mount of the same
device under another name.

The line of an absent disk shows the newest version sealed there and how old
that version is. It is what the catalog recorded, not a look at the disk: a
disk that died while away shows the same line as one in a drawer. Nothing
tells them apart: the age only ends the allowance, `status --allow-behind`
turns red once that version is older than its duration, for a dead disk as
for a healthy one left away longer:

```text
  /mnt/backup-a: 1 pack(s) stored, version 12 can be recovered from here alone, catalog generation 13
  /mnt/backup-b: absent, nothing stored; the newest version sealed here is 11, completed 2026-12-12 02:00:04 UTC (7d 0h 0m 2s ago)
```

The run exits with status 0 when one destination at least holds and seals
the version and no destination failed: a failed destination fails the run
beside an absent one, as without the flag (one disk sealed, one absent, a
third failed: status 1). When no destination seals the version (every disk
away, the one attached failed, every destination detached, or no destination
configured), the version is still recorded and the run exits with status 1
and says so. Everything else still fails the run, with the flag too: a disk
with another marker (two disks swapped, another disk in its place), a head
rolled back or newer than this catalog, a head or marker that cannot be
read, a write error, and any refusal or error of an S3 destination (a bucket
is never absent). A run that admits no destination and finds one with a
head newer than its catalog (another host published there) still stops
before its scan and records nothing, with `--allow-absent` too. Without
`--allow-absent`, a disk that is not mounted fails the run as before.

**Never run with every disk away** if it can be avoided: such a run records
its version and stores nothing (it exits with status 1 and says so). What
that version has that no disk held before (new and changed files) exists
only in the source then: if those files change again before a disk is back,
that content can be gone and the version left incomplete for good (see below).
What a disk already held needs nothing: the version is sealed there by the
next run that finds the disk.

**When a disk comes back**, mount it and run as usual: its line says
"version N can be recovered from here alone". A run supplies a disk that
comes back with what the version it records needs, and seals there every
earlier version whose chunks that disk already holds (with content that did
not change, that can be all of them, with no pack stored). A run
does not look for what a version recorded while the disk was away still
lacks there (it gets only the chunks it shares with the version the run
records): `backup verify mybackup --repair` fills earlier versions, chunk by
chunk, wherever the missing bytes can still be read: from a copy at a
destination attached during the repair, or from the source, where a file
still has those bytes at the place they were read from (a file that only
grew still has them; one rewritten does not). So the content a version
first stored while one disk was away reaches the other disk from the first
one (both attached) or from the source while it still has those bytes;
after that, only the disk that has it can give it. A version stays
incomplete at a disk for as long as a chunk it needs can be read from
nowhere: content that was stored on no disk (new in a version recorded with
every disk away) and that the source no longer has is gone, and `verify
--repair` reports the missing chunks and exits with status 1 until a prune
rule lets that version go. A repair also names a disk that is away as a
trouble and exits with status 1, also when it completed the disk that is
there: for a repair that exits 0, attach **both**.

**Before a disk leaves**, run `backup verify mybackup --repair` with both
attached and check that it **exits with status 0** (a run alone is not
enough: it does not fill the earlier versions). `backup verify
mybackup --deep` reads every copy; with a disk away it names that disk and
fails, which says nothing about the disk that is there. Now and then, recover
from the disk that is attached alone, into an empty configuration directory,
and restore a file:

```bash
backup --config /tmp/drill recover mybackup --from /mnt/backup-a
backup --config /tmp/drill restore mybackup <path> --into /tmp/drill-out
```

**Monitor with `status --allow-behind`.** `status` reads the catalog alone,
never a disk: it tells what was sealed where, not what is attached. Plain
`status` stays ok after a disk is unplugged, and is not ok from the first
run that records a version the disk away does not seal (it is ok again
after a run with every disk attached). With `--allow-behind` longer than a
rotation (a disk swapped every week: `--allow-behind 8d`), a disk that lags
is no reason while the newest version it seals is no older than that (and
not dated more than five minutes ahead of the clock) and another
destination seals the latest; one
that seals nothing, or only something older, is still a reason, told with
the version it seals and its age. The flag waives that one reason only:
anything else `status` finds at that disk (a fresh publication required
there, a credit without its evidence, a destination refused by its record)
stays a reason:

```bash
backup status mybackup --max-age 36h --allow-behind 8d
```

**Prune only with every disk attached, after a repair.** Prune needs every
destination. With a disk away it refuses and asks you to check the path and
mount the original disk if applicable. With both attached it says
"Prune has work pending." until every disk holds the
kept versions ("Run verify --repair."). So: attach both, `verify --repair`,
then `prune`.

**Never remove a disk from the backup just because it is away.** `edit
--rm-to` forgets what the catalog knows of it. Added again, it keeps its
marker and its objects, but they are not taken back as they are: `verify
--repair` copies the chunks it needs into new packs, and the old objects stay
there, so that data can take up to twice the space on the disk, depending on
how much is copied anew. To mount a disk at a
new path, move it with its records in one edit:

```bash
backup edit mybackup --rm-to /mnt/old --to /mnt/new
```

Adding the new path alone is refused ("it is the destination /mnt/old of this
backup (its marker says so), or a copy of it"), and the refusal gives that
command. A disk that comes back older than the catalog on record (restored
from an image, an old copy) is refused as rolled back; only for a disk known
to be replaced, `--rm-to` and then `--to` takes it as it is, and `verify
--repair` fills it again.

**A restore from one disk alone** needs that disk, the recovery phrase, and a
catalog: the one on this host, or one recovered from that disk (`backup
recover mybackup --from /mnt/backup-a`, which takes the newest catalog
published there). It restores the versions sealed at that disk; a version
recorded while the disk was away is there once a run or a `verify --repair`
gave the disk what it lacked of it (see above). Content first stored while a
disk is away is on one disk only until the other comes back and is given
it.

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

Check the packs at each destination:

```bash
backup verify mybackup
backup verify mybackup --deep
```

`run` trusts the catalog when deciding what to upload. `verify` compares each
recorded pack copy with its cataloged size and reports missing or damaged
copies, as well as chunks that a destination owes. With `--deep`, it reads
the pack and compares its BLAKE3 digest with the catalog. The digest is of
encrypted data, so the check needs no mnemonic.

Without `--deep`, `verify` and `verify --repair` compare sizes: they ask
each destination for the size of each pack, and read a pack only to confirm
a size that is not the one on record. A pack of the right length with a
flipped byte passes them; only `--deep`, which reads every pack, finds it,
and `verify --repair --deep` replaces it. A schedule that covers both:

- `backup verify mybackup --repair` often (daily, say, after the run). It
  costs a look at the size of every pack at every destination, and the reads
  and writes of what it repairs.
- `backup verify mybackup --deep` (or `--repair --deep`) at a longer
  interval (monthly, say). It reads every pack at every destination: the
  whole stored size of the backup, which at S3 is also transfer.

The check exits with status 1 for missing or damaged copies, including with
`-q`. A pack can hold chunks needed by several files or versions. Every
destination owes the chunks of every completed version, and a recorded pack
copy is checked even when no version needs its chunks.

`verify` also looks at the newest catalog head at each destination, as a run
does before it writes there, and prints it with its generation:

```text
Catalog heads:
  /mnt/disk-a: generation 42 (version 17), as on record
  s3://rustfs/backups: ROLLED BACK: its newest head is generation 38, below generation 42 on record there
```

| Shown | Meaning |
|---|---|
| `as on record` | The newest head this catalog took or published there. |
| `of this catalog, newer than the head on record` | A publication of this catalog not yet confirmed there, or of the catalog it was recovered from. |
| `ROLLED BACK` | No head, or one below the generation on record: the destination was rolled back, or an older copy was put in its place. |
| `REPLACED` | Another head at the generation on record. |
| `NEWER` | A head of this backup that this catalog did not publish: another catalog published there (this one is stale), or someone who holds the backup's keys wrote it (see above). |
| `NOT A HEAD` | Something in the place of a head that is not a head of this destination. Find out what put it there (the provider's history, where it keeps one): `run` and `verify --repair` refuse the destination, with the error of the read or of the tag, until that object is removed or the right head is back. |
| `NOT THIS DESTINATION` | Its marker is missing or another one's (two disks swapped, another disk mounted there), judged as a run does: its newest head is not compared (the check of its credited catalog and pack copies is made as for any destination). Settle the marker first: mount the right disk, or move the destination with `edit`; `verify --repair` refuses it until then. |
| `NOT CHECKED: no key cache` | There is no key cache (`NAME.wkey` in the configuration directory), so the marker could not be checked. Told once below the lines: `backup run NAME` or `backup verify NAME --repair` asks for the mnemonic and writes it, and both write to the destinations. `verify` itself writes none; the pack copies and the credited catalogs are checked without the key cache. |
| `NOT CHECKED: invalid key cache (see below)` | Something is at `NAME.wkey` and was refused: it is not a regular file, any group or other permission bit is set on it, or it is damaged or the cache of another backup. The reason is told below the lines. It has to be corrected or removed before a command that asks for the mnemonic writes it again. As for a missing cache, the pack copies and the credited catalogs are still checked. |
| `NOT CHECKED: unreadable key cache` | The key cache could not be read: a read error (which may leave unknown whether one is there); a cache only its owner can read, when another user runs the check (the owner can run it); or a cache of another user beside the owner's catalog (told with whose it is and the path to give back). |
| `NOT CHECKED` | The marker or the heads could not be read, or the head on record changed while they were looked at (a run publishing). |

Each of these but the first two makes the check fail (status 1), with what to do. A
destination that cannot be opened at all (an S3 host missing from s3m's
configuration, for example) has no line there and fails the check among its
troubles. A check takes no writer lock and asks for no mnemonic: it checks
each destination's marker, and a newer head, with the key cache. `verify
--repair` refuses such a destination as a run does, and prints the generation
on record at each destination it admitted. `run` prints the catalog generation of each destination it
supplied (`catalog generation 42`). Keep these numbers, in the log of a
scheduled run for example: `recover --at-least` takes one.

```bash
backup verify mybackup --repair
backup verify mybackup --repair --deep
```

A repair drops records for copies it confirms are gone or damaged and records
copies as soon as it writes them. It first tries to supply missing chunks
using packs at healthy destinations. Retiring packs and known packs found
off record can supply missing chunks for new packs. Only confirmation of an
exact stopped write counts a copy at its old name. Repair checks the bytes
it copies, even without `--deep`.

When existing packs cannot supply the missing chunks, a repair can re-read
source files and seal chunks that match the ids on record in new packs. A
changed source can still supply chunks it contains unchanged. If the key cache
is missing, the repair asks for the recovery mnemonic before it starts. If chunks
remain missing, the command reports the affected content ids and exits with
status 1.

A pack that cannot be read keeps its copy record until the loss can be
confirmed. A repair leaves other objects at pack names in place and reports
conflicts. It can supply the affected chunks in a different pack when
source bytes are available. A version can lose its seal when a destination
loses a pack it needs. Repair updates holdings and publishes the catalog for the
destinations where it could complete the work.

A repair deletes no archival object (pack, head, catalog manifest or
piece): what it takes off record stays in place at the destination. The
only things removed when a repair admits a destination are the leftovers
of writes that stopped, described below, and at S3 the create-only probe it
makes there itself (it deletes it at once; one it could not delete is left
to the next admission's sweep or the bucket's lifecycle rules). It can leave two kinds of objects
there off record:

- **A pack it replaced** after `--deep` found it damaged. The copy is taken
  off record and the object stays. While no destination counts another copy
  of that pack, the catalog keeps its map as an orphan. A prune with a
  retention rule (`backup prune mybackup --keep-last N`, any rule) removes
  such an object only when its inventory of the destination is complete and
  lists the object at the length on record (a pack that was cut short or
  grew is not listed so, and stays), and only after the proof it makes
  before it deletes any pack: that the kept versions are still covered
  without it. While another destination
  still counts a copy, the map is no orphan and nothing removes the damaged
  object; once that copy is retired too, the map goes and no command knows
  the object any more: it stays until it is removed by hand. The search of
  `verify --repair` for packs off record only takes chunks from them; it
  removes nothing.
- **The temporary file of a repair (or run) that was killed** while writing
  to a disk, `.tmp/.*.tmp` in the backup's directory there. The next
  `backup run mybackup` or `backup verify mybackup --repair` that admits the
  disk removes it once it is a day old; a younger one is left, as a write
  may still own it. At S3 the next run or repair that admits the destination
  aborts stopped uploads and deletes leftover create-only probes if its key
  allows it. Otherwise they are left for the bucket's lifecycle rules.
  Probes are named `.tmp/probe-*` under the backup's namespace, except at
  [R2](#pruning-at-cloudflare-r2), where they are
  `<prefix>.tmp/<namespace>/probe-*` (`<namespace>.tmp/probe-*` without a
  prefix). Target `<prefix>.tmp/` with the R2 lifecycle rule for these
  leftovers. A bucket lock can delay both kinds of cleanup.

Show configured backups:

```bash
backup show
```

Give `backup show mybackup` to check the recorded mount points of that backup's
configured sources. Without a name, `show` does not look at any source mount.

Browse the backed-up file tree of a snapshot (alias: `browse`):

```bash
backup view mybackup
```

`view` reads the versioned metadata and lists the regular files of the
version and the directories that hold them, below a header that says which
destinations the version can be restored from. Symlinks, pipes, sockets,
devices and empty directories are recorded and restored (a restore leaves
sockets and devices out, and says so), but `view` does not list them: a
restore shows them.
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

Restore files into a directory:

```bash
backup restore mybackup --into /tmp/restored                  # everything, latest version
backup restore mybackup --version 3 --into /tmp/restored      # an older snapshot
backup restore mybackup 7 --into /tmp/restored                # one file, by id
backup restore mybackup /home/user/docs --into /tmp/restored  # a directory, or a file, by path
```

`restore` asks for the recovery mnemonic, on the terminal. It needs nothing else
that is secret: not the naming-key cache, and nothing that is not in the catalog
and at the destinations. The phrase is the founding one or that of a recipient
that is active in the catalog (see [Recipients](#recipients)). Any other phrase,
or that of a recipient being added or removed, is refused before a pack is read
or anything is created in the directory restored into.

Each file is written below the directory given with `--into` (`-C`) at its
**whole original path**: `/home/user/docs/a.txt` becomes
`/tmp/restored/home/user/docs/a.txt`. The directory is created if it is missing.
A target selects by the same rules as `view`: a file id, or the full absolute
path of a file or of a directory (every file below it). A file id is that file
and no other.

What a restore writes is what was backed up, and it checks that:

- The restore reads, decrypts and checks each chunk from a pack, then checks the
  keyed digest of the assembled file against the catalog before putting it
  in place.
- Destinations with a counted copy are tried first. Retiring and other
  fallback copies can still supply chunks. Different chunks can come from
  different destinations, so a version can be restored even if no single
  destination holds it in full. The summary reports when a chunk came from
  a destination that is not recorded to hold it.
- A file whose content no destination gives, or that cannot be written, is
  reported on stderr with the reason (also with `-q`), and the other files are
  restored. The first 50 files that were not restored are listed, the ones that
  failed before the ones that exist, and the rest are counted. The command
  **exits with status 0 only when every selected file is in place**, and with 1
  otherwise.

What is in the way stays, unless you say otherwise:

- Nothing that is there is changed, but a selected directory of your own
  (see *A restore run again* below). What is there already exactly as this
  restore would have made it is in place, and is left as it is. Anything else
  that has the name of a restored file is left alone, the file is reported as
  not restored, and the exit status is 1. With `--overwrite`, a file or a
  link is replaced: by a new file, so the old one's mode, owner and links are
  gone.
- A directory that has the name of a restored file is never replaced, and
  neither is a device, a pipe or a socket, except that with `--overwrite` a
  pipe in the place of a pipe on record is replaced by a new one.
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

A restore run again into the same directory finishes what is missing, and
when nothing is, it is a check that reads only local files (this is without
`--overwrite`, which fetches and replaces everything). Nothing that is there
is changed, but a selected directory of your own. Not changed means its
content, mode, owner, modification time and names. What a look or a new
entry moves still moves: reading a file to compare it can move its access
time; giving a missing name of a set of hard links to the file of the set
that is there gives that file one more name (its link count and change time
move); making or removing entries in a directory moves that directory's
times (a selected directory of your own gets its recorded time again, one
above the selection does not).

- A regular file is in place only when it already is what this restore would
  have made there: the recorded length; the mode and time a restore gives it
  (the mode narrowed as described under *Owners* below when it is not its
  recorded owner's or group's; the modification time to the nanosecond);
  your own (when root restores: the recorded owner's), with the recorded
  group where the restore could give it; the plain extended attributes the
  restore gives and the access ACL or its private fallback, if the record
  looked at them; and as many names (hard links) as
  the names of its set selected in this restore that lead to it, one for a
  file of no set. Only the selected names count: one name of a set restored
  again on its own, while its other names are in place below the same
  directory from a restore of more, is reported as existing. Such a file
  is looked at by its name, then opened for reading (without following a
  link, with `O_NONBLOCK` so that a pipe does not make it wait, without
  taking a terminal), and checked to be that same regular file (what took
  its name in between, unless it is a link, is opened before it is
  refused); it is read once and compared with the backup by the same keyed
  digest a restored file passes before it is put in place. When it matches, nothing is fetched for
  it and nothing of it is changed. Anything else (another length, mode, time,
  owner, attributes, ACL or number of names, or other bytes) is left alone, not read when its
  attributes already differ, and reported, and the exit status is 1. A
  restore gives what it makes these attributes before it puts it in place,
  so what a stopped restore put in place passes. On a filesystem that keeps
  coarser times (FAT, exFAT, HFS+), a file whose time on record it could
  not keep exactly, or one whose mode on record it did not keep, differs
  from the record and is reported as existing; `--overwrite` goes over it.
  A file the restore is refused to open for reading (permission denied: a
  file on record with a mode that gives you no read access, restored by you
  and not as root) cannot be compared: it is reported as existing, the
  other files go on, and `--overwrite` restores it again.
  If the volume cannot store ordinary attributes, or refuses particular
  values for space, quota, size or permissions, the restore reports what it could not
  give. A repeat accepts an otherwise matching file without those values
  and does not replace it. It can try the attribute writes on a disposable
  file on the same volume, never on the file it is checking.
- A missing file is given its content from a name of the same content that
  is in place: as a hard link where the backup has the two as one file,
  otherwise as a copy that is checked again. Its content is fetched only
  when no name of it is in place. A name of a set of hard links that is
  there as a file of its own, as a restore leaves it, counts as in place;
  the summary tells how many such names are not one file with the others.
- A link is in place when it holds the recorded bytes and has the owner and
  the time a restore gives it; a pipe where a pipe is recorded, when it has
  the owner, mode and time a restore gives it (it is not opened). Either is
  left as it is. Anything else is left alone and reported.
- A selected directory that is there (a directory, not a link to one) and is
  your own (when root restores: the recorded owner's or root's) is settled
  after its contents. Without `--overwrite`, add missing recorded attributes
  and ACLs, keep existing ones, and tell differences. Its mode is settled as
  before, except that a kept, unknown or refused access ACL limits group and
  other permissions to what both the mode found and the record allow. Private
  or unknown access gets no set-id bits. An ACL differing only in the owner
  entry or mask is the recorded ACL; it takes the recorded mode again.
  A stopped restore can leave the directory open only to its owner, or make a
  read-only directory writable by its owner. Run the restore again to settle it.
  With `--overwrite`, give the record, clearing extra ordinary names for a
  complete set, and set the mode last. If the record never looked, neither ACL
  is replaced or removed either way. For a directory of another owner left in
  place, only its mode and applicable ownership decide whether it differs;
  attributes and ACL differences are notices. An existing `--into` for the
  source `/` is never settled.
- A directory left as it is, including a directory above the selection, can
  refuse what would go into it if it is unreadable, its mode gives more access
  than on record (including the sticky-bit check), or its readable POSIX
  access ACL grants a right not on record. The ACL check compares the
  effective rights of each named user, named group, owning group, and
  everyone else, using the mask where it applies. It honors recorded denials
  and the rights of the recorded owner and owning group. With no live ACL,
  or an unknown, unreadable or never-read record, only the mode is checked.
  An ACL refusal names the ACL. `--wider-modes` still applies above the selection.
- The summary tells the files restored apart from those that were in place
  (with the bytes read to check them), and the directories, links and pipes
  that were there already; what is there and differs is listed as before.
  The exit status is 0 when every selected entry is in place and nothing
  was left behind that the restore reports as a failure; sockets and
  devices are left out as before.
- A restore that is killed can leave its temporary directories
  (`.backup-restore.<random>.<n>.tmp`) in the directories it was writing
  to. A restore run again lists each one it finds in a directory of the
  selection that was there, and only there (one left in a directory above
  what is selected is not listed), and leaves it: it cannot tell whether
  another restore into the same directory still uses it. They do not change
  the exit status. Once no restore runs there, remove them (one in a
  directory restored without write access for you needs that access given
  back first), and run the restore again: that gives their directories
  their mode and time back, and a file
  that the killed restore had put in place while its temporary name was
  still there (a second name of the file in that directory, so a name more
  than the backup has) is in place then, where it was reported before.
  That second name can be left in two cases. Where a file is put in place
  by a hard link: where the system (FreeBSD) or the filesystem has no
  rename that does not replace (on Linux and macOS that rename takes the
  temporary name away in the same step). And, on every system, when the
  restore was killed in the moment it gave a file another of its names
  (hard links): the file is linked in the temporary directory first. A
  restore run again before the temporary directories are removed reports
  the names of such a file as existing and gives its missing names a file
  of their own with the same content (a later run tells such names as in
  place as a file of their own); `--overwrite` makes them one file again. To list what is left below the directory restored
  into: `find DIR -type d -name '.backup-restore.*.tmp' -prune`.
- A run again costs a read of every file that is there with its recorded
  length and attributes, once, one file at a time, before anything is
  fetched.

Current limits of `restore`:

- **Entries and their attributes.** Files, directories (empty ones too),
  links (the bytes they hold, whatever they lead to) and pipes are made with
  the mode and the modification time they had, as precisely as the
  filesystem keeps a time (a volume with whole seconds keeps whole seconds;
  a restore run again then reports those files as existing, see *A restore
  run again* above).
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
  macOS. Existing directories follow the settlement and refusal rules in
  *A restore run again* above. The directories of
  the backup above what is selected come with it (a single file is restored
  with the directories it was in, made with their attributes, or checked
  when they exist: one that exists keeps its own, and one that gives others
  more than on record, a permission or a sticky bit it lacks, is not
  restored into; a restore of the directory itself with `--overwrite` gives
  it its own); one made
  on the way that is not in the backup (`--into` itself, the directories
  above a source) is its owner's alone (`0700`). A directory that exists and
  that the restoring user may not read (`0300` for its owner) is not restored
  into, even with `--overwrite`: give that user read access first.
- **Extended attributes and ACLs.** Files and settled directories get the
  recorded ordinary attributes only on the same kind of system. An incomplete
  set does not tell the restore to erase attributes it did not record.
  Linux staging directories and new directories discard inherited POSIX ACLs
  before use; a directory gets its recorded default ACL only when it is
  finished. A recorded access ACL is given only with the recorded owner and
  group, and is checked together with the final mode. If access cannot be
  restored or was unknown (including an older ACL carried under an unread
  root), a file or a new or overwritten directory keeps only its recorded
  owner permission bits, without set-id bits or access for anyone else.
  If a plain attribute crowds out an ACL there, the ACL takes priority and
  only the ordinary values that still fit are given. An entry from an older catalog that
  never looked at attributes still uses the recorded mode, not an inherited
  Linux POSIX ACL. An existing file with different recorded attributes or an
  ACL is left alone unless `--overwrite` is given.
  Restore reports each kind of metadata problem once, with a count and up to
  four paths. As with an owner that could not be given, metadata loss alone
  does not make a completed restore fail. Review any missing ACL before
  sharing the output: the owner or root can widen access by hand by granting
  only the intended permissions or reapplying a trusted ACL. A missing
  default ACL also changes what future children may inherit. If the volume
  will not keep private permissions, the usual `--wider-modes` rule applies.
  File capabilities, security labels, file flags, non-POSIX ACLs, and the ACLs
  of macOS and FreeBSD are not restored. On those two systems a directory may
  still hand down its native ACL; the same limitation applies to servers
  that map owners or enforce their own ACLs. Use the same mapping of numeric
  users and groups for backup and restore.
- Hard links: the names in the backup of one file (one device and file
  number, read with the same content and attributes) are recorded as a set,
  and a restore gives the second and later names of a set as links to the
  first one it put in place. A name whose other names are not in the backup
  (outside the sources, or ignored) is a file of its own, as is one restored
  alone. Where a link cannot be made (another volume, a filesystem without
  hard links, too many links), or the file in place is no longer the one
  restored, the name is written as a file of its own; the summary tells how
  many names were linked. Recorded metadata that disagrees within a set of
  hard links is reported and the differing names are written apart, even
  when they can reuse the same restored content.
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
  Without `--overwrite`, a file is put in place by a rename that does not
  replace (Linux and macOS); where the system has none (FreeBSD) or the
  filesystem refuses it, by a hard link, so there the filesystem restored
  into has to support hard links.
- The tree below `--into` has to stay as it is while a restore runs: this is
  an assumption, not something the restore enforces. A restore holds
  directories open, not the way to them, so a directory that another user
  moves elsewhere during the restore takes what is restored into it along.
  A restore into a directory others can write is not protected against them:
  it does not follow links and reports a file that is not the one it wrote,
  but it cannot hold the tree still.
- A restore opens the catalog read-only, and so do `view`, `show`, `verify`
  without `--repair` and an `edit` that changes nothing: nothing in the catalog
  changes. (Where its directory can be written, SQLite may make its two helper
  files next to it, `-shm` and an empty `-wal`; they hold nothing of the
  backup.) The catalog can be on a volume that cannot be written. There it is
  read as the file it is, on the understanding that no other command writes to
  it meanwhile, and it is refused if a change is still waiting in the
  write-ahead log or the rollback journal next to it (a copy taken while a run
  was at work): take the copy when no command runs.
- Chunks are written to the file's temporary copy as they are opened, so the
  restore's memory use does not grow with the size of the files. A path or
  file ID is looked up by index, and only the selected entries and their
  recorded ancestor directories are loaded; restoring one file does not keep
  the other files of the version in memory. A full restore still keeps the selected paths and
  attributes in memory, even though it plans pack reads on disk. Budget
  roughly 400 MiB per million small files with ordinary paths (364–419 MiB
  peak resident memory for a million in the 0.5.2 measurements); unusually
  long paths and large error reports can take more. The temporary file is
  put in place after its complete content matches the catalog.
- An output path walk starts again at the restore root and does not follow
  links below it. Walks do not keep open descriptors for their prefixes
  between operations. A long chain still takes repeated walks, so the
  work can grow roughly with the square of its depth.
- What is there is looked at (without `--overwrite`) before any content is
  fetched, so a restore that is run again into the same directory fetches
  only what is still missing (see *A restore run again* above).

Metadata is stored in SQLite under `~/.backup/<name>.db`, with the key
cache alongside it as `~/.backup/<name>.wkey`. Scan errors and skipped entries
are written to `~/.backup/<name>-skipped_files.log` when needed.
`~/.backup/<name>.lock` is the file that commands lock while they change the
backup.

### Where a backup stands

`status` tells, from the catalog alone, whether the latest version of a backup
is safely at every destination, and if not, what is missing where:

```bash
backup status mybackup
backup status mybackup --max-age 36h
backup status mybackup --max-age 36h --json
backup status mybackup --max-age 36h --allow-behind 8d
```

The backup is **ok** when there is a completed version, at least one
destination is configured, and the version is **sealed** at every configured
destination: the destination holds all its data and a published catalog that
has it, so the version can be recovered from there alone (the rule `view` and
`verify` use). With `--max-age` (`90m`, `36h`,
`2d`, `1w`) the latest version must also have completed no longer ago than
that. With `--allow-behind` (same durations), a destination that does not
seal the latest version is no reason while the newest version it seals
completed no longer ago than that (and is not dated more than five minutes
ahead of the clock) and another destination seals the latest: the disk
rotated away (see [Rotating disks](#rotating-disks)). It applies to any
destination enrolled and not detached, an S3 one included: the rule reads
the catalog alone. A destination that seals nothing, or only something older,
is still a reason, told with that version and its age; so is a disk that
died, once the duration is past. The flag waives only that the latest
version is not sealed there; every other reason of that destination (a
fresh publication owed, a credit without evidence, a store refused by its
record) stays. The JSON object is the same; only `ok` and the reasons
differ.

`status` is stricter than `view` in these cases:

- **Entries were carried for a missing source mount.** `status` names the
  first few unread paths of the latest version and counts the rest. It does
  not check whether the volumes are mounted now. This is still a reason with
  `--allow-behind`, even if the version is sealed.
- **A fresh publication is owed.** The catalog may have on record that the
  catalog published at a destination must be replaced by a fresh one: a piece
  of it was found missing or damaged there, or the local evidence of it was
  lost. Its credit stays until `verify --repair` withdraws it, so `view` still
  says the version is sealed there. `status` says not ok until the next run or
  `verify --repair` publishes a fresh catalog, because what the catalog has on
  record against that copy is enough to doubt it. Either publishes there only
  once it admits the destination: `backup verify NAME` tells whether it is the
  one on record. Every call says so again
  until a fresh publication there is acknowledged.
- **A credit has no evidence.** The catalog gives a destination credit for a
  published catalog with no record of that publication's acknowledged head.
  `verify` cannot check it ("inconsistent publication evidence"), so status
  says not ok and asks to run `backup verify NAME`.
- **The clock is behind.** A latest version dated more than five minutes ahead
  of the clock is not ok, with or without `--max-age`, because no age limit
  could fire before the clock reaches that date: check the clock. Its age is
  then 0, never negative.

```text
Backup "mybackup": not ok
Catalog format:       49
Versions:             2 completed, 0 pruned
Latest version:       2, completed 2026-12-19 19:02:30 UTC (0s ago)

Destination 1: /mnt/a (disk)
  Enrolled:           yes
  Latest held:        2
  Latest sealed:      2, completed 2026-12-19 19:02:30 UTC
  Version 2:          held, sealed
  Packs:              2 (117 B)
  Catalog:            credited generation 2

Destination 2: /mnt/b (disk)
  Enrolled:           yes
  Latest held:        1
  Latest sealed:      1, completed 2026-12-19 19:02:30 UTC
  Version 2:          not held: 1 chunk(s) (292.97 KiB) owed, 1 chunk(s) (2.15 KiB) held
  Packs:              1 (53 B)
  Catalog:            credited generation 1, publication owed

Not sealed at destination 2 (disk /mnt/b): 1 chunk(s) (292.97 KiB) of version 2 not stored there
```

Each destination is named by its number and label (an S3 destination by its
canonical target; a stored target is never printed). Its block says whether it
was enrolled, the newest version it holds and the newest sealed there, what it
has of the latest version, its pack copies, and what the catalog has on
record of trouble there: pack writes that were not confirmed, conflicts (another
object at the name of a pack), the published catalog (credited generation, a
pending publication, a publication owed, a fresh publication required, a
credit `verify` withdrew, a credit with no matching head on record, or no
publication there since the catalog was recovered: the next run or `verify
--repair` publishes there once it admits the destination, and `backup verify
NAME` tells whether it is the one on record) and what prune left to do (retiring copies, pending deletes and the
reason a delete was refused). Chunks and bytes owed are counted only at an
enrolled destination that does not hold the latest version; bytes of chunks
are their size before compression and encryption, bytes of packs what is
stored. When the backup is not ok, the reasons come last, one per line. Text
kept from elsewhere (a refusal, a label) is written with its control
characters escaped as `\xNN`.

`status` only reads: it opens no destination, asks for no mnemonic, leaves
the catalog and the key cache as they are and takes no writer lock, so it can
run while `run` is at work (it
reports what that run has committed). Like any reader it shares the
catalog's readers' lock, so neither a migration nor live rollback can start
while `status` holds it. (A reader of a catalog in a directory it cannot write may go on without
that lock when the lock file cannot be opened.)
`status` does not keep a log of runs: it reports what the catalog has on record. To
check the copies themselves, run `verify`. A first reader may leave the
empty readers' lock (`mybackup.read`, kept for the next reader), SQLite's
shared-memory file and an empty write-ahead log beside the catalog. In a
legacy shared, writable directory without the lock, only the catalog owner
or root can be the first reader.

| Exit status | Meaning |
|---|---|
| `0` | The backup is ok. |
| `1` | The backup is not ok (after the report and its reasons), or the backup is missing or its catalog could not be read. |
| `2` | The command line is wrong (an unknown option, a `--max-age` it does not take). |
| `75` | Another command holds the reader lock exclusively (migration or rollback); try again. |

When the backup is not ok, standard error also gets one line,
`Error: Backup "NAME" is not ok: ` and the reasons, with or without `-q`.
With `-q` the text is left out and the exit status still tells.
`--json` prints one object on standard output and nothing else there (also
with `-q`), with the same exit status. On an error before the object (a
missing backup, a busy or unreadable catalog, a wrong command line) standard
output stays empty:

```json
{
  "schema": 3,
  "name": "mybackup",
  "ok": false,
  "reasons": [
    "Not sealed at destination 2 (disk /mnt/b): 1 chunk(s) (292.97 KiB) of version 2 not stored there"
  ],
  "catalog_format": 49,
  "versions": {
    "completed": 2,
    "pruned": 0
  },
  "latest": {
    "version": 2,
    "completed_at": "2026-12-19T19:02:30Z",
    "completed_at_unix": 1797706950,
    "age_seconds": 0
  },
  "destinations": [
    {
      "id": 1,
      "label": "/mnt/a",
      "kind": "filesystem",
      "enrolled": true,
      "latest_held_version": 2,
      "latest_sealed_version": 2,
      "holds_latest": true,
      "sealed_latest": true,
      "owed_chunks": 0,
      "owed_bytes": 0,
      "held_chunks": null,
      "held_bytes": null,
      "packs": { "count": 2, "bytes": 117 },
      "unconfirmed_writes": { "count": 0, "bytes": 0 },
      "conflicts": { "count": 0, "bytes": 0 },
      "s3_retention": null,
      "catalog": {
        "credited_generation": 2,
        "floor_generation": 2,
        "pending_generation": null,
        "publication_owed": false,
        "fresh_publication_required": false,
        "credit_withdrawn": false,
        "recovered_generation": null
      },
      "prune": {
        "barrier_pending": false,
        "retiring": { "count": 0, "bytes": 0 },
        "pending_deletes": 0,
        "timed_deletes": 0, "held_deletes": 0, "earliest_retry_unix": null,
        "overdue_deletes": 0, "other_pending_deletes": 0,
        "refused_deletes": 0,
        "refusals": []
      }
    },
    {
      "id": 2,
      "label": "/mnt/b",
      "kind": "filesystem",
      "enrolled": true,
      "latest_held_version": 1,
      "latest_sealed_version": 1,
      "holds_latest": false,
      "sealed_latest": false,
      "owed_chunks": 1,
      "owed_bytes": 300000,
      "held_chunks": 1,
      "held_bytes": 2200,
      "packs": { "count": 1, "bytes": 53 },
      "unconfirmed_writes": { "count": 0, "bytes": 0 },
      "conflicts": { "count": 0, "bytes": 0 },
      "s3_retention": null,
      "catalog": {
        "credited_generation": 1,
        "floor_generation": 1,
        "pending_generation": null,
        "publication_owed": true,
        "fresh_publication_required": false,
        "credit_withdrawn": false,
        "recovered_generation": null
      },
      "prune": {
        "barrier_pending": false,
        "retiring": { "count": 0, "bytes": 0 },
        "pending_deletes": 0,
        "timed_deletes": 0, "held_deletes": 0, "earliest_retry_unix": null,
        "overdue_deletes": 0, "other_pending_deletes": 0,
        "refused_deletes": 0,
        "refusals": []
      }
    }
  ]
}
```

The object is an interface for monitoring: its fields keep their names and
meaning while `schema` is 3. Every field is always there; a fact the catalog
does not have is `null`.

| Field | Meaning |
|---|---|
| `schema` | The version of this object: 3 adds delete waits; 2 added `s3_retention`. |
| `name`, `ok`, `reasons` | The backup, the verdict, and why it is not ok (empty when it is). |
| `catalog_format` | The catalog format. |
| `versions.completed`, `versions.pruned` | How many versions are completed, and how many prune removed. |
| `latest` | The latest completed version: `version`, `completed_at` (RFC 3339, UTC), `completed_at_unix`, `age_seconds` (0 when it is dated ahead of the clock, never negative); `null` when there is none. |
| `destinations[].id`, `label`, `kind` | The destination's number, label, and kind (`filesystem`, `s3`, `detached`). |
| `enrolled` | Its marker identity is on record (an S3 destination that never was holds no records). |
| `latest_held_version`, `latest_sealed_version` | The newest completed version it holds all the data of, and the newest sealed there. |
| `holds_latest`, `sealed_latest` | Whether it holds the latest version, and whether that is sealed there. |
| `owed_chunks`, `owed_bytes` | Chunks of the latest version with no counted copy there, and their size: `0` where it holds the version; `null` with no version, and at a destination that is detached or was never enrolled, where they are not counted (it holds no records), also when a holding of the version is on record there. |
| `held_chunks`, `held_bytes` | Chunks of the latest version it has: counted only at an enrolled destination that does not hold the version, `null` otherwise. |
| `packs` | Counted pack copies there (`count`, stored `bytes`). |
| `unconfirmed_writes`, `conflicts` | Pack writes on record and not confirmed, and those that found another object at the pack's name. |
| `s3_retention` | The retention recorded for an S3 destination, `{ "mode": "COMPLIANCE" or "GOVERNANCE", "days": N }`, read from the catalog and not from the bucket; `null` at a disk and at an S3 destination that inherits the bucket default (unset is not unlocked). The text output tells it as `Retention:`. |
| `catalog.credited_generation`, `floor_generation`, `pending_generation` | The published catalog it has the credit of, the newest head known there, and a publication sent and not acknowledged. |
| `catalog.publication_owed`, `fresh_publication_required`, `credit_withdrawn` | A publication would give it credit it lacks; the catalog published there is to be replaced by a fresh one that reuses nothing there (the backup is then not ok); a catalog was confirmed there and `verify` withdrew its credit. |
| `catalog.recovered_generation` | The generation of the published catalog this catalog was recovered from, while it has not published there since (the next run or `verify --repair` publishes there once it admits the destination; `backup verify NAME` tells whether it is the one on record); `null` otherwise. |
| `prune.barrier_pending`, `retiring`, `pending_deletes`, `refused_deletes`, `refusals` | Prune waits for a publication there; copies it retires; deletes it recorded and has not settled, how many carry the reason their last attempt failed, and the first three of those reasons. |
| `prune.timed_deletes`, `held_deletes`, `earliest_retry_unix`, `overdue_deletes`, `other_pending_deletes` | Recorded retention waits, legal holds, earliest retry in UTC Unix seconds, timed waits ready for recheck, and pending deletes with neither wait (including ordinary confirmations). |

From `cron`, a check each morning that mails only when there is something to
do (the backup is not ok, or 36 hours passed without a version):

```bash
0 7 * * * backup -q status mybackup --max-age 36h
```

To run the backup itself on a schedule and check it after, see the
[systemd, launchd and FreeBSD examples](docs/schedules.md).

For a monitoring system, keep the status, and the object only when one was
written (status 0 or 1 with an object; on an error before it, standard output
is empty and the object from before stays):

```bash
out=/var/lib/backup/mybackup.json
tmp=$(mktemp "$out.XXXXXX") || exit 1
trap 'rm -f "$tmp"' EXIT
backup status mybackup --max-age 36h --json > "$tmp"
status=$?
if [ "$status" -le 1 ] && [ -s "$tmp" ]; then
    mv "$tmp" "$out"
fi
echo "$status" > /var/lib/backup/mybackup.status
```

Each call writes to a file of its own beside the object, so calls that
overlap never write into one another's. The object is one line that ends
with a newline: where the disk can fill, check that before the rename.
When the status file and the object must be of the same call, run one call
at a time (for example under `flock`).

### Catalog format

**From 0.5.1 on, you keep your backup and its history when you upgrade.**
Catalog format 48 (0.5.1) and later formats are carried forward by migration
steps. Published heads of format 3, catalog pieces and manifests with
envelope framing 2, and the destination marker of 0.5.1 stay readable.

Release 0.5.5 writes format 49, which records extended attributes and access
control lists. If you use a release from 0.5.1 up to 0.5.4:

- Install 0.5.5 and run `backup run NAME` once. That run brings the catalog
  forward and keeps the old one beside it as `NAME.db.format-48`, which takes as
  much space again. Until then commands that only read, such as `status`,
  `restore`, `verify` and `export`, are refused with a message.
- To restore before anything else, run `backup verify NAME --repair` instead. It
  brings the catalog forward and adds no version. It may then ask for the
  recovery phrase, or end with an error if a destination is away or something
  cannot be repaired: once it has said that it brought the catalog forward, you
  can restore. A `run` would record the source as it is now, with what it has
  lost.
- Releases before 0.5.5 cannot open the catalog afterwards, nor recover from
  what 0.5.5 has published. Upgrade each machine you may recover on as well.
- The first run opens every file once to look at its attributes. It does not
  read unchanged content again.
- Versions made before the upgrade have no attributes or access control lists
  on record and restore as they did.

The [0.5.1 capture recipe](tests/fixtures/compat/0.5.1/README.md) describes
the backup made with that release for upgrade testing. Checkout tests
migrate a copy through two test formats, compare the full history and
restore every retained version from disk and S3 separately with each
recipient's phrase. They also recover the original publication with each
phrase and check that a failed catalog check leaves nothing installed.

On a separate copy, a test migration ends at the real current format.
The tests run a backup of a new source, remove that source, verify by
size and by digest, and resume the interrupted prune. They restore all
four old versions before applying a new retention rule, then restore
the surviving old version and the new one. Other replays check admission
of the original heads, verification of a second destination after
recovery, and cleanup below the two retained heads. The S3 and R2
replays use loopback buckets, not a provider.

Each restore probes its output directory. On filesystems that accept
arbitrary filename bytes (typically on Linux and FreeBSD), the entire
tree must match. Where the probe reports an illegal byte sequence
(`EILSEQ`, as on macOS APFS), restoring a captured version must report just one failed
file, `sub/name-` followed by byte `ff`. Everything else must still
match exactly. Both recovery routes and the full catalog comparison run
in either case.

Checkout tests fail if the bundle is missing and never regenerate it.
The crate archive omits it:
build the archive, but run these tests from a source checkout.

`new` and `recover` install one closed catalog file already in write-ahead
log (WAL) mode. The first writer need not change modes. Published snapshots
and pre-migration copies remain standalone files in DELETE mode.

When an upgrade needs a migration, the first command that writes the
catalog, such as `backup run NAME`, takes the writer lock and exclusive
use of the reader lock. It keeps a standalone copy of the starting catalog
beside it as `NAME.db.format-N`, where N is the starting format. It never
replaces an existing copy. Before reusing an existing copy, it checks that
the copy is a separate regular file with the same owner, catalog mark,
starting format and backup key, in DELETE mode without sidecars. If the
catalog is readable but the copy conflicts, check where the conflicting
files came from and preserve them separately before retrying.

A migration stopped while it makes the copy can leave
`NAME.db.format-N-tmp-*`, and possibly its own `-journal`, beside the
catalog. It is not the catalog's rollback journal. It may be a partial
file, or, where the copy was put in place by a hard link (FreeBSD, and some
filesystems elsewhere), a second name of the finished copy. The next
writing command ignores it and leaves it in place. Scans skip it, but it
takes space, and `backup new` and `backup recover` refuse that name until it
is removed.

Each step commits its changes and format number together. After an
interruption in WAL mode, run the writing command again. It resumes from
the last committed format, not from the copy. Read-only commands never
migrate. When they find a supported older format, they tell you to run
`backup verify NAME --repair` or `backup run NAME`. Recovery brings a supported older catalog forward in
staging before installing it.

**If SQLite says the catalog needs rollback processing**, leave the
catalog, its sidecars (including `NAME.db-journal`) and any migration copy
together. The owner can try `backup run NAME` in a writable configuration.
Catalogs installed by 0.5.1 can still be in DELETE mode before their first
writer. An interrupted switch to WAL or a migration in DELETE mode can
leave a hot rollback journal. A writer retries the read-only probe while
holding both backup locks. Before opening either lock file for writing,
it refuses a lock that names the catalog or its rollback journal. Readers
and writers check the journal name without following links before probing:
if present it must be a regular file. A reader can still open a catalog
whose journal name is too long to exist in its directory. Other lookup
errors are not treated as absence. When run as root they also require
the journal to match the catalog's owner and group, with neither set-user-ID
nor set-group-ID set. This keeps a read-only probe from changing the journal's
ownership or permissions. The check and the open are separate: the
configuration directory and its ancestors must be trusted not to replace
the checked names in between.
If SQLite still asks for rollback, the writer
looks for an isolated pair: a nonempty catalog with no other hard link
and a distinct rollback journal, both regular files owned by the caller.
There must be no `-wal` or `-shm` entry, even an empty file or dangling
link. The journal must have a recognizable first header, supported page
and sector sizes, a plausible original size, and no trailer that could
name a super-journal.

For a pair on the configuration filesystem that passes these checks, the
writer first tries rollback on a private copy under both locks. It
needs space in the configuration directory for both files, possible growth
of the recovered catalog and filesystem overhead. It reports the input
size and available space when known, even if closing an input fails; this is
not a reservation. Only a complete, successful trial yields a supported format
for live recovery: the copy must reproduce the same read-only rollback error,
roll back on a writable page-one read, close, and classify as marked and
supported on a fresh read-only connection. A trusted link above the
configuration directory is allowed. Cleanup tries each owned file independently and reports
any remaining entries it can identify. A failed trial is not reused.
If the process is killed, its private `.backup-scratch-rollback-*`
directory may remain; a later trial reports it and starts afresh.

Before writing, the owner’s command checks that both spellings of the
configuration directory still name the directory it holds. It checks the catalog
and journal names without following links against the open files and their
original identities, ownership, modes, link counts, lengths and nanosecond
modification and change times. It again requires both `-wal` and `-shm` to be
absent. A failed check or input close stops before a writable live open.

The writer then opens the original catalog name once for rollback, without
creating it, following a link or switching modes. It reads page one, closes,
and classifies the live catalog afresh, read-only. Only exact agreement with
the trial permits migration (if needed) and the command’s ordinary work, with
both locks still held. If this live attempt fails, **the catalog may already
have been rolled back**. Keep it and its sidecars together. The command does not
retry playback or reinstall a copy. Readers only give advice; they never try
rollback, including `run --dry-run` and an `edit` that changes nothing.

This identifies the pager’s recovered state of an undisturbed, correctly paired
marked supported catalog, not a particular backup. Keep
the files together for offline recovery if their origin is uncertain;
do not remove the journal or replace the catalog with the migration copy.

**A newer format needs a newer release.**

If a newer catalog records the first release that can read or migrate its
format, `backup` names that release when it refuses the catalog. This starts
with the first release that reads the hint. Version 0.5.1 itself only says
to use a newer release, as does a reader that finds no usable hint for that
format. You do not need to start a new backup.

Formats before 0.5.1 (including catalog format 45 of 0.5.0) are not carried
forward. Keep the earlier release to read that history. To start a new
history, use `backup new` and `backup run`. `show` lists an unsupported
catalog with its refusal beside the other backups.
`backup recover` refuses unsupported formats and installs nothing. It names
the unsupported format of a catalog piece or manifest. The authenticated
head reader (used first with the founding phrase) also reads a 145-byte
head and names format 2 (the head of 0.5.0) when refusing it. It refuses a
113-byte whole-catalog head with "recovery needs a paged publication".
Recovery with an added recipient's phrase reads slots first and accepts
only current head lengths in that read, so both older heads instead give
a length error. `run`, `verify` and `prune` also refuse those heads by
length without naming their format.

Recovery can still read the **identity alone** from a marked catalog of
format 45 or later, even one this release cannot open. If such a catalog
in the configuration directory belongs to another backup, it does not block
recovery. If it belongs to the same backup, recovery refuses to install a
second copy.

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
  recipient keypair, the naming key and the catalog key. The catalog stores
  the recipient's public key and the wrapped pack keys. The private key is
  derived transiently from the mnemonic.
- **Recipients:** every other recipient has a phrase of their own, from
  which the same labels derive their own X25519 keypair (their naming and
  catalog keys from it are not used). The catalog records each recipient's
  public key. Every pack key is wrapped to every recipient that is active
  or being added, and the key of each catalog piece and manifest is wrapped
  to every active recipient. Each recipient but the founding one has a
  **slot**: the backup's naming key and catalog key, each wrapped to that
  recipient's public key, kept in the catalog and carried in every head.
  So every recipient can restore, recover, run, repair, prune and change
  the recipients: each one is a co-owner, and nothing of it is read-only.
  A backup host still never holds a private key, the founding one or any
  other; adding a recipient needs the phrase of an active one, because
  only a private key opens the pack keys that are wrapped again.
- **Backup reference:** `backup-ref-...`, the backup's founding public key
  and a 16-byte commitment to its naming key and catalog key. It is not
  secret. A recipient recovers with it: anyone can seal a slot to a public
  key, so a destination could offer a recipient other keys, and the
  reference is how the recovery tells the backup's own keys and refuses
  others. A recipient string (`backup-recipient-...`) is a public key with
  a check; it tells nothing else.
- **Removing a recipient is not revocation.** The removed recipient keeps
  the catalog key and the naming key, and can still open retained heads
  with their slot, the catalogs those heads name, every pack key wrapped
  to them then, and anything they copied.
  New pack keys are not wrapped to them, and catalogs published after the
  removal are not sealed to them, though reused pack keys and inherited
  catalog pieces can still be readable. A separate backup made with a
  new phrase has different keys; it does not invalidate old keys or
  copies. See [Removing a recipient](#removing-a-recipient) for when
  `prune` removes old heads.
- **A recipient with write access to a destination** holds the catalog
  key, so it can publish there a head and catalog that the other
  recipients' fresh `recover` takes (a forged catalog at a higher
  generation), a head without another recipient's slot (that recipient
  cannot recover from it, and recovers with `--generation` or from another
  destination), or a head that makes the writer's runs refuse that
  destination. A writer trusts its own catalog over the destinations, so
  this does not change it. Recovery and restore write nothing at a
  destination, so give recipients who are not the writer credentials that
  can only read (an S3 key with `s3:GetObject` and `s3:ListBucket`, a
  read-only mount). Heads that a recipient can check but not make
  (signatures) are not implemented.
- **A holder of the routine S3 key** (without the catalog key) can read
  the heads and their slots, which open only for their recipients, and
  learns the number of recipients: a head is 146 bytes plus 186 per slot,
  and a catalog piece or manifest carries one wrap per active recipient.
  It cannot change, remove, add or reorder a slot in a head that
  authenticates (the head's tag covers every slot, and a head copied to
  another generation's name is refused). It can replace an existing head
  only where create-only is not enforced. Even with a create-only policy,
  it can take an unused future head name and block publication at that
  generation. A recovery from such a head is refused, never given other
  keys (the reference check). Trying an earlier generation with
  `--generation` or another destination helps only if a usable copy is
  still there.
- **Naming key:** keys the BLAKE3 content identifiers, so the ids stored in the
  catalog are opaque to anyone without it (no known-file confirmation, no
  cross-backup correlation).
- **Catalog key:** tags the destination marker and publication heads. A new
  machine with only the mnemonic can check the head and the manifest it
  names. The manifest gives the hashes of the pieces.
- **Key cache:** the naming key and the catalog key are cached in
  `<name>.wkey` (owner-only, never uploaded) so routine runs stay unattended.
  It is bound to the backup's public key, so the cache of another backup is
  refused. Deleting `<name>.wkey` forces a one-time mnemonic prompt, which
  doubles as a recovery-phrase self-test.
- **What stays plaintext (by design):** file paths and names in the local
  catalog, so the metadata can be browsed. Decrypting file contents requires
  the mnemonic.
- **Who can write a backup:** run `new`, `recover`, `edit`, `run`,
  `verify --repair` and live `prune` as the owner. Even root cannot write
  another user's backup. The configuration directory must belong to the
  effective user, must not be a link and must not allow group or other
  writes. An existing `NAME.db` must be that user's regular file, not a
  link. Let `new` or `recover` make the directory, or make it with
  `mkdir -m 700`; for one of yours that group or other users can write,
  run `chmod go-w` on that directory and retry. To back up files only root can read, create a separate backup as
  root in root's default configuration directory, with its own destination.

  Root can still use `show`, `status`, `view`, `verify` (including
  `--protection`), `restore`, `export` and `prune --dry-run`. The protection
  check still sends its S3 probes. Readers do not write a key cache.
  `show` lists nothing when the configuration directory is missing; it
  doesn't create it. If the configuration directory itself is a dangling
  link, `show` reports an error. Use a directory outside the backup for
  restored files, exports and keys. If either the configuration directory
  or the catalog belongs to another user, export compares the output and key parents and
  their ancestors with the configuration directory by device and file number.
  It refuses a match, including a second mount of the directory itself.
  A separately mounted child cannot be recognized. As for `--temp-dir`,
  trust the chosen directories and their ancestors.
  If the two owners differ, stop backup commands and have the administrator
  determine who should own both before changing ownership.

  A run as root with 0.5.1 may have left `.NAME.publish` and its contents,
  `NAME.lock`, `NAME.read`, `NAME.wkey`, `.NAME.tmp.wkey` or disk directories
  and objects owned by root. Nothing is automatically given back. Stop backup commands, check
  which files and directories belong to this backup (including any hard
  links), and ask root to give those entries back to their intended owner
  with `chown`. Paths in messages are for display, not shell quoting.
- **Local file modes:** a new configuration directory is `0700`. Except for
  the reader lock, new files in it are `0600` (a umask can only take more away):
  the catalog (SQLite gives its `-wal` and `-shm` the same mode), the copy
  kept before a migration (`NAME.db.format-N`), the writer lock, the publication
  state, the scratch, the logs of skipped files and the key cache.

  A missing reader lock (`NAME.read`) takes the catalog's owner and mode
  before publication, even under a stricter umask. The configuration
  filesystem must support publication without replacing an existing name:
  Linux and macOS try a no-replace rename and fall back to a hard link
  only when the system reports it unsupported with `ENOSYS` or `EINVAL`.
  Other errors, such as `EOPNOTSUPP`, fail the rename without trying a
  hard link. FreeBSD requires a hard link. This applies to `new` too.
  In a legacy shared, writable directory without `NAME.read`,
  a non-owner other than root can no longer be the first reader. Have the
  owner run a command that opens the backup, such as `backup show`, first.
  Root can prepare the lock for another user. Readers still need access to
  the lock and SQLite's side files; matching modes alone do not ensure the
  same group. Never remove or replace a live lock. A kill can leave a
  temporary `.backup-reader-*` name, ignored by subsequent commands.

  The bundled SQLite normally gives new `-wal` and `-shm` files the catalog's ownership
  when running as root. This is SQLite's behavior, not a guarantee by
  `backup`: interruption or an ownership error can leave a sidecar owned
  by the reader. The owner makes the logs and any migration copy.
  Of the files that are there already, the
  logs of skipped files are tightened: a run (`NAME-skipped_files.log`) and a
  repair (`NAME-repair-skipped_files.log`) open theirs without following a
  link, take it only when it is a regular file of the catalog's owner,
  and give it mode `0600` through the open file before they write a
  path into it; anything else at that name stops the command before it
  writes there. A log of root's beside the catalog of another user is
  refused too, not tightened (that would leave the owner unable to run) nor
  given to the owner (in the owner's directory the name could be a hard link
  to another file of root's): remove it and run again.
  Everything else that is there keeps its mode: the configuration
  directory, the catalog, its `-wal` and `-shm`, the reader lock
  (`NAME.read`, made with the catalog's mode), the lock, the key cache and
  the publication state (earlier releases made them with the umask,
  commonly `0755` and `0644`). The catalog is told, not changed: `new`,
  `run` and `recover` say once, on standard error (not with `-q`), when it
  can be read by other users: `NAME.db is readable by other users (mode
  0644) and holds every path in plain text: chmod 600 it, and chmod 700 its
  directory.` A configuration directory of mode `0700` keeps every file in
  it from other users, whatever the file's own mode.
- **What leaves the host:** only an export you make (`backup export`). The
  tool writes it to the file you name and publishes none to a destination (a
  file you name inside one is there). It lists the tree with its names, paths and link
  targets as they are (whatever they spell, a destination's path included),
  sizes and times, but no content, keys or catalog record of a destination's
  address; sealed (the default), it is readable by whoever holds its view key,
  plain by whoever has the file.
- **Limitation:** because `<name>.wkey` is a persistent plaintext cache, a local
  root user can read the naming key and de-anonymize the identifiers, and could
  tag a publication head for the backup: one such head at a destination it can
  write makes runs refuse that destination, and one at every destination stops
  the runs of the backup. Content still needs the mnemonic to decrypt. Keyring/TPM-backed key storage is future work.

Primitives: X25519, ChaCha20-Poly1305 (AEAD), HKDF-SHA256, BLAKE3 (keyed), and
BIP-39. Keys, and the buffers that hold an opened frame or chunk, are wiped
from memory when they are dropped (`Zeroizing`); the buffers inside zstd, the
state of the keyed hash and the buffered readers and writers of the standard
library (an export and an unsealed file pass through one) are not.

## Design direction

The goal is to support:

- encryption with a key of its own for each pack
- content-addressable encrypted packs
- deduplication by keyed chunk identifier
- version history with configurable retention
- deleted-file tracking
- point-in-time restore
- storage backends: local filesystems and S3-compatible services today

SQLite is currently the authoritative metadata store. Storage backends should be
object repositories only; metadata should remain the source of truth.

## Platform support

`backup` targets **unix only — Linux, macOS, and FreeBSD**. It uses owner-only
permissions for the key cache and local publication directory, and unix file
and directory handling at the destinations and in a restore. Windows users
can run it under WSL.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features
cargo test
```

The project uses Rust 2024 and strict lint settings. Warnings, `unwrap()`,
`expect()`, panics, unchecked indexing, and large stack arrays are denied.

On Linux with Python 3.11 or newer, `scripts/measure-scale.py run` measures a
release binary on seeded trees, files and histories. Pass `--binary`, a new
private `--work` path on local disk, and a new `--results` path outside it.
Start with `--smoke --destinations disk`; add `s3` for a private rootless
RustFS using the pinned image already installed locally. The default free
space reserve is 60 GiB. `scripts/measure-scale.py table RESULTS...` renders
the JSON lines as Markdown. The measurements are opt-in; only the short
offline checks run in `just test`. See [scale measurements](docs/design/design-64.md)
for the inputs and what the numbers mean.
The results of 0.5.2, and of 0.5.4 for a file of 50 GiB, are in
[docs/measurements/scale-2026-12.md](docs/measurements/scale-2026-12.md).

`just test` also runs the end-to-end scripts against an S3 service when
their variables are set: `scripts/test-s3-e2e.sh` (`BACKUP_TEST_S3_*`, a
never-versioned bucket of its own without Object Lock and a key with
[prune access](#deletion-access)) and `scripts/test-s3-protected.sh`
(`BACKUP_TEST_S3_ENDPOINT`, `BACKUP_TEST_S3_ADMIN_KEY`,
`BACKUP_TEST_S3_ADMIN_SECRET`, `BACKUP_TEST_S3_PROTECTED_BUCKET`). The
second one needs a disposable RustFS service. It makes separate Object
Lock buckets for versioned prune and the incident drill. It removes the
test users and policies. The incident bucket keeps its locked versions;
in the prune bucket only new catalog publications still locked by the
one-day default may remain, with a lifecycle rule for that test bucket
alone. CI runs both scripts against RustFS. Both scripts require a
loopback endpoint (`127.0.0.1`, `localhost` or `[::1]`) unless you set
`BACKUP_TEST_S3_DISPOSABLE=1` for a disposable service.

Some things about a protected bucket cannot be checked against RustFS.
Check them by hand at AWS S3 for each release that changes the S3 code:

1. Make a bucket with Object Lock, a COMPLIANCE default retention of one
   day, and the routine policy of [A protected S3 bucket](#a-protected-s3-bucket).
2. With the default-only key, exercise enrollment, run, repair, protection
   probes, recovery and restore. Check single and multipart SHA-256 requests
   and that wrong checksums are refused. Read back the checksum, mode and
   date by version ID using a separate authorized reader.
3. Add the create-only bucket policy, run again, and check that
   `verify --protection` says `a PUT without the create-only condition at
   one new name under .tmp/ was refused`.
4. An unconditional `aws s3api put-object` with the routine key is refused
   (403).
5. The lifecycle rules expire the probes, noncurrent versions and expired
   delete markers (allow a few days).
6. The policy's `BUCKET/PREFIX/*` scoping holds: the routine key is
   refused outside its prefix.
7. Qualify the explicit policy separately: exercise COMPLIANCE and a
   separately scoped GOVERNANCE policy, no default and the same-mode
   default at equality and above it. Check every archival family and that
   `.tmp/` inherits only. Check that a missing permission, disallowed mode,
   hold or out-of-range date is refused on each applicable route (PUT,
   multipart initiation and direct retention update), and that routine
   version delete and bypass are refused. Check unconditional multipart
   completion against the create-only policy, and check that a
   never-versioned bucket still accepts ordinary writes.
8. In a disposable versioned AWS bucket, repeat
   [versioned prune](#pruning-a-versioned-s3-bucket) under the actual IAM
   policies, first with one authorized key, then with a separate prune
   key. With a default, test the 60-second canary exception on PUT and
   multipart initiation and verify that it cannot weaken archive locks.
   Without a default, record the exact status and error body for an unset
   retention and an unset legal hold by version ID. Check that MFA Delete
   enabled refuses prune before a canary or catalog change.
9. On disposable versions, check that a version-qualified delete under
   retention is refused without bypass and that a key-only delete leaves
   a marker, not reclaimed bytes. Keep that history separate. Check the
   administrator limits of COMPLIANCE independently. For the expiry
   drill, set a short **GOVERNANCE** date on one retiring version and a
   legal hold on another. Repeat `--keep-last 1` every time. Check the
   named hold and exit 1. Release it before expiry and check the dated
   wait and retry time. After expiry the settling pass must apply the
   policy and exit 0 without `Retention pending`. Compare all version IDs
   and delete markers before and after, verify deeply, recover and restore
   from S3 alone. Check lifecycle separately over days, not by the clock
   on a single retained version.

Diagnostic tracing is disabled by default. Use `RUST_LOG`, for example
`RUST_LOG=backup=debug cargo run -- run mybackup`, when debugging internals.

`backup --version` prints the version with the commit it was built from, for
example `backup 0.1.1 (8ba707eac 2026-11-28)`; `backup -V` prints the version
alone.

The report of the recovery drill of release 0.5.0, with what became of each
of its findings, is in
[docs/drills/recovery-drill-0.5.0.md](docs/drills/recovery-drill-0.5.0.md).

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
