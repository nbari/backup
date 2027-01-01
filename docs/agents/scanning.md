# Source Scanning

`Sources` stores source paths as bytes with their profile and date of
addition. The library and catalog checker require absolute byte paths with
no empty, dot, dot-dot or NUL components, with `/` allowed as the root.
An explicitly configured file remains a source when its containing
directory is added or removed. A run refuses any stored `Excludes` pattern
until the writer implements its grammar.

A stat cache observation cannot be reused when its file or an indirect
attribute uses a given-up chunk. The scan reads that source again. A confirmed
copy clears the loss in the transaction that records or verifies the copy.

Capture stages values above 64 KiB in private scratch as it reads them.
Each value counts only its item framing toward the catalog set limit.
Ordinary native calls use a bounded buffer for one value at a time.
Positional resource fork reads use bounded blocks. Dry runs check indirect
attribute reads without staging their values.

SQLite metadata correctness is the priority. The project scans files, hashes
content, tracks versions, stores deduplicated chunks in encrypted packs at
local and S3 destinations, verifies and repairs those copies, and restores the
files of a version. A version's `Entries` record each file's content with its
mode, owner and mtime; `StatCache` keeps the latest observation of each, and
a file whose signature (`utils::stat::Signature`: size, mtime, ctime, inode,
device) matches one that was not racy and not torn is not read during the
scan. Backfill or repair may reopen it. The scan reads the cache a directory
at a time (`SqliteCatalog::cached_directory`). The observation is the
`fstat` of the open descriptor from before the read, and a
file whose path names another file by the end of the read is torn, and it is written in the transaction
that records the version (`record_scan`), as is `read_again`, which makes the
next run read a file the run left out. `run --ignore-inode` and
`--ignore-ctime` leave that field out of the comparison
(`Signature::matches_but`), as a FAT or exFAT volume does the change time
(`walk::Volume`, told once per mount point, never per file); a row found so,
with the field moved, is weak in it (`StatCache.weak`, `utils::stat::Unchecked`),
and a run that compares the field reads the file. Every run records the
identity of each volume with its mount point as it tells it, never carried
(`MountPoints.volume_id`, `walk::Volume::id`): on Linux the `f_fsid` where it
is the filesystem's own (not zero, not the device number, as FAT, exFAT and
XFS give), else the link in `/dev/disk/by-uuid` to its block device
(`walk::DiskUuids`, read once per run when a volume needs it); none on macOS
and FreeBSD. Another one than on record there has its files read, and so has
one without an identity to compare (now or on record) where the change time
is left out (`Volumes` in `src/engine/run.rs`). What a scan could not read (a file, or
a directory it could not list, with what is below it) is an unread root of
the version (`UnreadRoots`): the entries it covers are carried as they were,
and an entry ends only when it was confirmed absent (`Recording::end`: not seen,
and no unread root covers it). The walk (`engine::walk`) opens each directory from the one
it is in, never through a link, checks it is the directory its listing named
(device and file number), reads its files of rules once and matches what is
below it against what it read; whatever it cannot tell is a
`Walked::Unread`. A directory is told only once it is opened and checked,
with the attributes of what was opened; a file or another entry is told with
the descriptor of the directory it was listed in (`walk::Listed`), and the
scan looks at it, opens it and checks it from there (`source::SourceScan`,
`observe_other_at`), never through its path again; a configured file is
read from its directory opened one name at a time without a link
(`walk::open_plainly`). The first read streams into the chunk pipeline. The run keeps its fallback
hash, observation and attribute IDs in the private scan database. The pack
writer records the manifest through the usual content path. Separate lists for
torn and recent files each hold up to 16,384 entries and 4 MiB of paths and
tag prefixes. After the walk, up to two rounds reopen the parent by path
without following links and check its recorded directory and mount identity.
A regular replacement on the original mount can be read there. The walk's
selection stands, the check that excludes the writer credential runs again, and cache tags still require
the original file and prefix.

Each round waits once for the latest ctime, capped at 3 seconds. A stable
reading with old enough ctime replaces the fallback regardless of mtime.
A ctime more than 3 seconds ahead rules out a full reread. When no full
reread proves the file, a first reading that passed its before and after
checks stays unmarked if the name is gone or points to another file. The fallback
treats a later birth time as a replacement even when the device and inode number
match. For the same inode, the scanner can keep an unmarked fallback if the file is
at least as long as the first reading and its first N bytes match the saved
content id for that N-byte reading. This also applies to growth during the
first read. The check streams exactly N bytes without storing chunks or
waiting for ctime. For torn files over 32 MiB it is the only retry. Shrinkage,
a different prefix, or a check that cannot be done leaves the observed
change marked torn. Exclusion tags still require their original identity
and signature and cannot use either fallback rule. Unmarked fallbacks
remain racy and cannot supply another hard-link name. Dry runs estimate the
first pass.

Full rereads and prefix checks share a byte budget of max(1 GiB, one
quarter of first-read bytes). Full rereads charge the larger of the fallback
and reread extents, plus a byte to detect growth. Prefix checks charge N.
Changed files take priority, smallest first, with space reserved for
further checks before selecting merely recent files. Changes left unresolved
by the budget are reported as torn. Unused chunks from discarded fallbacks
and full rereads stay until prune can reclaim them.

Backfill may reopen a file the scan used from cache, without following
links, and checks the resulting whole-content id against the scan.
A file takes a worker's place before its task is spawned, so what waits to be
scanned, and the directories it holds open, stay as few as the workers. Each
version records its mount points (`MountPoints`: the
root of a mount where the system tells, a directory on another device than
its parent where it does not, with the device and file number of the root;
and the mount point each source and configured file is on, `volume_of`).
One of the version before that nothing is mounted on now (`unmounted_above`;
not the directory that was mounted on itself) is not gone into, nor is the
way to it trusted when it is missing or no directory: an unread root (and
still a mount point) until `run --accept-unmounted` lets go what is at or
below the path. Live and dry runs warn once about unread roots, including
with `-q`. Entries that vanish between listing and lookup are carried and
logged, and excluded from the unreadable-path count. The warning includes
guidance for each missing mount unless `-q` is used. A dry run leaves the last
run's skipped-files log in place.
Until a version newer than the latest recovered publication's `latest_version`
is completed, run refuses a source with missing recorded mounts at or above it
(for a configured file, at or above its directory: `gone_above`) before
admission and again after scanning, unless `--carry-unmounted`. After
scanning it also refuses a source directory with a missing mount below it if
its walk queued no file. Neither refusal records a version; dry run warns
instead. Repair, prune and destination edits do not end the check.
`show NAME` checks all recorded mounts at or above each source (for a
configured file, its directory), nearest first, and below each source
directory, by `volume_gone`, which follows a link on the way as the walk does
not. Unnamed `show` checks none. Directories, symlinks (the bytes they
hold, never followed), pipes, sockets and devices are entries of their own
kind (`Entries.kind`, `utils::stat::Special`), with no content (a source
root's own entry is keyed by its own path and the empty name, `entry_key`
in `src/db/sqlite.rs`, so `/` can be a source); a query that
goes by content (holding, verify, restore of files) takes `kind = 'file'`
entries only, by their `content_id`. A restore makes directories, links and
pipes, and gives every entry its mode and mtime (its owner when root
restores), a directory after what is in it; sockets and devices are left
out. The first pass remembers up to 65,536 hard-linked files. Another name
can take a remembered reading when both observations are old enough and
their signatures (including ctime) and attributes agree. After rereads, only
inodes with a proven reread or disagreeing readings can need another look.
A name can take a stable reading whose ctime had aged past the margin when
read if a fresh look through a parent opened without links matches its device,
inode and ctime. The run warns once with a count of inode numbers whose
readings still differ.

Restore groups use device, inode, content and attributes, so a change in
link count alone can preserve a group. Equal readings on a reused inode can
also form a group. A carried name can keep its historical group with a
readable name last seen on the same inode. Restore links compatible names
within a recorded group and writes them separately when it cannot link them.

An administrator setting the filesystem clock back invalidates the ctime check.
It also assumes fresh attributes and a ctime updated by the filesystem on
the same clock. NFS can return cached attributes or use a server clock, and
SMB servers can allow clients to set ChangeTime. A second write through an
already-writable shared mapping on Linux filesystems can change visible bytes
without advancing ctime or mtime. These cases limit what timestamps can prove.

## Ignore Rules and Progress

The catalog records descriptor-only attribute looks and validated ACLs. An ACL
keeps the type of its catalog item from the look to the restore: on FreeBSD an
ordinary attribute can have the name that Linux gives an ACL.
Large macOS resource forks are read positionally into private scratch so
only their framing counts toward the set limit. The hard-link cache keeps the
file’s content identity and releases the fork with the scan worker.

A cached content hit survives a failed attribute look, and only a full match
on a trusted volume can reuse `attrs_seen`. Sets are interned in private scan
scratch before completed file rows enter the writer queue.

Default scan ignores come from `.backupignore`. `.gitignore` is only used with
`--gitignore`; `--no-ignore` disables ignore files. The independent
`--exclude-caches` check runs only on directories the walk enters, including
source roots and mounted directories after mount checks. The walker probes
`CACHEDIR.TAG` under its exact listed name, relative to the open directory,
reading at most the 43-byte
signature of a regular file. It passes the bytes and open file to the scan
if the tag is backed up. A valid tag takes precedence over a rule matching
its name, and the walk emits the directory and tag without walking its
other entries. A probe error gives one warning and the walk continues normally.
Outermost sources inherit ignore rules from their ancestors. Each configured
directory inside another source takes over its own subtree and starts its
chain of rules at its root. When it becomes outermost after a source edit,
it inherits the rules above it. A file added with
`-f/--file` is scanned separately if the walks did not reach it, including
when a directory's ignore rules or cache tag left it out. Excluded paths end
in the new version as with a new ignore rule.
Each excluded cache directory counts once in the report, with a bounded path
sample in dry runs and JSON. A tagged source root also gives a warning. The
option is per run and has no catalog setting.
This backup's namespace at each attached disk destination is excluded by path
and directory identity. A live run also excludes the identities of the open
namespaces it admitted. These exclusions count in the scan summary separately
from cache exclusions and skipped or unreadable entries.
Progress is shown by default. `-q` suppresses progress and scan summaries.

## Working history

A completed run records the start, scan and completion times in Unix
seconds. The scan and completion times each clamp to the preceding time
when the clock goes backward. Version IDs determine version order.
An effective date, when present as `as_of`, supplies the date for viewing
and retention. The version row and its entries, coverage and completion
are committed together. An unfinished row selects no history and cannot
put a system boundary inside an entry's interval.

`Entries` records the byte path key, size, ownership and file metadata of
each observed state. `Names` interns the byte names returned by the system
for users and groups. The numeric IDs still govern restore. A changed state
gets a new entry. The transaction inserts an `Ends` row before inserting
the successor. The end is inclusive and the trigger clears the working
active bit. Historical readers seek by the unique directory, name and
starting version key and look up the end by entry ID. The cache and
the partial active indexes serve the latest version.

State 0 records a whole observation, including one supported by the stat
cache. State 1 records a file that changed while it was read. An unread
file or tree carries earlier entries in state 2 for a whole reading and
state 3 for a torn reading. A same-system carry preserves the stat cache
observation, so an unchanged file on a returning mount can start a whole
entry without a content read. A file left out after scanning is marked
racy and must be read next time.
The unread root stores the native error number when a system call failed
and zero for a decision such as a missing mount inferred from the walk.
An internal disposition drives missing-mount and vanished-path reporting. An
image carries it in the reason code: -2 for a vanished path and `-3 - errno`
for a missing mount.
The detail is for display. Paths and symlink targets have a 65,536-byte limit.
The skipped log keeps an oversized path’s full spelling. The version
records the nearest directory above it whose path fits, with subtree
coverage and the `ENAMETOOLONG` reason. Carry uses the actual walk
failures at representable paths.
The catalog can carry earlier data at a representable path whose symlink
target exceeds the limit.

Linux reads inode flags with `FS_IOC_GETFLAGS` on descriptors already
open for the scan. A cache hit can reuse their observation without an open.
A change in a recorded flag advances ctime and starts a new entry.
Filesystems that refuse the query as unsupported record that state. FreeBSD
and macOS use `st_flags`. The native tables in `utils::file_flags` identify
flags to restore, policies to save and report, and system-managed bits that
leave comparisons alone. Linux drops compression bits that the filesystem
can set by default or after a failed attempt to compress the data.

The metadata state columns distinguish observed absence (0), capture
(1), unsupported (2), lost (3) and left out without a loss (4). A loss is
recorded first: 3 covers what was unreadable, unstable, unconfirmed, over a
limit or of a kind that cannot be saved, and the attribute set keeps what was
read beside it. State 4 means that only ignored names were there, or that the
scanner did not look. A capture never writes `acl_state` 4, so 4 in both
attribute columns without a set is an entry nobody looked at. A rebuilt
catalog depends on this: `images::rebuild` derives the capture state from it,
and the round trip in `db::sqlite::images::tests::rebuilt` names every
difference that is left. The birth-time pair is NULL where the system supplied no usable
observation. Linux obtains the birth time and the cache signature from the
same stat observation. After an owner or group lookup error, a name on
the active entry can be reused if its numeric ID is unchanged. The version's system identifies the
metadata's origin. A change of system starts new entry states. Carried
entries across that boundary retain portable metadata and their content. Their
attribute set is dropped. Attributes and ACLs that were recorded or already
lost are recorded as lost (state 3, and an unknown ACL), so that a restore
does not give the group the mask of an ACL that is gone. Where nothing was
lost, the entry is one nobody looked at. File flags are recorded as omitted.
