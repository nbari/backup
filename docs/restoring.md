# Browsing and restoring

How to look into a version and to get files out of it.
See the [overview](../README.md) and the [command reference](commands.md).

## Browsing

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

`view` marks files recorded as torn in the version you browse. The saved
bytes may mix different states of the source. A depth-limited view also warns
about torn files that the depth limit can hide.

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

## Reading from one destination

Use `--from` to browse or restore when the original catalog or machine is lost.

```bash
backup view mybackup --from /mnt/backup
backup restore mybackup /home/user/docs/report.pdf --from /mnt/backup --into /tmp/restored
backup restore mybackup /home/user/docs/report.pdf --from /mnt/backup --stdout > report.pdf
```

Each command asks once for the founding phrase. Give `--reference REFERENCE`
to use an added recipient's phrase. It fetches and checks the catalog as
[recovery](recovery.md) does, including what the other destinations show as
witnesses. The generation, latest version and completion time are shown before
you type `yes`. A warning says when a newer catalog there is damaged and an
older one is used. Use `--generation` to select a retained publication or
`--at-least` to require a minimum generation and skip typed confirmation
when it is met. Use `--exactly CODE` to select the publication named by a
catalog code you recorded and skip typed confirmation when it matches.
`--exactly` conflicts with `--generation` and `--at-least`. `--version`
selects a file snapshot within the chosen publication.

Only the chosen destination supplies file content. If the selected version
is incomplete on record there, the command reports the newest version it
holds whole, if any. You can still browse the selected version or retrieve
files whose chunks are available there.

The configuration directory can be empty or absent. An existing catalog of
that name is left alone. The fetched catalog is decrypted and checked in private mode-0700 scratch,
with session wraps as in recovery staging. The phrase and opened session keys stay in memory; no writer credential is installed. Scratch
defaults to the system temporary directory. Use `--temp-dir` to choose a
directory outside the configuration directory and the backup's sources and
destinations. The command removes its scratch when done, including if you
press Ctrl-C during catalog fetching, confirmation, or streaming to a
blocked pipe. An abrupt process kill can leave it behind. The commands
write nothing to the destination.

A directory restore checks the recorded local backup paths, even paths from
the lost machine, to avoid overwriting any part of a backup. If one is
unreadable on this machine, use `--stdout` for a regular file or run the
restore under an account that can look up the path.

This is slower for many single files because every command fetches the
catalog again. For longer work, use [`recover`](recovery.md) into a separate
configuration directory.

### Writing a file to standard output

Use either `--into` or `--stdout`. With `--stdout`, give the absolute path
or file id of one regular file and pipe or redirect its bytes. This also
works from a local catalog. Terminal output and directories are refused.
Use `--overwrite` and `--wider-modes` only with `--into`. With
`--stdout`, `--temp-dir` is available with `--from` to stage the fetched
catalog. Streaming from a local catalog uses no restore scratch.
Each chunk is verified before it is written. If a later chunk fails, the
command exits with an error and reports on stderr that the output is
incomplete. Check the exit status before using the output.

## Restoring

Restore files into a directory:

```bash
backup restore mybackup --into /tmp/restored                  # everything, latest version
backup restore mybackup --version 3 --into /tmp/restored      # an older snapshot
backup restore mybackup 7 --into /tmp/restored                # one file, by id
backup restore mybackup /home/user/docs --into /tmp/restored  # a directory, or a file, by path
```

`restore` asks for the 24 recovery words, on the terminal. It needs nothing else
that is secret: not the writer file, and nothing that is not in the catalog
and at the destinations. The phrase is the founding one or that of a recipient
that is active in the catalog (see [Recipients](recipients.md)). Any other phrase,
or that of a recipient being added or removed, is refused before a pack is read
or anything is created in the directory restored into.

Restore tries every known place for a required chunk, including one recorded
as an accepted loss. If a file still cannot be made, it is left unwritten; if
an attribute cannot be recovered, that attribute is left out. Check the list
of affected paths and the exit status; unaffected files can still be restored.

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
  **exits with status 0 only when every selected file is in place**. It exits with
  4 when all that is missing are stored attributes that could not be read or
  files whose loss was accepted, with 5 when a restore with `--from` is complete
  but a signature of its catalog failed, and with 1 otherwise.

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
content, mode, owner, modification time, names and file flags. What a look or a new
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
  refused); it is read, again up to twice if it changes meanwhile, and compared with the backup by the same keyed
  digest a restored file passes before it is put in place. When it matches, nothing is fetched for
  it and nothing of it is changed. Anything else (another length, mode, time,
  owner, attributes, ACL or number of names, or other bytes) is left alone, not read when its
  attributes already differ, and reported, and the exit status is 1. A
  restore usually gives a new file these attributes before publication.
  A macOS ACL that denies deletion follows publication, as described below.
  On a filesystem that keeps coarser times (FAT, exFAT, HFS+), a file
  whose time on record it could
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
  before, except that a kept or refused access ACL limits group and
  other permissions to what both the mode found and the record allow. Where
  the record had, or may have had, an access ACL that cannot be given (lost,
  unreadable, unknown, or of another system), the directory is left to its
  owner alone. Private or unknown access gets no set-id bits. An ACL differing only in the owner
  entry or mask is the recorded ACL; it takes the recorded mode again.
  A stopped restore can leave the directory open only to its owner, or make a
  read-only directory writable by its owner. Run the restore again to settle it.
  With `--overwrite`, give the record and clear extra ordinary names for a
  complete set. With POSIX ACLs, set the mode last. A record that never
  looked keeps the directory's existing POSIX ACLs. For a directory of another owner left in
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
  or a never-read record, only the mode is checked. Where the recorded ACL is
  lost, unreadable, unknown or of another system, or the recorded attributes of
  the directory cannot be read at all, a directory that is open to anyone but
  its owner gives more than on record.
  An ACL refusal names the ACL. `--wider-modes` still applies above the selection.
  An existing NFSv4 or macOS list is kept when its bytes, owner and group
  match. On macOS, restore still checks the mode. It can narrow a selected
  directory owned by the restorer and refuses a wider one it cannot change.
  A different list blocks restore into that directory without `--overwrite`.
  A macOS list made up of denials can be kept and reported as a difference.
  If the recorded list is missing, the directory must be private before
  restore writes into it. Selected directories of the restorer's own that
  keep their lists get missing ordinary attributes and their recorded
  modification time after their children. Restore leaves the mode of a kept
  NFSv4 list alone.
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

A directory restore syncs restored file data before putting files in place.
After putting entries in place and removing staging names, it syncs output
directories, children before parents. It syncs the direct parent of
`--into`, including on a repeat restore, and any higher parent where it
created a directory. A parent it cannot open for reading because of permissions
is skipped. A directory moved or replaced during the restore is reported
with failed paths. Other directory sync errors fail the restore after it has
attempted the remaining syncs. Filesystems that report directory sync as
unsupported (`EINVAL`, `ENOTSUP` or `EOPNOTSUPP`) are accepted.

After applying final directory metadata, the restore syncs the changed
directories again using the descriptors it already opened. It flushes these
in batches, so restrictive final modes and ACLs still allow the sync.
Three runs of a 20,000-file local restore took 23.58–24.81 seconds with the
durability changes and 22.56–26.52 seconds before them
([measurements](measurements/scale-0.5.5.md#many-small-files)).
A restore, including `--stdout`, warns if the selected version marks any
selected file as torn.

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
  New entries and private staging directories discard inherited ACLs. A
  directory gets its recorded default POSIX ACL when it is finished. A
  recorded access ACL is given only with the recorded owner and group, and
  is checked together with the final mode.
  Files with an NFSv4 or macOS ACL start private and get the list after their
  owner and times. The NFSv4 list sets the mode. macOS gets the recorded mode
  after the list. On NFS the server decides which lists it keeps. If a list
  cannot be read back byte for byte, the entry stays private and the restore
  reports it, even with `--wider-modes`. An unconfirmed
  ACL, including one carried from an unread source, can also require
  private permissions.
  On macOS, a file with a list that denies deletion is named while private.
  Its list and mode follow as soon as the temporary name is gone. If the
  name cannot be removed, the file stays private and restore reports it.
  Hard-link names are restored as separate files. On a macOS volume
  without ACL support, a repeat restore accepts the private file and
  reports the omitted list once in its summary. On a volume with ACL
  support, an interruption or refused list can leave a private file that
  a repeat restore reports as different.
  Before making a staging directory or checking who owns a new directory,
  restore checks the parent, including `--into`, for a macOS denial of
  adding entries or deleting children that binds the user who restores.
  Remove that denial to let restore proceed. A kept list that denies
  changing attributes can keep a directory's saved time from coming back,
  which is reported as a failure. Restore withholds such a list from a directory where a temporary
  stage remains.
  If a plain attribute crowds out a POSIX ACL, the ACL takes priority and
  only the ordinary values that still fit are given. An entry whose record
  never looked at attributes still uses the recorded mode. An existing
  file with different attributes is left alone unless `--overwrite` is
  given. On macOS, a target that denies its own deletion can refuse
  replacement. The old file stays in place and the failure is reported.
  Restore reports each kind of metadata problem once, with a count and up to
  four paths. As with an owner that could not be given, metadata loss alone
  does not make a completed restore fail. Review any missing ACL before
  sharing the output: the owner or root can widen access by hand by granting
  only the intended permissions or reapplying a trusted ACL. A missing
  default ACL also changes what future children may inherit. If the volume
  will not keep private permissions, the usual `--wider-modes` rule applies
  to plain and POSIX modes. Use the same mapping of numeric users and groups
  for backup and restore.
- **Protected attributes.** Restore as root on the kind of system that saved
  them. Restore sets and checks them after the recorded owner, group and mode
  are in place. File capabilities also require the recorded file data.
  `--wider-modes` does not relax these checks. Run restore as an ordinary
  user to skip setting protected attributes.
- **File flags.** Restore sets supported flags on the original kind of
  system and reads them back. It sets them after the last hard-link name and
  after directories are filled and staging is removed. A selected directory
  of your own gets its flags during settlement if its current flags allow it.
  Without `--overwrite`, an existing file keeps its flags and can still
  supply missing names of its set. A restore that was stopped can leave
  flags off files. The next restore reports missing flags, and `--overwrite`
  gives them. A flag that protects an entry from
  replacement makes an attempted replacement fail. No-unlink on a directory
  still allows a restore inside it. System flags need root, including Linux
  immutable and append-only. On macOS and FreeBSD, restore gives flags to
  the held symbolic link after it is in place. Differences and flags the
  volume refuses are notices and leave the exit status alone.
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
