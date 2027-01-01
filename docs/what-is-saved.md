# What is saved

Which attributes are kept, and what the tool does today.
See the [overview](../README.md) and the [command reference](commands.md).

## Current status

Scans record extended attributes of regular files and directories: `user.*`
except `user.overlay.*` on Linux, ordinary attributes (including resource
forks) on macOS, and the user namespace on FreeBSD. ACLs are also recorded:
POSIX access and default ACLs on Linux and FreeBSD, NFSv4 ACLs on both, and
the ACLs of macOS. Values up to 64 KiB are stored inline in the private
local catalog and sealed in catalog publications. Larger ordinary values
are stored in encrypted packs, with a reference in the catalog. Each
attribute set has an 8 MiB framing limit that includes inline values and
the names and headers of all items. Native capture reads ordinary values up
to 8 MiB each and ACLs up to 64 KiB. On macOS, resource forks larger
than 64 KiB are streamed, subject to native filesystem limits.
Exports contain neither names nor values. Restore gives ordinary attributes
and ACLs on the kind of system that saved them. It gives POSIX access and
default ACLs and tries to give NFSv4 and macOS ACLs. On NFS, the server
decides which ACLs it keeps.

Scans report missing attributes by kind, with a count and up to four affected
paths, never values. This includes oversize and unreadable attributes and
ACLs that cannot be stored, such as rich and CIFS ACLs or an
NFSv4 ACL that names users by text instead of number.
Each recorded version also reports how many of its entries have missing
attributes or ACLs, including entries reused from earlier runs.
On Linux an NFSv4 ACL that gives the owner, the group and everybody else what
the mode gives them is not saved: the mode says it all. Further rights of the
owner alone are not kept, because an owner can change the ACL anyway.
Restore checks the mode, owner and group and reads NFSv4 and macOS ACLs
back byte for byte. A refused or changed list leaves the entry private and
is reported.
Scans save readable Linux `security.*` and `trusted.*` attributes and
FreeBSD system attributes. A name the kernel hides from ordinary users
causes no warning. A visible name that cannot be read is recorded as a
shortfall on the entry.

- The destination's policy supplies SELinux, AppArmor and Smack labels and
  rebuilds the SELinux relabeling cache.
- Linux file capabilities can be saved with confirmed file data. The scan
  leaves them out if a user namespace or mount can hide their original UID
  binding, or the kernel cannot confirm the mount's ID mapping.
- IMA and EVM record integrity information tied to the file or local policy.
- `trusted.overlay.*` and `user.overlay.*` describe the source overlay.
- XFS `trusted.SGI_ACL_FILE` and `trusted.SGI_ACL_DEFAULT` are saved through
  their POSIX ACLs.
- FreeBSD UFS `posix1e.*` and `nfs4.acl` are saved through the ACLs they hold.

Scans also skip system-managed macOS names such as `com.apple.provenance`.
On Linux, macOS and FreeBSD, a symbolic link is saved without following it.
The backup keeps the target bytes, owner, mode and modification time of the
link itself. None of these systems saves extended attributes or access lists
(ACLs) on links or special files.

- Linux: link flags are neither saved nor restored.
- macOS: the scan saves link flags. Restore tries to set supported flags on
  new links on macOS.
- FreeBSD: the scan saves link flags. Restore tries to set supported flags on
  new links on FreeBSD.

Scans save native file flags on FreeBSD and macOS. On Linux they read the
flags of open files and directories and keep append-only, immutable, nodump,
noatime, synchronous and dirsync. The catalog also keeps unknown flag bits
and filesystem policies such as no copy-on-write and project inheritance.
Restore gives supported flags on the system that saved them and reports
recorded flags it cannot give.

On Linux an attribute-only change can invalidate the content cache, so the next
run reads the file again; held chunks need not be packed again. On ZFS,
network volumes and others not known to show a change of attributes in a file's
times, each run opens every file to look at them. On macOS a resource fork
within the size limit may update the file's access time when read.

A file that changes during its read can be saved with mixed contents and
marked as torn in that version. The scan retries eligible files, and
`view` and `restore` report the flag. For databases and virtual machine
images, back up a dump, the output of the application's backup command,
or a filesystem snapshot prepared for recovery.
See [what to back up](backing-up.md#consistency--what-to-back-up).

A file that holds a writer key is left out of every backup on purpose: a
`NAME.writer` file in the configuration directory, a hard link to one, and any
file that begins as a writer file does, such as a copy elsewhere. The run
counts it under `Skipped` and names it in the skipped-files log as
`Writer file left out`.

Implemented:

- create named backup definitions
- generate 24 recovery words; use the certified writer file for unattended runs
- store session-key wraps for active recipients (up to 16 including the founder);
  a reader can restore, and a co-owner can also publish (see [Recipients](recipients.md))
- track every named file and directory, including overlapping sources
- scan the filesystem, excluding this backup's own namespaces at its attached
  disk destinations
- compute **keyed** BLAKE3 content identifiers (opaque without the naming key)
- assign each new pack key to a session; repack existing encodings unchanged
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
  file again (see [Restoring](restoring.md#restoring))
- apply retention with `prune` and reclaim unused packs and old catalogs
- tell whether the latest version is sealed at every destination, and what
  is missing where, with `status` (text or JSON, and an exit status for cron)
- export a browse-only copy of a backup's history, sealed to a separate 24-word export phrase by
  default (`export`), and browse the SQLite copy written by `unseal`
