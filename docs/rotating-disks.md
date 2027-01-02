# Rotating disks

How to use disks that are not always attached.
See the [overview](../README.md) and the [command reference](commands.md).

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
away or the one attached failed), the version is still recorded and the run
exits with status 1 and says so. If there is no attached destination, the run
fails before recording a version. Other failures include a disk with another
marker (two disks swapped, another disk in its place), a head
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
kept versions ("Run verify --deep --repair."). So: attach both, `verify --repair`,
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
from an image, an old copy) is refused as rolled back. Removing it and adding
it again does not change that: its marker is known, and nothing is published
there below what was there. See [When a destination was rolled
back](backing-up.md#when-a-destination-was-rolled-back). If it was only an old
copy attached by mistake, `status` says not ok until a run finds the right disk
there again.

**A restore from one disk alone** needs that disk, the recovery phrase, and a
catalog: the one on this host, or one recovered from that disk (`backup
recover mybackup --from /mnt/backup-a`, which takes the newest catalog
published there). It restores the versions sealed at that disk; a version
recorded while the disk was away is there once a run or a `verify --repair`
gave the disk what it lacked of it (see above). Content first stored while a
disk is away is on one disk only until the other comes back and is given
it.
