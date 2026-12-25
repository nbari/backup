# Recorded mount points (#75)

A version records the mount points it was made with (`MountPoints`). When one
has nothing mounted on it at the next run, what was there is carried, never
recorded as deleted. That rule stays. This note makes it visible, and stops
the one case where it hides a mistake: before a run records a version after
recovery, on a machine whose volumes are mounted elsewhere. No catalog format
change.

## Show

`backup show NAME` prints one backup, and for each source configured now
(directories and configured files) what the next run will hold it to, from
the mount points of the latest completed version:

- all recorded mount points at or above it (for a file, at or above the
  directory it is in), nearest first;
- the recorded mount points below a source directory;
- for each, `mounted`, `not mounted` or `cannot tell` now, by the path test
  the scan uses for recorded mounts at or above a source (`walk::volume_gone`).
  That test follows a link on the way to the mount; the directory walk does
  not. So where the way to a mount below a source was replaced by a link,
  this can say `mounted` while the run carries what was there and warns.

`mounted` says only that a volume, or the directory on record, is there. It
does not say that it is the same volume, and the text must not claim it.

The catalog does not keep which sources a version was made with, so the text
does not say that a source was backed up on that mount point, nor that it was
added since: the run goes by the path alone, and so does this listing. Where
nothing is recorded there, and in a backup without a completed
version, it says that no mount point is on record.

`show` without a name keeps its output and looks at no mount: such a look can
hang on a dead network mount, and one backup's mount must not stop the
listing of the others. A missing name is an error, like in the other
commands.

## Run

A run that carries entries because a recorded mount is missing warns once for
each such mount point, including missing nested mounts, on stderr, with the
mount point and the advice: mount the volume, or `--accept-unmounted PATH`
only once it is gone for good. `-q` suppresses it like the other warnings;
`status` still tells. A dry run warns too. The exit status of an ordinary run does not change: an unplugged disk is
no failure of the run.

## Status

`status` gives one more reason when the latest version carried entries for a
missing mount, so the backup is not ok and it exits 1. It goes by the record
of that version alone (`UnreadRoots`), looks at no mount and opens nothing
else. The reason names the first few paths and how many more there are. The
stored reasons are recognized by the text the walk writes; the function that
recognizes them sits beside the ones that make it, one test holds them
together, and the words 0.5.1 wrote stay recognized. The JSON fields do not
change (`reasons` gets one more string), so its schema number stays.
`--allow-behind` does not waive it.

## First run after a recovery

The check is in force while a recovered publication is on record and no
completed version is newer than `latest_version` of the newest recovered
publication. Recovery records the version named by the adopted head. No
command deletes or updates that recovered row. Repair, prune and destination
replacement can change publication credit without completing a version and
do not lift the check.

A guarded run refuses a configured source with a missing recorded mount at
or above it (for a file, at or above the directory it is in). The refusal
names the sources and mounts, says that no version was recorded, and gives
the choices:

- mount the volume at the recorded point;
- `--accept-unmounted PATH`, when the old mount is gone for good and the data
  is in place;
- `--carry-unmounted`, a new flag of `run`, to seal the version with the old
  content on purpose.

The command line checks under the writer lock after any migration or
rollback and before opening the key cache. The engine also checks, so library
callers are stopped before admission or resetting the skipped-files log.
It checks again after the scan and before recording a version, for a volume
that went away in between. At that point it also refuses a source directory
with a missing recorded mount below it if its walk queued no file to scan.
If the walk queued a file (even an unchanged one), it only warns about
missing mounts below the source. A post-scan refusal records no version;
packs already sent can remain. A dry run does not admit destinations and
reports these same refusals as warnings. Both override flags can be given
together; `--carry-unmounted` in an ordinary run changes nothing.

After a version is recorded, the ordinary rule applies even if that version
could not be published. In every run that passes the pre-scan check,
destinations are admitted, writes reconciled and pending publications resumed
before the scan. A later scan refusal or error does not undo a resumed
publication of an already recorded version.

## Tests

A recovered backup whose recorded mount is missing while the storage is
mounted elsewhere: above, at, and below the recorded point. Each case asserts
the message, the exit status and the sealed content. Mounts need privileges,
so the recorded rows are written into the catalog, as the existing tests of
the scan do. Also: a configured file on a missing mount, several sources of
which one is missing, a partly carried source, both flags, a dry run, a
second run after completion, a volume that goes away during the scan,
and paths that are not UTF-8. Check missing nested mounts, mounts present
or not checkable, and a link on the way. Exercise the library refusal and
override and the missing-backup error. Try a guarded run after repair, prune,
and replacement of the recovered destination. After a run records a version
but fails to publish, check that a run which fails its scan still resumes
the publication, and that a subsequent run with the mount missing warns
without refusing.
