# Recovering a backup

How to get a backup back when its catalog or its machine is lost.
See the [overview](../README.md) and the [command reference](commands.md).

To look up or retrieve a few files, use
[`view --from` or `restore --from`](restoring.md#reading-from-one-destination).
They make the same publication checks and use the catalog in private scratch.
Use `recover` into a separate configuration directory for longer work so you
can reuse the installed catalog.

When the catalog is lost with the host or the configuration directory, one
destination holding a complete version and the founder's **24 recovery words**
are enough to get that version back. You do not need the old machine, its
catalog, its writer file, or a catalog code. For S3 you still need access to
the bucket. An [added recipient](recipients.md#recovering-as-a-recipient)
uses their own 24 words and the backup reference supplied by the founder.
An explicit generation must still have its head at the destination. Prune
can remove older heads.

```bash
backup recover mybackup --from /mnt/disk-a
backup recover mybackup --from /mnt/disk-a --generation 4   # an older publication
backup recover mybackup --from s3://aws/my-bucket/backups   # needs the host in s3m's config
```

`recover` asks for the 24 words on the terminal without echo. Do not put
them on a command line or in a log. It checks the destination marker and
the signed head of the selected publication. The head names one manifest
by length and hash. Its two page maps identify the pieces of the names
and content images. Recovery checks the pieces, both assembled images and
their commitment before rebuilding the working catalog from the live rows
and the rows needed to read present packs. A missing or damaged catalog
object stops installation; installing the catalog does not prove the
contents of every pack.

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
one the store gives. Only `yes`, typed on the terminal that asked for the
24 recovery words, installs the catalog; anything else installs nothing and exits with
status 1. No flag says yes for you; only a catalog you named beforehand with
`--at-least` or `--exactly` (below) is installed without the question. What it trusts is written to
that terminal right before the question (and to standard output too, unless
standard output is a terminal, where it is not repeated even when that is
another terminal than the question's), also with `-q`; what was typed before
the question is
discarded, so the answer counts only once the report is shown. A report that
cannot be written to the terminal installs nothing.

`--at-least GENERATION` takes a generation that `run` or `verify` printed
while the backup was healthy. A catalog below it is refused before anything is
fetched beyond its head, with status 1 and nothing installed; one that reaches
it skips the catalog-installation question (what it trusts is printed,
unless `-q`). If the catalog has active added recipients, you are still
asked which ones to keep. A
`--generation` below `--at-least` is a usage error (status 2).

```bash
backup recover mybackup --from /mnt/disk-a --at-least 42
```

Keep the catalog code from a healthy `run` or `verify` with the 24 recovery
words and the destination address. Give the whole `backup-catalog-…` code
as `--exactly CODE` to recover that specific catalog. The phrase is still
required. There is no catalog-installation question. Recovery prints the
report unless you use `-q`. As with `--at-least`, confirm each added recipient separately.
`restore --from` and `view --from` take the same option. An added recipient
also gives `--reference`. `--exactly` conflicts with `--generation` and
`--at-least`.

Record the newest code after each successful publication. A monitor keeps
the last non-null `destinations[].catalog_code` from `run --json` for each
destination.
As runs publish newer catalogs, prune can remove the head an older code
names. If the head is gone, try another destination or use a newer code
you recorded while the backup was healthy.

Recovery also reads, without writing anything, the newest head of the other
destinations, its **witnesses**: the destinations on record in the recovered
catalog that were enrolled and are attached (not detached), each at its
recorded place (an S3 destination by its target, a disk at its path on record
when that path holds the backup's directory), with the marker on record
there, whose newest head authenticates. Recovery checks those heads again
before installing. A witness that holds a **newer** catalog, **another
catalog of the same generation** (two were published at that generation) or
a **conflicting or newer writer term** blocks recovery unless you gave
`--generation` or `--exactly`, even when `--at-least` is reached. For a
co-owner, a newer writer term or epoch at any destination blocks recovery
even with `--generation` or `--exactly`.
With `--generation`, a newer head at the destination you read from is shown
before the question, and whether it is of a later writer term: a person may
have been removed in between, who can still write catalogs of the earlier one.
Where nothing is asked, `-q` still warns of a later writer term, but not of a
catalog that is only newer.
With `--exactly`, the report still shows newer heads. First find out which
host writes this backup now, then take one of the catalogs: recover from that destination (`--from`), or
take this one with `--generation`, which takes that side knowingly. One that
cannot be reached, holds nothing of the backup, does not authenticate or gives
no answer within 30 seconds is shown as not checked (a fresh host usually
lacks the old disks). A disk that was away can hold an older generation
without falling below its own last recorded generation. If it falls below
that record, the witness check cannot tell whether the recorded head is
missing or replaced (`UNKNOWN`). Check the disk or bucket and its head
history. A destination below its own record, or with another head at that
generation (replaced), does not
refuse the recovery, and is told on standard error, also with `-q`, before
any refusal; the next run refuses it. One found so only in the look after
the answer is told there too, whether the catalog is then installed or not
(also when installing it then fails);
one told before the answer, and found as it was, is not told twice. A
recorded path that now holds another destination of this backup is shown as
not checked (its marker is another one's): its heads are not compared. A store
that controls every destination you can reach can still serve one consistent
older catalog. Use a recorded code with `--exactly` to select the catalog
you expect, or use `--at-least` to require a minimum generation.

The 30 seconds bound the wait for a witness, not the process: a read stuck
on a hung mount keeps its thread, and the command may not end after it has
reported. By then it has installed the catalog or refused, and printed which
(its report, or the error); only its exit, and its status, wait for the read
to return.

Once the answer is `yes` (or nothing is asked), recovery checks the
witnesses again, even with `--generation` or `--exactly`. It then checks the
destination bindings. It reopens the selected destination at the path or S3 target recorded in
the recovered catalog. On disk, the backup's directory must be the same
directory it read. The destination marker must still match.
Recovery checks the selected head through that fresh opening
right before installation. Recovery installs nothing and explains why in
these cases.

- the destination recovered from cannot be opened afresh or its marker cannot
  be read, or it is another directory or holds another marker (the error
  tells which; check that it is the destination the recovery read and that
  its marker can be read);
- another destination on record now leads to the disk read, or no longer
  does, or another S3 destination's marker answers otherwise than it did;
- the highest writer term or epoch seen has changed, or the term or epoch
  seen at the selected destination has changed;
- without `--generation` or `--exactly`, a witness now holds a newer catalog,
  another one of the same generation or a conflicting or newer writer term;
- the selected head is gone or is another one, or (without `--generation` or `--exactly`) a
  newer head is there;
- the selected head is there but cannot be read or confirmed (the error of
  the read says why), with `--generation` or `--exactly` too;
- the final listing of the heads cannot be read, or the highest writer term
  proved there has no usable head, with `--generation` or `--exactly` too;
- without `--generation` or `--exactly`, that listing shows no head or a
  newest one below the selected head, or the catalog went on to a newer head
  more than three times during the recovery.

A head that is damaged or does not authenticate is skipped, and the next older
one is taken. Recovery warns when it skipped a newer one at the destination
you recover from. Try another destination before you go on. Compare the
generation in the report with the one you noted, or use `--at-least` or
`--exactly`. After a founder recovery the newer head can have a lower
generation number, and `--at-least` does not notice that.

A witness that fell below its own record or was replaced meanwhile is told, and does not
refuse; one that cannot be checked any more is not checked, as before the
question, unless it alone had shown the highest writer term or epoch. These
looks are observations at different times: there is no single view of the stores and the local install at once, and a head
published after its look is found by the next run, which refuses what this
catalog does not know.

Recovery installs the catalog under a free name in the configuration directory.
For a founder or co-owner it also installs a private writer file.
If the same backup is already there under another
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

A backup recovered from an older publication restores what that publication
has. What the next run does where a newer head still is depends on the words.
Recovery explains this in the installation report and repeats it after
installation. With `-q`, you see it only if asked to confirm
installation; that a later writer term is there is told all the same.

- With the **founding words**, the next run publishes a new writer term from
  this generation, and later recoveries take that one. Nothing is deleted. The
  versions that only the newer generations have are then reached only with
  `--generation N`, where N is the newer generation the recovery names. As long
  as that newer head is there, prune deletes nothing at that destination and
  applies no retention rule at any destination.
- A **co-owner** stays in the same writer term, so the next run is refused at
  every destination that holds a newer head: this catalog is behind it (see
  [the heads a run checks](backing-up.md#the-heads-a-run-checks)). To go on
  from the older generation, the founder recovers it. If a head shows a newer
  writer term or epoch, for example after a founder recovery or a removal,
  recovery as a co-owner is refused before it asks for confirmation. Recover
  the newest publication instead, if the founder kept you. Otherwise ask the
  founder to recover.

A `view` or `restore` with `--generation` that cannot read the newest head
there warns that a newer catalog may exist.

Before running, editing, repairing or pruning from the recovered backup, stop the
original writer, including scheduled jobs: a backup has one writer. Recovery
with the founding words starts a fresh writer term. A co-owner stays in
the selected term. Review the role, name, date added (in Unix seconds) and
fingerprint of each added person before retaining them; do not keep an unfamiliar key.
A reader can restore, but cannot continue the backup as a writer. The
destination recovered from is not counted as
holding a recoverable copy until this catalog publishes there again.
A `run`, a `verify --repair` or an edit such as adding a recipient can do this.
An edit can advance the catalog generation without recording a new version.
Run `backup verify mybackup` (with `--deep` to read
every pack) before relying on the other destinations, and **before the first
`prune`**: a catalog that is older than one a store hides knows nothing of the
newer versions, and a prune with it could retire packs that only they still
need. Right after the recovery, `Catalog heads` shows the destination
recovered from `as on record` when it still shows the head that was
recovered and its marker and head could be read (the digest of that head is
the floor the recovery adopted), yet the check fails: the catalog has no
credit there until it is published there again. After a recovery of an older
generation chosen with `--generation` or `--exactly`, the newer head still there is not
this catalog's: the check refuses it until the founder's next run has published
there, and a co-owner's run refuses it too. Another destination can show `of this catalog,
newer than the head on record` (the catalog it was recovered from published
there after the generation the recovered one knows of), or `as on record`.
The check passes only once the recovered backup has admitted and published
to every destination that owes it.

Recovery checkpoints and syncs the staged catalog before installing it.
After the rename, it syncs the configuration directory. The writer file is
also synced before its rename and the directory is synced again. If the
command creates the configuration directory, it syncs the parents of the
new directories as well.

## Recovering on a new machine

Keep the 24 words offline, along with the destination address. A catalog
code noted while the backup was healthy is useful to check freshness, not
required to recover. An added co-owner also needs the backup reference.
Keep a record of the source paths **and where
their volumes were mounted**, including mounts within a source. For S3,
keep the host settings and access to credentials separately. Start with an
empty configuration directory (`CONFIG` below), separate from the source
and destination.

Install the release archive for the new machine's architecture. On Linux,
put the archive and `SHA256SUMS` in an otherwise empty working directory.
Authenticate the exact asset independently before bringing it offline (see
[Verify a download](../RELEASING.md#verify-a-download)). Replace the quoted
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
[S3 destinations](s3.md). Recovery and restore need read and list
access. Runs need the routine read/write grants; prune also needs deletion.
One read/write key with all the needed grants suffices. A separate
delete-capable key kept only on the pruning machine is optional hardening
where the provider can scope it; see [Deletion access](pruning.md#deletion-access).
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
make sure none is still running. The founder can use the first command
or supply the matching reference with the second. An added recipient needs
the second command with `--reference`.

<!-- drill:recover -->
```bash
/usr/local/bin/backup -c "{CONFIG}" recover "{NAME}" --from "{ADDRESS}"
```

<!-- drill:recover-recipient -->
```bash
/usr/local/bin/backup -c "{CONFIG}" recover "{NAME}" --from "{ADDRESS}" --reference "{REFERENCE}"
```

Enter your 24 words when the terminal asks. If it asks `Keep this
recipient?`, check the role and fingerprint against your independent record
before typing `yes`. Only the founder can leave out a co-owner. A co-owner
can leave out a reader. A reader must keep everyone and can restore files
but cannot resume writing. If you answer `no` for someone you cannot leave
out, nothing is installed. If you are not the founder and a co-owner's key is
unfamiliar, stop and ask the founder to recover. Compare the name, destination, generation,
latest version, completed count and the other destinations with what you
expect before typing `yes`. Stop on a mismatch. If you recorded a catalog
code while the backup was healthy, use `--exactly` as described above.

<!-- drill:verify -->
```bash
/usr/local/bin/backup -c "{CONFIG}" verify "{NAME}"
```

<!-- drill:verify-deep -->
```bash
/usr/local/bin/backup -c "{CONFIG}" verify "{NAME}" --deep
```

After recovering the newest head of a single-destination backup, both checks
should list the packs checked and the recovered head `as on record`. They exit 1 before
the first publication: the expected reason is that this catalog has
published nothing at the destination since recovery. There is no confirmed
catalog code yet; keep the last code you recorded. This also applies when
you recovered a head retained by a completed prune. There should be no
other deficiency. Stop on damage, missing packs, a rolled-back or replaced
head, a newer head this catalog does not know, or any other unexpected
result. If you chose an older generation, the newer head is refused here
until the founder's next run has published.

After founder recovery, a script running prune may exit 1 until you run
`backup prune NAME` once at a terminal with the 24 recovery words. Do this
only after checking the recovery and when ready to resume pruning. Two new
runs cannot tell prune what an older catalog at another destination needs.
A locked catalog may need the words again while it stays.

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
with `backup run NAME --dry-run` and read its warnings. The preview leaves
the last run's skipped-files log in place.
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

With the recovered writer file, the run should not ask for a phrase. Check
that it scanned the placed files (not zero for a tree with files), skipped
nothing, reported no files changed while read, and published a catalog
from which the new version can be recovered. A successful exit alone does
not prove the source was scanned. The check must now pass before this
backup is handed off again or pruned:

<!-- drill:verify-published -->
```bash
/usr/local/bin/backup -c "{CONFIG}" verify "{NAME}"
```

## Interrupted catalog writes

Recovery into a configuration directory stops if a catalog there is empty
beside a non-empty write-ahead log, or if a WAL-mode catalog's header fails
the format check and its write-ahead log is non-empty. Leave the catalog
and its sidecars together and use `--config` to recover into a separate,
empty directory. Do not use both catalogs to write to the destinations.

**If SQLite says the catalog needs rollback processing**, leave the
catalog and its sidecars (including `NAME.db-journal`) together. The owner
can try `backup run NAME` in a writable configuration. An interrupted
transaction in DELETE mode can leave a hot rollback journal. A writer
retries the read-only probe while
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
A hot DELETE journal can hide the committed format. The writer can
determine it on a private copy under both locks. An unsupported format
found in that trial leaves the live catalog and journal intact.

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
not a reservation. Only a complete, successful trial yields a format eligible
for live recovery: the copy must reproduce the same read-only rollback error,
roll back on a writable page-one read, close, and classify as a marked
catalog of the current format on a fresh read-only connection. A trusted
link above the configuration directory is allowed. Cleanup tries each
owned file independently and reports any remaining entries it can identify. A failed trial is not reused.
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
the trial permits the command’s ordinary work while both locks stay held. If this live attempt fails, **the catalog may already
have been rolled back**. Keep it and its sidecars together. The command does not
retry playback or reinstall a copy. Readers only give advice; they never try
rollback, including `run --dry-run` and an `edit` that changes nothing.

This identifies the pager’s recovered state of an undisturbed, correctly paired
marked current catalog. Keep the files together for offline recovery if
their origin is uncertain.

## Rehearse recovery at a shared S3 bucket

The recovery drill is not a backup command. Start an AWS or R2 drill only
after the bucket owner approves the exact scope and traffic limits. Give
`scripts/drill-recovery.sh` `--destination aws` or `--destination r2` and
`--remote-profile FILE`, in addition to the trusted archive inputs. Keep
the approval outside the checkout, as a private `0600` JSON file. The
[drill design](design/design-62.md#remote-drill-correction-december-23-2026)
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
