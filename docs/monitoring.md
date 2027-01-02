# Where a backup stands

How to ask whether a backup is up to date, by hand or from a monitoring system.
See the [overview](../README.md) and the [command reference](commands.md).

`status` reports what the catalog records about the latest version and each
destination. It also checks free space on attached disks.

```bash
backup status mybackup
backup status mybackup --max-age 36h
backup status mybackup --max-age 36h --json
backup status mybackup --max-age 36h --allow-behind 8d
backup status mybackup --max-read-age 4w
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
rotated away (see [Rotating disks](rotating-disks.md)). It applies to any
destination enrolled and not detached, an S3 one included: the rule reads
catalog records. A destination that seals nothing, or only something older,
is still a reason, told with that version and its age; so is a disk that
died, once the duration is past. The flag waives only that the latest
version is not sealed there; every other reason of that destination (a
fresh publication required, a store refused by its
record) stays. The JSON object is the same; only `ok` and the reasons
differ.

`--max-read-age 4w` checks each destination separately, even with
`--allow-behind`. Every counted pack copy must have a full read on record
within the last four weeks. Packs that only wait for their delete are left
out: no kept version needs them and no check reads them. For a copy never read in full, the
four weeks start when it was stored. If that date is missing, as it can be
after recovery, the check fails. A destination with no packs passes this
check. Run `backup verify mybackup --deep` to read the packs. The next
writer imports the dates; `status` itself does not read the packs or import
dates. An overdue or unknown age gives exit status 1.

`status` is stricter than `view` in these cases:

- **The latest scan could not read some paths.** `status` gives a count and
  examples from the latest completed version. It reports missing source
  mounts with their existing mount-specific reason and does not check whether
  the volumes are mounted now. Unreadable paths make the backup not ok even
  when the version is sealed and `--allow-behind` is set. A later completed
  version whose scan reads those paths clears the reason. Fix the permissions
  or add an exclusion pattern to `.backupignore` in a readable parent
  directory. To exclude a separately configured file added with `-f`, use
  `backup edit NAME --rm-file PATH`. Excluding a path records its previously
  saved files as deleted in the next version. Older versions still include
  them. Entries that vanish between listing and lookup count as unread and
  leave the health verdict unchanged.
- **The latest version contains torn files.** The scan could not confirm
  that the saved bytes were coherent, so they can mix different states.
  `status` gives a count and examples, including files carried forward under
  unreadable paths. The reason applies even with `--allow-behind`. It clears
  when a later version saves a coherent reading, such as a matching log
  prefix or a whole reading from before a rename, or leaves those files out.
  See [what to back up](backing-up.md#consistency--what-to-back-up) for live
  databases, virtual machine images and logs.
- **A fresh publication is owed.** The catalog may have on record that the
  catalog published at a destination must be replaced by a fresh one: a piece
  of it was found missing or damaged there, a run found an older copy in its
  place, or the local evidence of it was lost. A previously credited seal alone is then insufficient for health. `status` says not ok until the next run or
  `verify --repair` publishes a fresh catalog, because what the catalog has on
  record against that copy is enough to doubt it. Either publishes there only
  once it admits the destination: `backup verify NAME` tells whether it is the
  one on record. Where it was rolled back, no command publishes there: see
  [the two ways on](backing-up.md#when-a-destination-was-rolled-back). Every
  call says so again until a fresh publication there is acknowledged.
- **The latest version includes accepted losses.** See `given_up_paths` below.
  `--allow-behind` does not waive this reason.
- **The clock is behind.** A latest version dated more than five minutes ahead
  of the clock is not ok, with or without `--max-age`, because no age limit
  could fire before the clock reaches that date: check the clock. Its age is
  then 0, never negative.

### List all accepted losses

Run `backup status mybackup --losses` to see every affected path, including
paths that appear only in older kept versions. The list comes first, in
version order and then by the bytes of the full path. Each name of a hard
link has its own line. A path counts once per version even if several chunks
of its contents or attribute values were given up. A directory can appear
because of an attribute. If the version came after the loss was accepted,
the line says “affected after the acceptance”.

With `--losses --json`, the usual report also has a `losses` array of
entries such as `{"version":2,"path":"/src/notes"}` and a `loss_count`
equal to its length. The marked entries also have `"after_acceptance":true`.
Both forms escape paths the same way. With no losses
the array is empty and the count is zero. The latest version's
`given_up_paths` stays a sample. A loss confined to older versions does
not change the verdict or exit status.

The list is printed while it is read. An error in the middle leaves an
incomplete list, with `--json` an object that does not parse; standard error
says why, and the exit status is not 0. Send a long list to a file: a pager
left open keeps the catalog open.

### Example

Example text output (scan and capacity details omitted):

```text
Backup "mybackup": not ok
Catalog format:       60
Versions:             2 completed, 0 pruned
Latest version:       2, completed 2026-12-19 19:02:30 UTC (0s ago)
Oldest restorable:    1

Destination 1: /mnt/a (disk)
  Enrolled:           yes
  Latest held:        2
  Latest sealed:      2, completed 2026-12-19 19:02:30 UTC
  Version 2:          held, sealed
  Packs:              2 (128 B)
  Catalog:            credited generation 2

Destination 2: /mnt/b (disk)
  Enrolled:           yes
  Latest held:        1
  Latest sealed:      1, completed 2026-12-19 19:02:30 UTC
  Version 2:          not held: 1 chunk(s) (292.97 KiB) owed, 1 chunk(s) (2.15 KiB) held
  Packs:              1 (64 B)
  Catalog:            credited generation 1, publication owed

Not sealed at destination 2 (disk /mnt/b): 1 chunk(s) (292.97 KiB) of version 2 not stored there
```

Each destination is named by its number and label (an S3 destination by its
canonical target; a stored target is never printed). Its block says whether it
was enrolled, the newest version it holds and the newest sealed there, what it
has of the latest version, its pack copies, and what the catalog has on
record of trouble there: pack writes that were not confirmed, conflicts (another
object at the name of a pack), the published catalog (credited generation, a
pending publication, a publication owed, a fresh publication required, or no
publication there since the catalog was recovered: the next run or `verify
--repair` publishes there once it admits the destination, and `backup verify
NAME` tells whether it is the one on record) and what prune left to do (retiring copies, pending deletes and the
reason a delete was refused). Chunks and bytes owed are counted only at an
enrolled destination that does not hold the latest version; bytes of chunks
are their size before compression and encryption, bytes of packs what is
stored. When the backup is not ok, the reasons come last, one per line. Text
kept from elsewhere (a refusal, a label) is written with its control
characters escaped as `\xNN`.

`status` reads the catalog and checks capacity on attached disks. It contacts no
S3 destination, does not ask for your 24 recovery words, and leaves
the catalog and the writer file as they are and takes no writer lock, so it can
run while `run` is at work (it
reports what that run has committed). Like any reader it shares the
catalog's readers' lock, so live rollback waits while `status` holds it. (A reader of a catalog in a directory it cannot write may go on without
that lock when the lock file cannot be opened.)
`status` does not keep a log of runs: it reports what the catalog has on record. To
check the copies themselves, run `verify`. A first reader may leave the
empty readers' lock (`mybackup.read`, kept for the next reader), SQLite's
shared-memory file and an empty write-ahead log beside the catalog. In a
shared, writable directory without the lock, only the catalog owner
or root can be the first reader.

| Exit status | Meaning |
|---|---|
| `0` | The backup is ok. |
| `1` | The backup is not ok (after the report and its reasons), or the backup is missing or its catalog could not be read. |
| `2` | The command line is wrong (an unknown option, a `--max-age` it does not take). |
| `75` | Another command holds the reader lock exclusively during or after rollback. Try again. |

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
  "catalog_format": 60,
  "oldest_restorable_version": 1,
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
  "history": {
    "started_at": 1797706948, "scanned_at": 1797706949, "completed_at": 1797706950,
    "as_of": null, "label": null, "pinned": false, "system": "linux",
    "files_read": 1, "files_carried": 0, "files_unread": 0, "files_torn": 0, "meta_omitted": 1
  },
  "unread_reasons": [],
  "given_up_paths": { "count": 0, "paths": [], "truncated": false },
  "unreadable_paths": { "count": 0, "paths": [], "truncated": false },
  "torn_paths": { "count": 0, "paths": [], "truncated": false },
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
      "packs": { "count": 2, "bytes": 128 },
      "unconfirmed_writes": { "count": 0, "bytes": 0 },
      "conflicts": { "count": 0, "bytes": 0 },
      "oldest_full_read_unix": null,
      "packs_never_read": 2,
      "s3_retention": null,
      "capacity": {
        "used_bytes": null, "available_bytes": null, "total_bytes": null,
        "threshold_bytes": null, "growth_bytes": null, "estimated_runs_left": null,
        "pressure": "unknown", "shortage": null
      },
      "catalog": {
        "credited_generation": 2,
        "floor_generation": 2,
        "pending_generation": null,
        "publication_owed": false,
        "fresh_publication_required": false,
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
      "packs": { "count": 1, "bytes": 64 },
      "unconfirmed_writes": { "count": 0, "bytes": 0 },
      "conflicts": { "count": 0, "bytes": 0 },
      "oldest_full_read_unix": null,
      "packs_never_read": 1,
      "s3_retention": null,
      "capacity": {
        "used_bytes": null, "available_bytes": null, "total_bytes": null,
        "threshold_bytes": null, "growth_bytes": null, "estimated_runs_left": null,
        "pressure": "unknown", "shortage": null
      },
      "catalog": {
        "credited_generation": 1,
        "floor_generation": 1,
        "pending_generation": null,
        "publication_owed": true,
        "fresh_publication_required": false,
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
meaning while `schema` is 3. Unknown or inapplicable values are generally
`null`. `size_limit_warnings` and `given_up_heads` are omitted when empty.

| Field | Meaning |
|---|---|
| `schema` | The version of this object: `3`. This is not the verify report schema or the catalog format. |
| `name`, `ok`, `reasons` | The backup, the verdict, and why it is not ok (empty when it is). |
| `catalog_format` | The catalog format. |
| `versions.completed`, `versions.pruned` | How many versions are completed, and how many prune removed. |
| `oldest_restorable_version` | Lowest completed version number sealed at an attached destination on record, or `null`. |
| `latest` | The latest completed version: `version`, `completed_at` (RFC 3339, UTC), `completed_at_unix`, `age_seconds` (0 when it is dated ahead of the clock, never negative); `null` when there is none. |
| `history` | Latest completed version's `started_at`, `scanned_at`, `completed_at` and optional `as_of` (Unix seconds), `label`, `pinned`, `system` and scan counters (`files_read`, `files_carried`, `files_unread`, `files_torn`, `meta_omitted`). Null without a completed version. |
| `unread_reasons` | Sample of diagnostic records for the latest scan, each with `path`, `subtree`, numeric `reason_code` and optional `detail`. Null without a completed version. |
| `size_limit_warnings` | Advisory destination size warnings; omitted when empty. |
| `given_up_heads` | [Catalogs given up for pruning](pruning.md#give-up-one-catalog); omitted when empty. Does not change `ok`. |
| `given_up_paths` | Distinct paths in the latest completed version using a chunk with an accepted loss (including indirect attribute values). Same path sample shape as `unreadable_paths`; null without a completed version. A nonempty count makes the backup not ok. |
| `unreadable_paths` | The latest version's distinct unread paths, including paths that vanished during the scan and roots of missing mounts. Folders in which a path was too long to record are told in `reasons` instead. Like `run --json`, this has `count`, up to 100 `paths` in path order, and `truncated`. Each example has an escaped `path` and, if escaping changed it, lowercase hex `bytes`. The field is `null` before the first completed version. |
| `torn_paths` | The latest version's torn files, including files carried from torn reads, with the same count and path sample format as `unreadable_paths`. The field is `null` before the first completed version. |
| `destinations[].id`, `label`, `kind` | The destination's number, label, and kind (`filesystem`, `s3`, `detached`). |
| `enrolled` | Its marker identity is on record (an S3 destination that never was holds no records). |
| `latest_held_version`, `latest_sealed_version` | The newest completed version it holds all the data of, and the newest sealed there. |
| `holds_latest`, `sealed_latest` | Whether it holds the latest version, and whether that is sealed there. |
| `owed_chunks`, `owed_bytes` | Chunks of the latest version with no counted copy there, and their size: `0` where it holds the version; `null` with no version, and at a destination that is detached or was never enrolled, where they are not counted. |
| `held_chunks`, `held_bytes` | Chunks of the latest version it has: counted only at an enrolled destination that does not hold the version, `null` otherwise. |
| `packs` | Counted pack copies there (`count`, stored `bytes`). |
| `unconfirmed_writes`, `conflicts` | Pack writes on record and not confirmed, and those that found another object at the pack's name. |
| `oldest_full_read_unix`, `packs_never_read` | Oldest recorded full read among counted pack copies (Unix seconds or null), and number without a full read on record. |
| `read_age` | Only with `--max-read-age`: `seconds` is the greatest age since a full read, counting never-read copies from storage. `limit_seconds` is the limit and `ok` says whether this destination passes. With no packs, `seconds` is null and the check passes. If a never-read copy has no storage date (for example after recovery), `seconds` is null and the check fails. |
| `size_limit` | Only with a limit saved by `edit --size-limit`: `bytes` is the limit and `used_bytes` what is on record there. It only warns. |
| `s3_retention` | The retention recorded for an S3 destination, `{ "mode": "COMPLIANCE" or "GOVERNANCE", "days": N }`, read from the catalog and not from the bucket; `null` at a disk and at an S3 destination that inherits the bucket default (unset is not unlocked). The text output tells it as `Retention:`. |
| `destinations[].capacity` | Capacity and recent growth, or `null` for a detached destination. See below. |
| `catalog.credited_generation`, `floor_generation`, `pending_generation` | The published catalog it has the credit of, the newest head known there, and a publication sent and not acknowledged. |
| `catalog.publication_owed`, `fresh_publication_required` | The destination needs a publication; a fresh publication must not inherit the previous baseline. A pending attempt is not credit. |
| `catalog.recovered_generation` | The generation of the published catalog this catalog was recovered from, while it has not published there since (the next run or `verify --repair` publishes there once it admits the destination; `backup verify NAME` tells whether it is the one on record); `null` otherwise. |
| `prune.barrier_pending`, `retiring`, `pending_deletes`, `refused_deletes`, `refusals` | Prune waits for a publication there; copies it retires; deletes it recorded and has not settled, how many carry the reason their last attempt failed, and the first three of those reasons. |
| `prune.timed_deletes`, `held_deletes`, `earliest_retry_unix`, `overdue_deletes`, `other_pending_deletes` | Recorded retention waits, legal holds, earliest retry in UTC Unix seconds, timed waits ready for recheck, and pending deletes with neither wait (including ordinary confirmations). |

### Accepted loss is not complete coverage

If the latest completed version contains files with accepted content or
attribute loss, `status` reports **complete except N files given up** and
exits 1. `verify --json` samples affected paths by kept version in `given_up`.
Use [`status --losses`](#list-all-accepted-losses) for the full list.
Hard-link names and indirect attributes count when identifying paths. An
unreadable or missing object is not itself an acceptance; recovery from a
head before a loss was accepted must not silently adopt a later decision.

## Destination capacity

Every version is kept until someone chooses to prune. For disk destinations,
`run` and `status` warn when free space falls below either ten times the
estimated growth or the smaller of 10% of the filesystem and 50 GiB. Growth
from destinations with the same device number is added before comparing it
with their shared free space.

On Linux, macOS and FreeBSD, the commands use `statvfs` on the backup's
directory. They check all disks concurrently with a single two-second
deadline. `status` closes the catalog and releases its reader lock before
the checks. Free space is unknown for disks that are absent or whose checks
fail or time out. The figures cover the filesystem, including other files,
and exclude reserved space from what's available. A separate user, group
or project quota figure is unavailable.

A disk or quota shortage forces low pressure and suppresses the runs-left
estimate. The run reports the failed object's size and, when the free-space
measurement explains the shortage, the additional bytes it needed. The
`.NAME.shortage` file in the configuration directory is a local receipt of
those write failures, keyed by destination marker. You may delete it to
clear the saved warnings. It is not part of the backup. Later status checks
continue reporting the shortage while the disk lacks room for that object
or the free space is unknown. For quota errors, a subsequent successful
run at the destination clears the warning. Earlier stored versions remain
in place.

For S3, `status` gives the destination numbers. Supply a limit with each
invocation that should check it. Use bytes or suffixes `K`, `M`, `G` and
`T` for powers of 1024.

```sh
backup run mybackup --s3-limit 2 100G
backup status mybackup --s3-limit 2 100G --json
```

The first warning is at 80% and the second at or above 100%. The usage
figure counts the marker and recorded packs, including retiring copies.
For acknowledged and recovered catalogs it counts manifests and
catalog pieces once per object, plus each fixed-size head. Recipient slots are in the manifest.
Unconfirmed and untracked objects, other backups, older object versions and
unfinished uploads are outside that count. Without a limit, `status` still
shows recorded S3 usage and estimated growth. An unmatched S3 destination
number produces a warning during `run` and an error during `status`.

Growth uses the largest total of recorded pack-copy bytes at a destination
among its ten most recent nonempty publication generations associated with
completed runs. It excludes the first completed run's generation and each
destination's first recorded generation with pack writes, including a first
fill by `verify --repair`. Runs waiting on the same publication generation
share a total. Pin and label edits leave the run's generation for this
estimate in place, including after a version is pruned. The catalog records
when it confirmed copies, so resumed
writes and later backfill can count with the run of that generation. Removed
copies, catalog objects, filesystem overhead and temporary files are outside
the growth estimate.
Without qualifying growth, only the disk percentage threshold applies. The
runs-left estimate divides available bytes by estimated growth, rounds down,
and appears only below 100 runs.

A limit saved with [`backup edit --size-limit`](commands.md) needs no option
on each call and works for disks and S3. `run` and `status` warn when what is
on record there reaches 80% of it. It is separate from `--s3-limit`: it does
not change `capacity`, so `capacity.pressure` can be `ok` or `unbounded` while
a saved limit is exceeded. Neither limit stops a run or keeps anything from
being stored: they only warn.

Both commands warn on stderr even with `-q` and `--json`. The health
verdict and exit status stay tied to backup health, so `ok` is no sign that
there is room. Alert on these independently:

- The destination's `capacity.pressure` is `low` or `limit_reached`. Other
  values are `ok`, `unknown`, and `unbounded` for S3 without `--s3-limit`.
- `size_limit_warnings` is there, in the object of `status` or of `run`: a
  saved limit is at 80% or above.

The `capacity` object includes `used_bytes`, `available_bytes`, `total_bytes`,
`threshold_bytes`, `growth_bytes`, `estimated_runs_left` and `shortage`.
Unknown or inapplicable numbers are `null`. For S3, total is the supplied
`--s3-limit` and available is the remaining allowance, floored at zero.
`shortage` reports `quota`, `object_bytes` and `missing_bytes` when known.

A person decides whether to add space, add another destination, or inspect
a retention policy with [`backup prune --dry-run`](pruning.md).

From `cron`, a check each morning that mails when backup health or capacity
needs attention:

```bash
0 7 * * * backup -q status mybackup --max-age 36h
```

To run the backup itself on a schedule and check it after, see the
[systemd, launchd and FreeBSD examples](schedules.md).

For a monitoring system, keep the status, and the object only when it is
complete. It is one line that ends with a newline, so a disk that fills while
it is written leaves a file without one. On an error before it, standard
output is empty. In both cases the object from before stays:

```bash
out=/var/lib/backup/mybackup.json
tmp=$(mktemp "$out.XXXXXX") || exit 1
trap 'rm -f "$tmp"' EXIT
backup status mybackup --max-age 36h --json > "$tmp"
status=$?
if [ "$status" -le 1 ] && [ "$(tail -c 1 "$tmp" | wc -l)" -eq 1 ]; then
    mv "$tmp" "$out"
fi
echo "$status" > /var/lib/backup/mybackup.status
```

Each call writes to a file of its own beside the object, so calls that
overlap never write into one another's. When the status file and the object
must be of the same call, run one call at a time (for example under `flock`).
