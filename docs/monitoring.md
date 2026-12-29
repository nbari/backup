# Where a backup stands

How to ask whether a backup is up to date, by hand or from a monitoring system.
See the [overview](../README.md) and the [command reference](commands.md).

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
rotated away (see [Rotating disks](rotating-disks.md)). It applies to any
destination enrolled and not detached, an S3 one included: the rule reads
the catalog alone. A destination that seals nothing, or only something older,
is still a reason, told with that version and its age; so is a disk that
died, once the duration is past. The flag waives only that the latest
version is not sealed there; every other reason of that destination (a
fresh publication owed, a credit without evidence, a store refused by its
record) stays. The JSON object is the same; only `ok` and the reasons
differ.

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
  them. Entries that vanish between listing and lookup do not affect status.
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
| `unreadable_paths` | The latest version's unreadable paths, including those carried for missing mounts. Like `run --json`, this has `count`, up to 100 `paths` in path order, and `truncated`. Each example has an escaped `path` and, if escaping changed it, lowercase hex `bytes`. The field is `null` before the first completed version. |
| `torn_paths` | The latest version's torn files, with the same count and path sample format as `unreadable_paths`. The field is `null` before the first completed version. |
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
[systemd, launchd and FreeBSD examples](schedules.md).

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
