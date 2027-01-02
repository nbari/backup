# Command reference

Every command of `backup` with its options and their defaults. The pages it
links to explain how things work and why.
`backup COMMAND --help` prints the same options with more detail.

| To do this | Use |
|---|---|
| Set up a backup | [`new`](#backup-new), [`edit`](#backup-edit) |
| Back up | [`run`](#backup-run) |
| Look at what is there | [`show`](#backup-show), [`view`](#backup-view), [`status`](#backup-status) |
| Check and mend the copies | [`verify`](#backup-verify) |
| Get files back | [`restore`](#backup-restore), [`recover`](#backup-recover) |
| Remove old versions | [`prune`](#backup-prune) |
| Let someone else recover | [`recipient`](#backup-recipient) |
| Share the file listing only | [`export`](#backup-export), [`unseal`](#backup-unseal) |

Backup opens catalog format 60 and destination marker format 2.
Unsupported formats are refused before the catalog or destination is changed.
`new` and `recover` require an unused backup name.

## Options of every command

| Option | Default | What it does |
|---|---|---|
| `-c`, `--config DIR` | `~/.backup` | The directory with the catalogs and writer credentials. Give the same one to every command of a backup. Without a home directory the default is `/tmp/.backup`. |
| `-q`, `--quiet` | off | Leaves out progress and summary output. Errors and the exit status stay. |
| `-h`, `--help` | | `-h` prints a summary. `--help` prints more where a command has more to say. |

`backup -V` prints the version, `backup --version` also the commit and date
where the build knows them, and
`backup help COMMAND` the help of a command.

A **destination** is a path (`/mnt/disk/mybackup`) or an S3 target
(`s3://HOST/BUCKET`, with `/PREFIX` or without), where `HOST` is a name in
[s3m's configuration](s3.md).

A **duration** is a positive whole number and a unit: `s`, `m`, `h`, `d` or
`w`. For example, `36h` or `2w`.

## Exit statuses

| Status | Meaning |
|---|---|
| `0` | The command succeeded. For `status`: the backup is ok. A `prune` may still have work waiting, which it tells. |
| `1` | The command failed. For `status`: the backup is not ok, or its catalog could not be read. |
| `2` | The command line was not understood. A value refused later, such as an unknown retention mode, gives `1`. |
| `3` | `run --strict` recorded the version and finished destination work, with unreadable paths or torn files in the scan. |
| `4` | A restore left out unreadable stored attribute sets, indirect attribute values it could not restore, or files with accepted loss. |
| `5` | A restore with `--from` was complete, but its catalog was admitted by its tag while a signature of its head failed. |
| `75` | Another command is at work on this backup. Try again later. |

## backup new

Makes a backup and prints its **24 recovery words** this one time: in one line
to enter them, and numbered to check what you wrote down. Write them down and
keep them off this machine. Every version is kept and storage grows.

```sh
backup new mybackup -d /home/alice -t /mnt/disk/mybackup -t s3://aws/my-bucket/backups
```

| Option | Default | What it does |
|---|---|---|
| `-d`, `--dir DIRECTORY` | | Adds a directory. Repeatable. |
| `-f`, `--file FILE` | | Adds a single file. Repeatable. |
| `-t`, `--to DESTINATION` | | Adds a destination. Repeatable. **Mount a backup disk first**: a missing directory is made, also on the disk underneath an empty mount point. You can add a destination later with `backup edit NAME --to PATH`. |
| `--s3-retention TARGET MODE DAYS` | the bucket's own | Locks new backup objects at that S3 destination with Object Lock. `MODE` is `compliance` or `governance`, `DAYS` is 1 to 365. The bucket needs Object Lock, and [a default retention, if it has one, has to fit](protected-bucket.md#retention-at-an-s3-destination). Repeatable, once per destination. |

More: [Usage](backing-up.md#usage),
[S3 destinations](s3.md),
[A protected S3 bucket](protected-bucket.md).

## backup edit

Changes what a backup covers, where it is stored and who can recover it.
Without a change it prints the configuration and the recipients, and the backup
reference for this backup.

```sh
backup edit mybackup -d /srv/data --rm-dir /home/bob
backup edit mybackup -t s3://aws/my-bucket/backups
```

| Option | Default | What it does |
|---|---|---|
| `-d`, `--dir DIRECTORY` | | Adds a directory. Repeatable. |
| `-f`, `--file FILE` | | Adds a single file. Repeatable. |
| `-t`, `--to DESTINATION` | | Adds a destination. Repeatable. **Mount a backup disk first**: a missing directory is made, also on the disk underneath an empty mount point. |
| `--rm-dir DIRECTORY` | | Removes a directory. It need not exist any more. Repeatable. |
| `--rm-file FILE` | | Removes a file. It need not exist any more. Repeatable. |
| `--rm-to DESTINATION` | | Removes a destination, with the record of what it holds. Repeatable. |
| `--rm-id NUMBER` | | Removes a destination by its number, for one that is shown without its target. Repeatable. |
| `--s3-retention TARGET MODE DAYS` | as it was | Sets the Object Lock retention of new backup objects there, as for `new`. |
| `--clear-s3-retention TARGET` | | Goes back to the bucket's own retention for new objects. It changes no setting of the bucket. Repeatable. |
| `--size-limit DESTINATION BYTES` | as it was | Save a warning limit for a destination number from `status`. Accepts bytes or a `K`, `M`, `G`, or `T` suffix (powers of 1024). Run and status warn when recorded storage reaches 80% of the limit; `show` and `status` tell the limit. |
| `--clear-size-limit DESTINATION` | | Remove the stored warning limit for the destination number. |
| `--label VERSION TEXT` | | Set a unique version label of at most 200 bytes without control characters. Empty text clears it. |
| `--pin VERSION` | | Keep this completed version when pruning. |
| `--unpin VERSION` | | Allow subsequent pruning of this version. |
| `--add-recipient RECIPIENT` | | Lets the holder of another phrase recover the backup. Adds a co-owner using their public line. Enter your own active owner phrase to authorize the session wraps; never ask for the new recipient’s words. |
| `--rm-recipient RECIPIENT` | | Requires the founding words to remove a co-owner; gives that person no new keys. **This is not revocation**: they can still read what they could before. The founding recipient cannot be removed. |

A change of recipients cannot be combined with another change. The new grant
takes effect at each destination after its manifest and head are confirmed.

More: [Rotating disks](rotating-disks.md),
[Recipients](recipients.md).

## backup run

Scans the sources, records a new version, and stores the new contents and the
catalog at every destination it can use. A destination that could not be
supplied makes it exit with status 1. A version is recorded only when every new
chunk has a confirmed pack copy. A run with no attached
destination exits with status 1 before recording a version unless
`--metadata-only` is used. Unreadable paths produce a warning even with `-q`.
With `--strict`, an otherwise successful live run with unreadable files or
directories or files that stayed torn after retries exits 3. Its version is
recorded and stored as usual. It reports destination failures with exit 1.
A live run's warning names the skipped-files log. A dry run lists up to 100
unreadable paths and counts any others.
The scan excludes this backup's namespace at each attached disk destination
and reports the number of excluded directories in its summary.

A run says what a destination holds by its records, while
[`verify`](#backup-verify) checks the copies there. Use `verify --deep` before
you rely on them, and never delete a source on the word of a run alone.

```sh
backup run mybackup
backup run mybackup --dry-run
```

| Option | Default | What it does |
|---|---|---|
| `--json` | off | Prints one [JSON report](backing-up.md#run-json-report) on stdout. Conflicts with `--dry-run`. |
| `--dry-run` | off | Previews the scan without requiring a destination or changing the skipped-files log. Records no version. |
| `--strict` | off | Exit 3 and report `ok: false` when a completed run recorded unread roots, including names that vanished during the scan, or files with torn readings, including carried files. A configured `-f` file confirmed gone counts as deleted and does not trigger exit 3. Always-skipped special files and destinations left out with `--allow-absent` do not count. Conflicts with `--dry-run`. |
| `--s3-limit DESTINATION BYTES` | none | Warn at 80% and 100% of a positive limit in bytes or with a `K`, `M`, `G` or `T` suffix (powers of 1024). Use an S3 destination number from `status`. Other numbers produce a warning and the run continues. Repeatable once per destination. Applies to this invocation. Conflicts with `--dry-run`. |
| `--metadata-only` | off | Records a version in the local catalog for already stored or empty data. Requires a backup with no attached destination. |
| `--label TEXT` | | Give the completed version a unique label of at most 200 bytes without control characters. Conflicts with `--dry-run`. |
| `--gitignore` | off | Applies `.gitignore` files as well as `.backupignore`. Outermost sources inherit rules from above. Nested sources use the rules from their own root down. Files named with `-f` are included regardless of ignore rules. |
| `--no-ignore` | off | Applies no ignore files. Not with `--gitignore`. |
| `--exclude-caches` | off | Keeps each directory marked by a valid `CACHEDIR.TAG` and its tag, and excludes its other contents unless named separately as sources. Works with `--gitignore` or `--no-ignore`. |
| `--rehash` | off | Reads every file, also those that look unchanged. For sources whose times cannot be trusted, such as FAT, some network volumes, or after the clock was set back. |
| `--ignore-inode` | off | Takes a file as unchanged without comparing its inode number, for a filesystem that makes them up. A weaker check. |
| `--ignore-ctime` | off | Takes a file as unchanged without comparing its change time, for example after a `chown -R`. A weaker check. |
| `--accept-unmounted PATH` | | Says that **every** volume once mounted at or below `PATH` is gone for good. What was on them and is not there now ends with this version. Without it, their entries are kept. Repeatable. |
| `--carry-unmounted` | off | For the first run after a recovery, which refuses when a source has no files because its volume is not mounted: goes on and keeps the old entries. |
| `--allow-absent` | off | For [rotated disks](rotating-disks.md) that are mount points of their own: a path that is missing or an empty mount point is absent, not a failure. Another destination has to seal the version, and any other trouble still fails the run. |
| `--temp-dir DIR` | the configuration directory | The pack plan goes here. Packs share up to 256 MiB of memory. Those that do not fit go here too. |
| `--wait` | off | Waits for another command that is changing this backup, instead of exiting with status 75. |

More: [Ignore rules](backing-up.md#ignore-rules),
[Cache directories](backing-up.md#cache-directories),
[Runs, interruption and locking](backing-up.md#runs-interruption-and-locking),
[schedules](schedules.md).

Completed runs include a `history` object in their JSON report with the
start, scan and completion times in Unix seconds, the source system, and
the counts of files read, files carried, unread paths, files that changed
while being read, and entries with omitted or unreadable metadata. Status
includes the same history for the latest completed version.

## backup show

Lists the backups. With a name it shows that one, and checks the mount points
recorded for its sources. If a catalog cannot be read, the listing continues
with the other backups. A read error names the catalog and sets exit status 1.

```sh
backup show
backup show mybackup
```

It has only the options of every command.

## backup view

Browses the file tree of a version. `browse` is another name for it. By default
it reads the local catalog without asking for a phrase. With `--from` it asks
for the recovery phrase and reads a published catalog into private scratch.

```sh
backup view mybackup
backup view mybackup /home/alice/documents --depth 0
```

The second argument is an absolute path to look into, or a file id from the
listing (`7` or `'#7'`, in quotes).

| Option | Default | What it does |
|---|---|---|
| `--version VERSION` | the latest | The version number to look at. |
| `--version-label TEXT` | | Select by exact label instead of `--version`. Even `12` is a label here. An unknown label lists up to 20 known labels, newest first. |
| `-d`, `--depth LEVELS` | `2` | How many levels to show. `0` shows the whole tree. |
| `--literal` | off | Takes the path byte for byte. Without it, a path works both as it is and as a listing writes it (`\xNN`, `\\`), and one that could be either is refused. |
| `--from DESTINATION` | local catalog | Fetch and check a published catalog as in `recover`, then use it from private scratch. |
| `--generation N` | the latest at the destination | Select a particular publication. Requires `--from`. |
| `--at-least GENERATION` | none | Refuse older catalogs. A catalog that reaches this generation needs no typed confirmation. Requires `--from`. |
| `--exactly CODE` | none | Use only the catalog named by a code from `run` or `verify`, with no typed confirmation. Requires `--from`. Conflicts with `--generation` and `--at-least`. |
| `--reference REFERENCE` | founding phrase | Use an added recipient's reference and phrase. Requires `--from`. |
| `--temp-dir DIR` | system temp | Where the published catalog is staged. Requires `--from`. |

## backup status

Status reports each destination's oldest recorded full pack read and the
count of packs without one. With `--json`, these are `oldest_full_read_unix`
and `packs_never_read`. A read-only verify records its dates for the next
writer to import. With `--max-read-age`, each destination also has a
`read_age` object with `seconds`, `limit_seconds` and `ok`. The age is null
for no packs (ok) or an unknown storage date on an unread copy (not ok).

Reports from the catalog whether every destination seals the latest version
and whether any conditions prevent an ok result. A torn file in the latest
version prevents an ok result. Files with accepted losses, including affected
attributes, are reported separately; a version with such files is not
unqualified complete. It reports the oldest version on record as
restorable from an attached destination. Capacity alerts are independent of
the verdict. The command releases the reader lock before the bounded
disk space checks. To check the copies themselves, use
[`verify`](#backup-verify).

```sh
backup status mybackup --max-age 36h
```

| Option | Default | What it does |
|---|---|---|
| `--s3-limit DESTINATION BYTES` | none | Warn at 80% and 100% of a positive limit in bytes or with a `K`, `M`, `G` or `T` suffix (powers of 1024). Requires a configured S3 destination number. Repeatable once per destination. Applies to this invocation. |
| `--max-age DURATION` | no limit | Not ok when the latest version completed longer ago. |
| `--max-read-age DURATION` | no limit | Check each destination. Exit 1 if any pack copy that counts was last read in full longer ago (one that waits for its removal is left out), or was never read in full and was stored longer ago or has no storage date. Use `s`, `m`, `h`, `d` or `w`, as for `--max-age`. |
| `--allow-behind DURATION` | none | A destination may lack the latest version while the newest one it seals is no older than this and another destination seals the latest. Other trouble still counts. For rotated disks. |
| `--losses` | off | List every kept version and path with a given-up chunk in its contents or attributes. Each hard-link name counts separately. Marks paths in later versions as affected after the acceptance. Adds `losses` and `loss_count` to JSON, with `after_acceptance: true` on those paths. Does not change the exit status. |
| `--json` | off | Prints one JSON object, for monitoring. Nothing is printed there when the catalog cannot be read; with `--losses`, an error in the middle of the list can leave an incomplete object. |

More: [Where a backup stands](monitoring.md).

The unread count includes distinct paths that vanished during the scan.
Those paths alone do not make status unhealthy. The torn count includes
files carried from an earlier torn read. On Linux, `meta_omitted` counts
every entry observed or confirmed in the version because the writer leaves
file flags out.

## backup verify

Checks at each destination that the recorded packs are there with the right
size, that no chunk is missing, and that the published catalog is there.

```sh
backup verify mybackup
backup verify mybackup --deep
backup verify mybackup --deep --part 1/4
backup verify mybackup --repair
```

| Option | Default | What it does |
|---|---|---|
| `--json` | off | Prints one [JSON report](verifying.md#verify-json-report) on stdout. Conflicts with `--protection`. |
| `--deep` | off | Reads the recorded copies in full and compares their bytes. It finds damage a size cannot show, and downloads all of those copies from an S3 destination. To mend such damage, give it together with `--repair`. |
| `--part K/N` | all packs | With `--deep`, reads part K of N in full and checks the other packs by size. Each part checks the published catalogs in full. Use decimal numbers with 1 ≤ K ≤ N ≤ 1000. Conflicts with `--repair` and `--protection`. |
| `--repair` | off | Supplies what is missing from another destination, or from the source files. It may ask for the recovery words. |
| `--temp-dir DIR` | the configuration directory | With `--repair`, the pack plan goes here. Packs share up to 256 MiB of memory. Those that do not fit go here too. |
| `--wait` | off | With `--repair`: waits for another command that is changing this backup, instead of exiting with status 75. |
| `--protection` | off | Tries what the key of each S3 destination may do at a few new names, by sending deletes and a write, which can leave a small object or delete markers. It checks no packs, and status 0 only means that the tries were answered: read the report. Do not schedule it. Not with `--deep` or `--repair`. |

More: [A protected S3 bucket](protected-bucket.md).

## backup accept-loss

```sh
backup accept-loss mybackup
```

Searches for missing data and saves what it finds. To [accept a loss](verifying.md#accept-a-loss),
read the list and type the number of files. Each name counts once per version.
Use a terminal for both input and output. No `-q`, `--json` or `--yes`.

| Option | Default | What it does |
|---|---|---|
| `--left-out DESTINATION` | | Name each detached destination once, just as recorded. This cannot skip an attached destination. |

## backup give-up-head

```sh
backup give-up-head mybackup --destination /mnt/backup --key heads/0000000001-0123456789abcdef/00000000000000000001
```

Use the founder's words and type the full key again at a terminal.
This records a local [prune decision](pruning.md#give-up-one-catalog), not a deletion.
It may publish one more catalog here before asking. That catalog stays if you say no.
No pipes, `-q`, `--json` or `--yes`.

| Option | Default | What it does |
|---|---|---|
| `--destination DESTINATION` | required | Exact destination on record. |
| `--key HEAD_KEY` | required | Full relative key, including term, salt mark and generation. |
| `--s3-admin-config FILE` | destination key | Private S3 config for version reads and any extra publication. Same rules as prune. |

## backup restore

Writes files of a version below a directory, each at its whole original path.
It asks for the recovery words.

```sh
backup restore mybackup --into ~/restored
backup restore mybackup /home/alice/documents --version 12 --into ~/restored
```

The second argument is the absolute path of a file or directory, or a file id.
Without it, the whole version is restored, except sockets and devices (and named
pipes on macOS), which are reported as left out.

Restore tries available copies even for data whose loss was accepted. When
a stored attribute set or indirect value cannot be read, restore leaves it
out and continues. It also omits indirect values it cannot apply or verify
on the target. It lists each affected path and names individual values
when it can read their set. These omissions give exit status 4. A file also
gives status 4 when every chunk restore could not read for it has an
accepted loss. With `--stdout`, the status applies when the chunk that
stops the stream has an accepted loss.

| Option | Default | What it does |
|---|---|---|
| `-C`, `--into DIR` | one of `--into` or `--stdout` is required | The directory to restore into. It is made when missing. |
| `--stdout` | off | Write one regular file to redirected or piped standard output. Requires a target. Conflicts with `--overwrite` and `--wider-modes`. |
| `--from DESTINATION` | local catalog | Fetch and check a published catalog as in `recover`, then use it from private scratch. |
| `--generation N` | the latest at the destination | Select a particular publication. Requires `--from`. |
| `--at-least GENERATION` | none | Refuse older catalogs. A catalog that reaches this generation needs no typed confirmation. Requires `--from`. |
| `--exactly CODE` | none | Use only the catalog named by a code from `run` or `verify`, with no typed confirmation. Requires `--from`. Conflicts with `--generation` and `--at-least`. |
| `--reference REFERENCE` | founding phrase | Use an added recipient's reference and phrase. Requires `--from`. |
| `--version VERSION` | the latest | The version number to restore from. |
| `--version-label TEXT` | | Restore by exact label instead of `--version`. Even `12` is a label here. An unknown label lists up to 20 known labels, newest first. |
| `--overwrite` | off | Replaces files, links and pipes that exist, and gives directories that exist their recorded attributes. A directory is never replaced by a file. Without it nothing is replaced, but a directory that exists and is part of the restore can get its recorded attributes, or narrower permissions. |
| `--wider-modes` | off | Goes on where others may get more access than on record: on a volume that keeps no permissions (FAT), or below a directory that already gives more. Such entries are reported. |
| `--literal` | off | Takes the path byte for byte, as for `view`. |
| `--temp-dir DIR` | see below | Where private scratch files are kept. Requires `--into` or `--from`. Choose a directory outside the backup's sources. |

Scratch files go to the configuration directory if you own it and the catalog.
Otherwise they go to the system's temporary directory, and a `--temp-dir` has to
be outside the configuration directory. With `--from`, both commands default to
system temp. An explicit `--temp-dir` must be outside the configuration
directory and the chosen disk destination. Streaming from a local catalog
uses no restore scratch. See
[Reading from one destination](restoring.md#reading-from-one-destination).

## backup recover

Brings back a backup whose catalog is lost, from one of its destinations. Then
use [`restore`](#backup-restore) to get the files.

```sh
mkdir -m 700 ~/recovered &&
backup -c ~/recovered recover mybackup --from s3://aws/my-bucket/backups &&
backup -c ~/recovered restore mybackup --into ~/restored
```

The configuration directory must not hold this backup already, so the example
uses a new one. That also makes it a safe rehearsal.

It checks the signed head, manifest and both images, reports the selected
catalog and its accepted losses, and asks before installing it by default. Nothing
is written at the destination. **A backup has one writer**: before you run,
repair or prune the recovered backup, stop everything that uses the former
catalog. From a rehearsal, only recover and restore.

| Option | Default | What it does |
|---|---|---|
| `--from DESTINATION` | required | The destination to recover from: the path where it is mounted now, or its S3 target. |
| `--reference REFERENCE` | | Recovers as an added recipient, with your own words and the `backup-ref-1…` line the owner gave you. |
| `--generation N` | the latest there | Recovers from exactly this publication, even if another destination shows a newer or a conflicting catalog. Without it, the recovery stops when it finds such a catalog, but it cannot know of every one: compare the version and date it shows. Not below `--at-least`. |
| `--at-least GENERATION` | | Refuses a catalog older than this generation, and installs one that reaches it without asking for `yes`. It still asks for the words. `run` and `verify` print the generation. |
| `--exactly CODE` | none | Install only the catalog named by a code from `run` or `verify`. Asks for the words and skips typed confirmation. Conflicts with `--generation` and `--at-least`. |

More: [Recovering a backup](recovery.md).

## backup prune

Removes the versions that no rule keeps and frees the space only they used.
Before deleting, prune protects the newest two retained publications and
every other head it must keep, plus all packs and catalog objects they
need. An uncovered, unreadable or outside-line head blocks deletes there.
Preview first with `--dry-run`. Live prune shows the removal count,
oldest kept version, estimated pack space freed per destination and pending
cleanup from earlier prunes. It asks on the terminal after checking kept
content. It holds the writer lock while waiting, so a concurrent run exits
75 unless started with `--wait`. A prune with no work exits 0 without a
prompt. Use `--yes` for an unattended invocation.

After a change of the writer term (a removed co-owner, or a recovery with the
founding words) prune needs the recovery words until the destination has two
publications of the new term: run the backup twice, or prune once at a
terminal. If `NAME.writer` is missing, prune asks for the words too,
and makes the file again.

```sh
backup prune mybackup --keep-last 3 --keep-daily 7 --dry-run
backup prune mybackup --keep-last 3 --keep-daily 7
```

A version stays when **any** rule keeps it, and the one with the highest number
always stays. Without a rule no version is removed: prune only finishes earlier
work. Before removing versions or packs, prune checks the full contents needed
by the kept versions and reports the planned pack reads per destination.
A checked copy must still appear at its exact size in a fresh inventory.
Before the first delete at a destination, also of an old catalog and also with
`--sizes-only`, a listing from this invocation must show a counted pack at its
exact size for everything the kept versions need there. Otherwise nothing is
deleted at that destination and no pack anywhere, and prune shows the affected
versions and paths.
An unreadable pack stops prune before canaries. Confirmed missing or damaged
copies with healthy alternatives produce a stderr warning even with `-q` and
appear in the JSON content report.
A retention warning stops live prune before changes. Check the clock and
inspect the selection with `--dry-run` before approving its removal count.
A separate warning appears in the preview and before live confirmation
when a file has a torn reading in a kept version and the policy would
remove every whole reading of that path. The warning gives example paths
and a version to save with `--keep-version N`. It appears on the confirmation terminal
even with `-q`. With `--yes` or in a dry run with `-q`, it goes to stderr. The policy still decides which versions go. Live `--json`
includes the count and examples.
A later failure during cleanup can leave work to resume.

| Option | Default | What it does |
|---|---|---|
| `--keep-last N` | `0` | Keeps the N most recently completed versions. |
| `--keep-hourly N` | `0` | Keeps the newest version of each of the last N hours that have one. |
| `--keep-daily N` | `0` | The same for days. |
| `--keep-weekly N` | `0` | The same for ISO weeks, which start on Monday. |
| `--keep-monthly N` | `0` | The same for months. |
| `--keep-yearly N` | `0` | The same for years. |
| `--keep-within DURATION` | none | Keeps every version completed within this time. |
| `--keep-version VERSION` | none | Protects a completed version by number for this invocation. Repeatable. |
| `--yes` | off | Approves live prune without a terminal prompt. It answers no question for the recovery words, which prune needs after a change of the writer term until the destination has two publications of the new term. Retention warnings still require their matching `--allow-large N`. Conflicts with `--dry-run` and `--abandon-delete`. |
| `--dry-run` | off | Shows what would go, estimated pack reads by destination, and any retention warning. Opens no destination and exits 0 for a warning. |
| `--deep` | on | Checks kept pack copies in full before changing retention or reclaiming packs. |
| `--sizes-only` | off | Accepts matching sizes for retention and reports that full content verification was skipped. The listing before the first delete at each destination stays required. Repacking and delete proof can still read data. |
| `--allow-large N` | none | Approves a retention warning for exactly N removals. Prune warns if at least five and more than half would go, the clock predates the newest completion, or the newest completion is outside a lone `--keep-within` rule. |
| `--min-dead-percent PERCENT` | `50` | A pack that also holds data still needed is replaced when more than this share of its stored chunk bytes is unused. |
| `--max-repack BYTES` | `0` | Also repacks such packs at or below that share, until the packs read for it add up to this many bytes. Each copy counts in full. |
| `--s3-admin-config FILE` | the destination's key | A separate s3m configuration with the key that may delete, for buckets where the everyday key may not. |
| `--abandon-delete DESTINATION ATTEMPT` | | Cancels a parked delete at a versioned destination, by the two numbers prune printed, after you looked at it. It sends no delete. Not with `--dry-run`, `--deep`, `--sizes-only`, `--allow-large`, retention or repacking options. |
| `--json` | off | Prints the result as JSON. Not with `--dry-run`. |
| `--wait` | off | Waits for another command that is changing this backup, instead of exiting with status 75. |

Hours, days, weeks, months and years are in UTC, and those without a version
do not count.

More: [Pruning a backup](pruning.md).

## backup recipient

Prints the `backup-recipient-1…` line that lets the owner of a backup add you,
and its fingerprint (not with `-q`).
Run it on your own machine: it writes nothing and needs no backup.

```sh
backup recipient --new
```

| Option | Default | What it does |
|---|---|---|
| `--new` | off | Makes 24 new words and prints them this one time, in one line and numbered, then the line. Without it, the command asks for words you already have. |

To add someone:

1. They run `backup recipient --new`, keep the words and send you the line.
2. You run `backup edit mybackup --add-recipient LINE`. It shows the
   fingerprint of the line: compare it with the one they were shown, over
   another channel, before you enter your own words. Then send them the `backup-ref-1…` line it prints.
3. You run `backup run mybackup`. From then on they can recover the catalog from
   each destination where that run published it, and restore the versions that
   destination holds in full.

**The grant above is a co-owner grant:** it lets them restore and publish in
the certified term. Neither public line is secret; the words are. To recover, they also need access to a destination.

More: [Recipients](recipients.md).

## backup export

Writes a new file with the history of a backup to browse: full paths, link
targets, sizes, permissions, times and versions, and paths that could not be
read, but no file contents. It is sealed to an independent 24-word export phrase. Write it outside the
backup's sources.

```sh
backup export mybackup history.sealed --key-file view.key
```

| Option | Default | What it does |
|---|---|---|
| `--key-file PATH` | a fresh phrase is printed once | Seals to the export phrase in this file, which is made when it does not exist. Others must have no access to it (mode `0600`). |
| `--version VERSION` | every completed one | Exports one version only. |
| `--plain` | off | Writes a plain SQLite file that anyone can read. Not with `--key-file`. |
| `--temp-dir DIR` | as for [`restore`](#backup-restore) | Where private scratch files are kept. |

The header reveals the public backup ID. Whoever has the export phrase can
read the whole listing; the envelope is not a signature by the backup writer. Look at it with `unseal` and
`sqlite3` before you share it.

## backup unseal

Turns a sealed export back into a new, readable SQLite file. It needs no backup.

```sh
backup unseal history.sealed history.sqlite --key-file view.key
```

| Option | Default | What it does |
|---|---|---|
| `--key-file PATH` | asked for | Reads the export phrase from this file, which must exist and be private to you. |

Use the file only after exit status 0.
