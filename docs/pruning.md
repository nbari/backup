# Pruning a backup

How to remove old versions and get their space back.
See the [overview](../README.md) and the [command reference](commands.md).

`backup prune` applies retention to a backup and reclaims space at its
destinations. Preview the policy first, then run it with every configured
destination available. For S3, see [Deletion access](#deletion-access).

```bash
backup prune mybackup --keep-last 3 --keep-daily 7 --dry-run
backup prune mybackup --keep-last 3 --keep-daily 7
```

Every version is kept by default. When [capacity runs low](monitoring.md#destination-capacity),
a person decides whether to add space, add a destination or review a retention
policy. Both the dry run and live prune give the removal count, oldest
version kept and estimated pack space freed at each destination. The
estimate counts whole packs selected for retirement and dead bytes in
packs selected for repacking. Pending cleanup from earlier invocations is
reported separately and counts retiring packs and journaled deletes with
recorded lengths. Actual space returned depends on replacements,
destination retention and cleanup. When there is work to do, live prune
without `--yes` opens the confirmation terminal before reading packs and
asks for a typed `yes` after checking kept pack content. It holds the
backup's writer lock while waiting, so a concurrent `run` exits 75 unless
started with `--wait`. When there is no work, prune exits 0 without needing
a confirmation terminal. For a script, use `--yes` after reviewing the policy
with `--dry-run`. Declining the prompt exits 1. Any retention warning still
needs a matching `--allow-large N`.

After founder recovery, a scripted prune may stop until you run
`backup prune NAME` once at a terminal with the 24 recovery words.
Recovery and removal of a co-owner change the writer term. Prune needs
the words to open catalogs of an earlier term.
A prune that needs the words and cannot ask for them deletes no old
catalogs there, says so and exits 1. One that removes versions publishes
the catalog itself, and may need no words.

After a recovery from another destination, any disk or bucket can hold an old catalog
whose contents the recovered record does not list. Prune then needs the words
for it, also after two publications. Prune records the verified manifest
and piece list before deleting a sibling. Keep the words available while
the lock lasts: prune can need them to open that catalog and protect its packs.
If it cannot prove the catalog, no old catalog goes there, and no pack anywhere.

Live JSON includes `selection` once it has a preview, with
`removed_versions`, `oldest_kept_version`, `estimated_pack_bytes_freed_sum`
and `destinations`. Each destination gives `estimated_pack_bytes_freed`
and `pending_cleanup_bytes` in bytes. `selection.last_whole_readings` gives
a path `count` and up to five `examples`, each with an escaped `path` and
the newest whole-reading `version` the selection would remove.

Live prune locks the backup, reviews the retention selection, and checks
every destination's marker and latest head. It proves kept pack content
and deletion rights before applying a retention rule. **Before asking for
confirmation**, prune can already publish a returned copy or the catalogs
needed to confirm an accepted loss. Declining leaves those publications in
place, including any lock on them. It needs the writer file `NAME.writer`: if that is
missing, prune asks for the recovery words at the terminal and makes it again. It settles stopped pack writes,
publications and earlier prune work before applying a new policy. Each
destination must have enough checked data for the versions to keep. If
retiring a pack would leave it short, prune copies the needed chunks into new packs
and confirms the replacements. It publishes a current catalog if needed,
then removes expired versions from the history and marks the selected pack
copies for retirement. A prune with a retention rule also reclaims orphaned
packs (those a recovery left behind, and those kept on record after a loss
or after their destination was removed) once it identifies their copies and
proves that counted copies cover the kept data.
Prune checks every head directory for heads outside the adopted line. An
unreadable or unaccounted-for head blocks deletion at that destination: a
generation number alone does not identify a head across writer terms. Prune
finds it before the first delete there and before it applies a retention
rule. It gives its object name and the reason, applies no rule, and exits
`1`. At the other destinations it still removes old catalogs, but no pack is
deleted anywhere until every destination can be judged again. A head of a
newer writer stops the prune at every destination.

A recorded accepted loss applies here only if the chunk is listed in the
current catalog **and both acknowledged retained heads** at this destination.
It does not authorize deleting any pack that may contain the chunk. A failed
read or a disk that is away is never an accepted loss. If an accepted loss
has reached one catalog, ordinary publication is complete. Prune makes
the second publication it needs before deleting anything.

Before the first delete at a destination, of a catalog object or of a pack,
prune needs a listing from this invocation that shows a counted pack, at its
exact size, for everything the kept versions need there. Each of the two
newest catalogs must itself name a usable location for every live chunk.
A replacement can be on record beside an unreadable original of the
right size. If a catalog needs the replacement map, prune publishes
covering catalogs and checks again before deleting anything there. This holds for new
deletes and for those an earlier prune left, with and without `--sizes-only`.
It takes one listing per destination and reads no pack; a listing that prune
already made is used again, but not when prune repeats its cleanup after
another publication. If a needed chunk has no counted location of the right size, prune
deletes nothing at that destination and no pack anywhere, and shows the
affected versions and paths. A copy goes off record only when the destination
confirms that it is gone. If the listing fails, everything stays as it is, on
record too. A prune that has nothing to delete needs no such listing.

Full pack reads are separate. Prune makes them when the history changes or
packs are reclaimed, unless you use `--sizes-only`. Removing old catalogs
alone needs only the listing.

Prune publishes catalogs that cover the kept versions and their surviving
copies. At each destination it checks both retained catalogs before removing
older authenticated heads. It then removes old manifests and pieces that no
retained or pending catalog needs once it can account for all remaining
heads. Before deleting a retiring pack, it reads back and checks the
surviving data needed from that pack at the same destination. Both retained
catalogs there must describe surviving copies the backup counts as held.
An older catalog kept by a lock keeps its packs **at every destination**,
including disks. Prune protects every pack the catalog counts for live data.
If none of those packs is on record any more for a chunk, it protects every
location that catalog knows for the chunk. A listing alone cannot show
that the copy in the bucket is readable.

Removing a destination from the backup ends this protection for its catalogs.
Even if a lock keeps them there, they may need packs that prune can now
free elsewhere.
An unexpected refusal stops head cleanup.
If a disk refuses the unlink again or a plain or versioned bucket
denies access again, prune checks and protects that head’s catalog
and packs before continuing. Check the named
object and delete permissions. Before each pack request or disk unlink,
prune checks the names and sizes of the surviving packs it needs, then
checks the writer and the publication line again. A pack can still change
after the final check. If the pack deletes at one
destination fail or are refused, the destinations after it keep their packs
until the next prune; what is already deleted is still reported. A stopped first run
with no completed version or catalog head can leave packs with nothing to
preserve. Prune checks that there is no history or head before
reclaiming them. It syncs a record of every deletion intent before sending
the delete. `run` and `verify --repair` never delete packs, heads, manifests
or catalog pieces. If a key-only pack delete went unanswered, the request
can still arrive after a retry succeeds. The catalog keeps that name
out of the copy count even if the bytes return. Keep the working catalog:
a recovered catalog does not have the local journal of unanswered requests.

An unreadable or changed deletion target stays in place. This includes
a pack or old catalog object whose version information cannot be read.
Prune names it
and continues with independent objects and later policies. Check access
and inspect the named object. Repair can replace missing live data, but
does not remove conflicting bytes. Do not remove them by hand until you
have checked that nothing you need depends on them.

A confirmed invalid object under `heads/` stays in place. Prune leaves old
catalog manifests and pieces there too. Each prune names up to three such
objects and counts the rest (`sweep_warning` in the JSON destination summary).
Look at each object and remove it by hand only if nothing needs it. This
warning alone does not fail prune or stop the next retention rule.

## Give up one catalog

If an old catalog still has a valid writer certificate but its signature
no longer checks out, prune stops and names the full key. Check access
and look for a good copy first. If you can do without this route to recovery,
use the command in the refusal, for example:

```sh
backup give-up-head mybackup --destination /mnt/backup --key heads/0000000001-0123456789abcdef/00000000000000000001
```

Use the exact destination on record and the founder's recovery words.
Read the marker, key, digest, version ID if present, and the two surviving
catalogs. **This catalog will stay, but prune may remove data only it needs.**
Type the full key again at the terminal. The command repeats its checks.
It records the decision locally and deletes nothing. Run prune separately.

Two newer catalogs must already be acknowledged here. Both must cover every
kept version before you can decide. If the older one lacks a version or the
pair predates a change that prune must see, the command says “Publishing one
more catalog first.” It publishes here only, at most twice, checking everything
again after each publication. Those catalogs stay even if you say no.
“Also needs a decision” names another old catalog. Decide on each key separately.

A missing floor, a rollback, a writer conflict or a failed check
stops the command. A failed read alone never suffices. At a versioned bucket
the exact immutable version must still be readable and match the listing.
If that version is intact, check access first. Use `--s3-admin-config FILE`
as for prune if the routine key cannot read version history. Replace `FILE`
in the advice with the private config path. The key also needs the usual
write access for an extra publication.
No delete permission is needed to record the decision.

Other destinations and other keys keep their protection. Different bytes
or a different version require a fresh decision. A request already sent
cannot be recalled. Independent recovery may still find the head, but its
data may be gone. A recovered working catalog has no such decision.
If the catalog authenticates again, prune protects it normally. If its
manifest or a piece it needs is already gone, it cannot protect data.
Prune can still remove the old head when unlocked. An uncertain read
still stops cleanup. At a versioned bucket, the missing object's version
history must also be empty. If the manifest is damaged, remove the
given-up head by hand using the key in the refusal.
If you remove the object by hand, prune can proceed once it confirms absence.
At a versioned bucket, remove the exact version. An ordinary delete can
leave a delete marker over that version. Remove the marker to expose it again.
This does not accept missing files or change which catalog restore selects.

## Retention rules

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
- `--keep-version VERSION` protects a completed version by number for this
  invocation. Repeat it on every invocation that must protect that version.
- A version pinned with `backup edit NAME --pin VERSION` stays on every prune
  until `backup edit NAME --unpin VERSION`, whatever the rules say.
- `--keep-within DURATION` keeps every version completed at or after the
  cutoff, including future-dated completions. Prune reads the current time
  once. Give a positive integer followed by `s`, `m`, `h`, `d` or `w`.
  A day is 24 hours and a week is seven days. This rule is off by default.

`--keep-monthly 12` keeps one version per month for the twelve newest
months with backups. Use `--keep-within` to keep every version in a window
or combine rules to keep a denser recent history.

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

### Retention warnings

Prune stops with status `1` before making changes if any of these conditions
holds.

- At least five completed versions would go, and that is more than half
  of the completed versions.
- The clock is earlier than the newest recorded completion.
- `--keep-within` is the only active rule and the newest completion is
  already outside the window.

The warning gives the removal count, total, oldest and newest removal dates
when applicable, and the clock's UTC time. Check the clock and inspect the
selection with `--dry-run`. To approve that exact selection by count, pass
`--allow-large N`. A count that differs from the selection stops prune too.
Use `--allow-large 0` only to approve a warning when no version would go.
Dry run shows the same warning and exits `0`. Scheduled jobs should surface a
stopped prune for review.

If a file is marked torn in a kept version and all its whole readings would
expire, the preview and live confirmation plan warn about that loss. The
warning counts paths once and shows up to five examples. Use
`--keep-version N` with the version shown to keep that reading. The
confirmation prompt shows it even with `-q`. With `--yes`, or a dry run with
`-q`, it goes to stderr. This warning is advisory, so `--yes`
continues with the selected policy.

`--dry-run` reads one catalog snapshot. It lists the IDs and completion times
of versions that would expire, pack keys and byte counts by destination,
estimated whole-pack reads and bytes per destination, repack input costs,
packs pinned by the repack limits, pending writes, publications, retirements
and deletes. It also shows recorded catalog
credit, publication barriers, unreferenced metadata the policy would
clear, the number of known orphan packs to look for, and the objects
pinned by available local catalog evidence. The
policy estimate is for the work after settlement. Reconciling a stopped
write can change the estimate. Actual reads can also change if orphan packs
are absent. The preview takes no writer lock and opens no destination.

## Repacking and resuming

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
- Whole-pack content verification is the default. `--deep` explicitly selects
  it. Prune reads counted copies with chunks referenced by kept versions,
  including mixed packs that can supply a replacement. If a needed chunk
  has no healthy copy, prune shows the affected versions and paths and
  stops before removing history or sending deletes. A new retention mark
  can replace confirmed missing or damaged data from a healthy sibling.
  Checked copies must still appear at their exact sizes in a fresh inventory.
  An unreadable pack stops the check before canaries and reports the
  destination and cause. Restore read access and retry prune.
- `--sizes-only` accepts a matching inventory size for the retention proof.
  It reports the skipped full content check in text and JSON. The listing
  before the first delete at each destination stays required. Suspect sizes,
  repacking, and the separate survivor proof before deletion can still read
  pack bytes.
- `--wait` waits for the backup's writer lock. By default prune exits when
  another writer holds it. Use `--wait` when prune should run after the
  current writer finishes.

`backup prune mybackup` with no positive rule only settles work. It can
finish retirements and clean up old catalog objects without expiring any more
versions. If a prune stops or leaves work pending, run it again to resume.
A resumed pack deletion first checks full counted packs for the versions
still in the catalog, unless you use `--sizes-only`. It requires healthy
coverage at every destination before retrying cleanup and repeats the existing
catalog and survivor proof. An invocation that starts with recorded prune
work settles it first, even if the new policy would drop a version needed
for that proof. If coverage is missing, use the version and path in the
refusal to locate a healthy copy.

1. Check the affected paths and destinations and restore access where needed.
2. Run `backup verify mybackup --deep --repair`. `--deep` reads every pack:
   without it, damage that keeps the size is not found. Repair can help only
   while a destination or the source still has the content.
3. Once coverage is restored, run `backup prune mybackup` without retention
   options to settle the earlier deletes. Then preview and apply the new rule.

If no healthy content is available, preserve the catalog and remaining
objects for recovery.

Live prune announces the planned full-pack reads and bytes per destination
before reading pack bodies. Reads use bounded concurrency at one destination
at a time and stop on the first unreadable pack. S3 may bill these reads.
Repacking, delete proof, catalog checks, and retrying failed requests can add
I/O. A clean prune
reads no pack content. Its marker, head, and catalog checks still run.

The live summary counts versions removed from history and, for each
destination, pack copies confirmed gone (with their bytes), heads removed,
and catalog manifests and pieces swept. Witness heads are the retained
catalogs used as evidence. Other heads are left in place, and pinned catalog
objects still have a catalog that needs them. Young objects wait for the
24-hour staging window. Kept or deferred retiring packs still await a
deletion check or completion. `Retention pending` and `Pending` give the
reasons work remains. When missing or damaged copies have healthy alternatives,
prune warns on stderr even with `-q`. The JSON content report includes up to
100 issues and a count of the rest. These warnings alone leave exit status 0.

- Status `0` includes waits, not just finished cleanup. Young catalog objects,
  timed canaries, and archival deletes deferred by dated retention or
  an R2 bucket lock are not errors. Repeat the command after the wait ends.
- Status `1` means an error or work that needs attention, including a legal
  hold (even alongside a dated wait) and deletes that will be rechecked.
  Prune lists holds and dated waits separately, naming the first held
  object and counting any others. Read the reason, correct the problem
  and retry. If prune reports missing or damaged data needed by the kept
  versions, use `backup verify mybackup --deep --repair` while a healthy copy or
  the original content is available. A content refusal before retention
  preserves the history and existing objects. Errors in later cleanup can
  leave completed removals and work to resume.
- Status `75` means another writer holds the lock and prune changed nothing.
  Retry later or use `--wait`.

## Deletion access

For S3, give routine runs permission to put, get and list objects, and to
list and abort multipart uploads. They need no delete at all: deleting
their own probes under the temporary prefix is optional, and a
probe delete that fails is no error by itself. What stays there needs a
lifecycle rule (see [A protected S3 bucket](protected-bucket.md) for the
exact policy).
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

## Pruning a versioned S3 bucket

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
A waiting head protects its catalog there and its packs at every destination.
Prune can still sweep unrelated catalogs, reclaim other packs and apply
the next policy. Keep the daily schedule even when each run creates
new locked heads. A pack can stay longer than its own lock if newer
locked catalogs still name live data in it. A stopped mark or a
previously dispatched delete can still require a separate pass. A disk pack
kept for a bucket lock has no lock date of its own. After expiry, prune can
finish that cleanup and exit 1 with the policy pending. Repeat the command
to apply the policy.

A legal hold still gives exit 1. Check the named object and the reported
version count. If prune reports a pending policy after a release, repeat
the command to apply it.

A `null` ID (for example, an object from before versioning), a delete marker
or extra versions can hide originals or incident evidence. **Prune never
clears ambiguous history.** Inspect the named versions off-host before
deciding what to keep. Ambiguous version history at a retiring pack
holds back new retention.
Once all versions and markers at that pack name have been removed by hand,
the next prune can settle confirmed absence without sending a delete or
claiming removed bytes. If prune already sent a versioned delete, it counts
the pack and bytes when it confirms removal, even on a later run.
A failed read is not absence: retry the check. If the provider never
confirms a canary delete, finding the canary gone does not prove delete
access. Prune needs a new challenge and a confirmed answer.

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
canary holds back can exit 0 before it rechecks one, and so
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
held older head kept the one pack it names, in the bucket and on a disk,
while the next pack was removed at both. Each hold gave
exit 1. Releasing it before the GOVERNANCE date gave exit 0 and the exact
retry time. After expiry the same `--keep-last 1` command finished cleanup
and applied the policy in one pass. With a disk beside the bucket the first
pass finished the cleanup and exited 1 with `Retention pending`, and the
repeat exited 0. In a separate backup, a head's hold outlasted its date.
The first pass after release removed the head, and `--keep-last 1
--keep-within 3m` expired two versions in the same pass. A denied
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

**What we checked at another S3-compatible provider** (0.5.5, in disposable
buckets with versioning and Object Lock on):

- With a bucket default of GOVERNANCE for one day, and in a second bucket
  without a default and with `--s3-retention governance` for one day, packs,
  heads, catalog objects and the destination marker were locked. Deleting a
  locked version by its ID was refused (403). After the dates every version
  in both buckets was deleted without a bypass.
- In a list of the version IDs taken before and after a further `run`, every
  version ID of the first list was still there.
- `verify --deep` passed. Prune refused both buckets and deleted no archival
  object: this provider completes a multipart upload at a name that is taken,
  despite `If-None-Match: *`, and the first probe found that. The 60-second
  canary did not start, so neither it nor a prune that waits for dates the
  tool asked for is shown there.

None of this shows what AWS does.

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
lifecycle rules over days, which no provider was watched long enough for.
We set up no AWS bucket for these cases in this version. Items 5, 7, 8 and 9
of the [AWS S3 release checklist](development.md#aws-s3-release-checklist)
cover them for the next catalog format's release.

## Prune canary journal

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
[manual canary procedure](design/design-39b.md#admin-proof): inspect
versions and uploads off-host, allow for late creates, wait out locks,
clean only verified canaries and confirm absence before retiring the
affected journal entry under the backup's writer lock.

## Pruning at Cloudflare R2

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
locked, and continues with other eligible deletes. A locked catalog still
counts as kept: the packs it needs stay until it is gone. R2 shows a lock only
when it refuses a delete, so prune first checks the stored objects of every
older catalog there. If one is missing or damaged, no old catalog is deleted
at that bucket and prune exits `1`. Keep the same command
on your schedule, for example `backup prune mybackup --yes --keep-last 7`.
Each prune retries earlier deletes first. Prune can apply the policy even when
R2 locks and dated heads at another bucket still protect some objects.
Those waits alone give exit `0`. A stopped delete can require another
invocation after settlement. A locked canary, a denied or unacknowledged delete or
a failed proof also gives exit `1`. Space returns when a prune confirms
deletion after the lock expires or the rule is lifted.

A locked old head keeps its manifest and every catalog piece it names.
Prune reports how many such heads it pinned. It can still reclaim unlocked
manifests and pieces more than 24 hours old that no retained, pending or
locked catalog or pending reuse base needs. Once prune deletes an old head,
it can reclaim those objects in the same pass, subject to the same checks.
Keeping a head also keeps the packs needed to restore the versions it describes.

Under a standing rule, each scheduled prune can publish up to four
barrier heads per destination: two to settle the previous policy and two
for the new one. The rule locks each new head, manifest and catalog piece
for its full term. Budget for catalog storage that grows with how often
you prune times the length of the lock period.

The working catalog records which manifest and pieces each retained head
needs. A locked head is retained too. If any retained head is uncovered, or
one cannot be read and judged, prune withholds **all** archival deletes at
that destination, including pack deletes. A stopped intent needs this proof
again even when the object now appears absent. Prune preserves every pack
needed by a retained head, not just packs needed by the newest version.

A rule without the slash or on the whole bucket can also lock
`<prefix>.tmp/`. While that rule holds, enrollment and every admission
by a run or repair leave one probe and one unfinished upload behind.
Each later admission retries cleanup of the leftovers; lifecycle rules
do not override a lock. A locked canary means prune cannot prove
deletion there. It reports the name, keeps its journal and defers a new
retention policy, but independent cleanup elsewhere can proceed. Narrow the
rule to cover only `<prefix>/` and leave `<prefix>.tmp/` outside it.
Even a short retention can lock every new canary.
A locked canary, a denied delete or a failed proof means status `1`, even
if other deletes were deferred only by an archival lock.
