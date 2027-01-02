# Checking and repairing copies

How to check what the destinations really hold, and to mend it.
See the [overview](../README.md) and the [command reference](commands.md).

Check the packs at each destination:

```bash
backup verify mybackup
backup verify mybackup --deep
```

`run` trusts the catalog when deciding what to upload. `verify` compares each
recorded pack copy with its cataloged size and reports missing or damaged
copies, as well as chunks that a destination owes. With `--deep`, it reads
the pack and compares its BLAKE3 digest with the catalog. The digest is of
encrypted data, so the check does not need your 24 recovery words.

Without `--deep`, `verify` and `verify --repair` compare sizes: they ask
each destination for the size of each pack, and read a pack only to confirm
a size that is not the one on record. A pack of the right length with a
flipped byte passes them; only `--deep`, which reads every pack, finds it,
and `verify --repair --deep` replaces it. A schedule that covers both:

- `backup verify mybackup --repair` often (daily, say, after the run). It
  costs a look at the size of every pack at every destination, and the reads
  and writes of what it repairs.
- `backup verify mybackup --deep` (or `--repair --deep`) at a longer
  interval (monthly, say). It reads every pack at every destination: the
  whole stored size of the backup, which at S3 is also transfer.

The check exits with status 1 for missing or damaged copies, including with
`-q`. A pack can hold chunks needed by several files or versions. Every
destination owes the chunks of every completed version, and a recorded pack
copy is checked even when no version needs its chunks.

## Check a backup in parts

```sh
backup verify mybackup --deep --part 1/4
```

The pack's stored name assigns it and all its copies to one part, from 1
through N. Packs keep their part as other packs arrive or leave. Keep N the
same for the whole round. Every invocation checks all pack sizes, reading
outside its part only to confirm a size mismatch. It checks published
catalogs, heads and markers as a whole deep check does. `--part 1/1` is
the whole deep check.

The report counts pack copies and bytes read in full at their recorded
length or checked by size alone. The backup has had a full read only after
every part has run successfully for those packs. A pack added after its part
ran is read in a later round. The command saves no progress and keeps no
reminder about parts you skipped or need to retry.
To mend what a part found: `backup verify mybackup --repair` is enough for
copies that are gone or cut short. A copy that has its length but other bytes
needs `--repair --deep`, which reads every pack.
See [how to schedule one part a week](schedules.md#check-one-part-each-week).

## Catalog heads

`verify` also looks at the newest catalog head at each destination, as a run
does before it writes there, and prints it with its generation:

```text
Catalog heads:
  /mnt/disk-a: generation 42 (version 17), as on record
  s3://rustfs/backups: ROLLED BACK: its newest head is generation 38, below generation 42 on record there
```

| Shown | Meaning |
|---|---|
| `as on record` | The newest head this catalog took or published there. |
| `of this catalog, newer than the head on record` | A publication of this catalog not yet confirmed there, or of the catalog it was recovered from. |
| `ROLLED BACK` | No head, or one below the generation on record, and the head on record is gone: the destination was rolled back, or an older copy was put in its place. |
| `UNKNOWN` | No head, or one below the generation on record, and this catalog does not have the name of the head on record (it can know one only by its number after a recovery): it is gone or replaced, and which of the two cannot be told. |
| `REPLACED` | Another head at the generation on record, or other bytes in its place. |
| `NEWER` | A head of this backup that this catalog did not publish: another catalog published there (this one is stale), or someone who holds the backup's keys wrote it (see [the heads a run checks](backing-up.md#the-heads-a-run-checks)). |
| `NOT THIS DESTINATION` | Its marker is missing or another one's (two disks swapped, another disk mounted there), judged as a run does: its newest head is not compared (the check of its credited catalog and pack copies is made as for any destination). Settle the marker first: mount the right disk, or move the destination with `edit`; `verify --repair` refuses it until then. |
| `NOT CHECKED` | The marker or the heads could not be read, nobody could tell whether the head on record is gone or replaced, or the head on record changed while they were looked at (a run publishing). |

Each refusal or unknown result makes the check fail (status 1), with what to do. A
destination that cannot be opened at all (an S3 host missing from s3m's
configuration, for example) has no line there and fails the check among its
troubles. A check takes no writer lock and does not ask for your 24 recovery words. It checks
the pinned marker and the newest head of the selected writer term. The head
carries the founder's certificate and the writer's signature. `verify
--repair` refuses a conflicting destination as a run does, and prints the generation
on record at each destination it admitted. `run` prints the catalog generation of each destination it
supplied (`catalog generation 42`). Both commands also print one catalog
code per distinct confirmed catalog and name the destinations that hold it.
Without a local writer file, verify can still authenticate heads by their
certificates and signatures. An unusable writer file is reported as trouble.
With a trusted tag, a read-only check can inspect a head despite a signature
warning; it reports that warning and fails the check. Repair does not accept
this exception.

Keep a code from a healthy check or run for `recover --exactly`.
`recover --at-least` takes a generation number.

`status` names each [catalog given up for pruning](pruning.md#give-up-one-catalog)
and the problem recorded then. It does not check the object. `verify` checks
again. Without a writer file matching the committed state it compares the
recorded digest but cannot check the writer tag or publication line.
Changed bytes then fail verification. A catalog that authenticates
again on the line gets normal protection if its manifest and pieces remain. That is a
note, as is confirmed absence. If the routine key lacks permission to read
the stored version, `verify` says it was not checked. Notes do not change
the exit status. Changed damage, a changed version or another failed check
gives exit 1. The decision does not accept a file loss, repair a
catalog or change what recovery sees.

## Repair

```bash
backup verify mybackup --repair
backup verify mybackup --repair --deep
```

A repair drops records for copies it confirms are gone or damaged and records
copies as soon as it writes them. It first tries to supply missing chunks
using packs at healthy destinations. Retiring packs and known packs found
off record can supply missing chunks for new packs. Only confirmation of an
exact stopped write counts a copy at its old name. Repair checks the bytes
it copies, even without `--deep`.

When existing packs cannot supply the missing chunks, a repair can re-read
source files and seal chunks that match the ids on record in new packs. A
changed source can still supply chunks it contains unchanged. Repair requires the writer credential. If chunks
remain missing, the command reports the affected content ids and exits with
status 1.

A pack that cannot be read keeps its copy record until the loss can be
confirmed. A repair leaves other objects at pack names in place and reports
conflicts. It can supply the affected chunks in a different pack when
source bytes are available. A version can lose its seal when a destination
loses a pack it needs. Repair updates holdings and publishes the catalog for the
destinations where it could complete the work.

A repair deletes no archival object (pack, head, catalog manifest or
piece): what it takes off record stays in place at the destination. The
only things removed when a repair admits a destination are the leftovers
of writes that stopped, described below, and at S3 the create-only probe it
makes there itself (it deletes it at once; one it could not delete is left
to the next admission's sweep or the bucket's lifecycle rules). It can leave two kinds of objects
there off record:

- **A pack it replaced** after `--deep` found it damaged. The copy is taken
  off record and the object stays. The catalog remembers the pack even
  while another destination still counts a copy. Once the last counted
  copy and any pending writes are gone, a prune with a
  retention rule (`backup prune mybackup --keep-last N`, any rule) removes
  such an object only when its inventory of the destination is complete and
  lists the object at the length on record (a pack that was cut short or
  grew is not listed so, and stays), and only after the proof it makes
  before it deletes any pack: that the kept versions are still covered
  without it. If the pack is gone everywhere, prune can drop its map
  after every configured destination lists its packs and confirms the
  name is absent. A disk that is away or a read that fails leaves the
  map for a later prune. The search of
  `verify --repair` for packs off record only takes chunks from them; it
  removes nothing.
- **The temporary file of a repair (or run) that was killed** while writing
  to a disk, `.tmp/.*.tmp` in the backup's directory there. The next
  `backup run mybackup` or `backup verify mybackup --repair` that admits the
  disk removes it once it is a day old; a younger one is left, as a write
  may still own it. At S3 the next run or repair that admits the destination
  aborts stopped uploads and deletes leftover create-only probes if its key
  allows it. Otherwise they are left for the bucket's lifecycle rules.
  Probes are named `.tmp/probe-*` under the backup's namespace, except at
  [R2](pruning.md#pruning-at-cloudflare-r2), where they are
  `<prefix>.tmp/<namespace>/probe-*` (`<namespace>.tmp/probe-*` without a
  prefix). Target `<prefix>.tmp/` with the R2 lifecycle rule for these
  leftovers. A bucket lock can delay both kinds of cleanup.

## Unreadable packs

A bad sector can prevent a whole pack read even when some files in the
pack are intact. Neither `verify --deep --repair` nor `accept-loss` takes
an unreadable copy off record. Do not throw away the pack.

1. Stop scheduled runs and pruning. Copy the **whole device block by block**
   with a rescue tool that continues after read errors and leaves the missing
   blocks empty. Do not copy the files one by one: an ordinary file copy can
   cut a pack at the first bad sector or leave it out, and everything behind
   that sector would look lost.
2. Let the tool try the bad areas again until it gets nothing more. Do this
   **before** the next step: a repair on the copy moves the backup on, and the
   original disk is then refused as older than the record.
3. Attach the copy at the configured path, with the same backup marker. Run
   `backup verify mybackup --deep --repair`. The pack now reads through, and
   repair saves the chunks outside the bad sectors. It ends with an error
   while files are missing. From now on use only the copy, and keep the
   original disk untouched.
4. Only then go on to [Accept a loss](#accept-a-loss), if files are still
   missing.

If you cannot make such a copy, work on the disk itself:

1. Move **only the named pack file** aside by hand, on the same disk. Run
   `backup verify mybackup --repair`. It ends with an error while files are
   missing. Check that it reports this pack as gone. If it could not check,
   stop and fix access first.
2. Put the file back at its original name, only if that name is empty. Never
   replace another file. Run `backup accept-loss mybackup`. It saves every
   part of the pack that it can read, then stops with an error, because the
   bad part is still not known.
3. A bad disk can refuse a good part once and give it the next time. Repeat
   `backup accept-loss mybackup` with the file in place, until several tries
   in a row save nothing more.
4. Only then, and only when no other copy is left, move the file aside again
   and run `backup accept-loss mybackup` once more. It now asks about every
   file that no try could read. Keep the pack file and the disk, also after
   you have answered.

Afterwards run `backup verify mybackup --repair` to supply the other
destinations.

## Accept a loss

If repair still leaves data missing, bring back any disks you have and run
`backup accept-loss mybackup` at a terminal. Have your recovery words ready.
It checks the destinations and the source and saves what it finds, even if
you say no. If it finds everything, it asks no question.

Before and after your answer, the command checks counted packs by name
and length, as plain `verify` does. It reads a pack to confirm a length
mismatch and searches packs that could hold missing chunks. Use
`backup verify mybackup --deep --repair` to find and repair damage inside
other packs. See [unreadable packs](#unreadable-packs) for a disk read error.

If a source disk is missing, mount it first if you still have it. The
command names missing mount points on record and counts affected paths
absent from the source. You can still answer on a machine without the source.
The search does not follow links. Put files behind a link back at their
recorded paths before answering. If a source read keeps failing, save
what you can, then move the unreadable file out of the source and retry.
Leaving out a detached destination does not erase its copy records. If
only that destination holds a file, bring it back or, if it is gone for
good, use the `backup edit` command shown and try again.

Read the list before you type the count. The command records the missing
chunks in the catalog and publishes it. It deletes nothing from the archive.
Your answer covers later versions and other files with the same lost content.
Restore still tries each copy. If a good copy turns up later and is confirmed,
it counts again and the loss is cleared. Losing it again needs a new answer.

## Verify JSON report

`backup verify NAME --json` writes one object to stdout, including with
`-q`. Progress, warnings, prompts and errors go to stderr. As with
`status --json`, stdout is empty when verification cannot start, for example
if the catalog cannot be opened, a repair cannot take the writer lock, or
it cannot unlock the backup. Once it starts examining destinations, the
command reports results even when it finds damage or has to stop.
`--protection` conflicts with `--json`.

With `--part K/N`, only the requested part gets a full pack read, the other
packs get size checks, and credited publications still get full checks.
A successful part check alone gives no full-read result for the other parts.

Within one schema number, fields are only added.

| Field | Type | Meaning |
|---|---|---|
| `schema` | integer | Report schema, currently 1. |
| `name` | string | Backup name. |
| `ok` | boolean | True on exit 0 at the requested depth and scope, as in text mode. |
| `reasons` | array of strings | Short explanations when `ok` is false. Empty on success. |
| `finished` | boolean | Whether verification reached the end. It can be true with `ok: false` when the check found damage or other trouble, or when a repair did all its work and a destination refused it. |
| `depth` | string | `size` for the default check or `deep` for `--deep`, including a part check. |
| `part` | object or null | The requested one-based integer `part` and integer `of`, or null without `--part`. |
| `partial` | boolean | True when `--part` selects less than a full deep check. |
| `repair` | boolean | Whether repair was requested. |
| `troubles` | integer | Problems the command counted while trying to check, repair or publish. Damage and missing copies have their own counts. |
| `unqueued_pack_reads` | integer | Full pack reads whose dates could not be queued for import by the next writer. This count does not change the verify result. |
| `unrecoverable_contents` | integer or null | Content objects still missing chunks after repair. Null for a read-only check, when no destination was admitted, or when pack repair did not finish. |
| `unreadable_sources` | object or null | Path sample of source reads that failed while resealing, with up to 100 examples. The count is the number of failed read attempts. The same path can count more than once, for example when resealing different versions. Null for a read-only check, when no destination was admitted, or when pack repair did not finish. |
| `writer_file` | string | `used`, `missing`, or `unusable`. A missing file alone does not prevent public signature verification. |
| `given_up` | array of objects | Accepted losses grouped by kept `version`. Each `paths` value is a path sample, including affected hard-link names and indirect attributes. Empty when no affected versions were found; consult `finished` before interpreting a partial report. |
| `given_up_heads` | array of strings | Catalogs given up for pruning. Omitted when empty. Does not change `ok`. |
| `destinations` | array of objects | Results per destination, in configuration order. |

| Destination field | Type | Meaning |
|---|---|---|
| `id` | integer | Destination ID, as in `status --json`. |
| `label` | string | Destination label, as in `status --json`. |
| `kind` | string | `filesystem`, `s3` or `detached`, as in `status --json`. |
| `state` | string or null | As in `run --json`, `stored` when verification at the requested depth supports the latest recorded seal, `behind` when coverage or a publication is owed without a destination error, `absent` for a disk found away, `detached` for a destination with no path, or `failed` when the command found a destination error. Null when the command could not assess the state, for example when checks did not finish. |
| `latest_sealed_version` | integer or null | Newest version recorded as sealed there, as in `run --json` and `status --json`. This is a local catalog record, so it can appear for an absent disk or alongside a failed check. Null when there is no known seal. |
| `refused` | boolean | Whether the command could not open the destination or a repair refused to write there. |
| `reason` | string or null | Brief explanation for a refusal, a remaining problem, or a detached destination. Null where no explanation applies. Detailed errors appear on stderr. |
| `packs` | object or null | Pack check results, described below. Null when pack checks did not run there. |
| `owed_chunks` | integer or null | Chunks owed by the catalog at this destination, after repair if requested. Null when coverage could not be checked. A read-only check reports physical pack loss separately and leaves the catalog's counts as recorded. |
| `signature_warning` | string or null | Warning when a head passed the independently trusted tag but failed a signature check; null when not reported. |
| `catalog_code` | string or null | Code for `recover --exactly`. Null when no current head there was authenticated and confirmed by the catalog. |
| `catalog` | object or null | Catalog and marker results, described below. Null when those checks could not run, for example when a disk is away. |

| Pack field | Type | Meaning |
|---|---|---|
| `checked` | integer | Recorded copies whose initial check reached a definite result. |
| `read`, `size_only` | object | Integer `copies` and `bytes` for full reads at the recorded length and successful size-only comparisons, respectively. |
| `issues` | object | Pack path samples described below. |
| `repaired` | integer or null | Pack copies counted by salvage, copy or reseal. Null for a read-only check or when repair did not get to supply packs there. |

| Catalog field | Type | Meaning |
|---|---|---|
| `head` | string or null | `current`, `ahead`, `empty`, `not_this_destination`, `unknown_head`, `not_admitted` or `not_checked`. `ahead` means this catalog recognizes a head newer than its record. Null when there is no head result. |
| `generation` | integer or null | Generation of the current or recognized newer head observed by a check, or the floor on record after repair. A check can observe a recognized head above `status --json`'s `floor_generation`. Null when neither applies. |
| `checked` | integer or null | Credited publication objects whose check reached a definite result. Null when there was no credited publication to check or that check did not run. |
| `issues` | object or null | Publication and marker path samples. Null when no objects were examined. |
| `republished` | boolean or null | Whether a repair confirmed a new publication after finding a credited publication lost. Null when this was not assessed, including during read-only checks. |
| `gap` | string or null | `lost`, `unsealed`, `unpublished_since_recovery`, `unreached`, `unsettled`, `retention_pending` or `before_removal` (the newest catalog there is from before a recipient was removed) when the command found a publication gap. Null otherwise. |

Each `issues` object contains `missing`, `damaged` and `unreadable` path
samples. Paths in `issues.*.paths` name absolute filesystem paths for disk
destinations and object keys for S3 destinations. Each sample has an integer
`count`, an array `paths` with up to 100 examples ordered by path, and a
boolean `truncated` when the count exceeds the number shown. Each example
has a string `path` escaped as in text output. A string `bytes` gives the
original bytes in lowercase hexadecimal when the path is invalid UTF-8 or
its escaped spelling differs. Otherwise `bytes` is omitted.
