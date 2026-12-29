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
encrypted data, so the check needs no mnemonic.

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
| `ROLLED BACK` | No head, or one below the generation on record: the destination was rolled back, or an older copy was put in its place. |
| `REPLACED` | Another head at the generation on record. |
| `NEWER` | A head of this backup that this catalog did not publish: another catalog published there (this one is stale), or someone who holds the backup's keys wrote it (see [the heads a run checks](backing-up.md#the-heads-a-run-checks)). |
| `NOT A HEAD` | Something in the place of a head that is not a head of this destination. Find out what put it there (the provider's history, where it keeps one): `run` and `verify --repair` refuse the destination, with the error of the read or of the tag, until that object is removed or the right head is back. |
| `NOT THIS DESTINATION` | Its marker is missing or another one's (two disks swapped, another disk mounted there), judged as a run does: its newest head is not compared (the check of its credited catalog and pack copies is made as for any destination). Settle the marker first: mount the right disk, or move the destination with `edit`; `verify --repair` refuses it until then. |
| `NOT CHECKED: no key cache` | There is no key cache (`NAME.wkey` in the configuration directory), so the marker could not be checked. Told once below the lines: `backup run NAME` or `backup verify NAME --repair` asks for the mnemonic and writes it, and both write to the destinations. `verify` itself writes none; the pack copies and the credited catalogs are checked without the key cache. |
| `NOT CHECKED: invalid key cache (see below)` | Something is at `NAME.wkey` and was refused: it is not a regular file, any group or other permission bit is set on it, or it is damaged or the cache of another backup. The reason is told below the lines. It has to be corrected or removed before a command that asks for the mnemonic writes it again. As for a missing cache, the pack copies and the credited catalogs are still checked. |
| `NOT CHECKED: unreadable key cache` | The key cache could not be read: a read error (which may leave unknown whether one is there); a cache only its owner can read, when another user runs the check (the owner can run it); or a cache of another user beside the owner's catalog (told with whose it is and the path to give back). |
| `NOT CHECKED` | The marker or the heads could not be read, or the head on record changed while they were looked at (a run publishing). |

Each of these but the first two makes the check fail (status 1), with what to do. A
destination that cannot be opened at all (an S3 host missing from s3m's
configuration, for example) has no line there and fails the check among its
troubles. A check takes no writer lock and asks for no mnemonic: it checks
each destination's marker, and a newer head, with the key cache. `verify
--repair` refuses such a destination as a run does, and prints the generation
on record at each destination it admitted. `run` prints the catalog generation of each destination it
supplied (`catalog generation 42`). Keep these numbers, in the log of a
scheduled run for example: `recover --at-least` takes one.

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
changed source can still supply chunks it contains unchanged. If the key cache
is missing, the repair asks for the recovery mnemonic before it starts. If chunks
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
  off record and the object stays. While no destination counts another copy
  of that pack, the catalog keeps its map as an orphan. A prune with a
  retention rule (`backup prune mybackup --keep-last N`, any rule) removes
  such an object only when its inventory of the destination is complete and
  lists the object at the length on record (a pack that was cut short or
  grew is not listed so, and stays), and only after the proof it makes
  before it deletes any pack: that the kept versions are still covered
  without it. While another destination
  still counts a copy, the map is no orphan and nothing removes the damaged
  object; once that copy is retired too, the map goes and no command knows
  the object any more: it stays until it is removed by hand. The search of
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
