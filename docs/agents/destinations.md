# Destinations

`Destinations` holds configured destinations and their authenticated floors.
`DestinationAttempts` holds local acknowledgement, refresh, holding and prune
state. The acknowledgement and the floor are updated under the same writer
transaction. A saved size limit is used for reporting capacity pressure.

## Storage and Admission

The engine reaches a destination only through `BlobStore` and typed
`ObjectKey`s. The backend builds the path or object name from the key.
`ObjectKey::Pack` carries the pack's BLAKE3 digest and length. Both backends
name packs under `packs/<shard>/<hash>`. `create_spooled` checks the bytes
against the key before writing and creates or confirms the object.
`read_pack` and `check_pack` compare the whole object before it can be passed
on or counted. `get_whole_into` gives `OtherLength` when the length shows
damage and `SinkFailed` when writing to the sink fails, which says nothing
about the copy. The filesystem backend syncs the object and the directories
that give it its name. Backends pass the contract tests in
`src/storage/contract.rs`. `head`, `highest` and `list_packs` fail when they
cannot give a complete answer.
A destination string is classified by `DestinationKind::of_target`.
A store is opened under the backup's `Namespace`
(from the first 16 bytes of its backup ID); the filesystem backend never makes the
destination's own directory or the namespace in it (`new` and `edit` do), and
a missing one is a disk that is not mounted: an error for a look as for a
write, never "absent". A local destination is enrolled when it is added
(`engine::destination::enroll`: its marker names a random identity, which
the catalog records) and admitted before a run or a repair trusts its records
or writes there (`admit`: the namespace held open for the command, the marker
the one on record, the highest head fenced against the floor and raising
it, and the temporary files that stopped writes left in its `.tmp` swept,
`sweep_exclusive`); one that is refused is a failed destination, never "absent", and gains
no holding. The one exception is `run --allow-absent` (rotated disks): a disk refused
only for the typed `storage::NotMounted` (nothing at its path, or its directory with
nothing mounted on it and no entry of the namespace; never a file, a link or a
mounted volume without the namespace) is reported as `DestinationOutcome::Absent`
with its newest sealed version (`SqliteCatalog::latest_sealed`), still left out and
marked `pack_hold_dirty`; with the flag the command line fails a run when no
destination seals its version and, as without it, when another destination
failed. If no destination is attached, a live run fails before the scan
unless `--metadata-only` is set. `status --allow-behind` waives one
reason only, that a destination (enrolled, not detached) does not seal the latest
version, while the newest version it seals is recent enough and not dated more than
`CLOCK_TOLERANCE` ahead of the clock and another one seals the latest; every other
reason stands. Whether something is mounted is `utils::stat::mounted_on`: the mount
root flag on Linux (no flag is an error, never "nothing mounted"), the mount's name
and then the device against the directory above on macOS and FreeBSD. The fence is one rule, `destination::judge`, from the head's
digest, the floor and `head_evidence` alone (an image commitment once the
head is authenticated): no head or one below the floor is rolled back
(gone or replaced, and told as unknown, when the floor has no head name on
record: `FenceError::Unnamed`), another at the floor replaced, above it only a head this catalog made or of
the catalog it was recovered from. A head above the floor that this catalog
did not publish (`destination::newer_head`: another catalog, or whoever
holds the backup's keys, published there) refuses that destination like any
other refusal, and the run goes on with the others; only when no destination
is admitted and one at least was refused for such a head does `run` stop
before its scan (`ready_targets`, before the skipped-files log is reset and
the scan scratch made), record no version, publish no pack or catalog
anywhere and say why; its setup (lock, writer credential) and an attempt to admit
each destination (as far as it got: marker and head read, the S3
create-only probe) ran before. An
admitted destination's reconciliation and resumed publication can complete
before a local setup error stops the run (idempotent work the next run would
do). An object in the place of a head that is not one is refused by
admission with the error of the read or the tag; plain `verify` shows it as
`NOT A HEAD` with advice. A dry run checks local destination directory
identities for scan exclusions and reads no destination objects. `run`
reports the generation on record at each destination it supplied. Below a destination's own directory nothing is opened through a
link: a link there is not an object. Heads, catalog manifests, catalog pieces and
the destination marker are written only with `create_spooled`, which never
replaces an object (`AlreadyThere`). The format-2 marker pins the founder public keys and destination ID;
the format-4 head binds that ID, its writer term and its manifest. Its path
contains the term, salt mark and generation. A manifest or piece is named by the BLAKE3 of its
sealed bytes. Its typed key carries the hash and length
(`ObjectKey::CatalogManifest`, `ObjectKey::CatalogPiece`).

## S3

An S3 destination (`storage::s3`, on s3m-core) is a target
`s3://host/bucket/prefix`, kept in its canonical spelling, whose host is
looked up in s3m's `config.yml` (`open::config_file`; in tests the loopback
bucket `mock::shared`). It is enrolled like a disk, after
`prove_create_only` (the provider must refuse a second conditional PUT;
a completion is refused, conclusively ignored, or unknown. A proved refusal
permits archival multipart uploads only on this store and its clones this
command, for digest-named blobs longer than `PART`. An acknowledged overwrite
takes that permission away for the rest of the command, also for an upload on
its way (checked before each completion); unknown fails the proof.
Without permission, use one conditional PUT, at most `MAX_PART`.
The probe is `<root>.tmp/probe-<hex>` except at R2 below, swept at admission with
the uploads of stopped writes; the routine keys need no delete: an abort
or probe delete refused by an access denial of the keys (403 `AccessDenied`,
`error::Kind::of_denial`) ends that part of the sweep without an error, with
a debug line, while keys that are not taken, an expired token, a clock too
far off or a missing bucket stay the sweep's error, and a probe delete
answered 404 is done only when the bucket is there), proved so again when `run` or `verify
--repair` admits it, before anything is written there, and checked against the destinations on
record by its `Place` (the origin and the whole path its client sends to).
After admission in `run` or `verify --repair`, S3 requests share one
three-minute connection-outage clock per store and its clones. Ordinary server
answers clear the clock (a request-timeout answer and the diagnostic HEAD
do not). The deadline bounds starting extra attempts, not finishing them:
the last attempt can run past it. After expiry, a request already past its
ordinary tries stops retrying on a continued loss; new requests still get their
ordinary tries. A pack goes to its destinations in batches of up to four
at the same time, each drained before the next batch starts. The next
pack waits until all destinations for this one have stored it or failed,
so a retry still slows the run. The run records the version after the pack
writes. The command warns once per outage unless
`-q`, when it grants the first retry beyond the ordinary tries. Admission,
other commands and other failures keep their ordinary retry rules.
A HEAD 403 with a readable server date more than 15 minutes from the
request clock, or a `RequestTimeTooSkewed` refusal, gives clock advice
without changing the refusal's classification.
A stored target is never printed: messages name a destination by
`storage::label` (an S3 target by its canonical spelling, anything that may
name S3 by its number), and `start` refuses a value that may name S3 where
a path is taken. A destination on record that may name S3 and is not
enrolled holds no records (`holds_records`). `recover` binds to an S3
destination by its canonical target (`Binding::Remote`), probes the other S3
rows by their markers, and detaches a row as `detached-s3:<id>`; a detached
row is taken back only at a place of the kind it was.

## Cloudflare R2

`S3Store::new` tells a direct Cloudflare R2
account endpoint once, from the URL s3m sends to, never the host alias
(`storage::s3::r2::Mode`: https, standard port, the 32 hex digits of the
account followed by `.r2.cloudflarestorage.com`, only the bucket in the
path). At R2 alone, probes and the canary go under `<prefix>.tmp/<namespace>/`
(`<namespace>.tmp/` without a prefix), outside a rule on `<prefix>/`.
The `Place` checks in `new` and `edit` reserve the temporary prefix too.
`prove_create_only` accepts 409 `ObjectLockedByBucketPolicy` on the
second PUT and completion, never the first probe create. The lock refusal
does not prove the completion condition; an accepted challenge still fails.
On an archival
PUT or completion, compare the object on that refusal as on a 412: a
lost answer can leave the right bytes under a lock. Enrollment and write
admission report a locked probe as a warning unless `-q` is set.
The sweep lists uploads in both places and leaves a locked
upload or probe with a debug line, without failing or counting it.
Before a clean return as before a canary, `check_prune_bucket`
requires 403 `AccessDenied` in checked XML to both the Object Lock and
versioning reads there, never `Lock::Off`. No recorded retention passes.
At R2 `x-amz-version-id` identifies an upload on a PUT, completion or
read, including XML reads. A delete marker or a version signal on a
delete is still refused. On never-versioned stores the canary PUT refuses a version
ID. R2 deletes are final by contract: only there is the canary history
listing omitted, never the checked listing for current absence. A clean return says
deletion was not tested. R2 bucket rules are not read. A locked canary
keeps its journal (tags 11–13 instead of 8–10 for the old packs location;
refuse a mismatch), blocks a new policy and dependent pack
work, but allows independent cleanup elsewhere. A single-key lock refusal
or that code per key in a 200 delete result leaves that archival intent
pending, never confirmed. Continue dispatch and confirm only acknowledged,
absent siblings after the fence. A locked older head pins its whole catalog
closure, not packs. Pins share locked keys for
one invocation: do not resend them on another barrier pass. Report the
destination, a name and the count; the next prune proves and retries them.

## Destination Edits

A detached destination is taken back, with
its records, by `edit --to` of the disk with its marker
(`SqliteCatalog::set_destinations`). If a disk's stored path may name S3
and the disk has records, an edit that adds a destination can give up that
path only if the added path has the disk's marker (`unmoved_disk`). An
edit cannot move a destination onto another one already on record
(`no_move_onto_a_destination`).

## S3 Object Lock and Retention

Before an S3 destination is probed at enrollment, and on each write
admission after the marker and head fence, `storage::s3::lock` reads the
bucket's Object Lock configuration into that command's store. With Object
Lock on, PUT and each part carry signed SHA-256; initiation names the
algorithm and completion names each part's checksum. With no retention
on record, `403 AccessDenied` or `501 NotImplemented` allow ordinary
writes, not a conclusion that the lock is off. Other unreadable settings
refuse writes. Plain verify, recover and restore neither ask for the
bucket lock configuration nor write to a destination.

`new` and `edit --s3-retention TARGET MODE DAYS` set an S3 destination's
COMPLIANCE or GOVERNANCE retention (1–365 whole days);
`edit --clear-s3-retention TARGET` returns it to the bucket default, if any.
`Destinations` records the pair; the export leaves it out.
The setting follows its authenticated marker on a move, detachment or
reattachment unless the edit overrides it. Before probes or marker writes,
an edit fences a policy change (including a clear) against the row's floor
at the prospective location. An explicit setting needs Object Lock on and
a default in days must be of the same mode and no longer. A default in
years is used alone. An unconfirmed setting refuses writes, even probes;
prune uses the checked setting for repacks and publications.
A failed `new` names any S3 marker it left or may have left by its object
key and never sends a DELETE for it.
The mode and a date computed once per PUT or fresh multipart initiation
go on archival creates, not staging or probes. Retries preserve the date;
parts and completion do not extend it. Matching writes never change an
existing object's retention. Changing the setting owes a new publication
without replacing pending attempts or kept bytes. Resumed creates use the
currently admitted policy. `show` and `status` tell the setting on record.

## Protection Checks

`verify --protection` (`engine::verify::protection`,
`storage::s3::protection`) reads the destination records under the catalog's reader lock (no writer lock or
mnemonic), releases the catalog, then asks each enrolled S3 destination what
its storage key may do. First read the whole marker and compare it with the
pinned backup and destination identities; when that read fails for any reason no
probe is sent and the destination could not be checked. Then the bucket's
default retention (`delete::object_lock`, sharing the parser with
`delete::prune_lock`; never the lock of an object), a delete at
four distinct new names, one in each archival family (`Root::delete_probe`:
fresh, outside every grammar; never the marker), and a PUT without
`If-None-Match` at one new probe under `.tmp/`. A probe is refused only by
403 `AccessDenied` (`Kind::of_denial`), accepted only by a 2xx answer, and
anything else is a probe that could not be made. The summary
(`Protection::summary`) says what was sent and how it was answered and
draws no conclusion about the objects that are there (they were not
tried); the configured retention is told apart from the bucket default.
The PUT carries a checksum if Object Lock is on and is not tried after a
failed or denied lock read. The lock line (`lock_words`) always says that
the retention of each version is not read. Versioning is told only as
Object Lock implies it; the check sends no `GetBucketVersioning`.
Disks are not checked. A missing backup is exit 1
before any probe; otherwise it exits 1 only when a destination could not
be checked. It writes, so it is opt-in and not to be scheduled: an
accepted delete may leave a delete marker at its name on a versioned
bucket, an accepted PUT leaves a 5-byte object under `.tmp/` (locked only
where the bucket has a default retention); a request sent again after a
lost answer can leave more than one at the same name, and a request whose
answer was lost may have taken effect though it is reported as not probed
(`Protection::left_behind` says so, and that the lifecycle rules make
these eligible for removal rather than removing them).
