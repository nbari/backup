# Verification and Status

## Verification

A check names each pack copy it finds gone or damaged
(`VerifyReport::lost_copies`, a `Sample`) by its object as the store names
it (`Store::object_name`: the escaped path on a disk, the name in the bucket
at S3, the destination by its label), and the command line shows the first
20 and how many more.

`verify --deep --part K/N` picks packs by `PackHash` in the same paged
pack loop as a whole check. The part rule is fixed across releases. Take
the first eight bytes of the hash as a big-endian unsigned integer. The
part is 1 plus that integer modulo N. All
destination copies use that one assignment. Inside the part, the loop
does the usual deep read. Outside it, it does the plain size check with
the same confirmation read on a size mismatch. The report counts full
reads at the recorded length (including full reads that confirm damage)
and successful size-only checks in copies and bytes. Missing, cut-short and unreadable
copies still get the usual reports. `1/1` follows the whole deep path.
Part checks are read-only and supply no repair, seal, protection or
publication credit.

`verify` compares the pinned destination marker and the selected head, and
checks the credited manifest and mapped pieces (size normally, digest with
`--deep` in every part). The head names the manifest and the manifest maps the
two images; a plausible generation or matching length alone cannot admit a
head. Compare the newest authenticated head against the floor and known
publication evidence. Floor rollback, replacement, a fork, or another writer
are not pack losses. When the newest good head is below the floor,
`format1::Destination::below_floor` looks at the exact name of the head on
record, for run, repair, prune and verify alike: other bytes there are a
replaced head, confirmed absence a rollback, and an uncertain answer is told
as such. All of them refuse. A read-only verification may report a signature warning
when a separately trusted head tag verifies; a writer may not accept it.

Read-only verification needs no recovery phrase and earns no credit. Repair
admits destinations as a writer, reporting per-destination refusals even when
other destinations succeed. If evidence changes across concurrent publication,
recheck it. An uncertain read preserves recorded credit and copies. On confirmed loss, repair requests a fresh publication without lowering the
floor. Only acknowledgement of a fresh publication clears the fresh requirement. Repair checks marker-identified destinations
it refused through `identified_store`, and defers writes there until
admission. `without_latest_catalog` checks the latest version by the seal rule.

The structured verify report has its **own schema (1)**. It distinguishes
`finished` (the check ran to the end) from `ok` (the verdict). Top-level
`writer_file` is `used`, `missing` or `unusable`. Without the file a check
uses public certificate and signature verification; an unusable file adds a
trouble. A read-only trusted-tag exception records `signature_warning` on
that destination and a trouble on the report, not a clean bill of health.
`given_up` groups path samples by affected kept version; it is not a list of
new physical losses discovered on this verify. A report that stopped after
starting still contains the available results. [Verify JSON](../verifying.md#verify-json-report)
documents the fields and their nullability.

## Status

The oldest full pack read and the count of packs never read in full come
from `PackReads` for the destination's counted and retiring copies. Only a
complete read with the expected pack hash earns a date. Read-only verify
appends hints to the locked `NAME.reads` file. Its complete header is prepared
in a private file and installed without replacement. The header identifies the
backup. A check that reads more packs
than the journal can hold favors packs with no recorded date and then packs
with the oldest recorded dates across all destinations. Verify reports how
many dates it could not queue. The journal must be a regular file owned by the
effective user. An interrupted hard-link installation can leave a second link
to that same private file under its staging name. The next admitted writer
imports bounded valid records in one transaction before clearing the records
and keeping the header. The writer moves a journal with an unrecognized
header into a private directory beside the catalog and warns with its path.
An append marks an unterminated record invalid so it remains invalid at import.
Prune imports readings after its preflight accepts the operation. A preflight
refusal leaves the queued hints for a later writer. Replaying old records keeps
the latest timestamp.

`status` (`engine::status`, `SqliteCatalog::status`) reads a catalog snapshot
under the readers' lock, and releases it before the concurrent disk space
checks. The checks share a two-second deadline and an overdue check can
outlive the report. S3 usage comes from recorded objects. The command
uses no mnemonic or scratch, and leaves the catalog and writer file
unchanged (a first reader can create the empty `{name}.read` and SQLite's
side files). Per
destination it reports holding and the seal by the
`VersionSeals` rule, unconfirmed writes, conflicts, publication credit and
pending prune deletes. It counts owed chunks only at an enrolled destination
that is not detached and does not hold the latest version, by collecting
distinct active file and attribute contents and expanding each manifest
once. At a destination that is detached or was never
enrolled all four coverage numbers are null in JSON, also where it holds the
version on record (`DestinationStatus::can_hold_records`). Ok means at least
one destination is configured, the latest completed version is sealed at
every destination, none is refused by its record alone
(`storage::refused_by_record`, the rule `Store::open` applies), no destination requires a
fresh publication, the version is not dated
more than `CLOCK_TOLERANCE` ahead of the clock, and it is not older than
`--max-age`, and it has no unread roots other than entries that vanished
between listing and lookup. The unread count and the JSON path sample
include those vanished paths, one per distinct unread root. Missing
mounts retain a separate health reason. The latest version's torn count
and path sample include both files that changed during this run's read
(state 1) and files carried from a torn read (state 3). The metadata
omission count covers entries in state 0 or 1 with an unavailable
optional observation.
`--allow-behind` leaves these reasons in place. An ok backup exits 0.
Otherwise status reports the reasons and exits 1. A floor
with no credit and no retained head, in a catalog with a recovered
publication, is told as not published since the recovery, not as a
withdrawn credit. Text output escapes control characters
(`utils::format::escaped_text`). `--json` is a versioned interface
(`JSON_SCHEMA` 3) compared whole in a test. Count timed, overdue, held and
other pending deletes locally; canary waits appear only in prune.

The catalog check reads one transaction and validates the version and
entry relations, end ordering, entry sizes, resolved paths, hard-link
contents, name kinds and allocation marks. It also checks attribute sets,
wraps and pack extents, and asks SQLite to check row constraints and
foreign references. Verification and catalog recovery use the same check.
Status schema 3 includes `given_up_paths` for the **latest** completed
version, null when there is none. A nonempty count is a health reason;
`--allow-behind` cannot waive it. `--losses` streams all affected kept
version and path pairs from the same snapshot, without changing that
verdict. `catalog` has distinct credited, floor,
pending and recovered generations and the owed and fresh booleans. Do not
infer a withdrawn credit from an empty credit alone.
Report a version affected by accepted losses as **complete except N files
given up**, never unqualified complete. Count distinct affected files,
hard-link names and indirect attributes when identifying affected paths. A
gap without a loss row is a failure, not an accepted loss.
The status report includes the latest version's scan counters and a small
sample of unread roots with their native error numbers.
