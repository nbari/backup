# Step 7: the status command

`backup status NAME [--json] [--max-age DURATION]` answers, for someone who runs
backups from cron: is the latest backup safely at every destination, and if
not, what is missing where.
[Issue #40](https://github.com/nbari/backup/issues/40) · [Step 6](step-6-plan.md)

## What it reads

- The catalog alone, opened with `SqliteCatalog::open_to_read`: it shares the
  readers' lock, refuses a catalog in an older format with the readers'
  message, and is busy (status 75) while a migration holds that lock. It takes
  no writer lock, so it answers while a run is at work and tells what that run
  has committed.
- One deferred read transaction (`SqliteCatalog::status`), so every number is
  of one committed state.
- For the backup: the catalog format, the completed and pruned versions, the
  latest completed version and when it completed.
- For each destination, in destination order, named by its number and label:
  whether it was enrolled; the newest completed version it holds
  (`HeldVersions`) and the newest sealed there (the `VersionSeals` view, the
  rule `verify` and `prune` use); whether it holds and seals the latest
  version (`version_seals`, the query `view` uses); its counted and retiring
  pack copies; pack writes on record and not confirmed, and conflicts
  (`WriteIntents`); the published catalog (credited generation, floor, a
  pending publication, a publication owed by `owed_publication`'s rule, a
  fresh publication required, a withdrawn credit, a pending prune barrier);
  and the deletes prune recorded at its marker and has not settled, with the
  reasons of those refused (`DeleteIntents`).
- Whether each credit has its evidence: the statement `verify` asks
  (`CREDITED`, through `SqliteCatalog::credited_in`) goes through
  `Destinations` once and looks up, for each destination with credit, the
  acknowledged head of that generation and state digest by the key of
  `PublicationHeads` and the publication by the key of `Publications`. A
  credit without both is what `verify` calls inconsistent publication
  evidence.
- Whether the store of a destination is refused from its record alone: a
  disk whose path may name S3 (`storage::refused_by_record`, the very rule
  `Store::open` applies). Nothing is opened to tell it.
- Whether this catalog was recovered and has not published at a destination
  since: a recovery (`adopt_recovered`) clears every credit, records the
  publication it came from (`Publications.recovered`) and clears the mark of
  every retained head, and only an acknowledged publication marks one again;
  `verify` withdrawing credit leaves the mark. So a destination with a floor,
  no credit and no retained head, in a catalog with a recovered publication,
  is told apart from one whose credit was withdrawn, with the generation it
  was recovered from (`recovered_generation`). That question goes back
  through `Publications` from the newest generation (one row per
  generation, no index on the mark), and only for a destination in that
  state.
- Where an enrolled destination that is not detached does not hold the
  latest version, what it lacks of it:
  the distinct chunks of the names no version has ended, with no counted copy
  there, and their size before compression and encryption, and what it has.
  One aggregate goes through `Chunks` once and looks up the names
  (`idx_contentchunks_chunk`, `idx_entries_active_content`) and the copies
  (`idx_encodings_chunk`, `idx_packentries_encoding`, the key of
  `PackCopies`); its subquery keeps a `LIMIT` so it runs as a co-routine,
  with no sort and no temporary table. A destination that holds the version
  costs no such scan: what it owes is nothing. Nor does one that is detached
  or was never enrolled: it holds no records, its reason says so before any
  count would, and its counts are `null`, also where a holding of the latest
  version is on record there (a recovery detaches a disk with its holdings):
  one predicate, `DestinationStatus::can_hold_records`, gates the count and
  the `0` owed of a destination that holds the version.

Every statement is in the bytecode guard of `src/db/sqlite/status/tests.rs`
(no temporary b-tree, sorter or automatic index); on the path where every
destination holds the latest version none reads `Entries`, `ContentChunks`
or `PackEntries`. Memory does not grow with the catalog: the per-destination
facts are aggregates and the refusals are the first three.

Measured on a catalog of a million entries of one chunk each in a thousand
packs (the ignored `status_at_one_million_entries`, debug build): 12 ms and
5 MiB more resident memory when both destinations hold the latest version;
2.5 s and about 1 MiB more when one lacks half of its chunks.

## The verdict

The backup is ok when there is a completed version, at least one destination
is configured, the version is sealed at every configured destination, no
destination is refused by its record alone, no destination has credit
without its evidence, no destination is owed a fresh publication, it is not
dated more than five minutes ahead of the clock, and, with `--max-age`, it
completed no longer ago than that. The reasons it is not are, in order: no
completed version; for each destination, in their order: its store refused
by its record (`Not used: destination N (disk destination #N): ` and the
words `verify` and `run` refuse it with, which say how to move it with
`edit`; the stored path is never printed), then where the latest version is
not sealed, the first of what stands in the way (detached, never enrolled,
chunks not stored there, holding not yet recorded, a pending publication, no
publication there since the catalog was recovered, a withdrawn credit, a
publication owed, and last the catalog credit below the version's seal), or
where it is sealed and a fresh publication is required, that, then a credit
without its evidence ("the catalog's record of its published catalog is
inconsistent: run `backup verify NAME`"); no destination configured; the
latest version dated ahead of the clock; the age over the limit. Trouble on record that does not stand in the way of the seal
(conflicts, refused deletes) is shown and does not change the verdict.

A fresh publication is required (`publication_fresh`) when a piece or the
manifest of the catalog published there was found missing or damaged
(`distrust_closures`) or its local evidence is lost
(`require_fresh_publication`, `invalidate_retained`). Credit stays until
`verify --repair` withdraws it, so `VersionSeals`, `view` and `verify`
still count the version sealed there; status is stricter and says not ok,
because the catalog has on record a reason to doubt that copy and cannot
tell a damaged one from lost local evidence. It clears once the next run
or `verify --repair` publishes a fresh catalog there and it is
acknowledged; until then every call reports it again, so a monitor polling
meanwhile alarms on each poll.

A latest version dated ahead of the clock has age 0 (never negative). More
than five minutes ahead (`CLOCK_TOLERANCE`) it is not ok with or without
`--max-age`: a run made while the clock was far ahead would otherwise keep
the age limit from firing until the clock reached that date.

Exit 0 when ok; 1 when not, after the full report and, last, one line per
reason, with the reasons also in the error on standard error (with `-q` the
report is left out); 1 when the backup is missing or the catalog cannot be
read, 2 on a wrong command line and 75 while a migration runs, as for every
command. In the text and the error, labels, reasons and refused deletes are
written with control characters escaped (`utils::format::escaped_text`,
the `\xNN` of `escaped_path`, backslashes kept as they are); the JSON keeps
them as serde escapes them.

## The JSON object

`--json` prints one object and nothing else on standard output, also with
`-q`, with the same exit status. On an error before the object (a missing
backup, a busy or unreadable catalog, a wrong command line) standard output
is empty. `schema` is 1; a change of a field's name or
meaning takes a new number. Numbers are JSON numbers and a fact the catalog
does not have is `null`, never left out. At a destination that is detached
or was never enrolled the four coverage numbers are `null` also where it
holds the latest version on record; an earlier build of this step gave `0`
owed there. The fields are listed in the
README; the test `the_json_object_is_the_documented_one` compares the whole
object for a catalog written row by row.

## What it does not do

- It opens no destination: it does not check that a copy is still there
  (`verify` does) or look at a head; what it tells is what the catalog has on
  record.
- It keeps no log of failed runs and adds nothing to the catalog: no format
  change.
- It takes no writer lock. It shares the readers' lock, so a migration waits
  for it as for any reader.
- It asks for no mnemonic and uses no scratch; the catalog and the key cache
  are left as they are. As the first reader it can create the empty file of
  the readers' lock (`{name}.read`, kept for the next reader), and beside a
  catalog in write-ahead-log mode `SQLite` can make the shared-memory file
  and an empty log, as for every reader.
