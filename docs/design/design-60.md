# Carrying backups forward from 0.5.1 (#60)

## Decision

From release 0.5.1 on, a backup is carried forward, never made again:

- catalog format 48 (`OLDEST_FORMAT`, `OLDEST_RELEASE = "0.5.1"`) is the
  permanent floor; a later format is reached by migration steps;
- published heads of format 3, catalog envelopes (manifests and pieces) of
  framing version 2 and the destination marker of 0.5.1 stay readable by
  every reader that reads them today (admission, verify, prune, recovery);
- nothing earlier than 0.5.1 is supported: those catalogs and objects keep
  their refusals and `backup new`.

No format changes in this work. Production stays at 48 / 3 / 2 and
`MIGRATIONS` stays empty; every migration test uses synthetic formats
(`migrate::test_formats`, thread-local: not seen by workers or children).

## What exists (from #25)

The runner (`src/db/sqlite/migrate.rs`): writer lock, exclusive reader lock,
checked copy `NAME.db.format-N`, one transaction per step committing
`user_version` with its change, foreign-key, mark and sequence checks,
resume from the last committed format; private images for recovery
(`bring_forward_private`, checked by `catalog.check()` before adoption);
about 35 tests with synthetic steps. Frozen known-answer bytes exist for a
head of format 3, a manifest and a piece of framing 2 and the marker, but
they open a one-page image, not a catalog, and are not one store.

## Gaps, by acceptance criterion

1. Promise: missing. AGENTS.md tells the next author to raise both bounds
   and drop older fixtures; README describes only today's single format.
2. Next change adds a step: a literal test pins both bounds to 48
   (`a_catalog_of_format_45_is_refused_and_has_to_be_made_again`), which also
   fails a legitimate raise of the current format. The fixture maintenance
   (`migrate/fixture.rs` `prepare_fixtures`, `write_catalog_fixture`) deletes
   fixtures below the floor and replaces the oldest pair by rename.
3. Oldest fixture: `format-48.db` is byte-identical to the 0.5.1 tag, with
   six versions and pending prune work, but one recipient, disks only, no
   objects at its destinations and no phrase: nothing can be restored.
4. Recovery: migrates in staging and checks before installing (met), but not
   tested with a 0.5.1 publication, an added recipient, or a step that
   leaves a catalog `check()` must refuse.
5. Interruption: errors roll back and resume; a kill after a finished
   migration is tested. Kills inside a step, between commit and return,
   during the copy, and full disk are not. The first probe opens read-only
   before the reader lock; a hot rollback journal left by a kill may need a
   write before that read can succeed (to be tested, not assumed).
6. Old bytes through all readers: known-answer vectors only; no reader runs
   against a store written by 0.5.1.
7. Downgrade: refused ("Catalog format 49 is not supported ... Use a newer
   release."), no release named.

## Design points

**Floor pin.** A non-ignored test outside any override asserts
`OLDEST_FORMAT == 48`, `OLDEST_RELEASE == "0.5.1"`, `CATALOG_FORMAT >= 48`,
that the first embedded schema equals the literal
`tests/fixtures/catalog/schema-48.sql`, and that a copy of the literal
`format-48.db` opens after migration to the current format. Its inputs are
literal paths, not derived from the constants. The existing step-count
assertion keeps a raise of `CATALOG_FORMAT` without a step from compiling.
Raising both bounds fails the test.

**Fixtures are append-only.** No maintenance path removes or replaces a
fixture. The schema writer keeps refusing a changed schema at an existing
number; the catalog writer writes only a new number into an empty place and
refuses an existing one. Digests of the 0.5.1 fixtures are pinned in a test
independent of the writer.

**Downgrade names the release.** An optional `Config` row
`minimum_release`, value `N:MAJOR.MINOR.PATCH` (N the format it describes),
strictly validated and bounded. A binary that finds a marked catalog of a
format above its own reads the row in the same read, and names the release
only when the row describes that exact format; otherwise it gives today's
generic refusal. The hint never grants access and is never echoed
unvalidated. The row is written in each step's transaction (the step's
declared release) and at creation only for a format above 48: a catalog of
format 48 never carries it, so catalogs written by later releases at 48 stay
as 0.5.1 wrote them. The reader ships now; the guarantee starts with the
first release that has it (0.5.1 itself can only print the generic
refusal). Kept out of exports (Config already is).

**A bundle made by 0.5.1.** `tests/fixtures/compat/0.5.1/`, captured once by
a test-only driver run in a worktree of the tag (the driver is not
committed to the tag; its source and the recipe are committed beside the
bundle with the digests). Contents: the catalog with two active recipients
(the founding phrase and `OTHER_PHRASE`, test-only), a disk destination and
a loopback S3 destination (`mock::shared`), several versions with changed,
reverted, deleted, linked and non-UTF-8 files, pending prune work (a
retirement barrier and pending pack deletes), the local `.NAME.publish`
state, every object at both destinations (markers, heads including an older
retained one, manifests, pieces, packs), and the expected bytes and
attributes of each retained version. Never regenerated by an ordinary test.
Excluded from the crate package (`Cargo.toml` `exclude`); tests read it at
run time from `CARGO_MANIFEST_DIR`. The tag's original three catalog
fixtures stay unchanged.

**Upgrade as a working backup.** A replay helper copies the bundle into a
private temporary place (owner-only configuration, the disk objects, the S3
objects under a unique loopback prefix) and relocates only the working
copy's destination rows, never signed objects, identities or digests. Each
synthetic migration ends at the real current format (a predecessor stamp
plus a nontrivial step, as `BEHIND` does), so workers never see a fake
current format.

## Plan (each a commit: build, mutation checks, review, full suite)

A. Promise and floor: README and AGENTS.md promise; floor-pin test;
   append-only fixture maintenance; the "next release" checklist (raise
   `CATALOG_FORMAT` alone, append one step per format with its release and
   schema, test each transition and the chain from both 48 fixtures,
   classify new columns for export; at a wire change keep the old readers
   and add frozen bytes).
B. Downgrade hint: reader, writing rule in steps, synthetic tests (open,
   read-only, private, `show`, writer, foreign database, unchanged bytes).
C. Bundle: capture at the tag, recipe, digests, package exclusion, a test
   that checks the bundle's own digests and what it holds.
D. Migration and restore of the bundle: synthetic 48 -> 49 -> 50 on copies,
   every row compared (unchanged rows and the intended change), then
   restore of every retained version with each phrase compared to the
   expected bytes and attributes; recovery of the bundle's publication by
   the founder and by the added recipient with a reference, and a step that
   leaves a catalog `check()` refuses (no install, no cache, no staging
   left).
E. Working backup after upgrade: open, run, plain and deep verify, prune
   (resuming the pending work, then a retention pass), restore old and new
   versions; old heads and envelopes read by admission, verify (including
   the sibling branch), prune (retained proofs, older candidate, locked
   manifest without local state) and recovery.
F. Interruption: deterministic kills (inside a step after a page spill,
   after the number is set before commit, after commit before return,
   during a copy of more than 1,024 pages, after the copy before step one),
   in WAL and rollback journal modes, restarted through the ordinary writer
   and converging to the uninterrupted result; full disk at the copy and at
   a growing step (a page ceiling or injected write failure, never filling
   the host), then retry.

## Owner question (does not block A)

Criterion 7 cannot hold for the 0.5.1 binary already released: it prints
the generic refusal for a newer catalog. Proposed: the release-name
guarantee starts with the first release that ships the hint reader.

## Corrections after design review

**Three migration experiments, three oracles.**
1. Untouched release copy: 48 -> 49 -> 50 under synthetic formats on an
   unmodified copy of the 0.5.1 database, compared before any address edit:
   terminal format, schemas, every user row and sequence high-water marks.
   The expected result is the release listing plus a declared per-step
   transformation (never a filtered table). Expected restored bytes and
   attributes come from the capture's source history, not from a restore.
2. Working-backup rehearsal: on another copy, a test predecessor stamp and
   an observable, history-preserving step ending at the real current format,
   then the ordinary writer and workers (run, verify, prune, restore into
   empty output with no source). Old versions checked before destructive
   retention, a surviving old one and the new one after; seals, intent
   settlement and the barrier asserted, not just exit codes. At the first
   real bump, untouched 48 -> production current followed by this sequence
   becomes mandatory.
3. Frozen publication: recovery on one thread with a synthetic higher
   current, never restamping or resealing the image; assert a step ran, the
   fetched image commitment is recorded, both recipient routes work, source
   objects unchanged; a step that removes a live wrap fails at
   `catalog.check()` with nothing installed and no staging left. The
   recovered catalog is never the oracle for pending prune work or rows
   (adoption clears credit and pending work by design).

**Address map.** The capture records, per destination, the original target
(and for S3 the logical host, bucket and prefix), identity, kind, marker
identity, namespace, generations and digests, and an object-key-to-bytes
inventory; the source roots and relative names as bytes; the backup name and
recipient reference. A replay changes only targets in a disposable copy of
the live database after row comparison; it never edits a sealed image,
historical paths, inode or device observations or link groups. Recovery
reads addresses from the fetched image: a positive witness test serves the
peer at its recorded logical prefix (isolated or serialized), and a moved
source with an unavailable peer is tested apart. A run uses a separate,
controlled new source.

**Hot rollback journal (moved up, step A2).** `bring_forward` probes with a
read-only connection before the reader lock; SQLite answers
`SQLITE_READONLY_ROLLBACK` when a read-only pager finds a hot journal, so a
migration killed in rollback-journal mode can block every writer. Test it
first (a child under the real writer lock spills dirty pages, signals, is
killed; the parent enters through the ordinary writer with sidecars intact).
If restart needs a writable open, do it only under the writer and exclusive
reader locks, for a catalog already identified as ours and supported-older,
let SQLite roll back, then classify again. Never open a foreign or newer
database writable, never reset from a `.format-N` copy.

**Permitted states for F.** Inside a multi-batch copy (signal after `More`):
original unchanged, no partial final copy (a private remnant may remain).
After copy publication: the checked standalone copy exists, original usable.
Inside a step (after a spill, after `user_version` set, before commit): the
last committed number with its matching rows and schema, in WAL and DELETE.
After a commit: a committed intermediate or final format; retry never
applies a committed effect twice (non-idempotent observable steps). Full
disk: a page limit on the growing connection itself, and bounded storage or
a narrow write fault on the copy's own output; a failure on step two after
step one committed; never filling the host.

**A, corrected.** Floor test: literal `OLDEST_FORMAT == 48`,
`OLDEST_RELEASE == "0.5.1"`, independently pinned digests of the three 0.5.1
catalog fixtures, and a copy of the literal `format-48.db` brought to
`CATALOG_FORMAT` through the ordinary locked migration. A `Formats` check
used by that test and by a rehearsal: moving both bounds fails, current
without a step fails, a ceiling-only change with its step, schema and
declared transformation passes. Replace only the paired assertion in
`a_catalog_of_format_45_is_refused_and_has_to_be_made_again`, keep its
refusal. Tests that make a fresh synthetic predecessor use the current
embedded schema, not literal 48 (`migrate/tests.rs` `BEHIND`, `recover.rs`
migration test); frozen tests keep literal 48. The fixture comparison takes
an expected transformation (empty today). The `TooOld` text must not say
"reads format N only" once formats differ. Docs keep the identity-only rule
for marked catalogs from 45, the old head refusals, and access to old history
with the earlier release; "make it again" is never advice for a newer format.

**B, corrected.** Rows keyed by format: `minimum_release:N` -> `X.Y.Z`.
Classification and the lookup share one read transaction (reusing an open
one, as initialization has), in `check_catalog_format` and `migrate::older`;
only for a marked newer catalog; only from `main.Config` of the frozen
shape; the value bounded in bytes before copying, TEXT, UTF-8, no control
characters, canonical numeric triple without overflow; the message says
"the catalog reports that format N needs backup X.Y.Z or later"; any failure
of the optional lookup falls back silently to the generic refusal. We do not
emit or require the hint at 48 (a 48 with the row still opens). Stamping:
fresh databases at creation and each step's commit, with the first release
that can finish that format. Owner agreement needed that criterion 7 covers
hint-aware readers and valid future catalogs only.

**C, corrected.** Driver as a unit test in a worktree of the tag, using the
tag's helpers (`Backup::new(&[false, true])`, the mixed-history driver, the
disk/S3 retiring-copy scenario), stopping at the exact intended prune stop.
Second recipient added after an initial pack, before a later publication.
Saved: a standalone snapshot of the database; `.NAME.publish` with exact
names; both retained heads per destination plus a separate authentic third
head below the older witness with its whole closure (used only by the
candidate-removal replay); a head without slots from before the add and one
with slots after; the two destination heads of one shared generation for the
sibling case; object ages controlled by the tests, never checkout mtimes. A
capture acceptance test (listing, identities, slots and wraps, both proofs,
the older candidate, and a restore from the saved objects with the capture
directory gone) runs before the digests are frozen. Packaging: exclude only
`/tests/fixtures/compat/0.5.1/`, never read it at compile time; the replay
tests are checkout tests that fail (never pass) when the bundle is missing;
document that the crate archive does not run them. Verify the archive
inventory and build from the archive.

**E, corrected readers.** Admission authenticates the frozen tip (no
manifest decryption). Verify: a valid key cache, one sibling recovered, the
other presented above its floor with no known digest and the recovered
generation's image commitment (accepted; a mismatched control refused).
Prune: proves the pair, removes the third head, leaves both witnesses; the
locked-manifest path only in an R2 replay with a current refusal. Recovery:
founder and added recipient with reference install from the frozen store
and restore data.

**Order.** A, then A2 (hot journal) and B, then C's address map and replay
assertions written before the one-time capture, then D (untouched
migration, frozen recovery), then E, then the rest of F.
