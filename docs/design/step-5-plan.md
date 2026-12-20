# Step 5 in commits

Prune applies retention and reclaims bytes once each destination can recover
the kept versions on its own. Apply DESIGN §6–§8 and design A D7, D12 and D13
as amended below. [Issue #44](https://github.com/nbari/backup/issues/44) ·
[Design A](design-A.md) · [Step 4](step-4-plan.md)

## Command and preflight

- `backup prune NAME` settles committed work before applying a new policy.
  With no positive rule, settle existing work only. Take the union of
  `--keep-last N`, `--keep-{hourly,daily,weekly,monthly,yearly} N` and
  `--keep-within DURATION` over completed versions. Zero or omission disables
  a count. Order by `(completed_at, version_id)` descending. Each calendar rule
  keeps the newest version in each of its N newest occupied UTC buckets, with
  ISO weeks. Sample time once. Accept a checked positive integer and suffix
  `s`, `m`, `h`, `d` or `w` (24-hour days, seven-day weeks). Include the
  cutoff and future dates. Always keep the greatest completed ID, which owns
  the active entries and scan cache.
- `--dry-run` uses one read-only SQLite snapshot and private scratch. Stream
  expired IDs and times, candidate keys and bytes by destination, repack costs,
  pins, pending work and available closure evidence. Show what the policy
  would add after settlement. Take no writer lock and open no destination.
- Take `CatalogLock` before opening the catalog (`CatalogBusy`/75, optional
  `--wait`). Each writer, including `Recorder`, holds a share until it settles.
  Split `destination::admit` and `take_tip` to pin stores, authenticate markers
  and fence tips through `open_to_read`. Get the catalog key from cache or
  derive it in memory. Require at least one configured destination and admit
  every one before catalog writes, floor changes, staging sweep, reconciliation
  or publication resume. Recheck markers and tips before persisting floors.
- Live S3 prune refuses before building either client or sending any request
  if `var_os` finds `AWS_ACCESS_KEY_ID` or `AWS_SECRET_ACCESS_KEY`, even empty.
  Never mutate the process environment. Require a private `--s3-admin-config FILE`
  for the stored host, with the same `Place` and marker. Before any request,
  require the constructed admin key ID and secret to equal the admin file's
  host values, both non-empty. The effective routine key ID obtained through
  `presign_credentials` must differ. Switch to an explicit-key constructor
  when s3m offers one. Document the invocation
  `env -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY backup prune NAME --s3-admin-config FILE`.
  Keep credentials out of the catalog and output. Use store labels.
- Routine S3 grants cover put/get/list, probe deletion under `<root>.tmp/` and
  multipart abort. Admin grants additionally cover archival deletes, version
  listing and the bucket Object Lock check. Require `GetObjectLockConfiguration`
  to show Object Lock off or explicitly unconfigured. For each destination,
  journal a random canary's exact `packs/` key in synced private staging before
  creating, reading and deleting it. Use a name outside the pack grammar,
  under `packs/<shard>/`. Test the conditional second PUT and multipart
  completion at that same key. Every preflight mutation at a destination
  names a journaled canary. Ordinary admission and enrollment use their
  existing create-only probe. Confirm absence and, for S3, require a complete,
  ungrouped `ListObjectVersions` for the canary with no versions or delete
  markers. Invalid responses and uncertain outcomes leave the journal.
  Recheck keys of uncertain creates after `STAGING_IDLE` before releasing
  them. Once current absence and version remnants are confirmed and the
  create is settled, release the journal and tell the operator how to
  remove the remnants by version ID. Refusal preserves catalog state.
- Disks use the configured path and pinned descriptor. OS policy alone can
  restrict routine disk writers to append-only access. Prune then needs access
  that lifts the restriction. A canary proves rights on its own key. A later
  denial leaves work pending.

## Scheduled retention under an R2 bucket rule (#59)

Settle first. If any disk or unversioned S3 destination had earlier prune
work, apply the policy in a later invocation, even in a backup with R2.
When only R2 had earlier work, continue if every canary passed, settlement
succeeded and each marker's pending archival keys equal the keys refused
by `ObjectLockedByBucketPolicy` in this invocation. Both sets can be empty
after a rule is lifted. A saved reason is not proof of a lock. A denial,
uncertain answer, stopped write or publication, or failed proof still
blocks the mark.

Keep the writer lock and pinned stores, not the previous deletion proofs.
The new mark checks its own inventory, repack baseline and counted coverage
outside the new retirement set. Earlier retiring copies never count; their
maps still pin encodings and wraps. The mark can only raise the barrier.
Allow two barrier publications per mark: settling the earlier one can
itself need a newer pair. Prove the resulting pair and all survivors again
before deleting packs, including retries. A pending pack keeps its barrier
until settlement. Authenticate locked old heads and pin their closures
again before sweeping; recheck pending manifests and pieces against age
and the new pins. Do not resend locked keys in the same invocation.

## Mark and retire

- Mark kept versions, entry intervals, live contents and live chunks in
  indexed scratch. An interval intersects the mark if the first kept ID at
  or after its start falls within its inclusive end or it is open. For
  marking, check counted witnesses by complete per-marker inventory sizes,
  confirm mismatches with the verify read, and check whole packs with
  `--deep`. Confirmed creates already prove their bytes. Require counted
  kept-set coverage at every destination and a checked highest catalog that
  can restore it there. Publish a baseline if needed. Check generation
  capacity for the baseline and two acknowledgments. Missing coverage
  calls for `verify --repair`.
- Select fully dead packs. Select a mixed pack at a marker if its dead
  encoding byte fraction exceeds `--min-dead-percent` (default 50) or its
  entire input length fits the remaining `--max-repack BYTES` (default 0).
  Use one allowance per invocation summed over destinations. Charge only
  candidates at or below the threshold, ordered by descending dead fraction,
  then marker and key. Unselected packs pin their dead encodings.
- Reuse checked surviving coverage or choose one encoding per needed chunk
  at each destination. Use `pack::repack` for checked whole reads when most
  bytes are needed or cheaper, and merged ranges (256 KiB gaps) otherwise.
  Check encoding digests and stream ciphertext through fresh-salted builders.
  Target 32 MiB and cap each pack at 65,536 encodings with the existing
  single-encoding overshoot bound. Use `propose_repack` and
  `write_pack_or_repack` for durable writes and conflict retry. Confirm
  replacements before marking. Require a checked alternative for each
  required encoding that could not be read.
- In one fully synced `IMMEDIATE` transaction, recheck the mark and coverage
  at each marker excluding the whole retirement set. Keep expired version
  IDs with `pruned = 1`, `completed_at = NULL` and
  `CHECK (pruned = 0 OR completed_at IS NULL)`. Preserve interval endpoints
  and ID allocation. Remove expired `UnreadRoots`, `MountPoints` and
  `HeldVersions`, then unneeded entries, cache rows, paths, link groups,
  contents and manifests, including those from stopped scans. Free encodings,
  wraps and chunks after their last pin. Keep retired keys and complete maps.
- Mark copies `retiring` with `retired_gen = catalog_gen + 1`. Fill missing
  kept holdings from the same-transaction proof, including `needs_gen` and
  counted-copy thresholds. Raise `seal_gen = max(seal_gen, retired_gen)` once
  per destination with retirements. Reserve `lose_pack_holding` for actual
  loss. Only uploaded and verified copies count, so `acked_gen >= seal_gen`
  can temporarily fail. Persist debt and the per-marker barrier even for
  retention without pack changes. Replacements survive a mark rollback.
- Reconcile stopped writes before selection. Confirm a matching pack PUT
  with a write intent before counting it, then retire it if dead. Reclaim
  known orphans after identifying their objects and checking repair and
  write pins. Leave unknown packs, conflicts and uncertain objects in place.
  A stopped first run with no completed version or head anywhere needs no
  publication barrier.

## Readers and recovery

- Publish the checked SQLite image with retiring maps and wraps. Restore
  probes a separate list of retiring holders after counted holders. Only
  counted holders enter `RestoreHolders`. Repair also tries counted locations
  before checked retiring or orphan copies, including local fallback at the
  destination with debt. Fallback contributes no holding or seal.
- In `adopt_recovered`, drop delete intents and retiring copy rows and mark
  their maps orphaned, including maps pinned by copies elsewhere. Require a
  new policy and fresh deletion evidence after recovery. Always resalt
  whole-pack transfers and writes from unrecorded finds, including after
  recovery or reattachment. Reconcile an existing write attempt at its exact
  key. For an orphaned map, repair writes fresh-salted packs only for live
  chunks the destination lacks (`plan.lacking`), leaving the old pack and
  map as fallback. A find with no such debt yields zero pack writes or counts.
- Keep readers lock-free. Restore resolves the version, files, other entries
  and target IDs in one read snapshot before asking for the mnemonic. On
  stale maps, missing packs or lazy wraps, replan unfinished content for the
  same kept version from a newer catalog. A recovered reader can stage a
  newer authenticated image with its mnemonic. Preserve staging and digest
  checks. Default recovery retries on authenticated advance from `highest`
  through `read_head` and assembly. Bound retries. Keep explicit version and
  generation requests fixed. A retired requested generation is unavailable.
  Verify rechecks pack state, generation and credit to distinguish intentional
  deletes from loss.

## Publish and delete

- Keep checked state for each marker's two latest acknowledged closures and
  pending attempts and their reuse bases. For pending prune, force publication
  past `owed_publication` until the older of two valid acknowledgments meets
  that marker's largest retirement barrier and current kept seal threshold.
  Send pieces, manifest, head, then acknowledge. Digest-check inherited pieces
  before any prune publication's head PUT. Persist that requirement for resume.
  Replace invalid or unproved closures with fresh generations.
  Preserve floors, exact `PublicationHeads` rows and recovered sibling image
  commitments. Archive head evidence on destination removal.
- Before removing older heads, authenticate both retained heads and
  digest-check their manifests and pieces once per distinct object at the
  marker per attempt. Settle pending publications before removing their heads.
  Inventory heads in order. Delete authenticated heads below the older witness,
  including siblings and abandoned PUTs, and confirm absence before pack
  deletion. Uncertain reads block dependent removal. Conclusively invalid
  heads may remain without blocking pack deletion. If a cancelled head still
  lies between the two witnesses, force one more acknowledgment so it falls
  below the retained pair. Keep cleanup pending across policy-free retries.
- Sweep manifests and pieces only when every head left is retained or pending,
  and only outside those closures and past `STAGING_IDLE`. Pin by marker,
  object family and hash, regardless of listed length. Use checked state for
  reachability and timestamped S3 or no-follow disk inventory for age. Report
  and retry cleanup deferred by age or a foreign head.
- Before dispatching a pack delete at D, recheck marker, tip, kept holdings
  and seals. Require every configured marker's valid credited generation at
  or above that copy's `retired_gen`, with two valid acknowledgments at D
  and one at each other marker. Refill holdings after coverage is restored.
  In that invocation, including any resume, prove one surviving encoding per
  affected live chunk at D outside the entire retirement set, using
  digest-checked ranges or whole packs. The survivor must be a counted copy
  that both retained images map: its copy recorded at or below the older
  retained generation at D. A survivor recorded later (a backfill or repack
  after the second head) does not count until both retained heads advance
  past it, so prune publishes before deleting instead. Deduplicate reads per attempt. Recheck
  presence of both retained closures, digest-checking them again if proved
  in an earlier invocation. A failed proof blocks deletion and invokes
  pack loss handling or catalog credit withdrawal on confirmed loss. Confirm
  failed ranges by whole-object check before recording damage. Preserve
  evidence on uncertainty. The retiring map lets repair salvage and republish.
- Commit synced delete intents before dispatch, keyed by marker, typed key
  and attempt with their barrier. Settle only on confirmed absence. Denial,
  conflict or uncertainty leaves the intent pending. Keep settled pack rows
  as `deleted` until their maps go, without pinning maps. Run and repair send
  no archival deletes. Let `edit --rm-to` give up a lost disk with pending work
  without dispatch, archiving its retirement evidence outside active work.
  Fence edits that would discard evidence. Re-enrollment checks the marker
  and floor and requires fresh proof for any new delete. Old intents remain
  inactive.
- Use `DeleteObjects` with per-key results. Confirm absence from validated
  LIST pages starting before the batch and covering its end. An inconclusive
  listing leaves work pending. On disk use descriptor-relative no-follow
  unlink, refuse nonregular obstructions and sync the parent even on an
  absent retry. Fence the tip per phase.

## Bounds

Page `write_intents`, S3 `sweep_exclusive`, inventory, `Plans::finish` and
`MapCheck`. Use indexed scratch for cursors, tokens, joins, dictionaries and
slot checks. Cap in-flight metadata, queues, workers and diagnostics. Reuse
4 MiB spools and the 256 MiB pack-body budget. Keep memory independent of
file count and the unchanged path free of additional per-file queries.

Budget inventory and confirmation LISTs by page and family, one authentication
GET per eligible old head and digest reads deduplicated within each marker
and attempt. Count closure and inherited-piece reads, mark witness reads,
dispatch proofs and repack reads separately from creates. Allow one baseline
and up to two barrier publications per mark: up to four barrier publications
when settling a previous mark and applying a new one. For 100,000 pack
deletes, batches and their absence pages cost about 200 requests plus initial
inventory and retries. Measure RSS, scratch disk, requests, bytes and time at 10⁶ entries
and 10⁵ packs before setting concurrency defaults.

## Commits

Keep `just test` green and bump `CATALOG_FORMAT` in each schema-changing commit.
Refuse older formats unchanged. Test-gate unwired helpers. Use byte paths and
`escaped_path`, functions at most 100 lines, and Linux, FreeBSD and macOS
builds. Put focused tests beside the code. Every prune delete requires a
synced intent, including the canary journal in commit 2.

1. **Select and preview retained versions.** Test rules, union, UTC and ISO
   boundaries, empty buckets, ties, clock rollback, incomplete runs, latest-ID
   protection and invalid flags. Compare state before and after dry-run.
2. **Check credentials and add store deletion and inventory.** Add the batch
   delete, LIST confirmation, no-follow unlink and timestamped inventory
   contract tests in `src/storage/contract.rs`. Test admin success, same-key
   rejection and each AWS variable alone (including empty) in a child process
   or with injected lookup. Assert refusal before any client or request.
   Test last-store denial with unchanged history, floors, credit and intents,
   temp-only grants, marker and endpoint swaps, offline and detached stores,
   enabled, suspended and unknown versioning, Object Lock, lock contention,
   stopped canaries and routine commands with no archival delete grant.
   Test both create conditions on the one journaled S3 canary and assert
   that every mutating request names it. Check destination snapshots on
   passing and refused preflights, malformed proof responses, and a late
   create that arrives after a successful retry and delete.
3. **Commit retention and retire dead packs.** Test interval ends and gaps,
   unchanged, changed, deleted and reverted files, shared chunks and wraps,
   empty files, unread roots, byte paths, hard links, cache reuse, atomic
   rollback and missing holdings. Exclude pruned IDs from history, restore
   and `hold_history`.
4. **Repack and resalt.** Test the default rewrites no pack at or below the
   threshold, shared allowance and exhaustion, byte and entry bounds,
   conflict retry, per-marker coverage, whole-set exclusion, fresh salts and
   debt-only orphan repair.
5. **Update readers and recovery.** Add fallback, snapshot selection, restore
   replan, `adopt_recovered` and recovery retry. Test lazy wrap loss, selection
   and head retirement races, and lock-free verify during deletion.
6. **Journal deletes and prove their gates.** Test forced acknowledgments,
   refusal before head PUT for same-length inherited corruption, on both
   initial send and resume. Keep older heads when the proof fails. Test lost
   state and credit, witness deduplication, both retained images, abandoned
   PUTs, late siblings, floors and marker takeback. Test shared, pending and young
   objects surviving sweep, including a lying LIST with correct GETs.
7. **Wire prune.** Repeat dry-run and credential acceptance. Restore kept
   data from each destination alone and assert pack and catalog reclamation,
   including a stopped first PUT before its copy commit. Interrupt at
   replacement, mark, acknowledgment, intent, remote delete and settlement.
   Test delayed DELETE after recovery, unauthenticated heads, late denial,
   an offline drive returning and new policy during pending work. Between
   mark and delete, run with a new file reusing a retiring-only chunk, with
   and without the destination admitted. Assert resealing and fresh proof.
   Stop after old-head removal. Without `--deep`, flip a byte in the
   replacement at unchanged length or delete it out of band. Resume and
   assert the retiring copy survives. Recover and restore from that marker
   alone with the mnemonic, then test fresh-salt repair.
   Stop after old-head removal; let a run backfill a pack holding a
   retiring-only chunk under a fresh name, then corrupt the replacement at
   unchanged length. Assert the retiring copy survives until both retained
   heads map the new pack, and restore from each retained image with D alone.
   Fail B's publication after the mark while D reaches two acknowledgments.
   Assert D keeps its copy, then recover from B and restore from D. Recover
   from a retiring image with full counted coverage and repair twice with
   zero pack creates. Assert the old pack remains as fallback until prune
   reclaims it. Test cancelled-head gap cleanup without another run and
   lost-disk removal and re-enrollment without replaying archived intents.
   Document privileged S3 use, catalog and lock access, and admin key exposure
   on the invoking host. Document the disk exception to DESIGN §8 explicitly
   (ordinary writable disks grant deletion through OS permissions).
   Replace D13's seal and mapping rules. Retiring copies never count toward
   seals, and published fallback maps and wraps may outlive their bytes. Align D12.6
   with required pack dependencies and update AGENTS.md on pruning, seals,
   fallback, whole-pack transfers, orphan search and publication retention.

Versioned and Object Lock reclamation stays with
[#39](https://github.com/nbari/backup/issues/39).
