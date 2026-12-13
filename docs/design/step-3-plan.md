# Step 3 in commits

The plan for step 3 of design-A.md (#42, #43): the order of its commits, each of which keeps `just test` passing and the tool working end to end. The decisions at the end are taken.


Read against `docs/design/design-A.md` rev. 5 and the code at 08a4ebd.
Conventions: "cat" = `src/db/sqlite.rs`, `run` = `src/engine/run.rs`,
`verify` = `src/engine/verify.rs`, `restore` = `src/engine/restore/mod.rs`.

## The shape: one layout per catalog, switched in one commit

A catalog is refused unless it is in the current `CATALOG_FORMAT`, so no real
catalog ever holds both kinds. The two kinds coexist only in the code, and only
for commits 1–10. Each catalog records its layout (a `Config` row `layout`:
`blobs` | `packs`). Until the switch, `new` writes `blobs`, and a pack catalog
is made only by the test helper `create::new_with_layout` (cfg(test)). The
engine dispatches on the layout at three points: `run::store_and_record`,
`restore::fetch`, and `verify::check_contents`. Before the switch, the pack
path is built and tested end to end (run → verify → repair → restore → recover)
while every user still runs the blob path, so `just test` stays green.

- **The atomic point is commit 11.** `new` writes `packs`, the format is bumped,
  and no binary from then on writes a whole-file blob. Commit 12 deletes the
  blob path.
- **Can one destination hold both kinds within a run?** No. A run writes only
  its catalog's layout. A destination can still have stray `blobs/` objects
  from a catalog of an earlier format under the same namespace (same
  mnemonic). Nothing lists, counts or deletes them, because pack listing reads
  `packs/` only.

## Commits

| # | Subject | User-visible | Size |
|---|---|---|---|
| 1 | Name packs at every destination | none | ~600 |
| 2 | Record packs, their encodings, keys and writes | none (format bump) | ~1,300 |
| 3 | Build packs and write them as blobs are written | none | ~1,000 |
| 4 | Record a content as the manifest of its chunks | none (bump) | ~800 |
| 5 | Hold and seal a version by its chunks, from the version before | none (bump) | ~1,200 |
| 6 | Seal a source file into chunks | none | ~700 |
| 7 | Store the contents of a run as packs, for a pack catalog | none | ~1,500 |
| 8 | Restore files from packs | none | ~800 |
| 9 | Check the packs at each destination | none | ~1,000 |
| 10 | Repair a destination from packs | none | ~1,400 |
| 11 | **Store every new backup in packs** | yes: format bump, earlier catalogs refused, run/verify report packs | ~400 + test churn |
| 12 | Remove whole-file blobs | none | −3,000 / +400 |
| 13 | Read a changed file once | runs read new files once, torn files stored as read | ~1,000 |
| 14 | Restore by a plan per pack | faster restores, sparse zero runs | ~1,300 |
| 15 | Copy encodings into new packs for backfill, conflicts and damage | backfill and repair without the source | ~1,300 |
| 16 | Merge the partial packs of a run | fewer small packs | ~500 |
| 17 | Cut chunks with keyed FastCDC | dedup across shifted data | ~900 |

### 1. Name packs at every destination
- **Changes:** `storage/mod.rs`: `ObjectKey::Pack(PackHash, len)`; `check_encoding`
  refuses bytes whose digest is not the key; `store_pack`, `read_pack` and
  `check_pack` beside `store_blob`/`read_blob`/`check_blob` on the same
  `fetch`/`other_bytes`; `read_range` (bounded to one encoding, ≤ 4 MiB + tags);
  `BlobStore::list_packs` (fails rather than returning a part).
  `local.rs`: `packs/<ab>/<hash>` (one shard level, as D5; blobs keep two),
  `packs_under`. `s3/names.rs`: `Root::name`/`packs()`/`pack(name)`; `is_ours`
  takes packs, so sweeps and uploads cover them.
- **Old path:** untouched, purely additive.
- **Tests:** `storage/contract.rs` gains packs in `each_kind_of_object_round_trips`,
  `create_never_replaces`, `a_blob_is_only_its_encoding`, a listing of packs only
  (a stray name under `packs/` is not a pack) and ranges, run for local and the S3
  mock; `names.rs` round trip.
- **Risks:** a listing that answers "absent" on a partial page; a link below
  `packs/` read as an object.

### 2. Record packs, their encodings, keys and writes
- **Changes (cat):** new tables exactly as §3: `Recipients` (one row, the
  public key), `Keys`, `KeyWraps`, `Chunks`, `Encodings`, `Packs`, `PackEntries`,
  `PackCopies` (with `recorded_gen`), and `PackIntents` (the §3 `WriteIntents`
  for packs; renamed in 12). New functions mirror today's blob ones:
  `propose_pack(&PackProposal, dests)` (validates the map: extents from 16,
  contiguous, ending at `len`, every key with its wrap; inserts everything plus
  an intent per destination in **one** transaction); `intend_pack_write` (an
  existing pack, for a copy); `record_pack_copy(pack, dest, attempt)` (sets
  `recorded_gen = catalog_gen + 1`, calls `note_copies_changed`);
  `pack_intents(at)`; `resolve_pack_intent(Absent|Foreign)`; and
  `drop_orphan_pack`, which deletes a pack with no copy and no intent left,
  with the encodings, keys and wraps nothing else uses, in the transaction that
  drops its last intent (§4). `holds_records` and `edit.rs` cover `PackCopies`.
- **Old path:** `Files`, `BlobCopies`, `Proposals` and `WriteIntents` are
  untouched; nothing calls the new functions yet.
- **Tests first (crash, catalog level):** a proposal whose intents fail leaves
  no row; stopped after the intent → `Absent` drops the pack, its encodings, key
  and wraps but keeps `Chunks`; stopped after the put → recorded with that
  attempt only (a stale attempt is refused); recorded at A, stopped before B →
  B `Absent`, the pack stays; a `Foreign` intent keeps the pack (the conflict is
  on record); two encodings of one chunk are both kept (D6); a key shared by a
  second pack is not dropped with the first.
- **Risks:** orphan deletion must never remove a pack that has a copy at any
  destination (an unreachable one included) or any intent, intended or
  conflict. `recorded_gen` must be set in the same transaction as the copy.

### 3. Build packs and write them as blobs are written
- **Changes:** new `engine/pack.rs`: `PackBuilder` (owns a `chunk::Sealer`;
  salt plus encodings; cut at the first encoding past 32 MiB; `finish` → a
  `Spooled` and a `PackProposal`, the map re-checked against the bytes: D5
  validation). `write.rs`: `write_pack` (intent → `store_pack` → `record_pack_copy`;
  `AlreadyThere` → conflict) beside `write_blob`. `reconcile` and `look_again`
  also go through `pack_intents`, so every run and repair reconciles both kinds
  from this commit on (pack intents exist only in tests).
- **Tests first (engine level):** the stop points of 2 driven through a store
  that fails at put, after put and before record (local, and the S3 mock's
  `hook`); a retry sends the spooled bytes again and never reseals; a sealer
  error burns its sequence number.
- **Risks:** a pack whose map does not match its bytes counted toward holding;
  the memory bound. `scan_worker_count` is cores − 2 (14 here), so 14 × 37 MiB
  is about 520 MiB in memory. I would cap builders at a fixed budget (e.g.
  256 MiB, `Scratch::keeping_in_memory`) and spool past it.

### 4. Record a content as the manifest of its chunks
- **Changes (cat):** `Files` gains `size` and `chunks`, and its key columns
  become nullable, with `CHECK ((encrypted_key IS NULL) = (chunks IS NOT NULL))`.
  `ContentChunks` plus `idx_contentchunks_chunk`. `record_content(hash, size,
  manifest)` inserts the content, the `Chunks` it lacks and the manifest in
  one transaction, after the D8 checks (dense `seq`, offsets summing to `size`;
  the empty content has none). The `layout` Config row and
  `SqliteCatalog::layout()`.
- **Old path:** blob catalogs keep `chunks` NULL.
- **Tests:** malformed manifests are refused; the empty content; a one-chunk
  content whose hash equals its chunk's; reuse of a content already on record.

### 5. Hold and seal a version by its chunks, from the version before
- **Changes (cat):** `HeldVersions.seal_gen`. `VersionSeals` becomes
  `acked_gen >= max(seal_gen, rekey_gen)`, where blob catalogs write
  `seal_gen = needs_gen`. New `hold_version_by_chunks(tx, v, dests)` (see
  *Holding*), called by `record_scan` for pack catalogs instead of
  `hold_versions`. `record_pack_lost(pack, dest)` replaces
  `release_versions_with` for packs.
- **Tests:** a randomized differential test (the shape of
  `holding_agrees_with_the_definition`): random versions, copies and losses.
  The incremental holding must equal the set query and the definition, and the
  incremental `seal_gen` must be ≥ the exact one, and equal after the fallback.
  Also: a version without files; a chunk with no encoding (the MIN/NULL trap);
  a loss taking holding off in its transaction.
- **Risk (the main one):** a version recorded as held or sealed where a chunk
  is missing is a false promise of recoverability.

### 6. Seal a source file into chunks
- **Changes:** `engine/seal.rs`: `Sealing::seal_chunks(path, id, needed, pool)`
  cuts with `FixedCutter`, hashes each chunk, and sends a chunk to the run's
  `PackPool` only when `needed(hash)`. It hashes the whole content and builds
  the manifest (spooled past a bound). It records nothing; the manifest is
  returned only when the content is `id`. Each worker keeps its builder
  across files. A second request for a chunk waits during sealing and can
  take over if the first fails before the chunk is sealed (D3). A sealed
  chunk lost before its pack's claims are released sets the pool's loss flag.
- **Old path:** `seal_file` (version 2) stays for blob catalogs.
- **Tests:** a changed file gives no manifest; the in-flight set under two
  workers; a failed builder.
- **Risk:** chunks of a file that changed mid-read can already be in a proposed
  pack. That is harmless (real bytes that no content names), but such a
  manifest must never be recorded.

### 7. Store the contents of a run as packs, for a pack catalog
- **Changes (run):** `store_and_record` dispatches on the layout.
  `plan_uploads`/`plan_kept_uploads` become a plan per content. A content is
  skipped when every target holds every chunk. Otherwise each chunk a target
  lacks is copied as the whole pack from a reachable holder (digest-checked,
  once per pack per run) or, failing that, sealed from source (`seal_chunks`
  with `needed` = no recorded copy at some target still in the run, read
  when it is called; a target whose pack write fails leaves the run, so a
  chunk of that pack is not sealed again by every later file). A content not on record is sealed
  and recorded with `record_content`. Packs sealed in the run go to every
  target in the run. `Supplier` gets a pack variant. `record_scan` holds
  incrementally. `RunBackupResult.stored_blobs` → packs stored.
  The writer releases a pack's claims once its write is on record or has
  failed at every target it goes to. A pool loss fails the store phase at
  every destination of the run. The next run seals what is still missing.
- **Old path:** the blob `Supplier`, `propose`, `write_blob`.
- **Tests (pack layout):** first run, unchanged second run (no pack), dedup of
  one content in two files and of a chunk in two contents, a new destination
  backfilled by pack copy, one failing target, and stops after proposal and
  after put taken up by the next run. Port `ten_filesystem_versions_match_restore_snapshots`.
- **Risks:** dedup counts only recorded copies (never intents or what is found
  there); a content is recorded only if its id matched; a carried content whose
  chunks nothing holds leaves the target incomplete, not held.

### 8. Restore files from packs
- **Changes (restore):** `fetch` dispatches. The pack branch streams the
  manifest in order. Each encoding is read by `read_range` from recorded holders
  first, then any destination, and checked against `enc_hash` before it is
  opened. It is opened with `PackKey::open` (an LRU of unwrapped keys) and
  written sequentially; the content id is checked before `publish`, as today.
  New cat readers: `content_manifest(id)` (paged) and `encoding_sources(chunk)`.
- **Tests:** the restore fixtures parametrized by layout; a tampered pack
  fails only its files; the second destination gives what the first lacks; a
  wrong mnemonic still fails first. **One-destination recovery:**
  `recover` from B alone of a two-destination pack backup, then restore.
- **Risk:** never publish before the full-content check; a range length comes
  from the catalog, bounded by `framed_len(MAX_CHUNK_LEN)`.

### 9. Check the packs at each destination
- **The catalog check (section 3):** `verify`, and a publication before it
  seals the catalog, check what SQL constraints cannot: each chunked
  content's `ContentChunks` are dense from 0, contiguous and add up to its
  size, and their count is its `chunks`; each pack's extents are contiguous
  from 16 and end at its length; every live key has its wraps. A catalog
  that fails it is not published.
- **Changes (verify):** `check_contents` dispatches. The pack check pages
  `PackCopies` by destination (`packs_page`): size by `head`, bytes with
  `--deep`. Then it pages the owed chunks each destination lacks (chunks of
  version contents with no copy there) to count `missing`. A complete listing
  is only a hint (§4); a miss is looked at by name. `published_last` and
  `credited_publications` are unchanged. `VerifyReport` counts packs and
  chunks.
- **Tests:** ports of `a_copy_cut_short_is_found_by_its_size`,
  `a_copy_with_other_bytes_is_found_by_reading_it`, the not-mounted and
  unreadable-destination tests; a check with no lock during a run (`losses`).
- **Risk:** a check never records anything; an unreadable destination is never
  reported as empty.

### 10. Repair a destination from packs
- **Changes (verify):** for packs, `Look::lose` → `record_pack_lost`; a damaged
  or gone pack loses all its chunks there (salvage comes in 15). For each
  lacking chunk: copy the whole pack from a holder (intent → create → record);
  else take a recorded pack found in place unrecorded (digest-checked, D5 §5);
  else reseal from the sources of the latest version (`seal_chunks`), as new
  encodings (D6: the old ones stay). `hold_checked` → *Holding*, repair.
- **Tests:** ports of `a_write_stopped_after_its_put_is_taken_by_the_next_command`,
  `..._before_its_put_is_given_up`, `a_write_that_cannot_be_told_keeps_its_key`,
  `another_object_where_a_write_was_intended_is_left_as_it_is`,
  `a_blob_lost_for_good_takes_the_seal_off_its_versions` and
  `each_copy_is_on_record_before_the_next_is_written`, on packs.
- **Risks:** a pack is lost only on confirmed absence or damage borne out by a
  read; versions are held only at destinations checked in full.

### 11. Store every new backup in packs (the switch)
- **Changes:** `create.rs` writes `layout = packs`; `CATALOG_FORMAT` bump; the
  `cli/actions` output for run and verify; every engine test fixture defaults
  to packs, and tests that exist only for blob semantics (rekey, proposals)
  are deleted.
- **Tests:** the whole suite on packs, plus `scripts/test-s3-e2e.sh` run by
  hand (it is not in `just test`).
- **Risk:** none new in code. Users must make their backups again; old
  `blobs/` objects stay inert.

### 12. Remove whole-file blobs
- **Removes:** the `layout` row and dispatch; `Proposals`, the blob
  `WriteIntents`, `BlobCopies` and `Generations.rekey_gen` (and `promote`,
  `ensure_encoding_free`, `propose`, `intend_write`, `record_written_copy`,
  `hold_versions`, `release_versions_with`, `recorded_copies`,
  `wrapped_content_key`, `blob_digest`); `write_blob`, `FreshKey`;
  `seal_file`; `ObjectKey::Blob`, `BlobId`, `list_blobs` and the blob names;
  `crypto::seal_content`/`open_content`/`content_key_aad` (version 2 stays for
  `published.rs`). **Renames** `Files`→`Contents`, `file_id`→`content_id`,
  `PackIntents`→`WriteIntents`. Updates AGENTS.md's invariants per §5.
- **Risk:** a forgotten reader of a removed column. The compiler and STRICT SQL
  find most; grep `encrypted_key`.

### 13–17 (after the switch)
- **13 Read once (D8):** `admit`/`reconcile`/`resume` move before the scan
  (`ready_targets` before `scan`), so `read_file` cuts, hashes and seals in
  one pass and the upload phase only copies and reseals for backfill. Torn
  files are stored as read. Tests: torn, racy, `LinkedReads`, `--rehash`, and
  a stop mid-scan.
- **14 Restore plan (D11):** a TEMP-table plan per pack (to check: TEMP is
  writable on the `open_to_read` connection); a whole fetch above half a pack,
  else merged ranges within 256 KiB, streamed; `pwrite` at offsets; a
  descriptor budget; `ftruncate`; holes for zero chunks; one sequential hash
  read before publish. Tests: a pack fetched once per restore, out-of-order
  chunks, a trailing hole.
- **15 Repack:** a backfill takes only the encodings a target lacks, by range
  checked against `enc_hash`, into a new pack (new salt, existing `enc_id`s,
  no key); a conflict stores its encodings in another pack; a damaged pack is
  salvaged encoding by encoding (§4).
- **16 Merge** the partial packs at the end of a run (copies, no key).
- **17 FastCDC** behind `Cutter`: normalized level 2, 256 KiB/1 MiB/4 MiB,
  `gear_table`; known-answer vectors across reader fragmentations, as
  `boundaries_and_bytes_ignore_reader_fragmentation`. No format bump is needed,
  because manifests describe themselves.

## Holding, kept incrementally (§4, §6)

- **Run** (`record_scan` of v, per admitted D): if `HeldVersions(v−1, D)` exists,
  v is held iff no chunk of the contents of entries with `first_version = v`
  lacks a copy at D (one `NOT EXISTS`, stopping at the first miss). Then
  `seal_gen = max(needs_gen(v), seal_gen(v−1, D), min-recorded_gen of those
  chunks)`. Otherwise (new or returning disk, after a loss) the set query runs
  for v alone, with an exact `seal_gen`. Older versions are never recomputed by
  a run. *Change:* today `hold_versions` also holds earlier versions that a
  stopped run completed; from 7 on, only a repair does.
- **Repair** (`hold_checked`): in ascending version order at fully checked
  destinations, derived from the version before, with the set query only where
  that one is not held. After a complete repair this is one set query and
  cheap steps.
- **Loss** (`record_pack_lost`, in the loss's transaction): for each chunk of
  the pack with no other copy at D, take off D's held versions whose entries
  have a content with that chunk (`idx_contentchunks_chunk` → `idx_entries_file`
  → range delete, as `release_versions_with`). For chunks still covered, raise
  `seal_gen` of D's held versions to `max(seal_gen, new min)`. I would apply
  that to all of D's held versions: it is sound (a higher threshold only delays
  a seal until the next publication) and avoids the reverse walk.

## Where the design is silent or contradicts the code, and what I'd decide

1. **The seal rule:** the code (`VersionSeals`, `rekey_gen`) has no per-copy
   generation. It relies on a re-written blob being byte-identical under the
   same key. A resealed chunk lands in a new pack that no credited catalog
   describes, so `recorded_gen`/`seal_gen` must arrive with `PackCopies` (2, 5),
   not later.
2. **D9 stages a manifest in a TEMP table,** but every catalog call goes through
   an r2d2 pool (`Recorder::call`), so a TEMP table does not survive between
   calls. *Decide:* spool the manifest (memory, then `Scratch`) and record it
   in one transaction at the file's end (4, 6).
3. **D8 read-once vs today's order:** the scan runs before `ready_targets`. For
   the scan to seal and decide backfill reads, admission must move first (13).
   Until then, two reads, as in step 2.
4. **§4 has a run hold earlier versions only via the derivation;** the code
   holds every completed version. *Decide:* as in *Holding*, and say so in the
   release notes.
5. **The pack memory budget:** D5's workers × 37 MiB is unbounded in
   `scan_worker_count` (≤ 255). *Decide:* a fixed budget, spooling past it (3).
6. **Shards:** local blobs are `ab/cd/id` and D5 packs `packs/<ab>/<hash>`.
   *Decide:* one level for packs on both backends.
7. **A conflict before 15:** §4 wants the encodings repacked. Until then the
   next run reseals the chunks, which gives a new pack and so a new name (the
   salt). Correct, at the cost of a read.
8. **§3 is stale for 2c's tables** (`UnreadRoots`/`MountPoints` are keyed by
   path BLOB in the code; `Entries.link_group` is `kind = 'file'`). Leave them.
   §3's `Contents`/`content_id` and `WriteIntents(pack_id)` are reached in 12.
9. **`Keys.kind = 'catalog'`** has no user until step 4. Step 3 publishes the
   catalog whole with version 2 (D4), and the pack wraps travel inside it, so
   `recover` needs no change beyond its tests (`blocked_blob` uses
   `testing::blob_path`).
10. **AGENTS.md's** "no workflow holds a blob whole" is false for in-memory
    packs. Restate it per §5 in 12.
11. Until commits 13 and 15, `copy_chunk` holds the chunk claim while it
    copies a whole pack under the writer lock. The writer waits for the copy,
    and builders can stall behind a full queue until it finishes.
12. **Prune:** Manifests commit during the scan and may survive without a
    version that references them. Reading the same content again finds it
    `AlreadyOnRecord`. Prune collects these contents when no retained version
    references them.
