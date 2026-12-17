# Step 4 in commits

Issue #46 publishes the catalog by native SQLite page. Recovery from one
destination must pass the same tests as the whole-file form. This plan
applies D12.1–8 below and preserves the pack rules in D3, D13 and §4.
[Design A](design-A.md) · [Issue and measurements](https://github.com/nbari/backup/issues/46)

## Decisions

### Snapshot and local state (D12.1, .3, .8)

- After recording the scan and copies, reserve g under the backup lock above
  the local counter and the admitted heads. Reservation burns g without
  creating debt. Take one checked, single-file snapshot with the SQLite
  backup API and close it before reading its bytes. Use 4 KiB native pages,
  `auto_vacuum=NONE` and no VACUUM. Compare every physical slot by number,
  including page 1, indexes, freelist and reused pages. New slots are changed
  and the image's page count accounts for shrinkage. Every key the image
  names has its wrap in the image.
- Hash the snapshot once for its whole BLAKE3 and a disk-backed stream of
  per-page BLAKE3 hashes. Compare against each D's last credited state and
  read payload for the pages selected for sealing. Compare every page buffer
  fed to the sealer, including compaction copies, with its first-pass hash.
  A mismatch aborts the publication before any head or credit for g.
  Plan once per distinct credited state. Omitting hash-keyed indexes saved
  2–8% at 4 KiB and would require rebuilding them, so keep all pages.
- Keep one immutable, self-contained state file per D for its credited
  generation and one for its pending generation. In slot order, store each
  page's hash, u32 piece index and u16 slot. Include the piece dictionary
  (sealed digest, sealed length, page count) and the closure list (manifest
  and distinct pieces with their digests and lengths). This is about 5 MiB
  at 136,000 pages. Anchor the file by its BLAKE3 in SQLite, in both the
  pending publication and the credit record that selects it. Check the exact
  file consumed against that anchor and validate its layout before using
  entries. Missing, corrupt or mismatched evidence requires a fresh full
  publication. The writer can rebuild the state by publishing fresh pieces.
- Keep `Publications` and `PublicationHeads` in SQLite. Record each D's
  pending manifest digest and length, image commitment, state-file digest,
  expected head digest and the credited generation and state digest used
  for reuse. Record these rows after the snapshot so g's publication
  bookkeeping stays out of its image. `.{name}.publish/` keeps sealed
  pieces, sealed manifests and state files. Sync the exact kept bytes before
  remote writes. Make changes through `Recorder::call` under the lock.

### Pieces, the full map and the fetch bound (D12.2, .3, .7)

- Batch selected 4 KiB pages in ascending page number into pieces of up to
  4 MiB plaintext (1,024 pages). Gaps in page numbers need no padding.
  Aligned 16 KiB blocks sent 2.1–2.3× as many compressed bytes, and one
  object per consecutive page run would multiply requests. Coalesce
  selections across distinct plans by grouping pages needed by the same
  plans. Seal each piece once per publication, keep one copy locally and
  share it with every destination that maps it.
- Use `BlobStore` and typed `ObjectKey::CatalogPiece` and
  `ObjectKey::CatalogManifest`, each carrying the BLAKE3 and length of the
  complete sealed object. Store them at `catalog-pieces/<shard>/<hash>`
  and `catalog-manifests/<shard>/<hash>` in the existing backup namespace.
  Pieces have no rows in `Chunks`, `Encodings` or `PackEntries`. Keep the
  marker and create-only rule. Only the head is named by generation.
- A piece and a manifest each has a fresh random key wrapped to the backup's
  public key in the existing zstd v2 envelope (64 KiB authenticated frames).
  Start with eight-byte magic (`backupP\0` or `backupM\0`) and format byte 1.
  Follow with a 16-byte random piece identifier, or a 16-byte marker identity
  and u64 generation for the manifest, then the ephemeral public key, wrap
  and envelope. Bind the wrap and frame context to the object kind and
  namespace, plus the piece identifier for a piece or marker identity and g
  for a manifest. Use the head's catalog-key tag to authenticate its manifest
  digest, and the manifest's piece digests to authenticate the piece bytes.
  Independent wraps preserve D12.2. Deriving object keys from the catalog key
  was the alternative. Keep the v2 known-answer contexts.
- Every manifest body has the 4 KiB page size and page count (both u32),
  whole-image BLAKE3, piece dictionary and full page map. Use big-endian
  numbers, u32 section counts and dictionary indices, u64 sealed lengths
  and u16 piece page counts. Encode the map as runs in image order, each
  with a piece index, u16 start slot and u16 count. Runs advance by count
  from page 1 and stay within consecutive slots of one piece. Require exact
  coverage, positive lengths, unique and referenced dictionary entries,
  a single mapping per live piece slot, checked extents and envelope
  finality. Cap the raw image and manifest at 1 TiB and each sealed piece
  at 5 MiB with the 4 MiB target.
- At 136,000 pages, a fresh image has about 133 dictionary entries and
  133 runs, roughly 6.7 kB raw. One measured edit can split that into
  about 4,100 runs, giving roughly 40 kB raw with the dictionary.
  Fragmentation can grow the run section to about 1.04 MiB raw (one
  eight-byte run per page), plus the piece dictionary. Measure actual
  sealed sizes as reuse accumulates.
- A generation's closure is its one manifest and the pieces it maps. Count the
  plaintext lengths and the number of distinct mapped pieces. Cap the total
  at twice the image length and twice the fresh piece count
  (`ceil(page_count / 1024)`).
  If the byte cap is exceeded, take live pages from inherited pieces less
  than half live. Repack those pages from the current snapshot. If the
  count cap is exceeded, batch the selected pages densely for that plan
  and take live pages from the smallest live sets of inherited pieces until
  the total fits. Keeping at most the fresh image's piece count in inherited
  pieces suffices, since dense batches of selected pages need at most that
  count again. Share identical batches across plans. Fresh full publication
  is for a first publication, a missing or invalid baseline, or repair.
  Every generation can be recovered independently of earlier heads and
  manifests.

### Publish, credit and repair (D12.4–6, D13)

- Create or confirm new pieces, then the manifest, then the head, and only
  then commit acknowledgment (floor, credit and state digest together).
  Inherited pieces count by their prior confirmation records. Publication
  relies on storage preserving confirmed bytes. `verify` checks their size,
  confirming a mismatch by a read, and `verify --deep` checks their stored
  bytes against the recorded digests. The same checks cover the credited
  head and manifest. A conflict leaves the foreign object in place and the
  next attempt uses a fresh generation and fresh names for conflicting pieces.
- Pack copies, holding and `VersionSeals` keep today's rules. A pack loss
  changes holding and seal thresholds for the versions affected. A run
  that observes pack damage while copying still publishes there, as today,
  and leaves the pack record for repair. Catalog credit checks the catalog
  closure with confirmation records independent of those for packs.
- Reconcile writes and `resume` before new run work. Check retained bytes
  against SQLite and, for a reusing attempt, check that the exact generation
  and state digest it was planned from are still credited and readable.
  Retry the recorded ciphertext. Missing, invalid or linked kept files
  abandon the attempt and leave the generation burned. A lost or invalid
  state file makes the next attempt fresh. An uncertain read
  holds back that D. Keep the current and pending state files. Clean up
  superseded files and unneeded kept ciphertext under the lock, and have
  `edit --rm-to` remove files for the removed D without dropping shared
  pieces still needed by another pending attempt. Keep SQLite head evidence
  independently of file cleanup, including after a head is put and its kept
  bytes are lost.
- On confirmed loss of the credited head or a closure object, repair in one
  SQLite transaction withdraws D's credit, keeps the floor, cancels every
  pending attempt at D that references a piece found lost or damaged or was
  planned from the withdrawn state, and sets a durable fresh-publication
  requirement at D. If a pending file cannot establish independence, cancel
  that attempt as well. The requirement creates debt and clears only after
  acknowledgment of a generation made entirely from fresh pieces. It also
  prevents `resume` or a newer reused publication from clearing a repair.
  Missing local evidence makes a read-only check inconclusive and repair
  requests a fresh full publication. Uncertain remote reads preserve credit.
  A marker-identified refused destination can be checked through
  `identified_store` and have credit withdrawn, with writes deferred until
  admission. Keep the lock-free credit recheck across a concurrent publish.
- Authenticate the new head format with the catalog key. It carries the
  sealed manifest length and digest and a catalog-keyed commitment to the
  image BLAKE3, shared by destinations of g. Admission compares heads
  alone, using exact SQLite evidence or the recovered generation and image
  commitment for a sibling. Keep the floor fence, normal
  `owed_publication` and `without_latest_catalog` rules with the new credit.
- Before #44 retain every credited head, manifest and mapped piece on its
  destination. At the measured churn, base pieces of a 531 MiB image could
  hit 2× after roughly 68 edits if they all stayed referenced. Compaction
  for the byte cap copies fewer live than dead bytes from each selected
  piece. Amortized across steady churn, this adds at most roughly the newly
  changed plaintext, with no periodic 190 MiB reseal. At the measured compression
  ratio, budget about 0.84 GB/year for daily edits or 20 GB/year for hourly
  edits before compaction, and roughly 1.7 GB or 40 GB respectively if
  compaction doubles the piece payload. Add the initial roughly 190 MiB
  publication, a full map per run and any repair baselines. Compaction for
  the count cap can also rewrite small, fully live pieces. Measure that
  extra payload separately.
- In #44 retain the latest and preceding credited generations and their
  mapped pieces. Pending publications pin the pieces they use. Retire older
  generations before deleting their last referenced objects. Pack retirement
  follows D13, with packs and wraps pinned while retained images need them.
  If needed, record in SQLite the generation at which a pack's map left
  the catalog. An away destination keeps what its retained images need.

### Recovery and cost

- Authenticate the marker and selected head. Read and digest-check its one
  manifest, validate the full map and both fetch caps, then group runs by piece
  in a disk-backed plan. Fetch each distinct live piece once, check its
  sealed length and digest, and open it through v2 finality and exact output
  length. Write the mapped slots into a private staging file at the image
  offsets. Check the file length, whole-image BLAKE3 and head commitment
  before its first SQLite open. Continue with the existing catalog,
  recipient, version and destination checks and `Found::unchanged` before
  installation. Use only the selected destination and write nothing there.
- Adoption clears credit at every destination and discards pending attempts
  whose kept bytes are absent on the recovered host. Preserve recorded
  floors and take the selected head as evidence for the source floor. Keep
  the selected generation and commitment to admit a late sibling for that
  image even though its manifest digest differs. The next owed publication
  starts fresh at each D.
- The 1M-file snapshot pass reads about 531 MiB. At 1–3 GiB/s that is
  about 0.2–0.6 s warm, plus per-page hashing overhead, or 0.9–1.8 s
  of cold reads at 300–600 MiB/s. The measured snapshot itself took about
  1.2 s. The usual 1,900–1,990-page edit takes two piece PUTs plus the
  manifest and head per destination before compaction. Prefer the full
  sequential hash pass to WAL or dirty-page tracking across checkpoint,
  rollback and page reuse.
- Keep plans, hashes and unbounded spools on disk. Use bounded queues and
  one piece being opened at a time. Target flat publication RSS near the
  current 55 MiB unchanged-run peak at 1M files. Recovery needs roughly
  531 MiB of **disk** for the image, plus disk-backed plan and piece scratch.
  Recovery memory stays bounded. It fetches one manifest and at most 266
  pieces with up to 1,062 MiB of plaintext at this scale, writes the
  mapped pages and makes one sequential image hash pass. Measure recovery
  time, RSS and request counts with fresh and compacted maps.

## Commits

Keep `just test` green under `warnings = "deny"`. Stage unwired modules
with `#[cfg_attr(not(test), allow(dead_code))]` as for `engine::pack`, and
remove the allowance when wired. Exercise whole-file and paged publication
through `run`, `resume` and repair until commit 6 removes the whole-file form.

1. **Name and seal catalog pieces and manifests.** Add typed digest names
   and codecs, the new tagged head and the full-map format. Test vectors,
   swapped contexts, bad runs, counts, digests and finality, and both stores'
   create-only and listing contracts. Keep the existing v2 fixtures.
2. **Record per-destination publication state.** Bump `CATALOG_FORMAT` with
   this first persisted change. Define per-D pending state, credit, the fresh
   requirement, cleanup and adoption. In pending and credited rows, a NULL
   state-file digest means whole-file. A non-NULL digest with no file means
   missing paged evidence. Verify is inconclusive and the next publication
   is fresh. Test both meanings, wrong and swapped state files, exact head
   evidence after cleanup, preserved floors and all credits cleared on
   adoption. Cover marker and layout takeback through `edit --to`, per-D
   cleanup in `edit --rm-to`, and `without_latest_catalog` against new credit.
3. **Plan and recover a catalog by page.** Add the frozen snapshot hash pass,
   full-map reuse and compaction, then assemble it in staging. Test unchanged,
   added, changed and deleted files, freelist reuse, shrink and regrowth,
   independent recovery after deleting older manifests, and both fetch
   caps, including many fully live small pieces under the byte cap.
   Flip a byte between hashing and sealing on changed and compacted pages
   and require no new head or credit.
   Run the whole-file recovery and restore cases against the paged form,
   including `Found::unchanged` before install, a bad piece or image digest,
   wrong mnemonic and local and S3 rebinding.
4. **Publish and resume catalog pages.** Test crashes after reservation,
   snapshot, intent, kept files, each piece, manifest, head, acknowledgment
   and cleanup. Check exact-byte retries, durable evidence, no premature
   credit or new debt, conflicts isolated to D, and late sibling admission
   against an unrelated head. Exercise pack damage observed during run and
   confirm publication still proceeds.
5. **Verify and repair catalog page dependencies.** Test g+1 pending when
   an inherited piece of credited g is lost or corrupt, and separately
   when only g's head is lost. In both cases test a crash after withdrawal
   and require a fresh full acknowledgment. Add the paged counterpart of
   `verify.rs`'s `a_lost_catalog_replaced_by_a_pending_publication_is_put_right`.
   With g=1 and g+1 pending at D, cancellation burns generation 2 there.
   Repair credits a fresh generation above 2. Cover missing manifests,
   uncertain reads, `--deep` same-length damage, a concurrent credit change,
   and closure checks via `identified_store` at a refused destination
   (withdraw credit and leave the destination unwritten). Recover the repair
   generation and check that pack losses remain per-version holding changes.
6. **Switch to paged catalog publication.** Run the shared acceptance suite,
   retire the old production path, update AGENTS.md and check Linux,
   FreeBSD and macOS builds. Update the publication hooks in the measurement
   script kept outside the repository. Repeat the 100k and 1M measurements
   for first, unchanged and edited runs, comparing 4 and 8 MiB targets
   with a correspondingly larger experimental sealed-piece cap. Report
   catalog size, upload bytes, requests and time, unchanged publication
   RSS, and recovery RSS and time for fresh, reused and compacted maps.
