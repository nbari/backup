# Phase A — the data model of chunks, packs and entries

Revision 5, 2026-12-10. Answers part 2 of review 162
as revision 4 answered review 161 (the earlier revisions are not kept here).

Status (2026-12-12, branch sandbox): step 1 of Phase B (#52, one format),
step 2a and step 2b are built (4aa801c, 44ac53f; b5aae97, c95de0c,
14990e8). Step 2c is built, which closes #37: unread roots and what they
carry, mount points and `--accept-unmounted` (54004b6 to 85ef216), hardlink
groups and their restore (f956cb3, 6a99193, 9fd0829), a file of several
names read once in a run (76408eb, c598131), the entry of a source and of
`/` (d6d7086), `--ignore-inode` and `--ignore-ctime` with FAT detection and
the volume identity (0dff9da, 80bbf26), and a version recorded a directory
at a time (dff6351).

Steps 3, 4 and 5 are built (§6). Prune is built as of 060712a. Versioned
and Object Lock reclamation remains #39, and #25 comes last.

The design covers #37 (entries, attributes, stat cache), #42 (FastCDC
chunks and manifests), #43 (packs), #46 (incremental catalog publication),
#52 (ids as bytes), and makes room for #55 (several encodings of a chunk),
#45 (several recipients) and #44 (prune), so the catalog is reshaped once.

Ground rule (user, 2026-12-10): backup is a prototype, nothing is kept for
real. No migration, no old format kept readable, no old blob version read.
Each step of Phase B is a plain format bump. #25 comes last.

Every invariant AGENTS.md lists stays; §5 restates the ones whose unit
changes. The durable order of a write is unchanged: proposal (immutable map
and wraps) → intent with its attempt → create or compare → the commit of that
exact attempt, which alone gives copy credit.

## 1. In one paragraph

A file's content is cut into **chunks** (keyed FastCDC). Each chunk is
compressed and sealed on its own into an **encoding**, under a key derived from
the **pack key** of the pack it is first sealed for and a sequence number used
once. Encodings are written into **packs** of about 32 MiB, named by the
BLAKE3 of their bytes. The pack is what is stored, copied and checked at a
destination; an encoding is read by a range of its pack, and can be copied
into another pack without any key. A **content** is an ordered list of chunks
and the keyed digest of all of them. The tree of a version is a set of
**entries** (file, directory, symlink, special file) with their attributes; a
separate **stat cache** says which files need reading. The catalog is
published to each destination through the same pack path, so a run that
changed little publishes little (#46).

## 2. Decisions

### D1. Chunking: keyed FastCDC, 256 KiB / 1 MiB / 4 MiB

- FastCDC with normalized chunking (level 2) over the plain bytes of the file:
  min 256 KiB, average 1 MiB, max 4 MiB. A file shorter than the minimum is one
  chunk; an empty file has no chunk (its content is the empty content, D7).
- Keyed: `derive_key("backup gear table v1", naming_key)` gives 32 bytes.
  The plain BLAKE3 XOF of those 32 bytes gives 2,048 bytes, read as 256
  little-endian `u64` words. Unkeyed CDC lets whoever sees chunk lengths
  fingerprint known files by their sequence of lengths.
- The cutter, masks, normalization, end-of-file rule and table expansion are
  the project's own code, fixed by the format, with known-answer vectors that
  are checked for several reader buffer sizes on Linux, FreeBSD and macOS.
- Keyed boundaries are a mitigation, not a guarantee. What the store still
  learns: every pack's size at upload (a one-encoding pack gives its encoding
  length away), and, from ranges, encoding offsets and lengths and which are
  read together, by a restore, a backfill or a salvage, and how often a pack
  is read. Compression blurs cut points and reveals compressibility. A
  restore that needs most of a pack fetches it whole (D11) and a deep check
  reads packs whole. A store that can also get chosen data into the backup can
  recover parameters of keyed gear chunkers from observed lengths (Alexeev,
  Percival, Zhang, ePrint 2025/532; the results are scheme-specific).
- Memory: one chunk (≤ 4 MiB) and its encoding per worker.
- 1 MiB is a middle choice (restic 512 KiB/1 MiB/8 MiB, borg 512 KiB/2 MiB/
  8 MiB, kopia 4 MiB average).

### D2. Ids: keyed BLAKE3, stored as 32 bytes (#52)

- `chunk hash = BLAKE3-keyed(naming_key, chunk bytes)`, `content hash =
  BLAKE3-keyed(naming_key, whole content)`. A one-chunk content has the same
  hash as its chunk, in two typed roles.
- Every hash, digest and key column is `BLOB CHECK (length(x) = 32)`. Hex only
  where text is needed (object names, output), converted in one place. SQLite
  integer ids never leave the catalog (never in a key derivation, an AAD or a
  name).

### D3. Keys: a random key per pack, a chunk key per sealing

- Each pack builder draws a random 32-byte **pack key**, owned by that builder
  alone, in memory only (zeroized), wrapped to every recipient (D10) when the
  pack is proposed.
- Each encoding the builder seals gets the next **sequence number** of that
  key (0, 1, 2, …), and its key is
  `BLAKE3-keyed(pack_key, "backup chunk key v1" ‖ seq as 8 bytes LE)`.
  A sequence number is used once per pack key, whatever is sealed with it, so
  a key never seals two plaintexts: not the same chunk twice, not two
  representations of it (review, High: two zstd outputs of one chunk differ).
  The single-use-key STREAM construction stays sound by construction, not by
  the determinism of the compressor.
- The encoding records `(key_id, seq)`, not the pack it first went into: a
  repack copies encodings byte for byte into a new pack without opening
  their keys. A repacked encoding keeps its key and sequence number. Prune
  uses the catalog key to authenticate markers and heads.
- The builder dedups within its pack, and the builders of one run share a set
  of chunk hashes in flight, so one run seals a chunk once (a second request
  waits for the first encoding, and seals the chunk itself if that builder
  fails). A cancelled builder's key is dropped with its pack (nothing sealed
  under it is recorded).
- Conditions, written into the code: the builder and its key are not
  clonable; the sequence number is taken before the first AEAD call, burned
  on error, checked against overflow, never reset; a raw pack key is never
  written anywhere, only its wraps; a stored ciphertext is retried as bytes,
  never sealed again under the same key. Merging partial packs moves
  encodings with their `(key_id, seq)` and wraps unchanged.
- Each wrap of a pack key has its own associated data: `"backup pack key v1"
  ‖ key identifier (16 random bytes, stored in Keys)`, a different label per
  key kind, so a pack-key wrap
  cannot be taken for a content-key wrap or for another key's.
- Why not a key per chunk (review 159, both): ≈ 10^6 X25519 agreements and
  93 bytes of catalog per TB for no gain; a pack-key disclosure exposes only
  the encodings sealed under it.

### D4. Encoding format: blob version 3, for chunks only

- `version (3) ‖ codec ‖ frames`, frames as blob version 2 (64 KiB, STREAM,
  nonce = counter ‖ last flag), associated data `chunk hash (32 bytes) ‖
  version ‖ codec`. The codec is decided before sealing: zstd level 3 (window
  ≤ 4 MiB, the whole chunk), or raw when zstd does not make the chunk
  smaller. The codec is in `Encodings` too.
- The opener refuses output beyond the chunk's recorded size and a zstd frame
  that declares more; it checks AEAD finality, the end of the decoder, the
  exact length and the keyed chunk hash.
- One length: `enc_len` is the encoding's byte length; its plain BLAKE3 is
  `enc_hash`, so a copy, a range or a repack is checked without a key.
- Blob version 1 is gone; **version 2 stays for the published catalog only**
  (it is streamed and not bounded by a chunk size, D12). Whole-file blobs of
  version 2 for contents go with step 3.

### D5. Packs

- A pack is 16 random bytes (its salt) followed by the concatenation of its
  encodings: no other header, no inner index. The salt is covered by the
  pack's digest, so two packs never share a name by accident, and a repack of
  a single encoding (a repair without plaintext or another encoding) still
  gets a new name next to a conflict (review 160, High). The catalog is the truth of a pack's map (`PackEntries`). An inner
  index could not go out of step (a pack is immutable), but it would recover
  a bag of chunks without names: trees and manifests live only in the
  catalog, which is published everywhere (D12). Revisit only if the recovery
  contract grows to "packs without any catalog".
- Target 32 MiB, cut at the first encoding that passes it; a pack is at most
  32 MiB + one encoding (< 37 MiB), one PUT at S3 (part size 128 MiB).
- Name: `packs/<ab>/<hash>`, `hash` = plain BLAKE3 of the pack bytes (hex). A
  late write can only put the same bytes there; create-only and reconcile stay
  as for today's blobs.
- Built in memory up to its size (workers × 37 MiB), spooled only beyond a
  memory budget, so a pack is normally written once locally (to the
  destination), not twice. Finished packs waiting for a slow destination are a
  bounded queue: a full queue stops the builders, so the bound holds.
- At the end of a run, a best-effort merge places whole partial packs in
  first-fit decreasing size order, up to 32 MiB and 65,536 encodings per
  merged pack. Originals are never split. Encodings are copied and checked
  without opening their keys. If a batch fails, the remaining originals are
  checked and sent whole.
- Validated before its proposal is recorded: extents start at 16 (after the
  salt), are contiguous and non-overlapping, end at the pack length; every encoding's
  length and hash match the bytes; every key has its wraps.

### D6. Several encodings of a chunk; no rekey (#55)

- A chunk may have several encodings (different pack keys), each recorded once
  and never replaced. A chunk that no reachable destination can give is sealed
  again as a new encoding; the old ones stay for the destinations and the
  published catalogs that have them. `Proposals`' replacement rule,
  `rekey_gen` and the refusals to seal again go.
- A destination holds a chunk when a pack with an encoding of it has a
  counted copy there. Restore opens the encoding with its recorded key.

### D7. Entries (#37) and the empty content

- `Entries` replaces `FileNames`: a name in a directory (`path_id`, `name`)
  over an interval of versions, with `kind` (file, dir, symlink, fifo, socket,
  char, block), and the attributes a restore applies: `mode`, `uid`, `gid`,
  `mtime_sec` and `mtime_nsec` (apart: nanoseconds in an i64 end in 2262;
  built in 2b), `birthtime_sec`/`birthtime_nsec` (macOS, FreeBSD; NULL
  elsewhere), `target`
  (symlink bytes), `rdev_major`/`rdev_minor` (devices), `xattrs_id` (NULL until
  extended attributes are captured; the column is there so the table is shaped
  once).
- `mode` is the permission bits (`st_mode & 07777`, `CHECK (mode BETWEEN 0
  AND 4095)`); the file type is `kind` (review 161, 5).
- **Every file has a content**, an empty file the one canonical empty content
  (the keyed hash of nothing, no chunks): no file can count as held with bytes
  missing (review, High). `Contents.size` is the restored length. In step 2 a
  content is still a whole-file blob, the empty one included: it keeps its
  blob there, and step 3 makes it chunk-less (review 161, 6).
- A source root has an entry of its own for its attributes, keyed by its
  **own** full path (`path_id`) and the empty name, so two configured roots
  never share a key (review 162, Low; keying by the parent and an empty name
  would give siblings one key).
- A new entry row starts when anything a restore applies changes (content,
  mode, owner, times, target, kind, hardlink group). The stat fields used to
  decide whether to read a file are not in `Entries` (D8).
- `first_version` and `last_version` keep naming versions after a prune: a
  pruned version stays a row of `Versions`, marked pruned, so an interval that
  spans it is not rewritten (review 160 G).
- Hardlinks: a **hardlink group** (`link_group`) is a number allotted once,
  never reused, that in any one version names exactly one set of names of one
  inode. It is built during the scan from consistent observations: names with
  one `(dev, ino)` and `nlink > 1` whose content and shared attributes agree.
  An inconsistent observation (two names read on either side of a rewrite, an
  inode reused during the walk) splits the group; on a split at most one part
  keeps the number, the others get new ones (so their rows change). Restore
  links a name only to a member of its own group already restored and
  checked, and only when that member's content and shared attributes equal
  its own (a guard against a wrong row); fd-relative; and writes separate
  files when linking fails (another filesystem). Directories are never linked.
  A group needs two names in the backup: a file with `nlink > 1` and one name
  in it has no group (links outside come and go). Sets that meet in one
  version under different numbers keep one only if no other set of the
  version claims it. Restore over an existing tree unlinks its temporary
  name when the `rename` finds the target already that inode (review 161, 7).
- Within a run, a second name of an inode reuses the first name's read only
  when **both** the first name's observation (before its read) and the second
  name's are not racy, the first read was not torn, and the two `fstat`s agree
  (dev, ino, size, mtime, ctime) with the shared attributes (review 162,
  Medium: a second name observed old enough after the first was read inside
  one coarse tick could otherwise inherit bytes changed within that tick).
  Otherwise the second name is read on its own; when the two reads differ, or
  equality cannot be established, they are separate files, not a group.
- Torn: a file whose `fstat` on the open descriptor before and after the read
  differs (size, mtime, ctime), or whose read length is not the size seen, is
  stored as read (from step 3; in step 2, which reads twice, as the two reads
  agree, see D8), its entry flagged `torn`, reported, and read again next run
  whatever the stat cache says (independently of `racy`). A writer through a
  shared mapping (`mmap`) changes bytes without always moving mtime promptly:
  documented, with `--rehash` as the answer.
- Out of scope for now, with room left: xattrs, ACLs, BSD/macOS file flags,
  owner names (numbers only, as `tar --numeric-owner`), atime. macOS dataless
  files (`SF_DATALESS`, cloud placeholders that a read would download) are
  recognized, skipped and reported by default; a path skipped by policy is
  counted apart and does not make a version incomplete. Sources are opened
  with `O_NOATIME` where the caller may. Restore applies recorded attributes
  to a directory it creates, not to one that was already in `--into`, unless
  `--overwrite`; sockets are recorded, not restored (review 161, 8).

### D8. The stat cache and change detection

- A separate table, `StatCache(entry_id → size, mtime_ns, ctime_ns, ino, dev,
  nlink, racy)`, latest observation only: scan evidence never splits an
  entry's interval and never goes stale inside it. A row is written only when
  it differs from what is there, and deleted with the entry's interval end.
  `ino` and `dev` are unsigned 64-bit values stored bit-cast.
- **Commit boundary** (review 160, High): the scan's observations are staged
  and written in the transaction that records the version (`record_scan`),
  with the entries they describe. A stopped scan leaves no new version or
  cache observations. Manifests commit during the scan, before the version.
  A manifest can be on record without a version that references it. The next
  read of that content finds it `AlreadyOnRecord`. A manifest is checked
  (row count against `Contents.chunks`, dense sequence numbers, offsets that
  sum to the size, the empty content) before it is recorded, so a malformed
  one never counts toward a holding.
- A file is read when: its kind changed, or `size`, `mtime_ns`,
  `ctime_ns` or `ino` differ from the cache, or the cache says `racy` or the
  entry is `torn`, or `run --rehash`, or a destination of this run lacks a
  chunk of its content that no reachable destination can give (rotating
  disks, D6 and §4 Backfill). `dev` is compared too (review 162, High: a clone
  of a volume mounted where the original was shows the same inode, size and
  nanosecond times with other bytes; a remount under another device number
  costs one full read). **No source-root identity by default** (review
  161, 1): `f_fsid` follows `st_dev` on macOS and XFS and differs per btrfs or
  ZFS snapshot, so it would drop the cache on a reboot or on every run from a
  fresh snapshot, while a nanosecond ctime already tells another filesystem
  apart. It is compared only where ctime is not evidence (`--ignore-ctime`,
  filesystems without one such as FAT and exFAT): there the volume identity
  (the volume UUID on macOS through `getattrlist`, `f_fsid` elsewhere; zero
  is unknown, and unknown never invalidates) is recorded with each mount
  point (`MountPoints`).
  `--ignore-inode` and `--ignore-ctime` exist for filesystems that invent
  inodes and for a `chown -R`; their weaker guarantee is documented. A cache
  row written by a run that ignored a field keeps that run's observation but
  is marked `weak` (which fields were not compared); a run that compares a
  field the row was not checked on reads the file (review 162, Medium: a
  weak hit must not look fully checked later).
- An attribute-only change is a read in practice: `chmod` and `chown` move
  ctime and `touch` moves mtime, so the default signature changes and the file
  is read; its content id is then the one on record and its blob or chunks are
  reused, and only the entry row changes (review 162, Low).
- Racy: an observation whose mtime **or** ctime is not at least 3 s before the
  clock read just before that file's own `fstat` is cached as `racy`, and the
  next run reads the file again (3 s covers FAT's 2 s, HFS+, UFS and the
  coarse Linux clock, with room for the lag of the clock that stamps the file,
  review 161, 10; a per-file clock keeps a long first run from marking every file
  it took hours to reach). A file dated in the future is racy every run; the
  count of racy files is reported. NFS attribute caching, server clock skew
  and a clock stepped back defeat any client-side rule: such sources need
  `--rehash` (documented), and a missed version is not repaired by a later
  rehash.
- The signature cached is the one from before the read, on the opened
  descriptor (no-follow open, path identity rechecked), never a later one.
- **Unread paths** (review 160, Medium; review 161, 3): a path that could not be
  read or traversed this run (permissions, an I/O error, a vanished directory)
  is not taken for deleted: its previous entry is carried into the version
  unchanged. What was not read is a per-version table, `UnreadRoots(version,
  path_id, name, subtree, reason)`; an entry is unread in a version when a
  root of that version covers it, so an interval is never split for it and a
  new path that could not be read needs no row. `Versions.unread_roots`
  counts them (a version with none covers its sources). **Confirmed
  absence**, the only thing that ends an interval: the parent's listing ran
  to its end without error and did not have the name (for a configured file,
  `lstat` says it is not there). The walker attributes every error to a
  directory; an error it cannot place closes nothing in that run (today's
  `close_missing_files`) and records a source-wide unread root (the source
  root, `subtree`, the reason), so the version never reports zero unread
  paths when something went unread (review 162, Medium). A read that was
  needed only for a backfill and failed changes nothing.
- A directory that a complete listing of its parent shows as another kind
  now (a file, a link) is confirmed replaced: its entry and **every entry
  below it** end, and the new kind starts (review 162, Medium; the parent rule
  alone ends only the directory's own name).
- A path an ignore rule now excludes is not unread: it is excluded on
  purpose, and its entries end in the version (the user asked). Unread and
  excluded stay apart in the report.
- **Mount points** (review 161, 2; review 162, High): each directory the walk
  finds to be a mount point, roots included, is recorded (`MountPoints`), with
  what is mounted there: its `st_dev` and, where known, its volume identity.
  A mount point is a directory whose `st_dev` differs from its parent's or,
  where the system tells, the root of a mount on the same device (a bind
  mount): Linux `statx` `STATX_ATTR_MOUNT_ROOT`; FreeBSD and macOS `statfs`
  `f_mntonname` equal to the path. A recorded mount point that is now a plain
  directory of its parent is unread, not empty: its entries are carried and
  it is an unread root, reported, until the user confirms with `run
  --accept-unmounted <path>` (the name is settled in step 2c). Another thing
  mounted there (another `st_dev`, or another volume identity where both are
  known) costs a read of what is below it: the cache rows below compare `dev`
  already (built in 2b); a same-device bind of another directory shows other
  inodes, which the signature compares. Where the system cannot tell a mount
  root and the device is the same, a vanished bind mount looks like the
  directory under it: documented, with `--rehash` and the unread report as
  the answer.
- **A read that contradicts the cache** (review 161, 4): a file the cache took as
  unchanged whose bytes, read for another reason (a seal for a destination),
  are not the content on record is left out of the version, an unread path of
  this run, and its cache row is made `racy` in the version's transaction, so
  the next run reads it (built in step 2a: `ScanRecord::read_again`). In step
  2 a new or changed file is read twice (hash, then seal): the content
  recorded is the one both reads agree on, the signature cached is the `fstat`
  from before the hash read, and a seal read that does not reproduce the id
  does the same as above.
- **Cost of an unchanged file** (review 161, 9): no write and almost no query.
  Step 2c compares a directory at a time: its active entries and cache rows
  are loaded once, diffed against the listing, and only what differs, and
  what is confirmed absent, is staged for the version's transaction (the
  per-directory listing is what confirmed absence needs anyway). Step 2a asks
  per file and writes nothing for a file seen as it was.
- Read once: a new or changed file is cut, hashed and sealed in one pass, from
  step 3 on (with whole-file blob version 2, the content hash is needed before
  the first frame, so step 2 still reads such a file twice; both reviews).

### D9. Manifests

- `ContentChunks(content_id, seq, chunk_id, offset)` rows, ordered by the key
  (restore streams them), reverse-indexed by chunk (loss, repair, prune). The
  offset is checked against the sizes and lets chunks be written out of order.
- A content's hash is known only at its end: its manifest is staged in a
  temporary table as it is produced and moved under its content row when the
  file ends (a 10 TB file never holds its manifest in memory).
- Bound, stated: a large file that changes a little gets a whole new manifest
  each version (a 100 GB image changed daily: ≈ 10^5 rows per version). If the
  measurement in §6 says that dominates, a two-level manifest (segments of
  ≈ 256 chunks cut on chunk-hash bits, shared across versions) is the next
  step; it is not in the first schema.

### D10. Recipients (#45): normalization now, the feature later

- `Recipients(recipient_id, public_key)` with one row, and `KeyWraps(key_id,
  recipient_id, …)`. This is normalization, not the whole of #45: a second
  recipient also needs the naming and catalog keys (it cannot check a chunk
  hash or a tag without them), their delivery outside the catalog, and a
  re-wrap of every pack key with a private key (≈ 32 000 wraps per TB). #45
  will specify that; nothing here forecloses it.

### D11. Restore plans per pack

- A restore collects the encodings it needs into a temporary table (a plan
  for 10^7 chunks is not held in memory), groups them by pack, orders packs
  so that files complete early, and fetches a pack whole when it needs more
  than half of it, otherwise ranges merged when the gap is small (a tunable,
  256 KiB to start). Range reads are streamed, never returned whole. Each
  chunk is written at its offset in its staged file; staged files are under a
  descriptor budget (a file is closed and reopened when the budget is
  reached); each file's exact length is set (`ftruncate`), so a trailing hole
  is restored; completed chunks are tracked; the content hash is checked by
  one sequential read before the file is published. One pack is fetched once
  per restore, not once per file.
- All-zero chunks are written as holes when the target filesystem supports
  it (zero runs restore sparse; the source's exact hole layout needs
  per-file extents, which are not recorded).
- Directories get their final mode and times after their children; ownership
  before permissions; no-follow everywhere. Metadata that cannot be applied
  (not root, unsupported) is reported.

### D12. Publishing the catalog incrementally (#46): requirements now, the format at step 4

Both round-2 reviews measured revision 2's 1 MiB page ranges: a run that adds
0.01 % of the data changes 45 % of them (review 160 A; a second review: 128 of 129),
because every new hash, content, pack and entry lands on a random leaf of an
index. The direction is **page grain**: the snapshot (SQLite backup API, which
keeps page positions; the catalog is never `VACUUM`ed) is published as the
pages that changed since the generation the destination was last credited
with (4–16 KiB pieces; 0.4 % changed at 4 KiB in the same measurement), with
a full page table every so often; keeping the hash-keyed indexes out of what
is published and rebuilding them at recovery is the second lever (48 % of the
changed pages). The format is fixed at step 4, after that measurement is
repeated on real catalogs. Whatever it is, it meets these requirements:

1. **A frozen snapshot boundary.** The snapshot describes the catalog as it was
   when it was taken; the generation is taken before the snapshot and the
   publication's own bookkeeping (what pieces exist where, which generation
   is pending) is kept outside the image it describes, so publishing never
   creates publication debt of its own.
2. **Per destination.** What a generation needs at D is a manifest for D
   (`Publications` gains a row per destination), sealed with the version 2
   envelope and its own wrap, readable before the database is opened, and
   carrying the digest of the whole snapshot, checked before it is opened as a
   database.
3. **Catalog pieces are not data chunks.** They are not rows of `Chunks`,
   `Encodings` or `PackEntries`; the manifest describes them, and a small local
   page-hash file per destination (rebuildable; missing means publish in full)
   says what D already has. Each pack key the manifest names has its wrap in
   it.
4. **Credit and seals.** D is credited with g once the catalog publication
   is confirmed: pieces, manifest, head, then acknowledgment. The image can
   describe versions that D cannot restore by itself. The holding and
   seal rules (§4, D13) say which versions D can recover alone. When
   `verify --repair` confirms loss of a credited catalog object, it
   withdraws the credit and leaves the floor, then publishes again.
5. **Resumable.** What is kept locally is the sealed pieces and manifest, not a
   snapshot to seal again (the digests on record must keep matching); a
   resumed publication settles without a new debt; crashes at each boundary
   are tested.
6. **Retention (built, #44).** Each destination retains its two latest
   acknowledged catalogs with their manifests and pieces. Prune checks
   both closures before deleting older authenticated heads. Both retained
   catalogs there must cover the kept seals and map counted copies for the
   kept chunks. Before a retiring pack goes, prune reads a counted survivor
   for each live chunk the pack contains. The survivor's recorded
   generation must be at or below the older retained generation. Prune
   checks the bytes read at that destination. A later survivor requires
   newer retained catalogs. A retained catalog may still carry
   the retiring pack's map and wraps (D13).
7. **Dependencies are transitive and bounded** (review 161): a generation
   described against an earlier one needs the whole chain down to a full
   table; credit, `verify` and retention follow that chain, and the chain has
   a bound past which a publication is full.
8. **The local page-hash file is evidence, not a cache** (review 161): it is the
   only record of what D has, since the host cannot open a manifest it
   sealed. It is tagged with the catalog key and bound to D's identity and
   generation; a file that fails its check means a full publication.

### D13. Prune and repack (built, #44)

- Replacements are created and counted before a pack copy at D is marked
  **retiring**. The retention transaction checks coverage outside the
  retirement set, preserves the map and wraps and raises the seal
  threshold at D. Retiring copies never count toward holdings or seals.
  A seal can wait for a new acknowledgment after the mark.
- Prune publishes the barrier and proves both retained catalogs at D
  (D12.6). Every configured destination needs valid credit at or above
  the retirement generation. D must have kept holdings and seals, and
  prune checks a counted survivor at D for each affected live chunk.
  The delete is sent only after its intent is synced, and a retry needs
  fresh proof. A stopped first run with no completed version or published
  head can retire unused packs after the empty history and tips are
  proved.
- A published catalog can keep a pack's map and wraps after the bytes are
  gone. Each retained image keeps the maps and wraps it was published
  with. Restore tries counted holders first, then fallback copies. If a
  pack is gone, restore can try another holder or replan unfinished files
  of the same version from a newer catalog. Readers take no writer lock.
- Once the last copy is confirmed deleted, its map goes from the live
  catalog in the settlement transaction if no write intent or orphan
  record still pins it. The deleted rows go with the map. Encodings and
  wraps still used by another pack stay.

### D14. One catalog format

- `FORMAT_WITHOUT_S3` and the 12/13 pair go: one `CATALOG_FORMAT`, bumped at
  each step.

## 3. The schema (target)

`Config`, `Paths`, `config_directories`, `config_files`, `Destinations`,
`Publications`, `PublicationHeads` stay (hashes as bytes).

```sql
CREATE TABLE Versions (            -- as today, plus:
    ..., scan_started_ns INTEGER NOT NULL,
    unread_roots INTEGER NOT NULL DEFAULT 0,  -- rows of UnreadRoots (D8)
    pruned   INTEGER NOT NULL DEFAULT 0 CHECK (pruned IN (0, 1))
) STRICT;

CREATE TABLE UnreadRoots (         -- what a version did not read (D8)
    version_id INTEGER NOT NULL REFERENCES Versions(version_id),
    path_id INTEGER NOT NULL REFERENCES Paths(path_id),
    name    BLOB NOT NULL,         -- empty: the directory path_id itself
    subtree INTEGER NOT NULL CHECK (subtree IN (0, 1)),
    reason  TEXT NOT NULL,
    PRIMARY KEY (version_id, path_id, name)
) STRICT, WITHOUT ROWID;

CREATE TABLE MountPoints (         -- mount roots the walk found (D8)
    path_id INTEGER NOT NULL REFERENCES Paths(path_id),  -- the mount root itself
    first_version INTEGER NOT NULL REFERENCES Versions(version_id),
    last_version  INTEGER REFERENCES Versions(version_id),
    dev INTEGER NOT NULL,
    volume_id BLOB,                -- NULL: unknown, never invalidates
    weak_ctime INTEGER NOT NULL CHECK (weak_ctime IN (0, 1)),  -- FAT, exFAT
    PRIMARY KEY (path_id, first_version)
) STRICT, WITHOUT ROWID;

CREATE TABLE Recipients (
    recipient_id INTEGER PRIMARY KEY,
    public_key   BLOB NOT NULL UNIQUE CHECK (length(public_key) = 32)
) STRICT;

CREATE TABLE Keys (                -- one per pack key
    key_id INTEGER PRIMARY KEY,
    ident  BLOB NOT NULL UNIQUE CHECK (length(ident) = 16),  -- in the wrap's AAD
    kind   TEXT NOT NULL CHECK (kind IN ('pack', 'catalog')),
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;

CREATE TABLE KeyWraps (
    key_id INTEGER NOT NULL REFERENCES Keys(key_id),
    recipient_id INTEGER NOT NULL REFERENCES Recipients(recipient_id),
    ephemeral_public_key BLOB NOT NULL CHECK (length(ephemeral_public_key) = 32),
    wrapped BLOB NOT NULL CHECK (length(wrapped) = 61),
    PRIMARY KEY (key_id, recipient_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE Contents (
    content_id INTEGER PRIMARY KEY,
    hash   BLOB NOT NULL UNIQUE CHECK (length(hash) = 32),
    size   INTEGER NOT NULL CHECK (size >= 0),
    chunks INTEGER NOT NULL CHECK (chunks >= 0),
    CHECK ((size = 0) = (chunks = 0))
) STRICT;

CREATE TABLE Chunks (
    chunk_id INTEGER PRIMARY KEY,
    hash BLOB NOT NULL UNIQUE CHECK (length(hash) = 32),
    size INTEGER NOT NULL CHECK (size BETWEEN 1 AND 4194304)
) STRICT;

CREATE TABLE ContentChunks (
    content_id INTEGER NOT NULL REFERENCES Contents(content_id),
    seq      INTEGER NOT NULL CHECK (seq >= 0),
    chunk_id INTEGER NOT NULL REFERENCES Chunks(chunk_id),
    offset   INTEGER NOT NULL CHECK (offset >= 0),
    PRIMARY KEY (content_id, seq)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_contentchunks_chunk ON ContentChunks(chunk_id);

CREATE TABLE Encodings (
    enc_id   INTEGER PRIMARY KEY,
    chunk_id INTEGER NOT NULL REFERENCES Chunks(chunk_id),
    key_id   INTEGER NOT NULL REFERENCES Keys(key_id),
    seq      INTEGER NOT NULL CHECK (seq >= 0),
    codec    INTEGER NOT NULL CHECK (codec IN (0, 1)),
    enc_len  INTEGER NOT NULL CHECK (enc_len > 0),
    enc_hash BLOB NOT NULL CHECK (length(enc_hash) = 32),
    UNIQUE (key_id, seq)
) STRICT;
CREATE INDEX idx_encodings_chunk ON Encodings(chunk_id);

CREATE TABLE Packs (
    pack_id INTEGER PRIMARY KEY,
    hash BLOB NOT NULL UNIQUE CHECK (length(hash) = 32),
    len  INTEGER NOT NULL CHECK (len > 0 AND len <= 41943040)
) STRICT;                          -- "stored" is derived from PackCopies

CREATE TABLE PackEntries (
    pack_id INTEGER NOT NULL REFERENCES Packs(pack_id),
    offset  INTEGER NOT NULL CHECK (offset >= 0),
    enc_id  INTEGER NOT NULL REFERENCES Encodings(enc_id),
    PRIMARY KEY (pack_id, offset)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX idx_packentries_encoding ON PackEntries(enc_id, pack_id);

CREATE TABLE PackCopies (
    pack_id INTEGER NOT NULL REFERENCES Packs(pack_id),
    dest_id INTEGER NOT NULL REFERENCES Destinations(dest_id) ON DELETE CASCADE,
    state   TEXT NOT NULL CHECK (state IN ('uploaded', 'verified', 'retiring')),
    recorded_gen INTEGER NOT NULL CHECK (recorded_gen >= 1),
    uploaded_at INTEGER, verified_at INTEGER,
    PRIMARY KEY (pack_id, dest_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_packcopies_destination ON PackCopies(dest_id, pack_id);

CREATE TABLE WriteIntents (
    pack_id INTEGER NOT NULL REFERENCES Packs(pack_id),
    dest_id INTEGER NOT NULL REFERENCES Destinations(dest_id) ON DELETE CASCADE,
    state   TEXT NOT NULL CHECK (state IN ('intended', 'conflict')),
    attempt INTEGER NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (pack_id, dest_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_writeintents_destination ON WriteIntents(dest_id, pack_id);

CREATE TABLE Entries (
    entry_id INTEGER PRIMARY KEY,
    path_id  INTEGER NOT NULL REFERENCES Paths(path_id),
    name     BLOB NOT NULL,
    first_version INTEGER NOT NULL REFERENCES Versions(version_id),
    last_version  INTEGER REFERENCES Versions(version_id),
    kind TEXT NOT NULL CHECK (kind IN ('file','dir','symlink','fifo','socket','char','block')),
    content_id INTEGER REFERENCES Contents(content_id),
    mode INTEGER NOT NULL CHECK (mode BETWEEN 0 AND 4095),
    uid INTEGER NOT NULL, gid INTEGER NOT NULL,
    mtime_sec INTEGER NOT NULL,
    mtime_nsec INTEGER NOT NULL CHECK (mtime_nsec BETWEEN 0 AND 999999999),
    birthtime_sec INTEGER, birthtime_nsec INTEGER,
    target BLOB, rdev_major INTEGER, rdev_minor INTEGER,
    link_group INTEGER, xattrs_id INTEGER,
    torn INTEGER NOT NULL DEFAULT 0 CHECK (torn IN (0, 1)),
    CHECK (last_version IS NULL OR last_version >= first_version),
    CHECK ((kind = 'file') = (content_id IS NOT NULL)),
    CHECK ((kind = 'symlink') = (target IS NOT NULL)),
    CHECK ((kind IN ('char','block')) = (rdev_major IS NOT NULL AND rdev_minor IS NOT NULL)),
    CHECK (link_group IS NULL OR kind <> 'dir'),
    CHECK (torn = 0 OR kind = 'file'),
    UNIQUE (path_id, name, first_version)
) STRICT;
-- carried over from FileNames: one active row per name, the history index,
-- and by content; plus link_group WHERE link_group IS NOT NULL.

CREATE TABLE StatCache (
    entry_id INTEGER PRIMARY KEY REFERENCES Entries(entry_id),
    size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL, ctime_ns INTEGER NOT NULL,
    ino INTEGER NOT NULL, dev INTEGER NOT NULL, nlink INTEGER NOT NULL,
    racy INTEGER NOT NULL CHECK (racy IN (0, 1)),
    weak INTEGER NOT NULL DEFAULT 0   -- bits: 1 ino not compared, 2 ctime not compared
) STRICT;

CREATE TABLE HeldVersions (        -- as today, plus the seal threshold
    version_id INTEGER NOT NULL, dest_id INTEGER NOT NULL,
    seal_gen INTEGER NOT NULL,     -- §4
    held_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (version_id, dest_id), ...
) STRICT, WITHOUT ROWID;
```

The catalog check (run at publication and by `verify`) also checks what SQL
constraints cannot: dense manifest sequence numbers and offsets that sum to
`Contents.size`, contiguous pack extents ending at `Packs.len`, disjoint
intervals per name, every key with its wraps.

## 4. The rules that change

- **Holding.** v is held at D when every distinct chunk of the contents of v's
  entries has an encoding in a pack with a counted copy at D. Derived
  from v−1: if v−1 is held at D and D lost no copy since, v is held when
  the contents new in v are. The set query (measured: 0.8–1.4 s at 10^6
  chunks, 6.4–6.7 s at 10^7, per destination, warm) is the fallback for a
  new or returning disk and after a loss.
- **Seal.** `seal_gen(v, D) = max(needs_gen(v), max over the distinct chunks
  of v of (min over the counted pack copies at D with an encoding of the chunk
  of recorded_gen))`; a chunk with no such copy means v is not held. A copy's
  `recorded_gen` is `catalog_gen + 1` in the commit that records it (and its
  map and wraps); verification keeps it. v is sealed at D when `acked_gen(D)
  >= seal_gen(v, D)`. A version with no chunk uses `needs_gen(v)`; the
  missing case is explicit in the query (SQL aggregates skip NULL). A
  confirmed loss recomputes affected holdings and seals in its transaction.
  Prune raises the kept seal thresholds at a destination with retirements
  to at least the retirement generation (D13). The copy-change publication
  debt (`copies_changed_gen`) stays.
- **Write path.** A pack is proposed (map, encodings, keys and wraps, all
  validated, D5) and its intents for every destination it goes to are
  recorded in one transaction; then create-only, then the commit of that
  attempt. A pack with no copy and no intent left is deleted with the
  encodings, keys and wraps nothing else uses, in the transaction that drops
  its last intent: a stopped run leaves nothing to publish forever.
- **Dedup.** A chunk whose hash is on record is not sealed again when every
  destination of the run holds it or can be given an encoding of it from a
  reachable destination; otherwise it is sealed again (D6), from source.
- **Backfill (a destination lacks chunks).** Planned per destination and
  distinct chunk: a whole pack a reachable destination holds, digest-checked,
  when the destination needs most of it; otherwise the encodings it lacks,
  read by range from a holder and checked against `enc_hash`, written into a
  new pack (no key needed); otherwise sealed from source (the file is read
  even if its stat is unchanged, D8). A pack is copied to a target once per
  run however many chunks select it.
- **Conflict.** An object at a pack's name that is not that pack is a
  conflict, left in place and on record; the pack is not stored there, its
  encodings are, in another pack (a new name), so a conflict never blocks the
  chunks.
- **Seal, incrementally** (review 160 H): a removal recomputes only the chunks
  of the removed copy that v uses: the new value is `max(old, their new
  minima)`, or unheld if one has none; for v derived from v−1,
  `max(needs_gen(v), seal_gen(v−1, D), recorded_gen of the copies of contents
  new in v)` is a sound upper bound. No set query per held version.
- **A pack whose last copy is lost** and that no intent names is deleted with
  the encodings, keys and wraps nothing else uses, like one whose last intent
  goes; a chunk left with no encoding is sealed again from source.
- **Verify and repair.** Paged per pack. A complete paged listing of `packs/`
  is a hint only: an object the listing omits, or of another size, is looked
  at by name, and a copy is recorded lost only on a confirmed absence or
  damage borne out by a read; a partial listing or a failed range read leaves
  it on record. `verify` checks the credited
  catalogs and heads as today. A damaged pack is read encoding by encoding:
  every encoding whose `enc_hash` matches is kept (repacked into a new pack),
  only the others are lost, and those come from any encoding of the same
  chunk at any destination, then from source. A known unrecorded pack found
  in place is taken after its digest is checked, as today's repair does. An
  absent pack whose live chunks are covered by another pack at that destination
  leaves no repair debt.
  Read-only verify and restore never change records.
- **Restore.** D11; recorded copies first, then any destination, without
  touching the records, as today.

## 5. Invariants restated for packs (AGENTS.md is updated in step 3)

- "No workflow holds a file or a blob whole" becomes: no workflow holds more
  than a chunk and a pack being built per worker; merged ranges are streamed.
- "`run` takes the blob on record where it finds it in place" stays, per pack:
  before it seals a chunk again because no copy is counted, `run` looks for a
  recorded pack that has an encoding of it at its exact name, and takes it
  after its digest (create or confirm, then the commit of the intent, before
  the copy counts).
- The conflict rule above replaces "the destination lacks the blob until it is
  moved away".

## 6. Phase B, revised

Before step 3's schema is frozen: build a synthetic catalog of 10^7 chunks
and 10^6 entries over several versions (repeated and rotated chunks, two
encodings, cold cache) and measure size, holding, dedup lookups, a manifest of
a large changing file, and a publication. Set `cache_size`/`mmap_size` for a
run; add an in-memory negative filter of hash prefixes if lookups need it.

Measured (2026-12-12, release build, XFS on an SSD; cold means the file's
pages evicted from the page cache). The synthetic catalog has 9,983,185
chunks, 10,956,697 encodings (973,512 second encodings), 238,228 packs and
their keys, 1,058,009 contents and 1,183,010 entries over 10 versions, with
3 destinations.

| What | Result |
| --- | --- |
| Size | 3.0 GiB, about 300 bytes a chunk. The most is in `Encodings` (602 MiB, and 168 MiB for its key), `Chunks` (442 MiB, and 438 MiB for the index of its hash), `ContentChunks` (228 MiB) and `PackEntries` (200 MiB, and 200 MiB for its index). |
| Dedup lookup of a chunk hash | 15,000–19,000 a second cold, 190,000–275,000 warm; hits and misses cost the same. A larger `cache_size` does not help a cold lookup (12,000–14,000), and mapping the file raises the resident memory to 1.9 GiB for no gain. |
| Negative filters | Built by one cold scan of the chunk hashes in 12–15 s. A Bloom filter of 10 bits a key (12 MiB, 0.8 % false positives) answers a miss at 15 million a second; a bitset of 2^28 hash prefixes (32 MiB) has 3.6 % false positives. |
| Holding (which versions a destination holds) | Recomputed for all of them: 22–36 s by a set query, 3–14 s by bitmaps. Incrementally, from the version before: 0.25 s warm, 4 s cold for a held version, 2 ms for one not held. |
| Manifest of a 10 GiB file, 1 % of its chunks changed | 1.3 s cold (1.1 s of it the 10,240 lookups), 0.13 s warm. |
| Publication of the whole catalog | Snapshot 4.1 s, seal 15.6 s (1.95 GiB sealed), write and sync 0.9 s at one destination. `VACUUM INTO` takes 52 s. |

What follows for step 3:

- **The schema stays as designed.** Integer ids in the hot tables
  (`ContentChunks`, `PackEntries`) keep them small; the 32-byte hashes are
  paid once, in `Chunks` and `Encodings` and their indexes. A `WITHOUT
  ROWID` table keyed by the hash would save the second copy of the hash in
  `Chunks` (about 440 MiB here), but every reference to a chunk would then
  carry 32 bytes (`ContentChunks` alone has 11 million).
- **A run keeps SQLite's default `cache_size`, and maps nothing.** Neither
  helps a cold lookup, and the memory a map takes grows with the catalog.
- **Lookups are only made for what is read.** An unchanged file is not read
  (step 2), so a run does as many lookups as it reads chunks. Without a
  filter, a first backup of 1 TiB (10^6 chunks of 1 MiB) spends about a
  minute in cold lookups, against hours of reading. No filter now. A Bloom
  filter of 10 bits a key is the form, if one is needed: building it costs
  a cold scan of every chunk hash (12–15 s here), so it pays only for a run
  that reads more than about 200,000 new chunks.
- **Holding is kept incrementally.** A run works out the holding of the
  version it records from the one before. It never recomputes the holding
  of every version, which takes tens of seconds on such a catalog.
- **Publication goes by pages (#46, step 4).** Sealing the whole 3 GiB
  catalog takes about 20 s per run, and sends 2 GiB to each destination
  each time.

1. **#52 + one format** (D2, D14): built (sandbox e996dce, 4aa801c).
2. **#37 entries and the stat cache** (D7, D8 without read-once, D11's
   attribute order): entries, empty content, unread paths carried forward,
   hardlink groups, torn files, racy rule, source-root identity, `--rehash`,
   `--ignore-inode`, `--ignore-ctime`, restore of attributes. Contents stay
   whole-file blobs in this step; an unchanged file is not read. Built as
   2a (sandbox 44ac53f: attributes on entries, the stat cache, the racy and
   torn rules, `--rehash`, `read_again`), 2b (kinds: directories, symlinks,
   special files; restore of attributes in D11's order; `mode` masked and
   checked; the 3 s margin), 2c (hardlink groups, `UnreadRoots`, mount
   points, a directory at a time, `--ignore-inode`, `--ignore-ctime` with the
   volume identity).
3. **#42 + #43** (D1, D3–D6, D9, D10, D11, §4): chunks, encodings, packs,
   keys, the write path, backfill, repair, restore by plan, read-once. Lands
   as several commits (a fixed-size cutter first, FastCDC behind the same
   interface last; chunk and crypto vectors, proposal/intent crash tests and
   one-destination recovery tests first), ships whole.
4. **#46** (D12): page-grain publication built. See the
   [step 4 plan](step-4-plan.md) for the format.
5. **#44 prune** (D12.6, D13): built, with a separate S3 admin credential.
   Versioned and Object Lock reclamation remains #39.

## 7. Questions for round 5

1. D8: `MountPoints` with the mount-root flag for same-device binds, the
   `weak` cache bits, the source-wide unread root for an unplaced error, and
   the end of a directory's subtree on a kind change: enough for step 2c?
2. D7: the hardlink reuse rule with both observations non-racy.
3. D13 is settled. Holdings and seals use counted copies, and retiring
   copies remain available as fallback until deletion.
