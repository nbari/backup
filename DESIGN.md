# Design

This document defines the architecture and the data-plane logic for `backup`.
It is the reference for implementation: what is built says so (and §10 keeps
the list); the rest is the plan.

## 1. Goal & positioning

`backup` is a **client-side-encrypted, deduplicated, versioned** backup tool for
an **untrusted store / shared VM**, built for a specific workflow:

> `backup run <name>` takes a **fast point-in-time snapshot** of the filesystem
> state (metadata only — minutes, even for large trees), and then a **separate,
> resumable phase uploads** the data to one or more destinations (which may take
> hours). The desired state is fixed the instant the snapshot completes; the
> upload merely realizes it. SQLite is used precisely because a metadata-only
> snapshot is fast, transactional, and queryable (§6.7).

That split is the target. Today `run` hashes, seals and stores in one command,
and a stopped run keeps what it stored (§6.7, §10).

Three choices define it:

1. **Asymmetric (public-key) encryption.** The backup host holds the X25519
   **public key**, never the private key, so a compromised cron host or a
   stolen machine **cannot decrypt** existing backups — it can capture and
   upload, not read. Decryption requires the BIP-39 mnemonic. (The host also
   caches two symmetric keys, the naming key and the catalog key, §3; neither
   decrypts anything.)
2. **Fast snapshot, deferred multi-destination upload.** Capturing state and
   moving bytes are decoupled (§6.7); uploads can fan out for redundancy.
3. **Browsable catalog.** Paths/names are plaintext **locally** so the catalog is
   a navigable map (and a future web view); only content ids are keyed, and the
   *store* stays zero-knowledge (§7).

## 2. Threat model

- **Trusted:** the machine running `backup`, and the holder of the mnemonic.
  Every recipient of a backup (§3) is a holder of the backup's keys and is
  trusted as a co-owner: there is no recipient that can only read.
- **Untrusted:** the remote store (S3 or a host you don't control) — it may read,
  tamper, reorder, roll back, truncate, or delete what it holds.
- **Guarantees:** content is unreadable without the phrase of a recipient;
  the store learns opaque blobs and their count and sizes, and from the heads
  how many catalogs were published, the latest version number and how many
  recipients have a slot (§7); tampering is detectable.
  **Rollback** of a destination is detected against what this host's catalog
  recorded of it: a writer refuses, and `verify` reports (status 1), a head
  below the floor, another head at it, or a newer one this catalog did not
  publish (§6.5 Admission, §7); `verify` also judges each destination's
  marker as admission does. A run that can write at no destination, one at
  least for such a newer head, stops before its scan: no scan, no version,
  no pack or catalog published (its setup and the admission of each
  destination ran before). A fresh `recover` shows the generation, the
  latest version and its completion time it is about to trust, and installs
  either on a `yes` typed after that report, on the terminal it was shown on,
  or, with no question, when the generation reaches `--at-least` (a catalog
  below it is refused). By default (not with `--generation`) it refuses one
  that a witness contradicts: a destination on record in the recovered
  catalog, enrolled and attached, at its recorded place (a disk at its
  recorded path), with the marker on record, reachable from the fresh host
  within 30 seconds, whose newest head authenticates and is newer, or of the
  same generation and another catalog (#41). The witnesses are read before
  the answer and again after it (not with `--generation`); each look, and the last one of the head
  recovered from, is an observation of its own moment, not one view of the
  stores and the install. **Not guaranteed:** a store that controls every reachable
  destination can serve a consistent older genuine catalog to a fresh host,
  which is taken unless the operator gives `--at-least` or rejects the time
  shown; a destination the recovered catalog does not have on record, one
  that cannot be reached, and one whose newest object does not authenticate
  say nothing. Whoever holds the backup's keys (the catalog key, in the
  `.wkey` of any backup host) can put one authentic head at any destination
  it can write: that destination then refuses the true host as newer than it
  knows of, a backup whose every destination it can write stops its runs, and
  such a head is taken by neither `--at-least` nor the other destinations for
  a forgery. **Malicious deletion / ransomware** is resisted at S3 by a
  default-only routine credential without delete rights on a versioned bucket with an
  Object Lock default retention (#39, §7). A compromised backup runner can
  then add objects, and replace current ones where the provider does not
  enforce create-only writes; its credential's policy refuses its deletes
  and gives it no retention rights, so it cannot delete a version or unlock
  one. A replaced original stays as a noncurrent version: a retention it
  inherited from a default in force when it was written holds until its
  retain-until date, an administrator
  can give a version a retention or a legal hold of its own, and the
  lifecycle rules of `docs/protected-bucket.md` make it eligible for removal once both that date
  and their noncurrent days have passed. That is no minimum lifetime
  against a principal allowed to delete versions, which can remove one as
  soon as its retention has expired and no legal hold is on it. Per actor
  below.
  An export (§9) reveals the tree to whoever can read it (names, paths and
  link targets as they are, sizes and times): sealed (the default), to
  whoever holds its view key; plain, to whoever has the file.
- **Out of scope:** an attacker with code execution on the trusted machine while
  a backup runs (can read the live naming key / mnemonic input). See the
  `.wkey` note in §3.

### 2.1 Per actor

What each actor can do, what stops it, and what does not. A **protected
bucket** is a versioned S3 bucket with an Object Lock default retention
and the routine policy of that page (no delete of any kind). When the
bucket reports Object Lock on, backup sends SHA-256 checksums. The
default-only policy in the table relies on the bucket default. The
explicit profile also grants bounded `PutObjectRetention` on archival
objects, including direct updates. It denies event holds and legal holds
but cannot prevent repeated extensions within the allowed window.

A stolen S3 key alone cannot decrypt backup contents. Object counts, sizes,
publication history and recipient counts remain visible. Keeping a separate
delete-capable key off the backup host limits what a stolen routine key can
delete only when the provider can grant routine writes without archival
deletes (AWS IAM, for example). Where every write key can delete, a second
key adds no protection. Bucket Object Lock protects retained versions from
deletion; COMPLIANCE, unlike GOVERNANCE, has no key-based bypass.

| Actor | Can do | Stopped by | Not stopped |
|---|---|---|---|
| A store that lies or loses data | Serve an older genuine state, replay, delete selectively, truncate a listing, read what it holds | Sealed content and catalog (C); encoding digests, keyed content ids, head tags, manifest and image checks (I); the floor at each writer and at `verify` (H); `verify` finds losses, `verify --repair` refills them from other destinations (A) | A store that controls every reachable destination can serve a consistent older catalog to a fresh `recover`, which takes it unless `--at-least` is given or the time shown is rejected; data lost at every destination; counts, sizes, timing and the numbers in clear heads (M) |
| A holder of the routine S3 key (no code on the host) | Read ciphertext and the slots in heads (sealed to their recipients) and so the number of recipients; list; create objects; replace the current object at a name with a PUT without the create-only condition unless the provider refuses it by policy; delete, where its key's policy allows it | The key's policy, on any bucket: with the routine policy of `docs/protected-bucket.md` (no `s3:DeleteObject`, `s3:DeleteObjectVersion`, retention, lifecycle, versioning or policy rights) its deletes are refused, so it writes no delete marker and cannot unlock a version; without the catalog key it cannot change, strip, add or reorder a slot in a head that authenticates (the tag covers the slots), and a slot it seals to a recipient with other keys is refused by the reference check; on a protected bucket a PUT at an existing name makes the original a noncurrent version, which it cannot remove; restore detects damage and never returns it | A PUT without the create-only condition still replaces the current object unless the provider refuses it by policy (AWS `s3:if-none-match`; RustFS cannot); the original survives only as a noncurrent version, locked by inheritance only if it was written while a default retention was in force and its date has not passed (a later change or removal of the default leaves that retention as it was; an administrator can give a version a retention or a legal hold of its own); the lifecycle rules of `docs/protected-bucket.md` make it eligible for removal once both that date and their noncurrent days have passed, and a principal allowed to delete versions can remove it as soon as its retention has expired and no legal hold is on it; it is restored by hand; with create-only enforced it can still add names, take the names of future heads (blocking publications) and fill the bucket; locked garbage is paid for during the retention |
| Code on the backup host (has `NAME.wkey`: naming and catalog keys, and the routine key) | All of the above; tag catalogs and heads, so publish a forged authentic catalog at a higher generation; read content keys if the mnemonic is typed there | The true host's `run` and `verify` refuse that destination as newer than they know of; on a protected bucket the earlier heads, manifests, pieces and packs stay; `recover --generation <known good>` reads the current version of that head and of what it names, so it works once those are the originals (reinstated by hand from their versions if they were replaced), and authenticates that head, its manifest and pieces, so it is the test of a candidate version of that head; `verify` reads the marker, the newest head, the credited catalog (whose head can be another than the newest) and the pack copies, and reads no other head, so it cannot tell whether an older head is sound: keep a known-good generation written down off the host and, after an attack, test its recovery with a new read key, from a catalog and key cache that were not on the compromised host; the newest generation is not trusted because it authenticates, and going on from the known-good one loses the versions recorded after it | A fresh `recover` takes the forged higher catalog by default (`--at-least` does not help); a head above what a recovered catalog published or was recovered from refuses that destination while it is the current object at its name: going on from the known-good generation takes an administrator hiding the newer heads (a delete marker on a versioned bucket; the versions stay, locked as they were), after which a generation number can be published a second time and no longer identifies one publication (the head's version ID does), or a new backup at another prefix; out of scope while it runs (§2) |
| A recipient (any, the founding one included) | Recover and restore alone with its own phrase (and the backup reference for an added recipient); run, repair and prune as the writer; add and remove recipients; with the catalog key, tag heads, catalogs and markers, so publish at a destination it can write a forged catalog at a higher generation, a head without another recipient's slot, or a head that makes the writer refuse that destination | Nothing cryptographic: it holds the same keys as the founding host. The writer trusts its own catalog over the destinations and refuses a head it did not publish (§6.5). For recipients who are not writers, operators can choose read-only storage access (§9) | A fresh `recover` of another recipient takes its forged higher catalog by default, as for code on the backup host; heads that a recipient can verify but not make (signatures) are not implemented (§9) |
| A removed recipient | Keep the catalog and naming keys, open retained heads with its slot and the catalogs they name, use pack keys already wrapped to it, and read anything it copied | Newly sealed chunks and new catalogs are not sealed to it. Reused pack keys and inherited catalog pieces can still be readable | Removal is not revocation. A new phrase gives a separate backup different keys (§9); old keys, copies and retained objects remain usable where the recipient already had access |
| Someone who steals a disk destination | Read object counts, sizes and the clear heads (with the number of slots) | Sealed content; other destinations and this host's floors are untouched; a disk returned rolled back is refused by the fence | That copy is gone until it is replaced |
| A second machine running the same backup | Publish its own catalogs at shared destinations | Each host's admission refuses heads the other published; `verify` on either reports it; neither deletes in `run` or `repair` | The two histories are not merged: the operator picks one |
| Whoever can change the bucket's settings (root account, provider) | Anything, including removing Object Lock where the mode allows it | COMPLIANCE mode, as far as the provider honors it (AWS documents closing the account as an exception) | That the provider keeps its promises: trust, not something backup can check; `verify --protection` says so in every report |

## 3. Cryptography (implemented)

- Primitives: X25519, ChaCha20-Poly1305 (AEAD), HKDF-SHA256, BLAKE3, BIP-39.
- A 12-word mnemonic is the founding recipient's only secret, and it is
  never stored (other recipients, below, have phrases of their own). Its full
  64-byte BIP-39 seed (empty passphrase) is extracted once with HKDF-SHA256,
  and three independent 32-byte keys are expanded from it, each under a label
  of its own (`utils::crypto::backup_keys`):
  - the **X25519 content keypair** (`backup x25519 content v1`); only the
    public key is stored, in the catalog;
  - the **naming key** (`backup naming key v1`), which keys the BLAKE3 content
    identifiers;
  - the **catalog key** (`backup catalog key v1`), which tags the catalogs of
    the backup (§7).
  A new kind of key gets a new label; an existing label never changes, or the
  keys of existing backups would.
- The naming key and the catalog key are cached (owner-only) in `{name}.wkey`,
  so routine/cron runs need no secret; the catalog holds neither. The cache is
  the base64 of `2 ‖ naming key ‖ catalog key ‖ check`, the check being BLAKE3
  (key derivation) over the backup's public key and both keys, so the cache of
  another backup, or a damaged one, is refused, not used; it is written to a
  new file and renamed into place under the backup's lock. A missing `.wkey`
  prompts for a phrase, which is taken only if the public key it gives is
  the catalog's, or that of a recipient on record and active, whose slot
  then gives the two keys (`engine::recipients::unlock`; also a recovery
  self-test). The cache is the same bytes whichever recipient's phrase
  wrote it. The cache is never uploaded, and a run leaves the `.wkey` files
  of the configuration directory out of its sources. `restore` takes the
  keys from the phrase in the same way (the founding phrase derives them, a
  recipient's opens its slot in the catalog) and does not use the cache.
- **Recipients (#45).** A backup has at most 16 recipients: the founding
  one, whose phrase derives the keys above, and up to 15 more. Each has a
  phrase of its own, from which `backup_keys`'s content label gives its
  X25519 keypair; the catalog records its public key. Every recipient is a
  co-owner: it holds the naming key and the catalog key, and can do
  whatever the founding recipient can, but be removed. The keys a
  recipient needs reach it in three ways:
  - every pack key is wrapped to it (one `KeyWraps` row per key and
    recipient, the wrap of version 2 below), so its private key opens the
    packs;
  - every catalog piece and manifest sealed while it is active carries a
    wrap of the object key for it (envelope format 2, §7);
  - its **slot** (`engine::catalog_pages::slot`, 186 bytes) carries the
    naming key and the catalog key: `ephemeral (32) ‖ wrapped naming key
    (61) ‖ ephemeral (32) ‖ wrapped catalog key (61)`, two wraps of version
    2 to its public key, each with the associated data
    `"backup recipient slot v1" ‖ kind ‖ namespace` (kind 1 for the naming
    key, 2 for the catalog key; the namespace binds the backup's founding
    public key). A slot names no recipient: a recipient finds its own by
    the wrap that opens, at most 15 trials. The slot is sealed once, when
    the recipient is added, kept in the catalog (`Recipients.slot`) and
    copied into every head (§7), so the head is made of fixed bytes.
  Why a slot in the head: it has to be readable before anything else at a
  destination can be checked (the catalog key authenticates the marker and
  the head), the marker is never replaced, and every publication writes a
  head at each destination anyway, so a destination that was away gets the
  slot with its next publication, and the head's tag authenticates the
  slots for everyone.
- **Backup reference** (`utils::recipient::Reference`): `backup-ref-` ‖
  hex(founding public key) ‖ hex(16-byte commitment) ‖ hex(4-byte check).
  The commitment is BLAKE3 in key-derivation mode (`backup 2026-12-19
  backup reference v1`) over the founding public key, the naming key and
  the catalog key; the check (`backup 2026-12-19 reference string v1`)
  catches a mistyped string. It is not secret. Anyone can seal a slot to a
  public key, so a recipient that recovers checks the keys its slot gives
  against the commitment and refuses others; without the reference a
  recipient could not tell the backup's own keys from keys a writer to the
  destination made up. The founding public key in it gives the namespace,
  so no listing of the destination is needed.
- **Recipient string** (`utils::recipient::recipient_string`):
  `backup-recipient-` ‖ hex(public key) ‖ hex(4-byte check), the check BLAKE3
  in key-derivation mode (`backup 2026-12-19 recipient string v1`) over the
  key. It tells only the public key. A string of one kind given for the
  other, a wrong prefix, length or hex, a check that fails, and a key that
  nothing can be wrapped to (a trial wrap fails on a low-order point) are
  each refused with their own message, which never quotes what was given.
  Hex rather than another encoding: no new dependency, and it can be read
  aloud.
- **Adding and removing** (`engine::recipients`). Adding needs the phrase
  of an active recipient, never the new recipient's: only a private key
  opens the pack keys to wrap them again. The row is made as `adding` with
  its slot, every live key is wrapped to it a page of 1,024 keys at a time
  (one transaction a page), and it is made `active` once no live key lacks
  its wrap; activation owes every destination a fresh publication (one that
  inherits no piece the recipient could not open) and gives up every
  pending publication. Removing needs no phrase: the row is set `removing`
  (a pending publication sealed to it is given up), its wraps are deleted a
  page at a time, then the row. Each step is one transaction and the same
  command goes on after a stop. Removal is not revocation: the removed
  recipient keeps the naming key and the catalog key and can open what was
  published while it was active and is still accessible to it. A new
  phrase gives a separate backup different keys without invalidating
  the old keys or copies (§9).
- Per-unique-file: a random **content key** is generated and **wrapped** to the
  public key (`encrypted_key` + `ephemeral_public_key` in `Files`); the blob
  of the content is sealed under it (§6.3).
- Keys, and the program's own buffers that plaintext passes through while it
  is sealed, opened, hashed or copied, are wiped when they are dropped
  (`Zeroizing`, and the cipher's own `zeroize`); the buffers inside zstd, the
  state of the keyed hash, and what the operating system caches are not. No convergent encryption (so no
  confirmation-of-file / learn-remaining-info attacks); dedup comes from the
  keyed id, not from deriving keys from content.

## 4. Catalog & identity (implemented)

- Authoritative metadata is a local SQLite catalog (`~/.backup/<name>.db`).
- `Files(hash UNIQUE, encrypted_key, ephemeral_public_key, blob_len, blob_hash)`
  — `hash` is the **keyed-BLAKE3 content id**, its 32 bytes (`ContentId`,
  bound and read in one place); one row per unique content. Its lowercase hex
  spelling is what names a blob and what the key wrap and the frames are
  bound to.
  `blob_len` and `blob_hash` are the length and the plain BLAKE3 of the sealed
  blob (catalog format 4): what a copy is checked against, without a secret.
  They are recorded and replaced together with the key, and are NULL while no
  blob was stored under it. `Paths` + `FileNames`
  track version intervals (`first_version`, `last_version`); `Versions`
  records runs.
- Files carry a durable id (`FileNames.name_id`) used by `view <name> <id>` and
  `restore`.
- Paths/names are plaintext **by design** (browsable map); content ids are keyed
  so a leaked catalog can't confirm known files or correlate content.
- Every source path and every name found under it (`Paths.path`,
  `FileNames.name`, the configured sources) is a **BLOB of the bytes the file
  system gave**, and the tables are `STRICT`, so nothing else can be stored
  there. A name is never decoded: one that is not valid UTF-8 is recorded as it
  is, and two different names cannot become one row. Subtree queries are byte ranges on `Paths.path`. Text
  is made only for display, by one function: invalid bytes and control
  characters as `\xNN`, a literal backslash doubled, so the spelling is unique
  and takes one line. Destinations are text (a local path or an S3 target).
- The SQLite application mark is `PRAGMA application_id` ("bckp") and
  the format is `PRAGMA user_version`. `CATALOG_FORMAT` is the format this
  build writes and `OLDEST_FORMAT` is the first it can migrate. The
  project is a prototype with no users: a format change bumps both
  together, with no migration step, so both are 47 and a catalog of
  another format is refused (a backup made by an earlier release, 0.5.0
  included, is made again with `backup new`). Heads (format 3) and catalog
  envelopes (format 2) follow the same rule. Reads and ordinary opens
  require the current format.
- Format 47 adds `Destinations.s3_retention_mode` and `s3_retention_days` (both or neither;
  COMPLIANCE or GOVERNANCE and 1 to 365 days; only S3 and detached rows): the
  explicit Object Lock retention of an S3 destination, local operational data
  that the export leaves out. A row keeps it with its marker (detached and
  taken back), a new row starts unset, and a change owes every destination a
  fresh publication.
- Format 46 gives `Recipients(recipient_id, public_key UNIQUE, state,
  slot)` the recipient's state (`adding`, `active` or `removing`) and its
  186-byte slot (§3), NULL only for the founding recipient. The catalog
  check (`db::sqlite::check`) requires at most 16 rows, exactly one without
  a slot, that one equal to `Config.public_key` and active, and a wrap in
  `KeyWraps` of every live key for every active recipient. A recipient
  being added or removed is owed no wrap, so a stopped add or removal still
  publishes and verifies. A new pack key is wrapped to every recipient
  being added or active (`WRAP_RECIPIENTS`), and a publication is sealed to
  the active ones, the founding one first, with the slots of the others in
  `recipient_id` order (`publication_recipients`, read once when the
  attempt is made). `Keys`, `KeyWraps` and `Config` keep their shape. Recovery identifies peer catalogs from the mark, format and
  stable `Config.public_key` encoding in one snapshot.
- The ordered migration list, empty while the oldest and current formats
  coincide and kept for the day formats have to be carried forward, has
  one transaction per format increment
  ([#25](https://github.com/nbari/backup/issues/25)). The writer holds both
  locks while it checks the source schema and foreign keys, keeps a synced
  single-file SQLite snapshot and applies the steps. Every step checks
  foreign keys, the target schema and surviving `sqlite_sequence` values
  before committing its new format. Checkpointing between steps limits
  write-ahead log growth. The successor can resume at a committed step.
  The private image assembled by recovery goes through the same steps
  in place, with no local copy. The recorded commitment still names the
  fetched image. Published artifacts and pending publication bytes
  describe their original images. A migration does not owe a publication.

## 5. Design properties & tradeoffs

Stated on its own terms — this is not a competition; other tools solve their own
problems well. This is simply what *this* tool deliberately provides, and the
tradeoffs it accepts.

Provides:
- **Write-only backup host** — the host holds the public key, and the naming
  and catalog keys, never the private key; it can capture, upload and tag
  catalogs but not decrypt history (§1, §3).
- **Fast snapshot, deferred multi-destination upload** — point-in-time state in
  minutes; bytes moved later, resumably, to one or more targets (§6.7).
- **Browsable local catalog** with restore selection by id / path / version (§4).
- **Zero-knowledge store** — only opaque encrypted blobs, the sealed catalog,
  and the small tagged heads and marker leave the host (§7).
- **Whole-file dedup + compress-then-encrypt** (content-defined chunking for
  changing files is planned, §6.1, #42).

Accepts (tradeoffs to keep in view):
- **Per-backup dedup scope** (keyed by the naming key) — no cross-tenant
  correlation, but no global dedup across separate backups.
- **Local catalog holds plaintext paths/names** — a stolen catalog reveals the
  file *tree* (names, structure, sizes, version timeline) but **never file
  contents or keys**: the content keys are sealed to the public key and the
  naming key is not in it, so a DB leak cannot decrypt anything. Low-severity on the host (a local
  attacker can usually enumerate the live filesystem anyway), and the catalog is
  shipped **encrypted** off-host (§7) so the tree is never exposed to the store.
  The residual is that filenames themselves can be sensitive.
- **Asymmetric model** adds a wrapped key per unique chunk vs. a single symmetric
  master key.
- **Each recipient's phrase** is a recovery root, and with one recipient
  it is the only one (loss = total loss). Recipients are co-owners: a
  second phrase adds a way to recover, and the same power as the first
  (only the founding recipient cannot be removed).
- The snapshot/upload split introduces a **consistency window** to manage (§6.7).

## 6. Data-plane logic (partly built)

The unit of storage is a **content-defined chunk**. A file's content is a
**manifest**: an ordered list of chunk ids. Whole-file storage is the degenerate
"one chunk per file" case — so the **first implementation may ship a single-chunk
(whole-file) chunker and turn on FastCDC later with no schema or crypto change.**

### 6.1 Chunking
Split each file with **FastCDC** (rolling hash, content-defined cut points;
≈1 MiB average, ≈256 KiB min, ≈4 MiB max). Content-defined boundaries
**re-synchronize** after inserts/deletes, so an edit only re-chunks the changed
region and an append only adds tail chunks — unlike fixed-size blocks, where a
1-byte insert shifts and invalidates everything after it. This is what makes
large changing files (VM images, raw DB files, growing logs) cheap to back up.

### 6.2 Dedup
`chunk_id = keyed-BLAKE3(naming_key, chunk)`; the chunk store is keyed by
`chunk_id`. Storing is **idempotent** — a chunk whose id already exists is not
re-uploaded — so identical content across files and versions collapses to one
stored chunk. The dedup check is a **local** catalog lookup (the host holds the
catalog + naming key); no round-trip to the store.

### 6.3 Per-chunk blob — compress then encrypt (#1)
`compress(chunk)` then `encrypt(chunk)`, in that order:
- **Compression (#5):** zstd ~3 by default, recorded with a **1-byte codec tag**
  so codecs are pluggable (e.g. xz/lzma as a higher-ratio option); a reader
  takes raw (tag 0) too, but the writer always uses zstd.
- **Encryption (#4).** A blob is sealed with ChaCha20-Poly1305 under a random
  content key that seals this one blob and nothing else (a re-seal of the same
  content draws a new key). The associated data is `content_id ‖ version ‖
  codec`: the content id as its 64 lowercase hex characters, then the two
  header bytes. Today's `content_id` is the whole-file `chunk_id`. Binding
  these fields prevents a store from swapping a blob or changing its codec
  undetected. AES-256-GCM would require a new blob version.
  - **Blob version 2** (what is written) is `version ‖ codec ‖ frame ‖ … ‖
    last frame`, sealed and opened as a stream. The compressed content is cut
    into frames of 65,536 bytes; each is sealed on its own (ciphertext, then
    the 16-byte tag) with the nonce `counter ‖ flag`: the number of the frame
    from zero as 11 bytes big-endian, and one byte that is 1 for the last
    frame and 0 otherwise. Every frame carries the same associated data. This
    is the STREAM construction as `age` uses it; no nonce is stored, because
    the key is single-use. Only the last frame may be shorter than the others,
    and it is empty only when there is nothing else, so a content has one
    encoding under a key: frames that are left out, repeated or reordered do
    not open, and neither does a blob cut at a frame (the frame that ends it
    was not sealed as the last) or one with anything after its last frame.
    The codec is zstd (tag 1): one complete frame, without a dictionary, with
    a window of at most 8 MiB (the writer uses 2 MiB), and nothing after it.
    The reader takes the frame header apart itself and checks the window it
    declares before the decoder sees the frame (the decoder does not check it
    on every path).
    Content that does not compress is kept by zstd nearly as it is; the raw
    codec (tag 0) is still read. ChaCha20-Poly1305 does not commit to its
    key; that is not relied on: the key of a blob comes from the catalog, and
    what a blob opens to is compared with the keyed content id.
  - What a frame gives is released when that frame is authentic, before the
    last frame is seen. Whoever opens a blob keeps the output apart until the
    blob has ended as it was sealed (a restore writes to a temporary file and
    publishes it after that, and after the keyed digest of the output is the
    content id).
  - **Blob version 1** (`version ‖ codec ‖ nonce ‖ ciphertext`, one seal over
    the whole compressed content with a random 12-byte nonce) is not read:
    it can only be opened with all of it in memory. A blob whose header says
    version 1 is refused at its header. The catalogs that could record such
    blobs (format 4 and earlier) are not opened either, so a catalog that is
    opened has no blob that cannot be read.
- **Key wrapping.** Content keys are wrapped to the backup's
  X25519 public key. Version 2 derives the 32-byte key-encryption key with
  HKDF-SHA256 using no salt, the X25519 shared secret as input key material,
  and `b"backup wrap v2" ‖ ephemeral_pub ‖ recipient_pub` as info. Each public
  key contributes its 32 raw bytes. Binding both keys ties the wrap to that exact
  ephemeral key and recipient, so a wrap made for one recipient does not
  open as a wrap for another. The 61-byte wrap is
  `0x02 ‖ nonce(12) ‖ ciphertext(48)`, including the ChaCha20-Poly1305 tag.
  The untagged 60-byte wrap of 0.1.x is not read. Wrapping and
  unwrapping reject non-contributory X25519 shared secrets before deriving the KEK.
- **Multiple recipients (#45):** every pack key is wrapped to every
  recipient that is active or being added: one `KeyWraps` row per key and
  recipient, and no pack object holds a wrap, so a
  recipient is added without sealing or sending any pack again. Adding one
  unwraps each live key with the private key of an active recipient's
  phrase and wraps it to the new one, a page of 1,024 keys per transaction;
  restore with a recipient's phrase selects that recipient's wrap of each
  key. Removing one deletes its rows and wraps nothing new to it, but a
  chunk sealed before keeps its key wherever it is copied (a repack keeps
  the encodings and the wraps), so removal protects only chunks first
  sealed after it. One wrap per key and recipient was chosen over a single
  wrap of a master key per recipient: it fits the tables the catalog
  already had, and a stolen recipient key opens only what was wrapped to it
  until its removal, not what is written later. The cost is linear in the
  live keys when a recipient is added. The naming key and the catalog key
  reach a recipient in its slot (§3).
- This preserves the asymmetric property — the host stores chunks it cannot
  decrypt. No convergent encryption: dedup comes from the keyed id, not from
  deriving keys from content. (Key **rotation** is correspondingly expensive — it
  re-wraps every chunk key — and is a known limitation, §9.)

### 6.4 File manifest & point-in-time restore
A file version = an ordered list of chunk ids + a whole-file keyed digest (for
verification). Versions **share** unchanged chunks, so each version is a thin
recipe — **not a full copy and not a delta chain**. Any version restores
independently by fetching its chunks and concatenating them; no replaying of
diffs, no dependency on other versions. The `Paths`/`FileNames` version-interval
model is unchanged; only "a file's content" now resolves to a manifest instead
of a single hash.

### 6.5 Storage trait, backends & packs (#3, #8)
```
enum ObjectKey { Blob(BlobId, BlobDigest), Catalog(generation), Head(generation), Marker }
trait BlobStore { put(key,bytes); put_spooled(key,spool); create_spooled(key,spool);
                  get(key[,range]); get_whole_into(key,len,sink); head(key);
                  highest(heads|catalogs); list_blobs(); sweep_exclusive(); delete(key); ... }
```
The engine names an object by what it is, a typed key, and each backend maps
the key to its own path or object name (`src/storage`). A `BlobId` can only be
made from lowercase hex, so no name has `..` in it. A disk names a blob by its
id (`<ab>/<cd>/<id>`), S3 by its id and the BLAKE3 of its encoding
(`blobs/<id>.<hash>`). (On a filesystem that finds names in any case, a blob
is found under a name spelled otherwise; below a destination's directory no
link is followed, see below.) `run` and `verify` use nothing but the trait, through
`Store`, the closed set of backends; `DestinationKind::of_target` is the one
place that tells an `s3://` target from a path. Every backend passes the same
contract tests (`storage::contract`).

- `put` replaces an object that is there; no workflow writes a blob with it.
  `run` and `verify --repair` write a blob only through `store_blob`, which
  creates it only where nothing is at its name and takes one that is there with
  exactly its bytes (`create_spooled`): the catalog records what the
  sealed bytes are (`blob_len`, `blob_hash`).
- `get` with a range gives exactly those bytes or fails; `head` tells "absent"
  from "could not tell", which is an error.
- `list_blobs` gives every blob or fails. `verify` does not use it: it asks
  `head` for each recorded copy, because a repair has to tell, copy by copy, a
  blob that is gone (recorded at once) from one that could not be looked at
  (its record is kept). The listing is for prune and for a backend where a
  request for each blob costs.
- The objects of a backup are under its **namespace** at a destination: `b` and
  the first 16 bytes, in hex, of `blake3::derive_key("backup 2026-12-08
  destination namespace v1", public key)`. Derived, so a machine with the
  mnemonic alone finds them; hashed, so the names at a destination do not give
  the public key away. Two backups can share a destination.
- The filesystem backend keeps, under `<destination>/<namespace>`, a blob at
  `<ab>/<cd>/<id>`, the sealed catalog of a publication at
  `catalog/<generation>`, its head at `heads/<generation>` and the marker of
  the destination at `destination` (#35). It never makes the destination's own
  directory or the namespace in it (`new` and `edit` do, when a destination is
  added; a new disk in its place is a destination removed and added again,
  which forgets its copies): where either is missing the
  disk is not mounted (an unmounted disk leaves an empty mount point), and
  nothing is written in its place.
- `create` (`create_spooled`) stores an object only where none is; one that is
  there with exactly the same bytes is taken for it, after it and its directory
  are synced again, and other bytes are the typed `AlreadyThere`. The
  filesystem backend compares an object that is there first; otherwise it
  writes to `.tmp/`, syncs and links the file to its name, or, where there are
  no hard links, renames it with no replacement (`RENAME_NOREPLACE`, Linux and
  macOS). A filesystem with neither cannot have objects created on it; one that
  cannot sync a directory can have blobs (a repair finds one missing and writes
  it again), never heads, catalogs or markers: their name is never seen before
  their bytes are whole and on disk. Heads, catalogs and markers are only ever created, never
  replaced. A write that is stopped leaves its file in `.tmp/`; admission for a
  run or a repair, under the backup's lock, removes the temporary files there
  that were not written to for a day (`sweep_exclusive`): regular files with a
  temporary name only, never through a link. A warning is all a sweep that
  fails costs. The lock keeps the writers of this host away, and a backup has
  one writer; a day is far longer than a write stalls or two clocks differ.
  A write of another host that breaks that rule and is swept fails, and is
  reconciled like any stopped write.
- The filesystem backend opens the namespace once for a write or a look and
  works relative to that handle (listings too), so a disk that is taken away
  meanwhile is not made again in its place, and an object that went with it
  is not taken for one that is gone. A namespace that is not
  there is an error for a look as well as for a write: nothing can be told of
  what a disk that is not mounted holds, so a run reports it as failed and a
  repair leaves its copies on record. That error is typed
  (`storage::NotMounted`) in two cases only, told where the store opens the
  destination's directory and the namespace: nothing at the destination's
  path (`Missing`: the open failed and a look without following a link at
  its end finds no entry), or its directory, held open, with nothing mounted
  on it (`utils::stat::mounted_on`: the mount root flag on Linux, the name
  of the mount and then the device against that of `..` on macOS and
  FreeBSD) and no entry of the namespace
  (`EmptyMountPoint`: the open without following a link says there is none).
  A file or a link that leads nowhere at the path, a path through a file, a
  file or a link at the namespace, and a volume mounted at the path without
  the namespace (a blank or another disk) are other errors. It cannot tell a
  plain directory on its parent's volume whose namespace was removed from an
  empty mount point. `run --allow-absent` takes that error, and nothing else,
  for a disk rotated away: the destination is reported as absent
  (`DestinationOutcome::Absent`) with the newest version sealed there and
  when it was completed (`SqliteCatalog::latest_sealed`, by the
  `VersionSeals` rule), it is left out of the run and marked for the history
  check (`pack_hold_dirty`) as a failed one is. With the flag, a run that is
  not a dry run succeeds only when one destination at least holds and seals
  the version and none failed, also when none was absent (no destination,
  all detached: status 1). A marker that is not the one on record, a head
  below the floor or above the record, an unreadable head or marker, a write
  error and any refusal of an S3 destination still fail the run; the stop
  before the scan (no destination admitted, one holding a newer head) is
  unchanged, with the flag too. A run supplies a disk that comes back with
  what the version it records needs and seals there every earlier version
  whose chunks it already holds. `verify --repair` fills the others only
  where their bytes can be read, from a copy at a destination attached during
  the repair or from the source where a file still has those bytes at the
  offsets they were read from (`seal::chunks`): content first stored while
  one disk was away reaches the other from that disk (both attached) or from
  the source while it has those bytes, and a version stays incomplete while
  a chunk it needs can be read from nowhere, as content new in a version
  recorded with every disk away that the source no longer has (the repair
  reports its missing chunks and exits 1 until a prune rule lets that
  version go). Whether something is mounted on
  the destination (`utils::stat::mounted_on`) is the mount root flag on
  Linux, and an error where the kernel does not give it (the device of the
  directory above tells nothing of a bind mount); on macOS and FreeBSD the
  name of the mount, then the device against the directory above, which
  misses a mount of the same device under another name. Only the final
  component is looked at without following a link: a missing directory on
  the way is "nothing at the path". `verify` and `prune` have no such option: a check names a
  disk that is away and fails, and prune needs every destination. Every write syncs every name on its way
  below the destination's directory, each time (a directory found under a
  name may not be the one that was synced); an object that is created fails
  where a directory cannot be synced, a blob does not.
  `new` and `edit` put the names of every directory on the way to the
  namespace on disk (a directory above the part of the path that is there and
  that cannot be opened is skipped). They refuse, before making anything, a
  destination that is the directory of another (a link to it, another mount
  of it, also when the other is not there and its place is reached through a
  link), lies inside it or holds it, or that cannot be told apart from the
  others (a link to what is not there, `..` below what is not there): it would
  make the backup's directory under the records of another. A destination
  whose path, as spelled or as it leads, goes through a directory named like
  this backup's namespace is refused whatever leads there. What is missing is
  made relative to the directory that was looked at, held open from the first
  look and checked by device and number against where its path led, never
  through a link, so a path changed meanwhile does not lead it elsewhere.
  A stray entry in a destination's `heads/` makes the discovery of its tip
  fail, naming the entry (nothing is lost; the entry is removed by hand).
- **Enrollment** (`new`, and `edit` for a destination that is added, a disk or
  S3) gives a destination its identity; at S3 it first proves that the
  provider refuses a second create, by PUT and by the completion of an upload
  in parts (`prove_create_only`, on a probe `<root>.tmp/probe-<hex>`,
  with a sibling temporary prefix at R2 as described below). The
  identity is the marker `destination`, 16 random bytes
  tagged with the catalog key (so `edit` needs the key cache, or asks for the
  phrase, to add one). A marker that is there and is this backup's is
  adopted with its identity, after it is created again with the same bytes (a
  disk added again, or an enrollment stopped before the catalog recorded it);
  one of another backup, one whose identity is that of a destination that
  stays configured or of another one added with it (a copy of a disk), and a
  namespace with heads or catalogs but no marker are refused. The catalog
  records the identity (`Destinations.ident`, unique; a local destination
  cannot be recorded without one).
- **Admission** (`run`, `verify --repair`) comes before anything that is
  recorded of a destination is trusted or anything is written there: a
  disk's directory and namespace are opened and held for the whole command
  (`Store::pinned`; for S3 it holds nothing open), an S3 destination proves
  create-only again, the marker is read whole (57 bytes), its tag
  checked and its identity compared with the one on record (another disk, or
  two disks swapped, is refused), and the highest head is fenced against what
  the catalog knows: never below the floor (`floor_gen`, `floor_head`), at the
  floor the same bytes, above it a head this catalog made or one of a catalog
  it published, and never past `GENERATION_MAX` (2^62, the last generation a
  catalog allocates; a threshold one above it is never reached by credit).
  A head above the floor that is taken (one this catalog made, or one of a
  catalog it published, abandoned ones included) becomes the floor at once,
  before anything recorded of the destination is trusted; credit waits for
  the catalog to be confirmed there too. A catalog object past
  `GENERATION_MAX` is refused like such a head. Credit is never above the
  floor (`acked_gen <= floor_gen`, a check), and a floor needs an identity.
  A destination that is refused is reported and not looked at further: a run
  supplies the others, records no new holding there, and fails; a repair
  leaves its copies and their keys on record and fails. A head above the
  floor that this catalog did not publish, and that is not of the catalog it
  was recovered from, is refused the same way, and is the one exception when
  no destination is admitted: another catalog of the backup published there
  (this one is stale), or whoever holds its keys wrote it, so a run that can
  write nowhere stops before its scan without recording a version (or
  resetting its log of skipped files, or making its scan scratch), and says
  why: a version recorded then would be held nowhere and take the backup
  further from what was published. The stop prevents the scan, the version
  and any pack or catalog publication at any destination; the command's
  setup (lock, key cache) and an attempt to admit each destination ran
  before it (as far as each got: its marker and head read, at S3 the
  create-only probe). Because
  admission now comes before the log and the scan database, an admitted
  destination's reconciliation and resumed publication can complete before
  a local setup error stops the run: both are idempotent work the next run
  would do. A dry run reads no destination. An object in the place of a head
  that is not one (another length, a tag that does not authenticate) is
  refused by admission with the error of that read or tag, until it is
  removed or the right head is back; plain `verify` shows it as `NOT A HEAD`
  with that advice. The marker rule (`destination::marked_as_on_record`)
  and the head comparison (`destination::judge`) are the ones plain `verify`
  applies too, without writing (§7).
- Below a destination's own directory (which may be reached through a link)
  nothing is reached through a link: the namespace, a shard, `heads/`,
  `catalog/`, `.tmp/` and every object are opened without following one. A
  link there is not an object and leads nowhere, for it may lead to another
  disk. `new` and `edit` make the namespace and write the marker in the
  directories they looked at and made, held open between the two.
- `new` makes a backup in a staging directory of its own in the
  configuration directory (`.new-` and 16 hex digits, mode 0700, its file
  `backup` naming the backup), where no command looks for one (its catalog is
  `catalog`, no backup's name, so not even a command pointed at it with
  `--config` finds one): the catalog, then the destinations and their
  markers, then the whole definition in one transaction, after which the
  catalog is folded into one file (no write-ahead log beside it). The keys
  stay in memory: no key is written there. Once the recovery phrase was
  written and flushed it moves the catalog to its place (looked at again,
  under the lock: nothing is replaced), removes the staging directory and
  writes the key cache. A `new` that stops leaves only its staging directory, and
  nothing is ever stored under keys whose phrase was never surely given. The
  next `new` of the same name removes the staging directories that name it
  (directories of this user, each held open from when it is looked at, with
  a regular file `backup` that holds exactly the name, opened without
  following a link or waiting on a pipe), and in them only what a `new`
  makes there; what is where a backup is kept
  is never removed (a key cache or journal file without its catalog is an
  error that names it). No destination is made, by `new` or `edit`, at or
  below a name where the configuration directory keeps the files of any
  backup (catalog and journal files, key caches, locks, the list of skipped
  files, staging and publication directories, whatever the case of the
  letters), however the
  path leads there (the directory is known by its device and file number
  along the resolved path, so another mount of it counts too); a staging
  directory that this user cannot open is another user's and is left; and a
  name is
  at most 237 bytes, so that every file named after it fits.
- `highest` gives the highest numbered head. It fails if a name in the head
  listing is invalid or the listing is incomplete.

A backup has one or more **destinations** (§6.7, #19), each one of two backends:

- **Filesystem backend (a universal adapter, built).** Writes blobs to a
  configured path (sharded tree, a temporary file in `.tmp/` linked to its
  name, or renamed without replacing) — the "distributed tree" of #3. Because the target is just a path, this **transparently covers**
  NFS, external/removable drives, and any FUSE/userspace mount — `s3fs`, `rclone
  mount`, **Cryptomator**, Dropbox/Drive folders — with no backend-specific code.
- **S3 backend on [`s3m-core`](https://github.com/s3m/s3m) (built,
  `storage::s3`).** `s3m-core` 0.27 without its `stream` feature: the S3 client
  and s3m's host configuration, nothing of s3m's own upload pipeline. A
  **vendor-agnostic** native S3 path — AWS, Backblaze B2, Wasabi, Ceph RGW,
  Cloudflare R2, RustFS, anything S3-compatible via a configurable
  endpoint/region. Everything of a backup is under `<prefix>/<namespace>/`:
  `packs/<shard>/<hash>`, `catalog-pieces/<shard>/<hash>`,
  `catalog-manifests/<shard>/<hash>`, `heads/<g>` and the marker
  `destination`, each created only where nothing is (`If-None-Match: *`). A
  blob longer than 128 MiB goes up in parts, from its range of the spool; an
  upload that is stopped is not resumed: the next admission aborts it, and
  the blob is sent again. `backup` hands it **already compressed+encrypted**
  blobs, so `s3m-core` is the **transport only**; `backup` owns the crypto (no
  double-encryption). The hosts are those of s3m's `config.yml` (§6.7).

- **Packs (object store):** chunks are aggregated into **pack objects**
  (~16–128 MiB) with an index, to avoid huge object counts (S3 request
  cost/throttling). A blob index maps `chunk_id → (pack_id, offset, length)`,
  recorded in the catalog; `get(key, range)` fetches one chunk from a pack.
- **Streaming & buffer dir (#8):** chunking → compression → encryption →
  pack-build are **streamed**, never materializing a whole compressed+encrypted
  file. A configurable **scratch/buffer directory** holds
  in-flight packs so a nearly-full source disk doesn't block backups; the
  FastCDC max-chunk bound (§6.1) is the "max split size".
  *Today:* a file is sealed as it is read (§6.3, blob version 2) into a spool:
  memory up to 4 MiB, then a file without a name in the temporary directory
  (`--temp-dir` of `run` and `verify --repair`; by default the configuration
  directory, not the system's temporary directory, which is often memory),
  with the digest of the blob taken while it is written. The directory is
  tried before any work: a file without a name is made there and dropped. A destination is
  written from the spool (`create_spooled`, through `store_blob`), a copy is read into one or into a
  digest (`get_whole_into`), and a restore opens a blob straight into the
  temporary file of its file. So the memory of `run`, `verify`, a repair and
  `restore` is bounded by the number of workers, not by the files. `verify`
  takes the contents from the catalog a page at a time (`contents_page`: each
  content with its digest, its copies on record and, for a repair, its files in
  the latest version), each page read in one transaction, and a repair
  records the copies of a page it found in place when the page is done; the
  versions a destination holds are worked out one destination at a time. What
  a report keeps of a list as long as the backup (the troubles, the contents
  that cannot be recovered) is its count and the first hundred (`Sample`). The spool
  holds ciphertext only. Writing the blob of a single filesystem destination
  without a spool is still to come.

### 6.6 Schema deltas
- `Chunks(chunk_id PK, size, pack_id, offset, length)` — content-addressed
  encrypted units; the dedup key (replaces `Files.hash UNIQUE`).
- `ChunkKeys(chunk_id, recipient_pubkey, encrypted_key, ephemeral_public_key)` —
  the wrapped content key, **one row per recipient** (§6.3 multi-recipient).
  (Today's inline `encrypted_key`/`ephemeral_public_key` on `Files` generalize to
  this table.)
- `Files(file_id PK, manifest_id UNIQUE, whole_hash, size)` — content identity is
  the manifest (keyed hash of the ordered chunk-id list).
- `FileChunks(file_id, seq, chunk_id, PRIMARY KEY(file_id, seq))` — the ordered recipe.
- **`Entries` table (A):** an entry has a **`type`** (file / dir / symlink /
  special) and an **optional `manifest_id`** (regular files only — dirs, symlinks
  and specials have no content). Each entry also carries **mode, uid/gid, mtime**,
  and a **symlink target**, so restore reproduces permissions, ownership,
  timestamps, **empty directories**, and symlinks — not just files-with-bytes.
  Hardlinks recorded by (device, inode) so they re-link instead of duplicating.
  (Generalizes today's `FileNames → file_id`, which assumed every entry had content.)
- `Packs(pack_id, object_key, size, …)`.
- **Retention (built, §8):** `Versions.pruned` preserves the IDs used as
  entry interval endpoints. A scratch mark finds the intervals that
  intersect the kept versions and follows them through `Contents` and
  `ContentChunks` to the live chunks. `PackCopies` records `retiring` copies
  with their `retired_gen`, and `DeleteIntents` records archival deletes.
  The schema version is `PRAGMA user_version` (§4). The catalog objects
  uploaded to a destination carry their own framing version.
- A per-file **stat signature** (size, mtime, inode/ctime) for fast stat-based
  change detection (§6.7), plus a `changed-during-backup` flag.
- Per-`(chunk/pack, destination)` **upload status** (pending/uploaded/verified)
  for the resumable, multi-destination upload state machine (§6.7).
  **Implemented for whole-file blobs** (since catalog format 3):
  `Destinations(dest_id, kind, target, endpoint, region, credential_ref,
  created_at)`, `BlobCopies(file_id, dest_id, state, uploaded_at, verified_at)`
  and `HeldVersions(version_id, dest_id, held_at)`. A blob is at a destination
  when its `BlobCopies` row says `uploaded` or `verified`; no row, or `pending`,
  means it is not. Removing a destination removes its rows. Since catalog
  format 10 a destination also has its identity (`ident`, the marker's), its
  credit (`acked_gen`: the last generation whose catalog is confirmed there)
  and its rollback floor (`floor_gen`, `floor_head`); `Generations` holds
  `catalog_gen`, `rekey_gen` and `copies_changed_gen`, `Versions.needs_gen`
  the first generation that has a version, and `Publications`,
  `PublicationHeads`, `Proposals` and `WriteIntents` record the catalogs being
  published and the blob writes that may have left something at a
  destination. `VersionSeals` is a view: the one seal rule (below). Since
  format 12 `Generations.losses` counts the copies that counted and were
  recorded lost, so a check sharing the reader lock can tell whether a repair
  recorded one while it went on.
- `Paths` / `Versions` otherwise unchanged.

### 6.7 Snapshot / upload split (#19, #8)
*The target; today `run` reads, hashes and seals each changed file as it scans,
in one command (§10 note). What is built is marked "Today".*

`run` is a **fast, metadata-only snapshot**: walk the tree, `stat` each file
(size, mtime, inode/ctime), and diff against the catalog's stored signatures —
**no file contents are read**, so it completes in minutes even on large trees.
- **Unchanged** files (matching signature) carry forward the previous version's
  manifest/chunks — not re-read.
- **New/changed** files are recorded with their signature and marked **pending**,
  along with their **type and attributes** (§6.8); **symlinks are recorded, not
  followed** (built: `Entries.kind`, `target`).
The version's *file set* is pinned the instant `run` finishes; the first run
treats everything as new (a full backup).

A separate, resumable **upload worker** drains the pending set and does all the
heavy work — read → CDC chunk → hash (keyed id) → dedup (skip known chunks) →
compress → encrypt → upload — fanning out to **one or more destinations** (e.g.
S3 + a local mount) for redundancy (#19). Content hashing and dedup therefore
happen here, **not** at `run`.

- **Upload state machine:** per `(chunk/pack, destination)` status
  (pending / uploaded / verified) in the catalog → resumable across crashes,
  retried per destination, idempotent (a present chunk is skipped). Streaming +
  the scratch dir from §6.5 (#8) feed it.
- **Window reconciliation (decided):** before reading a pending file the worker
  re-`stat`s it. If the signature still matches the snapshot, the stored bytes
  are byte-accurate. If it **changed** during the window, the worker stores the
  bytes **as read now**, records their real content id, and flags the entry
  `changed-during-backup` (the next run reconciles); a vanished file is skipped.
  The run never fails on a moving file.
- **Guarantee (precise):** the stored object is **exactly the bytes that were
  read, proven by their checksum** — *not* a guarantee of a logically valid file
  state. A file rewritten in place during the read can be captured as a torn
  old+new mix; the blob is still self-consistent (it hashes to its recorded id),
  but may not be a sane file. This is **per-file**, never **cross-file**
  atomicity (OS snapshots are intentionally avoided). For logical consistency
  (e.g. a live database) dump/quiesce first. An optional `--verify` mode re-hashes
  instead of trusting `stat`.
- **Destinations & credentials (C):** each backup has one or more destinations
  (§6.5) — filesystem paths (mounts, drives, FUSE) and/or S3 targets — configured
  per backup. Filesystem destinations are just paths; an S3 destination is a
  target `s3://host/bucket/prefix` whose host (endpoint, region, keys) is one
  of s3m's `config.yml` (`$S3M_HOME`, otherwise `~/.config/s3m`). **Credentials
  are never stored in the catalog**: static keys from that file, which
  `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` override for routine commands
  when set. Live S3 prune requires both variables unset and reads that file
  even when given a separate private configuration (§8).
- A **version is sealed per destination** — recoverable from a destination
  alone only once **all its chunks have landed there** and a catalog that has
  the version is published there. With several destinations, S3 may be sealed
  while a mount still lags; "can I restore v7 from X?" is answered
  per-destination, so seal state is tracked per `(version, destination)`.
  *Today:* a completed version is **held** at a destination
  (`HeldVersions`) once every distinct chunk of it has a counted pack copy
  there. It is **sealed** there when `acked_gen(D) >= seal_gen(v, D)`
  (`VersionSeals`). The threshold covers the version's `needs_gen` and
  the earliest generation with a usable counted copy of each chunk.
  A confirmed loss removes uncovered holdings and raises thresholds as
  needed for the survivors. Prune raises the threshold when it retires
  copies, which cease to count in the same transaction. A destination
  known only by its floor (a recovered source) has no credit and no seal.

**Implemented (whole-file blobs, inside `run`):** the catalog, not the
destination, says what a destination holds. `run` stores, at each destination,
every blob of the current snapshot that has no recorded copy there:

- content the catalog has no key for is sealed from its source file;
- content that another destination holds is copied from there byte for byte, so
  the one recorded key opens every copy (the run host cannot unwrap a recorded
  key, so it can never seal a second, different copy under it);
- content that is recorded but held nowhere (recorded while the backup had no
  destination, or lost everywhere) is sealed again under a fresh key, which
  replaces the recorded one in the transaction that records the first copy made
  under it. If no destination took the new blob, the recorded key stays.

Each copy is recorded as soon as its blob is in place, with the key the blob was
sealed under, before the next copy of that blob is begun; the version's file set
is recorded at the end, in one transaction. A run that is stopped therefore
keeps what it stored: the next run finds those copies on record, stores what is
lacking and records the version. A write is on record before it begins
(`WriteIntents`), and a blob sealed now has its key on record before that, as
a proposal (`Proposals`) that becomes the content's encoding with its first
copy. What a stopped run can leave behind is a blob that was put in place and
not yet recorded (at most one for each upload under way): its write is on
record, and the next command reconciles it before it writes anything else
there. The blob whole where it was intended counts: on a disk once it is put
on disk again (its file and the names that lead to it synced, which a crash
may have left undone), at S3 by the read that found it whole, since a bucket
answers a read only from an object it has committed, so its bytes are not
sent again; nothing there gives the write up; another object there is a conflict; and a
write whose destination cannot be looked at stays on record and keeps the key
its blob needs, so the content is not sealed again under another one. A blob is
never written over: what is at its name and is not the blob on record (damaged,
another catalog's, anything) is left as it is and reported, and the
destination lacks the blob until it is moved away. The digest recorded with
the key (`blob_len`, `blob_hash`) is how a blob found in place is told to be the
one the catalog's key opens. For the same reason a run that finds no copy of a
content counted anywhere (a destination added again) looks for the blob on
record at the destinations before it seals the content again, and takes it
where it is; and a conflict whose object turns out to be the blob on record (a
key that came back with its disk) is given up, so that the blob is taken. A
stopped run also
leaves the content it stored on record without a version that has it. If the
file is gone by the next run, a prune with a retention rule can clear the
unreferenced content and retire packs that hold only unneeded chunks (§8).
`verify` still checks its recorded copies, because the run that finds
the content again goes by them. `--repair` records one that is gone or
damaged as lost.

A copy is passed on only when its bytes are those on record: `run` (backfill)
and `verify --repair` read the copy they work from and compare it with the
digest before they write it anywhere. One that differs is damaged: `run` leaves
it and its record alone and the destination incomplete; a repair records it as
lost and leaves it as it is (it is not written over), and the destination gets
the blob once it is moved away. A blob found at a destination without a record is
not trusted by a check or a run: it may be sealed under a key the catalog never
got. A repair that has no recorded copy to work from compares it with the
digest: when it is the blob on record, the recorded key opens it, and it is the
copy to work from instead of a re-seal. Where it is, it is put on disk again
(compared, and its file and directory synced) and then recorded: only a store
that returned says that the file and its name are on disk. Something of the recorded size there that cannot be read may be
that copy: it is a trouble, and the content is not sealed again while it is
there. A destination that cannot be looked at says nothing either way and does
not hold a re-seal back. A destination that fails is left out
for the rest of the run and does not stop it; the version is recorded, held
where it is complete, and the command exits non-zero. The transaction that
records a version records it as held at every destination that holds all of
its blobs, and with it every earlier version that a destination holds in full
by now and that is not on record as held there yet, whichever run wrote the
copies: a run that was stopped after its last copy left those to the next one.
`verify --repair` records what is lost (`pending`, which takes the versions
that depended on it off what the destination holds) as it finds it and each
copy it writes (`uploaded`) before it writes the next, so a repair that stops
half way leaves the catalog right about what it got to. At its end it marks
what it found in place (`verified`) and records the versions each destination
now holds in full, except at a destination where it could not look at, read
or write a copy (nothing more held on the strength of records it did not
confirm); after a repair that was stopped or had such trouble what is held may
lag behind the copies until the next one, never the other way round. A recorded copy that cannot be read or looked at now, or that is at
a destination without a backend, keeps its record, and the content is not
sealed again while such a copy may still be good. A content key is replaced (a
re-seal) only when no copy is on record under it and no write of its blob is
intended, after the new blob is stored, in the transaction that records the
first copy made under the new key: no copy made under the old key is opened by
the new one. That transaction raises `rekey_gen`: every catalog published so far
holds the old key, or none, for a content that a recorded version has and that
was stored nowhere. An object is a regular file:
a directory, pipe or device at its path is neither counted nor read. A catalog
commit is synced to disk before it returns (`synchronous = FULL`, with
`fullfsync` for macOS): the write of a blob is
on record before the blob is put, and it counts only by the commit that
records it. The store syncs a blob's file before it is linked to its name (or
renamed there without replacing), and then the directory it is in, and once the name of
each directory that leads to it from the root (and of what had to be made above
the root): a copy is recorded only after the store returns, so a record does
not outlast its blob in a power failure. A blob found in place is taken only
after its bytes are compared and it and its directory are synced, and only if
the name still leads to the file that was compared, as it was (found again
from the backup's directory at the destination; same file, size and times). A
file that changed while it was compared is neither taken nor said to be
another object: its write stays to be reconciled. This holds against what
the backup itself does; another program that writes under the backup's
directory at a destination meanwhile can change a blob after it was looked at
for the last time, as it can at any time after a copy is recorded, and only
`verify --deep` tells. A filesystem that has no sync for a
directory is taken at its word. `verified` means found in place with the recorded size; `verify --deep`
reads every recorded copy and compares its bytes with the digest. A filesystem destination is its absolute path; its marker
ties the record to the disk mounted there (§6.5 Enrollment, Admission). `run` backfills the current snapshot only; a file that only
earlier versions have is not copied to a destination added later.

### 6.8 File metadata, directories & special types (A)
A faithful restore needs more than bytes:
- **Attributes** (every entry): type, mode, uid/gid, mtime, and (for symlinks)
  the target — captured at snapshot, re-applied after writing content on restore.
- **Directories**, including **empty** ones, are recorded with their mode/owner,
  so the tree is reproduced exactly (the model is no longer file-only).
- **Symlinks** are stored as the link itself (the target as bytes, like any
  path); the scan does **not** follow them — avoiding duplicated data and loops.
  A source directory or file is resolved to its canonical path once, when it is
  configured.
- **Special files** (device/fifo/socket) are recorded as metadata only (no
  content); **sparse files** restore their holes where the OS supports it.
- **Hardlinks** are detected by (device, inode) and re-created as links on
  restore rather than duplicated (content dedups regardless).

## 7. Zero-knowledge store & integrity

Current catalog publication uses SQLite pages. It confirms new sealed pieces
and then the sealed manifest and tagged head at each destination before giving
credit. A manifest maps the complete image, including inherited pieces that
count by their earlier confirmation. Recovery checks that map and assembles
the image from the selected destination. See [the step 4 plan](docs/design/step-4-plan.md)
for the publication and recovery rules. Prune keeps evidence for the two
latest acknowledged catalogs at each destination. For a retention barrier it
publishes to bring the older of the pair through the barrier and the kept
seals. One invocation can publish up to two barrier generations. It checks
the digest of inherited pieces before writing a head for such a publication,
including on resume. It authenticates both retained heads and
checks their manifests and pieces before removing older heads (§8).

**Authenticity and rollback (current rule, paged format, #32, #41).** A head
(`heads/<g>`) is tagged with the catalog key, which only the founding
phrase, a recipient's slot and a backup host's `.wkey` give, and binds its generation, the latest version,
the destination's identity, the manifest (length and hash) and the image
commitment; the manifest and the pieces it maps are sealed and named by their
hashes, and the assembled image is checked against the commitment before
SQLite opens it. A tag gives authenticity only: an older genuine head still
verifies, so rollback is told against what this host's catalog remembers of
each destination, its floor (`floor_gen`, `floor_head`, the BLAKE3 of the
head). One rule (`destination::judge`) compares the newest head with it:
none, or one below it, is a rollback; another at it is a replacement; above
it a head is taken only if this catalog made it there (`PublicationHeads`)
or it carries the image commitment of the catalog it was recovered from.
Writers apply it at admission, after the marker rule
(`destination::marked_as_on_record`: the marker on record, its tag and
identity) (§6.5); plain `verify` applies both read-only, without the writer
lock, with the key cache (without a usable one the newest head is not
compared), and
fails for what they refuse: a destination whose marker is missing or another
one's is not this destination, and its newest head is not compared (its
credited catalog and pack copies are checked as anywhere; the summary tells
to settle the marker before a repair, which refuses it). Without a usable
key cache each destination opened with an identity is (unless the head on
record there changed on every look, which leaves it `NOT CHECKED`, with no
cache summary when no destination keeps a cache state) `NOT CHECKED: no key
cache` (none there), `NOT CHECKED: invalid key cache (see below)` (one there
that was refused: not a regular file, any group or other permission bit set,
damaged or another backup's; it has to be corrected or removed first) or
`NOT CHECKED: unreadable key cache` (one that could not be read). The
summary says once why; for a missing or invalid cache it adds that a command
asking for the mnemonic (`run`, `verify --repair`, which both write to the
destinations) writes it, and for an unreadable one it gives the read error,
with whose the cache is where that is known; `verify` itself writes none, and checks the pack
copies and the credited catalogs without it. A run that
can write at no destination, one at least for a newer head, stops before its
scan. The generation is printed by `run` and `verify`, so that a log keeps
it. A fresh client has no state: `recover` prints the generation, latest
version and completion time it is about to trust and installs only on a
typed `yes`, or with no question once `--at-least` (a generation kept from
such a log) is reached; below it nothing is installed. By default it also
refuses when a witness (a destination on record in the recovered catalog,
enrolled and attached, at its recorded place, with the marker on record and
an authenticated newest head) is newer, or holds another catalog of the same
generation; the witnesses are read before the answer and again after it (not
with `--generation`), and the head recovered from last, each an observation of its own moment (§8). A
store that controls every reachable destination can still serve one
consistent older catalog, which only `--at-least` or the time shown gives
away. A `restore` needs no freshness: it checks content by digest and keyed
id. Whoever holds the `.wkey` of a backup can tag catalogs for it (it can
already add anything a run adds), but cannot decrypt any content.

**Head format 3 and envelope format 2 (#45).** A head is `"backuph\0" ‖ 3
‖ generation ‖ version ‖ destination (16) ‖ manifest length ‖ manifest
hash ‖ image commitment ‖ n (one byte, 0 to 15) ‖ n slots of 186 bytes ‖
tag (32)` (`catalog_pages::head`), numbers u64 big-endian: 146 + 186·n
bytes, at most 2,936. The slots are those of the active recipients but
the founding one, in `recipient_id` order, copied from the catalog. The
tag is keyed BLAKE3 under the catalog key, domain `backup paged head with
recipients v1`, over every byte before it, slots included: a slot cannot
be changed, removed, added or reordered, and a head cannot be moved to
another generation's name, without the catalog key. Admission, verify,
prune and the initial slot read accept only the sixteen lengths of format
3 (`HEAD_LENGTHS`); at one of those lengths an unsupported format byte is
reported by its number. The authenticated recovery reader also reads a
145-byte format-2 head to refuse it by format and a 113-byte whole-file
head to say recovery needs a paged publication. An added recipient's
recovery instead refuses those lengths on the initial read. It reads the
slots before the tag can be checked (`unauthenticated_slots`), opens its
own, checks the keys against the backup reference (§3), and only then
authenticates the head with the catalog key the slot gave. A head is made
once per attempt and kept as made (`{generation}.{dest}.head` in the
publication directory): resume sends those bytes after their BLAKE3
matches the digest on record, never a head made again from the catalog,
whose recipients can have changed. Adding a recipient (at activation) and
removing an active one give up every pending attempt for the same reason.

A catalog piece or manifest is `magic ‖ 2 ‖ identity ‖ n (1 to 16) ‖ n ×
(ephemeral 32 ‖ wrapped key 61) ‖ zstd v2 frames`: one object key, wrapped
to each active recipient, the founding one first. The content id
(`catalog piece v2 {namespace} {id}`, `catalog manifest v2 {namespace}
{destination} {generation}`) is the associated data of every wrap and the
context of every frame. The count and the order of the wraps are covered
by the object's digest, which the manifest records for each piece and the
tagged head for the manifest. A reader tries each wrap with its own
private key. An envelope of another format is refused by its format byte.
A publication after a recipient was added is a fresh one and inherits no
piece, so it never maps a piece the new recipient cannot open; one after a
removal inherits pieces still wrapped to the removed recipient, which hold
only pages it could open before.

The earlier format, a single sealed catalog object, is described below as it
was, through **Catalog authenticity & rollback**; it is not what is
published now. It used `catalog/<g>` at the destination and `<g>.catalog`
in the local publication directory. The rollback rule above applies to the
current format.

- The store holds **only**: opaque whole-file blobs (packs later), the
  **encrypted catalogs** (sealed to the public key and tagged with the catalog
  key) for disaster recovery, a tagged head for each that names it (in clear:
  its generation, the latest version, the destination's identity, the
  catalog's length and hash), and the destination's marker (its identity,
  tagged). An S3 destination also holds, for a moment, the probe of a
  create-only check. It never sees plaintext paths/names. An export (§9) is
  the only way paths leave the host, made by the user's command and never
  written to a destination.
- The local plaintext catalog is the browsable map; the encrypted copy on the
  store is what a fresh machine restores from (mnemonic + store → rebuild).
- **Catalog upload is automatic and needs no prompt.** The catalog is a *critical
  dependency* — blobs are unrecoverable without it — so at the end of every
  run, and of a repair, the `<name>.db` is **sealed to the public key and
  published automatically at every admitted destination that is owed it**
  (Publication, below; no separate command, no operator action to forget) — so the catalog inherits the multi-destination
  redundancy of #19 for free. Sealing needs only the public key, and the tag the
  catalog key cached in `.wkey`, so a cron host can do both; only **pulling it
  back** for DR needs the mnemonic. The local `.wkey` is **never** uploaded. **At scale, don't re-upload the whole `.db`
  every run** (it holds every chunk id and can grow large): ship the delta
  (changed SQLite pages / WAL), or split a small **per-run manifest** (pushed
  every run) from the large **chunk index** (synced incrementally). Today the
  whole catalog is sealed each time (#46).
- **Publication (implemented, #35).** At the end of a run, and of a repair, the
  catalog is published at every admitted destination when one of them is
  owed it: its credit (`acked_gen`) is below the generation of a replaced
  key (`rekey_gen`), of a change of its copies, or of a completed version.
  The publication takes a new generation `g`, above the catalog's and above
  the head taken at each of those destinations when it was admitted. The
  name of a sealed catalog is no evidence of anything (anyone who can write
  there can make one, also at the last generation, `2^62`): an object in the
  way of a publication is a conflict at that destination alone, left as it
  is, and the next publication takes the next name. The whole catalog is copied
  with SQLite's backup API, sealed, and put on record with `g`, its digest
  and the digest of the head made for each destination (heads are
  deterministic: the same bytes are made again on resume). Only then is the
  sealed catalog kept in `.<name>.publish/<g>.catalog`, and at each
  destination `catalog/<g>` is created, then `heads/<g>`, both create-only
  (the same bytes there are confirmed, other bytes are a conflict, left as
  they are). Once both returned, one transaction raises the destination's
  floor to `g` and its credit to `g`, which seals there the versions it
  holds. The next command takes up what is pending from the kept catalog
  before it writes anything; a kept catalog that is gone, or not the one on
  record, abandons the publication (its `g` is never reused) and the
  destinations that did not confirm it are owed a new one. A pending head
  that a newer publication replaced at its destination is settled, and the
  kept catalog goes once nothing waits for it (a command that stopped before
  it let one go leaves it to the next). A dry run publishes nothing. `verify`
  looks at the catalog and the head that each destination has the credit
  of, by size or with `--deep` by bytes, also where a repair refused the
  destination for what it holds (its marker is its own): one that is gone or
  damaged, or a destination where no published catalog seals the latest
  version, fails a check (a catalog that is only older in what it records of
  the copies does not), and a repair takes the credit off (the
  floor stays) and publishes there again.
- **Store layout:** well-known names under the backup's namespace so a fresh
  client can bootstrap: the marker `destination`, `heads/<g>`, `catalog/<g>`,
  and the blobs (`<ab>/<cd>/<id>` on a disk, `blobs/<id>.<hash>` at S3). DR =
  `recover`: marker → highest head → sealed catalog, each checked with the
  catalog key → unseal with the mnemonic → restore (§8).
- Because the uploaded `<name>.db` is **sealed to the public key**, it can live on
  any untrusted third party (not just the blob store) without exposing data —
  useful for off-site/redundant copies, with no change to the trust model.
- **Catalog authenticity (#32) & rollback (#41):** the catalog is sealed to
  the public key, which is not a secret, so anyone can seal one, and a catalog
  cannot vouch for itself with a key it carries. What tells a genuine catalog
  apart is a tag made with the **catalog key**, an HKDF-labelled subkey of the
  mnemonic seed (§3), cached in `.wkey` on the host that runs backups and never
  uploaded. The host can therefore tag every catalog it uploads without a
  prompt; the store, or anyone who holds only the public key, cannot. A fresh
  machine derives the key again from the mnemonic and checks, in this order,
  before it trusts anything in what it fetched: the head's tag (the number of
  the catalog it names and the plain BLAKE3 of that sealed catalog, its tag
  included), the digest of the fetched object, the catalog's own tag, then it
  unseals those same bytes and checks the catalog's format, that its latest
  version is the one the head names, and that its public key is, byte for
  byte, the one the mnemonic gives, before it installs the catalog or a key
  cache. Tags are keyed BLAKE3 over a transcript in which every
  field is preceded by its length (8 bytes, big-endian) and the first field
  names the kind (`backup head v2`, `backup catalog v1`, `backup destination
  v1`); a sealed catalog is
  tagged as a stream, its length first (`utils::tag`). The tags come with the
  catalog upload and recovery of #35. A tag gives **authenticity** only: an
  older genuine catalog still verifies, so **rollback/truncation** detection
  comes from **locally remembered trusted state**, by the current rule stated
  at the start of this section.
- **Append-only / immutability (ransomware defense).** A run or repair
  creates every archival object with the create-only condition (packs,
  pieces and manifests named by their hash, heads by a generation above
  every one seen, the marker once); a retry or a confirmation at a name
  that holds the object reads it and never writes over it, so nothing needs
  an update path. A pack goes in a single-part transfer at the default part
  threshold; any request can be sent again after a lost answer. The store
  must enforce the routine client's inability to erase history. At S3, the
  routine credential needs reads, creates and listings, and no delete:
  deleting its own probes under `.tmp/` and aborting its stopped uploads
  are optional (without the abort grant they stay until the lifecycle rule
  aborts them), and a probe delete or abort refused by an access denial of
  the key (403 `AccessDenied`) ends that part of the admission sweep
  without an error. At a direct R2 endpoint only, 409
  `ObjectLockedByBucketPolicy` on a second probe PUT or completion proves
  non-replacement, not on an initial probe write. On an archival PUT or
  completion the same refusal calls for a comparison, like a 412: only
  matching bytes confirm a create whose answer was lost. A lock on an abort or probe
  delete leaves that item for a later admission, with a debug message.
  Keys that are not taken, an expired token, a clock too
  far off or a missing bucket are the sweep's error as before. Its deletes
  are refused because of its policy: the same key on an unprotected bucket
  is refused them as well. Without a delete it writes no delete marker; a
  PUT at an existing name does make the original noncurrent. Archival deletion stays with
  the separate credential used by `prune` (§8). "No delete" alone is not
  append-only: an unconditional PUT replaces the current object, and only a
  provider policy on `If-None-Match` (AWS) refuses it. History is therefore
  kept by the bucket: versioning with an Object Lock default retention set
  by someone other than the backup host. `verify --protection` reports
  what the routine key was allowed to do just now at a few names: after
  the marker is read whole (and judged with the key cache when there is
  one; no probe is sent when that read fails), the configured retention
  from the catalog, the bucket's default
  retention (never the lock of an object), a delete in each archival
  family at one new name outside the grammar, and an unconditional PUT at
  one new name under `.tmp/` (an unconditional PUT, unlike the tool's
  archival creates). A denied or failed lock read skips that PUT; a
  `501 NotImplemented` allows it without checksums. The deletes go to four distinct new names, one per
  directory. A probe is refused by 403 `AccessDenied`, accepted by a 2xx
  answer, and could not be probed for any other answer. The summary says
  what was sent and how it was answered, and draws no conclusion about the
  objects that are there, which are not tried; the lock line says what was
  read of the default and that the retention of each version is not read.
  A policy that names objects one by one, or another prefix, can answer the
  samples otherwise. It writes, so it is not a read-only check: an accepted
  delete may leave a delete marker at its name on a versioned bucket, an
  accepted PUT leaves a 5-byte object under `.tmp/` (locked only where the
  bucket has a default retention); a request sent again after a lost
  answer can leave more than one at the same name, and a request whose
  answer was lost may have taken effect though it is reported as not
  probed. The lifecycle rules make these eligible for removal, not
  removed: a lone delete marker at a name (not one of several), a `.tmp/`
  object by its age and, where locked, after its retention, when the
  provider runs its lifecycle. After an
  attack, the routine key is revoked and the tool needs a new key that can
  read before `verify` checks anything; the check is made from a catalog
  and key cache that were not on a compromised host; the work starts from a
  generation known to be good by a note kept off the host, since every
  head a compromised host published authenticates and the newest is not
  trusted for that; digest-named objects are picked by their BLAKE3, and
  the marker is reinstated before the newest head is compared, since
  `verify` compares it only once the marker is the one on record;
  `verify` (plain or deep) reads the marker, the newest head, the credited
  catalog (whose head can be another than the newest) and the pack copies,
  and reads no other head, so a candidate version of an older
  head is tested by recovering its generation (`recover --generation N`
  into an empty configuration directory, then a restore), which
  authenticates that head, its manifest and pieces; a refusal that names
  another object than the head is settled at that object, not by trying
  another version of the head. Going on from N loses the versions recorded
  after it, and a head above N refuses the destination while it is the
  current object at its name: the guide has the administrator hide those
  heads (a delete marker; the locked versions stay) before the repair that
  publishes, or start a new backup at another prefix. The next publications
  can then take numbers that were used before, so the note of a known-good
  generation carries its head's version ID. Versioned prune is not supported
  yet. Prune checks all buckets before making any canary and refuses enabled
  or suspended versioning even without Object Lock. On disk the separation
  depends on OS policy.
- Inherent leak (all dedup tools): the store sees **blob (later chunk) count
  and size distribution**, and from the heads how many catalogs were published
  and the number of the latest version. The length of a head tells how many
  recipients have a slot, and the count byte of a catalog piece or manifest
  how many recipients it is sealed to, so the store sees the number of
  recipients and when it changes (not who they are: a slot and a wrap name
  no recipient).

## 8. Restore, verify, prune & operations

- **Recover** (`engine::recover`, `backup recover NAME --from
  PATH|s3://host/bucket/prefix [--generation N] [--at-least G]`): under the backup's lock and only where nothing of a
  backup of the name is (the checks of `new`). The phrase gives the keys and
  the namespace. At the destination the marker, then the head (the highest, or
  `N`) are read and checked with the catalog key, and the head must name the
  marker's identity. The head gives the sealed manifest's length and BLAKE3.
  Recovery validates the manifest and its fetch bounds, authenticates and
  assembles the pieces into an image in `new`'s staging directory, and checks
  the image against the manifest and the head's commitment. The catalog is
  opened there, checked (format,
  the phrase's public key) and adopted in one transaction
  (`adopt_recovered`): its latest version must be the head's; the destination
  of the head's identity takes the path given, unless the path on record leads
  to the same directory (device and number, or links followed); every other
  destination on record at that directory is detached (kind `detached`, target
  `detached:<identity>`, no store, its records kept; `edit --to` of a disk with
  its marker takes the row back, records and floor included). From S3 the
  destination is bound by its canonical target, and every other S3 row on
  record is probed by its marker: one with the source's marker is that
  destination under another name and is detached as `detached-s3:<identity>`;
  a detached row is taken back only at a place of the kind it was. Publication `N`, which the catalog it seals could
  not hold, is recorded, the head acknowledged at the source and made its
  floor, its credit 0 (the next run or repair publishes there again before a
  version is sealed there), and `catalog_gen` at least `N`. A peer that got the
  same publication is admitted by the fence (the image commitment of `N` is on
  record). Then it is put in place as `new` puts a catalog in place, and the key
  cache is written; what is reported (the destinations, the latest version the
  source holds whole) is read before. A failure before the rename leaves
  nothing; one after it says the backup is in place. A catalog in the
  configuration directory with the same public key refuses the recovery (one
  writer), as does one that cannot be opened; this is looked at, and the
  catalog put in place, under an exclusive lock of the configuration directory
  that only recoveries take. Which destinations on record are the disk read is
  told by the identity (device and number) of the directory the store holds,
  not by where a path leads by then, and looked at again once the catalog is
  staged and once more first of all after the answer (a path changed after
  that is told by the next run, which refuses a destination whose marker is
  not its own). In that look the source is opened afresh from where the
  catalog records it (its path, or its S3 target), never through the store
  held so far (`Found::reopen`): a disk's namespace found there anew must be
  the directory held when it was read (device and number, the destination's
  own directory too), and its marker, read whole once with no other request
  (a store that answers reads and refuses HEAD recovers),
  must be the one the staging authenticated, judged by the rule admission
  and `verify` share (`destination::judge_marker`, bytes in, verdict out;
  each reads the marker its own way). What follows, the selected head last,
  is read through that fresh opening. One that cannot be opened or read, or
  is another, installs nothing, in a recovery's words (`Unconfirmed`: could
  not be read, or is not the one read; check that it is that destination and
  that its marker can be read; run the recovery again). The
  configuration directory is resolved to where it really is once, when the recovery begins.
  A head below `--at-least` (selected or asked for) is refused before
  anything is staged. Before the question, and again after the answer (not
  with `--generation`), the newest head of every witness (each other destination the adopted catalog
  has on record, enrolled and not detached) is read without writing (an S3
  one by its target, a disk only where its path holds the namespace; its
  marker must name its identity, and only an authenticated newest object
  counts) and
  compared with the recovered generation and its floor in the image: newer,
  the same or another catalog at that generation, older, rolled back or
  replaced, or not checked (unreachable, no namespace, another destination's
  marker, no authentication, no answer within 30 seconds; never fatal). A
  newer one, or another catalog at that generation, refuses a recovery
  without `--generation`, also once `--at-least` is reached ("two catalogs
  of this backup were published at generation G" for the second: the
  refusal tells to find out which host writes this backup now, then to take
  either catalog, by `--from` that destination or `--generation`); one
  rolled back or replaced does not, and is told on standard error, also with
  `-q`, before such a refusal (the refusal, `Contradicted`, carries them).
  One found so only in the look after the answer is told too, whether the
  catalog is then installed (`Recovered::damaged`) or not (`AfterAnswer`,
  the context of the refusal, carries it; `InstallFailed`, around the error
  of an installation that then fails, which keeps its words: nothing
  installed, or the catalog in place without its key cache); one told
  before the answer in the same state is not told twice.
  The wait of 30 seconds bounds the wait for a witness, not the process: a
  read stuck on a hung mount keeps its blocking thread, and the command may
  not end after it has installed or refused and printed which (its report,
  or the error); only its exit and status wait for that read. What
  is about to be trusted (generation, latest version, its `completed_at` by
  the backup host's clock, the number of completed versions, the other
  destinations) is written to the terminal the question is asked on, right
  before the question, and to standard output unless that is a terminal
  (then it is not repeated there);
  what was typed before the question is discarded (`tcflush`), and the
  catalog is installed only on a `yes` typed then, or without asking once
  `--at-least` is reached (the report printed unless `-q`); anything else,
  and a report that cannot be written to the terminal, removes the staging
  and installs nothing. After the answer (or without one) what was confirmed
  is looked at again, in this order: the source opened afresh and the
  bindings (`reopen`), then without `--generation` the witnesses (nothing is
  asked again), and the selected head (`final_check`) last, through the
  fresh opening, with nothing that waits on a destination between it and
  `put_in_place`. It refuses, installing nothing and saying so ("Nothing
  was installed", run the recovery again) with its reason, exactly when the
  source cannot be opened afresh or read, or is another namespace or marker;
  a binding changed (another path on record leads to the disk read or no
  longer does, another S3 destination's marker answers otherwise); without
  `--generation`, a witness now holds a newer catalog or another one at the
  same generation; or the selected head is gone or another, or is there and
  cannot be read or confirmed (`head_still_there`, with `--generation` too),
  or (without `--generation`) a newer one is there, or the final listing
  (`advance`) cannot be read, shows no head or a newest one below the
  selected head, lists a newer head that does not authenticate (and no newer
  one after it), or would take a fourth advance. A witness that became
  rolled back or replaced meanwhile is told and does not refuse. These are
  observations at different times: there is no atomic view of a store and
  the local install, and a head published after its look is told by the
  next run. With `--generation`, a head newer than the selected one is
  reported only when it authenticates as one of the destination's; newer
  heads that cannot be listed or read do not stop the recovery (the fence of
  a later run refuses the destination all the same). The selected head itself
  is read and confirmed either way, as above. Nothing is written at the
  destination. A destination
  recovered from an older generation still holds the newer heads, a history
  this catalog does not know: runs and repairs refuse it (the fence), and
  every other destination that holds one, until those heads are removed by
  hand, and a backup whose every destination holds one stops its runs;
  restores from it work. That is what the fence is for: a catalog older than a
  destination does not write there.

- **Restore**: resolve the target (file id /
  path / whole snapshot at a version) → read each file's manifest (ordered chunk
  ids) → fetch each chunk (pack range or object) → unwrap its content key with
  the mnemonic → decrypt → decompress → concatenate in order → verify the
  whole-file digest → write to `--into <root>` (restore to a defined root, #3)
  or the original path. **Restore order matters:** create **dirs first** → write
  file contents (temp + rename) → create **symlinks** → link **hardlinks** to
  already-restored targets → apply **mode/owner** → set **mtime last** (writing
  resets it). Selection by id/path/version already exists in `view`.

  **What is in place** (whole-file blobs, filesystem and S3 destinations; an S3
  row that was never enrolled is not read): `restore NAME [TARGET] --into DIR
  [--version N] [--overwrite] [--literal]`.
  - The version and the files are resolved before the mnemonic is asked for.
    The keypair is derived from the mnemonic once and compared with the public
    key of the catalog before a blob is fetched or anything is created in the
    output; the naming key is derived from the mnemonic too. The `.wkey` cache
    is not used. The catalog is opened read-only, as every command that only
    reads opens it (`SqliteCatalog::open_to_read`): its journal mode is left as
    it is, and a catalog in a directory that cannot be written is read as an
    unchanging file, unless a change waits in its write-ahead log or its
    rollback journal. (In a directory that can be written, a read-only
    connection still makes the `-shm` and `-wal` files if they are not there.)
  - A restore holds the shared reader lock for its local catalog
    connections, including the restore plan's attachment. It records
    nothing in the catalog or at a destination. A replan uses only an
    image of the format the restore started with.
  - Each distinct content is fetched once: from the destinations recorded to
    hold it, in configured order, then from the others as a read-only fallback
    (a copy without a record is the content if the key on record opens it and
    its keyed digest is the content id). Content is written only after that
    digest matches. A restore that needed such a copy says so and points to
    `verify --repair --deep`, which compares every copy with the recorded
    digest: it works from the good copy and writes the others again.
  - `--into` is required. A file goes to `DIR/<its whole original path>`. The
    writer opens `DIR` once and works relative to open directories from there,
    never following a link below `DIR`; a path on record with a `.` or `..`
    name is refused. A file is written to a temporary file in its directory,
    synced, and put in place by a rename that does not replace (Linux and
    macOS: `RENAME_NOREPLACE`, `RENAME_EXCL`), which fails when the name is
    taken, so nothing is replaced, also not what appeared a moment ago, and
    takes the temporary name away in the same step; where the system
    (FreeBSD) or the filesystem has none, by a hard link, which fails in the
    same way, and the removal of the temporary name after it. With
    `--overwrite` it is a rename that replaces (a file or a link, or a pipe
    where a pipe is recorded; never a directory, a device or a socket). The name of a temporary file carries 128 random bits
    chosen after the selection is fixed, so no selected name is that name under
    the naming rules of the volume (except the short names that FAT derives
    from the start of a name, see below); and the temporary files that exist are
    tracked by device and file number, so a name that did lead to one fails
    instead of being taken for an existing file or replaced. Names that are one
    file on the output volume are a conflict. Nothing is written into the
    configuration directory or a filesystem destination, and no link on the way
    to one is replaced: their paths are followed link by link (also through a
    link whose target is missing), and what is found is recognized by device
    and file number in every directory that is opened, above the root, and
    under the name of a file; by path where it does not exist. The catalog
    file, the other files of the configuration and SQLite's files next to the
    catalog are kept in the same way, wherever links put them. A part of such a
    directory mounted elsewhere is not recognized, and neither is what a link
    inside a destination leads to; short names (FAT) of temporary files are
    not random, so a selected file with such a name fails. The tree below `DIR` has to
    be left alone meanwhile: the writer holds descriptors, not the way to
    them, so a directory moved elsewhere by someone else is not detected and
    takes what is restored into it along; a restore into a directory others
    can write is not protected against them. Something found under a
    temporary name in the private staging directory instead of the entry
    that was made there is removed (`remove_substitution`) and the entry
    fails; a name in the place of the file that is not the file right after
    it is put in place is reported and left.
  - Entries take their mode and modification time (and their owner, when
    root restores): a file once it is whole, before it is put in place; a
    link or a pipe under a temporary name, then put in place; a directory
    last, what is in it first, deepest first. A selected directory that exists
    and is the restorer's own (root: the recorded owner's or root's), or any
    with `--overwrite`, is used and settled the same way, so a restore run
    again after one that was stopped gives the directories it made their
    attributes; one of another owner keeps its own and is reported when it
    differs. Sockets and devices are left out, and reported apart.
  - Without `--overwrite`, nothing that exists is changed, but a selected
    directory of the restorer's own (`restore::existing`, issue #56); an
    existing `DIR` that stands for the source `/` is used as it is and never
    settled. Not changed means its content, mode, owner, modification time
    and names: reading a file to compare it can move its access time,
    linking a missing name of a set to the file there gives that file one
    more name (its link count and change time move), and making or removing
    entries in a directory moves that directory's times (a selected
    directory of the restorer's own gets its recorded time again, one above
    the selection does not). A file,
    a link or a pipe that exists is in place only when it already is what
    this restore would have made there, found without changing it, and
    anything else is left alone and reported. A regular file has to have the
    recorded length, the mode and time a restore gives (`mode_for`; the time
    to the nanosecond, so on a filesystem with coarser times, or one that
    did not keep a mode, it is reported as existing and `--overwrite` goes
    over it), the restorer as owner (root: the recorded owner), the recorded
    group where the restore gives it, and as many names as the selected
    names of its set of hard links that lead to it (one for a file of no
    set; a name of a set restored again alone, with its other names in place
    from a restore of more, is reported as existing); it is looked at by
    name, then opened without following a link, with `O_NONBLOCK` and without
    taking a terminal (what took its name in between, unless it is a link,
    is opened before it is refused), checked to be that regular file by device and file number (a
    file the restorer may not open to read is left alone and reported), read once
    and compared with the content id by the keyed digest a staged file
    passes, and kept only if its descriptor tells the same afterwards. It
    stands in for the destinations: nothing is fetched for its content, and
    a missing name of that content is linked to it (its set of hard links) or
    copied from it and checked again. A link needs the recorded bytes (read
    from the inode that was looked at) and a restore's owner and time; a pipe
    a restore's owner, mode and time, and is not opened. A restore gives a
    file, a link or a pipe its attributes before it puts it in place, so what
    a stopped restore put in place passes, except a file whose temporary
    name a kill left beside it (where a hard link puts a file in place, and
    on every system while another name of its set is linked in the staging):
    it has a name too many until that temporary directory is removed, and a
    restore run again before that gives its missing names a file of their
    own. A temporary directory of another restore found in a
    selected directory that was there is reported and left: nothing tells
    whether that restore still runs.
  - A file that is not restored (its content cannot be had, something else has
    its name, it cannot be written) is reported and the others go on; the
    command exits 0 when every selected entry is in place, whether it was
    restored or found in place and checked, and nothing was left behind that
    the restore reports as a failure; sockets and devices are left out.
- **Verify / check (B):** `verify [--deep] [--repair]` — confirm referenced
  chunks/packs exist on each destination (cheap), optionally re-download and
  re-hash (deep), and reconcile catalog↔store drift (e.g. catalog says uploaded
  but the object is missing). Essential against an untrusted/bit-rotting store.
- **Status (C, built):** `status <name> [--json] [--max-age D]
  [--allow-behind D]` reads the
  catalog alone, in one read transaction, under the readers' lock: no
  destination, no mnemonic, and it answers while a run works. It changes
  neither the catalog nor the key cache; as a first reader it can create the
  empty readers' lock file (`{name}.read`), and `SQLite` its shared-memory
  file and an empty write-ahead log beside the catalog. For
  each destination it tells the newest version held and the newest
  **sealed** (by the `VersionSeals` rule), what it lacks of the latest
  version (chunks and bytes, counted only where that version is not on
  record as held), its counted and retiring pack copies, unconfirmed pack
  writes and conflicts, the published catalog (credit, a pending
  publication, a publication owed, a withdrawn credit) and the deletes prune
  left pending with their refusals. "Recent failures" are what the catalog
  has on record; no log of runs is kept. The backup is ok when there is a
  completed version, at least one destination is configured, the version is
  sealed at every configured destination, no destination is refused by its
  store from its record alone (a disk whose path may name S3:
  `storage::refused_by_record`, the rule `Store::open` applies), no
  destination has credit without an acknowledged head of that generation and
  state digest on record (what `verify` calls inconsistent publication
  evidence), no destination is owed a fresh publication (stricter than
  `view`: credit stays on a distrusted catalog until `verify --repair`, and
  every call says so until a fresh publication is acknowledged), the version
  is not dated more than five minutes ahead of the clock, and it is not
  older than `--max-age`; exit 0 when ok, 1 when not (after the reasons), 75
  while a migration runs. A rotated disk that is away does not seal the
  latest version: with `--allow-behind`, a destination that can hold records
  (a disk or an S3 one: the rule reads the catalog alone) and does not seal
  it is no reason while the newest version it seals (`LATEST_SEALED`, one
  indexed statement per destination) completed no longer ago than the
  duration, is not dated more than five minutes ahead of the clock, and
  another destination seals the latest; otherwise its reason tells that
  version and its age (or that its date is ahead of the clock). The waiver
  applies to that reason alone (`Reason::Unsealed`); every other reason of
  the destination (`Reason::Standing`: refused by its record, a fresh
  publication owed, a credit without evidence) stands, sealed or not. `--json` is a versioned object for monitoring
  (`schema: 1`). See [step 7](docs/design/step-7-status.md).
- **Prune + retention (C, built):** under the writer lock, admit every
  configured destination by marker and head. Before committing new retention,
  prove deletion at each destination with a synced canary journal and check
  the markers and tips again. A read-only preflight can finish an already
  clean invocation under that lock. Settle stopped writes, publications and
  earlier retirements before applying the union of the keep-last, UTC calendar and
  keep-within rules. A policy-free invocation settles and cleans up existing
  work. The dry run reads one catalog snapshot without a writer lock or store.
  - Mark the kept versions (always including the highest completed ID), the
    entry intervals they intersect, and the contents and chunks those entries
    use. Verify counted coverage of the kept versions at each destination,
    repack selected mixed copies as needed and confirm a baseline catalog
    before committing retention. The transaction preserves pruned version
    IDs as interval endpoints, sweeps unreferenced metadata, and marks the
    selected copies `retiring`. They cease to count toward holding and seal
    proofs, and keep their bytes, maps and wraps for fallback.
  - Publish until the older of the destination's two retained catalogs
    covers the retirement barrier and kept seals. Prove both retained
    catalogs at the destination before deleting older authenticated heads.
    An authenticated head between the two requires another acknowledgment
    before it can go. Sweep aged manifests and pieces outside the retained
    and pending catalogs and their reuse bases when all remaining heads
    are accounted for. A pack delete needs valid credit at or above its retirement
    generation at every configured destination. Both retained catalogs at
    the destination of deletion must map counted survivors, and prune
    reads back and checks an encoding for each affected live chunk there.
    A later survivor requires newer retained catalogs. A stopped first run
    with no completed history or head can reclaim unused packs once prune
    proves the tips are empty. Unproved deletes wait for a later pass.
    Each delete is journaled and synced before dispatch and settles only
    on confirmed absence. The last copy's settlement frees the map and any
    unused encodings and wraps when no other record pins them.
  - For S3 use each destination's routine configuration or optionally
    `--s3-admin-config FILE`, a private file with a distinct access key ID
    at the same place for every S3 host. A bad override never falls back.
    The selected key must be allowed to delete archival objects and, outside
    R2, list versions and check bucket versioning (`s3:GetBucketVersioning`)
    and Object Lock. Both AWS key overrides must be unset. Prune refuses
    Object Lock and stops when it detects versioned deletes or canary
    remnants. An unsupported API prevents the proof
    independently of the key. The host running prune needs access to the
    catalog, its lock and configuration directory. It also needs the routine
    s3m config with usable keys even with an override: prune compares both
    configurations before contacting a destination. The routine key needs
    get and list as well as write, but need not grant archival delete.
  - **R2 bucket locks.** Classify the actual HTTPS account endpoint, not
    its alias. The archive is `<prefix>/<namespace>/`; the probe and
    canary use `<prefix>.tmp/<namespace>/` so a rule on `<prefix>/`
    excludes them. Without a prefix these are `<namespace>/` and
    `<namespace>.tmp/`. The canary's absence listing uses its own prefix.
    Reject a stopped journal for the other layout rather than claiming
    absence at a different key. A lock on a canary keeps the journal,
    prevents new retention and excludes that site from dispatch. Other
    sites can settle writes and clean up heads and catalog objects, but
    cross-site pack proofs still require every site.
    A single-key 409 `ObjectLockedByBucketPolicy` or that per-key error
    in a 200 leaves the archival intent unconfirmed. Only acknowledged
    siblings absent from the checked listing can settle after the fence.
    Reauthenticate each pending, lock-refused old head after dispatch.
    Pin its manifest and pieces from checked local state for that manifest
    or open the remote manifest with a recipient key. Only then admit the
    head to the sweep inventory. An inconclusive closure withholds the
    sweep. These pins add no credit to the retained pair or pack proof.
    Count locks once across barrier passes and reprove on the next prune.
    Report the count and
    an example name. Archival locks alone defer deletion successfully,
    like age. A locked canary, denial or failed proof still exits 1.
  - **Disk exception.** An ordinary writable disk grants deletion through
    OS file permissions. Separating routine and prune access there takes
    an OS policy that makes routine access append-only and gives prune
    deletion access. Run and repair send no archival deletes.
- **Locking (B):** a catalog lock prevents concurrent `run`/`prune` on the same
  backup from corrupting state. *Implemented:* every command that writes to a
  backup (`run`, `verify --repair`, live `prune`, an `edit` that changes
  something, `new`, `recover`) holds an exclusive `flock` on `<name>.lock`
  in the config directory. A second process fails at once with exit status
  75 (`EX_TEMPFAIL`), before it asks for the mnemonic. `run`,
  `verify --repair` and `prune` can wait with `--wait`. The kernel drops the
  lock when the holder exits, so there is no stale lock to break. Everything
  that writes for a `run` or a repair holds a share of the lock until it is
  done (the worker tasks, the thread that commits the metadata, each step
  that moves a blob into place),
  and a run that fails waits for its workers before it returns, so the lock is
  not free while something of a failed or abandoned run still writes to the
  catalog or puts a blob in place (the skipped-files log, a diagnostics file,
  is outside this guarantee). Readers share `<name>.read` for the lifetime
  of open catalog connections. An older supported format requires the
  migration to take `<name>.read` exclusively after taking `<name>.lock`.
  The migration releases the reader lock before the writing command opens
  the catalog normally. Both lock files stay in place.

## 9. Future / deferred

- **Async change tracking / `watch` mode (#6):** a Dropbox-like daemon that
  records filesystem changes continuously and digests them on a schedule/priority
  (vs. today's on-demand `run`). A future operational mode on top of the same
  data plane.
- **Browse export and view key (built, #47):** the catalog stays
  encrypted-by-default (zero-knowledge) at the store. A remote browse UI gets
  a **browse export** instead (`backup export NAME FILE`, `engine::export`):
  a new SQLite file (`application_id` `bckv`, export format 1 in
  `user_version`, its schema fixed in `tests/fixtures/export/schema-1.sql`)
  made from one read-only snapshot of the catalog under its reader lock. It
  holds the tree and its history (directories, names as bytes with their
  shown spelling, kinds, sizes, modes, mtimes, link targets, file ids, unread
  roots), the completed versions, and per version which destinations (by
  number and kind) hold it and whether it is sealed there. It holds no key
  material, no content or chunk ids (their equality would tell duplicates,
  renames and reverts), no pack names, marker identities, namespaces or
  publication evidence, no owners, inode or device numbers, and nothing of
  what the catalog records of a destination's address. The names, paths and
  link targets of the user's files are exported as they are, and whatever
  they spell is in it (a link to a destination spells its path): a browser of
  the history shows them. Sizes, nanosecond times, the shape of the tree and
  its changes between versions tell when the machine is used and can
  identify known files; the times of the runs and of the export are in it.
  The command's warning and `docs/exporting.md` say all of that. A destination's pack
  totals are those of the whole backup, so a one-version export gives 0 for
  them. `engine::export::inventory` classifies every catalog column,
  generated ones included (`pragma_table_xinfo`), and its test fails on one
  that is not.
  The export is **sealed to a view key** by default (`--plain` writes it as it
  is): 32 random bytes **independent of the mnemonic**, fresh per export or
  kept in a key file the user names. The envelope is `backupV\0 ‖ 1 ‖ salt(32)`
  and the frames of blob version 2 over one zstd frame, under
  HKDF-SHA256(salt, view key, `backup browse export v1`), the header as
  associated data (`tests/fixtures/export/sealed-1.kat`). An HKDF subkey of
  the seed was rejected: it could not be revoked or rotated once typed into a
  third party's page, making exports unattended would put it in `.wkey`, and
  re-deriving it buys nothing while the catalog is on the host. An X25519 view
  keypair was rejected: sealing without the view secret protects nothing on a
  host that holds the plaintext catalog, and it would need a catalog change
  and a mnemonic prompt for every backup. Sealing keeps the tree from whoever
  only stores the file; a page given the key can read all of it.
  `backup unseal` opens a sealed export into a new file, byte for byte the
  plain export, so the user can look at what they share; it streams the
  frames (memory is one frame and the zstd window), needs no backup, and
  checks the marks of an export in the SQLite header (`application_id`,
  format) before success, nothing else of the database: the key that opens
  also seals, so a holder of the view key can seal anything, and what reads
  an export treats it as input from any holder. It writes the file as the
  frames open: killed, it leaves an authenticated prefix there (0600), as
  `export` leaves a part of its output.
  No command reads an export as a catalog, and a view key opens neither
  content nor a catalog the tool trusts.
  The output of `export` and `unseal` and a key file `export` makes are made
  through a descriptor of their directory (`engine::export::made`), and on a
  failure removed only through it, after the name's device and file number
  were compared with the file made, whose descriptor is held until then; a
  name that leads elsewhere is left and the failure says so. A process that
  can write that directory can still put another file at the name between
  the comparison and the unlink, and that file is then removed: no system
  call unlinks a name only if it names a given file. The plain export takes the place of an opt-in plaintext
  catalog. A new key derived from the mnemonic still gets a new HKDF label of
  its own (like the naming key).
- **Nice-to-have (later):** snapshot tags/labels (name a version "pre-upgrade")
  alongside numeric versions; upload throttling, retry/backoff and parallelism
  knobs; S3 storage-class / lifecycle (cold tiers).
- **Known limitation — key rotation is a new backup.** Removing a
  recipient (§3) stops wrapping new keys to it, but nothing takes back the
  naming key and the catalog key it holds: they derive from the founding
  phrase, which is the backup's identity (its namespace, its key cache).
  To exclude a recipient from future backups, make a separate backup with
  a new phrase (`backup new`). It has different keys; the old keys still
  work on copies the recipient already has and on previously readable
  objects they can still fetch. More than one keyholder is covered by
  recipients (§6.3) without rotation.
- **Deferred — signed heads.** Every recipient holds the catalog key, so
  any of them can tag heads and catalogs that the others' `recover`
  accepts; a recipient that can verify a head but not make one would need
  a signature (for example an Ed25519 key from the founding seed under a
  new label) and a new marker, since the marker is written once and never
  replaced. For a recipient who does not write, read-only storage access
  is recommended: recovery and restore write nothing at a destination.
  The operator chooses that access; `backup` neither assigns credentials
  nor enforces storage permissions. Recipients that can only read or only
  verify, recovery by several phrases together, a label per recipient,
  recipients given to `new`, and recovery without the backup reference
  are not implemented either.
- **Non-goal — cross-backup / cross-tenant global dedup:** rejected for privacy;
  dedup is per-backup, keyed by the naming key.
- **Non-goal — OS-keyring / TPM-backed key-cache storage** (would harden against
  an active local-root adversary).
- **Non-goal — encrypting path/name columns** (kept plaintext locally for the map).

## 10. Status & implementation checklist

Tick items as they land. Phases are ordered to exercise the whole pipeline with
the least risk; nothing in a later phase blocks an earlier one.

### Done
- [x] Metadata engine: scan, version intervals, restore-metadata queries
- [x] Keyed-BLAKE3 content identifiers
- [x] Key management: mnemonic → X25519 keypair, naming key and catalog key
      (HKDF labels), `.wkey` cache bound to the public key (#32)
- [x] Per-file content key generated + wrapped to the public key
- [x] Commands: `new`, `edit`, `run` (metadata scan), `show`, `view`/`browse` (+ file ids)
- [x] `restore` command wired as a placeholder (replaced by the real one below)

### Phase 1 — local content round-trip
- [ ] `run` refactor: metadata-only, stat-based change detection (§6.7, #37)
- [ ] File metadata capture: mode/uid/gid/mtime, symlinks (not followed), empty
      dirs, special files, hardlinks (§6.8, #37)
- [x] Compression: zstd + codec tag (§6.3)
- [x] Per-content encryption: ChaCha20-Poly1305, content id + codec bound as AAD,
      per-content key wrapped to the public key (whole-file blobs; per-chunk later) (§6.3)
- [x] Local `Storage` backend (sharded blobs, temp + link, or rename without
      replacing) (§6.5)
- [x] Storage backend trait with typed object keys and a backend contract test
      suite; `run` and `verify` use only the trait (§6.5)
- [x] `restore` from filesystem and S3 destinations: fetch → decrypt →
      decompress → verify the keyed digest → write below `--into` (§8)
- [x] `restore`: re-apply attributes, links, empty directories, pipes (§6.8, §8);
      hard links not yet
- [x] Catalog lock against concurrent `run`/`verify --repair`/`prune`/
      `edit`/`new`/`recover` (§8)

### Phase 2 — remote & redundancy
- [x] Filesystem backend (any path/mount/FUSE: NFS, drives, s3fs, Cryptomator) (§6.5)
- [x] S3 backend on `s3m-core` (vendor-agnostic; blobs above 128 MiB in parts,
      created only where nothing is; a stopped upload is sent again, not
      resumed) (§6.5, #34)
- [x] Multi-destination upload (filesystem and S3, parallel), per-destination
      upload state + sealing, and resuming an interrupted run (§6.7, #19)
- [~] Streaming + scratch/buffer dir (§6.5, #8): files are sealed, checked,
      copied and restored as streams (blob version 2), with a spool in the
      temporary directory (`--temp-dir`); packs later
- [x] Destinations config via `-t/--to`; S3 hosts and keys from s3m's
      `config.yml`, overridden by `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` (§6.7)
- [~] Append-only credential + Object Lock/WORM support (ransomware defense) (§7, #39):
      a routine key without delete rights, a protected-bucket guide and
      `verify --protection`; checksummed writes and per-destination retention.
      Prune on a versioned bucket remains.
- [x] `status` command (§8, #40)
- [x] Automatic sealed-catalog upload + store layout + DR pull (`recover`) (§7, #35)
- [x] Incremental catalog publication by SQLite page (§7, #46)

### Phase 3 — integrity & lifecycle
- [x] Catalog and head tags with the mnemonic-derived catalog key (§7, #32)
- [x] Tag the uploaded catalogs and check them at recovery (#35)
- [x] Rollback state: writers fence each destination's heads against the
      floor they recorded (§6.5), `verify` reports the same, `run` and
      `verify` print the generation, and `recover` shows what it trusts, asks,
      takes `--at-least` and checks the other destinations (#41, §7)
- [x] `verify`/`check` `--repair` — existence and size check + repair (copy from a
      healthy destination after comparing it with the recorded digest, else work
      from an unrecorded copy that matches, else re-seal from source); `--deep` reads
      and re-hashes every recorded copy (§8)
- [ ] Ordered catalog migrations, before the first release meant for real
      backups (§4, #25)
- [x] `prune` + GFS retention, with an optional separate delete-capable S3 credential (§8, #44, #57)
      Versioned and Object Lock reclamation remains #39.

### Phase 4 — chunking & packs
- [ ] FastCDC chunking + file manifests (`FileChunks`) (§6.1, §6.4, #42)
- [ ] Schema migration: `Chunks` / `ChunkKeys` / manifest `Files` / `Entries` table (§6.6)
- [ ] Pack files + index (§6.5, #43)

### Phase 5 — nice-to-have / later
- [x] Multi-recipient encryption (§6.3, #45)
- [ ] Async `watch` mode (§9, #6)
- [ ] Snapshot tags/labels (§9)
- [ ] Upload throttling / retry-backoff / parallelism; S3 storage classes (§9)
- [ ] AES-256-GCM cipher option (§6.3)
- [x] Fix `-c/--config` (was ignored by every command except `new`; now resolved
      once in `start` and threaded through `GlobalArgs`) (§9)

> Note — behavior change in Phase 1: today's `run` hashes file content during the
> scan, and seals and stores it in the same command. The target (§6.7) makes `run` metadata-only and moves
> hashing/CDC/dedup into the upload phase, so each changed file is read once.

## 11. Issue backlog mapping

This document consolidates the early design issues; each maps to a section here.

| Issue | Topic | Section | Status |
|---|---|---|---|
| #1 | compress then encrypt | §6.3 | implemented |
| #3 | backup layout / restore-to-root / distributed tree | §6.5, §8 | implemented (restore to a directory) |
| #4 | ChaCha20-Poly1305 default, AES-256 fallback, chunk encrypt | §6.3 | implemented (ChaCha20-Poly1305) |
| #5 | zstd compression (xz optional) | §6.3 | implemented (zstd) |
| #6 | async change tracking (watch mode) | §9 | future (issue closed) |
| #8 | streaming to S3, buffer dir, split size | §6.5, §6.7 | implemented (whole-file blobs) |
| #18 | list files with id to restore | `view`/`browse` | **implemented** |
| #19 | back up to multiple locations (S3 + mount) | §6.7 | **implemented** |
| #47 | browse-only export for a dashboard, view key | §9, `backup export`, `backup unseal` | **implemented** |
