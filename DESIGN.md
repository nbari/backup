# Design

`backup` keeps versioned files at one or more filesystem or S3 destinations.
A single bucket and one read/write credential suffice. The writer encrypts
before uploading; the store does not need to understand SQLite or possess a
backup key. A complete version at one destination can be restored without
the original machine. No command starts a storage helper or prunes on a timer.
The [command reference](docs/commands.md) describes the available interface.

## Identity, authority and limits

`new` prints 24 founding words. They derive the founder's signing identity,
recipient private key and backup secrets. The 32-byte backup ID binds both
founder public keys and their suites; a public backup reference pins that ID.
An added person's own 24 words derive their recipient key, not the founder's.
Keep phrases offline. The local `NAME.writer` file contains a certified writer
credential for unattended publication. It can open catalogs and sign heads for
its term, but cannot decrypt stored file bytes without a recipient private key.

A term has a number, salt and founder certificate. The writer signs each head
with ML-DSA-65 and Ed25519. Recipient slots and session-key wraps use X-Wing
(ML-KEM-768 and X25519). An active co-owner can restore and publish in the
certified term. A reader grant allows restore but not signing; a browse grant
opens only names for its term and epoch. These are format roles: the CLI's
`edit --add-recipient` adds a **co-owner**. Up to 16 people, including the
founder, may hold file-reading grants. Activation requires a wrap for each
live session and the recipient's slot. Removing a co-owner requires the
founder and a new certified term; removing a reader rotates the epoch. An
older publication and any keys or files already obtained remain usable.

A storage key alone cannot forge a signed catalog or open file contents. A
store can still withhold, delete or replay objects and see their names, padded
lengths, public head fields, slot counts, timing and access patterns. Code
running on the writer can capture source files, sign false catalogs, or steal
words typed there. Protect the host and keep independent evidence of a known
good catalog. Authenticity does not establish freshness or availability. See
[Security](docs/security.md) and [Protect a bucket](docs/protected-bucket.md).

## Local record and source scan

SQLite is authoritative for this writer. The working catalog is format 60,
marked `bckp`, with the base64-encoded backup ID in `Config.public_key`.
Refuse an unsupported format before modifying the catalog or its sidecars.
A named writer locks the backup, and work that could outlive its caller keeps
the lock. Readers share the reader lock; only the named writer under both
locks can roll back an interrupted catalog write. Never replace a catalog
with a saved copy. See [Catalog access](docs/agents/catalog-access.md).

Source paths and symlink targets are bytes, not normalized text; display an
escaped spelling without changing the bytes used for lookup. The catalog
holds names, history and metadata in plaintext so a local user can browse
by path, file ID or version. Entries have version intervals. The scanner
records directories (including empty ones), links and special files, as well
as file contents, ownership, mode, times and available native metadata.

A `run` scans, reads changed files and stores their data in the same command.
It reuses unchanged observations when safe; it does not obtain an atomic
filesystem snapshot. Unreadable sources, carried entries and reads that did
not stabilize are reported, not silently called fresh reads. Quiesce or dump
a live database when a coherent application state matters. Confirmed writes
survive a stopped scan; an incomplete version is not a completed restore
point. See [Scanning](docs/agents/scanning.md) and [What is saved](docs/what-is-saved.md).

## Chunks, packs and copies

Keyed FastCDC divides files into content-defined chunks (default 256 KiB
minimum, 1 MiB average, 4 MiB maximum). Keyed BLAKE3 permits deduplication
within one backup without a global content ID. Empty content needs no chunks;
a single chunk is referenced directly; larger contents have an ordered map
and a separate digest of all logical bytes. A version is not a delta against
the preceding one. Indirect file attributes also use content and chunk maps.

A session supplies up to 1,024 pack keys. Wrap session keys for recipients,
not every encoding. Seal raw or zstd-compressed chunks under format 4 with
ChaCha20-Poly1305; reserve the sequence before sealing. Packs have a fresh
16-byte salt, contiguous encoding extents and padding after the body. The
stored length and BLAKE3 cover the whole padded pack. Repacking may copy
verified encodings unchanged; an encoding keeps its key ident, sequence and
codec independently of the physical pack that now holds it. Bounded spools
and range reads avoid keeping whole files in memory.

A stored copy requires three things **in order**: a synced local intent, a
successful immutable create or confirmation at the destination, and a catalog
commit for that copy. Retry an uncertain write from its record; do not count a
successful send alone or overwrite a conflicting object. A version is *held*
at a destination when counted copies cover its required chunks; it is *sealed*
there when an acknowledged catalog reaches the holding's generation threshold.
A head floor alone is not publication credit. See [Packs and copies](docs/agents/packs.md).

## Objects and publication

Disk and S3 use the same archive under a namespace: the first 16 bytes of the
backup ID in lowercase hex. The marker binds the destination identity and
founder keys. Open the intended namespace and compare the marker before
trusting any destination records. An absent disk, denied request, or incomplete
listing is not evidence that an object is missing. S3 credentials live in
s3m's configuration, not in the catalog. Disk writes must not follow links
below the destination. See [Destinations](docs/agents/destinations.md).

| Object below the namespace | Purpose |
|---|---|
| `destination` | Format-2 marker, created once. |
| `packs/<hh>/<hash>` | Padded ciphertext; hash of the stored object. |
| `catalog-pieces/<hh>/<hash>` | Format-3 sealed pieces holding pages of an archive image. |
| `catalog-manifests/<hh>/<hash>` | Format-3 manifest with recipient slots and separately protected maps of the names and content images. |
| `heads/<term>-<salt mark>/<generation>` | Format-4 signed, destination-bound head naming one manifest and committing to the two images. |

Never serialize the working database as the archive. The names image records
entries and history; the content image records chunks, locations, grants and
publication evidence. The writer checks the pair against a single working
state, validates sealed pieces against their original baseline and verifies
the reconstructed image streams before signing. Compaction reseals all pieces
so a removed name cannot survive in an unused slot. The local pair is a
builder cache, not a source for repairing the authoritative working catalog.

Reserve a generation; a new publication's parent is the last acknowledged
one. Pin the exact sealed bytes, create or confirm pieces, then the manifest,
then the head. Credit a destination only after its head is confirmed there.
Resume a pending attempt with its bytes, not a new signature or fresh keys.
A conflict stays in place. Give up an attempt before advancing; never reuse
its generation. A successful publication elsewhere cannot cancel a refusal.

## Reading, recovery and restore

Select an admitted head of the highest proven term. A different certificate
message at that term is a fork, not a tie to break by listing order. A writer
checks local floors and head evidence; rollback, replacement, or an unknown
writer blocks further writes there. Without local evidence a fresh host can
be shown an older genuine catalog. A generation floor sets a lower bound; a
catalog code independently recorded while healthy pins an exact publication.
A slot-derived key cannot authenticate the head that named that slot.

Check the manifest and mapped pieces, then the image digests, head commitment,
SQLite integrity, row relations and pack extents **before** using any row.
`view --from` and `restore --from` use private scratch, not the builder's
image directory. `recover` reconstructs a new working catalog from checked live
rows plus all entries needed for physical coverage of present packs. Restore
allocation floors from `Meta` and build indexes after loading. Recheck the
source, witnesses and selected head before installing under an unused name.
Recovery writes nothing at the destination. A founder starts a new certified
term; a co-owner stays in the admitted term. An adopted floor is not credit.
Stop the original writer before using a recovered catalog for writes.

To restore, open the appropriate session wrap, verify encoding and chunk
identities, and check the reconstructed logical content and length. Try other
locations when a copy fails, including for a chunk with an accepted-loss row.
Stage files below the chosen output root. Do not follow links underneath it,
replace existing entries without permission, or overwrite the backup's own
catalog, writer files, locks or destinations. Restore hard links and native
metadata where supported, settling directories after their children. Leave
unrecoverable files unwritten and list omissions, including individual
attributes. Streaming to stdout can yield a verified prefix before an error;
its caller must check the exit status. See [Recovery](docs/recovery.md) and
[Restore and export](docs/agents/restore-and-export.md).

## Verification, retention and export

`status` describes **recorded** coverage and health; `verify` actually checks
objects. Size checks cannot detect equal-length damage. A deep read checks
stored bytes; neither replaces a restore rehearsal. Repair can copy verified
encodings or reseal matching source bytes; uncertainty never takes a copy or
credit off record. Repair and run never delete archival objects. See
[Verification and status](docs/agents/verification-and-status.md).

Only explicit prune applies retention. Prove kept content, retained head and
catalog-object coverage, and surviving packs at each destination before
sending a delete. Keep the newest two acknowledged heads and all heads that
cannot be removed, including locked heads. An uncovered or outside-line head
blocks deletion there. Journal the intent and sync before dispatch; reprove
on resume, even before settling an apparent absence. Only confirmed absence
settles the intent. An accepted-loss row in the current catalog and both
retained witnesses can waive coverage for that chunk, never authorize deletion
of a pack that may still contain it. Keep pending work when retention or a
legal hold prevents settlement. See [Prune](docs/agents/prune.md).

An export is a separate, browse-only SQLite listing, **not** an archive image
or recovery catalog. By default its fresh data key is wrapped with X-Wing to
an export recipient whose 24 words are independent of the backup. The header
reveals the backup ID; sealing protects the listing from readers without the
phrase, not from the application to which the phrase is entrusted. The
recipient's public key suffices to make an envelope, so an export is not a
signed assertion by the backup's writer. See [Exporting](docs/exporting.md).
