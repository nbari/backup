# Catalog publication, recovery, and recipients

## Format and identity

The working catalog is **not** the archive schema. `src/format1` defines the
format 1 credentials, marker, head, manifest, piece, pack, and image checks.
The 32-byte backup ID binds both founder public keys and their suites. Pin the
full ID; its first 16 bytes as lowercase hex name the namespace. Inside it:

| Key | What is bound |
|---|---|
| `destination` | Format-2 marker, both founder keys and a random destination ID; no tag and no signature. |
| `heads/<term>-<salt mark>/<generation>` | Fixed 8,956-byte format-4 head: destination, certified writer, term and epoch, generation, image commitment and manifest extent. |
| `catalog-manifests/<hh>/<hash>` | Format-3 manifest: recipient slots and separately encrypted names and content page maps. |
| `catalog-pieces/<hh>/<hash>` | Format-3 sealed pieces. Their names hash **all stored bytes**, not their plaintext pages. |

A writer term is a number **and salt**. A different certificate message at the
same highest proven term is a fork; do not compare signature bytes or choose
by listing order. An unrelated writer, lower floor, or different head at the
floor refuses admission. Unknown reads neither lower floors nor prove absence.

## Checked image pair

`db::sqlite::images` builds `names.db` and `content.db` under the writer lock.
Names include versions, paths, entries and metadata. Content includes chunk
maps, locations, keys, sessions and their wraps. Never use this directory as
a reader's scratch. The working catalog's mark covers the pair's identity,
revision, lengths, digests and number floors. Missing/mismatched files or a hot
journal require rebuilding **both** from the working catalog. Do not rebuild
the working catalog from local images.

Sync an unchecked mark before updating. Seal new pieces, reopen them, check
inherited pieces against the original sealed baseline, and reassemble both
byte streams in page order. Validate commitments, SQLite integrity and row
relations; compare archival rows against the working catalog in primary-key
order before marking the pair current. Count distinct slots separately from
references. After a failed comparison rebuild and recheck once; no publish or
prune if still inconsistent. Compaction reseals *all* pieces: never inherit
a slot containing a name that should have been removed.

## Intent, acknowledgement and retry

A live chunk requires a place or an explicit `LostChunks` row. Reserve the
generation permanently. Compare and seal the images; pin each destination's
attempt, including exact manifest, head, new pieces and inherited baseline.
Create/confirm pieces first, then the manifest, **then the head**. Only a
confirmed head acknowledged in the catalog transaction changes credit and
raises its floor. The publication's parent is the last **acknowledged**
publication, not the preceding number or an unacknowledged attempt.

Resume using the pinned bytes; do not regenerate a signature, slot, salt or
ciphertext for a retry. Settle or irrevocably abandon an outstanding attempt
before advancing. A conflicting immutable object stays where it is; a new
attempt takes a new generation. Uncertain remote reads earn no credit and
settle nothing. Keep per-destination results visible: a refusal is failure
for `run`, `edit`, `prune` and repair even if another destination succeeded.

## Selection and recovery

`engine::format1` handles destination selection and catalog opening. Start
from a trusted ID; validate the marker before looking below its namespace.
Normal selection seeks the newest acceptable head in the highest proven
term. Inspect sibling directories with that term; never fall back on a bound,
a missing manifest or an unusable recipient slot. Exact selection checks the
catalog code, not merely the generation. Read-only founder namespace fallback
and any signature warning must be reported; neither supplies writer authority.
Never use a key from a slot to admit the head that named its manifest.

Check the manifest's extent, both maps and cross-digests; check pieces,
assemble in page order, and verify the image digests, head commitment, SQLite
schema, integrity, extents and row references **before using any row**.
A browse credential opens only the names image for its exact term and epoch.
`view --from` and `restore --from` build in private scratch and install no
credentials or working catalog. Recheck source, selection and witnesses at
confirmation; keep the checked binding for pack reads.

`recover` stages a new working catalog. Load live rows and the **expired
PackEntries and Encodings required for contiguous coverage of present packs**.
Build indexes after loading. Restore allocation high-water marks from `Meta`,
not `MAX(id)`. Do not adopt stale attempts, grant local publication credit, or
lower floor evidence. Separate accepted losses recorded by this catalog from
newly discovered missing data. Re-list before installation; confirm added
recipients before retaining them. A founder starts a fresh certified term; a
co-owner stays in the admitted term. At installation invalidate/remove any
displaced local image pair under the lock. An occupied name stays occupied.

The recovered catalog comes from one destination, so its floor at a sibling is
older than the head there. `SqliteCatalog::own_head` is the one comparison for
the fence of a writer and for `verify`: a head of the own term above that
floor is ours only when its generation, binding and commitment are exactly
those of a publication on the adopted line, and no other head of that
generation is on record there. The fence then records it as adopted: floor
up, its manifest and pieces on record, no credit. A manifest that could not be
read adopts nothing. Any other head above the floor is refused.

An older generation can be recovered beside a newer head. The founder's next
run publishes a new term from it; the newer head stays, and blocks prune at
that destination. A co-owner stays in the term, where the newer head refuses
the run. `Onward` says which before the question.

## Keys and recipients

The founder's 24 words derive the backup identity. Each added person's own
24 words derive their X-Wing private seed. `backup-recipient-1…` is public;
`backup-ref-1…` pins the backup ID. Writer and browse strings are **secret**.
The owner-only `NAME.writer` stores checked writer credentials (current term,
optionally one earlier); its fixed temporary is `.NAME.tmp.writer`. Sync the
new file and directory. Neither file contains the session-opening private key.

At most 16 recipients including founder row zero. Each active added reader or
co-owner has one slot in the manifest for its role, term, salt and epoch, and
a wrap in every session. Founder row zero has wraps but no slot. A pending
addition has no slot; write its missing wraps and activate atomically. A
removal ends the session, drops the person's wraps and slot, and publishes the
remaining grants. Reader removal rotates epoch; co-owner removal needs a new
certified term. The person's row goes once every attached destination has
acknowledged the new epoch. Until then one whose floor is of an older epoch is
owed a publication (`BEFORE_REMOVAL`): `status` shows it, a check reports it as
a trouble, and a repair publishes. An image keeps the row as `removing` but not that
epoch: recovery takes the epoch of the publication it recovered, which is never
lower (`adoption::source`). A detached one does not hold it: taken back, it
owes a fresh publication (`publication_fresh`). Never call this retroactive revocation. See [Packs](packs.md)
and [Prune](prune.md) for pack confirmation and retained coverage.
