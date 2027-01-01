# Packs and Copies

Seal chunks only under a fresh pack key of a session in the current term
and epoch. Record the session and recipient wraps with its first proposal;
a session supplies at most 1,024 pack keys. Reserve each sequence before
sealing and consume it even on failure. Repack without decrypting or
renumbering encodings: retain key ident, sequence, codec and sealed bytes.
A pack begins with a 16-byte salt, has contiguous encoding coverage through
`body_len`, and ends with padding through `len = Padmé(body_len)`. The object
name hashes the **whole padded pack**. Authenticate range-read extents and
encoding hashes; never treat padding as an encoding.

Each regular file and each indirect attribute value names a row in
`Contents`. Form 0 has no digest or chunks. Form 1 points directly to its
only chunk and uses that chunk's digest. Form 2 has a separate whole-content
digest and an ordered `ContentChunks` manifest with dense sequence numbers
and contiguous offsets. Lookups are scoped to the chunking profile.
`ContentMap` supplies the logical chunk sequence for both nonempty forms.
`Chunks` deduplicates by keyed hash. A chunk can have several `Encodings`,
each with its own encoding digest, pack key and sequence number. `PackEntries`
maps each encoding to its byte range in every pack that contains it. Reclaiming
a pack preserves the encodings and wraps that another pack still uses. The
catalog checks manifests, coverage through `Packs.body_len` and key wraps
before verification or publication. A present pack keeps every encoding in
its map. Coverage-only encodings can outlive their chunk or key. Writable
admission and pack and content writes check allocation floors against the
numbers still named by pack maps and encodings. Reclamation checks those
floors before removing the references. Recovery and scan preparation
drop expired chunk identities that could revive unusable locations. If those
bytes return, they get a fresh chunk number and a usable encoding while the
old pack map still covers its physical bytes.

Before reuse from the stat cache, a complete content, or an individual chunk,
check for accepted losses beneath it, including indirect attributes. A row in
`LostChunks` forces a reread and fresh storage. Clear it only when the usable
copy is confirmed and recorded in the same transaction. An unreadable source
stays incomplete. An added or returned destination must be probed before
relying on its loss record: record a usable copy, cancel pending deletes for
it, clear the loss and publish under the lock. Verify without repair only
reports what it found.

Run checks pack locations before committing a version. Each newly live chunk
needs a confirmed copy. An incomplete write can leave its intent and manifest
for a retry. `run --metadata-only` applies the same check and can record a
version with already stored data or empty files.

A destination holds only what the catalog records. A chunk is held when at
least one pack containing an encoding has a counted `PackCopies` row there.
A version is held in `HeldVersions` once
every distinct chunk of its files and indirect attributes is covered. A run checks new
entries against the preceding version's holding when it can and checks full
coverage when it cannot. A new copy or a skipped destination marks holdings
for a history check when that destination is next admitted. Repair also
checks earlier versions. A history check calculates requirements once per
chunk and propagates them through entry intervals to the retained versions.
`VersionSeals` requires `acked_gen >= seal_gen`. The threshold covers the
version's `needs_gen` and, for each chunk, the earliest generation that records
a usable copy there. An incremental calculation can conservatively raise
that threshold. A confirmed loss removes holding for versions it uncovers and
raises the threshold for surviving copies when needed, in the loss transaction.
A run that finds a pack gone or damaged while copying it says so, holds
nothing new there in that run, still publishes there, and leaves the record
to `verify --repair`. Until then the next run and the seals of earlier
versions still go by the record.

Run and repair count copies only after an intent, a create or confirmation,
and a catalog commit. `propose_pack` records the pack map, encodings, keys,
wraps and initial `WriteIntents` together. `engine::write::write_pack` creates
or confirms the pack and records its copy against the attempt number. Before
further writes, reconciliation counts a matching pack after confirmation,
discards an absent attempt, and records a foreign object as a conflict. An
uncertain read preserves the intent and its keys. The confirmation of a pack
that reads back whole and equal is a create again on a disk, which syncs it,
and that read itself at S3, where a complete read confirms a durable object
(`BlobStore::complete_read_confirms_durable`): the pack is not sent again. Run admits destinations,
reconciles writes and resumes publications before scanning. Its pack writer
drains during the scan, and an interrupted scan leaves no version. A pack with no remaining
copy or intent is removed with its unused encodings and wraps when eligible
for reclamation.

## Backfill and Repair

Before sealing a missing chunk from source, run looks for a counted copy in
the catalog. Backfill tries counted locations in destination order, then
pack order within each destination, and plans each pack once per reader
and target. Repair pages counted packs by their first admitted holder in
destination order, then by pack ID. Both take a pack whole when the target
needs more than half its bytes. For a whole selection, both try counted
holders in destination order until a whole read succeeds, then read ranges
for the chunks still owed. Backfill starts with the holder that selected
the pack. It gives a verified whole pack a fresh salt. Repair gives every
counted whole transfer a fresh salt. Only exact write-intent reconciliation
may confirm a pack at its old name.
For partial selections, both read the 256 KiB blocks around the needed
encodings in merged ranges (`format1::pack::round_range`), also when they read
again, so storage never sees an encoding's extent. They check each encoding digest, and batch verified encodings under a fresh salt.
Repair records late losses in scratch and revisits packs that could cover
the affected destination. An uncertain read excludes that holder from
new holdings for the repair. A planned write can confirm identical bytes
already at its intended name.
Repair deduplicates content candidates across missing chunks and destinations
before checking their live references. The current-source pass seeks the
active file and attribute indexes.
After counted reads and late-loss revisits, repair visits each retiring pack
once for live chunks an active destination still lacks and has not already
batched. It tries retiring holders in destination order until a whole pack
verifies, then batches only the needed chunks under fresh salts. A failed
retiring read changes no copy record, and a holder with an uncertain read (of
its marker or of any object) is no reader for the rest of that repair, in this
pass as in the others. A counted whole transfer batches needed
live chunks under fresh salts at a destination with a retiring row for that
pack. An intact orphan with no such debt is left off record; repair uses only
an existence check for that decision.
A found pack without a counted copy at its destination, including an orphaned
map pinned by an intent or conflict, supplies only live missing chunks in
fresh-salted packs. Repair leaves its old object and map as fallback and
finishes checked replacements before probing another object. Only exact
write-intent reconciliation counts a found pack by its old name.
When the only copy was lost, source repair also checks recorded indirect
attribute values on files and directories. It verifies the complete native
value against the recorded manifest before resealing any of its chunks.
A conflicting object stays in place and on record, and the same
encodings are proposed again under a fresh pack name. `verify --repair` searches for pack objects with neither a counted copy nor
a write intent, such as packs left on a destination that was removed and
added again. Prune inventories objects for known orphan maps when it applies
a retention rule. While a live chunk has no counted copy, keep every known
pack map, key and wrap for it, even after accepting the loss. A map gives
publication a location and lets repair try a returned disk. It gives no
holding. Once a copy counts or the last version using the chunk expires,
repair or prune can reclaim an absent orphan if nothing else needs the pack.
An attempted write that proved absent everywhere it was tried, with no
earlier copy or unchecked destination, is not a known place. Drop its map
unless a live chunk would have neither a location nor an accepted loss.
Losing a copy can leave a damaged object on one disk while another disk
still holds the same pack. Remember to check for it even if the other disk
later deletes its copy. Only packs with no remaining copy or write attempt
enter the orphan check. A retiring copy also keeps its map.
Verification pages through pack copies and owed chunks. The size check reads
a mismatched object before treating the length as damage.
`--deep` hashes the whole pack. A sink error or an uncertain read preserves
the record. A failed range needs confirmation from a whole-object check
before repair can record damage. At a writable destination, repair salvages
intact encodings still needed there. After confirmed damage it takes the
copy off record even if it could not salvage it, then continues with the
remaining copies and debt. Verification also checks counted copies that no
version uses.

## Searching before a loss

`verify::search_missing` needs the writer lock and an active recipient's
words. The writer file alone cannot open earlier sessions. This pass is
separate from ordinary repair. It searches all recorded places of live
chunks with no counted copy, including retiring and deleted rows and
unrecorded objects at known names. It checks each encoding's length and
digest, opens it and checks the decoded length and keyed chunk ID. It
stages only ciphertext. After about 32 MiB, seal a batch under fresh keys
and salts. Keep the findings but release the bytes of each committed pack.
Skip packs whose wanted chunks are all found. On a failed write, reconcile
the intent and retry the unsaved pack from its first chunk elsewhere. If
no destination takes it, report what was found and stop before consent.
One new counted copy lets ordinary repair supply the other sites.

On disk, never follow a link or treat one as proof of absence, even in the
count of packs without maps. After a block fails, try each exact encoding.
An unreadable sector leaves its own chunks unknown, not a readable neighbor.
After eight consecutive failed packs, leave the rest at that site unknown.
Separate accepted losses from new gaps. Search both, but only a new gap
needs an answer. A missing map is not evidence of absence. Name detached
destinations and leave them out only when explicitly requested.

At a bucket, look behind markers and at older versions of the exact name.
Never replace a current object or change its history. A refused version
listing is inconclusive unless the bucket proves it never had versions.
Ask for that proof once per bucket after a conclusive first-page refusal,
not a timeout, other server failure than 501, or a later page. For this
search only, direct R2 account endpoints include the EU and FedRAMP hosts.
R2 has no versions, so there the checked read or absence is the answer.
Count objects without maps separately. They have no index of their own.
An unavailable site, incomplete listing or uncertain read prevents a
negative answer for the affected chunks. A good copy wins anywhere.
“Gone” here covers only known destination locations. It says nothing
about the source and does not authorize accepting a loss or deleting data.
