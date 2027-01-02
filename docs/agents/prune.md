# Prune

The retention transaction sweeps unreferenced owner and group names and
attribute sets after its entry sweep. Older publications keep their own
copies until those publications are pruned.

## Admission and S3 Version History

`prune` takes the writer lock before opening the catalog. It pins every
configured destination, checks its pinned marker and fences its tip. It uses
the certified writer credential. S3 uses each
destination's ordinary s3m config unless given a private `--s3-admin-config`
with a different access key ID at the same place for every S3 host; a bad
override never falls back. The pruning host needs the usable routine config
too, for comparison. Both AWS credential override variables must be
unset, even if their value would be empty. A separate key adds protection
only where grants can leave archival delete out of the routine key
(AWS IAM, for example) and the delete-capable key stays off the backup
host. Routine writes still require get and list. A separate key adds nothing
where all writers can delete. A stolen S3 key cannot decrypt backup contents;
metadata such as counts and sizes remains visible. Bucket Object Lock protects
retained versions from deletion. One key suffices; the separate key is optional.
Inspect **all** head directories for outside-line heads before deleting at a
destination. An unreadable key counts as outside the line; a lower term at or
above the adopted term's first generation and another certificate at the same
term are not orphan garbage. Giving up such evidence requires the exact object
key, not a generation. Never infer approval from a failed read.
A head the catalog knows neither by its place on the publication line, nor by
name, nor by its bytes (`line::check_recorded`) is outside the line too. The
scan of the admission finds it, before the first delete and before retention;
`Proof::recorded_line` checks all old heads again before the head deletes that
a stopped prune left in the journal go. Neither reads a head again.
A head that concerns one destination (`line::StopsHere`) stops every delete
there and is told with its key; the others go on with their old heads and
catalog objects, no retention rule is applied, and prune exits 1. No pack is
deleted anywhere while one destination is refused or set aside: credit saved
by an earlier prune stays on record and is not used
(`live::Prune::clean_packs`, the only way to a pack delete, also for the
intents of a stopped prune). A later term or a
second certificate of this term disputes the writer and stops all of them,
whatever else is wrong there: `line::scan` tells a `StopsHere` only at its
end, so that it cannot hide a dispute, and gives up after eight failed reads. So
does a head that only appears between admission and the recheck before the
first delete; the next prune admits the others again. A dispute found in
cleanup, including a recheck of an earlier intent, stops all further
deletes everywhere. It cannot recall requests already sent.
A tip above the floor passes only as the exact head on record as sent, and
a publication observes it before anything is deleted.
Publications of a prune use the S3 admin configuration when one was given.
They count the canary as this command's create proof and sweep no temporary
names in a bucket that was proved: the sweep deletes by key only. Copies found
again are published before the canaries; at a versioned bucket that
publication leaves its probe and sweeps nothing (`Admitted::note_versioned`).
For accepted losses, prune reads the returned pack in full even if a
metadata lookup would miss it. Only run filters by name and length first.
Before `already_clean`, a canary at any destination or a writable open,
`Admitted::check_buckets` checks all S3 buckets. Outside R2 only versioning
never set, MFA Delete absent and Object Lock off allow key-only deletion.
`storage::s3::versioning` reads `GetBucketVersioning` with strict status;
Enabled with MFA Delete absent or disabled uses version-qualified deletes;
Suspended, MFA Delete enabled and contradictory answers refuse preflight.
Prune rechecks the recorded retention
and bucket settings before each bucket's canary and again after the marker
and tip fence, before opening the catalog to write.
Before committing new retention, prune proves deletion with a journaled canary at
every destination, including the S3 Object Lock and version checks, and
rechecks the markers and tips. A read-only check can finish a prune that has
no committed work, retention changes, or aged unpinned catalog objects
without sending a create or delete.
Key-only prune accepts a conclusively ignored completion at its canary,
with the same journaled bytes and unchanged delete proof. A new versioned
canary challenge first requires a refused completion at a temporary name;
leave that probe to the lifecycle rule rather than send a key-only delete.
Resuming a bound canary or reusing a receipt does not grant permission for
multipart uploads. The object, upload and version listing readers allow only
the exact `ServerSideEncryptionEnabled` field as an inert text extension,
once at the top of a page, without attributes or children.

For enabled buckets inspect the complete head history even before that
return. `preflight::qualified::prove` supplies the gate to both cleanup
passes. Require the routine grants and `s3:GetBucketVersioning`,
`s3:GetBucketObjectLockConfiguration`, `s3:ListBucketVersions`,
`s3:GetObjectVersion`, `s3:DeleteObjectVersion` and, when locked,
`s3:GetObjectRetention` and `s3:GetObjectLegalHold`. With a bucket default
allow short `s3:PutObjectRetention` only at `packs/*/*.canary` under the
namespace: 60 seconds COMPLIANCE, synchronized clock, never bypass. Keep
the synced journal; success receipts last 48 hours under identical bindings.
Saving a dispatch precedes the request. If that canary is gone on restart
without a receipt, start a new challenge at a fresh name. Its absence
does not show that the signer can delete a version.
Recheck settings and marker, ID, digest and locks before dispatch; no
key-only fallback. Ambiguous history (markers, extra versions, null IDs)
needs manual review and is never cleared. `prune --abandon-delete DESTINATION
ATTEMPT` cancels parked receipts under lock without any delete, never a
retiring copy. Ordinary prune alone settles an absent pack after complete
empty history, ordinary listing and HEAD 404, survivor proof and fence;
`PackRetirements::settle_absent` checks the exact retirement generation and
barrier in the same pass, with no outstanding write. Count it separately
from removed bytes. Count a dispatched versioned delete as removed when
confirmed, even on resume. Retiring work can block new retention. Repair is unchanged.

## Retention and Settlement

Pinned versions are kept regardless of the retention rule. Dry runs name
them. The writer checks pins again inside the transaction that applies
retention and records retirement. If a pin invalidates the plan, that
transaction aborts before it can prepare a deletion.

Every configured destination needs local publication attempt state before
retention can proceed. A missing row supplies no credit for deletion.

An accepted loss changes source reuse and publication admission. It never
allows prune to waive a kept version's coverage or delete a pack that might
hold the given-up chunk.

Under the writer lock, use the selection time for the age cutoff in both
catalog families at every destination, including retries and the clean
check. Use a single time and the same version ordering as
the mark to count removals. Before testing deletion, refuse a missing or
mismatched `--allow-large` for any warning, and refuse any explicitly
mismatched count. The guard warns for five or more removals over half the
completed history, a clock earlier than the newest completion, or a lone
`--keep-within` that excludes even the newest completion. The warning asks
the user to check the clock and inspect `--dry-run` before naming the approval
option.
A dry run reports the warning and returns success.

Before canaries or archival cleanup, the default whole-pack proof checks
counted copies intersecting the prospective kept chunks. Mixed packs that
could supply replacements are included. A resumed pack cleanup first checks
all currently retained versions at each destination, excluding retiring
copies as witnesses. Pack reads at each destination run with the same bounded
concurrency as verify. The first unreadable pack stops the check before
canaries and reports the destination and cause. The scratch checks are local
to the invocation. Before replacements, before the mark, and during resumed
cleanup, an earlier check counts only if a fresh inventory lists the copy at
its exact size. If settlement adds a counted pack that a rebuilt mark would
need to check, retry for a new read-only preflight. Confirmed replacement
writes join the checked set. The retention transaction uses checked surviving
copies to build coverage and seals before sweeping version history.
An unavailable chunk stops with the affected kept versions and escaped paths.
A healthy sibling can replace confirmed missing or damaged data for a new
mark. Earlier cleanup requires checked local coverage at every destination
and must settle before the new retention rule can drop a version it needs.
`--sizes-only` uses the inventory size fast path. Uncertain reads leave copy
state intact. The whole-pack proof runs when history changes or packs are
reclaimed; cleaning up old catalogs alone reads no pack.

Before committing retirement, compare each target to its whole-pack hash.
Keep other bytes and their map out of retirement, name the conflict and
suggest checking the object and repairing the backup. A read failure on a
target leaves the copy on record. It does not stop a later policy or the
other targets. This exception does not cover a failed read of a survivor.
Read retiring targets concurrently up to the usual scan limit. Each
target without a proof at this destination costs one whole read,
even with `--sizes-only`. Reuse a successful
whole read, not an encoding range. Invalidate that proof if a later
listing shows another length. On restart check again. Key-only
deletion also reads each unpinned catalog object by hash. Versioned sends
still check the exact version's bytes. A name can change after a check;
key-only deletion has no comparison at the store.

Each pass of `Prune::clean_once` begins with the listing proof, in both modes
and before any head, manifest, piece or pack delete, new or resumed
(`listed::prove`). A complete pack listing of this invocation, made under its
lock, has to show a counted copy at its exact length for every live chunk of
the kept versions at that destination. `PackListing` keeps the inventories the
invocation makes anyway and the confirmed replacements; only a destination
without one is listed for this. A listing serves the pass it was made in or
before: `PackListing::expire` ends all of them after each pass, and the
inventory of the pack cleanup replaces the earlier one, so a repeated pass
never relies on a listing older than what was seen since. That leaves one
listing per destination where nothing failed or was repeated (full reads make
their own inventories as well). A listing that falls short is made once more
before it counts against the destination. Then that destination gets no
archival delete, every pack stays everywhere, and the affected versions and
paths are told. Each of the newest two images must also name a live location
for each chunk in a pack still counted and listed at its exact size here.
A listed addition for a chunk in an older image can be a replacement
beside a damaged original that still counts. Require the new location in
the image in that case. Publish covering catalogs and check again.
After a tip fence, a copy whose name was not listed goes off
record if the store confirms that the object is gone. Another length or an
uncertain answer takes nothing off record, and a failed listing proves
nothing. Chunks in `LostChunks` need no copy here; what may go in spite of
them is for the head and pack proofs below. `already_clean` sends no delete
and needs no listing proof.

Prune reconciles pack writes and resumes pending publications, then settles
earlier retirements and delete intents. With a positive rule it marks the
union of kept versions using one time, always keeps the latest completed
ID, checks counted coverage, repacks selected mixed copies and confirms their
baseline before committing retention. It removes the expired versions from
`Versions` and preserves their IDs and generation requirements in
`PrunedVersions`. An image does not carry that table: status and messages take a
number up to the allocation floor of `Versions` without a row as pruned, which
also holds after a recovery. Surviving interval endpoints keep their original
values. A rebuilt catalog marks every pack without a copy on record as an
orphan; that only nominates it for the steps below. With a rule, prune also retires known orphan
objects listed at their recorded length, excluding packs pinned by a write
or active delete intent or by a live chunk without counted coverage.
The same transaction keeps the orphan flag if another destination listed
the name at a different length or did not list it and could not confirm
absence by exact lookup. Settling a good sibling cannot clear it. After
settlement, prune looks again for maps without copies. It refreshes listings
where it deleted packs. Only a complete listing from every configured
destination and a separate check of the exact name at each can show the
pack is absent everywhere. A name listed at another length still counts
as present. A settled receipt for a deleted copy does not block a retry.
Each destination keeps enough counted data to restore the kept versions.
Taking a counted copy off record raises that destination's barrier in
the same transaction. One acknowledgment covering the change settles
publication for run, loss acceptance, repair and status. Prune and
`give-up-head` need two witnesses and can make the extra publication.
Adding a pack alone does not. A completed version
whose creation generation exceeds the newest acknowledgment also needs
a barrier. Refresh missing holdings and publish twice before cleanup.
If yesterday's head predates today's run but today's head includes it,
that alone costs no publication.
Prune publishes retirement barriers, removes
older heads, sweeps unreachable catalog objects, and proves retiring packs
can go. Each pass uses the same marker-pinned stores. If the survivor proof
requires newer retained catalogs, prune can repeat those stages within two
barrier publications per mark.
Classify earlier work before settlement. Dated version attempts must be
unsent and unconfirmed. A protected head can account for retiring packs
that have no intent. The fresh proof must account for every remaining
retirement through an actual pin or a deferred delete. No stored scheduling
hint authorizes the next selection. A date or a pinned head allows unrelated
cleanup and selection. R2 needs a refusal this invocation for each
outstanding lock. A failure to verify a target isolates that name. A
failure to prove a survivor stops the deletes that depend on it.
Recheck S3 fences and settings, enabled history and bound 48-hour receipts
immediately before the selection on both the first and settling paths.
Give the new mark its own publication budget and repeat
the closure and survivor proofs. A stopped pass resumes with fresh proof
even without a policy. A failure at one destination does not stop
another destination from cleaning up its catalog, and neither does a refused
publication: of a barrier, of the baseline of a new mark (the mark is not
committed then) or of copies found again. A refused destination counts as no
survivor, and is not probed for packs of accepted losses: one that is back there
gets no credit from this prune (`probe_losses`). One that is set aside later,
during the cleanup, is treated the same from then on: `Context::turned_away` has
both, and every publication of the invocation leaves them out. A failed proof of credit
or surviving data keeps the pack deletes that depend on it pending.

## Delete Intents and Head Cleanup

`give-up-head` requires the founder and the writer lock. It checks the
full head inventory and both acknowledged images twice, including version
membership, seals and listed locations. If the older image lacks a kept
version or the prune barrier is unmet, finish all other proofs first. Use
prune's publisher at most twice for this destination alone. Keep staging.
Use the selected admin config throughout. Require the barrier before consent.
Start both checks afresh. A declined decision leaves the publication in place.
Never delete. Count only admitted generations and the certified chosen key.
Check room for a successor before raising the high-water mark.
`GivenUpHeads` is local only, keyed by backup, marker and full name. Its
floor is a minimum, never credit. Recovery starts without these decisions.

`line::scan` checks the certificate before applying a decision and compares
the bytes and any immutable version. A matching head appears in history but
not in the retained set, witness pair, delete candidates or pack pins. Keep
every other closure and pending publication. Withdraw prior attempts for
the exact key only after fresh admission; keep the receipts, not an absence
claim. A readable head that authenticates on the line goes through normal
checks again. Only for a decided old key here, confirmed absence of its
manifest or a piece named by that manifest leaves no catalog or pack pins,
even under lock. Versioned absence also requires empty history at that key.
Changed certified damage stops cleanup. Confirmed invalid objects withhold
the sweep with a warning. A change between decided and invalid after
collection stops the pass before the next delete.
No decision overrides a writer dispute.
Below the older witness, confirm invalid objects as prune does. Bind other
certified damage and outside-line heads to the preview. Name each undecided
key. The answer covers only the chosen one.

Archival deletion has its own `DeleteIntents` journal. A bounded batch of
typed pack, head, manifest or piece keys is committed with its destination
marker, attempt and barrier before the store is touched. Pending rows survive
denial and uncertain proof; only confirmed absence settles a row. A settled
pack copy is `deleted` until its map is removed. A removed destination's
intents become inactive, and recovery drops them in pages with the retiring
rows. Run and repair do not dispatch archival deletes. An inactive receipt
for an unanswered key-only pack delete still prevents rediscovery or a
new write from giving the name credit. Check this before creating a
write intent for a returned pack and again at credit. Preserve the unanswered request
when a later retry succeeds or finds absence. Only the retirement settles.
Giving up an attempt cannot recall a request.
A complete, well-formed provider listing that falsely reports absence cannot
be detected by the deletion check. A writer that can rename within a disk
destination can replace an object between inspection and unlink; deletion
never follows a link or removes a directory.
Disk deletion records the reason for each unconfirmed object on its journal
row. A missing object parent confirms absence only after its nearest existing
ancestor is synced and the path is checked again from the pinned namespace.
An object of any family that is absent when its intent is settled gets the same
sync first: the unlink of a stopped prune may not be on disk. So does an absent
manifest or piece whose intent the sweep gives up (`LocalStore::sync_absent`,
which removes nothing). A sync that fails keeps the intent. A pack whose
intent is given up stays retiring, and is settled by a later delete.
An edit preserves another marker's pending pack deletion when the removed
destination holds a counted copy of that pack. Pending head or catalog object
deletes do not fence an unrelated destination edit.
The archival journal allocates cleanup attempts from a persistent counter.
Recording a new attempt deactivates an older unsent intent for the same
marker and object name in that transaction. Head cleanup runs under the lock
after publication settlement. It checks both retained heads and the distinct
manifest and piece objects of their local closures at the destination before
resuming or recording a head delete. A confirmed remote loss distrusts both
closures and requires a fresh publication; an uncertain read leaves older
heads in place. Only authenticated heads below the older witness are deleted.
R2 tells of a lock only by refusing the delete, so any older head there may
stay: before the first head delete, also of a stopped prune, the recorded
catalog objects of **every** older head are read and compared by hash
(`Proof::check_older`). The pair shares a piece cache with older retained
heads. A previously refused or unanswered head needs proof on every backend
before another attempt. One that is missing, damaged, unread or not covered keeps all
old heads there. Recovery at a peer or a cancelled publication can leave an
ancestor without a manifest row. Even if a receipt exists, `Proof::check_map`
reads the manifest by the digest in that head and checks the pieces by hash.
Commit that coverage before a
sibling goes. Opening a catalog from an earlier term needs the recovery
words. Rebuild missing coverage at disks and all buckets before checking
locks or retrying an interrupted delete. Refuse a conflicting receipt or
manifest. Outside R2 an old head with recorded coverage eligible
for its first delete needs no object reads unless protection keeps it. On a versioned
bucket with Object Lock, check each old head's version, legal hold and
retention date before resuming or sending any deletes. Open every catalog
that has to stay and check its recorded objects. Only the newest two
need seals and chunk coverage. For each older retained catalog pin its
counted live packs at every destination as described below. A gap
does not take away any of those pins or prevent a retry after unlock.
The engine sends one head at a time. An unexpected refusal stops
further requests until the head is proved. A repeated unlink refusal
or access denial at a plain or versioned bucket pins the exact head
before another send. A version delete stays bound to the same ID.
A transport failure still ends dispatch. At R2 the refusal adds the
pins before the next request. Store at most 128 refusal keys in the set
and spill the rest to a temporary database.
`line::scan` judges every name under `heads/` each time, but reads an old head
of a bucket once per pass: while the listing shows the same strong tag, size and
time (`storage::format1::Stamp`), the head judged then stands (`heads::judged`).
A change of an old head that a lagging listing hides, or one that can no longer
be read, so shows only at that head's own turn, and for a head that a lock or a
refusal keeps, in the next pass. Files are read each time; bytes judged before are
not judged again. The tip, both retained heads, invalid names and the head about
to be deleted are always read. Otherwise each delete would read all the heads
that are left.
`line::scan` takes the catalog and the destination, and refuses a head below the
floor that is not on the recorded line (`line::check_recorded`). So every scan
does: of the admission, of every fence and dispatch in every family, of a
reproof, and of the head and catalog cleanup. The fence of every destination
runs once more right before the retention transaction commits.
An authenticated head between the witnesses raises the publication barrier
and gets another acknowledgment before deletion. Invalid heads stay in place.

## Catalog and Pack Cleanup

`CatalogObjects` records each confirmed manifest's exact generation, hash and
length and every piece's inclusive generation ranges, per destination. The
current manifest covers its own publication. Cover *every* head prune must
leave, including locked heads, and keep their packs. Require the local
comparison or adoption evidence for the two newest retained heads, and prove
both surviving copies and seals at each destination. No coverage for one head
means no deletes there, not merely no catalog sweep.

While each older retained image is open, keep the hashes of all packs it
counts anywhere for a live chunk. If none has a copy on record in the
working catalog any more (counted or retiring), pin every location the image
lists. A retiring one is enough: it was compared whole before it retired and is
pinned itself. Taking it as gone made each locked image hand every earlier pack
of a chunk on to the next one. Signature checks that passed are remembered in
memory for one prune; names, markers, terms, tags and digests are checked each time. A later image with a counted
replacement need not keep the retiring original. Union the hashes in scratch
for all destinations, including those without retirements. Apply the pins
to fresh, orphan and replay work; never share seals or loss witnesses.
After head cleanup, every later scan checks authenticated names and digests
against the retained proof. A new head withholds packs everywhere until
another pass proves it.

Pin manifest and piece objects needed by any retained generation and pending
attempt. Recheck these pins, marker, head line, age and survivor evidence on
resume, **before** sending a delete or settling an apparent absence. Record a
synced intent; only confirmed absence settles it. Uncertain reads, a 403 or
a timed lock prove nothing about absence.

`LostChunks` is not a deletion authorization. Waive coverage of an accepted
loss only where the same chunk is recorded in the current catalog **and both
acknowledged retained heads**. A retiring or uncounted pack that may contain
it stays. Lost rows carry no liveness: remove those no longer reached by a
kept entry or indirect attribute; copy surviving rows exactly through
compaction and recovery.

An unreadable version listing or HEAD for a single pack or aged catalog
object holds that name back. An ambiguous history still needs manual
review. Count blockers separately from the examples shown in reports.

Pack cleanup follows barrier publication, head cleanup and the catalog sweep
under the same lock. It takes the head report for the retained pair and fences
the marker and tip. The fence around every delete also has to see each retained
head on record (`prune_witnesses`), by generation and digest; a head that only
a lock keeps does not stand in for one, and an incomplete pair has only the
heads it has. All destinations are proved before the first pack delete. When
a fence refuses or a delete fails at one of them, those after it defer their
packs: their proof used its credit. A lock or a date that waits is no such
failure. A retiring copy can go only when the kept versions remain
held and sealed there, both retained heads there cover the retirement, and
every other configured marker has valid credit at least that old. Cleanup
uses the head cleanup proof for that exact pair, checks that the objects
are still present, and proves the closures again on a later invocation. It
selects one encoding from a counted copy recorded by the older head for each
live chunk in the retiring packs. The
selection is indexed in scratch and grouped by survivor pack. It checks
digests in merged ranges or in the whole pack when most of it is needed.
Right before each physical pack request or unlink, look up its
distinct chosen survivors by name and length, in parallel up to the usual pack read
limit. A missing, changed or uncertain survivor holds the request back.
Repeat the writer and line fence after these reads, before dispatch.
Keep a pack or catalog batch together only when all targets have
passed, none are locked and the bucket sends one physical request.
Sparse requests and disk unlinks each get their own check.
This is not a lock on the store: a survivor can still disappear between
the last lookup and deletion.
A later survivor raises the publication barrier for a later pass. A failed
range needs a whole-object check before cleanup can record a loss. A
confirmed loss leaves the retiring bytes and map for repair, which refills
holdings when it restores coverage. Uncertain reads leave the evidence and
bytes in place. A stopped pack intent needs the same proof again, and one
that fails the gate is given up with its reason. Pack dispatch sends the
proved intents by name. A settled copy is deleted on record. Once its last
copy and write intent are gone, a settled pack can be reclaimed when each
live chunk in it has a counted copy and no other disk still needs a check.
Otherwise its map stays as an orphan, not a retirement or a holding, even
for an accepted loss. The catalog keeps the whole map for contiguous pack
coverage. This takes space and can cost another lookup at each destination,
but does not keep the deletion barrier up. Reclamation also drops
encodings and wraps nothing else uses. The barrier clears after the last
retiring copy and pending pack intent are settled. Prune alone dispatches
archival deletes.

## Dry Run and Reporting

`prune --dry-run` uses one read-only catalog snapshot and private scratch
(a `.backup-scratch-*` directory in the configuration directory; system temp
for root, foreign readers or an unwritable configuration; the mark of a
preview is a file there, as is the one a live prune makes before it decides
that nothing is to do).
It streams expired versions, planned full-pack counts and bytes per destination,
pack candidates and repack input costs, recorded
work, the number of known orphan packs to look for, and the pins in available
local closure evidence. It opens no destination
and takes no writer lock. The preview and live prompt show the estimated
bytes freed at each destination and the separately recorded bytes pending
from earlier cleanup. Live prune announces the whole-pack read plan before
checks start. It holds the writer lock through the checks and while waiting
for the answer. Clean prunes read no pack content and do not prompt. Repack input, the
existing post-publication survivor proof and retries can add reads. Live
prune reports the content mode, whether the full proof completed, whether
earlier pack work was present, expired versions, deleted packs
and bytes, heads removed, catalog objects swept, and why work remains. Age
and R2 locks on archival deletes, dated version retention and expected
canary waits are successful deferrals. A legal hold takes precedence over
a date on the same object and fails prune (exit 1). Name the held object
and report independent dated waits too. Uncertain deletes also exit 1;
report them separately as due for recheck. Live `--json` reports the
summary even with `-q`. Without `-q`,
report the locked count and an example even on success. A locked canary,
a denied delete or a failed proof still fails. Unsettled work that needs
attention returns status 1, and a busy lock returns 75. Content reports
include up to 100 pack issues and the count of the rest. Issues with healthy
alternatives are also warned on stderr, including with `-q`. Cancellation
reports omit the content field.
