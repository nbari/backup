# Finish #39: Object Lock retention and prune

Baseline: `sandbox` at `7dd2a33` and the December 19, 2026 update on
[#39](https://github.com/nbari/backup/issues/39). Create-only writes, the
no-delete routine policy, protection probes and the incident guide are already
in place. Keep the current object names, head format, marker, publication
order and fences. There is no mutable head pointer.

## Ship in two parts

Part 1 enables checksummed writes and destination retention without
enabling versioned or protected prune. It needs neither Part 2 nor its
administrative permissions. Part 2 builds on Part 1 for repacks and
publications. The two parts are decoupled in the catalog too: Part 1's
format 47 carries only Part 1's columns (retention per destination); Part 2
adds the columns of its delete journal in a format bump of its own, later
(the project is a prototype, so a format change needs no migration).

### Dependency and release

s3m-core 0.29 carries #130, #131, #132 and #134. Backup takes 0.29.1 from
crates.io (default features disabled, `Cargo.lock`
committed); no git pin is needed. Part 1 uses #130 and #132, Part 2 also
#131 and #134; one dependency serves both. The commits are on s3m
`sandbox` (`5177967` for #130/#132, `d03086a` and later for #131 and the
fail-closed readers).

If the 0.29.0 release slips, develop against s3m `sandbox` with `git =
"https://github.com/s3m/s3m.git"` and `rev` set to a commit that has the
APIs, never a moving branch or a local checkout, and never publish a backup
release with a git dependency: crates.io does not accept it, and `version`
beside `git` would publish the registry crate, not the pinned code. Do not
tag or start `just release` while the manifest has a git dependency. Before
a release run the full locked checks and the registry packaging check from
a clean checkout, then the normal release flow.
[Cargo dependency rules](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#multiple-locations)
and `RELEASING.md` describe the two sides of this gate. The parts still
have separate release gates, and Part 1 ships first.

## Part 1 — Checksummed writes and destination retention

### AWS default retention

The baseline does not read bucket lock settings in `enroll_one`. On AWS,
enrollment into a bucket with a default fails at the first create-only PUT
probe because the upload lacks the required checksum. This is not an
explicit ban in enrollment. Admission repeats the probe, so a default
enabled later can also stop a run or repair. Prune has a separate explicit
ban. `verify --protection` currently warns about missing checksum support.

Read `GetObjectLockConfiguration` once for each S3 destination at enrollment
and each write admission. Do it before the first probe or archival write.
In admission keep the marker and head checks first. Carry the result on the
admitted store for the command, not in the catalog or a process-wide cache.
Prune uses the same write settings for repacks and publication. A read-only
restore, ordinary verify, status and recover do not need this request. A change
made at the bucket during a command is not synchronized with the catalog;
if the provider rejects a write, fail it and read settings afresh on the
next admission. Do not retry without a requested checksum or lock.

Use signed SHA-256 checksum headers for writes to a bucket known to have
Object Lock on, even if it has no default. Do not send them on ordinary
unlocked destinations. Reuse the SHA-256 already computed for request
signing. This is separate from `x-amz-content-sha256` and from the digest
that names an archival object. Recognize the exact no-lock response and
explicit, tested unsupported responses for the lock query when no explicit
retention is set. Unsupported is not proof that a bucket is unlocked.
Refuse an explicit setting on an unsupported provider. Do not interpret
a denial, missing bucket, malformed XML or a timeout as lock off. R2
answers `403 AccessDenied` to the lock query; with no explicit setting
that exact denial permits ordinary writes, just like `501 NotImplemented`.
A bucket requiring checksums can refuse the request.
This design handles fixed-date retention only. Reject event-based holds
and unrecognized configuration or metadata rather than treating them as
no default, an expiry date or an unset hold. Add
`s3:GetBucketObjectLockConfiguration` to the documented writable-key
requirements where the provider implements it.

* A single PUT uses `PutObjectReader::checksum_sha256()`, including the
  first and second admission probes and the unconditional protection probe
  when in checksum mode. Explicit
  `PutObjectReader::object_lock()` also enables the checksum. Neither
  changes which requests carry `If-None-Match: *`.
* For multipart in checksum mode, set the SHA-256 algorithm at initiation.
  Send each part's SHA-256 with `UploadPartReader::checksum_sha256()` and
  keep the base64 digest of the exact bytes sent in `Part::checksum`.
  Complete with the ordered ETags and checksums for consecutive parts
  starting at one. Do not send a whole-object SHA-256 in place of the
  composite checksum. Apply the same protocol to the multipart completion
  probe. Retries of a part keep its number, range and checksum; a new
  upload repeats initiation with the same algorithm. An error inside a
  completion's 200 response is still an error.
* R2 does not implement the S3 lock configuration API. It lists full-object
  SHA-256 as unsupported and lists composite SHA-256, but that is not a
  promise that it accepts these request headers. The pinned reader also
  records a prior R2 `501 NotImplemented` for SHA-256 on parts. Keep the
  ordinary R2 wire requests unchanged and test the actual unsupported
  lock reply. Do not translate R2 Bucket Locks into S3 Object Lock.
* Backblaze B2 documents Object Lock but its S3 PUT and Upload Part pages
  do not document these two checksum headers. Do not infer either
  rejection or support from that omission. Keep ordinary B2 uploads as
  before when the lock query says off. Qualify locked B2 separately with
  real single-part and multipart writes before claiming support. A failed
  locked upload is not a reason to drop either protection header.

`verify --protection` uses the same bucket read after the marker check.
Tell the configured destination setting separately from the bucket default
and from the writes actually tried. Use the checksum on the unconditional
`.tmp/` PUT in checksum mode so it can test the create-only policy rather
than fail for a missing checksum. If settings cannot be read, explain why
the PUT could not be tried; keep the independent delete samples and their
existing meanings. Remove the blanket AWS warning. With the #131 reader
(s3m-core 0.29.0), show the measured versioning state or say why it was not read. A routine
key without that optional versioning read stays usable; distinguish that
from an unsuccessful write probe. No probe targets existing archival bytes.
Keep the warning about objects and delete markers a probe can leave.

Update the protected-bucket README, its IAM examples and lifecycle notes,
the prune guide, DESIGN §2.1 and §7, and the RustFS script's old unsupported
claims. RustFS accepting an upload is not evidence that the checksum was
sent or that AWS accepts the request.

References: [AWS PUT](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html),
[AWS multipart checksums](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html#mpu-checksums),
[R2 S3 compatibility](https://developers.cloudflare.com/r2/api/s3/api/),
[B2 PUT](https://www.backblaze.com/apidocs/s3-put-object),
[B2 Upload Part](https://www.backblaze.com/apidocs/s3-upload-part),
[B2 Object Lock](https://www.backblaze.com/docs/en/cloud-storage-object-lock).

### Retention per destination

`backup new NAME --to TARGET --s3-retention TARGET MODE DAYS` and
`backup edit NAME --s3-retention TARGET MODE DAYS` set one S3 destination.
The option repeats, with the canonical `--to` spelling identifying each row,
not its position among flags. On edit the target may already be configured
or be added in the same command. `edit --clear-s3-retention TARGET` goes back
to inheriting the bucket default, if any; it does not clear a bucket setting.
Reject duplicate or conflicting options, targets not in the resulting
configuration, disks and detached rows. No implicit change to another
destination. Accept whole days, 1–365 inclusive; a day is 86,400 seconds.
Require a mode: `compliance` (recommended) or `governance`. No zero,
fractions, calendar months or indefinite holds. The limits keep mistakes
bounded; a bucket can impose a narrower range.

Under the writer lock, validate all requested changes before creating any
marker or sending a probe. Authenticate the marker and fence the newest
head against the resolved row's floor at the prospective location, even
when clearing or overriding on a move or reattachment. Clearing does not
require the former policy to agree. Explicit retention requires `Lock::On`; never enable a bucket
feature on the user's behalf. Validate the combination on every write
admission, not just on edit. If there is a bucket default, explicit retention
would override it at AWS, not add to it. For the first implementation:

* With no bucket default, send the requested mode and duration explicitly.
* With a default in days, require the same mode and at least the default
  number of days. Send the configured policy explicitly, including at
  equality. Reject a weaker or mixed-mode request. Only an unset policy
  inherits; its actual window can change when the bucket default changes.
* With a default in years, use the bucket default alone or change it
  separately before setting an explicit policy. Do not approximate a
  calendar year. Clearing an explicit setting is always prospective.

Bucket policy remains the enforcement point. Backup's read is not atomic
with its upload. Document IAM bounds on mode and remaining days where
supported, and tell operators not to change bucket rules during writes.
The config check cannot stop a stolen writer key from sending its own
requests. Prefer a bucket default set by a separate administrator for a
baseline on all writers, including writes made during an incident.

Store nullable `s3_retention_mode` and `s3_retention_days` on `Destinations`,
with a checked pair and checked range. A detached S3 row keeps its setting
with its marker; a genuinely new row starts unset. On recovery or
reattachment, do not silently apply an old row's policy to a different
marker. `show` and `status` can tell the recorded setting without reading
S3; unset does not mean unlocked. Resolve and authenticate marker bindings
first, then apply any override in that edit to the resolved row; a matching
reattachment carries its setting, and enrollment with a new marker starts
unset unless explicitly configured. A changed setting and fresh generation
debt at every resulting enrolled, attached destination commit in the same
catalog transaction as destination changes. An identical setting (including
clearing an unset one) does not change debt. A pending snapshot and its head
stay as made, and acknowledgement of that older generation cannot clear
newer debt. Resumed creates use the currently admitted write policy;
matching objects are not rewritten.

Format 47 carries only the two retention columns above. It reserves nothing
for Part 2: `DeleteIntents` stays as it is, and Part 2 adds its journal
columns in its own bump with the same fixture rules. Bump
`CATALOG_FORMAT` and `OLDEST_FORMAT` together, set `OLDEST_RELEASE` to the
first release that writes 47, embed its schema and regenerate the schema,
oldest catalog and expected listing with `migration_write_catalog_fixture`.
No migration from 46; recreate with `backup new`, and use the older release
to read older backups. Preserve cross-format identity reads. Classify the
retention policy as local operational data in `engine::export::inventory`;
leave the browse export schema unchanged.

Explicit retention goes on new versions of packs, heads, catalog pieces,
catalog manifests and the enrollment marker. No explicit lock on `.tmp/`
probes or staging, no hold header, and no explicit policy on the routine
multipart probe at initiation. Bucket defaults still apply to completed
probes; an unfinished multipart upload is not a completed object version.
Prune's administrative canary is a separate case below. Prevalidate all
destinations to reduce failures after marker creation; report any protected
S3 marker left by an unsuccessful `new` by its exact object name, including
a possible leftover after an uncertain create. Carry the rollback disposition
into `Written::taken_back` through every failed-`new` path, including
failures after enrollment completes. Skip the DELETE for all S3 enrollment
markers: Part 1 does not read versioning and cannot prove a rollback DELETE
would not add a delete marker. Keep disk rollback and the existing
failed-`edit` marker rule.

Compute a checked UTC retain-until from a fresh wall clock before a
single PUT or a fresh multipart initiation. Use RFC 3339 with whole
seconds rounded up and keep it for retries, even past that date. Do not
recompute it for parts or completion of
the same upload. Multipart retention starts from initiation for the
explicit date, not completion; the upload time uses part of the window.
Require a synchronized clock. Refuse an invalid date; a failure to write
with the selected lock is not a reason to create without it. A conditional
create that finds matching bytes confirms those bytes only. It does not
relock, replace or claim new retention on the existing version.

Changes do not apply to old objects. This includes live deduplicated packs,
inherited pieces, a marker already there, and objects accepted before an
interruption. Do not extend retention for kept objects or walk the archive
with `PutObjectRetention`: it would add a per-version request, cost and
the right to change existing locks. A live object can be older than its
lock. A recent sealed version is not proof of a fresh lock on everything
it references. Set a suitable bucket default, retain noncurrent versions
long enough for the verification schedule, keep a separate copy, and
check it. If a rolling minimum lock on every live object is necessary,
that is a separate feature.

### IAM examples and lifecycle

Publish two complete routine IAM examples with the conditional-write
bucket policy for archival PUT and multipart completion:

* **Default-only:** grant existing routine reads, creates and staging
  permissions plus the bucket lock-configuration read, but no
  `s3:PutObjectRetention`. Set the default with a separate administrator;
  leave the destination setting unset.
* **Explicit:** for a site that needs its own window; add
  `s3:PutObjectRetention` only on the archive and marker, not staging.
  Explicit dates override the default. Bound every route that can set a
  lock, not only mode and date: a create (single PUT and multipart
  initiation) and a direct `PutObjectRetention` both accept a fixed date
  as a minimum alongside an event hold that can extend it indefinitely.
  Deny `s3:PutObject` and `s3:PutObjectRetention` when either
  `s3:object-lock-event-hold` (ON or OFF) or
  `s3:object-lock-event-hold-duration-days` is present. Use separate
  `Null: false` denials so neither field requires the other. Independently
  deny `s3:object-lock-legal-hold` on uploads and `s3:PutObjectLegalHold`.
  Allow only the approved mode (`s3:object-lock-mode`) with remaining days
  within the approved range (`s3:object-lock-remaining-retention-days`).
  Qualify both create paths and a direct retention update, each with an
  event hold alongside an allowed date, a disallowed mode and a date past
  the maximum. Test legal holds on both creates and the legal-hold API.
  The bound is per request; repeated extensions remain possible. An unconstrained
  grant can let the key choose a weaker date or another mode for new
  versions and separately extend existing locks, increasing costs. Backup
  does not update retention in place; the grant itself is not create-only.
  Active COMPLIANCE cannot be shortened; shortening active GOVERNANCE
  needs bypass.

The guide gives both profiles: default-only is the baseline; explicit only
where a site needs its own window.

Neither routine role gets archival key-only delete, version delete, bypass,
legal-hold writes or bucket administration. The prune role also gets no
hold writes or bypass. In both examples, leave current archival objects
out of lifecycle expiry; retain noncurrent versions for at least the site's
response window, independent of their lock dates, without a version-count
rule that can cut it short. Scope probe expiry to `.tmp/` and configure
abandoned multipart cleanup separately. The window must cover detection,
investigation and restore. The guide shows 30 days of noncurrent retention
as an example; the site chooses its own number, and the project does not
enforce a minimum against an administrator who can delete versions. A default or lock on a new version is not a
rolling recovery window on all live bytes.

### Part 1 implementation and acceptance

1. Pin #130/#132 and implement command-local lock discovery and checksums.
   Inspect signed PUT and forced multipart requests against the exact bytes:
   digest headers, initiation, each part, consecutive completion XML,
   conditional 412 comparison, restart on completion 409, embedded 200
   error and lost answers. Reject old or incorrect checksums in the test
   authority. Cover protection probes, unknown and event-based lock
   configuration, and real unlocked R2/B2 capability replies without
   changing their ordinary wire requests.
2. Land format 47 (the retention columns only). Test constraints,
   fixtures, export exclusion, cross-format identity, CLI conflicts, both
   bounds, modes, marker reattachment/override, recovery and every archival
   family. Simulate a default reduction after admission at equality: PUT
   and multipart initiation must still carry the saved mode/date. Test
   near-boundary clocks and delayed completion. Prove matching retries,
   inherited pieces and `.tmp/` are not explicitly relocked. Fail `new`
   after S3 enrollment and verify the original marker remains current,
   reported, with no DELETE or delete marker.
3. Interrupt publication across two attached destinations, edit one
   policy, and resume. Recover the old image and the next image at both
   destinations (explicit generation in isolated recovery directories);
   check the old and new fields, unchanged old head/image bytes, correct
   policy on new requests and debt still owed after the old acknowledgement.
   Test transaction rollback and identical edit without new debt.
4. Update the guides and qualify the two AWS profiles independently of
   prune. Exercise default-only COMPLIANCE, explicit COMPLIANCE and
   GOVERNANCE, and explicit equal/longer than the same-mode default.
   Read back mode/date on all archival families; check `.tmp/` inherits
   only. With actual policies, test wrong checksum, unconditional PUT
   and completion, missing explicit permission, short/mixed-mode
   retention, direct shortening of an active lock, a hold or an out-of-range
   date on a single PUT, a multipart initiation and a direct retention
   update under the explicit role, and denial of routine version delete and
   bypass. Cover a never-versioned bucket (the actual no-lock reply) and a
   lock-enabled bucket with no default, each with unset and with explicit
   retention where permitted. Use the routine credentials for enrollment,
   run, repair and the conditional probes, and a separate authorized reader
   for version-qualified mode/date and checksum readback. Include the
   optional prefix-limited policy (a missing name can answer 403 without
   the bucket listing grant), state SSE-S3 as the baseline of the S3-only
   examples (SSE-KMS needs its key-policy grants, exercised and documented
   before it is claimed), and check the scope of the unconditional `.tmp/`
   sample against the deployed policy. Check recovery and restore and observe AWS
   lifecycle over days. Extend the RustFS script for the supported
   subset; its success does not prove AWS semantics. Qualify locked B2
   separately before making that claim.
5. Run the locked checks and the packaging gate above against s3m-core
   0.29.1. Part 1 ships with the existing prune refusals, test through both
   live entry paths, and keeps their baseline caveat: a versioned, unlocked
   bucket can still be refused after the old canary has left a delete
   marker.

## Part 2 — Prune on a versioned or protected bucket

Today `require_object_lock_off` rejects a locked bucket in preflight and
in the live no-work check. For a versioned bucket without Object Lock,
the existing canary can make a delete marker before reporting that
versioning prevents prune. Its unversioned batch proof also rejects
versioned acknowledgments. Keep that proof for unversioned buckets.

Read versioning with #131 and read Object Lock, using the private admin
config at the same place as the routine key. Keep its distinct access key
and environment-override checks. Classify all S3 destinations before the
first canary or writable catalog open. Never set versioning here.

| Bucket state | Action |
| --- | --- |
| Versioning never set, MFA field absent, lock off | Existing key-only delete and absence proof. |
| Versioning enabled, MFA absent or disabled, lock on or off | Version-qualified path below. |
| MFA Delete enabled, or MFA field with no versioning status | Refuse before a canary; do not request root or MFA credentials. |
| Suspended, inconsistent, denied, malformed, unknown or unsupported | Refuse live prune before mutation. |

Require the administrator to keep versioning, MFA Delete, lock defaults and
relevant policy stable throughout prune, and to suspend other administrative
archive writers/deletes. Recheck the selected mode and readable policy
inputs at the preflight and dispatch fences; a change stops dispatch at
that destination. These reads and the key-only DELETE are separate
operations and cannot protect against a concurrent setting change.
Do not fall back from one delete path to the other. `prune --dry-run`
remains offline. A live no-work result is not a shortcut around the preflight: before
`already_clean` or any no-work return, live prune classifies every S3
destination (versioning, MFA, lock) and, on an enabled bucket, runs the head
namespace gate below read-only. A rejected bucket (suspended, MFA, unknown)
or ambiguous history is exit 1 with or without work, with no canary and no
writable catalog open. Only a catalog with no S3 destination may return
before the preflight.

**Rollout.** The timed canary and versioned dispatch are not reachable from
live prune until the head gate, the canary and versioned resume/dispatch are
enabled together, by one switch in the last implementation step. Until then
a versioned, locked or MFA bucket is refused as today, before any canary:
an interim build never creates a locked canary for a path it must refuse.
On an enabled bucket a DELETE without `versionId` hides even a locked
current version behind a delete marker. It neither frees bytes nor proves
the version could be removed. Prune must not send that request for an
archival object on an enabled bucket. The incident procedure can still
hide a head deliberately. A version-qualified delete of a retained or
held version is refused; never send a governance bypass header.

### Admin proof

Keep the local, synced canary journal before live archival mutation. Use
the existing `.canary` name outside the pack grammar, with the key prune
uses (the destination's own, or the optional `--s3-admin-config` key, #57).
Use a distinct journal encoding; old in-flight records are never recast
as qualified deletes. A legacy S3 canary may resume only under its old
rules in a proved never-versioned, unlocked bucket; otherwise report it
for manual review.

For each destination persist these milestones, including the attempt,
name, expected bytes and any upload IDs needed for reconciliation:

1. **Create intended.** Sync before contacting the bucket. Inventory
   ambiguous creates and reconcile uploads; observe the existing
   late-create window before concluding there was no create. Absence at
   this point does not prove the create or either conditional challenge.
2. **Create-only proved.** Record successful creation and refusal of
   the conflicting PUT and completion. Finish upload cleanup and record
   the end of the late-create window before qualifying the name.
   An ambiguous challenge must be proved again, never counted as refusal.
3. **Bound.** Prove one current data version of the expected bytes with
   no history and sync its ID. Read both lock fields as below. Record any
   wait and sync dispatch authorization before issuing the qualified
   DELETE. For an unversioned canary keep the existing key-only proof
   and record that mode, never guessing a version ID.
4. **Proof complete.** After dispatch, prove current absence and, in the
   versioned path, an empty exact-name version history under a fresh
   fence. Sync the success receipt before moving on. A lost delete reply
   can resume from Bound with dispatch recorded, using absence only;
   a lost create cannot.

If the bucket has a default, use a short *explicit* COMPLIANCE retention
for that canary only (60 seconds from the checked clock), so it does not
inherit a days-long default. The date comes from the local clock, which
must be synchronized: a fast clock lengthens the canary's lock by its
error (bounded by the request signature's skew limit of about 15 minutes),
and a clock more than 60 seconds slow gives a past date that the provider
refuses. No server time is compared, because the answer before the create
(a listing, a versioned read or an abort) does not reliably carry one. Apply the exception to every create-capable
path at that name, including multipart initiation for the completion
challenge, and use Part 1 checksums. Restrict the grant to the namespace's
canary suffix. Verify actual mode and expiry against the recorded request;
defer if still locked. Keep the journal and reuse the same canary when
its date expires. Advance independent canaries in one bounded pass rather
than stop at the first timed wait. Do not mutate the archive until all
required receipts are valid. Bind the cohort to its destination set and
receipts to marker, place, admin access key ID, bucket mode, MFA, lock
default and destination write setting. Recheck those inputs on reuse.
Age each receipt on its own: it is valid for 48 hours from the sync of
its own success, never renewed, so it outlasts one full 24-hour late-create
wait at another destination and the retry that follows it. There is no
cohort deadline shorter than that. Cleaning up an unfinished attempt touches
only that destination's row, never another destination's receipt. Preserve a
valid receipt until preflight finishes or a binding changes or it expires.
Finish reconciling unfinished attempts before starting a replacement; expiry
alone authorizes no delete. Only an ambiguous create or challenge (no
answer, a lost reply) incurs the late-arrival wait, counted from the first
observation of the stopped operation as today; a definitive 2xx, or a 412 or
409 refusal, incurs none. Before each create-capable request (the PUT, and
each multipart initiation including the completion challenge) sync its
retain-until date into the journal; a version found at the name must carry
COMPLIANCE and one of the recorded dates, and the wait runs to the latest.
A retry that computed a later date therefore never fails the comparison for
a legitimate late version. Unexpected
history or hold is not a successful proof. If a policy
disallows short locks, refuse with an actionable message rather than
silently inheriting the default or requesting bypass. This proof samples
the admin policy at a canary name, not all archive names. An abandoned or
incompatible journal reports the place, exact name, phase and recorded ID.
The administrator inspects versions and uploads off-host, waits out any
lock, cleans only verified canary versions and uploads, then explicitly
retires the local journal under the writer lock after confirming absence.
The `.tmp/` lifecycle policy does not clean completed `packs/` canaries.

**Step 2 choices (still disabled).** The versioned proof is private library
code, with no call from live prune. It uses the same private staging directory
and marker filename as the older proof, with a distinct checksummed record.
The random 16 bytes identify the attempt and determine its `.canary` name.
Each record carries the digest of the sorted set of all destination markers;
the file format implies enabled versioning. A completed record with a changed
binding or destination set needs a new proof. For an unfinished attempt,
sync a changed set and resume the same attempt if its own binding is
unchanged. A changed binding or an abandoned attempt blocks the proof
and requires manual review. No command retires that journal yet.
No archive journal or catalog format change is needed.

Treat a stopped send as ambiguous from first recovery. Finding the exact
bytes resolves the sole unanswered initial PUT and ends its late window.
If absent, wait the full window before retrying the create. Neither outcome
skips either challenge or the wait to the latest recorded lock date.
An unanswered challenge still requires both a retry and the full window.
Only a conditional 412 proves a refusal; a 409 stops the pass without a
late-arrival wait and the challenge must be made again. A lost delete
answer leaves dispatch recorded for the next pass. Before dispatch,
absence is a blocker, not a receipt. Clock rollback before the receipt's
timestamp invalidates it. The canary accepts the unset retention and legal
hold replies recorded on AWS on 2026-12-20, under the rule below.

For archive requests the key prune uses (the destination's own by
default, or the optional `--s3-admin-config` key, #57) needs
`s3:GetBucketVersioning`,
`s3:ListBucketVersions`, `s3:GetObjectVersion` and
`s3:DeleteObjectVersion` as well as the existing read and write grants.
For locked buckets add `s3:GetObjectRetention` and
`s3:GetObjectLegalHold` on the backup's namespace. Explicit retention
on repacks and fresh publications needs the same `PutObjectRetention`
grant as routine creates. Key-only `s3:DeleteObject` remains necessary
for the unversioned path, not for versioned archive dispatch. One key
is enough; where the provider can deny the routine key these rights
(AWS IAM), the optional separate key can hold them and stay off the
routine host except during an authorized prune. AWS references:
[versioning](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketVersioning.html)
and [Object Lock management](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html).

### Archival proof, journal and dispatch

Keep the existing phase order and checks: authenticate the marker and tip,
check kept coverage before retirement, publish the barriers, verify both
retained head closures, clean older authenticated heads, sweep unpinned
catalog objects, then prove retiring packs against checked survivor bytes
and all destination credits. Preserve the existing cross-destination
gates, age and pin rules. A head that remains current still prevents a
sweep that would need to rely on its absence. A lock deferral is not a
reason to relax any gate or to remove a referenced piece.

**Head namespace gate.** Before any reclamation that relies on the head
inventory (older-head removal, catalog sweep, retiring-pack cleanup),
require a complete, bounded `ListObjectVersions` of the whole head prefix
at each versioned marker whose history could pin the work. Apply it even
when the current tip looks empty, and to retained and pending names.
Require one current data version per name, no `null` ID, no delete marker,
and agreement with the ordinary head inventory. One name class is exempt:
`verify --protection` leaves a key-only delete at `heads/protection-<32 hex>`
(`Root::delete_probe`), which lies outside the head grammar and, on an
enabled bucket, can leave a delete marker with no data version behind it.
The gate exempts a name that the probe-name predicate recognizes (one
function shared by the probe and the gate, so they cannot drift) when its
whole history is delete markers: no data version, no `null` ID. It is
reported as a diagnostic marker, never counted as a head, and needs no
cleanup. A data version at such a name, or any marker at a name outside that
grammar, still blocks. Test the diagnostic on a versioned bucket and then
prune, beside a real hidden head generation, which must still block. Block dependent work on a
marker, an extra version, malformed or incomplete history, or any
disagreement. If unresolved history at any configured marker might pin a
pack, block its deletion rather than infer independence from credits.
Repeat the gate before each downstream phase and on resume; after head
deletes, take a fresh inventory before sweeping. It is not a snapshot with
dispatch. A head left current for a lock wait keeps its closure pinned.

Page with both version cursors. Check the requested prefix, that the next
cursors follow the page boundary, forward progress, unique key and ID
pairs, strict XML and latest-state consistency across pages. Bound the scan
(1,000 entries a page, at most 1,024 pages at first), keep it in indexed
scratch, and refuse at the bound or on a repeated, regressed or omitted
cursor or a foreign entry. Reaching a bound is not completion. Version IDs
are opaque: compare them for equality only, and check progress by the key
order and the (key, ID) pairs seen.

**Step 3 choices (still disabled).** Apply the page budget independently
to history and to the ordinary, name-ordered inventory. Require completion
before page 1,024; a full 1,000-row page is complete only with an explicit
final flag and neither next marker. Refuse an empty continuation. Check
canonical names, byte lengths, ETags and modification instants in both
directions, not just generation counts. Only an exact lowercase probe
spelling with marker-only history is diagnostic. Keep the pair index for
those markers and the unmatched heads in disposable SQLite scratch; never
reuse an inventory for another phase. A failed recheck withholds that
destination's dependent cleanup and all pack deletes, not independent head
or catalog cleanup elsewhere. No version is removed to resolve ambiguity.

The AWS capture of 2026-12-20 (`tests/fixtures/s3/aws-list-versions-*.xml`,
`max-keys=2`) shows both kinds of continuation. The fixtures use a fake
64-hex owner ID and reconstruct the redacted prefix from the request URLs.
After the marker and first data version of `heads/0001`, the next page
starts with its older version, then gives `heads/00010`. The last page
starts at a new key, `heads/0002`.
The captured marker itself blocks reclamation regardless of what follows it.

Require both cursor echoes and check `IsLatest` across the boundary. A
server can echo `version-id-marker` but ignore it and skip older versions.
When a truncated page ends at `(K, v)`, keep the rows for `K`, including
diagnostic markers. Include each continuation's leading rows for `K`.
Defer the check only while the continuation is itself truncated at `K`.
As soon as a page moves past `K` or ends the listing, make one extra
`ListObjectVersions` request with `prefix=K` and no markers. Read it with
the same strict checks. The rows for exactly `K` precede any longer name
with that prefix and must match the combined run in order, field for field.
Keep at most 1,001 rows: that many cannot match a 1,000-row check page.
Refuse truncation at `K` on the check page; truncation at a suffix neighbor
is fine. Do not follow the check page's cursors or count its rows again.

**Strict, lossless reads.** The proof boundary does not rely on the typed
results of s3m-core. The listing's raw XML goes through
`storage::s3::proof_xml` (no defaulted field, mixed content refused), which
keeps data versions and delete markers in the order the document gives
them; the ordinary typed result splits them into two vectors and loses the
order at a page boundary. The ordered reader in 0.29.1 keeps that order
but skips unknown entries, so the gate checks the raw document and decodes
its ordered entries itself. The retention and legal-hold answers are read as raw status
and body and checked as below, never as deserialized values. Pin fixtures
for a cursor pair that straddles a version/marker boundary, and for strict
success and error envelopes of each read.

For each eligible typed key, use a complete, bounded, strict
`ListObjectVersions` read for the exact name. The listing is by prefix:
check suffix neighbors as listing members but never count them as
versions of the name, and refuse a truncated per-name page even if its
first row matches. Check bucket, prefix, shape,
limits, markers and unique version IDs; never interpret a cut-short,
filtered or contradictory listing as absence. Require exactly one data
version, current, with a nonempty, non-`null` ID, no delete marker and no
older version. Check that it is the same candidate the existing proof
selected (match version-qualified metadata to the current observation;
bind a head's authenticated bytes to that ID, and check the digest and
length of a content-named candidate before permanent removal). Recheck
current identity before dispatch. If there is history, a `null` version
or a marker, leave it for manual review. Deleting a current version can
expose what is behind it. Prune will not decide whether a historical
version is an original, incident evidence or safe to erase. Normal
create-only archives have one version at each name. Reinstated names,
including reused generation numbers, can need manual cleanup.

Use version-qualified retention and legal-hold reads for that ID in a
locked bucket, the canary included. Accept HTTP 200 only with strict XML:
one `Retention` with a recognized mode and a fixed UTC instant, or one
`LegalHold` with `ON` or `OFF`. Reject duplicate, missing or unsupported
fields, event-based retention included. The only answer taken as unset,
for either read, is HTTP 404 with a well-formed S3 `Error` whose single
`Code` is `NoSuchObjectLockConfiguration`, for the metadata asked, on a
version freshly proved current with the same ID after the reads. The only
other children allowed are `Message`, `RequestId` and `HostId`, each at
most once. AWS returned the same body for both reads, by version and
current. Keep these apart, as errors: the bucket-level
`ObjectLockConfigurationNotFoundError`, `NoSuchKey`, `NoSuchVersion`,
`InvalidRequest`, a denial, a malformed reply, an empty 200 and a bare
404. The exception is qualified at AWS and accepted from any provider that
gives exactly this shape: a misread can only ever lead to a delete that the
provider still enforces, and where the canary must carry its COMPLIANCE date
an unset retention refuses the proof whatever the provider says. A future retain-until is a timed wait; `ON` is an operator
blocker even when retention is absent or expired. Never infer a date from
age, the current default, local policy or a bare `AccessDenied`. The
delete itself is still subject to the provider's enforcement.

Part 2 adds its journal columns to `DeleteIntents` in its own format bump
(with the fixture rules of Part 1; no migration, and a catalog of the earlier
format is refused): a non-null delete mode (`disk`, `s3-key-only`,
`s3-version`), a nullable S3 version ID, a dispatch-started bit, a typed
wait classification and a nullable UTC retry time. A nonempty, non-`null` ID
is required exactly in `s3-version` mode, and a retry time exactly for a
timed wait. All three modes sync the dispatch-started bit before the send.
Keep marker, full typed key, attempt, receipt, barrier and the
active/confirmed state. A versioned attempt is created with its mode and ID
in one transaction, once the version is proved; there is no unbound
versioned attempt. Record a future retain-until even when nothing was sent.
Mode and ID never change on an attempt, and an unversioned attempt is never
upgraded by observing a new ID, for example after versioning was enabled and
a head reinstated.

**Transitions.** An active row is `pending` (proved, may dispatch) or
`parked` (held: a timed wait, a refusal of its family's gate, a raised
barrier, or a changed bucket mode). Dispatch loops select only `pending` rows
that pass a fresh proof at the current fences, never a parked one, so
suppressing deactivation cannot let the generic loop send an ineligible row.

* A refusal parks a version-bound attempt instead of deactivating it:
  the pack path (a failed survivor
  check that raises the barrier, today `recheck_pending`), the head path
  (`delete.rs` refusal) and the sweep path (`reprove_pending`: a new pin, a
  young object, a marker) keep the attempt, its ID, mode and version, and
  record the reason. `record_batch` supersession is suppressed for
  `pending` rows with a version and for every `parked` row. A refused disk
  or never-versioned key-only row (including R2) is deactivated even after
  dispatch. A fresh candidate still needs its own proof.
* Unparking is a fresh proof of the same family under the current marker/tip
  fences, exact-name history and lock reads, under the writer lock: parked to
  `pending` with the same attempt, or settled by the absence-only path.
  A changed version or new history stays parked as a blocker.
* When versioning is enabled, park a started key-only row as `mode-changed`
  and give up unsent key-only rows automatically. A parked row counts as
  an outstanding retirement, so no second retention selection is applied;
  the message names the way out.
* `prune --abandon-delete DESTINATION ATTEMPT`, under the writer lock, makes
  a permanently ineligible row `cancelled` (inactive). It never clears a
  pack map, never marks the copy `deleted` and never counts the replacement
  as removed: the pack stays retiring and its barrier pinned until a fresh
  proof makes a new attempt with its own ID, mode and version. A dispatched
  version-bound row requires a complete listing showing the exact version
  present or absence proved for settlement. A dispatched key-only row has no
  bound ID; a complete listing allows cancellation, not settlement.
  A delete that lands after a
  cancellation lands on a versioned bucket and leaves a delete marker over
  the pack's bytes: the copy stays retiring and is reported by name
  (below); once the versions and the marker at that name are removed by
  hand, the next prune settles it by confirmed absence, never repair.
* Bound, waiting and uncertain rows survive candidate scans and barrier
  changes, and the pack candidate logic skips accepted and parked names
  once waits, refusals or reproofs exist (tested with the actual pack, head
  and sweep refusal paths, a raised barrier, a crash before and after
  dispatch, and a key-only attempt that crosses a bucket-mode change).

A waiting
retiring pack remains on record, not counted, with its map and barrier
pinned; it is not `deleted`. Resuming an unchanged attempt keeps its wait
and its version. Do not confirm an intent solely because
its retry date arrived. Resume after the date by repeating the applicable
family proof, marker/tip fence, exact-name version check and lock reads.
A changed version or new history is a blocker, not a new target for
that attempt. Recheck receipts before updating rows. Keep recovery and
destination removal behavior for these fields the same as for other
delete intent data.

Start with bounded name-ordered work pages and version-qualified single
deletes. Use the version ID as opaque data and let s3m-core encode it.
Parse the delete answer strictly at the proof boundary: the accepted
status, no duplicate or malformed header, the exact version ID. A qualified
data delete requires 204 with that ID and either no marker flag or exactly
one `false`, as RustFS sends. Neither replaces the absence proof.
s3m-core 0.29.0 carries the #134 fix for the
`x-amz-delete-marker` header (the earlier client read it as a boolean by
comparing it to `true`, so junk looked like a valid false); fixtures pin a
junk, duplicate and missing header. Do not trust a 2xx or 404
alone, a delete-marker acknowledgment, an
acknowledgment for another ID, or a malformed response. Confirm the exact
version and name are both absent with a complete version listing and
the ordinary absence proof, then settle only after the post-request
fence. This also settles an interrupted request whose exact version and
name are proved absent. Today `sweep::reprove_pending` gives up an intent
whose object has left the inventory; an intent already bound to a version
instead takes an absence-only path under the current family and
destination fences. It settles on complete exact-name and ordinary absence
proofs without sending a delete; a listed marker, a replacement or a
newly pinned name takes its own blocking path. This covers a manifest,
piece, head and pack, including a stop after confirmation is recorded and
before settlement. A missing or ambiguous delete answer re-enters the same
path under a fresh fence. If an unrelated writer creates a new version
between checks, the request can only remove the journaled ID; new
versions remain untouched and prevent settlement. These checks are not
an atomic snapshot. A lying provider can still defeat an absence proof.
Denial or uncertainty leaves the intent active. A fresh successful read
of an extended lock can reclassify a denial as a timed wait; otherwise
report it as an error. Keep existing copy/map reclamation and barrier
clearing transactions. Run and repair never dispatch these requests.

**Step 4a choices (still disabled).** Format 48 adds `delete_mode`,
`version_id`, `dispatch_started`, `wait_kind` and `retry_at` to
`DeleteIntents`. No migration; 0.5.1 is the first release to write it.
These are local deletion evidence, not browse history. Parked means active
and pending with a non-null wait kind: edit, retention, status and barrier
queries must still see the debt. Only one active pending row can own a
physical name. Each version gets its own attempt. The retry is a UTC Unix
second rounded up, never authority to delete. A hold takes precedence over
a date. Recheck both even on a retry before that date.

For both canary and archive, require a 204 with one matching version ID.
As of 2026-12-21, accept no `x-amz-delete-marker` or exactly one with
the bytes `false` (lowercase only). RustFS explicitly says the deleted
version was not a marker; that agrees with a data DELETE. Reject every
other value and duplicates. This applies only to version-qualified DELETE
answers. On GET and HEAD any marker header still invalidates the data
proof. On 2026-12-20
AWS echoed the ID for current, noncurrent, already gone and never issued
versions alike. Only the fresh complete listing and ordinary absence proof
can confirm removal. A marker delete and a key-only delete both returned
`x-amz-delete-marker: true`; neither acknowledges a data-version delete.
The versioned POST returned `Deleted` with `Key` and `VersionId` alone
(`tests/fixtures/s3/aws-delete-version.xml`, representative prefix).
It cannot acknowledge a key-only batch. Versioned dispatch uses single
DELETEs only. A lost or invalid answer leaves the row for a
fresh pass, never a blind resend. If a versioned head must wait, withhold
the sweep there and dependent pack work rather than assume anything about
its closure. No other site may infer that the head disappeared.

On a versioned binding, before any family refusal, give up earlier key-only
rows whose dispatch never started. The bit is committed before any send,
so nothing can have landed. Only started key-only rows park as `mode-changed`.
Neither case upgrades a receipt; a new candidate needs its own proof.
Without a binding, give up a refused legacy row whether or not its send
started. A parked pack reserves its name even when its attempt barrier
is above the current proof.

Under the writer lock, abandon checks every parked receipt of the named
attempt at that destination, including a legacy batch. It sends no delete.
Fence once before the batch and again before each cancellation following
a listing. An incomplete check leaves that row parked without blocking its
siblings.
For a dispatched key-only row require a complete, well-formed version
listing, then cancel regardless of its contents (including `null`, markers,
other versions or an empty history). This exception never authorizes
reclamation. For a dispatched version-bound row refuse a replacement or
ambiguous history; settle complete absence only with fresh family proof.
Cancellation alone leaves retiring copies and
barriers in place. Keep `--abandon-delete` parsing and dispatch together
in 4b: advertising a flag without a live gate would either promise an
operation that cannot run or open a second way around admission. 4b
enables qualification, both cleanup passes and that command together,
with status JSON, presentation and exit decisions. Until then live prune
supplies no history gate and refuses versioned buckets before mutation.

An unbindable candidate is deferred by name with its reason. Continue
the family without clearing ambiguous history. A head left behind still
withholds the sweep and dependent pack work. An absent retiring pack
without a bound receipt stays on record as retiring and is reported by
name. Repair does not change it: it records losses only for counted copies,
and a failed read of a retiring fallback leaves its row unchanged, as it
must. Left so, the retiring row keeps earlier pack work pending and holds
back new retention for the whole backup, so 4b must settle it in prune:
when the candidate's complete, untruncated history has no entry at the
exact name (no data version, no `null`, no marker) and the HEAD is 404,
under the same gate proof the candidate passed in that pass (kept versions
held and sealed there, both retained heads cover the retirement, other
markers credited, survivors checked, no write intent for the pack), settle
the retiring copy without a send, after a fence, as a confirmed delete is
settled (the copy becomes deleted and its map goes once nothing else uses
it), counted as settled rather than as removed bytes. The settling commit
is guarded: either a journaled absence-only receipt (fence, read the
history again, then settle through the receipt), or one transaction that
checks the copy is still retiring with the `retired_gen` the gate proved
against the barrier, so the map is never dropped for a row that changed
between the proof and the commit. A crash before that
commit leaves nothing done. If the history is not empty (a marker on top,
`null` or extra versions), the copy stays retiring and is reported by name,
never cleared; the message says that once the versions and markers at that
name are removed by hand the next prune settles it, and status says that it
holds back new retention. Every unbindable candidate is told today as
"deferred for manual review"; 4b tells apart what needs the operator (a
non-empty history at the name) from what settles by itself (an empty
history) and from a transient read error, in the same pending-versus-
actionable split as `delete::report`. Test a pack with a marker on top and
one with extra versions.

For 4b, distinguish an ordinary pending confirmation from an actionable
blocker in `delete::report`, the versioned status JSON and exit-status
tests. Do not count every non-timed receipt as needing operator attention.

**Step 4b choices (enabled).** Only Enabled, never Suspended. The check
for a key-only send still refuses Enabled. An expected short canary wait
is not a refusal; an unexpected lock, hold or denial at the canary fails.
An archival legal hold takes precedence over a retention date. A waiting
head withholds its sweep and all pack work, without turning that dependency
into another failed proof. Live `prune --json` is schema 1; `status --json`
is schema 3. Both give retry times in UTC Unix seconds. Prune counts
uncertain deletes separately in the destination text and reports the
count in `reasons`. A separate JSON field for that count is a later
addition, not part of prune schema 1.

Use the guarded transaction for absent retiring candidates: match the scratch
generation and barrier, marker, hash, length, pack ID and still-retiring row,
with no write or pending delete, before reclaiming the map. No format change.
`--abandon-delete` takes positive destination and attempt numbers and runs
the admission and history checks but no canary, publication or dispatch.
It cannot supply fresh family proof for an absent dispatched version:
refuse that cancellation and direct the operator to ordinary prune.

**Step 4c — scheduled retention after a wait.** Classify earlier work
under the writer lock before cleanup can erase the distinction between a
wait and an interruption. Keep the R2 rule (#59). Normally an enabled
bucket qualifies with a nonempty set of pending, version-bound, unsent,
unconfirmed timed attempts. Match the pack attempts to **all** retiring
copies there by hash and length. A bare barrier, an unjournaled retirement,
a plain confirmation, a hold, a failed proof or a dispatched attempt
(even one since parked as timed) does not qualify.

There is one other way to account for the pack work. A waiting versioned
head pins its sweep and prevents pack cleanup **at every site**. No pack
intents are made then, even on a disk. Only when cleanup actually skips
that phase without another failure does it record `prune_dated_head_wait`
in `Config`. This optional scheduling hint is a BLAKE3 digest in catalog
order of tagged, fixed-width records: every attached marker and barrier,
every retiring pack ID and retirement generation, and, outside R2, every
pending receipt (the identity of an immutable attempt). Require a dated
head and only unsent, unconfirmed, timed version-bound non-pack attempts
outside R2. Require each retirement at its site's barrier, including at
R2. The mark sets barriers even at sites with no packs to retire.

Use the pinned outlets to identify R2 when recording and consuming the
hint. An R2 lock refusal has no date, and retrying it can replace its
receipt. It must neither veto the skip nor count as a dated wait. R2
already qualifies by kind before settlement, independently of the hint.
After settlement its pending keys must still match this invocation's
lock refusals exactly. An old refusal alone cannot satisfy that check.

Consume the hint before settlement and require the same typed state and
digest. Thus a disk, never-versioned bucket or R2 site can have its pack
work covered by the skip, but no extra non-R2 intent can ride along. Check for
pending writes and publications before resuming them. A stop after the
mark, even after journaling timed heads but before the skip, leaves no
such evidence. A later clean wait can record its own evidence. Losing the
hint costs a separate pass; matching it never authorizes deletion.

Settle normally. A date is not evidence of absence. If only dated waits
and their dependencies remain, defer the selection, report the earliest
recheck and exit 0. A blocker still fails. For a new selection in this
invocation require successful settlement and compare the whole pending
set at each marker to this invocation's R2 lock refusals (empty elsewhere).
Require no work left at any non-R2 destination, including no retiring
copy or barrier. Version-bound attempts cannot be superseded or abandoned
by ordinary prune: under this lock an empty set after settlement means
every such receipt passed fresh proof and was settled, not just that
there was no error message. An interrupted pass outside this rule still
settles first and asks for the policy in a later invocation. A confirmation
alone gives no retry time: it is not an operator blocker, but a policy
withheld for that alone still needs another pass (exit 1). A confirmation
blocked by a dated head waits with that head (exit 0).

Immediately before starting retention, including on a first pass, recheck
the S3 markers, tips and bucket settings, the enabled head histories and
each versioned journal receipt against the cohort, binding and current
clock. A stop here leaves settlement committed and no new selection:
the next invocation starts normally. The checks are not atomic with
the mark or with dispatch.

Use a fresh mark. The clean-path preview stops at outstanding work, so
there is no earlier plan to reuse. As at R2, coverage comes only from
counted copies outside the new retirements. Barriers only rise until the
last retirement and pack intent clear; each copy still has to pass its
own generation check. Give the mark its own two barrier publications and
repeat the head history, retained closure and survivor proofs before
dispatch. Neither a wait nor an earlier settlement supplies those proofs.

Keep successful canary receipts across invocations in the same private
`.backup-scratch-prune-<name>` journal, subject to the binding checks and
48-hour lifetime above. Removing a completed receipt loses reuse, not
deletion evidence for an archival object. An unfinished attempt still
needs reconciliation. Skip these names silently only in the configuration
directory. Ordinary live text prune reports a waiting canary with its
retry time. Point to manual cleanup only for an unreadable entry or an
unfinished attempt not accounted for by a wait at that marker in this pass.

### What commands say

`prune` reports versions expired in the catalog apart from bytes or
objects actually removed. Per destination, report timed waits and the
earliest recorded UTC retry, plus a bounded sample of keys and reasons.
If all remaining work is waiting for a known time (including work blocked
only by a dated head or canary), exit 0. That means the command reached a
known wait, not that cleanup finished. Tell it apart from a no-op, from a
selection given on the same command that was not applied, and from an
independent blocker. Report the earliest time to recheck per destination.
A run with both a dated wait and a hold or denial exits 1 and lists both. An unreadable proof, legal hold, ambiguous history, denial or
other actionable blocker remains exit 1; a busy lock remains 75.
Continue independent cleanup where existing gates allow it. Do not apply
a second retention selection while an earlier retirement is outstanding.
Explain that waiting can delay reclamation at other destinations.

`status` stays local. Show configured retention, active timed intents,
earliest recorded retry, overdue intents ready for recheck, and other
pending deletes separately. A date is the last observation, not a
promise from the bucket. The local preflight canary is not in the
catalog: `prune` reports that wait, not `status`. Add these fields in a
new `status --json` schema version and pin it with a complete expected
document. Keep the backup health and seal rules unchanged. Dry-run can
show recorded waits but cannot predict remote dates or deletions.

## Repair, recovery and after an attack (both parts)

* `verify --repair` uses the same write admission and policy as `run`.
  Repair still reads and checks current objects, salvages intact bytes and
  makes new packs under fresh names. It can write a new head and closure
  without deleting or modifying a locked version. It does not take a
  successful checksum or a recorded policy as evidence that the provider
  kept a lock. A damaged or missing marker still needs operator action.
* `recover` remains read-only at the destination. It reads the current
  bytes at the selected generation's names, not a bucket version by ID.
  A recovered catalog supplies the recorded setting, not the current
  bucket default or actual version locks. Keep the existing marker
  binding, witness checks, floor, confirmation and removal of stale
  local work. Validate the current bucket and desired setting on the
  first subsequent write, especially after recovering an older policy.
  Restore still verifies content and needs no new retention permissions.
* Keep the existing incident sequence: revoke writes, stop scheduled
  work (including prune), use a trusted machine and note the known-good
  generation **and its head version ID** off-host. A compromised writer
  can still leave a forged newer head. Do not trust the newest generation
  just because it authenticates. Inspect retained versions with a
  separate administrator, reinstate the checked originals, then recover
  the chosen generation and test a restore before publishing again.
* Reinstatement is a new version, not a transfer of the original's
  retention or hold. Use the checksum and a reviewed retention for the
  replacement (or a suitable bucket default). Check the new version
  ID, actual mode and retain-until. Do not shorten or clear the
  original's lock. Leave the attacker versions, including locked
  garbage, while deciding what evidence to keep. `verify --deep`
  checks bytes and current publication evidence, not the lifespan of
  any version.
* Where the incident procedure calls for hiding higher heads, say
  explicitly that this is a manual rollback, not prune. A key-only
  delete on an enabled bucket leaves the old versions and can leave
  a locked bill. Reused head numbers can leave several versions at a
  name. Prune will stop at that history instead of erasing it; inspect
  it off-host or start at a clean prefix. Never make bucket lifecycle
  expire current archive objects to work around a prune refusal.

## Part 2 implementation and acceptance

Part 2 starts after Part 1 has landed. Each commit includes its own tests.

1. **Read versioning and refuse what cannot work.** Uses the #131 reader of
   s3m-core 0.29.0. Add the parser boundary,
   the report and the dual-mode preflight. Test never set, enabled,
   suspended, unsupported, contradictory and malformed answers, and
   enabled versioning with MFA Delete absent, disabled and enabled, plus
   an MFA field with no versioning status. Assert zero mutation (no
   canary, no write, no writable catalog open) on a rejected preflight, and
   no canary for a no-op, both for no-op and nonempty work in a rejected
   bucket and with versioned support disabled, through the live fast path
   too. Versioned prune stays disabled.
2. **Durable canary.** Library code behind the disabled switch: no live
   prune path reaches it. Test every phase of the canary journal
   across a stop at each step, expiry, late creation, an ambiguous create
   against a lost delete answer, the abandoned-journal report, A complete
   and B ambiguous with a restart after B's full late-create window, a
   late successful PUT with the earlier recorded date, a lost delete reply
   after binding, two destinations with one timed wait, and a receipt that
   expires or a binding that changes.
3. **Head namespace gate.** Roll back a head with an aged,
   unique closure and retiring data; check nothing dependent on the head
   inventory is reclaimed, and that the original can be reinstated and
   recovered. Test markers, extra versions, `null` IDs, paging, repeated
   and regressed cursors, suffix neighbors and the page bounds.
4. **Versioned dispatch and resume.** Adds the journal columns in their own
   format bump, then enables the switch (gate, canary and dispatch
   together). Use fake time and strict fixtures:
   the four combinations of unset and present retention and hold
   (including an expired retention with an active hold), the exact AWS
   404 body, each rejected look-alike, denied and malformed reads, extra
   versions and markers, a changed ID, a wrong or junk delete answer, a
   concurrent replacement, and stops before dispatch, after dispatch and
   after confirmation but before settlement for a manifest, piece, head
   and pack. Assert an unversioned attempt is never upgraded, bound rows
   survive `record_batch` and candidate scans, no key-only archive delete
   and no bypass, no loss of a live chunk, no early removal of a map or
   barrier, and exactly the selected version gone. Test the park, unpark and
   `--abandon-delete` transitions, per-destination reporting, JSON, exit
   status and the mixed wait-and-blocker case.
5. **Qualify and update the guide.** Extend `scripts/test-s3-protected.sh`
   on RustFS for the protected workflow, no writes on a refused preflight,
   mixed destinations, retained-head dependencies, legal-hold and timed
   waits, and exact version absence followed by a restore. For expiry use
   a separate fixture with a short real retention set by the
   administrator and a hard deadline; never shorten a COMPLIANCE date.
   Repeat the incident drill and prove prune leaves reinstated history
   alone. If RustFS cannot run the interval reliably, keep deterministic
   protocol coverage and take the real timed case from AWS.
6. **Release.** Recheck the resolved s3m-core 0.29.0 and the packaging, and
   rerun the release gates; never publish with a git dependency.

s3m work: #131 and #134 are in s3m-core 0.29.0, as are #130 and #132 for
Part 1; no step waits on another s3m change.

The project runs these checks by hand with the maintainer's test accounts
(AWS, and Cloudflare R2 for its capability replies) as part of each part's
acceptance, and claims support only for what they cover; locked B2 is not
claimed. Before claiming AWS support for either part, run its guide in a
disposable AWS bucket. Part 1: PUT and forced multipart with a
bucket default, real checksums (a deliberately wrong one included),
condition enforcement on both forms, both IAM profiles with their exact
grants, explicit and inherited dates, a default reduced after a write
started, and lifecycle over days. Part 2: the canary exception under the
actual policy, the exact answers for an unset retention and hold, a locked
version refusing physical deletion without bypass, a key-only delete
leaving a marker, a qualified delete after expiry, and MFA Delete refused.
RustFS does not establish AWS policy semantics, lifecycle timing or the
guarantees AWS enforces against administrators. These are acceptance
checks, not results of this design.

### Step 5: RustFS qualification choices

Keep the strict readers. On the local RustFS service an unset retention
returned 200 with an empty `Retention` element. That is not evidence of
no retention. With Object Lock and no default, even the canary stops
there. RustFS answers a data DELETE with 204, the requested version ID
and `x-amz-delete-marker: false`. Require the fresh absence proofs in
that pass. An uncertain delete fails the test; never retry it silently.

Use a separate disposable bucket, one namespace per case. After three
runs, give the retiring packs and old heads explicit GOVERNANCE dates
by version ID. Set a one-day GOVERNANCE default before prune and keep it
stable through settlement. This exercises the built-in 60-second canary
exception. Most dates expire after 30 seconds, during that wait. Give
the timed pack and the objects tested under hold 210-second dates. Before
each pre-expiry prune, require time for its full 60-second timeout.
The administrator sets no COMPLIANCE dates and never requests bypass.
Test a held pack separately from a held head: the head must keep retiring
packs at **both** destinations until its removal is confirmed.

Repeat `--keep-last 1` every time. A hold fails (exit 1); releasing it
before expiry exposes the dated wait (exit 0, exact retry time). This
distinguishes a dated wait from a hold alone, which cannot authorize a
new selection. For a dated wait, require settlement and policy application
together after expiry, exit 0 without `Retention pending`. In a separate
backup, hold head 1 past expiry and include `--keep-within 3m` every time.
This keeps all three versions during the hold: the dates are 210 seconds
out and every pass before them starts more than 60 seconds early, so the
window, the dates and the per-pass timeout change together. After release require only
head 1 removed and exit 1 with `Retention pending`. The identical command
must then expire two versions and exit 0.
Each run wrote one distinct pack, so no repack baseline intervenes
between heads 1–3 and the barrier pair 4 and 5. Check the exact pair
and restore with both the recovered and original catalogs.

After the checks remove the test default, not any individual retention.
Allow only the identified new barrier publications still under a future
GOVERNANCE date to remain. Make them eligible for lifecycle cleanup in
that disposable bucket only. Never expire current objects this way in a
backup bucket. Neither accepting this rule nor seeing locks expire in
seconds qualifies lifecycle timing at AWS.

## Questions for the owner

Each is answerable with yes, no or a number. Decided and not asked: s3m-core
0.29.0 from crates.io, retention of 1 to 365 whole days with COMPLIANCE or
GOVERNANCE (COMPLIANCE in examples, unset inherits), both IAM profiles with
30 days as an example only, AWS checks run by the project, no locked B2 claim.

1. **Prune key: decided 2026-12-20, yes.** The key prune uses may delete
   single versions (`s3:DeleteObjectVersion`), limited to the backup's
   namespace, with no `s3:BypassGovernanceRetention`: deleting is the intent
   of a prune, and a version under retention waits until it expires. One
   key is enough (the destination's own, #57); a separate one stays
   optional, as for every prune.
2. **Short canary: decided 2026-12-20, yes.** Prune may write a 60-second
   COMPLIANCE canary in a default-locked bucket, limited to the canary name.
3. **Old incident history: decided 2026-12-20, no.** Prune never clears
   ambiguous history (markers, extra versions it did not make); it reports
   them for manual review.
4. **Receipt validity: decided 2026-12-20, 48 hours** per canary receipt.
5. **Abandon command: decided 2026-12-20, yes.** `prune --abandon-delete` is
   the only way out of a permanently ineligible delete row.
6. **Cloudflare R2 (#58): decided 2026-12-20, automatic.** R2 has no S3
   versioning (a delete is final) and cannot answer the Object Lock and
   versioning reads; its bucket locks are rules the S3 API enforces but
   does not expose. Prune recognises R2 by its documented account endpoint
   (`https://<account-id>.r2.cloudflarestorage.com`, not the s3m alias),
   classifies it before any no-work return, canary or writable open, takes
   only the exact observed denials as R2's capability answers, skips the
   version checks by contract (never on error), and keeps the whole canary
   proof. A delete refused by a bucket lock (409 `ObjectLockedByBucketPolicy`,
   or that code per key in a 200 `DeleteObjects`) stops the prune, names the
   destination and key, and keeps every intent; kept versions are never
   touched. No flag and no second token. Notes: backup-design/design-58.md.
   **#59 supersedes “stops the prune”:** prune defers and retries a locked
   archival delete, and a scheduled policy keeps applying under a standing rule.
