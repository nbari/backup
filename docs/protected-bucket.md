# A protected S3 bucket

How to keep a stolen key from destroying a backup.
See the [overview](../README.md) and the [command reference](commands.md).

Backup reads the bucket's Object Lock configuration before enrollment or
write admission. When Object Lock is on, with or without a default
retention, it sends signed SHA-256 checksums on single PUTs and on parts of
multipart uploads, with the part checksums also named at completion.
The examples assume SSE-S3; SSE-KMS also needs grants on the KMS key and
must be qualified separately. Plain `verify`, `restore`, `recover` and `status` do
not write to destinations or read bucket lock settings.

Without a recorded retention, `403 AccessDenied` (as R2 answers) and
`501 NotImplemented` permit ordinary writes without checksums. Neither
answer proves Object Lock is off: a bucket that requires a checksum can
reject those writes. A 404 means no lock configuration only with
`ObjectLockConfigurationNotFoundError`; a 404 with `AccessDenied` or
any other code refuses writes. A recorded retention instead requires a successful
lock read and a compatible bucket before any write, including a probe.
R2 bucket locks are not S3 Object Lock. See
[Pruning at Cloudflare R2](pruning.md#pruning-at-cloudflare-r2).

This setup gives the key that `run` uses no delete right: whoever steals
the backup host's S3 keys has their deletes refused, by that key's policy.
With the routine policy alone they can still *replace* the current object
at any name; the bucket keeps the earlier version as a noncurrent version
(see "How long an original stays" below), and someone other than the
backup host sets those rules. backup creates its archival objects with the
create-only condition: packs, catalog pieces and manifests are named by
their hash, heads by a generation that only goes up, and the marker is
written once. A retry or a confirmation at a name that already holds the
object reads it and does not write over it. The probe of
`verify --protection` is a PUT without that condition, at a new name under
`.tmp/`. A run, a stopped run and the run after it, `verify --repair`,
`recover` and `restore` all work with that key, and none of them wrote over
an object or left a delete marker when `scripts/test-s3-protected.sh` ran
them against RustFS. Packs (32 MiB) are sent as a single-part PUT at the
default part threshold (a request can still be sent again after a lost
answer), so that script stops single-part uploads, never a multipart upload
of a pack.

**Default-only routine key** (bucket `BUCKET`, prefix `PREFIX`; drop
`/PREFIX` for a whole bucket). An administrator sets the bucket default
and the destination setting is left unset. This is the key's whole policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "Objects", "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload"],
      "Resource": "arn:aws:s3:::BUCKET/PREFIX/*" },
    { "Sid": "Listing", "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads",
                 "s3:GetBucketObjectLockConfiguration"],
      "Resource": "arn:aws:s3:::BUCKET" }
  ]
}
```

The `BUCKET/PREFIX/*` scope holds for the object grants only.
`s3:ListBucket` on the bucket lets the key list names anywhere in the
bucket. To keep its listings to the prefix, the prefix condition has to
*replace* that grant: move `s3:ListBucket` out of the "Listing" statement
into a conditional statement of its own. A conditional Allow added beside
the unconditional one changes nothing. The two statements become:

```json
    { "Sid": "Listing", "Effect": "Allow",
      "Action": ["s3:ListBucketMultipartUploads",
                 "s3:GetBucketObjectLockConfiguration"],
      "Resource": "arn:aws:s3:::BUCKET" },
    { "Sid": "ListPrefix", "Effect": "Allow", "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::BUCKET",
      "Condition": { "StringLike": { "s3:prefix": "PREFIX/*" } } }
```

With a prefix-limited key, the tool's absence checks still have to get
"not found" answers (a 404 for a name that is not there, not a 403). That
was checked on RustFS only: check it at your provider before relying on it.

`s3:ListBucketMultipartUploads` takes no such condition: with it the key can
see the names of unfinished uploads anywhere in the bucket.

It has no `s3:DeleteObject`, not even under `.tmp/`. Each enrollment
(`new` or `edit --to`), `run` and `verify --repair` proves that the bucket refuses a second create
with a 5-byte object under `<prefix>/<namespace>/.tmp/`, about one per
command, which this key cannot delete; the lifecycle rule below makes them
eligible for removal. `s3:AbortMultipartUpload` is optional: without it the tool cannot
clean up the uploads of its stopped writes, which stay until the lifecycle
rule aborts them, and runs still work. Never give this key
`s3:DeleteObjectVersion`, `s3:PutObjectRetention`, `s3:PutObjectLegalHold`,
`s3:BypassGovernanceRetention`, `s3:PutBucketVersioning`,
`s3:PutLifecycleConfiguration`, `s3:PutBucketObjectLockConfiguration`,
`s3:PutBucketPolicy`, `s3:DeleteBucketPolicy` or `s3:DeleteBucket`. It does
not need `s3:GetBucketVersioning`, `s3:ListBucketVersions` or `s3:GetObjectVersion`.

Where the provider supports it (AWS S3 does, RustFS does not), a bucket
policy can also refuse any PUT from the routine key that lacks the
create-only condition. Without that, the key can replace the current
object at any name, and the earlier version has to be put back by hand
(see [After an attack](#after-an-attack)):

```json
{ "Sid": "CreateOnly", "Effect": "Deny",
  "Principal": { "AWS": "arn:aws:iam::ACCOUNT:user/backup-routine" },
  "Action": "s3:PutObject", "Resource": "arn:aws:s3:::BUCKET/PREFIX/*",
  "Condition": { "Null": { "s3:if-none-match": "true" },
                 "Bool": { "s3:ObjectCreationOperation": "true" } } }
```

Even then, a holder of the routine key can add new names, take the names
of future heads (which blocks the backup's next publications) and fill the
bucket.

**An optional key for prune** is useful with AWS IAM or another policy that
allows routine writes without archival deletes. Keep that delete-capable key
off the backup host and supply it with `--s3-admin-config` when pruning a
supported bucket (see [Deletion access](pruning.md#deletion-access)).
If a provider's write keys can all delete, a second key adds no protection.
Prune waits for protected objects. Noncurrent versions and
delete markers are removed automatically by nothing but the lifecycle rules
below; an administrator who may delete versions can remove them by hand.
The uploads of stopped writes are aborted by the tool's own sweep at the
next admission when its key may abort them (the routine policy grants
it), and by the lifecycle rule otherwise.

**Object Lock.** Turn it on when you create the bucket (AWS S3 lets you
enable it later on an existing bucket; other providers may not). Then set
a default retention: it applies to objects written from then on, not to
those already there. Use COMPLIANCE mode: at a provider that honors it,
nobody can delete a locked version or shorten its lock during the
retention, the account's root user included. What COMPLIANCE holds against
depends on the provider; AWS documents closing the account as an
exception. GOVERNANCE is weaker: a key with
`s3:BypassGovernanceRetention` can remove the lock, so neither the routine
key nor the prune key may have that right. With the default-only profile,
every version written while the default is in force inherits its retention
and is stored for at least that long, and you pay for it.

```xml
<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <ObjectLockEnabled>Enabled</ObjectLockEnabled>
  <Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule>
</ObjectLockConfiguration>
```

**How long an original stays.** An original that is replaced or deleted
becomes a noncurrent version. The lifecycle rules shown below make a
noncurrent version eligible for removal only once *both* its retain-until
date, if it has one, has passed (and no legal hold is on it) and their
`NoncurrentDays` have gone by since it became noncurrent. With the
default-only profile, uploads carry no retention of their own: a
version's retain-until date is the one it inherits from the default
retention in force when it is written, and a version written while no
default was in force inherits none. An administrator can give a version a
retention or a legal hold of its own. A version keeps the retention it
inherited when the default is later removed or changed.

Those two conditions are what the lifecycle rules wait for. They are not a
minimum lifetime: a principal allowed to delete versions
(`s3:DeleteObjectVersion`) can remove a version as soon as its retention
has expired and no legal hold is on it (at any time if it has neither),
lifecycle delay or not. Keep that
right off every key but an administrator's. Make the retention and
`NoncurrentDays` each at least twice the interval between your
`backup verify --deep` checks, so the lifecycle rules still keep the
original when you notice a replacement.

**Lifecycle.** One rule makes the create-only proofs under `.tmp/` eligible
for removal. The other makes old versions eligible once they have been
noncurrent long enough, along with delete markers left with nothing behind
them, and aborts the uploads of stopped writes that the tool's sweep did
not. When the provider runs its lifecycle is the provider's: it can take days
longer than the rule says. A lifecycle filter takes a plain prefix, so the first rule names
the backup's namespace: the one directory `backup new` makes under the
prefix (list it with `aws s3 ls s3://BUCKET/PREFIX/`). Never put an
`Expiration` with `Days` on the whole prefix: it would expire the current
packs and heads.

```xml
<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Rule>
    <ID>backup-probes</ID>
    <Filter><Prefix>PREFIX/NAMESPACE/.tmp/</Prefix></Filter>
    <Status>Enabled</Status>
    <Expiration><Days>1</Days></Expiration>
    <NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration>
    <AbortIncompleteMultipartUpload><DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload>
  </Rule>
  <Rule>
    <ID>backup-old-versions</ID>
    <Filter><Prefix>PREFIX/</Prefix></Filter>
    <Status>Enabled</Status>
    <Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>
    <NoncurrentVersionExpiration><NoncurrentDays>30</NoncurrentDays></NoncurrentVersionExpiration>
    <AbortIncompleteMultipartUpload><DaysAfterInitiation>7</DaysAfterInitiation></AbortIncompleteMultipartUpload>
  </Rule>
</LifecycleConfiguration>
```

**Checking it.** `backup verify mybackup --protection` asks each S3
destination how its key is answered there right now, at a few new names.
Before any probe it reads the destination marker whole: the one on record
(judged with the key cache when there is one), or, without a key cache, a
marker's length only (the report says it was read whole and has a marker's
length, and that it was not judged). Reading the marker shows that the key
can read there, not that it can run a backup. If that read fails for any
reason (a wrong secret, an unknown or expired key, a clock too far off, a
bucket that is not there), nothing is probed and the destination "could
not be checked". When S3 reports clock skew, set the clock on the machine
running backup. Then the check reads the bucket's default Object Lock retention,
sends a delete to four distinct new names, one in each archival directory
(`packs/`, `catalog-pieces/`, `catalog-manifests/`, `heads/`), and a PUT
without the create-only condition to one new name under `.tmp/`. A denied
or failed lock read skips the PUT, not the deletes. `501 NotImplemented`
allows the ordinary PUT. A probe
is refused when the provider answers it with 403 `AccessDenied`, accepted
when it answers 2xx, and "could not be probed" for any other answer. On the
bucket above, with RustFS, it says:

```
  s3://rustfs/BUCKET/PREFIX:
    marker: read whole, the one on record
    configured retention: none recorded: new objects inherit the bucket default, if any
    Object Lock: on, default retention COMPLIANCE, 30 days; the retention of each version is not read by this command
    versioning: on (Object Lock needs it)
    deletes:
      a delete at one new name under packs/ was refused
      a delete at one new name under catalog-pieces/ was refused
      a delete at one new name under catalog-manifests/ was refused
      a delete at one new name under heads/ was refused
    overwrite: a PUT without the create-only condition at one new name under .tmp/ was ACCEPTED
    summary: the four deletes at new names were refused. The objects that are there, and the marker, were not tried. A PUT without the create-only condition at a new name under .tmp/ was accepted. Whether this key can write over an object that is there was not tried.
    left there: a 5-byte object under .tmp/ (more than one if a request was sent again after a lost answer), locked only where the bucket has a default retention; a lifecycle rule for .tmp/ makes it eligible for removal by its age and, where it is locked, once its retention has passed (when the provider runs its lifecycle is the provider's); the admission sweep of a key that may delete sends a delete for it, which on a versioned bucket writes a delete marker in front of it
```

These are samples: the summary says what was sent and how it was answered,
and nothing about the objects that are there. With the create-only bucket
policy as well, it is "the four deletes at new names and the PUT without
the create-only condition at a new name under .tmp/ were refused. The
objects that are there, and the marker, were not tried." A delete that was
accepted gives "WARNING: a delete at a new name under heads/ was accepted.
The objects that are there were not tried." A policy that names objects one by one, or another prefix, can
answer these samples differently from the real objects, and the report
ends by saying so, and that it cannot show who else can change the
bucket's settings or whether the provider keeps its promises.

**This command writes to the destination**: it is not a read-only check,
and it should not be scheduled. The delete probes are sent in the archival
directories on purpose: a policy may allow deletes under `.tmp/` only, so a
probe there would show nothing about the archive. Where a delete is
accepted on a versioned bucket, it may leave a delete marker at its name,
which never held an object, and more than one where a request was sent
again after a lost answer. No ordinary listing shows them. A lifecycle rule
that expires delete markers makes a marker eligible for removal when it is
the only version left at its name, which does not hold while the name has
more than one marker; an administrator can delete them by version id. An
accepted PUT leaves a 5-byte object under `.tmp/` (more than one after a
request sent again), locked only where the bucket has a default retention.
The lifecycle rule for `.tmp/` makes it eligible for removal by its age
and, where it is locked, once its retention has passed. The admission
sweep of a key that may delete sends a delete for it, which on a versioned
bucket writes a delete marker in front of it and removes nothing. When the
provider runs its lifecycle is the provider's. A request whose answer was lost may have taken effect though the report says
it could not be probed. The marker's own name is never probed: a delete
there, if allowed, would hide it.

The command takes the catalog's reader lock for a moment (no writer lock),
needs no recovery phrase, and does not check a disk. A backup that does not
exist is exit 1 before any probe. Otherwise it exits 0 whatever the probes
show, because it is a report, and 1 when a destination could not be
checked (the marker could not be read or is not the one on record, or a
probe could not be made). Versioning is shown only as Object Lock implies
it; this check does not request bucket versioning.

## After an attack

backup never reads earlier versions of an object
itself; that is done with an administrator's key. Before you need it,
write down, somewhere other than the backup host, a generation you know to
be good: `run` reports the generation on record at each destination it
supplied, and one after which `backup verify mybackup --deep` passed is a
good one. Write it down with the version ID of its head object
(`PREFIX/NAMESPACE/heads/N` in the version listing), not the number alone:
a number can be published a second time after a rollback (step 9). The
steps below start from that generation, N, because the note
is evidence that does not come from the attacked host. If code may have
run on the backup host, it had the catalog key (`NAME.wkey`), and every
head it published authenticates: the newest generation is not to be
trusted because it authenticates, and you need not recover it. Going on
from generation N loses the versions recorded after it.

1. Revoke the routine key (and any other key that could write there), and
   stop the runs until you are done.
2. Work on a machine you trust, from a catalog and key cache you trust.
   If code may have run on the backup host, its catalog and key cache are
   not: code that ran there could change them. Then use a copy from
   before the attack or none (step 7 recovers one from the recovery
   phrase, into an empty configuration directory).
3. On that machine, give backup a new key that can read the destination
   (the read and list grants of the routine policy) in s3m's `config.yml`.
   With the revoked key every read is refused and `verify` checks nothing.
4. Find what was replaced. backup writes each archival name once, so list
   the versions under `PREFIX/NAMESPACE/` (outside `.tmp/`) with the
   administrator's key: a name there with more than one version was
   written over by someone else. With a catalog, `backup verify mybackup
   --deep` also names each damaged or gone pack copy by its object
   (`TARGET: PREFIX/NAMESPACE/packs/xx/HASH (damaged)`, the first 20, then
   how many more) and tells a replaced newest head
   (`REPLACED: head G there is not the one on record`). It does not name
   catalog pieces or manifests one by one, a replaced marker shows as a
   destination that is not the one on record, and it reads no head but
   the newest and the credited one.
5. Reinstate the packs, catalog pieces and catalog manifests that were
   replaced. Each is named by the plain BLAKE3 of its stored bytes: the
   right version is the one whose `b3sum` equals the last part of its
   name. To reinstate a version, GET it (`?versionId=`) and PUT it back at
   its name, or use CopyObject with its `versionId`, with a key no policy
   stops from writing there (at AWS S3 with `Content-MD5` or a checksum,
   which a bucket with a default retention requires). Leave the attacker's
   versions; they may be locked.
6. Reinstate the marker (`PREFIX/NAMESPACE/destination`) if it was
   replaced, the same way, with its newest version written before the
   attack. With a catalog, run `backup verify mybackup`: until the marker
   is the one on record, `verify` does not compare the newest head; if
   the marker is still not the one on record, put back the version before
   it. Without a catalog, the recovery of step 7 checks that the marker is
   one of this backup.
7. Test generation N. If its head (`PREFIX/NAMESPACE/heads/N`) was
   replaced, put back the version whose version ID is in your note (with
   only the number noted: its newest version written before the attack,
   which is a guess, since another publication can have had that name).
   Then
   recover that generation into an empty configuration directory and
   restore some files from it:
   `backup -c /tmp/check recover mybackup --from TARGET --generation N`,
   then `backup -c /tmp/check restore mybackup --into /tmp/check-out`.
   The recovery authenticates the marker, that head, and the manifest and
   pieces it names. If it is refused, read what it names before you change
   anything: only a head that does not authenticate (or is not a head) is
   a reason to empty `/tmp/check`, put back the version of the head before
   the one you tried, and recover again. A refusal that names the marker,
   a manifest, a piece or an access error leaves the head as it is: that
   object is the one to reinstate (steps 5 and 6) or that key the one to
   fix (step 3). Never take the earliest version just because it is the
   earliest. `backup verify` cannot tell which version of an older head is
   right: it reads no head but the newest and the credited one, so it can
   pass with head N damaged.
8. Choose the catalog the runs go on with: the backup host's own if no
   code ran there, else generation N recovered into the configuration
   directory the runs will use (as in step 7). Put a new routine key in
   s3m's `config.yml` there.
9. Only when you go on from generation N and heads above N are at the
   destination: decide about them before anything is written. A head
   newer than any the chosen catalog published or was recovered from
   makes `run`, `verify --repair` and `verify` refuse that destination
   (`NEWER`, not admitted; a run with no other destination admitted stops
   before its scan) for as long as it is the current object at its name. Two ways on:
   - Hide each head above N with the administrator's key: a DELETE at its
     name without a version ID. On a versioned bucket that writes a delete
     marker and removes nothing; the version stays, locked as it was, and
     can be read by its version ID. This is a rollback you decide: what
     was recorded after N is not in the catalog the runs go on with, and
     the next publications can take numbers used before (N+1 and above),
     so from then on a generation number alone does not tell an old
     publication from a new one (their version IDs do). Deleting a version for good is
     another request (with its version ID) and is refused while it is
     retained or on legal hold.
   - Or leave this destination as it is, for restores and as evidence,
     and make a new backup at another prefix with `backup new`.
10. From the chosen catalog, publish and check before the runs resume. A
   catalog just recovered has no publication credit at the destination
   yet: `backup verify mybackup --repair` publishes it (after step 9, not
   before: it is refused while a newer head is there). Then `backup
   verify mybackup --deep` must exit 0. It checks the marker, the newest
   head, the credited catalog (its head, manifest and pieces; the
   credited head can be another than the newest) and the pack copies; it
   reads no other head. Before resuming runs, use `backup show mybackup` and a
   dry run to check the source mounts. Repair publishes the catalog but does
   not lift the source-mount check on the first run after recovery.
11. Write down the generation the repair reports, with the version ID of
   its head, in place of the note you started from.

`backup recover NAME --from TARGET --generation N` selects head N by its name
and reads the *current* version of that head and of what it names: it
works only once those are the originals again (steps 5 to 7).
`scripts/test-s3-protected.sh` runs part of this against RustFS, with the
backup host's own catalog: it replaces a pack and the newest head, sees
`verify --deep` fail and name both, finds the versions written before the
replacement in the version listing, reinstates them with plain S3 requests,
sees `verify --deep` pass, and recovers the newest generation into an empty
configuration directory with the routine key (which can read) and restores
from it. It does not revoke a key, replace or reinstate the marker, or
recover an older generation.

**What this does not guarantee.**
- RustFS tests do not establish that AWS accepts the checksummed requests
  or that its policies enforce the intended retention bounds. Qualify
  each profile at the deployed provider. Locked B2 needs separate qualification.
- Without a provider that enforces create-only writes, the routine key can
  replace the current object at any name. The original survives only as a
  noncurrent version (see "How long an original stays"), and you restore
  it by hand.
- With create-only writes enforced, a holder of the routine key can still
  add new names, take the names of future heads and fill the bucket.
  Locked garbage costs money for the whole retention; only provider quotas
  or billing alarms help there.
- Someone who runs code on the backup host also has the catalog key (in
  `NAME.wkey`). They can publish a forged but authentic newer catalog. The
  true host's next `run` and `verify` refuse it as newer than they know of.
  The older heads stay in the bucket, and
  `backup recover NAME --from TARGET --generation <a known good one>` works
  as long as the current versions of that head and of what it names are the
  originals (else reinstate them first, as above); going on from it loses
  the versions recorded after it.
- Whoever can change the bucket's settings (the account's root user, the
  provider's administrators), and whether the provider honors its own
  locks, are outside what backup can check.
- A disk destination gets whatever its OS permissions give the user
  running backup.
- Prune does not remove ambiguous history, including reinstated heads.
  Noncurrent versions and delete markers are removed automatically by
  nothing but the lifecycle rules; an administrator who may delete
  versions can remove them by hand.

## Retention at an S3 destination

A bucket with Object Lock can give every new object a retention of its own, set where the backup is made or changed later, once per S3 destination:

```sh
backup new mybackup -d ~/data --to s3://s3host/bucket/prefix \
    --s3-retention s3://s3host/bucket/prefix compliance 30
backup edit mybackup --s3-retention s3://s3host/bucket/prefix governance 90
backup edit mybackup --clear-s3-retention s3://s3host/bucket/prefix
```

Use the `--to` spelling of the destination, `compliance` (recommended) or
`governance`, and 1 to 365 whole days. Repeat the option once per
destination. A duplicate target, a disk or a destination absent from the
result is refused before any marker is written. Setting retention requires
Object Lock; backup never turns it on. A default in days requires the same
mode and at least that many days. A default in years is used alone.

Before changing or clearing retention, `edit` checks the destination's
marker and newest head against the catalog. On a move or reattachment it
checks them at the new location before any probe or marker write. The
setting follows the marker unless you override it. Clearing restores
inheritance without requiring the old setting to agree with today's
bucket default. It changes nothing at the bucket.

The saved mode and a retain-until date computed once per single PUT or
fresh multipart initiation go with every archival create there: the marker,
packs, heads, catalog manifests and pieces. Retries keep that date. The time
spent uploading parts uses some of the window, and completing an upload
does not extend it. Keep the host clock synchronized. A refusal of the
selected date is not a reason to retry with a later date or without retention.

The `.tmp/` probes get no explicit retention; they inherit the bucket
default, if any. Backup never changes retention on an object already
there, including inherited pieces and retry matches. Clearing a setting
does not change the bucket default, cancel a pending publication or relock
its objects: resumed creates use the current setting. A setting change
owes a fresh catalog publication at every enrolled, attached destination;
repeating the same setting changes nothing. A live object can be older
than its lock.

`show` and `status` report the recorded setting without contacting S3
(`status --json` uses `s3_retention`). Unset means inherit, not unlocked.
`verify --protection` reports the recorded setting separately from the
bucket default and the probe results; it does not read any object's
retention. If `new` fails before installation, it names any S3 marker it
left or may have left, even when the write response was incomplete.
It never sends a DELETE for that marker. Check the version's retention
before cleanup. Live prune refuses a
destination with recorded retention whose bucket no longer has Object Lock.

**Explicit-retention routine key.** Use this profile only when the
destination needs its own window. The following identity policy gives
the routine reads and writes and allows explicit COMPLIANCE dates from
7 through 91 remaining days, only on the archival families and marker
under a dedicated `PREFIX`. The `*` in the namespace position allows the
initial `new`, which generates the namespace. Narrow it to the actual
namespace after enrollment. Pair this policy with the create-only bucket
policy above. Do not grant wider retention permissions elsewhere.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "Objects", "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload"],
      "Resource": "arn:aws:s3:::BUCKET/PREFIX/*" },
    { "Sid": "Listing", "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads",
                 "s3:GetBucketObjectLockConfiguration"],
      "Resource": "arn:aws:s3:::BUCKET" },
    { "Sid": "FixedRetention", "Effect": "Allow", "Action": "s3:PutObjectRetention",
      "Resource": [
        "arn:aws:s3:::BUCKET/PREFIX/*/destination",
        "arn:aws:s3:::BUCKET/PREFIX/*/packs/*",
        "arn:aws:s3:::BUCKET/PREFIX/*/heads/*",
        "arn:aws:s3:::BUCKET/PREFIX/*/catalog-pieces/*",
        "arn:aws:s3:::BUCKET/PREFIX/*/catalog-manifests/*"
      ],
      "Condition": {
        "StringEquals": { "s3:object-lock-mode": "COMPLIANCE" },
        "NumericGreaterThanEquals": { "s3:object-lock-remaining-retention-days": 7 },
        "NumericLessThanEquals": { "s3:object-lock-remaining-retention-days": 91 }
      } },
    { "Sid": "NoEventHold", "Effect": "Deny",
      "Action": ["s3:PutObject", "s3:PutObjectRetention"],
      "Resource": "arn:aws:s3:::BUCKET/PREFIX/*",
      "Condition": { "Null": { "s3:object-lock-event-hold": "false" } } },
    { "Sid": "NoEventHoldDuration", "Effect": "Deny",
      "Action": ["s3:PutObject", "s3:PutObjectRetention"],
      "Resource": "arn:aws:s3:::BUCKET/PREFIX/*",
      "Condition": { "Null": { "s3:object-lock-event-hold-duration-days": "false" } } },
    { "Sid": "NoLegalHold", "Effect": "Deny", "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::BUCKET/PREFIX/*",
      "Condition": { "Null": { "s3:object-lock-legal-hold": "false" } } },
    { "Sid": "NoLegalHoldApi", "Effect": "Deny", "Action": "s3:PutObjectLegalHold",
      "Resource": "arn:aws:s3:::BUCKET/PREFIX/*" }
  ]
}
```

An [event hold](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html)
can keep moving the retention date beyond 91 days. The two separate
denials reject either an event hold status or its duration, even alongside
an allowed fixed date. Legal holds are separate: the policy denies them
on uploads and denies the legal-hold API. Test the deployed policy with
and without an event hold on a single PUT, multipart initiation and a
direct retention update. Test legal holds on both upload paths and through
`PutObjectLegalHold`.

The 91 days bound each request, not the object's lifetime. The grant is
not create-only: it can allow repeated direct retention extensions within
that window, although backup never sends them. Active
COMPLIANCE cannot be shortened; shortening active GOVERNANCE needs bypass,
which this policy does not grant. Prefer a bucket default set by a separate
administrator for a baseline on all writers. Do not change bucket rules
during a write; discovery is not atomic with an upload. Keep noncurrent
versions for your response window, independent of their lock dates.
