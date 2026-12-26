# Providers that ignore the create-only condition on a completion

Issue: #76.

## What was seen

Some S3-compatible providers refuse a second PUT with `If-None-Match: *`
(412) and ignore the same condition on `CompleteMultipartUpload`: they answer
200 and replace the object. Some also add a field of their own, with a value,
to `ListBucketResult`. The backup refuses both, the second with `an invalid
S3 listing`.

## What the backup needs

No write may replace an archival object. An object is sent in parts only
above `PART` (128 MiB). A pack is never longer (`PACK_MAX <= PART`, checked
at compile time), a catalog piece is at most 5 MiB, and markers and heads are
small. Only a manifest can be longer: at 8 bytes a run and at worst one run
for each 4 KiB page, that takes a catalog of about 64 GiB.

So the condition on a PUT is required, and the one on a completion only
where an object is completed from parts.

## Rules

1. The PUT proof stays as it is. A provider that takes the second PUT is
   refused everywhere it is refused now.
2. An object longer than `PART` is sent in parts only through a store that
   saw this provider refuse a completion (412) in this command. In every
   other case it goes up in one PUT with the condition, which is always
   safe, up to `MAX_PART`. The largest manifest is about 2.03 GiB (a catalog
   of 1 TiB, `IMAGE_MAX`), so the limit is a guard and not a case to expect.
3. A store starts without that permission and shares it with its clones. An
   accepted completion takes it away for the rest of the command. Check
   again before each completion; without permission, abort the upload and
   use the single conditional PUT.
4. The completion proof has three results:
   - **refused**: a 412, or that error in a 200 where it is read now. Gives
     the permission;
   - **ignored**: a success that names this bucket and key and has a usable
     tag. The provider is accepted, without the permission;
   - **unknown**: anything else, a malformed success, a denial or a lost
     answer. It is an error, as now.
   The R2 lock refusal at a probe name is accepted as now, but it hides the
   condition, so it gives no permission.
5. `create_in_parts` also refuses a key that is not named by the digest of
   its bytes. Heads and the marker are small today; this makes it a rule.
6. Nothing is recorded in the catalog, and there is no setting.

## Prune

A prune can go on from a receipt or a journal of an earlier command without
sending a completion. It then has no permission and sends a long manifest in
one PUT. Nothing is refused for it.

The canary at a bucket that was never versioned accepts *ignored*: the
completion carries the canary's own bytes, so the object the journal names is
there, and the delete proof goes on. A malformed success leaves it uncertain.

At a bucket with versioning enabled the qualified proof stays as it is and
refuses such a provider: the accepted completion makes a second version. A
probe under the temporary prefix comes before saving a new canary attempt
and before going on with one whose completion was not refused yet, so that no
second version is left under `packs/`, and the message says why. That probe
stays for the lifecycle rule: the prune key need not be allowed a delete by
key alone. The README tells the limit.

At R2 an accepted completion stays an error. Journals of 0.5.2 are read and
settled as now.

## Other designs

- *Never in parts*: simpler, but gives up parts at providers that do it well.
- *In parts everywhere, for names that are digests*: an honest writer puts
  the same bytes at a name. But where a damaged or foreign object is at the
  name, the completion replaces it instead of reporting it; at a versioned
  bucket the same bytes make another version; and the qualified canary of
  prune would have to change. A look before the upload leaves a window.

## Listings

A general rule that skips every unknown text field is not safe: a field such
as `HasMore` could say that the page is not whole, and absence proved from it
could lead to a wrong delete. So only fields known to say nothing about the
entries are skipped, from a short list in one place, compared exactly. A
field is skipped only at the top of the listing, once, with plain text and
without attributes or children. Inside an entry, the existing rules still
apply: routine readers accept unknown entry fields; strict readers refuse them.

It applies to the listings of objects, uploads and versions, and to the two
stricter readers of version history that prune uses (`head_history` and
`canary/evidence`). Deletes, settings and retention are not changed.

## Messages

- A listing refused for an unknown field says so in fixed words. Errors show
  nothing of an answer, the field name included.
- The refusal of a second PUT says that the provider wrote over an object.
- An object too long for one PUT says its length and the limit.

## Tests

- At the store, with a small `part`: each result of the proof, the kind of
  upload that follows, 412 with the same and with other bytes, a lost answer,
  a retry, the length limit, a key without a digest, and a store without a
  proof. *Refused* after *ignored* gives no permission.
- At `new`, `edit`, `run`, `verify --repair` and `prune`: *ignored* is
  accepted and *unknown* is not. Prune also from a reused receipt, from a
  resumed canary and at a versioned bucket.
- Each refused listing above, for the three listings, and an accepted extra
  field on each page of a listing of more than one page.
- Mutations: every rule above is removed once, and a test must fail.
- End to end: a loopback proxy before the test service that drops the
  condition from completions (and signs them again) and adds a field to
  listings, then the whole round of `scripts/test-s3-e2e.sh`. It is
  `scripts/test-s3-completion-fallback.py`, run by hand.

## Documentation

README: the condition on a PUT is required; the one on a completion is used
where the provider has it; the limit for versioned buckets and for very large
catalogs. AGENTS.md: the three results and when an upload goes in parts.
