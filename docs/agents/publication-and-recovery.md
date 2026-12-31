# Catalog Publication, Recovery, and Recipients

Attribute sets are sealed inside the catalog image, not published
separately. The shared catalog checker validates their encodings, platform
and entry references, and Linux ACL structure and access mode before adoption.

## Catalog Framing

A destination marker uses format 2. An unsupported marker is refused
before checking head slots or enrolling the destination. The head reader fetches only the lengths of the current
format, from zero through fifteen recipient slots.

`engine::catalog_pages` seals pieces and manifests with version-2 framing
from `utils::sealing`: a zstd stream in authenticated 64 KiB frames under a
fresh wrapped key. The wrap and frame context bind the object kind and
namespace, with the piece identity or the manifest's marker and generation.
The frame nonce has an 11-byte big-endian counter starting at zero and a
final byte that is 1 for the last frame and 0 otherwise. The opener checks
the zstd header and keeps its output apart until `finish` succeeds. A framing
change requires a new framing version. The known-answer fixtures keep their
original framing and key wrap context.

## Catalog Commits and Publication

Catalog commits are synced to disk (`synchronous = FULL`, `fullfsync`): the
pack write is on record before the object is put, and a copy counts only by
the commit that records it.

The catalog is published (`engine::publish`) at the end of a run or repair
when an admitted destination owes one (`owed_publication`: credit below a
change of copies or a completed version, or a fresh publication required).
`reserve_paged_generation` burns a generation above the counter and the
admitted heads without making debt. `paged_snapshot_into` makes one checked
SQLite image with 4 KiB pages and no auto-vacuum. `Frozen::hash` hashes the
image and every physical page, including freelist pages. `Plans::build`
compares slots against each distinct credited map and batches selected
pages in ascending order into pieces up to 4 MiB. Every page sealed is
checked against the first pass. Plans and page hashes are kept on disk.
The manifest maps the entire image, with at most twice its length in piece
plaintext and twice the fresh piece count. `selection::compact` repacks
live pages from inherited pieces to meet those bounds.

`record_paged_publication` records each manifest, state digest, head and
reuse baseline, and the generation's shared image commitment. The private
`.{name}.publish` directory keeps the synced pending heads, manifests and
pieces and the state files of pending and credited generations. A pending
head is kept as it was made (`{generation}.{dest}.head`): resume sends
those bytes once their BLAKE3 matches the digest the attempt recorded,
never a head made again from the catalog, whose recipients can change in
the meantime. `send_piece`
reads and hashes shared kept ciphertext once and sends it with up to four
creates in flight. After the pieces, up to four destinations at a time
confirm their manifest, prove inherited pieces when required, and confirm
their head before `acknowledge` raises the floor and gives credit with the
state digest. A conflicting object stays where it is and a later
publication takes a new generation. `resume` follows pack reconciliation,
checking the kept bytes and any exact credited baseline before retrying.
Missing, invalid or linked kept bytes abandon the attempt. An unreadable
file holds back its destination. Missing or invalid credited evidence
requires a fresh publication. `state::sweep` removes obsolete local files
after a resume, publication or destination edit. The cleanup runs under the
lock through `Recorder::call` for resume and publication, and inline through
`Recorder::call_inline` for edit. A run skips that directory,
and `new` refuses a name that has one. Prune can reclaim old published
objects after it proves the retained closures.

## Retained Heads

`CatalogObjects` records a confirmed manifest and the pieces in its checked
map in the acknowledgement transaction. Recurring pieces extend their
generation range. An older head keeps its coverage until the delete journal
settles confirmed absence. Settlement seeks the generation in the range
indexes and removes it from each matching range. Recovery records the selected head's checked map during adoption.
The catalog check requires each retained acknowledged head to have a manifest
row matching its destination, generation, digest and length. Prune proves
retained heads using the publication records and checked maps.

Each marker retains the local checked state of its two latest acknowledged
heads. `PublicationHeads.retained` selects them, and `closure_valid` is cleared
when credit or its local evidence is lost. A pending retention barrier makes
`owed_publication` select the marker until the older valid retained head covers
both `prune_barrier_gen` and its highest kept `seal_gen`. Such an attempt records
`prune_proof`; before its head is sent, the publisher reads and hashes every
piece inherited from its credited baseline. Resume uses the recorded flag.
The sweep keeps both retained state files and pending state, manifest and
piece files. A piece found missing or damaged there (`check_object`) gives that attempt
up, leaves no closure retained at the marker valid, and makes the next
publication a fresh one that inherits nothing; credit stays until
`verify --repair` withdraws it. An uncertain read leaves the attempt pending. Floors and exact head evidence remain on record.

## Recovery

`recover` (`engine::recover`) reads the marker, selected head, manifest
and pieces from the selected destination. For S3 it also probes the other
S3 destinations' markers to check bindings. `catalog_pages::recovery::assemble`
checks the manifest and both fetch bounds, groups its runs by piece on disk,
reads each mapped piece once, and writes its slots into the image in
`new`'s staging. It checks image length, hash and head commitment before
SQLite opens it. `adopt_recovered` rebinds the source by its marker, records
its head and image commitment, preserves floors and clears credit and pending
attempts. A sibling of the recovered generation can be admitted by that image
commitment. `Found::reopen`, once staged and again after the answer, opens
the source afresh from where the catalog records it (path or S3 target),
never through the store held so far: a disk's namespace must be the
directory held when it was read (device and file number, its parent too),
and its marker, read whole with one GET (no HEAD), the one staged, by the
shared pure rule `destination::judge_marker` (`marked_as_on_record`, for
admission and verify, keeps its own reads and words); what follows, the
selected head last, goes through that opening. A failure is `Unconfirmed`
(could not be read, or is not the one read; no `edit` advice). It also
rechecks the other bindings (disk aliases, S3 probes).
Recovery writes nothing at the destination. An occupied local name blocks
installation. Recovery checks for a duplicate backup by reading the
public key only from current-format neighboring catalogs. A head below
`--at-least` is refused before staging. Once staged, `Found::witnesses` reads the newest
head of every witness: each other destination on record in the recovered
catalog, enrolled and attached, at its recorded place (`marked`: an S3 one
by its target, a disk only where its path holds the namespace), with the
marker on record and an authenticated newest object, each under
`WITNESS_WAIT` (30 seconds: the wait for a witness, not the process; a read
stuck on a hung mount keeps its blocking thread and the runtime waits for it
at exit, after the result is printed); a newer one, or another catalog at
the same generation (`Witnessed::Other`), refuses a recovery without
`--generation`, with or without `--at-least` (`uncontradicted`, the typed
`Contradicted`, which carries the rolled-back and replaced witnesses so the
command line tells them before the refusal); one that cannot be reached,
answers too late, holds another destination's marker or does not
authenticate is not checked, never fatal. What is about to be trusted
(`Trusted`) goes to the `confirm` closure; once it confirms,
`Found::still_as_staged` looks again, in order: `reopen` (the source afresh
and the bindings), the witnesses without `--generation` (nothing asked
again), then `final_check` last, with nothing that waits on a destination
before `put_in_place`. These are observations at different times, not one
view of the stores and the install. It refuses exactly when the source
cannot be opened afresh or read, or is another namespace or marker; a
binding changed; without `--generation`, a witness holds a newer catalog or
another one at the same generation; or the selected head is gone or another
(or, without `--generation`, a newer one is there). A failure installs
nothing and carries the context `AfterAnswer` ("Nothing was installed ...
Run the recovery again") over its reason, but for `Unconfirmed`, which says
that itself. A witness found rolled back or replaced only in that look, not
as told before the answer, does not refuse and is told on stderr (also with
`-q`) whether it installs (`Recovered::damaged`), refuses
(`AfterAnswer::damaged`) or the installation then fails (`InstallFailed`,
which shows the installation's error and causes as they are). The command line
decides in `confirm_on` (output and terminal injected): a rolled-back or
replaced witness is told on stderr always; when asking, the report goes to
the `/dev/tty` handle the question is written to (a failed write is no
confirmation) and to stdout unless that is a terminal (not repeated there,
whichever terminal it is), typed-ahead input is
flushed (`tcflush`) right before the question, and only `yes` installs;
once `--at-least` is reached nothing is asked and the report goes to stdout
unless `-q`. Tests confirm through `recover::CONFIRMED`, beside the phrase
closure.
Recovery checks that the selected authenticated head still exists before
installing the image. A default recovery follows higher authenticated heads
and refuses an absent or lower final listing; an explicit generation is refused
if its head is gone. A read error is reported as an unconfirmed head. It allows
at most three advances. A staging guard removes the catalog when recovery is
cancelled; ordinary failed attempts report removal errors.

`view --from` and `restore --from` share publication selection, phrase and
recipient validation, catalog assembly, and the witness and
binding checks around confirmation with `recover`. They adopt the image only
inside scratch, then open it as an immutable private catalog. They never
enter recovery's configuration locks, installation, or key-cache path. A
restore keeps the store from the final binding check as its single pack
source and uses the confirmed catalog for the whole command.

## Keys and Recipients

The backup's X25519 keypair, naming key and catalog key are derived from its
mnemonic with HKDF-SHA256 over the BIP-39 seed. The labels stay fixed. Random
pack keys are wrapped to every recipient being added or active and stored as
wraps in the catalog.
The catalog holds each recipient's public key. `{name}.wkey` (`src/engine/wkey.rs`) caches
the naming key and the catalog key, bound to the founding public key, written to a new
file and renamed under the lock; only a missing cache is a miss, and a run never
scans a `.wkey` of the configuration directory. Catalog tags (`utils::tag`) are
keyed BLAKE3 over length-prefixed fields and are compared only through their
own `verify`.

A backup has at most 16 recipients (`MAX_RECIPIENTS`), each with a phrase of
its own; every recipient is a co-owner, never a reader. The strings are in
`utils::recipient` (the recipient string `backup-recipient-`, a public key and
a 4-byte check; the backup reference `backup-ref-`, the founding public key, a
16-byte commitment to the naming and catalog keys, and a check; neither is
secret, neither is taken for the other, and a refusal never quotes what was
given), the slot in `catalog_pages::slot` (186 bytes: the naming key and the
catalog key wrapped to the recipient, bound to the namespace; it names no
recipient), the rows in `db::sqlite::recipients` (`Recipients.state` and
`slot`) and the commands in `engine::recipients` (`add`,
`remove`, `unlock`, `listing`, `reference`) and `backup recipient`
(`src/cli/actions/recipient.rs`). The founding recipient is the row without a
slot: it is `Config.public_key`, always `active`, and cannot be removed.
Both edits require the canonical key bytes printed by `backup recipient`:
wraps are bound to those bytes, not to an equivalent spelling of the key.
Another row is `adding` (its slot made, its wraps being written; new pack keys
are wrapped to it, heads carry no slot for it), `active` (owed a wrap of every
live key, `check` refuses a catalog where one lacks it; every publication is
sealed to it and carries its slot), or `removing` (given nothing new, its
wraps being deleted). A new pack key is wrapped to every `adding` or `active`
recipient (`WRAP_RECIPIENTS`); a publication is sealed to the `active` ones,
the founding one first, with the slots of the others in `recipient_id` order
(`publication_recipients`, read once when the attempt is made). An add asks
for the phrase of an active recipient (never the new one's), makes the row,
rewraps a `PAGE` (1,024) of live keys per transaction, and activates once no
live key lacks a wrap (`FIRST_UNWRAPPED`); activation owes every enrolled,
attached destination a fresh publication and cancels every pending attempt.
A removal asks for no phrase, sets `removing` (cancelling pending attempts
when the row was active), deletes the wraps a page of keys at a time, then the
row. Each step is one transaction; the same command resumes a stopped one, and
a removal of an `adding` row abandons the add. Removing is not revocation
(`NOT_REVOCATION`): never word it as more. A publication's head is made once
with the slots of its attempt and kept as made; resume sends the kept bytes
only (a head made again from the catalog could carry other slots), so a change
of recipients gives up pending attempts rather than resending them. The phrases
accepted: `recipients::unlock` (key cache, `run`, `verify --repair`, `prune`,
`edit`, `restore`) takes the founding phrase (its public key compared byte for
byte with `Config.public_key`) or the phrase of an `active` recipient, whose
slot gives the keys; `adding` and `removing` are refused by name. `edit
--add-recipient` takes an active recipient's phrase and checks it against the
key cache when there is one. `recover` takes the founding phrase without
`--reference`; with it, the founding phrase (checked against the reference)
or a recipient's, whose slot in the head (`unauthenticated_slots`, before the
tag) must open and give the keys the reference commits to, and whose row in
the recovered catalog must be active with a slot that gives the same keys.
