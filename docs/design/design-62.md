# Recovery drill on a clean machine (#62)

## Decision

A scripted drill, `scripts/drill-recovery.sh`, run by hand (never by
`just test`), that plays a user who lost the backup host: a fresh container
holds nothing but the binary, the phrase, the backup reference and the
destination's address, and recovers, verifies, restores and runs again. The
README gets a procedure, "Recovering on a new machine", whose commands the
drill extracts and runs as written, so the documentation cannot drift from
what was tested.

Owner decision (2026-12-22): local first. The drill is built and passed
against a disk and RustFS; AWS S3 (versioned, Object Lock on) and Cloudflare
R2 come only after the owner approves the exact plan and sizes. The script
takes the destination as a parameter from the start, so the later runs need
no new code.

## What exists

- `scripts/test-s3-e2e.sh`: recover from a bucket alone, restore, run,
  recover with `--at-least`; small data; the phrase typed through `script`.
- `docs/drills/recovery-drill-0.5.0.md`: a manual drill of 0.5.0 on disks
  and RustFS with an independent manifest; not scripted, not repeatable,
  no added recipient, no first run after recovery from a clean machine.
- Checkout tests recover the 0.5.1 bundle by both phrases (step D of #60);
  small data, loopback S3, the same process as the test.

Missing for #62: a clean machine, a few GiB with several versions, an
added recipient end to end through the binary, recovery after a prune at
that destination, a scripted comparison of everything a restore gives back,
times, and a README procedure that was run as written.

## Shape

Three parties, kept apart:

1. **The old host** (on the host machine, its own `HOME`, `-c` directory and
   empty environment but for `HOME`, `S3M_HOME`, `TMPDIR`, `PATH`; no
   `AWS_*`): `backup new` with the destination under test, an added
   recipient (`backup recipient --new` on the recipient's side, then
   `backup edit NAME --add-recipient`), several runs with churn, `verify`,
   then later a prune. It records the backup reference, the generation each
   run printed, and an independent manifest of the source after each run.
   It then stops existing: its configuration directory is moved out of
   reach before each recovery.
2. **The new machine**: a fresh `podman run --rm` container from a minimal
   image with the same libc as the binary (the static musl release build
   when it is used; otherwise `debian:trixie-slim` for a host-built glibc
   binary), started as root, with no home directory content, no s3m
   configuration, no Rust toolchain and no bind mount of the old host's
   files. What it receives: the binary (copied in, read-only), the phrase
   and reference (on the terminal), and the address (a disk directory bind
   mounted where "the disk is mounted now", or an S3 target whose s3m host
   entry the procedure tells the user to write). Network: host loopback for
   RustFS only.
3. **The checker** (on the host): compares each restored tree, bind mounted
   out of the container, with the manifest the old host recorded for that
   version. It never calls `backup`.

## Data

A generated tree, seeded and reproducible, of a configurable size (default
about 3 GiB; `DRILL_SIZE_GIB`), with every kind of entry the backup keeps:
large random files, a compressible file, a sparse file, identical files,
thousands of small files, empty files and directories, deep paths, names
with non-UTF-8 bytes, newlines and leading dashes, symlinks (relative,
absolute, dangling), hard-link sets (including one spanning directories),
a FIFO, modes with set-id and sticky bits, owners other than root, and
mtimes with nanoseconds. Five versions with churn: edits in place,
appended logs, deletions, renames, a reverted file, a new hard link, a
removed link of a set, a changed symlink target, mode and owner changes.

The old host runs as root inside a container of its own for the owner
cases (the source has several owners), with the same isolation rules; it
keeps no state outside its own directories.

## The manifest and the comparison

`scripts/drill-manifest.py` (Python 3, standard library only, paths as
bytes, `os.lstat`, never following links) writes one line per entry: the
escaped relative path, type, permission bits, uid and gid, mtime in
nanoseconds, size, SHA-256 of a regular file, link target bytes, and a
hard-link group id assigned from (device, inode) within that tree. The
comparison of two manifests ignores what a restore does not keep by
design, each exception named in the script with the README sentence it
rests on (sockets and devices are left out; access times; the change
time; a directory's size; device and inode numbers, while link groups are
compared as sets of names). It prints every difference and exits 1 on
any. A self-test compares a tree with a copy that differs in one field at
a time and must find each.

## The drill, per destination

For each destination kind (`disk`, `rustfs`; later `aws`, `r2`):

1. Old host: `new` with that destination, add the recipient, five runs
   with churn, manifest after each, `verify --deep`.
2. New machine A (founding phrase): the README procedure — install, s3m
   configuration (S3 only), `backup recover NAME --from ADDRESS` answering
   `yes` on the terminal after reading what is about to be trusted,
   `verify`, `verify --deep`, restore the latest version and the first
   version into empty directories; the checker compares both. Then the
   first `run` after recovery against a source at the recorded path (the
   restored latest tree put there), `verify`.
3. New machine B (added recipient): the same with the recipient's phrase
   and `--reference`, recovering the catalog published by step 2's run.
4. Old host's successor (machine B's state): `prune` with a rule that
   expires the first three versions, run to completion (old heads and
   catalog objects removed at the destination; the drill checks the
   destination listing shrank and the expired versions are refused).
5. New machines C and D: steps 2 and 3 again after the prune; the expired
   versions are refused by `restore`, a surviving old version and the
   latest are restored and compared.

Each step's wall time is recorded (recover, verify, verify --deep, each
restore, the first run), with the data size and the destination kind.

## Terminal

`recover` and `restore` read the phrase from `/dev/tty`, and `recover`
asks for `yes` there. The drill drives them with `script` (util-linux) in
the container, as `test-s3-e2e.sh` does, typing only after the prompt is
on the terminal. One case uses `--at-least` with the generation the old
host printed, as the README advises for an unattended recovery.

## README procedure

A new section under "Recovering a backup", "Recovering on a new machine":
what to have kept (phrase, reference for a recipient, destination address,
a generation printed while healthy), installing the binary (release
archive with its checksums, or `cargo install`), writing the s3m host
entry for an S3 destination, `backup recover`, stopping the old host's
schedule, `verify --deep`, `restore`, the first `run`, and where the
temporary files go. Its commands sit in fenced blocks marked so the drill
extracts them (`<!-- drill:recover -->` ... ) and runs them with the
drill's values substituted for the placeholders; a README change that
breaks the procedure breaks the drill.

## Output

`docs/drills/recovery-drill-<version>.md`: the machine, the binary and its
checksum, the data set, each step's result and time per destination kind,
every difference the checker found, and each problem filed as an issue.
Transcripts keep no phrase, key, secret or account id (the R2 account id
and request ids are redacted by the script before anything is written).

## Cleanup and cost

Everything the drill makes lives under one private directory and, at S3,
under a prefix `ci/<timestamp>-drill-<kind>/`; the drill removes both at
the end, and fails if anything is left. RustFS uses the gate's local
service. No real provider is touched until the owner approves.

## Plan (each a commit: build, mutation checks, review, full gate)

A. Manifest and comparison script with its self-test.
B. Data generator and the old-host phase (new, recipient, runs, manifests).
C. The clean container and the recovery phases for disk and RustFS, with
   the README procedure extracted and run; times; the drill report.
D. After the owner's approval: AWS and R2 runs and their report.

## Corrections after design review

These override the sections above where they disagree.

**Clean machine.** A container shares the host kernel: it demonstrates the
loss of all local backup state, not a fresh machine. The local drill uses
containers and says so; whether the release qualification needs a VM is the
owner's decision, asked with the AWS and R2 plan. Every role (creator,
recipient generator, machines A to D, checker, local S3 service) runs in a
container of its own from a pinned image, rootful inside a private user
namespace, with an empty home, its own `-c`, a fixed `PATH`, umask 077, an
explicit environment allowlist (no proxy, no `AWS_*`, no inherited gate
variables), no inherited descriptors, no secret mounts, no host namespaces,
and no view of the checkout, the host home, `~/.backup`, runtime sockets,
manifests or the work parent. Before recovery the drill checks inside the
guest: mounts, environment names, and the absence of a source, catalog, key
cache, publication directory and prior output. Each guest gets only what
its role needs: the install inputs, a fresh output directory per restore,
the disk (read-only until the write phase) or a private network with the
drill's own S3 service, and its own phrase (never the founder's in B or D;
no reference in A or C). One destination per backup. Each writer is stopped
and its container removed before the next writer starts; the original host
never writes again after the first handoff.

**Network.** Disk cases run with no network. Local S3 cases share one
private network with a dedicated RustFS container started for the drill
(not the gate's service), with no egress. A remote profile (AWS, R2) is a
separate, explicit gate that names the approved endpoint, bucket, prefix,
size, attempt count, retention and cost ceiling, and refuses anything else
before the first request; none exists until the owner approves it.

**Installation as written.** The guest starts without the binary. Its
inputs are a release-style archive and its `SHA256SUMS`, produced locally
exactly as the release workflow does (static musl build) and labelled a
rehearsal of the unreleased version; at release time the published archive
is used. The procedure's marked steps check the digest, extract, install,
then the drill checks the installed path, digest and `backup --version`.
The guest is preflighted for architecture, terminal support and archive
tools.

**The procedure, executed safely.** The README blocks are input to a small
parser, never to a shell: a fixed grammar of reviewed commands with typed,
quoted placeholders, parsed to argument vectors. It refuses unknown
commands, substitutions, redirections, missing, duplicate or reordered
blocks and unknown placeholders; configuration (the s3m host entry) is data
written with correct escaping, mode 0600. The drill executes exactly the
extracted arguments in the guest and keeps the README revision, the block
digests and a sanitized record of the expanded arguments. The procedure
covers: what to have kept, install, the s3m entry and the credentials it
needs (read and list for recovery, routine read/write for a run, and
deletion for prune; a separate prune key is optional where grants can be
scoped), stopping the old host's schedule before
any writer, `recover`, the expected `verify` result, `restore`, putting the
checked tree back at the source path inside the new machine (never over a
live source, an empty mount or the root), checking it, the first `run`, and
`verify`.

**Verify right after recovery.** Plain and deep `verify` exit 1 on a healthy
recovered backup until a run publishes there: the head is the recovered
generation "as on record", the packs are checked, and the only deficiency
is the missing publication credit. The drill requires exactly that (the
head line, the pack counts, and that one reason) and stops on any other
error, unknown output or success. The procedure says so in the README. A
separate checker test feeds output with credit missing plus damage and
requires refusal. After restore succeeds, the first run must ask for no
phrase, skip and tear nothing, seal a new version at this destination, and
`verify` must then pass, before any handoff or prune.

**Versions and references.** Version ids and generations are recorded
separately. The checker's expectations come from manifests taken by the
creator (v1 to v5) and, for each new machine, from a manifest of the tree
it put back plus one known change, taken by the checker outside the guest
before the run. Sequence: A recovers the creator's tip, restores v5 and
v1, puts v5 back, changes it, runs (v6). B (recipient) recovers v6's
publication, restores v6 and v1, puts v6 back, changes it, runs (v7), then
prunes with a rule that keeps v4 to v7. C recovers after the prune,
restores v4 and v7, runs (v8); D (recipient) recovers v8's publication and
restores v4 and v8. Each post-prune recovery requires `restore` of v1 to v3
to be refused as pruned, before a phrase or any output. Before C writes,
the recipient also recovers the post-prune tip in a throwaway guest
(nothing written, catalog discarded), and before A writes the recipient
recovers the creator's tip the same way, so both phrases opened the same
publications. All manifests are kept until the last comparison.

**Recipient.** Added after v1, so its wraps of existing keys are tested:
the head published before the add must refuse the recipient (no slot); v2
to v5 publish with its slot; B restores v1 as the recipient. The drill
asserts the recipient is active, that a publication succeeded after the
add, and the exact generation at each handoff. The founder also succeeds
with `--reference`; the drill uses only the recipient's phrase in B and D.

**Prune evidence.** Before and after, a complete scoped inventory of the
destination (all pages; at S3 also uploads, and versions and delete markers
where the store keeps them). Required: the intended version ids expired; a
positive count of old heads removed; the oldest once-readable generation
gone (a founder recovery of it in a throwaway guest fails with the missing
head reason); the retained heads present; a restore from the survivor.
Head removal and the catalog sweep are told apart: unpinned manifests and
pieces are swept only when older than `STAGING_IDLE` (24 hours), so the
drill is resumable, keeps B's private state and journal, and a second
prune at least 24 hours later (no further expiry) must report positive
sweep counts and the disappearance of identified obsolete objects; shared
pieces need not go. Deferred work, lock dates and waits are recorded with
a bounded retry policy; nothing is deleted by hand. C and D run only after
this evidence.

**Terminal.** A controlling pseudo-terminal owned by the drill (no outer
terminal, no recording file), echo off from the start, output parsed
incrementally in memory (split reads, prompts without a newline, CRLF),
each transition and the whole process bounded, the child reaped, failure on
an unexpected prompt, EOF or timeout. Exact prompts per role: the active
founder's phrase for `edit --add-recipient`, the recovery prompt, the
restore prompt, a prune prompt if asked. The reference is an option value.
Before typing `yes`, the drill checks the reported name, destination,
generation, latest version, completed count and other destinations against
its own record, then answers once after the installation question (typed
input is flushed right before it); a mismatch must make it answer no and
install nothing. `--at-least` is a separate case: a phrase but no question,
the reached generation installed; an unreachable floor installs nothing.

**Secrets and the transcript.** Both phrase generators print the words
twice (a grid included); their output goes to a private stream and is never
kept. No secret on a command line, in the environment, history or a
diagnostic. The transcript is built from an allowlist of events with
neutral labels (no public key strings, references, account-bearing
endpoints, bucket names, request ids or private paths), never by redacting
free text. A test runs the success and failure paths with distinctive dummy
secrets, split output and the grid, and searches every artifact for them.

**Ownership.** Creation, restore and comparison use the same user namespace
mapping; the checker runs in a container of that namespace, read-only.
Preflight checks the output volume keeps several owners, restricted files,
set-id and sticky bits, nanosecond times, byte names and hard links; storage
is private, noexec, nosuid, nodev. An ownership change that narrows a mode
or warns fails the qualification. Non-root restores are extra coverage only.

**Comparison contract.** Reversible encoding of paths and link targets,
byte order, unique keys, exact set equality; a quiescent tree, no traversal
through links, any traversal error fails. The source root (with its own
row) is compared with `OUT` plus its original absolute path; no unexpected
siblings or staging debris. Regular files: type, logical length, digest of
all bytes, uid/gid, mode bits 07777, mtime in nanoseconds; allocation and
holes are not compared. Hard links: partitions of file paths (splits and
merges both fail; a copy fallback fails the qualification, one link-capable
output volume). Directories: mode with special bits, owner and mtime after
children and staging cleanup; size ignored. Symlinks: raw bytes, own owner
and mtime; mode is observed, not compared. Pipes: type, owner, mode, mtime,
or absent with the macOS pipe omission reason on macOS. Sockets and devices:
absent at their paths, with the matching omission report (a harmless socket
and synthetic device rows only in the checker's own tests). `--omitted`
takes the full list of `Left out:` lines, not the whole transcript.
`problem_lines` in `src/cli/actions/restore.rs` limits those lines to
`FAILURES_SHOWN` (50); keep drill omissions below that limit or gather the
full list another way. Access and change
times, identities, ACLs and extended attributes are not compared. The
checker's tests cover a matching baseline, each mismatch, omissions, extra
entries, reordered enumeration, undecodable names and read failures.
The generator uses the intended byte-named entry itself as the probe in
the new tree (no temporary name); the tests probe their fixture volume.
They omit byte names only on `EILSEQ`. The byte `0xFF` in symlink targets
is not probed on macOS; one native test run is needed there. The checker
exits 1 for differences and 2 when it cannot run (including invalid input
and traversal errors). The
report gives unique regular data, logical and stored bytes, the seed and
counts per version.

**Cleanup.** Everything lives under a freshly created private parent and, at
S3, under one bucket and a prefix with an unpredictable per-run id, plus the
sibling `<prefix>.tmp/` at R2; ownership is recorded before the first write.
The drill refuses existing data, ambiguity, missing permissions or a changed
endpoint, bucket or owner. Teardown runs on failure and interruption too: it
inventories every page at each root (uploads, versions and markers where
supported), aborts owned uploads, removes only owned objects (by exact
version where versioned), lists again independently, stops and removes its
containers, network, volumes and service data, never follows a link, never
removes a supplied path, and keeps both the primary and the cleanup error.
Anything it could not remove is kept in a private pending-cleanup record and
reported; nothing bucket-wide, no lock bypass, no policy change. A remote
AWS profile requires versioning and Object Lock enabled with no default or
explicit retention and no holds unless agreed separately; R2 requires the
direct account endpoint and an unlocked test scope.

**Cost (for the later remote plan).** Four deep checks and eight full
restores read about twelve times the stored payload; the remote plan counts
reads, egress, requests, versions, retries and storage until cleanup is
verified, and checks local free space for the simultaneous trees.

**Times.** Monotonic seconds from launch to exit, prompts included, for each
recover and restore, excluding installation and comparison, labelled with
destination, role, before or after prune, version, generation, bytes,
retries and result. These are procedure times (a deep verify just before a
restore warms caches), not cold-read benchmarks.

**Release link.** Release notes come from commit subjects (RELEASING.md), so
the drill report alone is not "kept with the release notes": the release
that closes #62 links the report explicitly, and each problem found is its
own issue listed in the report.

**Plan, revised (each a commit with mutation checks, review and gate).**
1. Generator and the independent checker with its fixtures and tests.
2. Private runtime: role containers, local-only network, terminal driver,
   sanitized events, cleanup and failure handling, with their tests (no
   backup data yet).
3. Creator, recipient, the marked README procedure and its parser, and the
   complete disk handoffs (A to D) with the post-recovery verify contract.
4. The drill's own RustFS, the S3 handoffs, and the resumable prune proof
   (head removal now, sweep after 24 hours).
5. Remote profiles, budget and teardown, tested offline only.
6. After the owner's approval: AWS and R2 runs, the report, the release
   link. Mutation checks include a stale home, a wrong generation, a bad
   checksum, a missing block, an extra verify error, a deferred sweep, a
   leaked dummy secret and an incomplete cleanup.

## Second corrections (after the re-check)

**Clean machine, decided (owner, 2026-12-22).** Containers run the scripted
drill at every site. Before the release that closes #62, one final pass runs
on a fresh Debian VM on the owner's Proxmox host: the published release
installed as the README says, over a real network path. The owner creates
the VM and gives access, or runs the procedure there.

**Verify reason by publication history.** After adoption the expected single
reason depends on the image recovered: missing publication credit for A and
B; for C and D, whose images carry the prune's retention barrier
(`acked_gen` reset to 0 below `prune_barrier_gen`), "retention publication
is pending". The procedure and the checks pin the reason per guest, at both
depths, with the exact head, one site's pack counts and no other deficiency;
tests swap the reasons and add damage to each. The check after the first run
must pass before any handoff.

**Writers stop before cleanup is certified.** Teardown first fences new
work, stops and reaps every client that can write, keeps the local service
up, revalidates ownership, cleans only the recorded roots, verifies absence
independently, and only then removes the service and local resources. A
late completion or a failed final listing never yields a clean receipt. The
launcher itself runs unprivileged with a local runtime only and with service
variables (`BACKUP_TEST_S3_*`) unset, checked before any role starts; the
ordinary gate is never run from the drill.

**Planned pause.** The pause before the sweep pass is distinct from failure
teardown: it keeps B's private state and journal, the store, manifests,
expected ids and the ownership record; both phrases and the reference are
supplied again privately on resume (never from a transcript); the resume
rechecks the same store, tip and authorization and stops on any change. The
sweep pass is a no-rule prune once the unpinned objects are strictly older
than 24 hours by modification time; young unpinned witnesses are required
before the pause, and the counts and object differences are kept across
both passes. Only the checker receives the expected manifests, by a private
stream.

**Source placement.** Each new machine shows its configured directories
(`show`), mounts fresh private storage at the recorded mount point (not at
the source's parent unless that is the mount point), puts the restored tree
there, rechecks it against the previous manifest before the deliberate
change, then verifies that the run scanned files and skipped or tore none.

**Local S3.** The drill's RustFS shares a private network namespace with the
guest (literal loopback), never-versioned and lock-off as the README's local
profile says. Multipart list and abort and B's prune grants are spelled out.
A versioned remote profile requires MFA Delete absent or disabled.

**Trusted archive.** A checksum supplied with the archive proves nothing on
its own: the published asset is authenticated independently (as in
RELEASING.md) before the offline handoff, the extracted binary is compared
with the verified one, and a test substitutes a matching wrong pair.

**Plan order, corrected.** 3 includes the shared pause and resume and the
disk prune proof, so disk reaches D; 4 adds the drill's RustFS and repeats
the whole sequence there; 5 stays offline; 6 qualifies all four sites with
the identified published archive, the VM pass, and verifies the release
link and issue index after publication. Local rehearsals do not qualify a
release. Cost counts five deep checks and eight full restores (about 13
payload reads before other traffic), per phase, through the pause; local
runs check free space for the simultaneous trees, store and scratch.

Step 4 also requires store proof on explicit teardown: after stopping
writers, verify ownership, remove only the recorded store roots, and
independently prove absence before issuing a cleanup receipt or stopping
the service. A missing proof is not a clean teardown.

**Runtime-only check.** `python3 -EsB scripts/drill_runtime.py` checks the
fresh disk roles without a backup binary, source or destination. Run
`bash scripts/test-drill-runtime.sh` for the isolated loopback service stub
and container lifecycle fixtures. The container runtime is Linux only:
macOS and FreeBSD fail rather than skip. It requires local rootless Podman,
cgroup v2 delegation of `cpu`, `memory` and `pids`, at least 1,002
subordinate UIDs and GIDs, and host Python 3.11 or newer. Unset
`DOCKER_HOST`, `CONTAINER_*`, `PODMAN_*`, `AWS_*`, `BACKUP_TEST_S3_*`,
`PROXY` and `*_PROXY` (case-insensitive, even when empty). Provision the
pinned Rocky Linux 9 image in the local rootless store beforehand, for
example on a networked host with
`podman pull docker.io/library/rockylinux@sha256:03303863808e9cd79f0c58c833db3e5f9cde9f2abe16804a267b05dc54af86e4`.
The runtime never pulls or builds images and starts no real S3 service.
`bash scripts/test-drill-runtime-offline.sh` runs the local PTY, event
allowlist and workspace tests without Podman, in `just test` and the CI
test job.

**Runtime boundaries.** Each PTY turn declares its exact output before
the answer and its own deadline. The driver keeps reading after the last
answer, checks the declared final output, and reaps the child within the
exit and total deadlines. For example, the phrase entry supplies a newline
to the next turn and `recover` supplies a report after `yes`. Unexpected
prompts and other undeclared output fail; no screen bytes are logged.
Architecture and archive-tool checks land with the installation path in
commit 3.

The private run parent is
`${XDG_STATE_HOME:-$HOME/.local/state}/backup-drill/<run id>` (0700), not
under `~/.backup` or `/tmp`. Pause reaps the writer and attach clients,
leaves the owned service running, and survives a failure or signal after
it is recorded. `drill_runtime.py --resume RUN_ID` resumes the runtime
preflight; `--teardown RUN_ID` explicitly disposes of a paused runtime.
These entry points do not resume a backup or prune.

## Local rehearsal corrections after commit 4 review

- The standalone drill takes `--payload-mib` (1–2,048 MiB, default 1).
  The random payload and hashes stream; small-file count grows to 3,000.
  Use a 512 MiB fixed reserve plus 18 times the random payload before
  starting, and plus eight times before resuming, covering retained trees,
  C/D output, placement overlap, store and scratch. The size also sets
  file, guest/service memory, scratch and command limits. The run records
  and rechecks it, and pins the drill script and README digests.
- A local S3 service proved stopped or absent may be recreated over the
  same device and inode, with the same pinned image and keys re-entered
  privately. The output pipe includes both keys; the state keeps only a
  digest of the high-entropy credentials to reject a mix-up. The drill
  rechecks the local S3 profile and exact inventory, including the tip,
  before proceeding. An inconclusive runtime call does not certify death
  and does not fence an otherwise unchanged pause. Teardown with a live
  service still requires the independent store proof; with the service
  stopped or absent, it proves no run container is live and removes and
  proves absence of the bound data directory, without keys.
- The synced sweep evidence and resulting inventory form a restart point.
  C prepares and checks its source before fencing the first possible
  store write. C's verified publication and its inventory form the next
  restart point; D cannot write the store. If an operation might have
  changed the store without a proven checkpoint, only teardown remains.
- A successful `--resume RUN_ID --report FILE` writes a new synced,
  sanitized report outside the state before cleanup. It preserves
  command and timing evidence, inventories, sizes, tips and digests.
  Disk integration alone may backdate its own disposable store and pause
  stamps; it reports simulated ages and exercises the real sweep and C/D.
  S3 integration separately exercises retained-tip C/D and finish
  checks, without asserting an aged S3 sweep or natural passage of time.

## Remote drill correction (December 23, 2026)

Remote admission requires a private, singly linked, owner-only regular JSON
file outside the checkout. Keep it in a trusted private directory. The
synced attempt ledger in `~/.backup-drill-approvals` is keyed by approval
contents and survives either a new state base or a renamed profile. Use
the same trusted home for every attempt; do not remove the ledger. The exact
fields are `kind` (`aws` or `r2`), `endpoint`, `region`, `bucket`,
`prefix_base` (possibly empty), `payload_mib`, `attempts`, `retention`
(`none`), `current_object_expiry_days` (the owner's minimum whole days to
expiration of any current object in the scope, 3–36,500, or `none`),
`max_own_requests`, `max_guest_and_own_connections`, `max_upload_bytes`,
`max_download_bytes`, `max_stored_bytes` and `expires_at` (UTC
`YYYY-MM-DDTHH:MM:SSZ`). Use the
regional AWS S3 HTTPS origin or the direct R2 HTTPS account origin, with
`auto` for R2's region. Keep at least the overnight pause and working time
inside the expiry. An expired approval refuses resume without deleting
anything and can still be used for cleanup of its recorded run. A new
teardown approval may change only ceilings and expiry; it doesn't reset
the counters. The default is 1 MiB; the remote maximum is 16 MiB to
bound the first paid rehearsal, not to size a production backup.

The owner supplies a shared bucket and grants for only the approved scope.
The launcher creates no bucket and changes no provider settings. AWS
requires Enabled versioning, absent or disabled MFA Delete, and Object
Lock enabled with no default. Ordinary admission probe deletes by the
binary leave one marker over one version at each exact `.tmp/probe-` name;
the pause binds that history as well as current objects. Only loss of
entries at those exact pinned names is allowed on resume. Added or
changed entries and any lost backup data refuse. The scoped grants
cannot verify lifecycle settings. The owner supplies that limit, printed
in the plan, and a conservative cutoff measured from before the first
write is printed at pause and resume. After it, only teardown is available.
R2 uses the
binary's checked capability denials, the owner's unlocked-scope
attestation and a disposable create/delete probe under each owned root.
The R2 sibling is the run prefix with `.tmp/` appended in place of its
final slash. R2 lists an open upload under another ID than its creation returned;
the interrupted upload is recognized by its new key alone.
For both providers, other users must leave the owned roots
and bucket settings alone through independently verified cleanup.

Guests keep `--network=none`. The approved hostname resolves to guest
loopback through a private temporary hosts file, not a container argument;
a listener forwards TCP through a private mounted Unix socket.
The launcher connects only to the approved host on port 443, with no
proxy or alternate origin, and TLS still terminates at the provider.
The launcher rejects `SSL_CERT_FILE` and `SSL_CERT_DIR`, checks its trust
store and builds a certificate- and name-verifying context before
charging an attempt. At 1 MiB, plan for
about 2,500 total HTTP requests at AWS and 1,300 at R2, above the offline
measurements (about 1,805 and 862). The encrypted relay cannot count or
enforce guest HTTP requests. It counts guest and own connection attempts
and admitted TLS bytes in each direction, and the independent store client counts each of
its requests. Bytes are reserved and synced before forwarding, so the
counters can include a failed send; they aren't the provider's bill or
TCP retransmit counts. The cumulative upload allowance also bounds new
stored bytes conservatively, including versions and parts. A separate
reserve is withheld from work for cleanup; if a provider refusal, excess
work, or exhausted reserve prevents proof, the state stays pending.
Teardown continues after a provider refusal and reports the count, but
stops on an incomplete request, exhausted allowance, or an interrupt that
arrives during teardown. The interrupt that ended the work does not stop it.
For exhausted allowance, retry with `--teardown RUN_ID --remote-profile FILE`.
A counter write or sync failure stops remote traffic without counting as
a ceiling hit. A failed read-only resume stops guests, closes the relay
and keeps the pause and accumulated counters; objects still cost storage.
If a full disk prevents rewriting the pause, the durable checkpoint
still permits the same resume once space is available.
Automatic teardown is for failures before a durable pause, work ceiling
hits, failures with the resume write fence set, and successful completion.
Remote guest commands have a bounded longer deadline based on the request
estimate, without changing local limits.

Private input is the terminal or an inherited pipe. The resume pipe holds
the founder phrase, recipient phrase, reference, access key and secret key,
one per line. Start and teardown take just the two key lines. The remote
start output pipe gives the two new phrases, reference and recipient string,
not the supplied keys. The application catalog inside the private guest
state holds its configured target, as on a real backup. Evidence uses
neutral labels, relative object names and digests instead of approval and
credential values; the report's counters are before teardown, which
prints the final counters when proved.

The opt-in AWS-shaped RustFS test is versioned with **Object Lock off**.
The pinned service with Object Lock on returned an empty `Retention`
element with HTTP 200 for no retention; the unchanged binary refuses that
answer. Only the private local test uses the lock-off exception. The real
AWS gate still requires lock on with no default, checked offline by the
fake wire. R2 capability answers are likewise tested with a stub, not a
real account.
