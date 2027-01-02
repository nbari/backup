# Development

How to build, test and release the project.
See the [overview](../README.md) and the [command reference](commands.md).

## Design direction

The goal is to support:

- encryption with a key of its own for each pack
- content-addressable encrypted packs
- deduplication by keyed chunk identifier
- version history with configurable retention
- deleted-file tracking
- point-in-time restore
- storage backends: local filesystems and S3-compatible services today

SQLite is currently the authoritative metadata store. Storage backends should be
object repositories only; metadata should remain the source of truth.

## Platform support

`backup` targets **unix only — Linux, macOS, and FreeBSD**. It uses owner-only
permissions for the writer file and local publication directory, and unix file
and directory handling at the destinations and in a restore. Windows users
can run it under WSL.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features
cargo test
```

The project uses Rust 2024 and strict lint settings. Warnings, `unwrap()`,
`expect()`, panics, unchecked indexing, and large stack arrays are denied.

The format 1 credential, object and image codec module is in `src/format1`. Its tests run
with the library tests and use the [format 1 vectors](../tests/fixtures/format1/README.md)
included in the crate archive. The [standalone fuzz crate](../fuzz/README.md)
holds the parser targets and seeds and runs separately.

On Linux with Python 3.11 or newer, `scripts/measure-scale.py run` measures a
release binary on seeded trees, files and histories. Pass `--binary`, a new
private `--work` path on local disk, and a new `--results` path outside it.
Start with `--smoke --destinations disk`; add `s3` for a private rootless
RustFS using the pinned image already installed locally. The default free
space reserve is 60 GiB. `scripts/measure-scale.py table RESULTS...` renders
the JSON lines as Markdown. The measurements are opt-in; only the short
offline checks run in `just test`. See [scale measurements](design/design-64.md)
for the inputs and what the numbers mean.
The results of 0.6.0 are in
[docs/measurements/scale-0.6.0.md](measurements/scale-0.6.0.md), those of 0.5.5 in
[docs/measurements/scale-0.5.5.md](measurements/scale-0.5.5.md), those of 0.5.2,
and of 0.5.4 for a file of 50 GiB, in
[docs/measurements/scale-2026-12.md](measurements/scale-2026-12.md).

`just test` also runs the end-to-end scripts against an S3 service when
their variables are set: `scripts/test-s3-e2e.sh` (`BACKUP_TEST_S3_*`, a
never-versioned bucket of its own without Object Lock and a key with
[prune access](pruning.md#deletion-access)) and `scripts/test-s3-protected.sh`
(`BACKUP_TEST_S3_ENDPOINT`, `BACKUP_TEST_S3_ADMIN_KEY`,
`BACKUP_TEST_S3_ADMIN_SECRET`, `BACKUP_TEST_S3_PROTECTED_BUCKET`). The
second one needs a disposable RustFS service. It makes separate Object
Lock buckets for versioned prune and the incident drill. It removes the
test users and policies. The incident bucket keeps its locked versions;
in the prune bucket only new catalog publications still locked by the
one-day default may remain, with a lifecycle rule for that test bucket
alone. CI runs both scripts against RustFS. Both scripts require a
loopback endpoint (`127.0.0.1`, `localhost` or `[::1]`) unless you set
`BACKUP_TEST_S3_DISPOSABLE=1` for a disposable service.

### AWS S3 release checklist

Some things about a protected bucket cannot be checked against RustFS.
Check them by hand at AWS S3 for each release that changes the S3 code and
as part of releasing the next catalog format.

1. Make a bucket with Object Lock, a COMPLIANCE default retention of one
   day, and the routine policy of [A protected S3 bucket](protected-bucket.md).
2. With the default-only key, exercise enrollment, run, repair, protection
   probes, recovery and restore. Check single and multipart SHA-256 requests
   and that wrong checksums are refused. Read back the checksum, mode and
   date by version ID using a separate authorized reader.
3. Add the create-only bucket policy, run again, and check that
   `verify --protection` says `a PUT without the create-only condition at
   one new name under .tmp/ was refused`.
4. An unconditional `aws s3api put-object` with the routine key is refused
   (403).
5. Watch the lifecycle rules over several days and confirm that they expire
   the probes, noncurrent versions and expired delete markers.
6. The policy's `BUCKET/PREFIX/*` scoping holds: the routine key is
   refused outside its prefix.
7. Qualify the explicit policy separately: exercise COMPLIANCE and a
   separately scoped GOVERNANCE policy, no default and the same-mode
   default at equality and above it. Check every archival family and that
   `.tmp/` inherits only. Check that a missing permission, disallowed mode,
   hold or out-of-range date is refused on each applicable route (PUT,
   multipart initiation and direct retention update), and that routine
   version delete and bypass are refused. Check unconditional multipart
   completion against the create-only policy, and check that a
   never-versioned bucket still accepts ordinary writes.
8. In a disposable versioned AWS bucket, repeat
   [versioned prune](pruning.md#pruning-a-versioned-s3-bucket) under the actual IAM
   policies, first with one authorized key, then with a separate prune
   key. Read back retention by version ID for objects with
   `--s3-retention` and for objects that inherit the bucket default.
   With a default, test the 60-second canary exception on PUT and
   multipart initiation, including its scoped IAM grants, and verify
   that it cannot weaken archive locks.
   Without a default, record the exact status and error body for an unset
   retention and an unset legal hold by version ID. Check that MFA Delete
   enabled refuses prune before a canary or catalog change.
9. On disposable versions, check that a version-qualified delete under
   retention is refused without bypass and that a key-only delete leaves
   a marker, not reclaimed bytes. Keep that history separate. Check the
   administrator limits of COMPLIANCE independently. For the expiry
   drill, set a short **GOVERNANCE** date on one retiring version and a
   legal hold on another. Repeat `--keep-last 1` every time. Check the
   named hold and exit 1. Release it before expiry and check the dated
   wait and retry time. After expiry the settling pass must apply the
   policy and exit 0 without `Retention pending`. Repeat with a hold that
   outlasts its date and check the settling pass after release. Compare all
   version IDs and delete markers before and after the scheduled runs,
   verify deeply, then recover and restore from S3 alone.

### Diagnostics

Debug builds compile the dependencies with optimization (`[profile.dev.package."*"]`
in `Cargo.toml`): the signatures and keys are many times slower without it.

Diagnostic tracing is disabled by default. Use `RUST_LOG`, for example
`RUST_LOG=backup=debug cargo run -- run mybackup`, when debugging internals.

`backup --version` prints the version with the commit it was built from, for
example `backup 0.1.1 (8ba707eac 2026-11-28)`; `backup -V` prints the version
alone.

The report of the recovery drill of release 0.5.0, with what became of each
of its findings, is in
[docs/drills/recovery-drill-0.5.0.md](drills/recovery-drill-0.5.0.md).

## Releasing

A release publishes the exact commit that **Test & Build** passed on `develop`:

```bash
just bump        # on a clean sandbox: test, bump the version, update Cargo.lock, test, signed commit
just release     # after CI OK on develop: build, verify and publish, then fast-forward main
```

Use `just bump-minor` or `just bump-major` for a minor or major version. The
release notes are the commit subjects since the previous version; once the
project keeps a `CHANGELOG.md`, the bump dates its `## Unreleased` section and
the release uses that instead.

The Release workflow builds static Linux binaries (x86_64, aarch64), macOS
binaries (x86_64, aarch64), `.deb` and `.rpm` packages and the crate, writes
`SHA256SUMS`, attests the files, publishes the GitHub release and the crate on
crates.io. Package metadata for `.deb` and `.rpm` output is defined in
`Cargo.toml`. See [RELEASING.md](../RELEASING.md) for the full procedure, recovery
steps and the repository settings it needs.
