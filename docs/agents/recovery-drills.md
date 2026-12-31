# Recovery Drills

- `bash scripts/test-drill-runtime.sh`: Linux only (macOS and FreeBSD fail,
  not skip), with local rootless Podman, cgroup v2 delegation of `cpu`,
  `memory` and `pids`, at least 1,002 subordinate UIDs and GIDs, and Python
  3.11 or newer. Unset `DOCKER_HOST`, `CONTAINER_*`, `PODMAN_*`, `AWS_*`,
  `BACKUP_TEST_S3_*`, `PROXY` and `*_PROXY` (case-insensitive, even when
  empty). Provision the pinned Rocky Linux 9 image in the local rootless
  store beforehand, for example on a networked host with
  `podman pull docker.io/library/rockylinux@sha256:03303863808e9cd79f0c58c833db3e5f9cde9f2abe16804a267b05dc54af86e4`.
  The test never pulls or builds an image or runs `backup`. The container
  integration tests stay outside `just test` and CI.
- `bash scripts/test-drill-disk.sh`: portable offline disk procedure and
  proof tests. For an opt-in minimum-data rehearsal on Linux, build the archive with
  `bash scripts/build-drill-archive.sh /new/private/output`, then pass
  `--integration ARCHIVE SHA256SUMS TRUSTED_DIGEST` to the test. Use the
  runtime prerequisites above and a private state directory whose ancestors
  are not group- or world-writable. The test reaches the age pause, checks
  that an early resume refuses, then uses simulated ages only on its own
  disposable store to exercise the sweep, C, D and cleanup. This does not
  qualify the natural 24-hour wait. To keep a standalone
  run for the natural-age pass, start `scripts/drill-recovery.sh` with
  `--archive`, `--checksums`, `--trusted-digest`, and an output pipe supplied
  as `--credentials-out-fd FD` to retain the two generated 24-word phrases,
  reference and recipient string separately. Founder handoffs need only the
  founder's words and destination; added co-owner handoffs also use the
  reference. Neither carries over a catalog or writer file from the old
  machine. Never pass words as arguments or save them in the report.
  `--payload-mib` sets the
  random payload (1 MiB by default, at most 2,048 MiB); the size sets
  guest limits and requires 512 MiB plus 18 times the payload in free space
  at start, or plus eight times at resume. Resume with `--resume RUN_ID
  --report /private/new-report.json` after the recorded witnesses are
  older than 24 hours, using the same state base, unchanged drill scripts
  and `docs/recovery.md`, and the phrases and reference from the private channel.
  An explicitly repeated payload must match. The report is synced before
  teardown and must be outside the drill state. `--teardown RUN_ID` disposes
  of the run without resuming.
- `bash scripts/test-drill-s3.sh --integration ARCHIVE SHA256SUMS TRUSTED_DIGEST`:
  the same rehearsal at an isolated service, with the same runtime requirements
  and the RustFS image
  `ghcr.io/rustfs/rustfs:1.0.0@sha256:8cc9801755448b71a786705ce76692c77e14936cccd87cf2fc31842e58f4d1ff`
  already in the local rootless image store. It never pulls an image or uses
  the gate service. Start a standalone pause with `--destination s3` and the
  same archive and private credential pipe options as on disk. The S3
  access and secret keys follow the other four lines on that pipe; retain
  them privately. Logging out of the last session can stop rootless
  containers when lingering is disabled, and reboot or memory pressure
  can also stop the service. The drill does not change lingering. If the
  service is proved stopped or gone, resume asks for those keys without
  echo, recreates the same pinned service over the same recorded data
  directory, and rechecks profile and inventory before continuing.
  Teardown stops writers first. With a live service it deletes only the
  owned prefix and bucket and independently proves absence. Without the
  service it needs no keys: it proves no labelled service or client is
  live and proves removal of the identity-checked local data directory.
  A failed proof leaves pending cleanup. On either destination, a proven
  sweep or completed C publication is a restart point. After a kill or
  shutdown, a clear write fence and a durable pause record allow resume:
  the launcher must take the exclusive kernel lock and prove the recorded
  guests stopped or gone before opening another one. Retry after an
  inconclusive runtime answer; the pause and unconfirmed guest names are
  kept. A still-running launcher or its local create, remove, or mapped
  cleanup can keep the lock busy. No recorded pause, or a kill from the
  synced write fence before the sweep or C's `run` until that fence is
  durably cleared, requires explicit teardown. Do not infer success from
  an apparently unchanged inventory or an evidence file beside a set
  fence. A zero sweep with unchanged inventory can still re-pause.
  `--report` must name a new file in an existing writable directory
  outside the state; choose another name if a previous attempt created
  one. The report records the 24-hour age limit, wall-clock wait since
  pause and youngest witness age at the sweep. The disk test explicitly
  records simulated ages; the S3 integration checks C/D from the real
  retained tip separately, not an aged S3 sweep.
  A device number can change across reboot. Do not edit the recorded
  device or inode to force reuse. A changed run directory reports
  `local ownership or absence not verified`; a changed S3 data directory
  can report `S3 data binding changed` on resume or `store absence not
  verified` on teardown. Keep the record. On the original mount, retry
  teardown if the device and inode once again match. Otherwise verify the
  correct filesystem and the identity and ownership of the run and data
  directories independently. With no launcher active, inspect rootless
  containers by the exact `io.backup.drill.run=RUN_ID` label and recorded
  names and service ID. Stop and remove only those verified clients and
  that service, then remove only the independently verified private run
  tree (using the same rootless user mapping for subordinate-owned files).
  If anything is ambiguous, leave it in place; do not follow a substituted
  link or remove a different directory, container, or volume.
- `bash scripts/test-drill-s3.sh --versioned-integration ARCHIVE SHA256SUMS TRUSTED_DIGEST`:
  the opt-in AWS-shaped handoffs, early-resume refusal and version-qualified
  cleanup at the drill's private pinned RustFS. It enables bucket versioning
  with Object Lock off. This exception is test-only; the AWS approval still
  requires Object Lock enabled with no default. The offline runtime suite
  exercises both remote profiles with a fake wire and no containers,
  including resume retry, interrupted deletion, independent absence proof,
  metering, closed output and TLS settings. Remote profiles state the
  minimum current-object lifecycle expiry and separate the enforced own
  request, guest-and-own connection and byte ceilings from unenforced
  guest HTTP request estimates. The Linux runtime suite also exercises
  the private relay over a local listener from a `--network=none` guest.
  None contacts a remote provider.
