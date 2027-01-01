# Recovery drills, December 2026

The recovery procedure of the README (now in
[its own page](../recovery.md#recovering-on-a-new-machine)), run from each kind of destination between 2026-12-22 and 2026-12-26:
the development README, and for the published 0.5.2 the README of its tag. The
`show` step and the text on mounts have changed since. The marked commands of
the procedure are read out of the README and run with the placeholders
replaced; some cases add `--generation` or `--at-least`. Separate steps make
the test data and check the results.

Each recovery started without the old machine's local backup state. Keep your
phrase and destination address; an added recipient also needs the backup
reference. For S3, keep the host settings and access to credentials. If you
recorded a healthy generation, use `--at-least` to reject catalogs older than
that record. Keep the source paths and mount layout for the first run.

## Summary

| Destination | Clean machine | Random data | Binary | Result |
|---|---|---|---|---|
| Local disk | containers | 2 GiB | `sandbox` build | PASS |
| RustFS 1.0.0 | containers | 2 GiB | `sandbox` build | PASS |
| AWS S3, versioned, Object Lock on, no default retention | containers | 1 MiB | `sandbox` build | PASS |
| Cloudflare R2 | containers | 1 MiB | `sandbox` build | PASS |
| RustFS 1.0.0 over the network | fresh Debian 13 VM | 2 GiB | published 0.5.1 | PASS |
| Local disk | containers | 2 GiB | published 0.5.2 | PASS |
| RustFS 1.0.0 | containers | 2 GiB | published 0.5.2 | PASS |

- **`sandbox` build**: an archive built on 2026-12-22 from the development
  branch after 0.5.1 (sha256 `54a8dca5...3242722a`). It still names its version
  0.5.1. It is not the published file.
- **Published 0.5.1**: `backup-0.5.1-x86_64-unknown-linux-musl.tar.gz`
  (sha256 `45c23bf2...33bc57a0`). Its build attestation was verified on
  2026-12-25 before the file went to the VM, which checked it against that
  digest and `SHA256SUMS`.
- **Published 0.5.2**: `backup-0.5.2-x86_64-unknown-linux-musl.tar.gz`
  (sha256 `64593a78...b269658e`), with the drill scripts and the README of its
  tag. Its build attestation was verified on 2026-12-25. Both runs started
  that day and went on after a real wait of 26 hours, on 2026-12-26. The
  host was also busy with other work, so the times are not those of an idle
  machine.

Not covered:

- The published files ran against RustFS (0.5.1 and 0.5.2) and a local disk
  (0.5.2) only. AWS and R2 were drilled with the `sandbox` build.
- A large recovery from AWS or R2. The 1 MiB runs kept the cost down, so their
  times say nothing about how long a backup of some GiB takes from there.
- Sources on several volumes, or with other volumes mounted inside. The
  container drills have one source, in a directory below one mounted volume.

## What was checked

At every destination:

- Recovery with the founding phrase, and with an added recipient's phrase and
  `--reference`.
- Recovery after a prune removed old versions and old catalog heads.
- `verify` and `verify --deep` right after a recovery. Both exit 1 until the
  first publication. The container drills assert that the documented reason is
  the only one; the VM's transcript below shows only that one.
- Restores compared by an independent script that never calls `backup`: type,
  mode (not of symlinks), owner, mtime in nanoseconds, content, link targets
  and hard-link sets, as root on the VM and as the container's root elsewhere.
- The first run after recovery, then `verify` with exit 0. On the VM this was
  done after the recovery with the founding phrase only.

In the container drills also:

- `backup` refuses an added recipient at a catalog published before they were
  added, a `--at-least` above the newest generation, a generation whose head
  was pruned, and a restore of an expired version.
- In a separate case, the drill expected a different generation from the one
  displayed. It withheld `yes` and checked that no catalog was installed.
- An upload in parts that the drill left open is found and aborted (RustFS,
  AWS and R2).
- A later prune, after a real wait of more than 24 hours, sweeps the old
  catalog objects, and recovery still works after it.
- At the end, each drill verified that its backup objects and temporary run
  resources were gone. The separately kept reports, logs and credential handoff
  were outside that check.

## Times

Observed times of the successful commands, rounded. Recovery installs the
catalog; a restore reads the file contents. The independent comparison is not
included. The last column is the size of the restored files, not what was
transferred.

| Destination | Recover | Restore one version | Bytes in files |
|---|---|---|---|
| Local disk | under 0.1 s | 13 to 20 s | 2.4 GB |
| RustFS, same host | 0.04 to 0.12 s | 13 to 24 s | 2.4 GB |
| RustFS, Debian VM over the network | 0.3 to 0.4 s | 44 to 52 s | 2.4 GB |
| AWS S3 | 1.6 to 2.1 s | 0.5 s | 1.2 MB |
| Cloudflare R2 | 1.5 to 2.4 s | 0.3 to 0.5 s | 1.2 MB |

## Problems found

One in `backup`, [#75](https://github.com/backup-sh/backup/issues/75), present up
to 0.5.2 and fixed on the development branch after it: no read-only command
listed the mount points a backup recorded. If the new machine was laid out in
another way, the first run after a recovery could scan nothing, keep the old
entries and still exit 0. `show NAME` now lists them, and such a first run
refuses. Mount the volume, or use `--accept-unmounted PATH` when the old mount
is gone for good, or `--carry-unmounted` to keep the old entries on purpose.

Two in the drill's own scripts stopped the first attempts at the providers,
and both are fixed:

- R2 lists an open multipart upload under another ID than the one it gave when
  the upload was started.
- The drill refused an AWS secret key that contains a plus sign.

## The Debian VM

A virtual machine with a clean Debian 13 installation made the backup: 3,077
entries, five versions, a recipient added before version 3, then
`prune --keep-last 3`. It was then rolled back to the clean installation, which
stands for the loss of the machine, and the backup was recovered as the added
recipient. It was rolled back once more and recovered with the founding phrase.
The RustFS service ran on another host and was reached through an SSH tunnel,
since plain `http` is taken only for a loopback address. No separate volume was
set up for the source, so the README's steps for those were not exercised.

`<key>` and `<private>` stand for values left out. Phrases are not echoed.

### As the added recipient

```text
## README step: archive-digest
$ sha256sum -- "backup-0.5.1-x86_64-unknown-linux-musl.tar.gz"
45c23bf24e86e1d8a676628e1ded8eb5e3e2cb443fd0005de95318bc33bc57a0  backup-0.5.1-x86_64-unknown-linux-musl.tar.gz
[exit 0]

## README step: checksums
$ sha256sum --check --ignore-missing SHA256SUMS
backup-0.5.1-x86_64-unknown-linux-musl.tar.gz: OK
[exit 0]

## README step: extract
$ tar -xzf "backup-0.5.1-x86_64-unknown-linux-musl.tar.gz"

[exit 0]

## README step: install
$ install -m 0755 "backup-0.5.1-x86_64-unknown-linux-musl/backup" /usr/local/bin/backup

[exit 0]

## README step: version
$ /usr/local/bin/backup --version
backup 0.5.1 (dbecdd638 2026-12-21)
[exit 0]

## README step: s3-host
hosts:
  "nas":
    endpoint: "http://127.0.0.1:9000"
    region: "us-east-1"
    access_key: "<key>"
    secret_key: "<key>"

## README step: recover-recipient
$ /usr/local/bin/backup -c "/root/.backup" recover "rehearsal" --from "s3://nas/drill/machine" --reference "<private>"
Enter the recovery phrase of a recipient of "rehearsal":
About to install the catalog of "rehearsal" from s3://nas/drill/machine:
  catalog generation 7, latest version 5, completed 2026-12-25 09:24:57 UTC (by the backup host's clock)
  completed versions: 3
  other destinations on record: none
Nothing here proves this is the newest catalog: a destination can show an older one.
If you noted a generation while the backup was healthy, recover with --at-least GENERATION.
Install it? Type yes to continue: yes
Recovered "rehearsal" from s3://nas/drill/machine: version 5 is its latest, as published there (generation 7).
s3://nas/drill/machine holds all chunks of version 5.
Destinations on record:
  s3://nas/drill/machine
Stop the scheduled runs of the former host before this backup is run or repaired here: a backup has one writer. Then run `backup verify rehearsal` (with --deep to read all chunks) before relying on the other destinations.
[exit 0, 0.4 s]

## README step: verify
$ /usr/local/bin/backup -c "/root/.backup" verify "rehearsal"
Checked 66 recorded pack copy(ies) across 1 destination(s) for "rehearsal".
  s3://nas/drill/machine: retention publication is pending; recovering the latest version from there alone is not confirmed until it is published.
Catalog heads:
  s3://nas/drill/machine: generation 7 (version 5), as on record
Error: Retention publication is pending at 1 destination(s).
Run `backup verify rehearsal --repair` to repair the destination(s).
[exit 1, 0.1 s]

## README step: verify-deep
$ /usr/local/bin/backup -c "/root/.backup" verify "rehearsal" --deep
Checked 66 recorded pack copy(ies) across 1 destination(s) for "rehearsal".
  s3://nas/drill/machine: retention publication is pending; recovering the latest version from there alone is not confirmed until it is published.
Catalog heads:
  s3://nas/drill/machine: generation 7 (version 5), as on record
Error: Retention publication is pending at 1 destination(s).
Run `backup verify rehearsal --repair --deep` to repair the destination(s).
[exit 1, 18.4 s]

## README step: restore
$ /usr/local/bin/backup -c "/root/.backup" restore "rehearsal" --version "5" --into "/srv/restore/v5"
Restoring 3077 entries of version 5 of "rehearsal" into /srv/restore/v5.
Restorable from:
  s3://nas/drill/machine: yes (2026-12-25 09:24:57 UTC), with this catalog; not yet recoverable from there alone
Enter the 24 recovery words for "rehearsal" to restore:
Restored 3026 of 3026 file(s) of version 5 (2416111193 bytes).
3 of them are other names of a file restored (hard links).
51 of 51 directories, links and other entries are in place.
[exit 0, 51.8 s]
compare version 5 at /srv/restore/v5: exit 0

## README step: restore
$ /usr/local/bin/backup -c "/root/.backup" restore "rehearsal" --version "3" --into "/srv/restore/v3"
Restoring 3077 entries of version 3 of "rehearsal" into /srv/restore/v3.
Restorable from:
  s3://nas/drill/machine: yes (2026-12-25 09:24:47 UTC), with this catalog; not yet recoverable from there alone
Enter the 24 recovery words for "rehearsal" to restore:
Restored 3026 of 3026 file(s) of version 3 (2416111189 bytes).
3 of them are other names of a file restored (hard links).
51 of 51 directories, links and other entries are in place.
[exit 0, 43.8 s]
compare version 3 at /srv/restore/v3: exit 0
```

### With the founding phrase, to the restore of version 6

The installation steps were the same as above.

```text
## README step: recover
$ /usr/local/bin/backup -c "/root/.backup" recover "rehearsal" --from "s3://nas/drill/machine"
Enter the 24 recovery words for "rehearsal":
About to install the catalog of "rehearsal" from s3://nas/drill/machine:
  catalog generation 7, latest version 5, completed 2026-12-25 09:24:57 UTC (by the backup host's clock)
  completed versions: 3
  other destinations on record: none
Nothing here proves this is the newest catalog: a destination can show an older one.
If you noted a generation while the backup was healthy, recover with --at-least GENERATION.
Install it? Type yes to continue: yes
Recovered "rehearsal" from s3://nas/drill/machine: version 5 is its latest, as published there (generation 7).
s3://nas/drill/machine holds all chunks of version 5.
Destinations on record:
  s3://nas/drill/machine
Stop the scheduled runs of the former host before this backup is run or repaired here: a backup has one writer. Then run `backup verify rehearsal` (with --deep to read all chunks) before relying on the other destinations.
[exit 0, 0.3 s]

## README step: verify
$ /usr/local/bin/backup -c "/root/.backup" verify "rehearsal"
Checked 66 recorded pack copy(ies) across 1 destination(s) for "rehearsal".
  s3://nas/drill/machine: retention publication is pending; recovering the latest version from there alone is not confirmed until it is published.
Catalog heads:
  s3://nas/drill/machine: generation 7 (version 5), as on record
Error: Retention publication is pending at 1 destination(s).
Run `backup verify rehearsal --repair` to repair the destination(s).
[exit 1, 0.1 s]

## README step: verify-deep
$ /usr/local/bin/backup -c "/root/.backup" verify "rehearsal" --deep
Checked 66 recorded pack copy(ies) across 1 destination(s) for "rehearsal".
  s3://nas/drill/machine: retention publication is pending; recovering the latest version from there alone is not confirmed until it is published.
Catalog heads:
  s3://nas/drill/machine: generation 7 (version 5), as on record
Error: Retention publication is pending at 1 destination(s).
Run `backup verify rehearsal --repair --deep` to repair the destination(s).
[exit 1, 18.4 s]

## README step: restore
$ /usr/local/bin/backup -c "/root/.backup" restore "rehearsal" --version "5" --into "/srv/restore/v5"
Restoring 3077 entries of version 5 of "rehearsal" into /srv/restore/v5.
Restorable from:
  s3://nas/drill/machine: yes (2026-12-25 09:24:57 UTC), with this catalog; not yet recoverable from there alone
Enter the 24 recovery words for "rehearsal" to restore:
Restored 3026 of 3026 file(s) of version 5 (2416111193 bytes).
3 of them are other names of a file restored (hard links).
51 of 51 directories, links and other entries are in place.
[exit 0, 51.0 s]
compare version 5 at /srv/restore/v5: exit 0

## README step: restore
$ /usr/local/bin/backup -c "/root/.backup" restore "rehearsal" --version "3" --into "/srv/restore/v3"
Restoring 3077 entries of version 3 of "rehearsal" into /srv/restore/v3.
Restorable from:
  s3://nas/drill/machine: yes (2026-12-25 09:24:47 UTC), with this catalog; not yet recoverable from there alone
Enter the 24 recovery words for "rehearsal" to restore:
Restored 3026 of 3026 file(s) of version 3 (2416111189 bytes).
3 of them are other names of a file restored (hard links).
51 of 51 directories, links and other entries are in place.
[exit 0, 43.7 s]
compare version 3 at /srv/restore/v3: exit 0

## README step: show
$ /usr/local/bin/backup -c "/root/.backup" show
Backup: rehearsal
  Directories:
  └── /srv/data/source

  Destinations:
  └── s3://nas/drill/machine (retention: the bucket default)

  Recipients: 2
[exit 0, 0.0 s]

## README step: place
$ cp -aT -- "/srv/restore/v5/srv/data/source" "/srv/data/source"

[exit 0]
compare version 5 at /srv/data/source: exit 0

## README step: first-run
$ /usr/local/bin/backup -c "/root/.backup" run "rehearsal"
Scanned 3026 files (3023 read, the others unchanged).
Stored 0 pack(s).
  s3://nas/drill/machine: 0 pack(s) stored, version 6 can be recovered from here alone, catalog generation 8
Backup version: 6

Backup completed successfully in: 2s.
[exit 0, 2.7 s]

## README step: verify-published
$ /usr/local/bin/backup -c "/root/.backup" verify "rehearsal"
Checked 66 recorded pack copy(ies) across 1 destination(s) for "rehearsal".
Catalog heads:
  s3://nas/drill/machine: generation 8 (version 6), as on record
[exit 0, 0.1 s]

## README step: restore
$ /usr/local/bin/backup -c "/root/.backup" restore "rehearsal" --version "6" --into "/srv/restore/v6"
Restoring 3077 entries of version 6 of "rehearsal" into /srv/restore/v6.
Restorable from:
  s3://nas/drill/machine: yes (2026-12-25 09:30:18 UTC), also from there alone
Enter the 24 recovery words for "rehearsal" to restore:
Restored 3026 of 3026 file(s) of version 6 (2416111193 bytes).
3 of them are other names of a file restored (hard links).
51 of 51 directories, links and other entries are in place.
[exit 0, 43.7 s]
compare version 5 at /srv/restore/v6: exit 0
```
