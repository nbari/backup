# Recovery drill: backup 0.5.0

A disaster-recovery drill of release 0.5.0, run on 2026-12-18 against the
published static Linux binary, a local RustFS 1.0.0 service and directories
standing in for external disks. It exercised backup, interrupted work,
repair, the total loss of a host, recovery from each destination alone,
prune, recovery after prune, and a set of break-it probes. Each finding ends
with a note on what happened to it since.

Paths below are neutral ones: `/srv/drill/src` is the source, `/srv/drill/host-a`
(`-b`, `-c`, ...) the home of each stand-in host, with its configuration
directory in `.backup`, and `/srv/drill/disks/disk-a` the stand-in disk. The
S3 destination is `s3://drill/drill/machine-a`, where `drill` is the host of
s3m's configuration that leads to the RustFS service.

## Summary

| Phase | Result | One line |
|---|---|---|
| Setup | PASS | Release tarball checksum OK; `backup 0.5.0 (4b654ba29 2026-12-18)`; each command run with its own home and no AWS variables |
| 1 Data | PASS | 3302 entries, 316 MB, all special cases; an independent manifest checks itself clean |
| 2 Host A | PASS | `new` and 4 versions to S3 and disk; 345 MB source, 119 MB per destination; verify, show, view, prune --dry-run OK; `view` does not list entries other than files |
| 3 Interrupted work | PASS | A killed run resumes and reuses its pack; a flipped byte found by `--deep` and repaired; a killed repair resumes; a deleted S3 pack restored from disk under new names; leftovers stay |
| 4 Total loss | PASS | Recovery from S3 alone and from the disk alone; versions 6, 3 and 1 bit-exact but for the documented socket; the stale catalog of host A refused, destinations untouched |
| 5 Prune | PASS | S3 prune with a second key; stale prune refused; 173 MB reclaimed per destination; recovery after prune bit-exact; expired versions refused; damaged and partial files stay at the disk |
| 6 Fixture | PASS | 4 runs and a prune on two disks; a single-file catalog (format 45) with listings, phrase, destinations and manifests, checked by recovery and restore |
| 7 Break-it | PASS (1 failure found) | Full disk, S3 outage in run and restore, wrong phrase, missing or swapped disk, concurrency all safe; a restore rerun left wrong directory metadata while saying "in place" |

## Setup

- The binary came from the release's assets with its `SHA256SUMS`:
  `sha256sum --ignore-missing -c SHA256SUMS` gave
  `backup-0.5.0-x86_64-unknown-linux-musl.tar.gz: OK` (tarball sha256
  `0c87ac4a050661ffb42435186939c18fff16f0ecea81d7bb6a5f1370195ad3ff`). The
  installed binary is a static-pie musl build, sha256
  `f64de8672678a2cdefa3d39209771b8fee3a7041c5a3bfc781d86090e898f72f`;
  `backup --version` printed `backup 0.5.0 (4b654ba29 2026-12-18)`.
- Each command ran with an empty environment but for `HOME` (the stand-in
  host), `S3M_HOME` (in that home) and `TMPDIR`, with no `AWS_*` variable, and
  with `-c <home>/.backup` given explicitly. `backup --help` showed the
  default configuration directory inside the stand-in home.
- RustFS ran in a container of its own, published on a loopback port, with
  made-up credentials kept in a private file and a bucket `drill`. It was
  removed with its volume at the end.

## Phase 1: data

A generated tree (random bytes and seeded text only), with an independent
manifest of every entry: type, permission and set-id bits, owner, mtime in
nanoseconds, the SHA-256 of each regular file, link bytes and hard-link sets.
The manifest never calls `backup`.

- 3302 entries (212 directories, 3082 regular files, 6 symlinks, 1 FIFO, 1
  socket), 330,311,239 bytes in files, 316 MB apparent and 223 MB allocated.
- Big files: a 120 MB compressible log, a 60 MB random file, a 100 MiB sparse
  file with three 4 KiB data blocks, a copy of the first 20 MiB of the random
  file, and 40 identical files.
- 3000 small files, 10 empty files, empty directories, a 40-level path, names
  with spaces, NFC and NFD Unicode, a leading dash, `--looks-like-an-option`,
  a newline, a tab, a backslash, a literal `\xE9`, and bytes that are not
  UTF-8.
- Symlinks relative, to a directory, dangling, absolute inside the tree and
  absolute outside it; a hard-link set of three names; a FIFO; a socket.
- Modes 0400, 0600, 0640, 0755, directories 0700 and 0555, setgid 2775,
  sticky 1777; mtimes in 1970, 1980 and 2040 with nanoseconds, and a symlink
  with an mtime of its own.

**Phase 1: PASS.**

## Phase 2: host A, backup, versions, verify, show, view, prune --dry-run

Host A has its configuration in `/srv/drill/host-a/.backup` and the s3m host
`drill` in its `config.yml` (mode 0600). Destinations:
`s3://drill/drill/machine-a` and `/srv/drill/disks/disk-a`.

- `backup new drill -d /srv/drill/src -t s3://drill/drill/machine-a -t /srv/drill/disks/disk-a`:
  exit 0. The phrase is shown twice on standard output, as `[ w1 ... w12 ]`
  and as a numbered grid. (A first attempt was discarded and every trace of
  it removed, after a redaction of the bracketed line alone let the grid
  through; the backup below has a new phrase.)
- Runs, each exit 0:

| version | change | scan | packs stored | S3 and disk total |
|---|---|---|---|---|
| 1 | initial tree, 330,311,239 file bytes | 3082 files, 3082 read | 4 | 102,177,944 B |
| 2 | 10 modified, 30 deleted, 50 added, 14 KB rewritten inside the log, a chmod | 3114 files, 3112 read | 1 | 102,754,805 B |
| 3 | a directory renamed, one deleted, 15 MiB added, a file changed, a symlink retargeted | 3019 files, 165 read | 1 | 118,809,552 B |
| 4 | that file reverted to its first content, 1 deleted, 1 added, an empty directory filled | 3020 files, 67 read | 1 | 119,132,255 B |

  The source at version 4 holds 345.6 MB in files; each destination 119.1 MB
  (deduplication and zstd). Run 2 read 3112 of 3114 files: the tree was
  written seconds before run 1, and a file seen less than three seconds after
  it changed is read again by the next run (documented).
- `verify drill` and `verify drill --deep`: "Checked 14 recorded pack
  copy(ies) across 2 destination(s)", exit 0.
- `show`: the source and both destinations, exit 0.
- `view drill` and `view drill --version N -d 0` for N = 1 to 4: each
  destination restorable "from there alone"; names that are not UTF-8 and
  control characters escaped as documented. The tree lists only regular files
  and the directories that hold them: symlinks, the FIFO, the socket and empty
  directories do not appear at any depth, while the README said `view` prints
  "the actual captured file tree".
- `prune drill --keep-last 2 --dry-run`: would remove versions 2 and 1, lists
  pinned catalog closures and 3 packs "pinned by the repack limits"; exit 0,
  nothing changed.

**Phase 2: PASS** (the `view` omission is a usability finding).

## Phase 3: interrupted work and repair

### 3a. A run killed during its upload

- A 150 MiB random file was added and `run` was killed (SIGKILL) as soon as a
  new pack appeared at the disk: exit 137. The bucket and the disk held one
  more pack; no upload in parts was left open. `view` still showed version 4.
- The next run: "Stored 4 pack(s) ... version 5 can be recovered from here
  alone", exit 0. The file needed 5 packs: the one the killed run had written
  was taken up, not written again.
- `verify --deep`: 24 copies (12 at each destination), exit 0. **PASS.**

### 3b. One flipped byte in a disk pack

- One bit flipped in the largest pack at the disk, its size unchanged.
- `verify`: exit 0, 24 copies; the size check does not see it (documented).
- `verify --deep`: exit 1, "Gone or damaged pack copies: 1. 1 of them are in
  place and damaged ... Run `backup verify drill --repair --deep` to repair
  the destination(s)."
- `verify --repair --deep` killed after 0.25 s, before any write: exit 137;
  `verify --deep` still reported the damaged copy.
- `verify --repair --deep` again: "Counted 2 pack copy(ies) from existing
  packs", exit 0. Two new packs under fresh names and a new catalog
  publication; the damaged object stays at the disk, off record.
- A second damaged pack: plain `verify --repair` (no `--deep`) exits 0 and
  does not notice it; `verify --repair --deep` repairs it. As documented, but
  a scheduled `verify --repair` exits 0 with a damaged pack in place.
  **PASS (as documented).**

### 3c. A repair killed in the middle of its write

- A third pack damaged; `verify --repair --deep` killed the moment a new file
  appeared at the disk: exit 137. Left behind: an 8,388,608-byte partial file
  in the backup's `.tmp` directory at the disk, and a scratch directory
  `.backup-scratch-*` in the configuration directory.
- `verify --deep`: still one damaged copy (nothing half recorded).
- `verify --repair --deep` again: "Warning: Existing scratch left in place:
  ...", repaired, exit 0; `verify --deep` 27 copies, exit 0. **PASS.**
- Both leftovers were still there after two later repairs and a run, and
  every run and repair repeated the warning, without saying what to do.

### 3d. One pack deleted from the bucket

- The S3 copy of the pack damaged at the disk in 3b was deleted, so the only
  intact copies of its chunks were the disk's replacement packs.
- `verify`: exit 1, "Gone or damaged pack copies: 1 ...".
- `verify --repair`: "Counted 2 pack copy(ies) from existing packs", exit 0;
  the chunks came back from the disk under new object names.
- `verify --deep`: 28 copies, exit 0; the next run (version 6) stored 0
  packs. **PASS.**

**Phase 3: PASS** (resume, detection and repair worked; the leftovers are
usability findings).

## Phase 4: total loss of host A

Host A's home and the source were moved out of reach. Version 6 has the
content of version 5.

### 4a. Host B from S3 alone

- Host B starts with its s3m `config.yml` (the host `drill`), the binary and
  the phrase. `show`: "No Backup files found."
- `recover drill --from s3://drill/drill/machine-a`, the phrase typed at a
  terminal: exit 0, "Recovered "drill" from s3://drill/drill/machine-a:
  version 6 is its latest, as published there (generation 10). ... holds all
  chunks of version 6. ... Then run `backup verify drill` (with --deep to read
  all chunks) before relying on the other destinations."
- That `verify drill` exits 1 at once: "What was backed up last cannot be
  recovered from 2 destination(s) alone: the catalog published there is gone,
  damaged or older. Run `backup verify drill --repair` to publish it: ... no
  catalog published there has the latest version, with the keys as they are
  now". The catalog had just been read intact from there.
- Restores, each exit 0, compared with the manifests:

| restore | result | manifest check |
|---|---|---|
| latest (6) | 3021 of 3021 files, 503,020,788 bytes; 2 other names of a file; 216 of 217 other entries in place; 1 socket left out | 1 difference: the socket |
| `--version 3` | 3019 of 3019 files | 1 difference: the socket |
| `--version 1` | 3082 of 3082 files | 1 difference: the socket |

  Everything else matched exactly: every file's hash, modes including 0400,
  0555, setgid and sticky, owners, mtimes to the nanosecond, link bytes, the
  FIFO, empty directories, the hard-link set and every odd name. Sockets are
  left out of a restore, as documented and as the restore says. The sparse
  file came back with 12 MiB allocated instead of 12 KiB; its content is the
  same.

### 4b. Host C from the disk alone

- Host C has no s3m configuration. `recover drill --from /srv/drill/disks/disk-a`:
  exit 0, version 6, generation 10, all chunks there.
- `restore`: exit 0; "Not read from: s3://drill/drill/machine-a: cannot read
  s3m's config ..."; every chunk came from the disk; one difference, the
  socket.
- `verify`: exit 1 (S3 could not be checked; the disk "not yet recoverable
  alone" as in 4a).

### 4c. Host B goes on; host A's stale catalog comes back

- Host B's source is the restore of version 6 with changes; `run` gives
  version 7 at both destinations; `verify --deep` 30 copies, exit 0.
- A copy of host A's configuration directory (catalog at version 6,
  generation 10), with the same destinations and source path:
  - `view`: version 6, still "from there alone" at both (it looks at no
    destination).
  - `verify` (read-only): 28 copies, **exit 0**; it did not notice that
    another catalog had published generation 11.
  - `run`: recorded a local version 7 in the stale catalog, then refused both
    destinations, exit 1: "... holds generation 11 of the catalog, newer than
    this catalog knows of ... Recover the backup from it (`backup recover`),
    or remove the destination (`backup edit --rm-to`) and add it again".
    0 packs stored.
  - `verify --repair`: refused both, exit 1.
  - `prune --keep-last 1 --dry-run`: lists versions 1 to 6 (read-only, exit
    0); a live prune stopped at "S3 prune requires --s3-admin-config FILE".
  - Nothing at the disk changed during these commands, and the bucket kept
    its 48 objects and 11 heads.
- Host B afterwards: `verify --deep` 30 copies; `run` gives version 8; its
  restore matches the manifest with 0 differences.
- The destinations were safe. Two risks remained: the stale catalog had
  diverged (its own version 7), and the advice to remove the destination and
  add it again would, followed on the stale host, make it a second writer.

**Phase 4: PASS.**

## Phase 5: prune, and recovery after prune

### What a live S3 prune needs

- `--s3-admin-config FILE`: a private s3m configuration with an entry for the
  same host and place under another access key ID, with deletes, version
  listing and the Object Lock check; both AWS override variables unset;
  Object Lock off or not configured; an unversioned bucket; a canary create,
  read and delete.
- RustFS 1.0.0: the bucket's versioning was never enabled, and its Object
  Lock is not configured. A second user with a read-write policy was made
  through RustFS's admin API (`add-user`, then `set-user-or-group-policy`),
  and its key went into a private admin file for host B. The routine key of
  the drill was RustFS's root key, which can delete too: the split of rights
  the README describes was not set up.
- Without the option: "S3 prune requires --s3-admin-config FILE", exit 1.
  With the routine file as the admin file: "the S3 admin access key ID must
  differ from the routine access key ID", exit 1.

### 5a. Prune on host B, `--keep-last 3` (versions 1 to 8, keeps 6, 7 and 8)

- Live: "Removed 5 version(s)"; S3 removed 0 packs and 12 heads, with 23
  young catalog objects deferred; the disk removed 1 pack (the copy damaged
  in phase 3) and 12 heads; exit 0. Mixed packs stayed under the default 50 %
  threshold.
- `verify --deep`: 30 copies, exit 0. `view --version 3`: "Error: Backup
  "drill" has no version 3.", exit 1.

### 5b. A stale prune, then a prune that frees space

- A copy of host B's configuration directory was kept; host B then deleted
  the two big random files and ran versions 9 and 10.
- The stale copy: `prune --keep-last 1 --s3-admin-config ...`: "Cannot admit
  s3://drill/drill/machine-a ... holds generation 16 of the catalog, newer
  than this catalog knows of ...", exit 1. The listings of the bucket and the
  disk before and after were identical: **the stale prune deleted nothing.**
- Host B, `prune --keep-last 2` (keeps 9 and 10):

| | before | after |
|---|---|---|
| bucket prefix | 52 objects, 280,603,176 B (15 packs) | 50 objects, 108,345,957 B (9 packs) |
| disk | 358,025,962 B (19 packs) | 185,768,711 B (11 packs) |

  "Removed 3 version(s)"; 7 packs (173,060,373 bytes) removed at S3, 9 at the
  disk; 33 young catalog objects deferred; exit 0. The 24-hour staging window
  could not be waited out (reclaiming catalog objects later was not tested).
- `verify --deep`: 18 copies, exit 0. A prune with no rule removed nothing
  more.
- The disk held 77 MB more than the bucket for the same kept data: the two
  packs damaged in phase 3 (about 69 MB, replaced by repair, no longer on
  record at the disk) and the 8 MiB partial file of the killed repair. Two
  prunes with a rule and one without did not remove them, while the same
  prune retired the intact S3 copies of those packs. No documented command
  removed them.

### 5c. Total loss again, recovery after prune

- `recover --generation 3`: "could not read head 3 ... there is no object at
  its name", exit 1 (prune removes older heads, as documented).
- Host D (the s3m host only) recovered from S3 and host E (nothing) from the
  disk: "version 10 is its latest, as published there (generation 19)", exit
  0 each.
- From each, restores of versions 10 and 9 matched their manifests with 0
  differences.
- `restore --version 6` (expired): "Error: Backup "drill" has no version 6.",
  exit 1, before the phrase is asked for and with nothing made in `--into`;
  `view --version 3` the same. Refused cleanly, but the message does not say
  that prune removed it.

**Phase 5: PASS** (the leftover damaged and partial files are a limitation).

## Phase 6: a fixture for migration tests

A small tree (11 files with a hard-link pair, a symlink, a Latin-1 name, an
empty file and an empty directory) backed up to two disks in 4 runs
(unchanged, modified, deleted, reverted), then `prune --keep-last 2` and
`verify --deep` (8 copies), all exit 0. Kept: the catalog as one file (format
45, integrity ok), the phrase, a tar of the destinations, manifests of the
four states, and listings (`view -d 0` of each version, `view`, `show`,
`edit`, `verify`, `prune --dry-run`). Checked: the catalog alone gives the
same listings, and a recovery from the untarred first disk with restores of
versions 4 and 3 matches the manifests with 0 differences.

**Phase 6: PASS.**

## Phase 7: break-it probes

Each probe used a backup of its own.

### 7a. A full disk destination: PASS

- A 60 MiB filesystem with 30 MiB taken, and a backup of a 50 MiB random file
  to it and to a second disk.
- `run`: "Version 1 was recorded, but 1 destination(s) could not be supplied:
  ... No space left on device (os error 28)"; the other disk got both packs;
  exit 1. No partial pack was left on the full disk; its catalog head was
  published although its packs were not.
- `verify`: "Missing chunk copies: 44", exit 1. With room made, `run` stored
  the 2 packs there; `verify --deep` 4 copies, exit 0.

### 7b. RustFS stopped during a run and during a restore: PASS (no hang)

- The service was stopped as soon as the first pack of a 200 MiB backup
  appeared: the run ended 4.8 s later, "FAILED after 2 pack(s) stored ...
  the connection failed before sending the request", exit 1. Started again,
  the next run stored the 5 missing packs; `verify --deep` 7 copies.
- Stopped during a restore after 67 files: the restore ended 3.2 s later,
  "Not restored: .../random-200M.bin: no destination gave chunk 29 ...
  Restored 200 of 201 file(s)", exit 1; no staging left.
- Run again into the same directory once the service was back: it fetched
  only the missing file, but reported 200 "exists and was left alone" lines,
  exited 1, and said "1 of 1 directories ... are in place" while the restored
  directory's mtime was wrong. `restore --overwrite` fetched everything again
  and matched. See failure 1.

### 7c. A wrong phrase: PASS (one misleading message)

- `restore` with the valid phrase of another backup: "Incorrect mnemonic: it
  is not the one of backup ..."; a bad checksum or garbage: "Invalid recovery
  mnemonic". Exit 1, `--into` not made.
- `run` with the key cache moved away and a wrong valid phrase: "Incorrect
  mnemonic: could not unlock backup", exit 1.
- `recover` in a new home with another backup's valid phrase:
  "s3://drill/drill/probe: the marker of the destination: the destination
  marker is not there", exit 1: misleading, as the marker is there and the
  phrase is the wrong one. Only a lock file was left in the new configuration
  directory.

### 7d. A destination path missing (an unmounted disk): PASS

- With the first disk moved away: "the destination ... is not there: is its
  disk mounted? ...", version recorded, the other disk supplied, exit 1.
- With an empty directory in its place: "... holds no directory of this
  backup (...): is its disk mounted? ... for a new disk, remove the
  destination (`backup edit --rm-to`) and add it again", exit 1, nothing
  written.
- With a copy of the other disk there: "... its marker is that of another
  destination of this backup (are two disks swapped?)", exit 1.
- Disk back: `run` stored what was missing; `verify --deep` 4 copies.

### 7e. Two commands at once: PASS

- While a run uploaded 150 MiB, a second `run` and a `verify --repair`:
  "Backup ... is in use by another backup command (process ...); nothing was
  changed", exit 75; `view` worked meanwhile; `run --wait` waited, then ran,
  exit 0.

### 7f. Smallest reproduction of failure 1 (disk only)

- A backup of `a.txt` and `sub/big.bin` (120 MiB), both directories dated
  2001-02-03. A full restore (exit 0, `sub` dated 2001-02-03); `big.bin`
  removed from the output; a second restore into it restored `big.bin`, said
  `a.txt` "exists and was left alone", exited 1, and said "2 of 2
  directories, links and other entries are in place" while `sub` had the
  time of the rerun.
- A restore killed half way left the directories it made at mode 0700 with
  the current mtime and a partial file in a staging directory (documented);
  the rerun reported both directories as "exists and was left alone" (exit
  1); only `--overwrite` gave the recorded modes and times.

**Phase 7: PASS** for every probe's safety property.

## Failures

1. **A restore completed by a rerun into the same directory left wrong
   directory metadata and called it "in place"**, and after a killed restore
   the directories stayed at mode 0700. File contents were always right.

   *Since:* commit 7f01f54 ("Finish a restore that was stopped when it is run
   again"): a rerun into the same directory finishes the restore; a later
   check saw it put back the missing file and give its directory the
   recorded time to the nanosecond.

No other failure was found. No data was lost or changed at a destination,
nothing crashed or hung, and every recovery used only what the README names:
the binary, the phrase, the destination and, for S3, the s3m host entry.

## Limitations

- Sockets and devices are recorded but not restored; the socket was the only
  difference in every restore of the original tree.
- `verify` and `verify --repair` without `--deep` compare sizes: a flipped
  byte passes both (3b).

  *Since:* the README recommends a schedule: `verify --repair` often, and
  `verify --deep` (or `--repair --deep`) at a longer interval, with what each
  costs.
- A repair never deletes: a damaged pack it replaced stays at the disk off
  record, and so does the partial temporary file of a killed repair (5b).

  *Since:* the README says which command removes each: the partial file goes
  at the admission of the next run or repair once it is a day old (the drill
  looked within minutes); the damaged pack goes in a prune with a retention
  rule only while the catalog keeps its map as an orphan, the prune's
  inventory lists it at the length on record and the prune's proof that the
  kept versions are covered without it holds; it stays until removed by hand
  once another copy of that pack was retired. At S3 a stopped upload is
  aborted by the admission of the next run or repair when its key may abort
  uploads, and is otherwise left to the bucket's lifecycle rule.
- After `recover`, the destination recovered from is not counted as
  recoverable alone until the next `run` or `verify --repair` publishes there,
  so the `verify` that `recover` asks for exits 1 (4a, 4b).

  *Since:* `verify` tells it under a first line of its own, as a local
  fact: this catalog was recovered and has no publication credit there yet,
  the newest head there is one this catalog knows, and the catalog that head
  names there was not checked (a check checks only a catalog it has credit
  for); `backup run` or `verify --repair` publishes this catalog there, and a
  check after that checks it. That line is used only where the newest head
  is one this catalog knows. A head rolled back, replaced, newer or not a
  head, a marker that is not the one on record, no head at all, and a head
  that could not be looked at or was not checked are each told as such
  first, before any advice to publish. It still exits 1 until that
  publication.
- A stale catalog was refused at every destination, but its `run` still
  recorded a local version and exited 1 (4c).

  *Since:* commit b75f088 ("Detect a destination that was rolled back or
  replaced, and ask before a recovery"): a run that can write at no
  destination, one at least for a newer catalog head, stops before its scan:
  no version is recorded and nothing is published.
- `prune` reclaims little until data is unique to expired versions, and
  catalog objects wait for a 24-hour staging window.
- `prune` removes old heads, so `recover --generation N` of a pruned head
  fails.
- A live S3 prune needs a second access key.

  *Since:* the README has a worked example of the admin file, the command
  line and where the key is kept.
- A killed repair or restore leaves a `.backup-scratch-*` directory, and every
  later command warned "Existing scratch left in place" without saying what
  to do.

  *Since:* a run, repair or restore says it once, naming each directory
  whose name has that prefix (a file or a link of such a name is not
  counted): temporary directories that look like those of a backup command,
  one of which may belong to a command still at work, to remove once no
  `backup` command is running; the command goes on without them. The README
  describes the scratch of run, repair, restore and prune.
- A restore could not be resumed to exit status 0 (see failure 1).
- A sparse file is restored with all its blocks written.

## Usability

- `new` shows the phrase twice, so a script that redacts the bracketed line
  still shows the grid.
- `view` lists only regular files and the directories that hold them.

  *Since:* the README says so, and that symlinks, pipes, sockets, devices and
  empty directories are recorded and restored (sockets and devices left out
  of a restore) but not listed. `view` is unchanged.
- After `recover`, `verify` said the catalog published there is "gone,
  damaged or older", the same words as for a disk that is simply not mounted.

  *Since:* see the limitations: each case has a first line of its own.
- `recover` with a valid but wrong phrase said "the destination marker is not
  there" (7c), and at a disk where the backup's directory is missing it added
  advice for an installed backup (`backup edit --rm-to`).

  *Since:* the first look of a recovery tells what it looked at, and
  nothing it did not: at a disk without the backup's directory, "No backup of
  this recovery phrase is at DEST: the phrase is a valid one, and it opens
  another backup or none here. Check the phrase and the destination."; at S3
  with neither a marker nor a head, that neither is there and that other
  objects were not looked for; with the backup's directory (or a head at S3)
  but no marker, that and the newest head found. These are told apart from a
  destination that is not there and from a marker that cannot be read; none
  mentions `backup edit`, and every one refuses the recovery.
- The scratch warning repeated on every run and repair without advice.

  *Since:* see the limitations.
- The stale-host message ended with "or remove the destination (`backup edit
  --rm-to`) and add it again", which on a host replaced by another makes a
  second writer.

  *Since:* every message for a newer catalog head (run, `verify --repair`,
  prune, `verify`) says that most likely another host writes the backup now
  and that two hosts must never run one backup. It advises recovering the
  newer catalog into an empty configuration directory, and stopping the
  other host, to go on from this one only when you know which host published
  it and that the host is yours and sound; otherwise not to recover it, as
  code on a compromised host publishes heads that authenticate too. The
  advice to remove and add a destination stays only for a disk known to be
  lost or replaced, after a rollback.
- An expired version was refused as "has no version N", with no hint of
  prune.

  *Since:* restore, view and export say "version N was removed by prune".
- The configuration directory and the catalog were made with the umask (0755
  and 0644 under 022), and the catalog holds every path in plain text.

  *Since:* a configuration directory the tool makes is 0700 and every file it
  makes in it 0600 (a umask can only take more away). Of the files already
  there, only the log of skipped files is tightened: each run opens it
  without following a link, refuses it unless it is a regular file of the
  user (or of the catalog's owner when root runs), and gives it 0600 before
  it writes a path into it. Everything else keeps its mode; the catalog is
  told, not changed: `new`, `run` and `recover` tell, once, a catalog that
  other users can read, with the `chmod` to run.
- The README gave no recipe for a second S3 key.

  *Since:* see the limitations.
