# Scale measurements (#64)

A script that measures time, memory, temporary disk use and catalog size on
large trees, large files and long histories, on a disk and at an S3 service.
Measurements are opt-in; only offline checks run in `just test`. The S3
destination is a local RustFS that the script starts and removes itself.

## Data sets

Each axis has at least three sizes, because one size says nothing about
growth. Content comes from a fixed seed, so a run can be repeated.

| Set | Sizes | Shape |
| --- | --- | --- |
| `small` | 10,000, 100,000 and 1,000,000 files | 0 to 8 KiB, 1,000 per directory, distinct content |
| `large` | 3 files of 1, 2 and 4 GiB each; 50 GiB on request | incompressible, written once |
| `deep` | 10, 100 and 400 levels | names up to 255 bytes, some not UTF-8, total path beyond 4,096 bytes at the last |
| `history` | 50, 150 and 500 versions of 10,000 files | 1 % changed, 0.1 % added and 0.1 % deleted before each run |

The default `large` sizes stop at 4 GiB. To measure 50 GiB per file, request
`--sets large --sizes large=50`. Three such files need about 450 GiB above the
reserve; `--large-files 1` measures one file per set and needs about 150 GiB.

`history` is one backup measured when it reaches each number of versions. The
number is that of the completed versions on record, whatever made them. A run
with no change makes a version too, so the last two versions before a
checkpoint are made by the measured runs: the one with no change, then the
one with changes. All other runs follow a change as in the table. Each row
gives the number of versions when its command started.

There is one `first` row for each destination's history (size 1), not a
restart at each checkpoint. Successful buildup runs have `fill` rows in
the raw results but are omitted from the table. A measured checkpoint's
`unchanged` and `changed` rows use the checkpoint size for growth and
separately record the true starting version count. The latest run time
includes the command itself when it is a run.

Prune would end the history, so at each checkpoint it is measured on a copy.
With no command running and the service stopped, the state (configuration
directory, disk destination, data of the service) is renamed aside and a copy
(`cp --reflink=auto`) takes its place at the same paths; the service starts
again on the same port, prune runs, the service stops, the copy is removed
and the state is renamed back. An interrupted swap is only cleaned up, never
measured from.

## Operations

For each set, size and destination, in this order:

1. first run;
2. run with no change;
3. run with 1 % changed (`large`: a changed range of 1 % of each file);
4. `verify`, then `verify --deep`;
5. full restore, compared with the source;
6. restore of a single file, compared;
7. `recover` into a new configuration directory, then a plain check that the
   recovered catalog lists the same latest version;
8. `prune --keep-last 1`.

Prune leaves catalog objects younger than 24 hours for a later prune, so
the row does not include that part of the sweep or its reclaimed space.

A command that fails, or a restore that differs, stops the measurement of
that set at that destination and is reported as a failure, never as a time.
The two destinations are independent backups. Enrollment, fixture work,
inventory, restore comparisons and copying state for prune are not timed.
Each `run`, including the first and any history buildup, starts more than
three seconds after the last fixture write. A nonzero `StatCache.racy` for
any file fails the set. Before every timed command the script calls
`os.sync()` outside the measured interval. Completed commands report set,
size, destination, operation and elapsed seconds on stderr.
The deep tree has one regular file at its deepest level; the change rewrites
that file. In a tiny fixture, a nonzero percentage rounds down to at least
one file. History replaces the deleted names with new ones, keeping the
file count steady.

## What is measured

- **Wall time**, from a monotonic clock around the process.
- **Peak resident memory** of the `backup` process itself, from `VmHWM` in
  `/proc/PID/status`, sampled until it exits. `ru_maxrss` is not used alone:
  on Linux it can carry over the size of the process that started the
  command. A fresh, small launcher execs a payload well above its own size;
  the self-check requires the two measurements to agree within 4 MiB. The
  raw `wait4_rss_bytes` value is also available as a cross-check.
- **Temporary disk use.** Spools and the scan database are unlinked while
  open, so `du` shows nothing. The sampler adds up `st_blocks` of the files
  open in `/proc/PID/fd` that have no name left and are on the filesystem of
  the temporary directory, each device and inode once, plus the named files
  in it, and keeps the highest sum. It is a sampled value and can miss a
  short peak; the nominal interval is 5 ms and is recorded. Named private
  scratch used by commands without `--temp-dir` is included. Files staged
  under `--into` count as restore output in progress and are excluded.
- **Configuration space** (`peak_state_bytes`, `state_bytes`): the sampled
  maximum allocated bytes of the configuration directory excluding scratch,
  and the directory's allocated bytes after the command. This includes the
  catalog, its `-wal` and `-shm` files and all of `.NAME.publish`. The
  staged recovery image in `.new-*` belongs to configuration space, not
  temporary space. The sampled columns do not count an inode in both.
- **Catalog and store size.** `catalog_bytes` is the logical size of
  `NAME.db` alone after the command. Store bytes and object count are also
  recorded. A command that exits before a memory or space sample has no
  value for that peak, not a measured zero.

The phrase goes to `restore` and `recover` through a terminal that the script
makes. Each prompt has up to an hour, within `--command-timeout` (seconds,
default six hours per command). The process measured is `backup`, not a
wrapper around it.

Results are JSON lines, one per command, after a header with the version and
SHA-256 of the binary, the machine (CPU, cores, memory, kernel, filesystem),
the script's settings and the seed. A second command renders the table for
`docs/`. For each operation it gives the growth between neighbouring sizes as
the exponent `log(t2/t1) / log(n2/n1)`, only where both times are above one
second, and marks those above 1.2 for a closer look. A fixed cost hides
growth from the exponent, so from the third size on it also gives the time to
expect had each item gone on costing what it did between the two sizes before,
and marks a step of more than 1.5 times that one and over 0.5 s beyond it. It
marks `memory grows` when the largest size takes more than 1.5 times the
smallest size's peak RSS. Failures break a series. A mark is a reason to
repeat, not a verdict; no mark is not evidence of flat or linear growth.
Tables calculate growth separately per input file.

Caches are not dropped, and the S3 service shares the machine and the disk.
The numbers say how the tool grows, not how fast a network or a cold disk is.
Space is counted in allocated blocks. XFS allocates ahead of a growing file,
so a peak can be above the bytes written.

## Limits and safety

- The binary is an argument, a release build or a published one. Nothing in it
  proves how it was built. The release profile strips it and the debug one
  does not, so an ELF file with a `.debug_info` section is refused; for
  anything else the version and SHA-256 in the results say what was measured.
- Everything is under one new directory, mode 0700, given by the caller on a
  disk filesystem. The script makes its own configuration directory, its own
  `S3M_HOME` and `--temp-dir`; it never reads `~/.backup` or `~/.config/s3m`.
- RustFS is started from the pinned image already on the machine
  (`--pull=never`), with a name of its own, random credentials, a memory
  limit (`--service-memory`, GiB, default 2), a loopback port and its data
  below the working directory. Object inventory permits 60 seconds per
  request. Only the container checked by its label and ID is stopped and
  removed.
- A rootless container ends with the user's last session unless lingering is
  on, also under `nohup`. The script warns of it; keep a session open.
- `--keep-free` (60 GiB by default) is checked before each step against what
  the step can need, and watched while it runs. Below it the command is
  stopped and the set reported as not measured. A
  reserve shortfall before initial admission refuses the entire invocation
  without creating either path. Space estimates are conservative checks,
  not reservations against other users of the filesystem.
- One command runs at a time. Everything is removed at the end and on a
  handled signal, except the results. An inherited ignored SIGHUP stays
  ignored. `--keep` retains successful and failed fixture work on ordinary
  exit (including a failed history-prune copy under `*.failed-prune`), but
  not containers or the S3 credential files. Removal of a container is tried
  again for some minutes. If it still cannot be proved, that set's
  directory stays, the other sets go on, and the end names both.
- Two failures have rows of their own, beside the one for each command:
  `put_back`, when putting the state back or starting the service again fails
  or is interrupted after a prune that went well, and `cleanup`, when a
  container or the S3 credential files stay.
- A failed row includes the last 4 KiB of command stderr, redacting the
  phrase and both S3 credentials, and reports whether the S3 service was
  running or was OOM-killed when that can be proved.

After an unhandled kill, first confirm the measurement and its child
processes are no longer running. In the same rootless local runtime with
`DOCKER_HOST` unset, list candidates with
`podman --remote=false ps -a --filter label=io.backup.measure.run`.
Inspect each candidate by full ID. Verify that its
`io.backup.measure.run` label equals its `backup-scale-*` name and that
its `/data` and `/run/scale` bind sources are the exact `s3-data` and
`credentials` directories of a set below your original `--work` path.
Remove only such verified containers by full ID with
`podman --remote=false rm --force ID`, and verify each ID is absent.
Then remove the exact private directory originally given to `--work`,
including any `.original` swap directories and credential files, only if
it is still the directory you created. Leave the separate results file.
Do nothing to an ambiguous container or directory.

`--sets` takes a comma-separated subset of `small,large,deep,history`.
`--sizes 'small=10000,100000;large=50'` overrides the listed sets' sizes
(GiB per file for `large`; 50 needs about 150 GiB above the
reserve for each of the `--large-files`). History
checkpoints must be at least 3 and at least two versions apart.
`--destinations` takes `disk`, `s3`, or both.

`--smoke` uses fixed sizes instead: 100 small files, 1 MiB files (three, or as
many as `--large-files` says),
20 levels, and checkpoints at versions 3 and 6 with 100 files. This
exercises the full-path limit and history continuation after a prune.
The offline checks cover growth, sampling, safety refusals, failure handling,
and cleanup. If there is no writable, trusted directory on a supported disk
filesystem they report a skip. They try the repository's `target` filesystem
first (the repository filesystem if `target` does not exist), then
`BACKUP_SCALE_TEST_TMPDIR`, `TMPDIR`, `/tmp` and `/var/tmp`.
