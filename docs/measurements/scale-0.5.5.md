# Scale measurements of 0.5.5

Time, memory, temporary space and catalog size of the published 0.5.5, measured
on 2026-12-29 with [`scripts/measure-scale.py`](../../scripts/measure-scale.py).
Its [design](../design/design-64.md) describes the data and what each number
means. The [measurements of 0.5.2 and 0.5.4](scale-2026-12.md) also cover one
file of 50 GiB, which was not measured again.

## Summary

- One million small files took 13 minutes for the first run, 11 to 16 seconds
  for a run with nothing changed and 24 minutes for a full restore.
- **Restoring one file out of a million took less than 0.1 seconds** and
  17 MiB of memory. 0.5.2 needed 4 seconds and up to 313 MiB.
- A tree 400 directories deep was restored in 1.2 to 1.3 seconds. 0.5.2 needed 4
  to 5.
- Every command but `restore` stayed below 240 MiB of memory. A full restore of
  a million files used 428 MiB; it still needs memory for every file.
- The first run took about as long as with 0.5.2, in three runs of each on the
  same files.
- **Nothing here calls for a setting for parallel work.** Four processors gave
  about the same times as sixteen; see
  [below](#is-a-setting-for-parallel-work-needed).

## How it was measured

- **Binary**: `backup 0.5.5 (88e6b79f6 2026-12-28)`, the published static Linux
  build (sha256 `f0bd1280...7792b001`).
- **Script**: as of commit d0a16dd.
- **Machine**: AMD Ryzen 9 8945HX with 16 processors available, 23 to 31 GiB of
  memory, Linux 6.12, XFS on one disk. Source, destinations and temporary files
  share that disk.
- **S3**: RustFS 1.0.0 in a container on the same machine, limited to 2 GiB of
  memory, over HTTP on the loopback address. A remote provider is slower.
- Each time is one run on a machine that was not idle. Small differences
  between two times mean nothing. The sets of 10,000 and 100,000 files were
  measured twice: every time above one second was within 6 % of the other.
- The file caches were not dropped, so `verify --deep` on disk probably read
  mostly from memory.
- Memory is the peak resident memory of `backup` alone. Temporary space is
  sampled every 5 ms and can miss a short peak.
- Every restore in these tables was compared with the source, byte for byte.
- `prune` leaves catalog objects younger than 24 hours in place, so its rows do
  not include that part of the cleanup.

In the tables of times, each cell is the time, then the peak memory in MiB. In
the tables of space, each cell is the larger of the values on disk and at S3.
"Stored" and "Objects" are what the destination holds after the last run,
before the prune.

## Many small files

Files of 0 to 8 KiB, 1,000 per directory, all different.

On 2026-12-29 we timed a directory restore of 20,000 files of 2 KiB in 200
directories from one local destination on a 16-core Linux machine with XFS
on a virtual disk and other work running alongside it. From entering the
phrase to completion, three alternating runs per build took 23.34, 22.56
and 26.52 seconds before the durability changes and 24.81, 23.58 and 23.64
seconds with them.

| Operation | 10,000, disk | 10,000, S3 | 100,000, disk | 100,000, S3 | 1,000,000, disk | 1,000,000, S3 |
|---|---:|---:|---:|---:|---:|---:|
| first run | 8.14 s / 67 | 8.18 s / 73 | 79.3 s / 106 | 79.8 s / 100 | 802 s / 169 | 805 s / 135 |
| run, nothing changed | 0.23 s / 25 | 0.23 s / 31 | 1.19 s / 55 | 1.25 s / 58 | 16.4 s / 93 | 11.4 s / 96 |
| run, 1 % changed | 0.51 s / 31 | 0.56 s / 35 | 2.48 s / 66 | 2.56 s / 65 | 25.8 s / 135 | 25.1 s / 140 |
| `verify` | 0.06 s / 17 | 0.09 s / 20 | 0.20 s / 16 | 0.25 s / 21 | 1.81 s / 22 | 1.84 s / 24 |
| `verify --deep` | 0.07 s / 17 | 0.12 s / 24 | 0.23 s / 18 | 0.62 s / 35 | 2.51 s / 21 | 5.36 s / 44 |
| full restore | 13.5 s / 29 | 13.2 s / 37 | 141 s / 62 | 141 s / 68 | 1,433 s / 426 | 1,425 s / 428 |
| restore of one file | 0.04 s / 16 | 0.07 s / 19 | 0.05 s / 16 | 0.06 s / 19 | 0.05 s / 15 | 0.07 s / 17 |
| `recover` | 0.09 s / 20 | 0.14 s / 23 | 0.36 s / 21 | 0.44 s / 24 | 3.20 s / 23 | 4.14 s / 27 |
| `prune --keep-last 1` | 0.33 s / 32 | 0.88 s / 36 | 1.48 s / 36 | 1.77 s / 39 | 15.5 s / 36 | 21.0 s / 40 |

| Size | Catalog | Stored | Objects | Temporary, run | Temporary, full restore |
|---|---:|---:|---:|---:|---:|
| 10,000 | 5 MiB | 42 MiB | 14 | 34 MiB | 89 MiB |
| 100,000 | 52 MiB | 427 MiB | 40 | 128 MiB | 185 MiB |
| 1,000,000 | 525 MiB | 4,274 MiB | 312 | 1,032 MiB | 516 MiB |

A first run of 100,000 other files on the disk, three times with each release in
turn, took 76.4 to 77.6 seconds with 0.5.2 and 76.8 to 79.2 with 0.5.5.

## Larger files

Three files of random data, which does not compress.

| Operation | 3 × 1 GiB, disk | 3 × 1 GiB, S3 | 3 × 2 GiB, disk | 3 × 2 GiB, S3 |
|---|---:|---:|---:|---:|
| first run | 3.83 s / 155 | 11.0 s / 232 | 7.60 s / 172 | 21.9 s / 235 |
| run, nothing changed | 0.10 s / 22 | 0.15 s / 26 | 0.10 s / 22 | 0.13 s / 27 |
| run, 1 % changed | 1.45 s / 82 | 1.40 s / 88 | 2.24 s / 103 | 2.51 s / 104 |
| `verify` | 0.02 s / 14 | 0.07 s / 19 | 0.03 s / 14 | 0.08 s / 20 |
| `verify --deep` | 0.10 s / 17 | 2.28 s / 40 | 0.18 s / 15 | 4.70 s / 40 |
| full restore | 10.0 s / 25 | 10.1 s / 32 | 19.3 s / 25 | 20.1 s / 33 |
| restore of one file | 3.65 s / 24 | 3.51 s / 30 | 6.51 s / 25 | 6.84 s / 31 |
| `recover` | 0.06 s / 16 | 0.13 s / 20 | 0.06 s / 17 | 0.14 s / 21 |
| `prune --keep-last 1` | 0.24 s / 29 | 0.39 s / 30 | 0.45 s / 61 | 1.19 s / 62 |

| Size | Catalog | Stored | Objects | Temporary, run | Temporary, full restore |
|---|---:|---:|---:|---:|---:|
| 3 × 1 GiB | 1 MiB | 3,111 MiB | 107 | 2 MiB | 121 MiB |
| 3 × 2 GiB | 2 MiB | 6,217 MiB | 202 | 4 MiB | 122 MiB |

## Deep directories

One file at the bottom of a chain of directories with names of 255 bytes.

| Operation | 10 levels, disk | 10 levels, S3 | 100, disk | 100, S3 | 400, disk | 400, S3 |
|---|---:|---:|---:|---:|---:|---:|
| first run | 0.17 s / 22 | 0.24 s / 25 | 0.35 s / 27 | 0.38 s / 28 | 1.31 s / 69 | 1.73 s / 72 |
| run, nothing changed | 0.20 s / 21 | 0.22 s / 24 | 0.30 s / 25 | 0.31 s / 26 | 0.70 s / 69 | 0.69 s / 72 |
| run, the file changed | 0.15 s / 22 | 0.22 s / 23 | 0.28 s / 26 | 0.40 s / 28 | 0.94 s / 68 | 0.94 s / 72 |
| `verify` | 0.03 s / 15 | 0.06 s / 18 | 0.03 s / 15 | 0.08 s / 18 | 0.02 s / 15 | 0.05 s / 19 |
| `verify --deep` | 0.03 s / 15 | 0.06 s / 18 | 0.03 s / 15 | 0.08 s / 19 | 0.03 s / 15 | 0.87 s / 19 |
| full restore | 0.07 s / 16 | 0.10 s / 19 | 0.23 s / 21 | 0.22 s / 24 | 1.18 s / 83 | 1.26 s / 86 |
| restore of one file | 0.09 s / 16 | 0.11 s / 17 | 0.23 s / 23 | 0.19 s / 23 | 1.75 s / 102 | 1.69 s / 106 |
| `recover` | 0.11 s / 17 | 0.17 s / 20 | 0.09 s / 17 | 0.14 s / 21 | 0.12 s / 18 | 1.02 s / 22 |
| `prune --keep-last 1` | 0.41 s / 28 | 0.30 s / 31 | 0.28 s / 31 | 0.33 s / 36 | 0.44 s / 31 | 4.16 s / 34 |

At S3, `verify --deep`, `recover` and `prune` took 0.8 to 3.7 seconds longer
than on disk with 400 levels, as with 0.5.2. The cause is not known.

## Long histories

10,000 small files. Before each run with changes 1 % of them changed, 0.1 % were
added and 0.1 % deleted. The number is that of the versions on record after the
two runs measured at that size. The temporary space of a run is that of these
two; the runs between them used up to 48 MiB.

| Operation | 50 versions, disk | 50 versions, S3 | 150, disk | 150, S3 | 500, disk | 500, S3 |
|---|---:|---:|---:|---:|---:|---:|
| run, nothing changed | 0.26 s / 26 | 0.29 s / 30 | 0.26 s / 26 | 0.36 s / 29 | 0.40 s / 26 | 0.43 s / 28 |
| run, 1 % changed | 0.58 s / 33 | 0.64 s / 36 | 0.67 s / 37 | 0.79 s / 38 | 0.74 s / 34 | 0.84 s / 38 |
| `verify` | 0.09 s / 15 | 0.13 s / 21 | 0.06 s / 17 | 0.13 s / 21 | 0.13 s / 17 | 0.24 s / 21 |
| `verify --deep` | 0.06 s / 17 | 0.18 s / 27 | 0.08 s / 18 | 0.23 s / 28 | 0.19 s / 20 | 0.50 s / 30 |
| full restore | 13.0 s / 30 | 12.8 s / 38 | 12.0 s / 30 | 12.3 s / 38 | 12.5 s / 27 | 14.5 s / 31 |
| restore of one file | 0.05 s / 16 | 0.06 s / 19 | 0.05 s / 16 | 0.06 s / 19 | 0.05 s / 16 | 0.07 s / 19 |
| `recover` | 0.11 s / 20 | 0.18 s / 21 | 0.16 s / 20 | 0.22 s / 24 | 0.31 s / 20 | 0.50 s / 24 |
| `prune --keep-last 1` | 0.94 s / 36 | 1.67 s / 38 | 4.08 s / 47 | 4.60 s / 50 | 9.85 s / 48 | 13.2 s / 50 |

| Size | Catalog | Stored | Objects | Temporary, run | Temporary, full restore |
|---|---:|---:|---:|---:|---:|
| 50 versions | 8 MiB | 121 MiB | 212 | 9 MiB | 89 MiB |
| 150 | 13 MiB | 361 MiB | 648 | 17 MiB | 87 MiB |
| 500 | 32 MiB | 1,448 MiB | 2,243 | 36 MiB | 4 MiB |

`prune --keep-last 1` takes longer with more versions, as there is more to check
and to remove.

## Is a setting for parallel work needed?

Not for the work measured here. `backup` already chooses its number of workers
from the processors it may use. A first run and a full restore were timed with
16, 4 and 1 of them (`taskset`), with the destination, the configuration, the
temporary files and the restored files either on the disk or in memory
(`tmpfs`). The source stayed on the disk. Each time is one run.

| Work | 16 processors | 4 | 1 |
|---|---:|---:|---:|
| first run, 10,000 small files, disk | 7.80 s | 6.93 s | 9.62 s |
| first run, 10,000 small files, memory | 4.96 s | 5.11 s | 6.38 s |
| first run, one file of 2 GiB, disk | 6.14 s | 6.47 s | 7.20 s |
| first run, one file of 2 GiB, memory | 6.59 s | 5.68 s | 6.96 s |
| full restore, 10,000 small files, disk | 13.0 s | 12.5 s | 11.1 s |
| full restore, 10,000 small files, memory | 3.27 s | 3.19 s | 3.00 s |

Four processors gave about the same times as sixteen. With a single one, a first
run took up to 39 % longer than with four, and a restore was no slower. To keep
`backup` from using all of them, start it with `taskset` on Linux.

Restoring small files took about four times as long on the disk as in memory. A
restore syncs each file before it gets its name, one file after the other, which
may be a large part of that; it was not measured on its own.

Not tried: other numbers of workers on the same processors, files that are not
in the cache, S3 and several destinations.

## Measure it yourself

On Linux with Python 3.11 or newer, from a checkout, with the release to measure
as `--binary`:

```console
$ python3 scripts/measure-scale.py run --binary "$(command -v backup)" \
    --work ~/scale-work --results ~/scale.jsonl \
    --destinations disk --sets small --sizes small=10000,100000
$ python3 scripts/measure-scale.py table ~/scale.jsonl
```

This makes its own files, touches none of your backups and removes its files at
the end; the results stay. `--work` and `--results` must not exist yet. `--work`
has to be on a local disk, with `--results` outside it. The script checks the free
space as it goes and stops when less than 60 GiB would be left (`--keep-free`).

## Not covered

- A remote S3 provider.
- Other processors, spinning disks, macOS and FreeBSD.
- Several destinations in one run.
