# Scale measurements of 0.6.0

Time, memory, temporary space and catalog size of the program that became
0.6.0, measured on 2027-01-01 and 2027-01-02 with
[`scripts/measure-scale.py`](../../scripts/measure-scale.py). Its
[design](../design/design-64.md) describes the data and what each number means.
The [measurements of 0.5.5](scale-0.5.5.md) used the same script, machine and
data, except for the deepest tree.

## Summary

- One million small files took 10 to 14 minutes for the first run, 36 seconds
  for a run with nothing changed and 22 minutes for a full restore.
- **Restoring one file out of a million took 0.1 seconds** and 20 to 23 MiB of
  memory.
- **Recovering the catalog of a million files took 21 seconds.**
- Every command but `restore` stayed below 260 MiB of memory. A full restore of
  a million files used 496 MiB; it still needs memory for every file.
- **The new format costs time.** With a million files, a run with nothing
  changed took 11 to 16 seconds with 0.5.5, a `recover` 3 to 4 and a prune 16 to
  21 (36, 21 and 144 now). A run now publishes a signed and encrypted catalog in
  pieces, and a prune proves every catalog it keeps before it deletes.
- A long history takes less space: 500 versions of 10,000 files took 329 MiB at
  the destination, and 1,448 MiB with 0.5.5.
- The first prune of a long history at S3 is slow: 153 seconds from 500 versions
  to one. It deletes one old catalog after the other and checks the destination
  before each. Prune regularly and only a few go each time.

## How it was measured

- **Binary**: release builds of the source of 0.6.0 shortly before its release.
  10,000 and 100,000 small files and the long histories: commit 1b19fe9
  (sha256 `11f62b80...`). A million small files, larger files and deep
  directories: commit ddd038c (sha256 `c10af363...`). Between the two, a prune
  of many versions became faster; the rest changed little.
- **Machine**: AMD Ryzen 9 8945HX with 16 processors available, 19 to 23 GiB of
  memory, Linux 6.12, XFS on one disk. Source, destinations and temporary files
  share that disk.
- **S3**: RustFS 1.0.0 in a container on the same machine, limited to 2 GiB of
  memory, over HTTP on the loopback address. A remote provider is slower.
- Each time is one run on a machine that was not idle: tests ran beside some of
  the larger sets. Small differences between two times mean nothing.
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

| Operation | 10,000, disk | 10,000, S3 | 100,000, disk | 100,000, S3 | 1,000,000, disk | 1,000,000, S3 |
|---|---:|---:|---:|---:|---:|---:|
| first run | 6.07 s / 107 | 8.23 s / 120 | 64.6 s / 222 | 72.7 s / 240 | 838 s / 253 | 609 s / 253 |
| run, nothing changed | 0.47 s / 40 | 0.66 s / 43 | 3.54 s / 78 | 3.72 s / 79 | 36.5 s / 143 | 35.1 s / 147 |
| run, 1 % changed | 0.78 s / 54 | 0.70 s / 53 | 4.53 s / 94 | 4.60 s / 97 | 62.6 s / 198 | 55.7 s / 210 |
| `verify` | 0.09 s / 23 | 0.14 s / 25 | 0.73 s / 26 | 0.79 s / 26 | 9.28 s / 28 | 7.24 s / 28 |
| `verify --deep` | 0.10 s / 22 | 0.15 s / 32 | 0.76 s / 26 | 1.40 s / 55 | 9.46 s / 28 | 9.78 s / 79 |
| full restore | 12.6 s / 34 | 14.4 s / 50 | 122 s / 78 | 118 s / 110 | 1,338 s / 494 | 1,312 s / 496 |
| restore of one file | 0.06 s / 20 | 0.12 s / 24 | 0.07 s / 21 | 0.07 s / 24 | 0.10 s / 20 | 0.10 s / 23 |
| `recover` | 0.28 s / 30 | 0.37 s / 34 | 2.07 s / 48 | 2.19 s / 54 | 20.7 s / 48 | 21.2 s / 58 |
| `prune --keep-last 1` | 1.57 s / 50 | 2.11 s / 60 | 13.7 s / 84 | 14.5 s / 103 | 141 s / 94 | 144 s / 136 |

| Size | Catalog | Stored | Objects | Temporary, run | Temporary, full restore |
|---|---:|---:|---:|---:|---:|
| 10,000 | 5 MiB | 41 MiB | 17 | 20 MiB | 79 MiB |
| 100,000 | 43 MiB | 416 MiB | 45 | 128 MiB | 170 MiB |
| 1,000,000 | 436 MiB | 4,182 MiB | 334 | 584 MiB | 476 MiB |

## Larger files

Three files of random data, which does not compress.

| Operation | 3 × 1 GiB, disk | 3 × 1 GiB, S3 | 3 × 2 GiB, disk | 3 × 2 GiB, S3 |
|---|---:|---:|---:|---:|
| first run | 4.36 s / 161 | 14.7 s / 258 | 9.61 s / 169 | 30.3 s / 259 |
| run, nothing changed | 0.21 s / 29 | 0.29 s / 35 | 0.29 s / 30 | 0.36 s / 34 |
| run, 1 % changed | 1.76 s / 97 | 1.39 s / 120 | 3.32 s / 118 | 2.44 s / 117 |
| `verify` | 0.05 s / 21 | 0.11 s / 25 | 0.06 s / 21 | 0.17 s / 25 |
| `verify --deep` | 0.47 s / 25 | 1.79 s / 94 | 1.08 s / 24 | 3.76 s / 103 |
| full restore | 5.56 s / 36 | 6.98 s / 67 | 16.7 s / 38 | 13.9 s / 72 |
| restore of one file | 1.65 s / 34 | 2.72 s / 59 | 4.80 s / 34 | 4.96 s / 66 |
| `recover` | 0.14 s / 26 | 0.18 s / 29 | 0.18 s / 28 | 0.24 s / 31 |
| `prune --keep-last 1` | 1.29 s / 44 | 2.97 s / 109 | 2.18 s / 86 | 6.45 s / 153 |

| Size | Catalog | Stored | Objects | Temporary, run | Temporary, full restore |
|---|---:|---:|---:|---:|---:|
| 3 × 1 GiB | 1 MiB | 3,173 MiB | 110 | 0 MiB | 125 MiB |
| 3 × 2 GiB | 2 MiB | 6,325 MiB | 205 | 1 MiB | 127 MiB |

## Deep directories

One file at the bottom of a chain of directories with names of 255 bytes. 200
levels are close to the longest path that is saved, 65,536 bytes.

| Operation | 10 levels, disk | 10 levels, S3 | 100, disk | 100, S3 | 200, disk | 200, S3 |
|---|---:|---:|---:|---:|---:|---:|
| first run | 0.20 s / 29 | 0.31 s / 33 | 0.40 s / 38 | 0.47 s / 41 | 0.89 s / 50 | 0.79 s / 52 |
| run, nothing changed | 0.22 s / 29 | 0.23 s / 32 | 0.35 s / 37 | 0.36 s / 38 | 0.48 s / 49 | 0.44 s / 52 |
| run, the file changed | 0.26 s / 29 | 0.30 s / 32 | 0.39 s / 36 | 0.51 s / 39 | 0.45 s / 51 | 0.46 s / 55 |
| `verify` | 0.04 s / 20 | 0.05 s / 24 | 0.05 s / 21 | 0.05 s / 25 | 0.06 s / 20 | 0.07 s / 25 |
| `verify --deep` | 0.04 s / 20 | 0.05 s / 23 | 0.05 s / 22 | 0.27 s / 25 | 0.06 s / 22 | 0.07 s / 25 |
| full restore | 0.07 s / 21 | 0.07 s / 24 | 0.21 s / 26 | 0.21 s / 29 | 0.71 s / 35 | 0.65 s / 38 |
| restore of one file | 0.07 s / 21 | 0.08 s / 24 | 0.22 s / 27 | 0.21 s / 30 | 0.68 s / 39 | 0.69 s / 43 |
| `recover` | 0.14 s / 26 | 0.14 s / 29 | 0.15 s / 29 | 0.38 s / 32 | 0.18 s / 38 | 0.21 s / 41 |
| `prune --keep-last 1` | 0.51 s / 40 | 0.64 s / 47 | 0.56 s / 45 | 0.96 s / 50 | 0.81 s / 59 | 1.20 s / 63 |

## Long histories

10,000 small files. Before each run with changes 1 % of them changed, 0.1 % were
added and 0.1 % deleted. The number is that of the versions on record after the
two runs measured at that size. The temporary space of a run is that of these
two.

| Operation | 50 versions, disk | 50 versions, S3 | 150, disk | 150, S3 | 500, disk | 500, S3 |
|---|---:|---:|---:|---:|---:|---:|
| run, nothing changed | 0.63 s / 42 | 0.68 s / 46 | 0.85 s / 49 | 1.06 s / 50 | 1.96 s / 61 | 2.18 s / 67 |
| run, 1 % changed | 0.79 s / 55 | 0.99 s / 61 | 1.16 s / 63 | 1.30 s / 64 | 2.13 s / 74 | 2.55 s / 78 |
| `verify` | 0.14 s / 22 | 0.24 s / 26 | 0.21 s / 22 | 0.35 s / 25 | 0.56 s / 23 | 0.73 s / 26 |
| `verify --deep` | 0.15 s / 26 | 0.25 s / 47 | 0.23 s / 24 | 0.40 s / 53 | 0.60 s / 24 | 1.31 s / 60 |
| full restore | 11.3 s / 35 | 11.2 s / 55 | 11.1 s / 37 | 12.1 s / 57 | 11.8 s / 36 | 12.5 s / 47 |
| restore of one file | 0.05 s / 21 | 0.07 s / 24 | 0.06 s / 21 | 0.07 s / 24 | 0.06 s / 23 | 0.07 s / 25 |
| `recover` | 0.40 s / 32 | 0.50 s / 36 | 0.68 s / 37 | 0.84 s / 41 | 1.74 s / 48 | 2.03 s / 52 |
| `prune --keep-last 1` | 2.38 s / 55 | 5.04 s / 77 | 5.83 s / 82 | 21.9 s / 104 | 22.5 s / 96 | 153 s / 121 |

| Size | Catalog | Stored | Objects | Temporary, run | Temporary, full restore |
|---|---:|---:|---:|---:|---:|
| 50 versions | 7 MiB | 65 MiB | 252 | 4 MiB | 77 MiB |
| 150 | 12 MiB | 119 MiB | 751 | 4 MiB | 76 MiB |
| 500 | 29 MiB | 329 MiB | 2,500 | 4 MiB | 4 MiB |

`prune --keep-last 1` removes all versions but one here. For each old catalog it
sends about 15 requests, among them four listings of the catalogs that are left.
A bucket with versioning takes more.
At this local server a listing takes longer the more there are.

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
