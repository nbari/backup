# Terminal progress (issue 70)

- **Run:** Count each completed scan job once. Credit source bytes as the
  first read returns them, including partial reads of failed files.
  Completion settles the count to the size of the selected reading.
  Cache and hard-link hits add no bytes. The existing walk tells the final
  queued file count before draining the remaining workers. Because queuing
  waits for workers, this happens late in the walk. Before then show what was
  read and the rate, including on a first run, with no second walk, prior
  version guess, or added query. After the walk, scan ETA is the larger of the file-rate
  estimate and the bytes remaining in active reads divided by the byte rate.
  The latter is a lower bound on work, not a byte total. Each reader starts with the
  opened size, deducts at most that much as it reads, and releases the unused
  share on exit. The content-check and SQLite phases retain their item
  counters, not scan byte counts. Publication is not timed.
- **Deep verify:** Count pack-copy checks and their expected ciphertext bytes
  once each check ends, regardless of its result, before repair or salvage.
  With progress on, verify asks for one indexed aggregate per reachable
  destination on the connection reading its first page, before the page and
  before repairing any of its copies. If it fails or returns no value, show
  counts without totals. It is an observation, not a snapshot held across
  I/O; concurrent changes can invalidate it. Head, publication and repair
  work are outside this meter. Show only the phase name during repair and
  pause the check's rate clock until checks resume. End each destination's
  meter at the end of its checks.
- **Restore:** Sum the logical sizes of the selected regular files after
  excluding any whose directories could not be prepared. Count logical bytes
  staged (including zero extents) or found in place in one atomic counter.
  A retried or replayed extent can count twice; never show more than the
  total. If the counter reaches the total with files left, omit the byte
  fields and the byte estimate. Count each file when restored or verified
  in place. Leave failed names in the totals and do not withdraw staged bytes.
  Progress does not change the scratch plan. Show the meter only for a
  nonempty regular-file selection and end it before restoring special entries
  or settling directories.
- **Recover:** The authenticated manifest gives the image length and piece
  count. Credit a piece and its mapped plaintext bytes after writing its slots
  to staging. Clear the staging meter before witness reads and before a new
  generation. Witness reads show an untimed phase; adoption, confirmation and
  installation do not count as staged bytes.

Example lines (the trailing scan path is the longest active read once it has
been running for at least two seconds):

```text
Scan: 24 files examined | 32 MiB read | /src/photo | 8 MiB/s | 6.0 files/s
Scan: 24/30 files examined | 32 MiB read | ~1s left | 8 MiB/s | 6.0 files/s
Verify packs #1: 12/36 copies | 48 MiB/144 MiB checked | ~24s left | 4 MiB/s | 1.0 copies/s
Restore: 8/12 files | 64 MiB/96 MiB done | ~4s left | 8 MiB/s | 1.0 files/s
Recover catalog: 3/5 pieces | 12 MiB/20 MiB staged | ~4s left | 2 MiB/s | 1.0 pieces/s
```

Rates use monotonic time and a fractional weighted mean (one quarter new,
three quarters old), rounded only for display. No rate is shown until the
first nonempty sample of at least one second. Empty ticks do not drag down
whole-object rates: wait up to an expected interval (at least ten seconds
for items), then reduce the effective rate as the stall lengthens. ETA is suppressed
for the first three seconds of a phase and when it has no meaningful denominator
or rate. Scan combines the file and active-byte estimates; verify uses item
rate. Restore and recover prefer byte rate when bytes remain and fall back
to item rate (for example, for empty files).
An exhausted or exceeded item total removes the ETA; an exceeded dimension
stops showing its denominator and a saturated one is dropped. This is phase progress, not a durability
statement or an estimate for the whole command.

Only foreground terminal stderr draws, at most ten times per second, with
nonblocking writes and no cursor hiding. Leave one column free. Fit whole
fields in phase/counts, estimate, path, rates order; abbreviate only the left
of the path and keep escape tokens intact. The path uses the normal byte
escaping plus a progress-only escape for invisible Unicode format
characters. Exports and listings keep their existing spellings.

Workers update shared atomic counts and phase markers. A path slot is
best-effort and never waits for drawing. No new user callback runs in a
worker reservation, around the commit, or in a destructor. Clear before
messages, prompts, and normal exit; try to clear before a panic without
waiting. No signal handler is installed. Ctrl-C keeps the inherited signal
behavior, including ignore, and may leave the last progress line on screen.
Quiet, redirected, dumb-terminal and machine-readable output do not draw.
The display uses at most one drawing task and does not run if that task
cannot start.

Limits: the foreground check and terminal write are separate; with
`tostop`, foreground-to-background transitions may stop the command just as
they can for its other messages. A stalled terminal can leave a stale frame
when a nonblocking clear cannot complete. The run observer no longer emits
`ProcessingFile` or `WorkerFinished`.

Deep verify and recovery still credit whole objects (up to 32 MiB and 4 MiB,
respectively).
