# First run and quick start (#68)

## Walkthrough

On December 27, 2026, built `backup 0.5.4` in release mode and installed the
local binary into a clean `HOME` on rootless Debian. The README described
release assets but did not say how to install one; the local binary stood in
for the download. Used a separate, rootless RustFS 1.0.0 at `127.0.0.1:19680`
with a 1 GiB limit, a private `config.yml`, and a new bucket. Both images were
already local. Terminal prompts ran under `script`; the words are not recorded here.

| Typed | What came back / what was unclear |
| --- | --- |
| `s3m cb s3://lab/n68-demo` | `Bucket name missing, expected format: <s3 provider>/<bucket name>`. The bucket creation command takes `s3m cb lab/n68-demo`, unlike backup's S3 target syntax. The minimal Debian image also needed a CA bundle before that command would run, even for the loopback endpoint. |
| `backup new demo -d "$HOME/source" -t /work/archive -t s3://lab/n68-demo/walkthrough` | Printed 12 words and “Please write this down and store it in a safe place.” No next command, off-machine instruction, or rehearsal was shown. It now says to keep the words off the machine, and that nobody can restore without them. |
| `backup run demo` | Version 1, one pack, and “version 1 can be recovered from here alone, catalog generation 1” at both destinations. No phrase was needed for a routine run. |
| `backup status demo` | `Backup "demo": ok`, then `held, sealed` and `credited generation 1` for both. The `run` output was clearer about what those terms meant in practice. |
| `backup view demo` | The tree showed `/work/home/source/` then `[2] note.txt`. The number is a file ID, not a count; an absolute path works too. |
| `backup restore demo "$HOME/source/note.txt" --into "$HOME/restore"` | Asked for the words even though `run` did not. Said “Restoring 2 entries” for the one selected file; the extra entry was its directory. `cmp "$HOME/source/note.txt" "$HOME/restore$HOME/source/note.txt"` passed: the original path is nested inside `--into`. |
| `backup verify demo` | Checked two recorded pack copies and both heads. Used `--deep` in the quick start to check pack bytes. |
| `backup prune demo --dry-run` | Printed recorded credit and closure pins before “No versions would be removed.” `backup prune demo --keep-last 1 --dry-run` also ended that way: one version exists, and the second command states the intended policy. |

These are observations, not requests to change progress, terminology across
commands, or retention output.

## Error rehearsal

| Case and reproduction | First-run friction and revised guidance |
| --- | --- |
| Wrong phrase: `backup restore demo "$HOME/source/note.txt" --into "$HOME/wrong-restore"` with another backup's words, then malformed text. Also tried `backup --config "$HOME/empty-recovery" recover demo --from /work/archive` with the wrong words. | `Incorrect mnemonic` named the mismatch without a retry; `Invalid recovery mnemonic` said even less. Both now say how to retry. Disk recovery puts the phrase and destination check first. Exit 1. |
| Unmounted destination: moved `/work/archive` aside, left an empty directory, then `backup run demo`. Also ran `backup run first` in a container with the disk rehearsal's `HOME` but without `/mnt/backup-disk` mounted. | The error showed the internal directory name and suggested removing and re-adding the destination. Now both cases say to mount the original disk and rerun. In the two-destination case S3 still sealed the new version; rerunning `first` with the disk mounted succeeded. Exit 1 while away. |
| Missing s3m config: `S3M_HOME="$HOME/no-s3-config" backup new missconf -d "$HOME/source" -t s3://lab/n68-demo`. | `entity not found` became an explicit missing-file message with setup and retry advice. Exit 1. |
| Missing host: `backup new misshost -d "$HOME/source" -t s3://absent/n68-demo`. | Named the absent host but did not say what to do. Now says to add it to the named config and rerun. Exit 1. |
| Bad credentials: `backup new badkeys -d "$HOME/source" -t s3://lab/n68-demo` with the two credential environment variables set to invalid values. | Previously said to check only `config.yml`, even though the bad values overrode it. Now calls out credentials, permissions and overrides without printing values. Exit 1. |
| Unreachable S3: stopped the private RustFS, then `backup new offline -d "$HOME/source" -t s3://lab/n68-demo`. | “The connection failed before sending the request” did not say what to check. Now says to check the endpoint and connection and rerun. Exit 1. |
| Missing bucket: `backup new missbucket -d "$HOME/source" -t s3://lab/n68-no-bucket`. | “The bucket is not there” now says to check its name and endpoint, then rerun. Exit 1. |
| Busy lock: `flock "$HOME/.backup/demo.lock" backup run demo`. | Already said to try later, after the process detail. Now says to wait and rerun before giving the holder. Exit 75. |
| Full disk: `backup new full -d "$HOME/source" -t /mnt/full/archive`, filled the 1 MiB tmpfs with `dd`, then `backup run full`. | The `ENOSPC` detail named a pack path without advice. Now says the destination is full and to make space without removing backup data before rerunning. Exit 1. |
| No key cache or terminal: moved the disposable `demo.wkey` aside and ran `backup run demo` without a terminal. | The terminal advice followed the path and OS error. Now it leads with rerunning in a terminal with the 12 words, then gives details. Exit 1. |
| Existing name: `backup new demo -d "$HOME/source"`. | Said the name existed but did not say how to inspect it or proceed. Now suggests `backup show demo` or choosing another name. Exit 1. |
| Missing source: `backup new missing -d "$HOME/not-here"`, also with `-t s3://lab/n68-demo`. | The original error stopped at the missing path (or a redacted invalid-value message with an S3 argument). Now says to use an existing source and rerun; the S3-aware error still withholds the arguments. Exit 2. |

## Original quick-start rehearsal

Ran the four README shell blocks as written in a fresh Debian container,
with the release binary at `./backup` and a separate volume mounted at
`/mnt/backup-disk`. Repeated in another fresh container with only the
documented S3 substitution (`destination=s3://lab/my-bucket/first-backup`)
after setting up `lab` and creating `my-bucket`. Repeated both against the
final binary with fresh configuration directories and empty destinations,
using `n68-recheck` as the bucket on that pass. Immediately after restarting
RustFS, bucket creation returned `503 ... waiting for iam`; it succeeded
once the service was ready.

In both rehearsals the install and `backup --version` succeeded, `backup new`
printed the phrase once, `backup run` published generation 1, `backup status`
said `ok`, and `backup verify first --deep` succeeded. Entered the same 12 words
at `recover` and typed `yes` after seeing generation 1/version 1. Entered them
again at `restore`; the final `cmp` exited 0 and said nothing. This did not use
the original catalog and never ran or repaired from the recovered catalog.

One confusing line on both restores was “with this catalog; not yet
recoverable from there alone.” The recovered catalog has not itself published
a head and has no publication credit; this does not mean the test recovery or
restore failed. The rehearsal ends at `cmp`, with the original configuration
still in use for future runs.

## Follow-up after review

The original example crossed a safety boundary: if `new first` refused a
name in the default configuration, the next block could run that existing
backup. Setup failures could also leave a path empty. The new rehearsal
keeps the source, disk destination, scratch, and both configurations under
one private `mktemp -d`. The pasted block is a single `&&` chain; it stops
at a failure without exiting the shell. It uses the extracted binary without
installing over anything. The first run of the revised example under a
group-writable umask showed that the empty recovery configuration itself
needs mode 0700, even inside a private parent; the example now sets it.

`run` reports the stored version and its recoverability; `status` observes
the catalog without opening a destination; `verify --deep` reads and checks
the stored copies. Recovery, restore and the byte comparison prove that the
saved words and the selected file work without the old catalog. The recovered
catalog is for restore only; a real handoff must stop the original writer
before any run, repair or prune. A separate section uses a real source and a
destination on another disk or in S3, and calls for testing those different
words into another empty configuration.

Updates to the error rehearsal above: phrase retries now say to enter the
complete phrase, all its words in order, not a fixed count. `recipient --new`
explains the use of its own words without referring to a selected backup.
Name collisions identify the configuration being used: `new` offers
inspection there or a different name; `recover` asks for an empty directory.
Neither tells the reader to discard a catalog. Disk failures tell the reader
to check the path and, if on a disk, mount the original; the error escapes
control characters in the path. A full destination is attributed only at an
operation that modifies or syncs it; file-backed spool failures instead
identify the temporary directory. Unexplained protection refusals give the
status without blaming credentials; an unreachable endpoint still says its
request was not sent. Source lookup errors retain the OS reason and are
distinct from a missing source or a type mismatch. The S3-sensitive CLI error
keeps its first-line retry advice without echoing arguments. A failed run's
stderr names the destination and cause before the recorded-version summary;
pack errors keep the pack ID on the first line even with multiline detail.

On December 28, pasted the disk block and its cleanup in interactive `sh`,
`bash`, and `zsh`, and repeated in `sh` with the documented prefix substitution
against a disposable loopback RustFS bucket. Each private home already held a
different, run backup named `first` in its default configuration, with a source
change waiting to be scanned. The rehearsals sealed and recovered generation
1, restored the file byte-for-byte, and left that other backup's configuration,
source and destination unchanged. Removing the explicit demo `--config` made
the byte-for-byte guard fail; forcing `mktemp` to fail stopped the paste without
exiting the shell.

Terminal checks also recovered and restored with a 24-word added recipient
and the backup reference. Private disk fixtures exercised an unsearchable
source ancestor, newlines in destination paths, and both data-block and
directory-inode exhaustion. The live full-disk tests retained the original
OS error and the recorded-version summary; no backup data was removed to
provoke or clear the conditions.

## Final wording pass

Destination labels stay raw for structured output and comparisons; terminal
messages escape paths at the point of display. Space advice covers both a
full disk and an exhausted quota. An added recipient is directed to supply
the backup reference when recovery cannot use the phrase as a founding one.

Out of scope: confirming an existing object still flattens the typed I/O
cause when comparing the object with the spool. This pass escapes the path
in that message but does not change storage error types or confirmation.
