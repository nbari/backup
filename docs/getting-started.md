# Getting started

A rehearsal from the first backup to a restored file, then the first real backup.
See the [overview](../README.md) and the [command reference](commands.md).

## Quick start

**Write down the 24 words `backup new` prints, with their numbers, and keep them off this machine.**
Every restore of file contents needs a recipient's phrase; the configuration
directory alone cannot open the backup's files, but it lets you read file names
and history and lets scheduled backups continue without the words. With the
founding phrase and a destination that holds a complete published version, you
can recover that version on another machine. An added recipient also needs the
[backup reference](recipients.md#recovering-as-a-recipient) and a publication that includes them.

Release archives are available for Linux (static musl) and macOS, both x86_64
and arm64. [Verify the download](../RELEASING.md#verify-a-download) before extracting
it; the checksum command there needs GNU `sha256sum`. On FreeBSD, build from the
release source with `cargo build --release` and use `target/release/backup`.

In a terminal, from the directory with the extracted `./backup` (or from
`target/release` after building), paste this five-minute rehearsal. It stops
at the first failure and uses only a new private directory, not your default
configuration. An ordinary destination directory is fine for a rehearsal,
not for protecting files from disk failure.

At recovery, enter the words you wrote down, check the version, and type `yes`.
Enter the words again at restore. `run` stores the version and reports whether
it can be recovered from the destination alone; `status` shows what is on record
and the free space of a disk, and checks no stored copy; `verify --deep` reads and checks the stored
copies. `recover` + `restore` + `cmp` test the words and the selected file
without using the original catalog (`cmp` is silent if the bytes match).

```sh
backup_bin=./backup &&
demo=$(mktemp -d) &&
demo=$(CDPATH= cd "$demo" && pwd -P) &&
source_dir="$demo/source" &&
destination="$demo/destination" &&
mkdir "$source_dir" "$demo/destination" &&
mkdir -m 700 "$demo/recovered" &&
printf 'hello from backup\n' > "$source_dir/note.txt" &&
(
    export TMPDIR="$demo" &&
    "$backup_bin" --config "$demo/config" new first -d "$source_dir" -t "$destination" &&
    "$backup_bin" --config "$demo/config" run first &&
    "$backup_bin" --config "$demo/config" status first &&
    "$backup_bin" --config "$demo/config" verify first --deep &&
    "$backup_bin" --config "$demo/recovered" recover first --from "$destination" &&
    "$backup_bin" --config "$demo/recovered" restore first "$source_dir/note.txt" --into "$demo/restored" &&
    cmp "$source_dir/note.txt" "$demo/restored$source_dir/note.txt"
)
```

`"$demo/recovered"` is for this restore only. Never run, repair, or prune from
it. For a real handoff, [stop the original writer](recovery.md) first.

**S3 instead:** Set up a host in [s3m's configuration](s3.md) and
create a disposable bucket for the rehearsal. Replace only the `destination=`
line with `destination="s3://lab/my-bucket/${demo##*/}" &&`, using your rehearsal
host and bucket. This gives the rehearsal its own prefix. When finished, remove
the disposable bucket and its contents.

To remove just the local rehearsal directory created above: `test -n "$demo" && rm -r -- "$demo"`.

## Your first real backup

To use `backup` on your `PATH`, install it separately (this replaces any
existing `backup` at that path), then add `$HOME/.local/bin` to your `PATH`:

```sh
mkdir -p "$HOME/.local/bin" &&
install -m 755 ./backup "$HOME/.local/bin/backup"
```

Use your real source and an S3 bucket that nothing else uses. Set up its
[host](s3.md#cloudflare-r2-and-aws-s3) first:

```sh
backup new mybackup -d /path/to/your/files -t s3://r2/my-bucket &&
backup run mybackup &&
backup verify mybackup --deep
```

For a disk, use `-t /mnt/backup-disk/mybackup` instead: **another disk** than the
one with your files, since a failed disk can take both the source and a copy on
it. Check that it is mounted first: `backup new` creates missing directories, so
otherwise it could write to the disk underneath the mount point.

These are different recovery words. Save them offline and test them the same
way by recovering into a separate empty configuration directory, then
restoring and comparing a file. See [Usage](backing-up.md#usage) for more.
