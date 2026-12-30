# backup

[![Test & Build](https://github.com/nbari/backup/actions/workflows/build.yml/badge.svg)](https://github.com/nbari/backup/actions/workflows/build.yml)
[![codecov](https://codecov.io/gh/nbari/backup/branch/sandbox/graph/badge.svg?token=RGPKB4U8MQ)](https://codecov.io/gh/nbari/backup)
[![Crates.io](https://img.shields.io/crates/v/backup.svg)](https://crates.io/crates/backup)
[![Latest Release](https://img.shields.io/github/v/release/nbari/backup)](https://github.com/nbari/backup/releases)
[![License](https://img.shields.io/crates/l/backup.svg)](LICENSE)

Encrypted, deduplicated backups of your files to an S3 bucket, a disk, or both.

- **You need 12 words to get your files back.** What is stored cannot be opened
  without them. The catalog on your machine does show file names and history.
- **A run sends only what is new.** Files are split into chunks, and files and
  versions share the chunks they have in common.
- **Each run records a version.** Restore a file, a directory or everything,
  from any version you kept.
- **Any one destination is enough.** Recover on another machine from a bucket or
  a disk that holds a whole version.

It runs on Linux, macOS and FreeBSD. It is young software: keep another backup
until you have restored from this one.

## Install

Download a package or archive for Linux or macOS from the
[latest release](https://github.com/nbari/backup/releases/latest)
([how to verify it](RELEASING.md#verify-a-download)), or build it with Rust:

```sh
cargo install backup --locked
```

## Make your first backup

**1. Set up a bucket** at Cloudflare R2, AWS S3 or another S3-compatible service:
one that nothing else uses, and a key for that bucket alone. At R2 the key needs
"Object Read & Write"; for AWS there is a [policy to copy](docs/protected-bucket.md).
For AWS, `region` is the one your bucket is in.
Put the key into `~/.config/s3m/config.yml`, a file only you should be able to
read (`chmod 600`). Keep the entry you need:

```yaml
hosts:
  r2:
    endpoint: https://ACCOUNT_ID.r2.cloudflarestorage.com
    region: auto
    access_key: YOUR_ACCESS_KEY
    secret_key: YOUR_SECRET_KEY
  aws:
    region: eu-central-1
    access_key: YOUR_ACCESS_KEY
    secret_key: YOUR_SECRET_KEY
```

**2. Create the backup.** `-d` is what to back up. `-t` is where to: the name of
the entry and the bucket, here `s3://r2/my-bucket`, or `s3://aws/my-bucket`.

```sh
backup new mybackup -d ~/documents -t s3://r2/my-bucket
```

To back up to a disk instead, mount **another disk** than the one with your files
and use `-t /mnt/disk/mybackup`.

This prints **12 words, once**. Run it where nobody else sees or records the
screen, write the words down, and keep them away from this machine. Without
them nobody can restore your files, not even you. Type them only when `backup`
asks for them.

**3. Run it.** Do this as often as you want a new version. Read what it says: a
file it could not read is missing from the version, or is there as an earlier
run saw it.

```sh
backup run mybackup
```

**4. Check it.** This reads every stored copy and compares it. From a bucket it
downloads everything.

```sh
backup verify mybackup --deep
```

**5. Restore something**, to know that it works. It asks for the 12 words.

```sh
backup restore mybackup --into ~/restored
```

Your files are now below `~/restored`, each at its whole original path. Compare
them with the originals, and keep the originals: a backup is a second copy, not a
place to move files to. The rest of this page is for when you want more.

## Everyday tasks

| I want to | Command |
|---|---|
| See my backups | `backup show` |
| See the files of the latest version | `backup view mybackup` |
| Know if the last backup is recent and at every destination, as recorded | `backup status mybackup --max-age 36h` |
| Add a directory | `backup edit mybackup -d ~/photos` |
| Add a second destination (the next run stores the current version there; [older ones need a repair](docs/backing-up.md#usage)) | `backup edit mybackup -t s3://aws/my-bucket` |
| Get one file back from version 12 | `backup restore mybackup /home/me/documents/a.txt --version 12 --into ~/restored` |
| See which old versions would go (check the list) | `backup prune mybackup --keep-daily 7 --keep-weekly 4 --dry-run` |
| Remove what that rule does not keep (type `yes`, or pass `--yes` in a script; the AWS policy above refuses it: use a [second key](docs/pruning.md#deletion-access) with `--s3-admin-config FILE`) | `backup prune mybackup --keep-daily 7 --keep-weekly 4` |

**Leave files out:** put a `.backupignore` in a directory, written like a
`.gitignore` ([details](docs/backing-up.md#ignore-rules)).

**With one bucket only:** you are covered when this machine breaks or is lost. You
are not when the bucket is emptied or its account is closed. If the machine is
stolen, revoke its key at the provider at once and read
[After an attack](docs/protected-bucket.md#after-an-attack) before you recover. Run
`backup verify mybackup --deep` now and then: a damaged pack can be mended (`--repair --deep`)
only while this machine still has the same data. More on [S3](docs/s3.md) and on
[buckets nobody can empty](docs/protected-bucket.md).

**Run it every night:** copy an example for
[systemd, launchd or FreeBSD](docs/schedules.md).

## Recover on another machine

If the machine is gone, you need the 12 words and one destination. For a bucket,
make its entry in `~/.config/s3m/config.yml` first:

```sh
backup recover mybackup --from s3://r2/my-bucket
```

Read the date and version it shows before you type `yes`. When it has succeeded,
restore. If it said that the destination holds only an older version whole, add
`--version` with that number:

```sh
backup restore mybackup --into ~/restored
```

Try this once before you need it. For a rehearsal, use a new configuration
directory for both commands, and only recover and restore from it: a backup must
have one writer ([details](docs/recovery.md)).

```sh
mkdir -m 700 ~/rehearsal
backup -c ~/rehearsal recover mybackup --from s3://r2/my-bucket
```

Then, as above, and only if that succeeded:

```sh
backup -c ~/rehearsal restore mybackup --into ~/restored-rehearsal
```

## How it works

Each `backup run` records a new version. It reads the files that may have
changed and splits them into chunks. Chunks it has not stored before are
compressed, encrypted and written in packs to each destination that can be used.
The catalog on your machine records names, versions and where each chunk is. An
encrypted copy of it goes to each of those destinations too. The run tells which
files it could not read, and `backup verify` checks the copies.

![Backup flow from files through chunks and the catalog to encrypted packs and an encrypted catalog copy at each destination](.github/diagrams/overview/backup.svg)

[D2 source](.github/diagrams/overview/backup.d2)

<details>
<summary>Mermaid version</summary>

```mermaid
flowchart TD
    subgraph machine["Your machine"]
        source["Files and directories"] --> scan["Scan<br/>Read what may have changed"]
        scan --> split["Split into chunks<br/>Keep each one once"]
        split --> seal["Compress and encrypt<br/>new chunks into packs"]
        split -->|record| catalog[("Catalog<br/>Names, versions and<br/>where each chunk is")]
    end
    subgraph destinations["Each usable destination: a disk or S3"]
        packs["Encrypted packs"]
        copy["Encrypted copy<br/>of the catalog"]
    end
    seal -->|store| packs
    catalog -->|publish| copy
```

</details>

So one destination that holds a whole version and its catalog, and the 12 words
`backup new` printed, are enough to get the files back on another machine that
can read that destination. (An added [recipient](docs/recipients.md) uses their own
words and the backup reference, with a catalog that includes them.)

![Recovery flow from one destination and the 12 words through backup recover and backup restore to the files](.github/diagrams/overview/recovery.svg)

[D2 source](.github/diagrams/overview/recovery.d2)

<details>
<summary>Mermaid version</summary>

```mermaid
flowchart TD
    subgraph destination["One destination with a whole version"]
        copy["Encrypted copy<br/>of the catalog"]
        packs["Encrypted packs"]
    end
    words["The 12 words of backup new<br/>They open the catalog<br/>and the packs"]
    subgraph machine["Another machine"]
        recover["backup recover"] --> catalog[("Catalog")]
        catalog --> restore["backup restore"]
        restore --> files["Your files<br/>From a version you choose"]
    end
    copy --> recover
    packs --> restore
    words --> recover
    words --> restore
```

</details>

## Commands

The [command reference](docs/commands.md) lists every option of every command,
with its default.

| Command | What it does | Options you will use most |
|---|---|---|
| [`new`](docs/commands.md#backup-new) | Makes a backup and prints its 12 words | `-d` directory, `-f` file, `-t` destination |
| [`edit`](docs/commands.md#backup-edit) | Changes sources, destinations and recipients | `-d`, `-f`, `-t`, `--rm-dir`, `--rm-to`, `--add-recipient` |
| [`run`](docs/commands.md#backup-run) | Records and stores a new version | `--dry-run`, `--gitignore`, `--allow-absent` |
| [`show`](docs/commands.md#backup-show) | Lists the backups | |
| [`view`](docs/commands.md#backup-view) | Browses the files of a version | `--version`, `--depth` |
| [`status`](docs/commands.md#backup-status) | Tells whether every destination has the latest version, and any trouble on record | `--max-age`, `--json` |
| [`verify`](docs/commands.md#backup-verify) | Checks the copies, and supplies missing ones | `--deep`, `--repair` |
| [`restore`](docs/commands.md#backup-restore) | Writes files of a version into a directory | `--into`, `--version`, `--overwrite` |
| [`recover`](docs/commands.md#backup-recover) | Brings a backup back from a destination | `--from`, `--reference` |
| [`prune`](docs/commands.md#backup-prune) | Removes old versions and frees space | `--keep-last`, `--keep-daily`, `--dry-run` |
| [`recipient`](docs/commands.md#backup-recipient) | Prints the line that lets an owner add you | `--new` |
| [`export`](docs/commands.md#backup-export) | Writes a sealed file listing without contents | `--key-file`, `--version` |
| [`unseal`](docs/commands.md#backup-unseal) | Opens such a listing | `--key-file` |

Every command takes `-c DIR` for another configuration directory than
`~/.backup`, and `-q` for no progress or summary output.

## Documentation

| Topic | Page |
|---|---|
| A rehearsal to copy and paste | [Getting started](docs/getting-started.md) |
| Every command and option | [Command reference](docs/commands.md) |
| Runs, sources, ignore rules, databases | [Backing up](docs/backing-up.md) |
| Which attributes and kinds of files are kept | [What is saved](docs/what-is-saved.md) |
| Browse and restore | [Browsing and restoring](docs/restoring.md) |
| A lost catalog or machine | [Recovering a backup](docs/recovery.md) |
| Check and repair the copies | [Checking and repairing](docs/verifying.md) |
| Old versions and space, and the "Prune canary journal" | [Pruning](docs/pruning.md), [Prune canary journal](docs/pruning.md#prune-canary-journal) |
| Buckets | [S3 destinations](docs/s3.md) |
| Stolen keys, Object Lock, and "After an attack" | [A protected S3 bucket](docs/protected-bucket.md), [After an attack](docs/protected-bucket.md#after-an-attack) |
| Disks you swap | [Rotating disks](docs/rotating-disks.md) |
| A second person or phrase | [Recipients](docs/recipients.md) |
| Is it up to date? Monitoring | [Where a backup stands](docs/monitoring.md) |
| Run it every night | [Schedules](docs/schedules.md) |
| Share the list of files | [Exporting the history](docs/exporting.md) |
| A catalog that needs rollback | [Interrupted catalog writes](docs/recovery.md#interrupted-catalog-writes) |
| Keys and what they open | [Security model](docs/security.md) |
| Build, test and release | [Development](docs/development.md) |

[`llms.txt`](llms.txt) has the same in plain text for language models: the
steps, the rules to keep and where to read more.

## License

[BSD-3-Clause](LICENSE)
