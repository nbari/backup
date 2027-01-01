# backup

[![Test & Build](https://github.com/backup-sh/backup/actions/workflows/build.yml/badge.svg)](https://github.com/backup-sh/backup/actions/workflows/build.yml)
[![codecov](https://codecov.io/gh/backup-sh/backup/branch/sandbox/graph/badge.svg?token=RGPKB4U8MQ)](https://codecov.io/gh/backup-sh/backup)
[![Crates.io](https://img.shields.io/crates/v/backup.svg)](https://crates.io/crates/backup)
[![Latest Release](https://img.shields.io/github/v/release/backup-sh/backup)](https://github.com/backup-sh/backup/releases)
[![License](https://img.shields.io/crates/l/backup.svg)](LICENSE)

Encrypted, deduplicated backups of your files to an S3 bucket, a disk, or both.

- **24 words are the only way back.** `backup new` prints 24 words once (an added person has their own 24 words and a reference line to keep with them); no file can be restored without them.
- **Encrypted before it leaves your machine.** Files are split into chunks kept once, and each run sends only what is new.
- **Quantum-safe keys and signed catalogs.** Keys are wrapped with X-Wing (ML-KEM-768 and X25519) so copied data stays closed to a later quantum computer as long as one holds; the published catalog is signed (ML-DSA-65 and Ed25519) so a stolen storage key or a reader's key cannot make a false one that is accepted.
- **S3 bucket or disk.** Back up to an S3 bucket (Cloudflare R2, AWS or compatible), a separate disk, or both.
- **One complete copy is enough.** Recover on another machine from any bucket or disk holding a whole version and the 24 words; an added person also needs their reference line.

Runs on Linux, macOS and FreeBSD. This is young software and no independent review has taken place: keep another backup until you have restored from this one.

![Backup flow from your files through chunks and encryption on your machine to an S3 bucket or disk](.github/diagrams/overview/backup.svg)

## Install

Download a release for Linux or macOS from [GitHub Releases](https://github.com/backup-sh/backup/releases/latest) ([verify](RELEASING.md#verify-a-download)), or install with Rust:

```sh
cargo install backup --locked
```

## First backup

Put a key for a dedicated bucket into `~/.config/s3m/config.yml` (`chmod 600`), keeping the host you use (`region: auto` for R2, your bucket's region for AWS):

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

Create the backup (use `-t /mnt/disk/mybackup` for a separate disk instead) and write down the **24 words** it prints, away from this machine:

```sh
backup new mybackup -d ~/documents -t s3://r2/my-bucket
```

Run it, check every stored copy, and restore to test (asks for the 24 words):

```sh
backup run mybackup
backup verify mybackup --deep
backup restore mybackup --into ~/restored
```

## Recover on another machine

With the 24 words and `~/.config/s3m/config.yml` pointing to the bucket (then run `backup restore mybackup --into ~/restored`):

```sh
backup recover mybackup --from s3://r2/my-bucket
```

![Recovery flow from S3 bucket access and your 24 words through backup recover and backup restore to your files](.github/diagrams/overview/recovery.svg)

## Documentation

Full guides and reference live at [backup.sh/docs](https://backup.sh/docs/):
[Getting started](https://backup.sh/start/) · [S3 buckets](https://backup.sh/docs/guides/s3/) · [Recovery](https://backup.sh/docs/guides/recover/) · [Protect a bucket](https://backup.sh/docs/guides/protect-a-bucket/) · [Schedule and alarm](https://backup.sh/docs/guides/schedule-and-alarm/) · [Commands](https://backup.sh/docs/commands/) · [Security](https://backup.sh/security/) · [Scripting](https://backup.sh/script/)

---

- **Build:** build and test from source via [docs/development.md](docs/development.md).
- **Contribute:** open an issue or pull request on [GitHub](https://github.com/backup-sh/backup).
- **Security:** report a security problem privately via [GitHub security advisories](https://github.com/backup-sh/backup/security/advisories/new).
- **License:** [BSD-3-Clause](LICENSE).
