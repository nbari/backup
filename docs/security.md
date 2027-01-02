# Security model

What each key can do, and what a stolen one gives away.
See the [overview](../README.md) and the [command reference](commands.md).

We know of no independent audit of the program or of the way it uses encryption.
To report a security problem in private, follow the
[security policy](../.github/SECURITY.md).

The storage account and the backup's keys give different powers. A storage
key can read or delete objects to the extent the service allows it. It cannot
read encrypted files or sign a new catalog. It can withhold a good copy, so
keep a separate copy and record a catalog code from a healthy run offline.

| What you hold | What it lets you do |
|---|---|
| The founding **24 words** | Recover the backup's identity and keys, restore files, and certify a new writer term. Keep them offline. |
| The owner's `NAME.writer` file | Open catalogs and publish for the certified term. It contains signing and naming secrets, **not** the recipient private key needed to decrypt stored file contents. Guard both the host and the file. |
| An active co-owner's 24 words and the public backup reference | Open their catalog slot and session wraps, restore content and act as a writer for their certified term. |
| An active reader's 24 words and the reference | Read catalogs and restore files for which the reader has a grant; **not** certify or sign heads. |
| A browse credential | Read the names image for its term and epoch; not the content image, session keys or file data. Treat the credential as secret. |

`backup-recipient-1…` is a public recipient key. `backup-ref-1…` pins the
full backup identity, not a catalog generation. Neither contains a secret;
exchange them through a channel where you can verify whom you are adding.
Never send the words, writer credentials, or browse keys with a reference.
A compromised host can capture a phrase whenever you type it there.

A destination marker pins the founder's public keys and destination identity.
The founder certifies the term's writer; that writer signs each head with
ML-DSA-65 and Ed25519. Catalog slots and session keys are wrapped using
X-Wing (ML-KEM-768 and X25519). A head selects the encrypted manifest that
maps the names and content images to sealed pieces. Hashes, signatures and
authenticated encryption protect integrity; they do not guarantee storage
availability or show that a fresh machine was offered the latest catalog.
`--at-least` checks a generation floor; `--exactly` checks the catalog code
you recorded. Losing a destination or a writer credential is not the same as
losing all copies of the words.

Removing a reader changes the epoch and removing a co-owner changes the term.
Neither erases keys, catalogs, or files the person already obtained. See
[Removing a recipient](recipients.md#removing-a-recipient).

The store sees the public marker, term, epoch, generation, slot counts,
object names and padded lengths, and when objects are read or written. It
can estimate how much changed in a run: the padding adds at most 1/32 to a
full pack, and a pack is closed at the end of a run however small it is.

Where a file is cut into chunks depends on its content and on a secret of the
backup, so two backups usually cut the same file in different places. A file
below 256 KiB is always one chunk, and a chunk never exceeds 4 MiB. That secret
is not a cipher. [Published attacks](https://eprint.iacr.org/2025/558) on
related ways of cutting recover such secrets from files the attacker knows and
the **exact** lengths of their chunks in order.

Here the store sees less than that: most chunks are compressed, chunks usually
share a pack, a pack is padded, and partial reads are rounded to 256 KiB. This
reduces what the sizes reveal and does not hide it in every case: a run that
stores a single small file makes a pack with that file's chunk alone. We know
of no attack that recovers the secret from what the store sees, and nobody has
proven that there is none. Somebody who had both the secret and the lengths of
chunks could test whether a file they know is likely in the backup. The secret
opens no content: that is encrypted under other keys.

The local working catalog and image files contain **unencrypted names and
history**. Protect the configuration directory as well as the words.

- **Who can write a backup:** run `new`, `recover`, `edit`, `run`,
  `verify --repair` and live `prune` as the owner. Even root cannot write
  another user's backup. The configuration directory must belong to the
  effective user, must not be a link and must not allow group or other
  writes. An existing `NAME.db` must be that user's regular file, not a
  link. Let `new` or `recover` make the directory, or make it with
  `mkdir -m 700`; for one of yours that group or other users can write,
  run `chmod go-w` on that directory and retry. To back up files only root can read, create a separate backup as
  root in root's default configuration directory, with its own destination.

  Root can still use `show`, `status`, `view`, `verify` (including
  `--protection`), `restore`, `export` and `prune --dry-run`. The protection
  check still sends its S3 probes. Readers do not install writer credentials.
  `show` lists nothing when the configuration directory is missing; it
  doesn't create it. If the configuration directory itself is a dangling
  link, `show` reports an error. Use a directory outside the backup for
  restored files, exports and keys. If either the configuration directory
  or the catalog belongs to another user, export compares the output and key parents and
  their ancestors with the configuration directory by device and file number.
  It refuses a match, including a second mount of the directory itself.
  A separately mounted child cannot be recognized. As for `--temp-dir`,
  trust the chosen directories and their ancestors.
  If the two owners differ, stop backup commands and have the administrator
  determine who should own both before changing ownership.

  If backup files or directories are owned by root, stop backup commands and
  check which entries belong to this backup, including any hard links. Ask the
  administrator to return those entries to their intended owner with `chown`.
- **Local file modes:** a new configuration directory is `0700`. Except for
  the reader lock, new files in it are `0600` (a umask can only take more away):
  the catalog (SQLite gives its `-wal` and `-shm` the same mode), the
  writer lock, the publication state, the scratch, the logs of skipped
  files and the writer file.

  A missing reader lock (`NAME.read`) takes the catalog's owner and mode
  before publication, even under a stricter umask. The configuration
  filesystem must support publication without replacing an existing name:
  Linux and macOS try a no-replace rename and fall back to a hard link
  only when the system reports it unsupported with `ENOSYS` or `EINVAL`.
  Other errors, such as `EOPNOTSUPP`, fail the rename without trying a
  hard link. FreeBSD requires a hard link. This applies to `new` too.
  In a shared, writable directory without `NAME.read`,
  only the catalog owner or root can be the first reader. Have the
  owner run a command that opens the backup, such as `backup show`, first.
  Root can prepare the lock for another user. Readers still need access to
  the lock and SQLite's side files; matching modes alone do not ensure the
  same group. Never remove or replace a live lock. A kill can leave a
  temporary `.backup-reader-*` name, ignored by subsequent commands.

  The bundled SQLite normally gives new `-wal` and `-shm` files the catalog's ownership
  when running as root. This is SQLite's behavior, not a guarantee by
  `backup`: interruption or an ownership error can leave a sidecar owned
  by the reader. The owner makes the logs.
  Of the files that are there already, the
  logs of skipped files are tightened: a run (`NAME-skipped_files.log`) and a
  repair (`NAME-repair-skipped_files.log`) open theirs without following a
  link, take it only when it is a regular file of the catalog's owner,
  and give it mode `0600` through the open file before they write a
  path into it; anything else at that name stops the command before it
  writes there. A log of root's beside the catalog of another user is
  refused too, not tightened (that would leave the owner unable to run) nor
  given to the owner (in the owner's directory the name could be a hard link
  to another file of root's): remove it and run again.
  Everything else that is there keeps its mode: the configuration
  directory, the catalog, its `-wal` and `-shm`, the reader lock
  (`NAME.read`, made with the catalog's mode), the lock, the writer file and
  the publication state. The catalog is told, not changed: `new`,
  `run` and `recover` say once, on standard error (not with `-q`), when it
  can be read by other users: `NAME.db is readable by other users (mode
  0644) and holds every path in plain text: chmod 600 it, and chmod 700 its
  directory.` A configuration directory of mode `0700` keeps every file in
  it from other users, whatever the file's own mode.
- **What an export reveals:** an export you make (`backup export`). The
  tool writes it to the file you name and publishes none to a destination (a
  file you name inside one is there). It lists the tree with its names, paths and link
  targets as they are (whatever they spell, a destination's path included),
  sizes and times, but no content, keys or catalog record of a destination's
  address; sealed (the default), it shows the public backup ID and is readable by whoever holds its separate
  24-word export phrase. A plain export is readable by whoever has the file.
