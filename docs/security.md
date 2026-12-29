# Security model

What each key can do, and what a stolen one gives away.
See the [overview](../README.md) and the [command reference](commands.md).

We know of no independent audit of the program or of the way it uses encryption.
To report a security problem in private, follow the
[security policy](../.github/SECURITY.md).

Backups are designed around an untrusted remote store: the backup host holds
the public key and the cached naming and catalog keys. It never stores the
content-decryption (private) key, and with a usable key cache a run does not
need it. A command that makes or takes a recovery phrase has the private key
in memory while it works. `new` and `recipient --new` make and print a
phrase. `recipient`, `restore`, `recover`, `view --from` and
`edit --add-recipient` ask for one.
A command that needs the key cache asks when the cache is missing, and
`prune` can also ask when it has to open the manifest of a locked head. A
host that somebody else controls at that moment can read the phrase.

- **Recovery root:** a 12-word BIP-39 mnemonic. Three independent keys are
  derived from it with HKDF-SHA256, each under a label of its own: the X25519
  recipient keypair, the naming key and the catalog key. The catalog stores
  the recipient's public key and the wrapped pack keys. The private key is
  derived transiently from the mnemonic.
- **Recipients:** every other recipient has a phrase of their own, from
  which the same labels derive their own X25519 keypair (their naming and
  catalog keys from it are not used). The catalog records each recipient's
  public key. Every pack key is wrapped to every recipient that is active
  or being added, and the key of each catalog piece and manifest is wrapped
  to every active recipient. Each recipient but the founding one has a
  **slot**: the backup's naming key and catalog key, each wrapped to that
  recipient's public key, kept in the catalog and carried in every head.
  So every recipient can restore, recover, run, repair, prune and change
  the recipients: each one is a co-owner, and nothing of it is read-only.
  A backup host still stores no private key, the founding one or any
  other; adding a recipient needs the phrase of an active one, because
  only a private key opens the pack keys that are wrapped again.
- **Backup reference:** `backup-ref-...`, the backup's founding public key
  and a 16-byte commitment to its naming key and catalog key. It is not
  secret. A recipient recovers with it: anyone can seal a slot to a public
  key, so a destination could offer a recipient other keys, and the
  reference is how the recovery tells the backup's own keys and refuses
  others. A recipient string (`backup-recipient-...`) is a public key with
  a check; it tells nothing else.
- **Removing a recipient is not revocation.** The removed recipient keeps
  the catalog key and the naming key, and can still open retained heads
  with their slot, the catalogs those heads name, every pack key wrapped
  to them then, and anything they copied.
  New pack keys are not wrapped to them, and catalogs published after the
  removal are not sealed to them, though reused pack keys and inherited
  catalog pieces can still be readable. A separate backup made with a
  new phrase has different keys; it does not invalidate old keys or
  copies. See [Removing a recipient](recipients.md#removing-a-recipient) for when
  `prune` removes old heads.
- **A recipient with write access to a destination** holds the catalog
  key, so it can publish there a head and catalog that the other
  recipients' fresh `recover` takes (a forged catalog at a higher
  generation), a head without another recipient's slot (that recipient
  cannot recover from it, and recovers with `--generation` or from another
  destination), or a head that makes the writer's runs refuse that
  destination. A writer trusts its own catalog over the destinations, so
  this does not change it. Recovery and restore write nothing at a
  destination, so give recipients who are not the writer credentials that
  can only read (an S3 key with `s3:GetObject` and `s3:ListBucket`, a
  read-only mount). Heads that a recipient can check but not make
  (signatures) are not implemented.
- **A holder of the routine S3 key** (without the catalog key) can read
  the heads and their slots, which open only for their recipients, and
  learns the number of recipients: a head is 146 bytes plus 186 per slot,
  and a catalog piece or manifest carries one wrap per active recipient.
  It cannot change, remove, add or reorder a slot in a head that
  authenticates (the head's tag covers every slot, and a head copied to
  another generation's name is refused). It can replace an existing head
  only where create-only is not enforced. Even with a create-only policy,
  it can take an unused future head name and block publication at that
  generation. A recovery from such a head is refused, never given other
  keys (the reference check). Trying an earlier generation with
  `--generation` or another destination helps only if a usable copy is
  still there.
- **Naming key:** keys the BLAKE3 content identifiers, so the ids stored in the
  catalog are opaque to anyone without it (no known-file confirmation, no
  cross-backup correlation).
- **Catalog key:** tags the destination marker and publication heads. A new
  machine with only the mnemonic can check the head and the manifest it
  names. The manifest gives the hashes of the pieces.
- **Key cache:** the naming key and the catalog key are cached in
  `<name>.wkey` (owner-only, never uploaded) so routine runs stay unattended.
  It is bound to the backup's public key, so the cache of another backup is
  refused. Deleting `<name>.wkey` forces a one-time mnemonic prompt, which
  doubles as a recovery-phrase self-test.
- **What stays plaintext (by design):** file paths and names in the local
  catalog, so the metadata can be browsed. Decrypting file contents requires
  the mnemonic.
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
  check still sends its S3 probes. Readers do not write a key cache.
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

  A run as root with 0.5.1 may have left `.NAME.publish` and its contents,
  `NAME.lock`, `NAME.read`, `NAME.wkey`, `.NAME.tmp.wkey` or disk directories
  and objects owned by root. Nothing is automatically given back. Stop backup commands, check
  which files and directories belong to this backup (including any hard
  links), and ask root to give those entries back to their intended owner
  with `chown`. Paths in messages are for display, not shell quoting.
- **Local file modes:** a new configuration directory is `0700`. Except for
  the reader lock, new files in it are `0600` (a umask can only take more away):
  the catalog (SQLite gives its `-wal` and `-shm` the same mode), the copy
  kept before a migration (`NAME.db.format-N`), the writer lock, the publication
  state, the scratch, the logs of skipped files and the key cache.

  A missing reader lock (`NAME.read`) takes the catalog's owner and mode
  before publication, even under a stricter umask. The configuration
  filesystem must support publication without replacing an existing name:
  Linux and macOS try a no-replace rename and fall back to a hard link
  only when the system reports it unsupported with `ENOSYS` or `EINVAL`.
  Other errors, such as `EOPNOTSUPP`, fail the rename without trying a
  hard link. FreeBSD requires a hard link. This applies to `new` too.
  In a legacy shared, writable directory without `NAME.read`,
  a non-owner other than root can no longer be the first reader. Have the
  owner run a command that opens the backup, such as `backup show`, first.
  Root can prepare the lock for another user. Readers still need access to
  the lock and SQLite's side files; matching modes alone do not ensure the
  same group. Never remove or replace a live lock. A kill can leave a
  temporary `.backup-reader-*` name, ignored by subsequent commands.

  The bundled SQLite normally gives new `-wal` and `-shm` files the catalog's ownership
  when running as root. This is SQLite's behavior, not a guarantee by
  `backup`: interruption or an ownership error can leave a sidecar owned
  by the reader. The owner makes the logs and any migration copy.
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
  (`NAME.read`, made with the catalog's mode), the lock, the key cache and
  the publication state (earlier releases made them with the umask,
  commonly `0755` and `0644`). The catalog is told, not changed: `new`,
  `run` and `recover` say once, on standard error (not with `-q`), when it
  can be read by other users: `NAME.db is readable by other users (mode
  0644) and holds every path in plain text: chmod 600 it, and chmod 700 its
  directory.` A configuration directory of mode `0700` keeps every file in
  it from other users, whatever the file's own mode.
- **What leaves the host:** only an export you make (`backup export`). The
  tool writes it to the file you name and publishes none to a destination (a
  file you name inside one is there). It lists the tree with its names, paths and link
  targets as they are (whatever they spell, a destination's path included),
  sizes and times, but no content, keys or catalog record of a destination's
  address; sealed (the default), it is readable by whoever holds its view key,
  plain by whoever has the file.
- **Limitation:** because `<name>.wkey` is a persistent plaintext cache, a local
  root user can read the naming key and de-anonymize the identifiers. With the
  catalog key and write access to a destination, whoever has the cache can
  also publish a false catalog there that passes every check of its
  authenticity. `run` and `verify --repair` refuse to write to a destination
  whose newest head is one they do not know of or a replacement of the one on
  record. `verify` reports it when it has a usable key cache to check the head
  with. A run that is not a dry run stops before it scans when no destination
  is left to write to and one of them holds such a newer head.
  A recovery on a new machine knows less. The version and the date that it
  shows come from the catalog it was offered, and so does the list of the
  other destinations it checks. If one of those holds a newer publication, or
  another one of the same generation, the recovery is refused; a false catalog
  can leave them out. If you suspect one, recover from a copy you trust, or
  give `--generation` a publication that you checked in another way and that is
  still whole: naming a generation skips the refusal for other publications at
  the other destinations.
  `--at-least` checks only the generation. With a code recorded while the
  backup was healthy, `--exactly` also checks which catalog was published at
  that generation, even if someone has the catalog key. A code recorded
  from an attacker's publication names that catalog. A code cannot keep a
  head from being pruned or prove anything about newer versions.
  Recipients who received the backup's catalog key keep it when they are
  removed.
  Content still needs the mnemonic to decrypt. Keyring/TPM-backed key storage is future work.

Primitives: X25519, ChaCha20-Poly1305 (AEAD), HKDF-SHA256, BLAKE3 (keyed), and
BIP-39. Keys, and the buffers that hold an opened frame or chunk, are wiped
from memory when they are dropped (`Zeroizing`); the buffers inside zstd, the
state of the keyed hash and the buffered readers and writers of the standard
library (an export and an unsealed file pass through one) are not.
