# Recipients

A backup has one founder and at most 15 added people. Each person has their
own **24 words**. Never ask for someone else's words, type them on their
machine, or send them over a chat or command line.

## Adding a recipient

On their own machine the person runs `backup recipient --new` in a private
terminal, records the words offline, and sends the owner only the entire
`backup-recipient-1…` line. `backup recipient` without `--new` derives that
line from an existing phrase. The line is a public key, not a grant.

`backup recipient` shows the person the fingerprint of the line, and
`backup edit NAME --add-recipient LINE` shows it to you before it asks for your
words. Check with the person through a separate channel that both are the same,
and press Ctrl-C if they are not.
`backup edit NAME --add-recipient LINE` grants **co-owner** authority; it is
not a command for adding a read-only user, and no other command adds one yet.
The format also knows a second role: a **reader** can open catalogs and restore; a **co-owner** can also authorize
publications in their term. Grant write authority only to someone you trust
with the backup. These roles are independent of the permissions on a bucket
or disk.

Access to the stored data is granted per *session*, not by uploading files
again. Until every required session has a wrap for this recipient and their
slot has been activated, an addition is pending. The first successful
publication with that slot grants access at that destination. The edit tries
every destination and reports which received the new catalog. A disk that was
away does not acquire the grant until it receives such a publication; run the
backup when it is connected.

## Recovering as a recipient

Get the owner's public `backup-ref-1…` reference and access to a destination
holding the version you need. The reference identifies the backup, not its
latest catalog or its storage account. Use the **whole** reference:

```sh
backup restore mybackup --from /mnt/backup --reference "$reference" --into ~/restored
```

Enter your own words at the prompt. The signed head identifies the manifest;
your slot and session wraps give access to the catalog and files. A missing
slot is not an invitation to accept another catalog silently. Keep a catalog
code recorded while the backup is healthy for exact selection. For a writer
handoff, see [Recovering a backup](recovery.md). Do not run two writers.

## Removing a recipient

The founder cannot be removed. Removing an added reader rotates the epoch;
removing a co-owner requires a new certified writer term. The open session
ends. The new manifest includes slots only for the people who remain. Newly
stored chunks use a new session; existing packs need not be rewritten.
The edit publishes immediately and reports each destination. If the recipient
is listed as being removed, repeat the same edit when the missing destination
is connected; this publishes again without rotating the term or epoch twice.
Until then `backup status` shows a publication owed there, and `backup verify`
says that its newest catalog is from before the removal and may still open for
that person, and exits 1. A run or `backup verify --repair` with the
destination in reach publishes it as well.
A detached destination does not keep the recipient on the list. It gets the
current catalog when it is taken back.
A refused destination makes the edit fail even if another accepted the change.

After a change of the writer term (a removed co-owner, or a recovery with the
founding words) prune needs the recovery words until the destination has two
publications of the new term: run the backup twice, or prune once at a
terminal. This matters for a scheduled `prune --yes`.

**Removal cannot take back access already granted.** A former recipient can
still use their earlier catalogs and wraps to open data that was readable
then, including unchanged encodings copied into other packs, and can keep
anything they copied. A disk that missed the change still has its previous
publication. Do not promise that pruning a head erases someone else's copy.

## Recipient commands

See the [command reference](commands.md#backup-recipient) for the installed
interface, and the [security model](security.md) for how a signing credential
differs from the phrase needed to open a session for restore.
