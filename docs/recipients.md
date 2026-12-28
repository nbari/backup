# Recipients

How to let someone else, or a second phrase of your own, recover a backup.
See the [overview](../README.md) and the [command reference](commands.md).

A backup can have more than one recipient: at most 16, the founding one
(whose phrase `backup new` printed) included. Each recipient has a phrase
of their own, and any one of them can recover the backup's catalog from a
destination and restore its files alone, without anyone else's phrase.

A recipient is a co-owner of the backup, not a reader. Every recipient
holds the backup's catalog key and naming key: the founding phrase derives
them, and every other recipient gets them in a **slot** sealed to their
phrase. With their phrase a recipient can restore, recover, run the
backup, repair it, prune it, change its destinations, and add or remove
recipients. Nothing of it is read-only. The founding recipient differs in
two ways only: its public key is the backup's identity (it names the
backup's directory at every destination, and the key cache is bound to
it), and it cannot be removed.

## Adding a recipient

The recipient makes their phrase and their recipient string on their own
machine:

```bash
backup recipient --new
```

```text
Your recovery phrase is:

[ desert palm evil short another nasty minimum filter flame cake endorse cup ]
...
Write these words down and keep them off this machine. You need them to use this recipient's access.

backup-recipient-d1e0188067b7ed55bee3692582194ebf68814e1736f9e1873af08ba89cad484b1ce58186
Give this line to the owner of the backup. Keep your phrase offline; never type it on their machine.
```

`--new` makes a new 12-word phrase, prints it once, then prints its
recipient string. Without `--new`, `backup recipient` asks for a phrase
the recipient already has, on the terminal (it is not shown as it is
typed), and prints its recipient string. It needs no backup, no
configuration directory and no lock, and writes nothing. The recipient
string tells only the public key of the phrase, and carries a check that
catches a mistyped string. With `-q` the advice line is left out.

The owner adds the recipient by that string:

```bash
backup edit docs --add-recipient backup-recipient-d1e0188067b7ed55bee3692582194ebf68814e1736f9e1873af08ba89cad484b1ce58186
```

```text
Enter the recovery phrase of an active recipient of "docs" (yours, not the new recipient's):
Recipient added: backup-recipient-d1e0188067b7ed55bee3692582194ebf68814e1736f9e1873af08ba89cad484b1ce58186
A recipient is a co-owner of the backup: with their phrase and the reference below, they can recover and restore it, run it, and add or remove recipients.
Pack objects were not changed. The recipient can recover from a destination after a fresh catalog publication succeeds there (about 308.00 KiB). `backup run`, `backup verify --repair` or a live `backup prune` can publish it.
They keep their own phrase. Send them only this reference:
backup-ref-3c50845e3b76f3caaf258130eaa875108da404f3b610b7c1512254a2a39f34424420b284d1aa8eb0130f231cbecf3fbee8b21c0c
```

The phrase asked for is that of an active recipient (the founding one, or
another one that is active), never the new recipient's: it opens the pack
keys so that they can be wrapped to the new recipient. The phrase of a
recipient that is still being added or is being removed is refused, and so
is one that gives other keys than the key cache holds. The add works
under the backup's lock, so a `run` started meanwhile exits with status
75, as with any other writer. It does three things, each committed on its
own:

1. It makes the recipient's row, with the slot sealed to them, as being
   added. From then on a run wraps its new pack keys to that recipient
   too, but its heads do not carry the slot yet.
2. It wraps every live pack key to the recipient, 1,024 keys per
   transaction, and shows how many it has wrapped. No pack object is read
   or sent again: the wraps are rows of the catalog.
3. It makes the recipient active. Every destination is then owed a fresh
   publication, one that inherits no catalog piece from an earlier one,
   and a publication that was pending (sealed without the recipient) is
   given up.

An add that is stopped (killed, a power cut) keeps what it committed.
`backup edit NAME` lists the recipient as `(being added, unfinished: run
the same edit again)`, and the same command, with a phrase again, goes on
where it stopped: keys that already have a wrap for the recipient are
skipped.

The slot becomes available at each destination only after a fresh catalog
publication succeeds there. Use `backup run` or `backup verify --repair`
to publish it; a live `backup prune` can also publish it. A disk that is
away gets the slot after it is admitted and the publication succeeds.
Send the recipient only the backup reference. They keep their own phrase
and never need to share it with you.

`--add-recipient` and `--rm-recipient` are commands of their own: given
with another change of `edit`, or together, they are a usage error
(status 2). A backup has at most 16 recipients, counting those being added
or removed; a 17th is refused.

`backup edit NAME` with no change lists the recipients, each by its
recipient string and its state, and the backup reference:

```text
  Recipients:
  ├── backup-recipient-3c50845e3b76f3caaf258130eaa875108da404f3b610b7c1512254a2a39f34421fecdce3 (founding)
  └── backup-recipient-d1e0188067b7ed55bee3692582194ebf68814e1736f9e1873af08ba89cad484b1ce58186 (active)
  Reference: backup-ref-3c50845e3b76f3caaf258130eaa875108da404f3b610b7c1512254a2a39f34424420b284d1aa8eb0130f231cbecf3fbee8b21c0c
```

The reference is read from the key cache. Without the cache it says
`Reference: needs the key cache (run the backup once)`. `backup show`
prints the number of recipients of each backup (`Recipients: 2`).

## Recovering as a recipient

A recipient keeps, apart from any host of the backup:

- their phrase, offline;
- the backup reference (`backup-ref-...`) the owner gave them, which
  `backup edit NAME --add-recipient` and `backup edit NAME` print. It is
  not secret: it names the backup (its founding public key) and commits to
  its catalog key and naming key without telling them;
- a destination of the backup: a disk they can mount, or its S3 target
  (`s3://host/bucket/prefix`) and, for S3, an entry for that host in s3m's
  `config.yml` with keys that can read the bucket. Recovery and restore
  write nothing at a destination.

To recover, give the name to recover under, the destination and the
reference, then the phrase when it is asked for:

```bash
backup recover docs --from /tmp/recipients-demo/disk-b --reference backup-ref-3c50845e3b76f3caaf258130eaa875108da404f3b610b7c1512254a2a39f34424420b284d1aa8eb0130f231cbecf3fbee8b21c0c
```

```text
Enter the recovery phrase of a recipient of "docs":
About to install the catalog of "docs" from /tmp/recipients-demo/disk-b:
  catalog generation 2, latest version 2, completed 2026-12-19 18:08:00 UTC (by the backup host's clock)
  completed versions: 2
  other destinations on record:
    /tmp/recipients-demo/disk-a: newest head generation 2 (the same catalog)
Nothing here proves this is the newest catalog: a destination can show an older one.
If you noted a generation while the backup was healthy, recover with --at-least GENERATION.
Install it? Type yes to continue:
```

Before anything is installed, the recovery checks, in this order:

1. The reference: a recipient string given in its place, or a malformed
   reference, is refused before the phrase is asked for.
2. The head: the backup's directory at the destination is found from the
   founding public key in the reference, and its newest head (or the one
   of `--generation N`) is read. The phrase has to open one of the slots
   it carries. When none opens, recovery is refused:

   ```text
   Error: Head 1 at /tmp/recipients-demo/disk-b has no slot this phrase opens: it was published before this recipient was added, the recipient was removed, or this phrase is for a different backup. If the publication predates the add, a successful new publication there can help; running again will not help with a different backup's phrase
   ```

3. The keys: the catalog key and the naming key the slot gives have to be
   those the reference commits to. Otherwise: `The keys ... offers for
   this phrase do not match the reference: refusing (another backup's
   keys, or a destination that was tampered with)`. A slot can be sealed
   to a public key by anyone; only the reference tells the backup's own.
4. Then everything a founding recovery checks, with those keys: the
   marker, the head's tag (which covers every slot), the manifest and the
   pieces (whose key is wrapped to each active recipient), the assembled
   catalog, and that its public key is the one in the reference.
5. The recovered catalog has to list the recipient as active, with a slot
   that gives the same keys. Otherwise: `Head N names a catalog this
   phrase cannot open: ...`.
6. The witnesses are checked before the report and question. After the
   answer, they are checked again unless you chose `--generation`.
   With `--at-least` there is no question, but the second check still
   runs when no generation was specified. See
   [Recovering a backup](recovery.md) for the source rechecks.

The recovery installs the catalog and the same key cache a founding
recovery installs. `restore` then asks for the recipient's phrase, and the
backup can be run from there once the former host's scheduled runs are
stopped (a backup has one writer). The founding phrase is taken with
`--reference` too, and is then checked against the reference. Without
`--reference` the phrase is taken as the founding one: a recipient's phrase
is then refused, since the backup it would name is not at the
destination.

## Removing a recipient

```bash
backup edit docs --rm-recipient backup-recipient-d1e0188067b7ed55bee3692582194ebf68814e1736f9e1873af08ba89cad484b1ce58186
```

```text
Removed: backup-recipient-d1e0188067b7ed55bee3692582194ebf68814e1736f9e1873af08ba89cad484b1ce58186. It is no longer given new keys.
Newly sealed chunks and new catalogs are not sealed to that phrase. Reused pack keys and inherited catalog pieces can still be readable. Removing is not revocation: the recipient keeps what they could read before and the keys that authenticate catalogs. Use a new phrase for a separate backup with different keys.
```

No phrase is needed. The recipient is set as being removed, and from then
on no new pack key, catalog piece, manifest or head is sealed to it, and a
publication that was pending (sealed with its slot) is given up. Then its
wraps are deleted, 1,024 keys per transaction, and last its row. A removal
that is stopped goes on when the same command is given again. Removing a
recipient that is still being added abandons the add. The founding
recipient cannot be removed (its phrase is the backup's identity). A
removal owes no publication: the next run publishes as usual, and its
heads carry no slot for the removed recipient.

**Removing a recipient is not revocation.** It does not take back
anything the recipient could read, nor the keys they hold:

- They keep the catalog key and the naming key. With the catalog key they
  can still tag heads and catalogs that every other recipient's `recover`
  accepts (see [Security model](security.md)).
- They can still recover from heads published while they were active:
  those heads carry their slot, the catalogs those heads name are wrapped
  to them, and those catalogs hold a wrap of every live pack key of that
  time for them. A chunk sealed before the removal keeps its pack key when
  a repair or a prune copies it into another pack, so they can open that
  chunk wherever it goes. Anything they copied stays theirs: a catalog
  they recovered earlier still restores its versions from the destinations
  while the packs are there.
- What the removal does give: new pack keys are not wrapped to them, so
  chunks first sealed after it, and catalogs published after it, are not
  readable with their phrase. A catalog piece that a later publication
  inherits from an earlier one stays wrapped to them, but holds only pages
  of that earlier catalog.

A run never deletes a head. At each destination, `prune` checks the two
retained publications before deleting eligible older heads and counts a
head as removed only after it confirms deletion. It then sweeps old
catalog objects that no kept head needs. As long as a head with the
removed recipient's slot and the catalog objects it names are still
available, they can recover it with `--generation`. In the example above,
after the removal and one more run:

```bash
backup recover docs --from /tmp/recipients-demo/disk-a --reference backup-ref-3c50845e3b76f3caaf258130eaa875108da404f3b610b7c1512254a2a39f34424420b284d1aa8eb0130f231cbecf3fbee8b21c0c
```

```text
Error: Head 3 at /tmp/recipients-demo/disk-a has no slot this phrase opens: it was published before this recipient was added, the recipient was removed, or this phrase is for a different backup. If the publication predates the add, a successful new publication there can help; running again will not help with a different backup's phrase
```

while the same command with `--generation 2` installs the catalog of
generation 2.

To exclude someone from future backups, make a separate backup with a new
phrase (`backup new`) and run it. The new backup has different keys. If
you no longer need the old backup, remove it by hand: its files in the
configuration directory and what it holds at each destination. The old
keys still work on any copies the recipient made and on retained objects
they could read and can still fetch.

## Recipient commands

| Command | What it does |
|---|---|
| `backup recipient` | Asks for your phrase and prints its recipient string. Writes nothing. |
| `backup recipient --new` | Makes a new 12-word phrase, prints it once, then its recipient string. |
| `backup edit NAME --add-recipient RECIPIENT` | Adds a recipient by their string; asks for the phrase of an active recipient. Goes on with a stopped add. |
| `backup edit NAME --rm-recipient RECIPIENT` | Removes a recipient by their string; asks for no phrase. Not revocation. Goes on with a stopped removal. |
| `backup edit NAME` | Lists the recipients with their states, and the backup reference while the key cache is there. |
| `backup recover NAME --from DEST --reference REFERENCE` | Recovers as a recipient, with their own phrase. |
| `backup show` | Prints `Recipients: N` for each backup. |
