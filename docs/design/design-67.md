# Issue 67: extended attributes and access control lists

Status: design, no code yet. It needs catalog format 49, the first step after
the floor of 0.5.1.

## The first part

Regular files and directories only.

| System | Recorded and restored |
| --- | --- |
| Linux | `user.*`; POSIX access ACLs and default ACLs |
| macOS | plain attributes, resource forks up to the limits included |
| FreeBSD | the `user` namespace |

Left out, listed in the README, and counted by a run where it sees one: file
capabilities, `trusted.*`, security labels, ACLs of macOS and FreeBSD, file
flags, attributes of links and special files, and attributes from another
system (each set names the kind of system it came from, and is given only on
that kind). File capabilities wait because giving one hands out privileges:
that needs its own option.

A name policy per system is applied when a set is captured, decoded and given:
`user.*` without `user.overlay.*` on Linux, no system-private names on macOS,
no invalid or repeated name anywhere.

Limits for plain attributes: 64 KiB a value, 256 KiB and 256 names an entry.
What is over one is left out whole and told, never cut. Each ACL has its own
limit of 64 KiB, and one that does not fit is unknown, not absent. There
is no limit on all sets together that could stop a backup: a run tells when
they pass 256 MiB. Values are read and written one set at a time.

## Catalog

- `AttributeSets(set_id, hash UNIQUE, data)` holds one canonical, sorted,
  length-prefixed encoding with a format byte and the kind of system. A
  reader checks every length before it allocates. A hash on record is
  compared byte for byte before it is shared.
- `Entries.attrs_id`, nullable, and `Entries.attrs_state`: not looked at (all
  of format 48), complete, partial (something was left out or could not be
  read) or unread. No set with "complete" is a file without attributes. A
  first look that finds none does not start a new entry by itself: the entry
  keeps "not looked at" and the look is in `StatCache.attrs_seen`. History
  then says less than it could for such a file, which costs a restore nothing:
  both give no attributes, and spares every backup a new row for every file.
- `Entries.access_acl` and `Entries.default_acl` (directories only), each
  absent, recorded or unknown. Recorded means it is in the set, unknown means
  it could not be read, was unstable, did not fit, or is of a kind not kept
  that the system tells of. After the migration both say "not looked at",
  which a restore treats as 0.5.4 does.
- `StatCache.attrs_seen`: whether this observation looked at the attributes.
  It is 0 after the migration and is not history. It is set only after a
  complete and stable look on a volume whose change time is trusted, and only
  a match of every field of the signature may use it.
- The migration changes no other row. Raise `CATALOG_FORMAT` alone, append
  the step, `schema-49.sql` and the declared listing change (the new columns
  and `minimum_release:49`), as AGENTS.md says.
- Prune removes a set that no entry has, after its entry sweep and in the same
  transaction, by an index on `attrs_id`. It is a logical removal: older
  publications keep theirs until they are pruned.
- The shared catalog checker verifies references and encodings, and that the
  names of a group are files. Recovery and verify use it.

## Scan

A file that is read has its attributes listed and read from the same
descriptor, inside the two looks that tell a torn read. A directory is asked
while the walk holds its checked descriptor. A file that is not read is opened
for its attributes only when `attrs_seen` is 0: from its directory, without
following a link, and only if it is the file of the cached signature before
and after. Nothing else is opened for its attributes.

- An unchanged, not racy signature keeps the recorded set. Where the change
  time is left out or not trusted (`--ignore-ctime`, FAT, exFAT, network
  mounts), a set is never carried: the attributes are read each run.
- The decision to use cached content stays that of 0.5.4. Attributes looked at
  apart are taken only from the file of the current listing, the same before
  and after. If the match with the cache left out a field, a found ACL is
  unknown: it may be another file's. A look that fails never costs the hit.
- Attributes that cannot be read, or that change during two tries, are told.
  Plain ones are left out. An ACL is then unknown. An older ACL is
  never recorded as the present one. `attrs_seen` stays 0. An entry the run
  could not look at at all is carried as a whole, as today.
- Hard-link groups are told as in 0.5.4, by device and file number. Each name
  keeps its own look. A read shared within a run shares its attributes too.

**A change in attributes alone reads the file again.** The issue asks for the
opposite, but a rewritten file whose modification time was put back looks the
same: equal size and time, another change time. The chunks are found on
record, so nothing is packed again if every destination holds them.

## Restore

**The promise:** on an entry the restore creates, nobody but its owner and root
gets access that the source did not record for them: the mode, or the access
ACL where there was one. Where the ACL cannot be given, nobody else gets any.
An ACL that lets a named user in lets them in again, as it did there. The restorer holds the phrase and can read
everything; an owner can always change the mode of a file of theirs. Numeric
users and groups are taken to mean the same people, as for owners today.

A restore never holds back a file for its ACL. It gives it privately and tells.

0. An entry that the version carried because the run could not look at it (at
   or below one of its unread roots) has a recorded ACL taken as unknown: it
   may have been revoked since. One never looked at stays as in 0.5.4. An earlier version that saw it
   gives it.
1. The staging directory gets no ACL from the directory it is made in: on
   Linux the access and default ACLs are removed and read back before anything
   is made in it. A volume without them has nothing to remove.
2. A new directory on Linux loses its inherited access and default ACLs before anything is
   made in it, stays private until it is settled, and gets its recorded default
   ACL only then.
3. A staged file gets its content, plain attributes, owner and group; then an
   inherited access ACL is removed.
4. A recorded access ACL is given only if owner and group are the recorded ones
   as read back, and only on Linux. The mode is given with it, and both are
   read back and must be what was asked.
5. With no ACL (absent, or never looked at) the mode decides as in 0.5.4. With
   a recorded one that cannot be given, or an unknown one, the entry gets no
   ACL, its owner's bits and nothing for group and others, and no set-id bits.
   An ACL can deny as well as grant, so its mode alone says too much. This is
   told. Where the volume takes neither an ACL away nor a narrow mode, the file
   is refused as 0.5.4 refuses a wider mode, with the same override.
6. A default ACL that is unknown or refused is told: files made there later
   may get other rights than at the source.
7. Existing directories are prepared, settled, kept or refused by the rules of
   0.5.4. An ACL that gives more than the recorded access counts as a wider
   mode there. Attributes are given only where that settling happens.

An existing file is in place by the rules of 0.5.4. A difference in attributes
or ACL is told; `--overwrite` corrects it. It may give its content to missing
files, but is linked to another name only if its access and attributes are
those the restore would give. Names of a group that recorded different ones
are written apart, and told.

Entries never looked at (format 48) are restored as in 0.5.4, except that an
inherited ACL no longer adds to them on Linux (steps 1 to 3).

Limits that are those of 0.5.4 and stay: ACLs that macOS and FreeBSD
directories hand down, existing directories, and servers that map owners or
keep their own ACLs. The README says so.

## Export

Nothing of the attributes is exported in this part, neither names nor values:
both can hold what the owner would not expect in a file made for browsing.
`inventory` classifies the new table and columns as left out. `EXPORT_FORMAT`
stays.

## For the owner

- The scope above: capabilities and the ACLs of macOS and FreeBSD later.
- A file whose ACL cannot be given becomes private to its owner instead of
  taking its recorded mode.
- A change in attributes alone reads the file again (see Scan), against the
  wish of the issue.
- Attribute values are stored in the catalog, sealed at the destinations like
  the names, and in clear in the local catalog (0600), like the names.

## Names macOS gives by itself

`com.apple.provenance` is put on files by the system and cannot be set by a
restore. The name policy leaves it out without counting it, or the first run
would write a new entry for a great many files. A test on macOS in CI lists
what a plain new file carries.

## Tests

- The full chain from both frozen fixtures as AGENTS.md describes it,
  including `upgrade::working`, with every row compared.
- First run after the migration: no read of content, no new entry for a file
  without attributes, one for a file with some; the second run opens nothing.
- Round trip of files and directories on Linux, and of attributes on macOS in
  CI; FreeBSD by hand.
- Access tried as another user, not only read back: a denied user, a named
  group, a mask, an inherited default ACL in the target, the staging and a new
  directory; owner or group not given; a volume without ACLs; an unknown ACL.
- Revoked at the source and unreadable at the next run: not given again.
- Change during the read, too large, too many, malformed sets in a sealed
  catalog, a hard-link group in disagreement.
- Measured: 1,000,000 files without attributes, first and second run; 100,000
  distinct sets, publication, prune and recovery.
