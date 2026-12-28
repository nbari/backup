# Issue 67: extended attributes and access control lists

Status: stage one records and checks attributes in unreleased catalog format 49,
the first step after the floor of 0.5.1. Restore below is the stage-two design.

## The first part

Regular files and directories only.

| System | Recorded and restored |
| --- | --- |
| Linux | `user.*`; POSIX access ACLs and default ACLs |
| macOS | plain attributes, resource forks up to the limits included |
| FreeBSD | the `user` namespace |

The README lists exclusions. Capabilities, visible ACLs of an unsupported kind,
other potentially user-set names, and failed reads get a count by kind and up
to four distinct escaped paths, never values. System-managed exclusions and
flags do not affect historical entries or cause a file to be reopened. Links
and special files are not queried. Each set names its source system and is
given only on that system. Giving capabilities would hand out privileges and
needs its own option.

Capture follows each system's name policy: `user.*` without `user.overlay.*`
on Linux, no system-private names on macOS. Encoding 1's stored name rule is
fixed: Linux accepts the two POSIX ACL names or `user.` with a nonempty suffix;
macOS and FreeBSD accept any nonempty name within the limits without NUL.
No system accepts repeated names. Restore need not give names outside its policy.

Limits for plain attributes: 64 KiB a value, 256 KiB and 256 names an entry.
What is over one is left out whole and told, never cut. Each ACL has its own
limit of 64 KiB, and one that does not fit is unknown, not absent. There
is no limit on all sets together that could stop a backup: a run tells when
they pass 256 MiB. A look asks for size before reading a value and stops
reading plain values once the budget is exhausted. In particular, an oversize
resource fork is not read; reading a fork that fits can update its access time.
The private scan database stores a set once by hash, comparing bytes on a hit.
Workers retain their slots until staging the set, with at most 32 MiB of encoded
sets on that path; the row queue carries only IDs. Recording reads and hashes
each scratch set once. On the way to a destination, verified publication
pieces over 1 MiB spill to scratch from the first byte. This does not cap the
catalog image: any long history can eventually exceed the publication size
limit, and logical prune does not shrink the image.

## Catalog

- `AttributeSets(set_id, hash UNIQUE, data)` holds one canonical, sorted,
  length-prefixed encoding with a format byte and the kind of system. A
  reader checks every length before it allocates. A hash on record is
  compared byte for byte before it is shared.
- `Entries.attrs_id`, nullable, and `Entries.attrs_state`: not looked at (all
  of format 48), complete, or incomplete. `attrs_missing` has bits for limits
  (1), refusal (2), instability or unconfirmed ACL (4), unsupported ACL kind
  (8), file capability (16), and other omitted names (32). `attrs_system` is
  Linux (1), macOS (2), or FreeBSD (3), and is NULL only if never looked at.
  No set with "complete" is a file without attributes. A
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
  stable look on a trusted volume, including stable omissions such as limits,
  unsupported kinds and capabilities, but not after refusal or instability.
  Only a full signature match may use it.
- The migration changes no other row. Raise `CATALOG_FORMAT` alone, append
  the step, `schema-49.sql` and the declared listing change (the new columns
  and `minimum_release:49`), as AGENTS.md says.
- Prune removes a set that no entry has, after its entry sweep and in the same
  transaction, by an index on `attrs_id`. It is a logical removal: older
  publications keep theirs until they are pruned.
- The shared catalog checker verifies references, encodings, system and state
  combinations, and that the names of a group are files. Capture and the checker
  both validate Linux ACL version, entry structure, ordered tags and IDs,
  permission bits, and required mask; the access ACL must agree with the mode.
  The default ACL governs inheritance and need not agree with the current mode.
  Recovery and verify use the checker.

## Scan

A file that is read has its attributes listed and read from the same
descriptor, inside the two looks that tell a torn read. A directory is asked
while the walk holds its checked descriptor. A file that is not read is opened
for its attributes only when a trusted full match does not supply `attrs_seen`.
It uses the content path's nonblocking, no-follow open, with named and descriptor
checks before and after. This has the same open-race exposure as a content read.
Nothing else is opened for its attributes.

- An unchanged, not racy signature keeps the recorded set on a trusted volume,
  regardless of `--ignore-ctime` or `--ignore-inode`. On untrusted volumes
  attributes are looked at each run. ZFS is not trusted: on FreeBSD
  a change of attributes does not move the change time of the file.
- The decision to use cached content stays that of 0.5.4. Attributes looked at
  apart are taken only from the file of the current listing, the same before
  and after. While the cache still has weak evidence in any ignored field,
  a found ACL is unknown: it may be another file's. A look that fails never
  costs the hit.
- On a failed look with a trusted, full match, the recorded attributes stay
  as they are and `attrs_seen` is clear. Without that evidence, failed ACLs
  are unknown; an older ACL is not current after a signature change.
  If no new look came and the recorded mode, owner or group changes, any
  previous access ACL becomes unknown and the entry gets no look credit.
  Entries carried under an unread root retain the old history as before.
- Linux probes both applicable POSIX ACL names apart from the ordinary list.
  No data or no support means absent; other errors mean unknown. An oversize
  list does not invalidate independently captured ACLs. For a listed Linux
  NFSv4 ACL, only a well-formed set of plain allow/deny entries for `OWNER@`,
  `GROUP@` and `EVERYONE@` with no inheritance, audit or alarm is mode-only:
  no ACL or omission is recorded for it. Other or unreadable NFSv4 ACLs,
  and listed rich or CIFS ACLs, are unknown. NFSv4 ACLs are not restored;
  stage two uses the recorded mode in the mode-only case and makes an entry
  private if its access ACL is unknown. FreeBSD selects the filesystem's ACL
  kind and does not count a mode-only access ACL.
- Each try lists names, reads values and ACLs, stats again, and asks for the
  ACLs once more. The bracket compares identity, mode, owner and group,
  ignoring directory size, link count and times. A file whose full stat moves
  needs matching plain attribute reads as well. Retry from a fresh baseline
  if these checks disagree or a listed value disappears, then report
  instability. A torn content read can keep its stable look when mode, owner
  and group agree with the entry, but gets no `attrs_seen` credit. A directory
  whose look disagrees with the recorded mode or ownership has an unknown
  access ACL even if the look found none. The racy rule covers changes after
  the look in the same clock tick.
- A run reports the count of current entries with anything missing, also
  when the entry was carried or reused without a look.
- Hard-link groups are told as in 0.5.4, by device and file number. Each name
  keeps its own look. A read shared within a run shares its attributes too.

ID mappings through mounts or user namespaces are not tracked. The same
signature and visible owner/group need not prove that a named ACL user or group
maps identically through two views. Use a consistent mapping to scan and restore.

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
   read back and must be what was asked. If ordinary values leave no space for
   the ACL, remove the ordinary values that can be replaced, give the ACL
   first, then give what still fits.
5. With no ACL (absent, or never looked at) the mode decides as in 0.5.4. With
   a recorded one that cannot be given, or an unknown one, the entry gets no
   ACL, its owner's bits and nothing for group and others, and no set-id bits.
   An ACL can deny as well as grant, so its mode alone says too much. This is
   told. Where the volume takes neither an ACL away nor a narrow mode, the file
   is refused as 0.5.4 refuses a wider mode, with the same override.
6. A default ACL that is unknown or refused is told: files made there later
   may get other rights than at the source.
7. Prepare existing directories by the mode test of 0.5.4. Without overwrite,
   add missing recorded attributes and ACLs; keep present ones and tell
   differences. Settle the mode as in 0.5.4 for state 0, absent ACLs on both
   sides, or a recorded ACL confirmed in place (owner-entry and mask changes
   alone do not distinguish it). Otherwise group and other bits are the
   intersection of the mode first found and the recorded mode, with no set-id
   for private or unknown access. A stopped restore can leave a directory
   owner-only or make a read-only directory owner-writable, as in 0.5.4.
   Running it again settles the directory. Overwrite writes ordinary
   attributes before the mode, removes extras for complete sets and makes
   unknown access private; state 0 leaves both ACLs alone either way.

   A directory not taken differs by mode and owner alone. It refuses children
   under the old mode test or when a readable access ACL grants more than the
   known record. Compare effective rights, including recorded named denials
   and the recorded owner's and owning group's rights. With no live ACL only
   the mode test of 0.5.4 applies. Unknown or unreadable ACLs also use that test.

An existing file is in place by the rules of 0.5.4, with attributes and ACL
compared only if the record looked. A missing value refused on a disposable
staged file for support, space, quota, size or permissions is not a difference.
It may give its content to missing
files, but is linked to another name only if its access and attributes are
those the restore would give. Names of a group that recorded different ones
are written apart, and told. The comparison is of metadata to be given, not
the recording state, originating system or omission flags in themselves.
An empty complete set and a legacy no-set record can share an inode.

An incomplete set applies captured plain attributes only; it is not evidence
that some other allowed name is absent. A complete set never proves that a
name outside the kept classes was absent.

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
