# Restore and Export

## Restore

`restore --from` selects from the checked private publication shared with
`view --from`. Directory restore protects the configuration directory, its
catalog, locks, `NAME.writer` and `.NAME.tmp.writer` by path
and by file identity, the sidecars beside the resolved
catalog, the scratch catalog directory, and the recorded disk destinations.
It also protects the current path of the selected destination. If a recorded
path cannot be looked up, directory restore refuses and suggests `--stdout`
or another account. Restore plans reads against the selected destination alone
and keeps the confirmed image for all pack reads.

`restore --stdout` requires an exact regular-file target. It pages the file's
manifest in sequence, tries counted copies first, and uses session wraps and the same encoding
digest and authenticated chunk opener as directory restore. Location pages
for standard output and indirect attributes include only present packs.
Standard output checks file length and the keyed content digest before
emitting the final chunk. A
bounded channel feeds the verified chunks to a writer thread so Ctrl-C can
release the catalog and scratch while output is blocked. A failed chunk or
stdout write returns an incomplete-output error. Streaming from a local
catalog uses no scratch.


`restore` (`src/engine/restore`) opens the catalog read-only and shares its
reader lock. It
resolves the version and the files before the recovery words are asked for, and
checks that they are of an active recipient before fetching a pack range or
creating output. Each pack key is the session key, opened from that
recipient's session wrap with its words and the wrap secret, derived with the
key ident; each encoding is checked by extent and hash before AEAD, then by
length and keyed chunk ID. A complete restore from a catalog admitted by its
tag while a head signature failed exits with status 5. The indexed plan groups chunks by pack in the scratch database and avoids SQLite temporary b-trees.
Restore streams a whole pack when it needs more than half, or merges nearby
ranges of whole 256 KiB blocks otherwise. After an incomplete or damaged read
the blocks around each missing encoding are read once more on the same
source; at a pack cut short, only as far as the object goes. The restore queue ranks counted locations by destination before pack
priority, moving failed connections behind reachable destinations. Off-record
reads follow the counted locations. Restore checks each encoding digest and
chunk id, sets the staged file to its full length and skips writes for zero
chunks. It keeps up to 16 staged files open and reopens them by their recorded
identities. There can be one parked staged file per distinct content still in
progress, up to the number of distinct contents selected. An interrupted
restore can leave these private staging directories behind.
Try every known location, including for a chunk listed in `LostChunks`. If the
file cannot be made, leave it unwritten, omit any unrecoverable attribute,
report the affected paths and continue with a partial-restore exit status.
Do not mistake a missing location for an accepted loss. Validate size for all
forms: empty, one verified chunk, or the ordered whole-content digest.
When an unfinished restore sees a newer catalog, it keeps its open sources by
marker identity and kind, and tries only newly recorded copy rows. It trusts
the marker identities in the catalog it opens without reading markers again.
A destination renamed or replaced during a restore can make a file
fail authentication, but cannot yield wrong content. Local and authenticated
replans share a limit of three. It considers open sources' newest heads first
and keeps trying an image that adds no work within that limit. A lost staged
seed deliberately replays its counted and retiring readers. Holder attempts,
off-record attempts and their copy fingerprints live in scratch; the catalog
snapshot is released before destination reads. A replan keeps locations for
completed chunks of unfinished files so a lost seed can replay them. Rebasing
clears the numeric pack key cache before keys from the new image are used. A
replan opens the newest head of each open source with the reader's credential
and rebuilds its images into private scratch.
The staged file is published after a sequential read matches its keyed hash
to the content id. Other files of that content are copied from it and checked
again. Entries are written only through `restore::output` (`Output::stage`, `Staged::publish`,
`prepare_directory`, `make_special`, `settle_directory_metadata`; a file is made,
filled and given its attributes in a private directory of the restore in its
own directory (`Output::staging_in`, removed before directories are settled),
and a temporary file that is not published is removed), which works relative to the opened
`--into` directory, never follows a link below it, never writes into a
directory of the backup or replaces a link that leads to one (known by device
and file number), and never replaces what exists unless `--overwrite` is given
(then a file, a link, or a pipe where a pipe is recorded, by a rename).
If a resource fork fails to write or fails read-back, restore requires
confirmed removal of the fork before placing the staged file.
Without it, a file, a link or a pipe is put in place by a rename that does
not replace (`renameat_with` and `NOREPLACE` on Linux and macOS), or by a
hard link and the removal of the temporary name where the system (FreeBSD)
or the filesystem has no such rename (`Output::put_in_place`); that
fallback, and on every system the link in the staging that gives a file
another name of its set (`Output::link`), can leave a second name of a file
when a restore is killed.
Without it, nothing that exists is changed (its content, mode, owner,
modification time and names), but a selected directory of the restorer's
own (root: the recorded owner's or root's), which is settled like one the
restore made; an existing `--into` that stands for the source `/` is used
as it is and never settled. Reading a file to compare it can move its
access time, linking a missing name of a set to the file there moves that
file's link count and change time, and making or removing entries moves a
directory's times. A file, a link or a pipe that exists is in place only
when it already is what the restore would have made there
(`restore::existing`, `as_restored`, the time to the nanosecond): its
attributes as a restore gives them and, for a file, its number of names
those of its set among the selected names that lead to it, then its
content read (again, `LOOKS`, if it changes meanwhile: UFS moves a change time
by itself) from a descriptor opened (by name, without following a
link, with `O_NONBLOCK`, without taking a terminal) and checked to be the
regular file looked at, and compared by the keyed digest
(`Output::examine`, `Output::keep`); it is used for the other names of its
content, so its body is read locally. Restore checks a native large
attribute against the stored keyed identity before fetching its chunks.
Anything else, a file the restorer
may not read included, is left alone and reported. The tree below
`--into` has to stay as it is while a restore runs: the restore holds
descriptors, not the way to them, so a directory another user moves
elsewhere takes what is restored into it along, and a restore into a
directory others can write is not protected against them.

The output records reached directory identities and byte paths in the
restore's private scratch, in SQLite with a bounded page cache. Small
selections without regular files can keep the queue in memory. Once restored
entries are in place and staging names are removed, it reopens and syncs
those directories in reverse path order, checking identities. Lost or
replaced directories are reported with other failed paths. It also syncs
`--into`, its direct parent where readable, and the held parents of directories
created above it, deepest first. A repeat restore includes the directories
of entries it accepts in place because a stopped restore could have left
those names unsynced. Final metadata changes are flushed in bounded batches
using the descriptors used to apply them.

The selected entries keep attribute-set IDs and digests, not payloads. The
original catalog supplies one bounded, checked set at a time; a replan
changes copy locations, not the metadata selected for output. Under an unread
root of the chosen version, a recorded ACL is not trusted. The authenticated
recovery reader already checks the sets against the authenticated images,
and the restore scratch database does not copy them.

An attribute value larger than 64 KiB is stored as content. The set hash
covers the big-endian item framing and the indirect content identities in
item order. Restore keeps those bindings across replans. An unread indirect
value can trigger the same bounded catalog refresh as an unread file body,
including when the selection has only directories. The catalog set limit is
8 MiB, with only framing counted for indirect items. Restore verifies each
indirect value into private scratch and uses bounded positional I/O for macOS
resource forks. Restore lists unreadable stored sets by path and indirect
values it could not read, apply or verify by path and item, including when
the file body was restored. Directory
settlement replaces the preparation attempt’s list after it successfully
loads the set. Exit status 4 also applies when the chunks restore could not
read for a file are all recorded as accepted losses. With `--stdout`, it
applies when the chunk that stops the stream has an accepted loss.
Each unreadable indirect value reports whether its unresolved chunks include
accepted loss, newly missing data, or both.

`restore::metadata` gives ordinary attributes on the source system only.
Incomplete sets do not prove that other names were absent. New entries and
private staging directories discard inherited ACLs, and a parked stage is
checked again before use. A directory's default POSIX ACL is given at
settlement. The POSIX path applies the ACL and mode before the modification
time. A refused POSIX access ACL can use the owning group's permissions
limited by its mask.
NFSv4 and macOS lists are compared by kind and stored bytes. Restore keeps
these entries private while giving ordinary attributes, ownership and times.
It installs the list next. NFSv4 sets the mode with the list, and macOS sets
the mode after verifying the list. Restore checks the list, mode, owner and
group together. On NFS the server decides which lists it keeps. If the list
comes back with different bytes, restore closes the mode and clears the list, and
reports the private fallback. `--wider-modes` cannot waive that fallback.
A macOS deny of deletion moves list and mode application to just after the
temporary name disappears, through the held descriptor in the same blocking
call. After publication by hard link, restore removes the temporary name
first. A failed removal leaves the file private and is reported. These files
are kept apart from their hard-link names. A macOS list that denies adding
entries or deleting children blocks staging and ownership probes in its
directory, including `--into`, when the kernel (`faccessat` with the extended
rights) says that it binds the restorer. Such a list is withheld if a stage remains.
If pathconf reports that a macOS volume has no extended security, a repeat
accepts the private file and reports the omitted list once. A volume with
ACL support may leave a private file that the repeat reports as different.

When the record looked, repeat comparisons include the ordinary attributes
and access ACL, along with mode, owner, group, time, selected link count,
length and content. Differing files are left alone and replaced only with
`--overwrite`. On a volume that refuses ordinary attribute writes for
support, space, quota, size or permissions, an otherwise matching file is accepted and
the omission is told. A disposable stage on the same volume can replay the
attribute writes; the existing file is never changed for this check. In files,
new directories and overwritten ones, POSIX ACLs take priority when plain attributes
and ACLs cannot both fit.

Without `--overwrite`, the POSIX path fills missing directory attributes
and ACLs and keeps existing ones. A kept or unconfirmed access ACL
limits group and other bits to the intersection of found and recorded modes.
Where the record had, or may have had, an access ACL that is not on the entry
(carried, unknown, unreadable, of another system), `mode_without_acl` leaves
only the owner's bits, for an entry that is new, filled or overwritten alike. If
it gives anybody more than the record, it is kept but closed to all but the
owner, from preparation on. Who is in which group is not known, so a named user
or group counts as a member of all that could matter.
Directory metadata that could not be loaded at all (`Metadata::unloaded`) may
have had an access ACL, whatever the record says, and gets the same rule, also
for a directory above the selection. `prepare_directory` is the one place that
resolves it. A record without extended metadata is loaded and keeps its mode.
Private or unknown access gets no set-id bits. An ACL changed only in the
owner entry or mask takes the recorded mode again. Preparation checks the
directory's mode. A stopped restore can leave a directory owner-only or owner-writable
if read-only; another run settles it. Overwrite writes attributes before the
mode, clears extras for complete sets and makes unknown access private. When
attributes were not captured (`attrs_capture` 0), restore applies the
recorded mode and keeps existing POSIX ACLs.

Directories kept as they are, including ancestors of a scoped selection,
use mode and ownership checks for status; attributes and ACL
differences are notices. A readable access ACL is a further
refusal only if it grants more effective access through the mask than a known
recorded ACL or the recorded mode for known absence. Compare named users and
groups, the owner, the owning group and others, honoring recorded named
denials. Never-read ACLs use only the mode check. A lost, unknown or
unsupported one counts as owner-only there. A refusal due to ACL grants says so.
An existing NFSv4 or macOS list with the recorded bytes, owner and group is
kept without `--overwrite`. macOS checks the mode separately. A different
whole list refuses admission. A macOS list of denials is treated as absent
for admission and kept as a difference. A missing recorded list still
requires private access. A selected, owned directory that keeps its list
fills missing ordinary attributes and gets its time after its children.
Restore leaves the mode of a kept NFSv4 list alone. Overwrite compares the
existing list before taking it away for settlement.

Flag masks belong to the selected version's system. Restore reads and
updates them through held descriptors after the other metadata. A new
hard-linked inode gets flags after its last name. A matching inode from an
earlier run can supply missing names. Its provenance is unknown once the
stage is gone, so it keeps its flags. A selected, owned directory gets flags
after its children and staging are settled, provided its current flags allow
writes. No-unlink on a directory protects its name and permits staging inside.
Restore reads back flag writes and reports omissions by name. Flag
differences alone leave matching entries in place and keep the restore complete.

A shared inode requires the same content and metadata to be given. Metadata
can match even if recorded differently (uncaptured attributes and a complete
empty set can match). Names with conflicting metadata can still copy the
verified content. Notices distinguish left alone, corrected, could not be
given, unread after a retry, and invalid. Restore lists each stored
attribute it could not apply with its escaped path, type and name. Inline
attribute refusals leave the exit status unchanged. Unread attribute sets
or unread or unapplied large values make the restore incomplete. The
summary includes up to four escaped paths per kind of notice.

## Export

`export` (`src/engine/export`) writes a browse-only copy of a backup's history:
a new SQLite file with a schema and a format number of its own (`build`),
made from one snapshot of the catalog. It opens the catalog with
`open_to_read` (the shared reader lock, no writer lock: an ordinary run goes
on; 1 with rollback advice when its first read still finds a hot journal,
75 when it reaches the reader lock while a writer that recovered a journal
holds it exclusively; neither creates the export) and builds the export in a
private scratch directory through `open_work`, in one transaction, reading
the entries in the unique directory, name and starting version key order,
with end lookups by entry ID and no temporary b-tree (its plan test). Only columns `inventory` marks exported go
in: no key, wrap, content or chunk id, pack name, marker identity,
namespace, owner, inode or device number, and nothing of what the catalog
records of a destination's address (a destination is its number and kind,
with its pack totals in a full export and 0 in a one-version one). The
names, paths and link targets of the user's files are exported as they are
(whatever they spell, a destination's path included), as bytes with
`escaped_path`'s spelling beside those that differ; the warning and the
`docs/exporting.md` say so, and what sizes and times tell. The inventory test reads
`pragma_table_xinfo`, generated columns included. The output (and a key
file the export makes) is `export::made::Made`: made through a descriptor
of its directory, new, given mode 0600 whatever the umask, never replacing what exists, synced with
that directory, and on a failure removed only through it after the name's
device and file number match the file still held open (a name that leads
elsewhere is left and reported; the window between that check and the
unlink is documented there). A key made for the export is given through the
caller's `give_key`, inside the engine, so a key that cannot be given
removes the export by the same rule. By default the export recipient is derived from an independent
24-word phrase (`ViewKey`, `format1::words`), printed once or kept in an
owner-only key file. Do not reuse backup words. For every sealing, draw a
fresh export ID and data key. The `backupX\0` header carries format and suite
(both 1), public backup ID, export ID and the X-Wing HPKE key wrap. The
sealed stream is bound to the two IDs and contains the compressed, padded
export database. The wrap provides confidentiality, not author authentication:
anyone with the recipient public key can create an envelope for it.

`unseal` creates the output without replacing anything. `seal::open_file`
authenticates and decompresses to anonymous staging beside it; both the frame
and decompressed database are bounded at 1 TiB. Check the SQLite export marks
before copying into the output and syncing it. Do not treat those marks as
schema validation or a signature. Normal failures discard the output by the
same identity check as `export`; interruption may leave a partial file. An
export is never a recovery input or a substitute for a checked archive image.
