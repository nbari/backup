#!/usr/bin/env python3
# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
"""Create version 1 in a NEW directory; advance one version per invocation.

    drill-generate.py TREE 1 --seed 62 --mib 2 --small 32
    drill-generate.py TREE 2 --seed 62 --mib 2 --small 32

Use a private, quiescent workspace. Run as root only in the isolated
drill namespace on noexec,nosuid,nodev storage. Keep all options fixed.
The size is the incompressible payload alone (default DRILL_SIZE_GIB or 3).
If the volume refuses non-UTF-8 names, the fixture reports and leaves them out.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import os
import stat
import sys
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

MIB: Final = 1 << 20
SELF: Final = (os.geteuid(), os.getegid())
ROOT: Final = SELF[0] == 0
DEEP: Final = b"deep/" * 40 + b"leaf"
BYTE_NAME: Final = b"name-\xff"
ODD: Final = (b"-option", b"line\nbreak", br"name-\xff", b"empty")


class FixtureError(ValueError):
    """The requested fixture cannot be represented exactly."""


@dataclass(frozen=True)
class Scale:
    seed: int
    mib: int
    small: int

    def witness(self, version: int, byte_names: bool) -> bytes:
        return f"drill {self.seed} {self.mib} {self.small} v{version} bytes={int(byte_names)}\n".encode()


@dataclass(frozen=True)
class Entry:
    mode: int = stat.S_IFREG | 0o600
    size: int = 0
    changed: int = 1
    owner: tuple[int, int] = SELF
    target: bytes = b""
    original: bytes = b""

    @property
    def mtime(self) -> int:
        return 1_700_000_000_123_456_789 + self.changed * 1_000_000_001


def layout(scale: Scale, version: int, byte_names: bool) -> Mapping[bytes, Entry]:
    """The intended tree, including attributes checked on disk after writing."""
    v = str(version).encode()
    directory = Entry(stat.S_IFDIR | 0o700)
    linked = Entry(size=5)
    owner = (1001, 1002) if ROOT else SELF
    changing = (1002, 1001) if ROOT and version % 2 == 0 else owner
    entries = {
        b".": Entry(stat.S_IFDIR | 0o700, changed=version),
        b"empty-dir": Entry(stat.S_IFDIR | 0o700, owner=owner),
        b"read-only": Entry(stat.S_IFDIR | 0o555),
        b"read-only/child": Entry(size=6),
        b"sticky": Entry(stat.S_IFDIR | 0o1700),
        b"sub": Entry(stat.S_IFDIR | 0o2700, changed=version),
        b"small": directory,
        b"random-a": Entry(size=scale.mib * MIB // 2),
        b"random-b": Entry(size=scale.mib * MIB // 2),
        b"compressible": Entry(size=scale.mib * MIB // 16),
        b"sparse": Entry(size=scale.mib * MIB // 16),
        b"restricted": Entry(stat.S_IFREG | 0o400, 6, owner=owner),
        b"set-id": Entry(stat.S_IFREG | 0o6700, 4, owner=changing),
        b"pipe": Entry(stat.S_IFIFO | 0o640, owner=owner),
        b"relative": Entry(stat.S_IFLNK, target=b"sub"),
        b"absolute": Entry(stat.S_IFLNK, target=b"/outside/drill"),
        b"dangling": Entry(stat.S_IFLNK, target=b"missing\n\xff\\xff", owner=owner),
        b"current": Entry(stat.S_IFLNK, changed=version, target=b"rename-" + v),
        b"twin": linked,
        b"first": linked,
        b"second": linked,
        b"sub/first": Entry(size=5, original=b"first"),
        b"second-alias": Entry(size=5, original=b"second"),
        b"sub/alias-" + v: Entry(size=5, original=b"second" if version % 2 else b"first"),
        b"rename-" + v: Entry(size=4),
        b"delete-" + v: Entry(size=1, changed=version),
        b"edit": Entry(size=8, changed=version),
        b"log": Entry(size=2 * version, changed=version),
        b"revert": Entry(size=1, changed=version),
        b"permissions": Entry(stat.S_IFREG | (0o640 if version % 2 else 0o400)),
        b"version": Entry(size=len(scale.witness(version, byte_names)), changed=version),
        DEEP: Entry(size=4),
    }
    parent = os.path.dirname(DEEP)
    while parent:
        entries[parent] = directory
        parent = os.path.dirname(parent)
    for name in ODD:
        entries[name] = Entry()
    if byte_names:
        entries[BYTE_NAME] = Entry()
    for i in range(scale.small):
        entries[b"small/%06d" % i] = Entry(size=64)
    return entries


def verify(entries: Mapping[bytes, Entry]) -> None:
    """Reject silent narrowing and any unexpected names or outside links."""
    links = Counter(entry.original or name for name, entry in entries.items())
    found = {b"."}
    for name in sorted(entries):
        entry = entries[name]
        info = os.lstat(name)
        # Some systems apply umask to a new link's own mode.
        mode = stat.S_IFMT(info.st_mode) if stat.S_ISLNK(entry.mode) else info.st_mode
        actual = (mode, (info.st_uid, info.st_gid), info.st_mtime_ns)
        wanted = (entry.mode, entry.owner, entry.mtime)
        if actual != wanted:
            raise FixtureError(f"{name!r}: expected {wanted}, got {actual}")
        if stat.S_ISDIR(entry.mode):
            found.update(os.path.normpath(os.path.join(name, child)) for child in os.listdir(name))
        if entry.target and os.readlink(name) != entry.target:
            raise FixtureError(f"{name!r}: wrong link bytes")
        if stat.S_ISREG(entry.mode):
            original = entry.original or name
            if info.st_size != entry.size or info.st_nlink != links[original]:
                raise FixtureError(f"{name!r}: wrong size or link count")
            if entry.original and not os.path.samestat(info, os.lstat(original)):
                raise FixtureError(f"{name!r}: not linked to {original!r}")
    if found != entries.keys():
        raise FixtureError(f"unexpected paths: {found ^ entries.keys()!r}")


def create(scale: Scale) -> None:
    for directory in (b"empty-dir", b"read-only", b"sticky", b"sub", b"small"):
        os.mkdir(directory)
    os.makedirs(os.path.dirname(DEEP))
    prefix = str(scale.seed).encode() + b":"
    for name in (b"random-a", b"random-b"):
        with open(name, "xb") as stream:
            for i in range(scale.mib):
                stream.write(hashlib.shake_256(prefix + name + str(i).encode()).digest(MIB // 2))
    with open(b"compressible", "xb") as stream:
        for _ in range(scale.mib):
            stream.write(b"line of fixture\n" * 4096)
    with open(b"sparse", "xb") as stream:
        stream.write(b"head")
        stream.seek(scale.mib * MIB // 16 - 4)
        stream.write(b"tail")
    for i in range(scale.small):
        with open(b"small/%06d" % i, "xb") as stream:
            stream.write(hashlib.sha512(prefix + str(i).encode()).digest())
    files = {DEEP: b"deep", b"first": b"twins", b"second": b"twins", b"twin": b"twins",
             b"read-only/child": b"filled",
             b"set-id": b"data", b"restricted": b"secret", b"permissions": b"",
             b"rename-1": b"move", b"edit": b"version1"}
    for name in ODD:
        files[name] = b""
    for name, data in files.items():
        with open(name, "xb") as stream:
            stream.write(data)
    os.mkfifo(b"pipe")


def advance(scale: Scale, version: int, byte_names: bool) -> None:
    entries = layout(scale, version, byte_names)
    v = str(version).encode()
    if version == 1:
        create(scale)
    else:
        previous = version - 1
        verify(layout(scale, previous, byte_names))
        with open(b"version", "rb") as stream:
            if stream.read() != scale.witness(previous, byte_names):
                raise FixtureError("wrong seed, scale or previous version")
        old = str(previous).encode()
        os.unlink(b"delete-" + old)
        os.unlink(b"sub/alias-" + old)
        os.unlink(b"current")
        os.rename(b"rename-" + old, b"rename-" + v)
        with open(b"edit", "r+b") as stream:
            stream.seek(7)
            stream.write(v)
    with open(b"delete-" + v, "xb") as stream:
        stream.write(v)
    with open(b"log", "ab") as stream:
        stream.write(v + b"\n")
    with open(b"revert", "wb") as stream:
        stream.write(b"1" if version % 2 else v)
    with open(b"version", "wb") as stream:
        stream.write(scale.witness(version, byte_names))

    for name, entry in entries.items():
        if entry.target and entry.changed == version:
            os.symlink(entry.target, name)
        if entry.original and (version == 1 or name.startswith(b"sub/alias-")):
            os.link(entry.original, name)

    # Ownership can clear set-id. Set modes last and settle directories
    # only after creating all children. Aliases share their original's stat.
    for name, entry in entries.items():
        if entry.original:
            continue
        info = os.lstat(name)
        change_owner = (info.st_uid, info.st_gid) != entry.owner
        if change_owner:
            os.lchown(name, *entry.owner)
        if not entry.target and (change_owner or info.st_mode != entry.mode):
            os.chmod(name, stat.S_IMODE(entry.mode))
        if info.st_mtime_ns != entry.mtime:
            os.utime(name, ns=(entry.mtime, entry.mtime), follow_symlinks=False)
    verify(entries)
    owners = "multiple" if ROOT else "skipped (not root)"
    print(f"seed={scale.seed} version={version} entries={len(entries)} owners={owners}")


def create_byte_name() -> bool:
    """The probe is the fixture entry itself, never a temporary sibling."""
    try:
        with open(BYTE_NAME, "xb"):
            return True
    except OSError as error:
        if error.errno != errno.EILSEQ:
            raise
    print("fixture: omitting non-UTF-8 names: output volume returned EILSEQ", file=sys.stderr)
    return False


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("tree", type=os.fsencode)
    parser.add_argument("version", type=int, choices=range(1, 9))
    parser.add_argument("--seed", type=int, default=62)
    parser.add_argument("--mib", type=int, help="1 to 8192 MiB of random data")
    parser.add_argument("--small", type=int, default=3000, help="1 to 100000 small files")
    args = parser.parse_args()
    mib = args.mib if args.mib is not None else int(os.environ.get("DRILL_SIZE_GIB", "3")) * 1024
    if not (1 <= mib <= 8192 and 1 <= args.small <= 100_000 and 0 <= args.seed < 2**64):
        parser.error("need 1..8192 MiB, 1..100000 small files and an unsigned 64-bit seed")
    os.umask(0o077)
    parent, name = os.path.split(args.tree.rstrip(b"/"))
    if name in (b"", b".", b"..") or b".." in parent.split(b"/"):
        parser.error("need a private tree name without '..'")
    if parent.startswith(b"/"):
        os.chdir(b"/")
    for part in parent.split(b"/"):
        if not part:
            continue
        if not stat.S_ISDIR(os.lstat(part).st_mode):
            raise FixtureError(f"not a plain directory: {part!r}")
        os.chdir(part)
    if args.version == 1:
        os.mkdir(name)
    info = os.lstat(name)
    if not stat.S_ISDIR(info.st_mode):
        raise FixtureError(f"not a plain directory: {name!r}")
    os.chdir(name)
    if args.version == 1:
        byte_names = create_byte_name()
    else:
        # Do not probe a live tree. The previous witness distinguishes a
        # volume that refused the name from a missing fixture entry.
        try:
            os.lstat(BYTE_NAME)
            byte_names = True
        except OSError as error:
            if error.errno not in (errno.ENOENT, errno.EILSEQ):
                raise
            byte_names = False
    advance(Scale(args.seed, mib, args.small), args.version, byte_names)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f"fixture: {error}")
