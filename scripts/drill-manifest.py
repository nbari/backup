#!/usr/bin/env python3
# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
"""Independent recovery check. Keep both trees quiescent throughout.

    drill-manifest.py write /data/src >before
    drill-manifest.py write /data/src --into OUT >after
    drill-manifest.py compare before after [--omitted left-out-lines]

Keep manifests outside the trees. --omitted takes the complete list of the
restore's `Left out:` lines, not the whole transcript. No list means no
omissions. The CLI prints at most 50 such lines (FAILURES_SHOWN and
problem_lines in src/cli/actions/restore.rs). Keep drill omissions below
that limit or gather the complete list another way.

Exit 0 on success, 1 for differences, or 2 if the check could not run.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from collections import Counter
from collections.abc import Iterator, Mapping
from typing import BinaryIO, Final, Union

KINDS: Final = {
    stat.S_IFREG: "file", stat.S_IFDIR: "dir", stat.S_IFLNK: "link",
    stat.S_IFIFO: "fifo", stat.S_IFSOCK: "socket",
    stat.S_IFCHR: "char", stat.S_IFBLK: "block",
}
Row = dict[str, Union[str, int]]
Manifest = Mapping[bytes, Row]


class Invalid(ValueError):
    """The input cannot establish a complete comparison."""


def absolute(path: bytes) -> bytes:
    if b".." in path.split(b"/") or not path:
        raise Invalid(f"need a path without '..': {path!r}")
    return b"/" + os.path.abspath(path).lstrip(b"/")


def parents(path: bytes) -> Iterator[bytes]:
    while path != b"/":
        path = os.path.dirname(path)
        yield path


def plain_path(path: bytes) -> bytes:
    path = absolute(path)
    for part in reversed(list(parents(path))):
        if not stat.S_ISDIR(os.lstat(part).st_mode):
            raise Invalid(f"not a plain directory: {part!r}")
    return path


def open_regular(path: bytes, seen: os.stat_result) -> BinaryIO:
    if not stat.S_ISREG(seen.st_mode):
        raise Invalid(f"not a regular file: {path!r}")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_NOCTTY)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(seen, opened):
            raise Invalid(f"file changed before opening: {path!r}")
        return os.fdopen(fd, "rb")
    except (OSError, ValueError):
        os.close(fd)
        raise


def lines(path: bytes) -> Iterator[bytes]:
    path = plain_path(path)
    with open_regular(path, os.lstat(path)) as stream:
        yield from stream


def walk(root: bytes, key: bytes) -> Iterator[tuple[bytes, bytes, os.stat_result]]:
    """Only descend into lstat directories. No best-effort error handling."""
    pending = [(root, key)]
    while pending:
        path, name = pending.pop()
        info = os.lstat(path)
        yield path, name, info
        if stat.S_ISDIR(info.st_mode):
            for child in os.listdir(path):
                pending.append((os.path.join(path, child), os.path.join(name, child)))


def digest(path: bytes, seen: os.stat_result) -> str:
    # planned.rs: Stages::create sets length; write_one can skip zero chunks.
    # Read even holes, but compare neither extent maps nor allocation.
    sha = hashlib.sha256()
    with open_regular(path, seen) as stream:
        while block := stream.read(1024 * 1024):
            sha.update(block)
        if stream.tell() != seen.st_size:
            raise Invalid(f"short or changing file: {path!r}")
    return sha.hexdigest()


def capture(source: bytes, into: bytes | None) -> Manifest:
    # docs/restoring.md "whole original path": skip only structural directories. Walk
    # all of OUT so siblings, staging debris and substituted links survive.
    source = absolute(source)
    if source == b"/":
        raise Invalid("the drill needs a non-root source directory")
    root = plain_path(source if into is None else into)
    if not stat.S_ISDIR(os.lstat(root).st_mode):
        raise Invalid(f"not a plain directory: {root!r}")
    ancestors = set(parents(source))
    rows: dict[bytes, Row] = {}
    groups: dict[tuple[int, int], list[bytes]] = {}
    unique: dict[str, int] = {}
    logical = allocated = 0
    for path, key, info in walk(root, source if into is None else b"/"):
        kind = KINDS.get(stat.S_IFMT(info.st_mode))
        if not kind or key in rows:
            raise Invalid(f"unknown type or duplicate path: {key!r}")
        if kind == "dir" and key in ancestors:
            continue
        # docs/restoring.md "A restore run again" and "Current limits": atime and
        # ctime can move. ACLs and xattrs are not compared. Only files have a logical
        # length to restore, not directories, links or special entries.
        row: Row = dict(type=kind, mode=stat.S_IMODE(info.st_mode),
                        uid=info.st_uid, gid=info.st_gid, mtime_ns=info.st_mtime_ns)
        if kind == "file":
            sha = digest(path, info)
            row.update(size=info.st_size, sha256=sha)
            group = groups.setdefault((info.st_dev, info.st_ino), [])
            if not group:
                allocated += info.st_blocks * 512
            group.append(key)
            unique[sha] = info.st_size
            logical += info.st_size
        if kind == "link":
            row["target"] = os.readlink(path).hex()
        rows[key] = row

    # docs/restoring.md "Hard links": a set of selected names, not a link count or
    # an identity shared across trees. Include independent singletons.
    for names in groups.values():
        label = min(names).hex()
        for name in names:
            rows[name]["group"] = label
    print(json.dumps(dict(counts=Counter(r["type"] for r in rows.values()),
                          unique_bytes=sum(unique.values()), logical_bytes=logical,
                          allocated_bytes=allocated), sort_keys=True), file=sys.stderr)
    return rows


def decode(value: str | int) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-f]{2})+", value):
        raise Invalid(f"invalid byte encoding: {value!r}")
    return bytes.fromhex(value)


def fields(pairs: list[tuple[str, str | int]]) -> Row:
    row = dict(pairs)
    if len(row) != len(pairs):
        raise Invalid("duplicate field")
    return row


def load(path: bytes) -> Manifest:
    rows: dict[bytes, Row] = {}
    for line in lines(path):
        row = json.loads(line, object_pairs_hook=fields)
        if not isinstance(row, dict) or row.get("type") not in KINDS.values():
            raise Invalid(f"invalid record in {path!r}")
        key = decode(row.pop("path", ""))
        if key in rows or b"\0" in key or not key.startswith(b"/") or absolute(key) != key:
            raise Invalid(f"duplicate or invalid path: {key!r}")
        numbers = {"mode", "uid", "gid", "mtime_ns"}
        strings = {"type"}
        if row["type"] == "file":
            numbers.add("size")
            strings.update(("sha256", "group"))
            if len(decode(row.get("sha256", ""))) != 32:
                raise Invalid(f"invalid digest: {key!r}")
            decode(row.get("group", ""))
        if row["type"] == "link":
            strings.add("target")
            decode(row.get("target", ""))
        if row.keys() != numbers | strings or any(type(row[n]) is not int for n in numbers):
            raise Invalid(f"invalid fields: {key!r}")
        rows[key] = row
    return rows


# docs/restoring.md "What is left as it is"; engine/restore/mod.rs::left_out.
SOCKET: Final = b"a socket is made by the program that listens on it"
DEVICE: Final = b"devices are recorded, not restored"
MAC_PIPE: Final = b"pipes are not restored on macOS"
OMITTED: Final = {"socket": SOCKET, "char": DEVICE, "block": DEVICE}


def omissions(path: bytes | None) -> Mapping[bytes, bytes]:
    """Undo escaped_path in a Left out line, keeping even invalid UTF-8."""
    result: dict[bytes, bytes] = {}
    if path is None:
        return result
    for line in lines(path):
        prefix, _, why = line.rstrip(b"\r\n").rpartition(b": ")
        name = prefix.removeprefix(b"Left out: ")
        if name == prefix or not re.fullmatch(rb"(?:[^\\]|\\\\|\\x(?!2[Ff])[0-9A-Fa-f]{2})+", name):
            raise Invalid(f"invalid omission: {line!r}")
        key = re.sub(rb"\\\\|\\x([0-9A-Fa-f]{2})",
                     lambda m: b"\\" if not m[1] else bytes([int(m[1], 16)]), name)
        if key in result:
            raise Invalid(f"duplicate omission: {key!r}")
        result[key] = why
    return result


def differences(before: Manifest, after: Manifest,
                omitted: Mapping[bytes, bytes]) -> Iterator[str]:
    if not before or before[min(before)]["type"] != "dir":
        raise Invalid("missing source directory record")
    for key in sorted(before.keys() | after.keys() | omitted.keys()):
        expected, actual = before.get(key), after.get(key)
        reason = OMITTED.get(expected["type"]) if expected else None
        if sys.platform == "darwin" and expected and expected["type"] == "fifo" and key in omitted:
            reason = MAC_PIPE
        if omitted.get(key) != reason:
            yield f"{key!r}: omission expected {reason!r}, got {omitted.get(key)!r}"
        if reason:
            if actual:
                yield f"{key!r}: must be absent, got {actual['type']}"
        elif not expected:
            yield f"{key!r}: extra entry"
        elif not actual:
            yield f"{key!r}: missing entry"
        else:
            for field in sorted(expected.keys() | actual.keys()):
                # docs/restoring.md "A restore run again": link bytes, owner and
                # time. Symlink modes are observed, not compared.
                if field == "mode" and expected["type"] == actual["type"] == "link":
                    continue
                if expected.get(field) != actual.get(field):
                    yield f"{key!r}: {field} expected {expected.get(field)!r}, got {actual.get(field)!r}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True, dest="command")
    write = commands.add_parser("write")
    write.add_argument("source", type=os.fsencode)
    write.add_argument("--into", type=os.fsencode, help="inspect the whole restore output instead")
    compare = commands.add_parser("compare")
    compare.add_argument("before", type=os.fsencode)
    compare.add_argument("after", type=os.fsencode)
    compare.add_argument("--omitted", type=os.fsencode, help="file containing all Left out: lines")
    args = parser.parse_args()
    if args.command == "write":
        for key, row in sorted(capture(args.source, args.into).items()):
            print(json.dumps(dict(path=key.hex(), **row), sort_keys=True))
        return 0
    status = 0
    for difference in differences(load(args.before), load(args.after), omissions(args.omitted)):
        print(difference)
        status = 1
    return status


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        print(f"manifest: {error}", file=sys.stderr)
        sys.exit(2)
    except Exception as error:  # noqa: BROAD_EXCEPT_OK — reserve exit 1 for differences
        print(f"manifest: unexpected {type(error).__name__}", file=sys.stderr)
        sys.exit(2)
