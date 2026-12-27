"""Seeded benchmark inputs and byte-for-byte restore checks."""

from __future__ import annotations

import hashlib
import os
import random
import stat
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, field

MIB = 1 << 20
GIB = 1 << 30
BASE_MTIME = 1_700_000_000
DEFAULTS = {"small": (10_000, 100_000, 1_000_000), "large": (1, 2, 4),
            "deep": (10, 100, 400), "history": (50, 150, 500)}
SMOKE = {"small": (100,), "large": (1,), "deep": (20,), "history": (3, 6)}


class MeasurementError(Exception):
    """A refusal or a failed measurement, safe to put in the results."""


def open_directory(path: bytes, parent: int | None = None) -> int:
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)


def names(fd: int) -> set[bytes]:
    # listdir(fd) yields fsdecoded names; fsencode reverses surrogateescape.
    return set(map(os.fsencode, os.listdir(fd)))


def check_entry(left: int, right: int, name: bytes, guard: Callable[[], None]) -> None:
    guard()
    a, b = (os.stat(name, dir_fd=fd, follow_symlinks=False) for fd in (left, right))
    if (a.st_mode, a.st_mtime_ns) != (b.st_mode, b.st_mtime_ns):
        raise MeasurementError(f"restore attributes differ at {name!r}")
    if stat.S_ISLNK(a.st_mode):
        if os.readlink(name, dir_fd=left) != os.readlink(name, dir_fd=right):
            raise MeasurementError(f"restored link target differs at {name!r}")
    elif stat.S_ISREG(a.st_mode):
        if a.st_size != b.st_size:
            raise MeasurementError(f"restored length differs at {name!r}")
        with ExitStack() as stack:
            f, g = (stack.enter_context(os.fdopen(os.open(
                name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd), "rb")) for fd in (left, right))
            while block := f.read(MIB):
                guard()
                if g.read(len(block)) != block:
                    raise MeasurementError(f"restored content differs at {name!r}")


def compare(left: bytes, right: bytes, guard: Callable[[], None],
            only: bytes | None = None) -> None:
    def visit(a: int, b: int) -> None:
        check_entry(a, b, b".", guard)
        children = names(a)
        if children != names(b):
            raise MeasurementError("restored directory names differ")
        for name in sorted(children):
            check_entry(a, b, name, guard)
            if stat.S_ISDIR(os.stat(name, dir_fd=a, follow_symlinks=False).st_mode):
                with ExitStack() as stack:
                    child = []
                    for parent in (a, b):
                        child.append(open_directory(name, parent))
                        stack.callback(os.close, child[-1])
                    visit(*child)

    with ExitStack() as stack:
        fds = []
        for path in (left, right):
            fds.append(open_directory(path))
            stack.callback(os.close, fds[-1])
        if only is None:
            visit(*fds)
            return
        *parents, leaf = only.split(b"/")
        for part in parents:
            if names(fds[1]) != {part}:
                raise MeasurementError("single restore contains unexpected names")
            for i in range(2):
                fds[i] = open_directory(part, fds[i])
                stack.callback(os.close, fds[i])
        if names(fds[1]) != {leaf}:
            raise MeasurementError("single restore contains unexpected files")
        check_entry(*fds, leaf, guard)


@dataclass
class Tree:
    root: bytes
    kind: str
    size: int
    seed: int
    smoke: bool
    guard: Callable[[], None]
    large_files: int = 3
    edits: int = 0
    slots: dict[int, int] = field(default_factory=dict)

    @property
    def file_size(self) -> int:
        return self.size * (MIB if self.smoke else GIB)

    @property
    def count(self) -> int:
        return (100 if self.smoke else 10_000) if self.kind == "history" else self.size

    @property
    def files(self) -> int:
        """How many regular files there are."""
        return {"large": self.large_files, "deep": 1}.get(self.kind, self.count)

    @property
    def input_bound(self) -> int:
        if self.kind == "large":
            return self.large_files * self.file_size
        if self.kind == "deep":
            return self.size * 8192
        return self.count * 8192

    def small_name(self, i: int) -> bytes:
        return b"%06d/%04d-%d" % (i // 1000, i % 1000, self.slots.get(i, 0))

    def small_file(self, i: int) -> None:
        key = f"{self.seed}:{i}:{self.edits}".encode()
        length = 0 if i == 0 and self.edits == 0 else 16 + (
            int.from_bytes(hashlib.sha256(key).digest()[:2]) % (8192 - 15))
        path = os.path.join(self.root, self.small_name(i))
        with open(path, "wb") as stream:
            if length:
                stream.write(i.to_bytes(8, "big") + self.edits.to_bytes(8, "big")
                             + hashlib.shake_256(key).digest(length - 16))
        os.utime(path, (BASE_MTIME, BASE_MTIME + self.edits))

    def deep_names(self) -> list[bytes]:
        return [b"%03d-" % i + (b"x" if i % 2 else b"\xff") * 251 for i in range(self.size)]

    @property
    def single(self) -> bytes:
        if self.kind == "deep":
            return b"/".join([*self.deep_names(), b"leaf"])
        if self.kind == "large":
            return b"file-0"
        return self.small_name(min(1, self.count - 1))

    def large_write(self, *, changed: bool) -> None:
        for i in range(self.large_files):
            rng = random.Random(f"{self.seed}:{i}:{self.edits}")
            with open(os.path.join(self.root, b"file-%d" % i), "r+b" if changed else "xb") as stream:
                remaining = max(1, self.file_size // 100) if changed else self.file_size
                if changed:
                    stream.seek(self.file_size // 2)
                while remaining:
                    self.guard()
                    amount = min(MIB, remaining)
                    stream.write(rng.randbytes(amount))
                    remaining -= amount
                stream.flush()
                os.utime(stream.fileno(), (BASE_MTIME, BASE_MTIME + self.edits))

    def deep_write(self, *, changed: bool) -> None:
        fd = open_directory(self.root)
        try:
            for name in self.deep_names():
                self.guard()
                if not changed:
                    os.mkdir(name, dir_fd=fd)
                child = open_directory(name, fd)
                os.close(fd)
                fd = child
            with os.fdopen(os.open(b"leaf", os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                                   0o640, dir_fd=fd), "wb") as stream:
                stream.write(f"{self.seed}:{self.edits}".encode())
                stream.flush()
                os.utime(stream.fileno(), (BASE_MTIME, BASE_MTIME + self.edits))
            if not changed:
                os.symlink(b"leaf\xff", b"link", dir_fd=fd)
        finally:
            os.close(fd)

    def create(self) -> None:
        self.guard()
        os.mkdir(self.root)
        if self.kind == "large":
            self.large_write(changed=False)
        elif self.kind == "deep":
            self.deep_write(changed=False)
        else:
            for i in range(self.count):
                if i % 100 == 0:
                    self.guard()
                if i % 1000 == 0:
                    os.mkdir(os.path.join(self.root, b"%06d" % (i // 1000)))
                self.small_file(i)

    def change(self) -> None:
        self.guard()
        self.edits += 1
        if self.kind == "large":
            self.large_write(changed=True)
        elif self.kind == "deep":
            self.deep_write(changed=True)
        else:
            rng = random.Random(f"{self.seed}:{self.edits}")
            changes = max(1, self.count // 100)
            replacements = max(1, self.count // 1000) if self.kind == "history" else 0
            for n, i in enumerate(rng.sample(range(self.count), changes + replacements)):
                if n % 100 == 0:
                    self.guard()
                if n >= changes:
                    os.unlink(os.path.join(self.root, self.small_name(i)))
                    self.slots[i] = self.edits
                self.small_file(i)
