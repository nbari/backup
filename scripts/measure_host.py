"""Work directory admission, disk reserve and binary provenance."""

from __future__ import annotations

import os
import platform
import re
import shutil
import signal
import stat
import struct
from pathlib import Path

from measure_tree import MeasurementError

DISK_FS = {"ext2", "ext3", "ext4", "xfs", "zfs", "f2fs", "bcachefs", "jfs"}


class Interrupted(MeasurementError):
    pass


class ReserveError(MeasurementError):
    pass


class Guard:
    def __init__(self, path: Path, reserve: int) -> None:
        self.path = path
        self.reserve = reserve
        self.signum: int | None = None

    def signal(self, signum: int, _frame: object) -> None:
        self.signum = self.signum or signum

    def check(self, needed: int = 0) -> None:
        if self.signum is not None:
            raise Interrupted(f"interrupted by {signal.Signals(self.signum).name}")
        space = os.statvfs(self.path)
        remaining = space.f_bavail * space.f_frsize
        if remaining < self.reserve + needed:
            raise ReserveError("not measured: insufficient disk space above the keep-free reserve")


def unescape(value: bytes) -> bytes:
    return re.sub(rb"\\([0-7]{3})", lambda match: bytes([int(match[1], 8)]), value)


def filesystem(path: Path) -> str:
    actual = os.fsencode(path)
    device = path.stat().st_dev
    major_minor = f"{os.major(device)}:{os.minor(device)}".encode()
    choices = []
    for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
        mount, details = line.split(b" - ", 1)
        fields = mount.split()
        root = unescape(fields[4])
        if fields[2] == major_minor and (actual == root or actual.startswith(root.rstrip(b"/") + b"/")):
            choices.append((len(root), details.split()[0].decode("ascii")))
    if not choices:
        raise MeasurementError("could not identify the work filesystem")
    return max(choices)[1]


def permitted(path: Path) -> bool:
    home = Path.home().resolve()
    return not (path.is_relative_to(home / ".config/s3m") or (
        path.is_relative_to(home) and any(
            part.startswith(".backup") for part in path.relative_to(home).parts[:1])))


def new_path(path: Path) -> Path:
    if path.name in {"", ".", ".."} or not permitted(path.absolute()):
        raise MeasurementError("need a new path outside personal backup and S3 configuration")
    try:
        parent = path.parent.resolve(strict=True)
    except RuntimeError as error:
        raise MeasurementError(f"cannot resolve directory {os.fspath(path.parent)!r}: {error}") from None
    path = parent / path.name
    if not permitted(path):
        raise MeasurementError("path resolves inside personal backup or S3 configuration")
    if os.path.lexists(path):
        raise MeasurementError("work and results must be new paths")
    for ancestor in (parent, *parent.parents):
        info = ancestor.stat()
        if not stat.S_ISDIR(info.st_mode):
            reason = "not a directory"
        elif info.st_uid not in {0, os.geteuid()}:
            reason = f"owned by UID {info.st_uid}, not root or the caller"
        elif info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
            reason = "writable by group or others without the sticky bit"
        else:
            continue
        raise MeasurementError(f"untrusted directory ancestor {os.fspath(ancestor)!r}: {reason}")
    return path


def remove_owned(path: Path, identity: os.stat_result) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or not os.path.samestat(info, identity):
        raise MeasurementError("work directory identity changed; left in place")
    if not shutil.rmtree.avoids_symlink_attacks:
        raise MeasurementError("safe work directory removal is unavailable")
    shutil.rmtree(path)


def machine(path: Path) -> dict[str, int | str]:
    cpu = re.search(r"^model name\s*:\s*(.+)$", Path("/proc/cpuinfo").read_text(), re.M)
    memory = re.search(r"^MemTotal:\s*(\d+) kB$", Path("/proc/meminfo").read_text(), re.M)
    if memory is None:
        raise MeasurementError("could not identify machine memory")
    return {"cpu": cpu[1] if cpu else platform.machine(), "cores": os.cpu_count() or 1,
            "available_cpus": len(os.sched_getaffinity(0)), "memory_bytes": int(memory[1]) * 1024,
            "kernel": platform.release(), "filesystem": filesystem(path)}


def refuse_debug(binary: Path) -> None:
    """Read the ELF section-name table, including extended section numbering."""
    with binary.open("rb") as stream:
        ident = stream.read(16)
        if not ident.startswith(b"\x7fELF"):
            return
        try:
            endian = {1: "<", 2: ">"}[ident[5]]
            width = {1: "I", 2: "Q"}[ident[4]]
            header = struct.Struct(endian + f"HHI{width * 3}IHHHHHH")
            fields = header.unpack(stream.read(header.size))
            offset, entry_size, num, names_index = fields[5], fields[-3], fields[-2], fields[-1]
            if not offset or (num and names_index == 0):
                return
            entry = struct.Struct(endian + f"II{width * 4}II{width * 2}")
            if entry_size < entry.size:
                raise ValueError
            if num == 0 or names_index == 0xFFFF:
                stream.seek(offset)
                zero = entry.unpack(stream.read(entry.size))
                num, names_index = num or zero[5], zero[6] if names_index == 0xFFFF else names_index
            if names_index == 0:
                return
            if names_index >= num:
                raise ValueError
            stream.seek(offset + names_index * entry_size)
            name_table = entry.unpack(stream.read(entry.size))
            length = name_table[5]
            if length > 16 * 1024**2:
                raise ValueError
            stream.seek(name_table[4])
            names = stream.read(length)
            if len(names) != length:
                raise ValueError
        except (IndexError, KeyError, ValueError, struct.error, OverflowError):
            raise MeasurementError("could not read ELF section names") from None
        if b".debug_info" in names.split(b"\0"):
            raise MeasurementError("ELF has a .debug_info section; supply a release binary")
