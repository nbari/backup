# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Private parent ownership and descriptor-relative filesystem cleanup."""

from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import signal
import stat
import sys
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path

RUN_ID = re.compile(r"backup-drill-[a-z0-9_]{8}")
ROOT = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*")
REMOVE_DEADLINE_EXIT = 124


class OwnershipError(Exception):
    """An owned path's binding or complete absence could not be established."""

class ForeignEntries(OwnershipError):
    """Unrecorded entries in the run parent were left in place."""

class WorkspaceBusy(OwnershipError):
    """Another launcher or its in-flight local mutation holds the run."""

class Workspace:
    def __init__(self, run_id: str | None = None) -> None:
        state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
        if (not state.is_absolute() or state.resolve() != state or ".backup" in state.parts
                or state.is_relative_to("/tmp") or state.is_relative_to("/var/tmp")):
            raise OwnershipError
        for ancestor in reversed((state, *state.parents)):
            if not ancestor.exists():
                continue
            info = ancestor.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022
                    or info.st_uid not in {0, os.getuid()}):
                raise OwnershipError
        base = state / "backup-drill"
        if run_id is None:
            base.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = base.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise OwnershipError
        if run_id is None:
            self.path = Path(tempfile.mkdtemp(prefix="backup-drill-", dir=base))
        elif RUN_ID.fullmatch(run_id):
            self.path = base / run_id
        else:
            raise OwnershipError
        self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.roots: set[str] = set()
        self.record: bytes | None = None
        try:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise WorkspaceBusy from None
            self.identity = os.fstat(self.fd)
            if run_id is not None:
                self.record = self.read_record()
            self.revalidate()
            if run_id is None:
                parent = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(parent)
                finally:
                    os.close(parent)
        except BaseException:
            os.close(self.fd)
            raise

    def read_record(self) -> bytes:
        fd = os.open("ownership.json", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=self.fd)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != self.identity.st_uid
                    or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_size > 65536):
                raise OwnershipError
            return source.read(65537)

    def binding(self, uid: int) -> dict[str, int | str]:
        return dict(run=self.path.name, uid=uid, dev=self.identity.st_dev, inode=self.identity.st_ino)

    def journal(self, state: str, roles: Mapping[str, str], errors: tuple[str, ...], *,
                paused_service: str | None = None, store: dict | None = None,
                resume_writing: bool = False, payload_mib: int = 1) -> None:
        # Record intended names before create; even a lost create reply is
        # covered. The journal and event file are the only implicit names.
        self.revalidate()
        self.discard_interrupted_journal()
        data = dict(**self.binding(self.identity.st_uid), roots=sorted(self.roots), containers=dict(roles),
                    state=state, errors=errors, paused_service=paused_service,
                    store=store, resume_writing=resume_writing, payload_mib=payload_mib,
                    artifacts=["ownership.json", "events", ".ownership-new"])
        record = (json.dumps(data, sort_keys=True) + "\n").encode()
        fd = os.open(".ownership-new", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=self.fd)
        with os.fdopen(fd, "wb") as output:
            output.write(record)
            output.flush()
            os.fsync(output.fileno())
        os.replace(".ownership-new", "ownership.json", src_dir_fd=self.fd, dst_dir_fd=self.fd)
        self.record = record
        os.fsync(self.fd)

    def discard_interrupted_journal(self) -> None:
        if self.record is None:
            return
        try:
            info = os.stat(".ownership-new", dir_fd=self.fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != self.identity.st_uid
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise OwnershipError
        os.unlink(".ownership-new", dir_fd=self.fd)

    def revalidate(self) -> None:
        seen = self.path.lstat()
        if (not os.path.samestat(seen, self.identity) or seen.st_uid != os.getuid()
                or stat.S_IMODE(seen.st_mode) != 0o700):
            raise OwnershipError
        try:
            record = self.read_record()
        except FileNotFoundError:
            record = None
        if record != self.record:
            raise OwnershipError

    def remove_roots(self, selected: set[str] | None = None) -> None:
        if selected is not None and not selected <= self.roots:
            raise OwnershipError
        for name in self.roots if selected is None else selected:
            if name in os.listdir(self.fd):
                info = os.stat(name, dir_fd=self.fd, follow_symlinks=False)
                if name == "s3-data" and self.record is not None:
                    store = json.loads(self.record).get("store")
                    if store is not None and (not stat.S_ISDIR(info.st_mode)
                                              or [info.st_dev, info.st_ino] != store["data"]):
                        raise OwnershipError
                if stat.S_ISDIR(info.st_mode):
                    if not shutil.rmtree.avoids_symlink_attacks:
                        raise OwnershipError
                    shutil.rmtree(name, dir_fd=self.fd)
                else:
                    os.unlink(name, dir_fd=self.fd)

    def remove(self, mapped: Callable[[], None] | None = None) -> None:
        self.revalidate()
        try:
            self.remove_roots()
        except PermissionError:
            if mapped is None:
                raise
            mapped()
        self.revalidate()
        if "events" in os.listdir(self.fd):
            os.unlink("events", dir_fd=self.fd)
        if set(os.listdir(self.fd)) != {"ownership.json"}:
            raise ForeignEntries
        self.revalidate()
        os.unlink("ownership.json", dir_fd=self.fd)
        self.record = None
        self.path.rmdir()
        if os.path.lexists(self.path):
            raise OwnershipError


def recorded_roots(record: dict) -> set[str]:
    roots = record.get("roots")
    if not isinstance(roots, list) or any(
        not isinstance(name, str) or not ROOT.fullmatch(name) for name in roots
    ) or len(set(roots)) != len(roots):
        raise OwnershipError
    return set(roots)


def remove_mapped(path: Path, expected: bytes, host_uid: int, selected: set[str] | None = None) -> None:
    """In the rootless user namespace, remove roots of the one pinned run."""
    if os.getuid() != 0 or path.resolve() != path or not RUN_ID.fullmatch(path.name):
        raise OwnershipError
    # The launcher holds the lock on this directory until this child exits.
    workspace = Workspace.__new__(Workspace)
    workspace.path = path
    workspace.fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        workspace.identity = os.fstat(workspace.fd)
        workspace.record = expected
        workspace.revalidate()
        record = json.loads(expected)
        if any(record.get(key) != value for key, value in workspace.binding(host_uid).items()):
            raise OwnershipError
        workspace.roots = recorded_roots(record)
        workspace.remove_roots(selected)
        workspace.revalidate()
    finally:
        os.close(workspace.fd)


def removal_deadline(_signum: int, _frame: object) -> None:
    # An explicit exit survives the engine's namespace wrapper, unlike
    # signal death (which it reports as its own generic failure).
    sys.exit(REMOVE_DEADLINE_EXIT)


if __name__ == "__main__":
    try:
        # Bound the mutation in the namespace too, even if the launcher
        # disappears or the engine's child is not in its process group.
        signal.signal(signal.SIGALRM, removal_deadline)
        signal.alarm(int(sys.argv[4]) if len(sys.argv) > 4 else 175)
        expected = sys.stdin.buffer.read(65537) if sys.argv[2] == "-" else sys.argv[2].encode()
        remove_mapped(Path(sys.argv[1]), expected, int(sys.argv[3]),
                      set(sys.argv[5:]) if len(sys.argv) > 5 else None)
    except (OSError, OwnershipError, ValueError):
        sys.exit(1)
