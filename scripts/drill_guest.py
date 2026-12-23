# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
"""Guest isolation preflight and entry point."""

from __future__ import annotations

import os
import json
import re
import resource
import shutil
import socket
import stat
import sys
from pathlib import Path

from drill_terminal import TerminalError, Turn, drive, phrase_from
from drill_scale import MIB, Scale

ENV = {
    "HOME": "/drill-home", "PATH": "/usr/bin:/bin", "TMPDIR": "/tmp",
    "DRILL_CONFIG": "/drill-config", "S3M_HOME": "/drill-home",
    "LC_ALL": "C", "HOSTNAME": "drill", "container": "podman",
}
SCRATCH = ("/drill-home", "/drill-config", "/drill-data", "/drill-output", "/tmp")
PYTHON = "/usr/bin/python3"
ROLE_OUTPUT = frozenset({"creator", "A", "B", "C", "D"})
KERNEL_MOUNTS = {
    "/proc": "proc", "/dev": "tmpfs", "/dev/pts": "devpts", "/dev/shm": "tmpfs",
    "/dev/mqueue": "mqueue", "/sys": "tmpfs", "/sys/fs/cgroup": "cgroup2",
    "/proc/asound": "proc", "/proc/bus": "proc", "/proc/fs": "proc", "/proc/irq": "proc",
    "/proc/sys": "proc", "/proc/sysrq-trigger": "proc",
}
PRIVATE_METADATA = frozenset({"/etc/hostname", "/run/.containerenv"})
DEVICES = frozenset({
    "/dev/null", "/dev/zero", "/dev/full", "/dev/tty", "/dev/random", "/dev/urandom",
})
MASKED = frozenset({
    "/proc/acpi", "/proc/kcore", "/proc/keys", "/proc/latency_stats",
    "/proc/sched_debug", "/proc/scsi", "/proc/timer_list", "/sys/firmware",
    "/sys/devices/virtual/powercap",
})


class PreflightError(Exception):
    """Guest isolation or fresh-state check failed."""


def mount_table() -> dict[str, tuple[str, set[str]]]:
    mounts = {}
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        info, filesystem = line.split(" - ", 1)
        fields = info.split()
        path = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), fields[4])
        mounts[path] = (filesystem.split()[0], set(fields[5].split(",")))
    return mounts


def absent(path: str) -> bool:
    return not os.path.lexists(path)


def empty(path: str) -> bool:
    return stat.S_ISDIR(os.lstat(path).st_mode) and not os.listdir(path)


def ownership_probe(root: str) -> None:
    # Disposable tmpfs inside the guest: even SIGKILL leaves nothing on disk.
    directory = os.fsencode(root) + b"/.ownership"
    os.mkdir(directory)
    try:
        path = directory + b"/file-\xff"
        target = directory + b"/link"
        with open(path, "xb") as output:
            output.write(b"probe")
        stamp = 1700000000123456789
        for uid, gid, mode in ((1001, 1002, 0o400), (1002, 1001, 0o6400)):
            os.chown(path, uid, gid)
            os.chmod(path, mode)
            os.utime(path, ns=(stamp, stamp))
            info = os.stat(path)
            if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), info.st_mtime_ns) != (
                uid, gid, mode, stamp,
            ):
                raise PreflightError
        os.link(path, target)
        os.chmod(directory, 0o1700)
        if (not os.path.samefile(path, target) or os.stat(path).st_nlink != 2
                or stat.S_IMODE(os.stat(directory).st_mode) != 0o1700):
            raise PreflightError
    finally:
        shutil.rmtree(directory)


def limits(mounts: dict[str, tuple[str, set[str]]], scale: Scale) -> None:
    root = "/sys/fs/cgroup"
    if mounts.get(root, ("", set()))[0] != "cgroup2":
        raise PreflightError
    expected = {"memory.max": str(scale.memory * MIB), "memory.swap.max": "0", "pids.max": "32"}
    if resource.getrlimit(resource.RLIMIT_FSIZE) != (scale.file_bytes, scale.file_bytes):
        raise PreflightError
    for name, value in expected.items():
        if (Path(root) / name).read_text().strip() != value:
            raise PreflightError
    quota = (Path(root) / "cpu.max").read_text().split()
    if len(quota) != 2 or not quota[0].isdigit() or quota[0] != quota[1] or quota[0] == "0":
        raise PreflightError


def preflight(role: str, mode: str, task: str = "preflight",
              bindings: dict[str, str] | None = None, scale: Scale = Scale()) -> None:
    os.umask(0o077)
    if (dict(os.environ) != ENV or os.geteuid() != 0 or os.getegid() != 0
            or any(os.isatty(fd) for fd in (0, 1, 2))):
        raise PreflightError
    mounts = mount_table()
    bindings = bindings or {}
    archive = task in {"disk-fresh", "disk-continue"}
    required = {"/drill", *bindings}
    if archive:
        required.add("/usr/local/bin")
    scratch = set(SCRATCH if role in ROLE_OUTPUT else SCRATCH[:2] + ("/tmp",))
    required.update(scratch)
    if not required <= mounts.keys() or "ro" not in mounts["/"][1]:
        raise PreflightError
    for path, (kind, options) in mounts.items():
        if path == "/":
            continue
        if path == "/drill":
            if not {"ro", "noexec", "nosuid", "nodev"} <= options:
                raise PreflightError
        elif path in bindings:
            if not {bindings[path], "noexec", "nosuid", "nodev"} <= options:
                raise PreflightError
        elif archive and path == "/usr/local/bin":
            if kind != "tmpfs" or not {"rw", "nosuid", "nodev"} <= options or "noexec" in options:
                raise PreflightError
        elif path in scratch:
            if kind != "tmpfs" or not {"rw", "noexec", "nosuid", "nodev"} <= options:
                raise PreflightError
        elif path in KERNEL_MOUNTS:
            if kind != KERNEL_MOUNTS[path]:
                raise PreflightError
            if path == "/sys" and not {"ro", "noexec", "nosuid", "nodev"} <= options:
                raise PreflightError
        elif path in MASKED:
            if kind not in {"tmpfs", "devtmpfs"} or "ro" not in options:
                raise PreflightError
        elif path in DEVICES:
            if kind != "devtmpfs" or not stat.S_ISCHR(os.lstat(path).st_mode):
                raise PreflightError
        elif path in PRIVATE_METADATA or (mode == "remote" and path == "/etc/hosts"):
            if kind != "tmpfs" or "ro" not in options:
                raise PreflightError
        else:
            raise PreflightError

    limits(mounts, scale)
    # Empty config rules out every catalog, key cache and publication dir,
    # including unexpected names; empty source parent rules out a stale tree.
    fresh = scratch - {"/tmp"}
    if task in {"disk-continue", "disk-check"}:
        fresh -= bindings.keys()
    if not all(empty(path) for path in fresh):
        raise PreflightError
    if not absent("/root/.backup") or not absent("/run/podman/podman.sock"):
        raise PreflightError
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise PreflightError
    # No default route or other interface: the shared service cannot add one.
    if any(line.split()[0] != "lo" for line in
           Path("/proc/net/route").read_text().splitlines()[1:]):
        raise PreflightError
    if mode not in {"disk", "loopback", "remote"}:
        raise PreflightError
    if role in ROLE_OUTPUT and bindings.get("/drill-output") != "ro" and empty("/drill-output"):
        ownership_probe("/drill-output")
    if archive and (os.uname().machine != "x86_64" or not empty("/usr/local/bin")
                    or any(shutil.which(name) is None for name in
                           ("sha256sum", "tar", "gzip", "install", "cp"))
                    or shutil.which("backup") is not None):
        raise PreflightError


def terminal_test(task: str, stub: str, *, input_fd: int = 0) -> int:
    # Stub input is a private inherited pipe, not argv/env, and not the PTY.
    # The generator child reads it, and its stdout is piped back privately.
    python = (sys.executable, "-B", stub)
    phrase = phrase_from((*python, "generate"), timeout=3, input_fd=input_fd)
    turns = (Turn(b"Recovery drill\nEnter phrase: ", phrase, 1.5),
             Turn(b"\nprivate: " + phrase + b"\nTrust this run? ", b"yes", 1.5))
    return drive((*python, task), turns, tail=b"Recovered test backup\n",
                 exit_timeout=2, total=4)


def main() -> int:
    role, mode, task, bindings, mib, *remote_seconds = sys.argv[1:]
    listener = None
    try:
        scale = Scale(int(mib))
        seconds = scale.seconds
        if mode == "remote":
            if len(remote_seconds) != 1 or not 120 < (seconds := int(remote_seconds[0])) <= 600:
                raise PreflightError
        elif remote_seconds:
            raise PreflightError
        preflight(role, mode, task, json.loads(bindings), scale)
        if mode == "remote":
            from drill_remote_guest import listen
            listener = listen()
    except (OSError, ValueError, PreflightError):
        return 33
    print("preflight-ok", flush=True)
    if task in {"disk-fresh", "disk-continue", "disk-check"}:
        from drill_disk_guest import serve
        try:
            return serve(task == "disk-check", seconds=seconds)
        finally:
            if listener is not None:
                listener.close()
    if task == "s3-client" and role == "store" and mode == "loopback":
        from drill_disk_guest import serve
        return serve(False, store=True)
    if task == "preflight":
        return 0
    if task in {"success", "exit", "wrong", "eof", "hang", "extra", "partial-tail"}:
        try:
            status = terminal_test(task, "/drill/stub.py")
        except TerminalError as error:
            return error.fault
        print("terminal-complete", flush=True)
        return status if status >= 0 else 128 - status
    if task in {"hold", "listen", "connect", "isolation", "late-service", "late-writer", "bad-event"}:
        os.execv(PYTHON, (PYTHON, "-B", "/drill/stub.py", task))
    return 34


if __name__ == "__main__":
    sys.exit(main())
