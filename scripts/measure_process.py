"""Run one process at a time and sample its Linux memory and scratch use."""

from __future__ import annotations

import errno
import fcntl
import json
import os
import re
import select
import signal
import stat
import subprocess
import sys
import termios
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from drill_terminal import PatternFrame, Turn, type_answer
from measure_tree import MeasurementError

INTERVAL = 0.005
SCRATCH_PREFIX = ".backup-scratch-"
STDERR_LIMIT = 4096
RSS_TOLERANCE = 4 * 1024**2


def is_scratch(name: str) -> bool:
    # The prune canary journal survives the command as configuration state.
    return name.startswith(SCRATCH_PREFIX) and name != ".backup-scratch-prune-scale"


def named_files(path: Path, *, omit_scratch: bool = False) -> Iterator[os.stat_result]:
    try:
        with os.scandir(path) as entries:
            for entry in entries:
                if omit_scratch and is_scratch(entry.name):
                    continue
                try:
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode):
                        yield from named_files(Path(entry.path))
                    elif stat.S_ISREG(info.st_mode):
                        yield info
                except FileNotFoundError:
                    continue
    except FileNotFoundError:
        return


def space_sample(pid: int, scratch: Path, config: Path | None) -> tuple[int, int]:
    device = scratch.stat().st_dev
    seen: dict[tuple[int, int], int] = {}

    def add(files: dict[tuple[int, int], int], info: os.stat_result) -> None:
        if info.st_dev == device and stat.S_ISREG(info.st_mode):
            files[(info.st_dev, info.st_ino)] = info.st_blocks * 512

    for info in named_files(scratch):
        add(seen, info)
    state: dict[tuple[int, int], int] = {}
    if config is not None:
        for entry in config.iterdir():
            if is_scratch(entry.name) and entry.is_dir():
                for info in named_files(entry):
                    add(seen, info)
        for info in named_files(config, omit_scratch=True):
            add(state, info)
    try:
        for entry in Path(f"/proc/{pid}/fd").iterdir():
            try:
                info = entry.stat()
                if info.st_nlink == 0:
                    target = Path(os.readlink(entry))
                    in_state = (config is not None and target.is_relative_to(config)
                                and not is_scratch(target.relative_to(config).parts[0]))
                    add(state if in_state else seen, info)
            except FileNotFoundError:
                continue
    except FileNotFoundError:
        pass
    return sum(size for inode, size in seen.items() if inode not in state), sum(state.values())


def vmhwm(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/status", "rb") as status:
            for line in status:
                if line.startswith(b"VmHWM:"):
                    return int(line.split()[1]) * 1024
    except FileNotFoundError:
        pass
    return None


@contextmanager
def terminal(enabled: bool) -> Iterator[tuple[int, int]]:
    if not enabled:
        yield -1, subprocess.DEVNULL
        return
    master, slave = os.openpty()
    try:
        attrs = termios.tcgetattr(slave)
        attrs[3] &= ~(termios.ECHO | termios.ECHONL)
        attrs[1] &= ~termios.ONLCR
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        os.set_blocking(master, False)
        yield master, slave
    finally:
        os.close(slave)
        os.close(master)


@dataclass(frozen=True)
class Sample:
    wall_seconds: float
    peak_rss_bytes: int | None
    peak_temp_bytes: int | None
    wait4_rss_bytes: int
    peak_state_bytes: int | None


class TerminalInput:
    def __init__(self, turns: Sequence[Turn]) -> None:
        self.turns = tuple(turns)
        self.index = 0
        self.pending = b""

    def receive(self, fd: int, deadline: float) -> None:
        try:
            block = os.read(fd, 4096)
        except OSError as error:
            if error.errno == errno.EIO:
                return
            raise
        if not block or self.index == len(self.turns):
            return
        self.pending += block
        screen = self.pending.replace(b"\r\n", b"\n")
        turn = self.turns[self.index]
        wanted = turn.prompt
        if isinstance(wanted, PatternFrame):
            if screen.endswith(wanted.end):
                if re.fullmatch(wanted.pattern, screen) is None:
                    raise MeasurementError("recovery confirmation disagreed with local catalog")
            elif len(screen) <= 16384:
                return
            else:
                raise MeasurementError("unexpected recovery confirmation")
        elif screen != wanted:
            if wanted.startswith(screen.removesuffix(b"\r")):
                return
            raise MeasurementError("unexpected mnemonic prompt")
        type_answer(fd, turn.answer, deadline)
        self.index += 1
        self.pending = b""


@dataclass
class Runner:
    env: dict[str, str]
    scratch: Path
    guard: Callable[[], None]
    timeout: float = 21600
    stderr_tail: bytes = b""
    elapsed: float | None = None
    stdout: bytearray = field(default_factory=bytearray)
    own_session: bool = True

    def execute(self, argv: Sequence[str | bytes], *, capture: bool = False,
                turns: Sequence[Turn] = (), config: Path | None = None,
                executable: Path | None = None) -> tuple[Sample, bytes]:
        self.stderr_tail = b""
        self.elapsed = None
        self.guard()
        rx = TerminalInput(turns)
        stdout = self.stdout = bytearray()
        expected = executable.stat() if executable is not None else None
        with terminal(bool(turns)) as (master, slave):
            def controlling_terminal() -> None:
                fcntl.ioctl(0, termios.TIOCSCTTY, 0)

            start = time.monotonic()
            child = subprocess.Popen(
                argv, env=self.env, stdin=slave, stderr=subprocess.PIPE,
                stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                start_new_session=self.own_session, preexec_fn=controlling_terminal if turns else None,
            )
            pidfd = -1
            assert child.stderr is not None
            err = child.stderr.fileno()
            os.set_blocking(err, False)

            def drain_error() -> bool:
                block = os.read(err, 8192)
                # Retain overlap so truncation cannot expose a partial secret.
                self.stderr_tail = (self.stderr_tail + block)[-STDERR_LIMIT - 256:]
                return bool(block)

            try:
                if hasattr(os, "pidfd_open"):
                    try:
                        pidfd = os.pidfd_open(child.pid)
                    except OSError as error:
                        if error.errno not in {errno.ENOSYS, errno.EINVAL}:
                            raise
                pipe = child.stdout.fileno() if child.stdout is not None else -1
                readers = [fd for fd in (master, pipe, pidfd, err) if fd != -1]
                peak_rss = None
                peak_temp = None
                peak_state = None
                sampling = True
                next_sample = time.monotonic() + INTERVAL
                end = start + self.timeout
                deadline = min(end, start + turns[0].timeout) if turns else end
                while True:
                    self.guard()
                    now = time.monotonic()
                    if now >= deadline:
                        raise MeasurementError("command timed out" if deadline == end else
                                               "timed out waiting for terminal prompt")
                    if sampling and now >= next_sample:
                        try:
                            real = expected is None or os.path.samestat(
                                expected, os.stat(f"/proc/{child.pid}/exe"))
                            if real:
                                rss = vmhwm(child.pid)
                                if rss is not None:
                                    peak_rss = max(peak_rss or 0, rss)
                                temp, state = space_sample(child.pid, self.scratch, config)
                                peak_temp = max(peak_temp or 0, temp)
                                peak_state = max(peak_state or 0, state) if config is not None else None
                        except FileNotFoundError:
                            pass
                        except PermissionError as error:
                            # Linux can drop access to proc entries while
                            # tearing down the process, before it is waitable.
                            if not str(error.filename).startswith(f"/proc/{child.pid}/"):
                                raise
                            sampling = False
                        next_sample = now + INTERVAL
                    pid, status, usage = os.wait4(child.pid, os.WNOHANG)
                    if pid:
                        self.elapsed = time.monotonic() - start
                        child.returncode = os.waitstatus_to_exitcode(status)
                        if err in readers:
                            try:
                                while drain_error():
                                    pass
                            except BlockingIOError:
                                pass
                        if pipe in readers:
                            stdout.extend(os.read(pipe, 32769 - len(stdout)))
                        if child.returncode:
                            raise MeasurementError(f"command exited {child.returncode}")
                        if rx.index != len(turns):
                            raise MeasurementError("command ended before the terminal exchange")
                        if len(stdout) > 32768:
                            raise MeasurementError("unexpected amount of command output")
                        self.guard()
                        return Sample(self.elapsed, peak_rss, peak_temp, usage.ru_maxrss * 1024,
                                      peak_state), bytes(stdout)
                    # The reserve and signals are still watched without samples.
                    wake = next_sample if sampling else now + (0.1 if pidfd != -1 else INTERVAL)
                    delay = max(0.0, min(wake, deadline) - time.monotonic())
                    for fd in select.select(readers, [], [], delay)[0]:
                        if fd == pidfd:
                            continue
                        if fd == master:
                            before = rx.index
                            rx.receive(fd, deadline)
                            if rx.index != before:
                                deadline = (min(end, time.monotonic() + turns[rx.index].timeout)
                                            if rx.index < len(turns) else end)
                        elif fd == err:
                            if not drain_error():
                                readers.remove(fd)
                        else:
                            block = os.read(fd, 4096)
                            if not block:
                                readers.remove(fd)
                            stdout.extend(block)
                            if len(stdout) > 32768:
                                raise MeasurementError("unexpected amount of command output")
            finally:
                if child.returncode is None:
                    try:
                        (os.killpg if self.own_session else os.kill)(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    child.wait()
                    self.elapsed = time.monotonic() - start
                    try:
                        while drain_error():
                            pass
                    except BlockingIOError:
                        pass
                child.stderr.close()
                if child.stdout is not None:
                    child.stdout.close()
                if pidfd != -1:
                    os.close(pidfd)

    def self_check(self) -> dict[str, int]:
        try:
            launcher = Runner(self.env, self.scratch, self.guard, timeout=10)
            _, output = launcher.execute([sys.executable, "-B", __file__, str(self.scratch)], capture=True)
        except MeasurementError as error:
            if type(error) is not MeasurementError:
                raise
            raise MeasurementError("Linux memory sampler self-check failed") from error
        return json.loads(output)


if __name__ == "__main__":
    # A fresh interpreter forks the exec child; the harness's inherited peak
    # is not the launcher's current resident size.
    runner = Runner(dict(os.environ), Path(sys.argv[1]), lambda: None, timeout=5, own_session=False)
    payload = "import time; b = bytearray(b'x') * (48 * 1024**2); time.sleep(0.25)"
    sample, _ = runner.execute([sys.executable, "-I", "-c", payload])
    rss = sample.peak_rss_bytes
    launcher = vmhwm(os.getpid())
    if (rss is None or rss < 48 * 1024**2 or launcher is None or launcher >= 24 * 1024**2
            or abs(rss - sample.wait4_rss_bytes) > RSS_TOLERANCE):
        sys.exit("Linux memory sampler self-check failed")
    print(json.dumps({"vmhwm_bytes": rss, "wait4_rss_bytes": sample.wait4_rss_bytes,
                      "launcher_vmhwm_bytes": launcher}))
