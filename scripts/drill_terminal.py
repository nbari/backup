# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
"""In-guest terminal protocol. Screen bytes never leave this module."""

from __future__ import annotations

import errno
import fcntl
import math
import os
import re
import select
import signal
import subprocess
import termios
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import IntEnum


class TerminalFault(IntEnum):
    PROMPT = 30
    EOF = 31
    TIMEOUT = 32


class TerminalError(Exception):
    def __init__(self, fault: TerminalFault):
        self.fault = fault
        super().__init__(fault.name)


@dataclass(frozen=True)
class Turn:
    # Include any required preceding output here, or validate it before
    # constructing the confirmation turn. No substring search or read-ahead.
    prompt: bytes | PatternFrame
    answer: bytes = field(repr=False)
    timeout: float


@dataclass(frozen=True)
class PatternFrame:
    pattern: bytes
    end: bytes = b""


def ready(fd: int, deadline: float, writing: bool = False) -> None:
    left = deadline - time.monotonic()
    if left <= 0 or not any(select.select(
        [] if writing else [fd], [fd] if writing else [], [], left,
    )):
        raise TerminalError(TerminalFault.TIMEOUT)


def read_screen(fd: int, deadline: float) -> bytes:
    ready(fd, deadline)
    try:
        return os.read(fd, 4096)
    except OSError as error:
        if error.errno != errno.EIO:  # Linux PTY: the last slave closed
            raise
        return b""


def type_answer(fd: int, answer: bytes, deadline: float) -> None:
    pending = memoryview(answer + b"\n")
    while pending:
        ready(fd, deadline, writing=True)
        pending = pending[os.write(fd, pending):]


def frame(fd: int, expected: bytes | PatternFrame, deadline: float, *,
          through_eof: bool = False) -> None:
    pending = b""
    while True:
        # Preserve a CR split from its LF until the next read.
        text = pending.replace(b"\r\n", b"\n")
        if isinstance(expected, PatternFrame):
            matches = re.fullmatch(expected.pattern, text) is not None
            if not through_eof and text.endswith(expected.end):
                if matches:
                    return
                # We reached the installation question but the report
                # disagreed with the independent expected catalog.
                type_answer(fd, b"no", deadline)
                while read_screen(fd, deadline):
                    pass
                raise TerminalError(TerminalFault.PROMPT)
        else:
            matches = text == expected
            if matches and not through_eof:
                return
            if not expected.startswith(text.removesuffix(b"\r")):
                raise TerminalError(TerminalFault.PROMPT)
        block = read_screen(fd, deadline)
        if not block:
            if through_eof and matches:
                return
            raise TerminalError(TerminalFault.EOF)
        pending += block
        if len(pending) > 16384:
            raise TerminalError(TerminalFault.PROMPT)


def drive(argv: Sequence[str], turns: Sequence[Turn], *,
          tail: bytes | PatternFrame = b"", exit_timeout: float, total: float,
          output: list[bytes] | None = None) -> int:
    """Run one foreground child with its own controlling PTY, without echo."""
    if (isinstance(tail, bytes) and len(tail) > 16384) or not all(
        math.isfinite(limit) and limit > 0 for limit in (exit_timeout, total, *(turn.timeout for turn in turns))
    ):
        raise TerminalError(TerminalFault.PROMPT)
    for turn in turns:
        if (isinstance(turn.prompt, bytes) and not 0 < len(turn.prompt) <= 16384) or not (
            0 < len(turn.answer) < 1024 and all(32 <= c < 127 for c in turn.answer)
        ):
            raise TerminalError(TerminalFault.PROMPT)
    end = time.monotonic() + total
    master, slave = os.openpty()
    child = None
    try:
        attrs = termios.tcgetattr(slave)
        attrs[3] &= ~(termios.ECHO | termios.ECHONL)
        # Keep LF as LF on output; the protocol also normalizes explicit CRLF.
        attrs[1] &= ~termios.ONLCR
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        os.set_blocking(master, False)

        def controlling_terminal() -> None:
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        # Single-threaded guest, no shell, no inherited descriptors.
        child = subprocess.Popen(
            argv, stdin=slave, stdout=slave if output is None else subprocess.PIPE,
            stderr=slave if output is None else subprocess.PIPE,
            close_fds=True, preexec_fn=controlling_terminal,
        )
        os.close(slave)
        slave = -1
        for turn in turns:
            deadline = min(end, time.monotonic() + turn.timeout)
            frame(master, turn.prompt, deadline)
            type_answer(master, turn.answer, deadline)
        deadline = min(end, time.monotonic() + exit_timeout)
        if output is not None:
            # The CLI has bounded reports for the fixture. Drain both pipes
            # before waiting for PTY EOF; the child can fill them on exit.
            try:
                output.extend(child.communicate(timeout=max(0, deadline - time.monotonic())))
            except subprocess.TimeoutExpired:
                raise TerminalError(TerminalFault.TIMEOUT) from None
        frame(master, tail, deadline, through_eof=True)
        try:
            return child.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise TerminalError(TerminalFault.TIMEOUT) from None
    finally:
        if child is not None:
            # Also fence any descendants still holding the process group. The
            # enclosing PID namespace is removed before the next role.
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass  # the group is already gone
            child.wait(timeout=2)
        if slave != -1:
            os.close(slave)
        os.close(master)


def phrase_from(argv: Sequence[str], *, timeout: float, input_fd: int = subprocess.DEVNULL) -> bytes:
    """Read the bracketed rendering privately; discard the numbered grid."""
    with subprocess.Popen(
        argv, stdin=input_fd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        start_new_session=True, close_fds=True,
    ) as child:
        end = time.monotonic() + timeout
        data = bytearray()
        try:
            assert child.stdout is not None
            while block := read_screen(child.stdout.fileno(), end):
                data.extend(block)
                if len(data) > 32768:
                    raise TerminalError(TerminalFault.PROMPT)
            status = child.wait(timeout=max(0, end - time.monotonic()))
            phrases = [line[2:-2] for line in data.splitlines()
                       if line.startswith(b"[ ") and line.endswith(b" ]")]
            if status or len(phrases) != 1:
                raise TerminalError(TerminalFault.PROMPT)
            return phrases[0]
        except subprocess.TimeoutExpired:
            raise TerminalError(TerminalFault.TIMEOUT) from None
        finally:
            if child.returncode is None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait(timeout=2)
