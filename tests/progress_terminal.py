"""Linux PTY cases for the real command and its terminal drawing side."""

import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

CLEAR = b"\r\x1b[2K"
# Only ends a hang: an instrumented build on a loaded host is slow.
PATIENCE = 180
SCAN = CLEAR + b"Scan"


def generated_words(stdout, stderr):
    matches = re.findall(rb"^\[ (.*) \]$", stdout, re.M)
    assert len(matches) == 1, "expected one bracketed phrase"
    phrase, = matches
    assert re.fullmatch(rb"[a-z]+(?: [a-z]+){23}", phrase), "expected 24 words"
    assert stdout.count(phrase) == 1 and phrase not in stderr, "recovery words repeated"
    return phrase


class Terminal:
    def __init__(self, directory, argv, *, split=False, redirect=False,
                 term="xterm", background=False, ignore=False, extra=None,
                 closed_pipe=False, blocked_pipe=False, no_stdin=False):
        self.out = directory / "stdout"
        self.err = directory / "stderr"
        self.slave = directory / "pty-name"
        self.out.write_bytes(b"")
        self.err.write_bytes(b"")
        self.seen = bytearray()
        self.secrets = []
        self.deadline = time.monotonic() + PATIENCE
        self.pipe, writer = os.pipe() if blocked_pipe else (None, None)
        self.pid, self.master = pty.fork()
        if self.pid == 0:
            try:
                fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 120, 0, 0))
                self.slave.write_text(os.ttyname(0))
                if background:
                    # The session leader keeps the terminal; backup is in a
                    # different group in the same session.
                    worker = os.fork()
                    if worker:
                        _, status = os.waitpid(worker, 0)
                        os._exit(os.waitstatus_to_exitcode(status) & 255)
                    os.setpgid(0, 0)
                if ignore:
                    signal.signal(signal.SIGINT, signal.SIG_IGN)
                else:
                    signal.signal(signal.SIGINT, signal.SIG_DFL)
                if closed_pipe or blocked_pipe:
                    reader, writer = os.pipe() if closed_pipe else (self.pipe, writer)
                    os.close(reader)
                    os.dup2(writer, 1)
                    os.close(writer)
                elif split:
                    with self.out.open("wb") as out:
                        os.dup2(out.fileno(), 1)
                if redirect:
                    with self.err.open("wb") as err:
                        os.dup2(err.fileno(), 2)
                if no_stdin:
                    # Keep the slave open while all three standard streams
                    # are redirected and backup has yet to open /dev/tty.
                    os.set_inheritable(os.dup(0), True)
                    with open(os.devnull, "rb") as stdin:
                        os.dup2(stdin.fileno(), 0)
                # CI turns backtraces on, and they would follow an error's line.
                os.environ.pop("RUST_BACKTRACE", None)
                os.environ.pop("RUST_LIB_BACKTRACE", None)
                os.environ.update({"TERM": term, **(extra or {})})
                os.execv(argv[0], argv)
            finally:
                os._exit(125)
        if blocked_pipe:
            os.close(writer)
        self.waited = False

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if not self.waited:
            os.kill(self.pid, signal.SIGKILL)
        os.close(self.master)
        if self.pipe is not None:
            os.close(self.pipe)
        if not self.waited:
            os.waitpid(self.pid, 0)

    def diagnostic(self, data):
        data = bytes(data)
        for phrase in self.secrets:
            data = data.replace(phrase, b"[redacted]")
        return data[-1000:]

    def read(self):
        remaining = max(0, self.deadline - time.monotonic())
        if not select.select([self.master], [], [], remaining)[0]:
            raise AssertionError(f"timeout waiting on the PTY: {self.diagnostic(self.seen)!r}")
        try:
            data = os.read(self.master, 65536)
        except OSError as err:
            if err.errno != errno.EIO:
                raise
            data = b""
        self.seen.extend(data)
        return data

    def until(self, marker, after=0):
        while marker not in self.seen[after:]:
            assert self.read(), f"did not see {marker!r}: {self.diagnostic(self.seen)!r}"

    def resize(self, columns):
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", 24, columns, 0, 0))

    def send_secret(self, phrase):
        # The prompt can arrive before the reader has disabled terminal echo.
        while termios.tcgetattr(self.master)[3] & termios.ECHO:
            assert time.monotonic() < self.deadline, "secret input did not disable echo"
            time.sleep(0.005)
        self.secrets.append(phrase)
        self.send(phrase + b"\n")

    def send(self, text):
        os.write(self.master, text)

    def fill_output(self):
        fd = os.open(self.slave.read_text(), os.O_WRONLY | os.O_NOCTTY | os.O_NONBLOCK)
        try:
            for block in (b"." * 4096, b"."):
                try:
                    while True:
                        os.write(fd, block)
                except BlockingIOError:
                    continue
        finally:
            os.close(fd)

    def exit_without_draining(self):
        end = time.monotonic() + 2
        while time.monotonic() < end:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.waited = True
                assert os.waitstatus_to_exitcode(status) == 0
                return
            time.sleep(0.01)
        raise AssertionError("the command waited for stalled terminal output")

    def finish(self, expected=0):
        # Drain before waiting for the session leader. On Darwin an unread
        # terminal can hold it at exit, even when stdout was redirected.
        while self.read():
            pass
        _, status = os.waitpid(self.pid, 0)
        self.waited = True
        actual = os.waitstatus_to_exitcode(status)
        stderr = self.err.read_bytes()
        if self.secrets:
            stdout = self.out.read_bytes()
            assert not any(phrase in output for phrase in self.secrets
                           for output in (self.seen, stderr, stdout)), "secret input was echoed"
        assert actual == expected, (actual, expected, self.diagnostic(self.seen),
                                    self.diagnostic(stderr))
        return bytes(self.seen)


def cleared_before(output, marker):
    before, sep, _ = output.rpartition(marker)
    assert sep, f"{marker!r} absent"
    # A frame ends in a bare carriage return; a message printed right after a
    # clear ends its line in CR LF.
    frames = list(re.finditer(re.escape(CLEAR) + rb"[^\r\n\x1b]+\r(?!\n)", before))
    assert frames and CLEAR in before[frames[-1].end():], before[-400:]


def real_cli(binary, root, only=None):
    config = root / "config"
    source = root / "source"
    disk = root / "disk"
    for folder in (config, source, disk):
        folder.mkdir(mode=0o700)
    for index in range(4000):
        (source / f"small-{index}").write_bytes(b"same\n")
    # Keep the command alive after its initial frame, without an I/O shim.
    with (source / "large").open("wb") as large:
        large.truncate(256 * 1024 * 1024)

    def cmd(*args, cfg=config):
        return [binary, "-c", str(cfg), *args]

    created = subprocess.run(cmd("new", "t", "-d", str(source), "-t", str(disk)),
                             capture_output=True, check=True)
    phrase = generated_words(created.stdout, created.stderr)
    subprocess.run(cmd("run", "t"), capture_output=True, check=True)
    run = ("run", "t", "--dry-run", "--rehash")
    for case, opts, args in [
        ("split", {"split": True}, run),
        ("quiet", {"split": True}, ("-q", *run)),
        ("dumb", {"split": True, "term": "dumb"}, run),
        ("background", {"split": True, "background": True}, run),
        ("redirect", {"split": True, "redirect": True}, run),
        ("json", {"split": True}, ("status", "t", "--json")),
    ]:
        if only not in (None, case):
            continue
        with Terminal(root, cmd(*args), **opts) as tty:
            output = tty.finish()
            stdout = tty.out.read_bytes()
            assert CLEAR not in stdout
            if opts == {"split": True} and args == run:
                assert SCAN in output and b"Scanned" in stdout
            else:
                assert CLEAR not in output and CLEAR not in tty.err.read_bytes(), (opts, output[:300])
                if "--json" in args:
                    json.loads(stdout)

    if only in (None, "summary"):
        with Terminal(root, cmd(*run)) as tty:
            cleared_before(tty.finish(), b"Scanned ")

    for ignore in (False, True):
        if only not in (None, "ignored" if ignore else "drawing"):
            continue
        with Terminal(root, cmd(*run), ignore=ignore) as tty:
            tty.until(SCAN)
            tty.send(b"\x03")
            tty.deadline = time.monotonic() + (PATIENCE if ignore else 2)
            tty.finish(0 if ignore else -signal.SIGINT)

    if only in (None, "retry"):
        # Use a separate source so all reading and directory setup ends well
        # within the production margin.
        recent = root / "recent"
        recent.mkdir(mode=0o700)
        subprocess.run(cmd("new", "retry", "-d", str(recent), "-t", str(disk)),
                       capture_output=True, check=True)
        (recent / "changed").write_bytes(b"fresh bytes")
        with Terminal(root, cmd("run", "retry")) as tty:
            tty.until(b"Reading 1 changed file again")
            tty.send(b"\x03")
            tty.deadline = time.monotonic() + 1
            tty.finish(-signal.SIGINT)
        report = subprocess.run(cmd("run", "retry", "--json"),
                                capture_output=True, check=True)
        assert json.loads(report.stdout)["version"] == 1

    for at_question in (False, True):
        if only not in (None, "question" if at_question else "phrase"):
            continue
        recovered = root / f"recover-{at_question}"
        recovered.mkdir(mode=0o700)
        with Terminal(root, cmd("recover", "t", "--from", str(disk), cfg=recovered)) as tty:
            tty.until(b"24 founding recovery words")
            if at_question:
                tty.send_secret(phrase)
                tty.until(b"Install it?")
                if CLEAR in tty.seen:
                    cleared_before(bytes(tty.seen), b"Install it?")
            tty.send(b"\x03")
            # The question gives up its staging before the command ends.
            tty.deadline = time.monotonic() + (PATIENCE if at_question else 2)
            tty.finish(1 if at_question else -signal.SIGINT)
            assert not (recovered / "t.db").exists()


def probe(root, binary, test):
    env = "BACKUP_TEST_PROGRESS_PTY_PROBE"
    with Terminal(root, [binary, "--exact", test, "--nocapture"], split=True,
                  extra={env: "stall"}) as tty:
        tty.until(SCAN + b":")
        tty.fill_output()
        tty.send(b"\x04")
        tty.exit_without_draining()
    for mode, split, status in (("output", False, 0), ("output", True, 0), ("panic", False, 101)):
        with Terminal(root, [binary, "--exact", test, "--nocapture"], split=split,
                      extra={env: mode}) as tty:
            if mode == "output":
                tty.until(SCAN + b":")
                tty.resize(10)
                tty.until(SCAN + b"\r")
                after = len(tty.seen)
                tty.resize(120)
                tty.until(SCAN + b":", after=after)
                tty.send(b"\x04")
            transcript = tty.finish(status)
            if mode == "panic":
                cleared_before(transcript, b"probe panic")
            else:
                cleared_before(transcript, b"Warning: probe warning")
                cleared_before(transcript, b"probe prompt")
                if split:
                    assert b"trace message" in tty.out.read_bytes() and CLEAR not in tty.out.read_bytes()
                else:
                    cleared_before(transcript, b"trace message")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="backup-progress-") as tmp:
        os.environ["HOME"] = tmp
        os.environ["XDG_CONFIG_HOME"] = str(Path(tmp) / "xdg")
        os.environ.pop("RUST_LOG", None)
        if sys.argv[1] == "--probe":
            probe(Path(tmp), *sys.argv[2:])
        else:
            real_cli(sys.argv[1], Path(tmp), *sys.argv[2:])
