"""Confirmation uses the controlling terminal and cleans up after refusal."""

from pathlib import Path
import fcntl
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import termios

sys.dont_write_bytecode = True
from progress_terminal import Terminal, generated_words

WARNING = b"last whole reading of 1 file(s)"


def exercise(binary, root):
    config, source, disk, other = [
        root / name for name in ("config", "source", "disk", "other")
    ]
    source.mkdir()

    def cmd(*args):
        return [binary, "-c", str(config), *args]

    created = subprocess.run(
        cmd("new", "t", "-d", str(source), "-t", str(disk), "-t", str(other)),
        capture_output=True, check=True,
    )
    phrase = generated_words(created.stdout, created.stderr)
    for text in ("whole", "torn once", "torn once more"):
        (source / "file").write_text(text)
        subprocess.run(cmd("run", "t"), capture_output=True, check=True)
    catalog = sqlite3.connect(config / "t.db")
    marked = catalog.execute("UPDATE Entries SET state = 1 WHERE kind = 'file' AND first_version > 1")
    assert marked.rowcount == 2, marked.rowcount
    catalog.commit()
    catalog.close()

    def objects():
        return {
            path.relative_to(root)
            for target in (disk, other)
            for path in target.rglob("*")
            if path.is_file()
        }

    before = objects()
    cases = (
        (b"no\n", 1, False),
        (b"\x04", 1, False),
        (b"\x03", 1, False),
        (b"\x03\x03", 1, True),
        (b"yes\n", 0, True),
    )
    for answer, status, no_stdin in cases:
        with Terminal(root, cmd("-q", "prune", "t", "--keep-last", "2"),
                      split=True, redirect=True, no_stdin=no_stdin) as tty:
            tty.until(b"Type yes to continue: ")
            shown, _, _ = bytes(tty.seen).partition(b"Type yes to continue: ")
            assert shown.count(WARNING) == 1, shown
            assert b"--keep-version 1" in shown, shown
            tty.send(answer)
            tty.finish(status)
            assert tty.out.read_bytes() == b""
            err = tty.err.read_bytes()
            assert WARNING not in err
            if b"\x03" in answer:
                assert err == b"Error: Interrupted\n", err
            if status == 1:
                assert objects() == before
                assert not list(config.glob(".backup-scratch-*"))
                subprocess.run(cmd("-q", "run", "t", "--dry-run"),
                               capture_output=True, check=True)
        again = subprocess.run(cmd("prune", "t", "--keep-last", "2", "--dry-run"),
                               capture_output=True, check=True)
        assert (WARNING in again.stdout) == (status == 1), again

    with Terminal(root, cmd("-q", "prune", "t", "--keep-last", "1"), split=True) as tty:
        settings = termios.tcgetattr(tty.master)
        tty.until(b"Type yes to continue: ")
        assert termios.tcgetattr(tty.master) == settings
        # Keep the slave open until after the settings check. The PTY can
        # otherwise disappear as soon as the command writes its error.
        with open(tty.slave.read_text(), "rb", buffering=0) as slave:
            tty.send(b"\x03")
            tty.until(b"Error: Interrupted")
            assert termios.tcgetattr(slave) == settings
        tty.finish(1)

    # A background group cannot ask a foreground user's terminal for approval.
    with Terminal(root, cmd("-q", "prune", "t", "--keep-last", "1"),
                  split=True, redirect=True, background=True) as tty:
        assert b"Type yes to continue:" not in tty.finish(1)
        assert b"background process group" in tty.err.read_bytes()

    with (config / "t.lock").open("r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with Terminal(root, cmd("prune", "t", "--wait", "--keep-last", "1")) as tty:
            tty.until(b"Waiting for another backup command")
            tty.send(b"\x03")
            tty.finish(-signal.SIGINT)

    before = objects()
    with Terminal(root, cmd("-q", "prune", "t", "--keep-last", "1")) as tty:
        tty.until(b"Type yes to continue:")
        os.kill(tty.pid, signal.SIGTERM)
        tty.finish(-signal.SIGTERM)
    assert objects() == before

    # SIGINT before confirmation still terminates the command by signal.
    fresh = root / "recover"
    recover = [binary, "-c", str(fresh), "recover", "t", "--from", str(disk)]
    with Terminal(root, recover, split=True, redirect=True) as tty:
        tty.until(b"24 founding recovery words")
        tty.send(b"\x03")
        tty.finish(-signal.SIGINT)
    with Terminal(root, recover, split=True, redirect=True, no_stdin=True) as tty:
        tty.until(b"24 founding recovery words")
        tty.send_secret(phrase)
        tty.until(b"Install it? Type yes to continue: ")
        tty.send(b"\x03")
        tty.finish(1)
        assert tty.err.read_bytes() == b"Error: Interrupted\n"
    assert not list(fresh.glob(".new-*"))
    assert not (fresh / "t.db").exists()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        exercise(sys.argv[1], Path(directory).resolve())
