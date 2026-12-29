"""The prompt of a quiet live prune shows what would be lost before it asks."""

from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from progress_terminal import Terminal

WARNING = b"last whole reading of 1 file(s)"


def exercise(binary, root):
    config, source, disk = [root / name for name in ("config", "source", "disk")]
    source.mkdir()

    def cmd(*args):
        return [binary, "-c", str(config), *args]

    subprocess.run(cmd("new", "t", "-d", str(source), "-t", str(disk)),
                   capture_output=True, check=True)
    for text in ("whole", "torn once", "torn once more"):
        (source / "file").write_text(text)
        subprocess.run(cmd("run", "t"), capture_output=True, check=True)
    catalog = sqlite3.connect(config / "t.db")
    marked = catalog.execute("UPDATE Entries SET torn = 1 WHERE kind = 'file' AND first_version > 1")
    assert marked.rowcount == 2, marked.rowcount
    catalog.commit()
    catalog.close()

    for answer, status in ((b"no\n", 1), (b"yes\n", 0)):
        with Terminal(root, cmd("-q", "prune", "t", "--keep-last", "2"),
                      split=True, redirect=True) as tty:
            tty.until(b"Type yes to continue: ")
            shown, _, _ = bytes(tty.seen).partition(b"Type yes to continue: ")
            assert shown.count(WARNING) == 1, shown
            assert b"--keep-version 1" in shown, shown
            tty.send(answer)
            tty.finish(status)
            assert tty.out.read_bytes() == b""
            assert WARNING not in tty.err.read_bytes()
        again = subprocess.run(cmd("prune", "t", "--keep-last", "2", "--dry-run"),
                               capture_output=True, check=True)
        assert (WARNING in again.stdout) == (status == 1), again


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        exercise(sys.argv[1], Path(directory).resolve())
