"""A size limit, a label and a pin survive a recovery, and prune obeys the pin."""

from pathlib import Path
import json
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from progress_terminal import Terminal, generated_words

LIMIT = 1 << 40
LABEL = "before the move"


def exercise(binary, root):
    first, second, source, disk = [
        root / name for name in ("first", "second", "source", "disk")
    ]
    source.mkdir()

    def read(config, *args, codes=(0,)):
        done = subprocess.run([binary, "-c", str(config), *args],
                              stdin=subprocess.DEVNULL, capture_output=True)
        assert done.returncode in codes, (args, done)
        return done.stdout

    def run(config, text):
        (source / "file").write_text(text)
        read(config, "run", "t")

    def prune(config):
        with Terminal(root, [binary, "-c", str(config), "prune", "t", "--keep-last", "1"]) as tty:
            tty.until(b"Type yes to continue: ")
            tty.send(b"yes\n")
            tty.finish(0)

    # Not ok (1) after a recovery, until the next run has published.
    def status(config):
        return json.loads(read(config, "status", "t", "--json", codes=(0, 1)))

    def check_limit(config):
        [site] = status(config)["destinations"]
        limit = site["size_limit"]
        assert limit["bytes"] == LIMIT, limit
        assert limit["used_bytes"] > 0, limit
        text = read(config, "status", "t", codes=(0, 1)).decode()
        [line] = [line for line in text.splitlines() if "Size limit" in line]
        assert "1.00 TiB (" in line and line.endswith(" on record)"), line
        assert "(size limit 1.00 TiB)" in read(config, "show").decode()
        return site["id"]

    def restored(config, version):
        listed = subprocess.run([binary, "-c", str(config), "view", "t", "--version", version],
                                stdin=subprocess.DEVNULL, capture_output=True)
        return listed.returncode, listed.stdout.decode()

    created = subprocess.run(
        [binary, "-c", str(first), "new", "t", "-d", str(source), "-t", str(disk)],
        stdin=subprocess.DEVNULL, capture_output=True, check=True,
    )
    phrase = generated_words(created.stdout, created.stderr)
    run(first, "one")
    [site] = status(first)["destinations"]
    assert "size_limit" not in site, site
    assert b"size limit" not in read(first, "show")
    read(first, "edit", "t", "--size-limit", str(site["id"]), "1T",
         "--pin", "1", "--label", "1", LABEL)
    check_limit(first)
    run(first, "two")
    run(first, "three")

    # Another machine, with the words and the disk alone.
    with Terminal(root, [binary, "-c", str(second), "recover", "t", "--from", str(disk)]) as tty:
        tty.until(b"24 founding recovery words")
        tty.send_secret(phrase)
        tty.until(b"Install it? Type yes to continue: ")
        tty.send(b"yes\n")
        tty.finish(0)
    number = check_limit(second)
    code, view = restored(second, "1")
    assert code == 0 and f"Label: {LABEL}" in view and "Pinned" in view.splitlines(), view

    run(second, "four")
    run(second, "five")
    prune(second)
    assert status(second)["versions"] == {"completed": 2, "pruned": 3}, status(second)
    assert restored(second, "1")[0] == 0

    read(second, "edit", "t", "--unpin", "1", "--clear-size-limit", str(number))
    prune(second)
    assert status(second)["versions"] == {"completed": 1, "pruned": 4}, status(second)
    assert restored(second, "1")[0] != 0
    assert "size_limit" not in status(second)["destinations"][0]
    assert b"size limit" not in read(second, "show")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        exercise(sys.argv[1], Path(directory).resolve())
