"""Check that old local and published backups survive command refusals."""

import gzip
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from progress_terminal import Terminal
from restore_from import tree

FIXTURE = Path(__file__).parent / "fixtures" / "release-0.5.6"
NAMESPACE = "bfcfa682a26f3bdfe6e041fce76f297d8"
PHRASE = b"lock near valid lab address twice struggle exile shell foam fiber jelly"
REFUSAL = (
    b"This backup was made with 0.5.x. Keep that release and this directory until a "
    b"restore from a new backup has worked. Start a new backup with `backup new`."
)
DESTINATION_REFUSAL = (
    b"This destination holds a backup made with 0.5.x. Recover or restore it with 0.5.x. "
    b"The destination was left as it is. Use another prefix or directory for a new backup."
)


def refused(output, message=REFUSAL):
    assert output.count(message) == 1, output


def config_tree(root):
    return {
        path.relative_to(root): (
            info.st_ino, info.st_mode, info.st_mtime_ns, info.st_ctime_ns,
            None if path.is_dir() else path.read_bytes(),
        )
        for path in [root, *root.rglob("*")]
        for info in [path.stat()]
    }


def catalog(binary, root):
    cfg = root / "local"
    cfg.mkdir(mode=0o700)
    db = cfg / "old.db"
    db.write_bytes(gzip.decompress((FIXTURE / "catalog.sqlite.gz").read_bytes()))
    db.chmod(0o600)
    (cfg / "old.wkey").write_bytes(b"existing key cache")
    recipient = subprocess.run([binary, "recipient", "--new"], capture_output=True, check=True)
    recipient = next(line.decode() for line in recipient.stdout.splitlines()
                     if line.startswith(b"backup-recipient-"))

    def check():
        before = config_tree(cfg)
        shown = subprocess.run([binary, "-c", str(cfg), "show"], capture_output=True, check=True)
        refused(shown.stdout)
        assert config_tree(cfg) == before, "show"
        for args in (
            ("status", "old"), ("run", "old"), ("run", "old", "--dry-run"),
            ("prune", "old", "--keep-last", "1", "--yes"), ("verify", "old", "--repair"),
            ("edit", "old"), ("edit", "old", "-d", str(root)),
            ("edit", "old", "--add-recipient", recipient),
            ("edit", "old", "--rm-recipient", recipient),
            ("new", "old", "-t", str(root / "unused")),
            ("recover", "old", "--from", str(root / "unused")),
        ):
            result = subprocess.run([binary, "-c", str(cfg), *args], capture_output=True)
            assert result.returncode == 1, result
            refused(result.stderr)
            assert config_tree(cfg) == before, args

    conn = sqlite3.connect(db)
    assert conn.execute("PRAGMA user_version").fetchone() == (49,)
    assert conn.execute("PRAGMA journal_mode").fetchone() == ("wal",)
    conn.execute("INSERT INTO Config VALUES ('refusal-test', 'committed in the WAL')")
    conn.commit()
    assert (cfg / "old.db-wal").stat().st_size > 32
    assert (cfg / "old.db-shm").stat().st_size > 0
    check()
    conn.close()
    assert not (cfg / "old.db-wal").exists()
    check()
    (cfg / "old.lock").write_bytes(b"existing writer lock\n")
    (cfg / "old.read").write_bytes(b"existing reader lock\n")
    check()
    conn = sqlite3.connect(db)
    assert conn.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
    conn.close()
    check()


def publication(binary, root):
    disk = root / "disk"
    namespace = disk / NAMESPACE
    (namespace / "heads").mkdir(parents=True)
    shutil.copyfile(FIXTURE / "marker.bin", namespace / "destination")
    shutil.copyfile(FIXTURE / "head.bin", namespace / "heads" / "1")
    original = tree(disk)
    cfg = root / "recovered"
    cfg.mkdir(mode=0o700)
    into = root / "restored"
    for args in (
        ("recover", "old", "--from", str(disk)),
        ("restore", "old", "--from", str(disk), "--into", str(into)),
        ("view", "old", "--from", str(disk)),
    ):
        with Terminal(root, [binary, "-c", str(cfg), *args], split=True, redirect=True) as tty:
            tty.until(b"mnemonic")
            tty.send(PHRASE + b"\n")
            tty.finish(1)
            refused(tty.err.read_bytes(), DESTINATION_REFUSAL)
            assert not tty.out.read_bytes()
        assert not (cfg / "old.db").exists()
        assert not into.exists()
        assert tree(disk) == original, args
    subprocess.run([binary, "-c", str(cfg), "new", "fresh", "-t", str(disk)],
                   capture_output=True, check=True)
    assert len(list(disk.iterdir())) == 2
    assert tree(disk).items() >= original.items()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        catalog(sys.argv[1], root)
        publication(sys.argv[1], root)
