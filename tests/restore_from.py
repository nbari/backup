"""Exercise published reads and the binary stdout contract through a PTY."""

import errno
import json
import os
from pathlib import Path
import random
import re
import select
import sqlite3
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
from progress_terminal import Terminal


def tree(root):
    return {path.relative_to(root): None if path.is_dir() else path.read_bytes()
            for path in root.rglob("*")}


def exercise(binary, root):
    config, source, disk, scratch = [root / name for name in ("config", "source", "disk", "scratch")]
    source.mkdir()
    disk.mkdir()
    scratch.mkdir()
    closed = root / "closed"
    witness = closed / "witness"
    witness.mkdir(parents=True)
    missing = root / "missing"
    existing = root / "existing"
    existing.mkdir()
    (existing / "t.db").write_bytes(b"local catalog canary")
    original = tree(existing)
    name = os.fsdecode(b"raw-\xff")
    path = source / name
    data = random.Random(91).randbytes(5 * 1024 * 1024)
    try:
        path.write_bytes(data)
    except OSError as err:
        if err.errno != errno.EILSEQ:
            raise
        name = "portable-name"
        path = source / name
        path.write_bytes(data)
    (source / "link").symlink_to(name)
    protected = source / "protected"
    protected.mkdir()
    catalog_names = ("local.db", "local.db-wal", "local.db-shm", "local.db-journal")
    linked_names = ("key", "writer-lock", "reader-lock")
    for name_to_restore in (*catalog_names, *linked_names):
        (protected / name_to_restore).write_bytes(b"archived file")

    def cmd(*args, cfg=config):
        return [binary, "-c", str(cfg), *args]

    created = subprocess.run(cmd("new", "t", "-d", str(source), "--to", str(disk),
                                 "--to", str(witness)),
                             capture_output=True, check=True)
    phrase = re.search(rb"\[ ([a-z ]+) \]", created.stdout).group(1)
    report = subprocess.run(cmd("run", "t", "--json"), capture_output=True, check=True)
    disk_result, witness_result = json.loads(report.stdout)["destinations"]
    code = disk_result["catalog_code"]
    assert code and code == witness_result["catalog_code"], report.stdout
    offline = ("--from", str(disk), "--temp-dir", str(scratch))
    saved = tree(disk)
    saved_witness = tree(witness)

    mistyped = subprocess.run(cmd("view", "t", *offline, "--exactly", "backup-catalog-1-00",
                                  cfg=missing), capture_output=True)
    assert mistyped.returncode == 1 and b"catalog code" in mistyped.stderr.lower(), mistyped
    assert b"typing error" in mistyped.stderr and b"backup-catalog-1-00" not in mistyped.stderr

    def unchanged(dest):
        assert not missing.exists()
        assert tree(existing) == original
        assert not list(scratch.iterdir())
        assert tree(disk) == dest
        assert tree(witness) == saved_witness

    def read(args, *, cfg=missing, status=0, confirm=False, closed_pipe=False, extra=None,
             before_yes=None):
        with Terminal(root, cmd(*args, cfg=cfg), split=True, redirect=True,
                      extra=extra, closed_pipe=closed_pipe) as tty:
            tty.until(b"mnemonic")
            tty.send(phrase + b"\n")
            if confirm:
                tty.until(b"Use it? Type yes")
                assert b"catalog generation 1, latest version 1, completed" in tty.seen
                if before_yes is not None:
                    before_yes()
                tty.send(b"yes\n")
            terminal = tty.finish(status)
            assert terminal.count(b"mnemonic") == 1, terminal
            return tty.out.read_bytes(), tty.err.read_bytes()

    listing, err = read(("view", "t", "--depth", "0", *offline), confirm=True)
    assert (b"raw-\\xFF" if name != "portable-name" else b"portable-name") in listing, listing
    unchanged(saved)
    exact_listing, err = read(("view", "t", "--depth", "0", *offline, "--exactly", code))
    assert exact_listing == listing, exact_listing
    assert b"given with --exactly" in err and b"--at-least" not in err, err
    unchanged(saved)
    with Terminal(root, cmd("view", "t", *offline, cfg=missing), split=True) as tty:
        tty.until(b"mnemonic")
        tty.send(phrase + b"\n")
        tty.until(b"Use it? Type yes")
        assert list(scratch.iterdir())
        tty.send(b"\x03")
        tty.deadline = time.monotonic() + 10
        assert b"Interrupted" in tty.finish(1)
    unchanged(saved)
    into = root / "out"
    summary, err = read(("restore", "t", str(path), "--literal", "--into", str(into),
                         *offline, "--at-least", "1"), cfg=existing)
    assert b"local catalog is left alone" in err, err
    assert b"version 1" in summary, summary
    assert (into / path.relative_to("/")).read_bytes() == data
    unchanged(saved)

    subtree_out = root / "subtree-out"
    summary, _ = read(("restore", "t", str(protected), "--into", str(subtree_out),
                       *offline, "--exactly", code))
    assert b"Restored 7 of 7 file(s)" in summary, summary
    assert tree(subtree_out / protected.relative_to("/")) == tree(protected)
    unchanged(saved)

    links = root / "linked-config"
    links.mkdir()
    guarded = into / protected.relative_to("/")
    guarded.mkdir()
    for local, target in zip(("db", "wkey", "lock", "read"),
                             (catalog_names[0], *linked_names)):
        (links / f"t.{local}").symlink_to(guarded / target)
    for name_to_keep in (*catalog_names, *linked_names):
        if name_to_keep != "local.db-shm":
            (guarded / name_to_keep).write_bytes(b"live backup file")
    before = tree(guarded)
    linked = {link.name: os.readlink(link) for link in links.iterdir()}
    summary, err = read(("restore", "t", str(protected), "--into", str(into),
                         "--overwrite", *offline, "--at-least", "1"), cfg=links, status=1)
    assert b"Restored 0 of 7 file(s)" in summary and b"belongs to the backup" in err, err
    assert tree(guarded) == before
    assert {link.name: os.readlink(link) for link in links.iterdir()} == linked
    unchanged(saved)

    def leave_foreign_file():
        staging, = scratch.iterdir()
        (staging / "foreign").touch()

    cleanup_out = root / "cleanup"
    summary, err = read(("restore", "t", str(path), "--literal", "--into", str(cleanup_out),
                         *offline), status=1, confirm=True, before_yes=leave_foreign_file)
    remnant, = scratch.iterdir()
    assert b"Restored 1 of 1 file(s)" in summary, summary
    assert b"cannot remove catalog scratch" in err and os.fsencode(remnant) in err, err
    assert (cleanup_out / path.relative_to("/")).read_bytes() == data
    for entry in remnant.iterdir():
        entry.unlink()
    remnant.rmdir()
    unchanged(saved)

    stream = ("restore", "t", str(path), "--literal", "--stdout")
    stdout, err = read((*stream, *offline), confirm=True, extra={"RUST_LOG": "backup=debug"})
    assert stdout == data
    assert b"catalog generation 1" in err, err
    unchanged(saved)
    stdout, err = read((*stream, *offline, "--exactly", code))
    assert stdout == data and b"catalog generation 1" in err, err
    unchanged(saved)
    stdout, err = read(stream, cfg=config)
    assert stdout == data
    unchanged(saved)
    stdout, err = read(stream, cfg=config, status=1, closed_pipe=True)
    assert not stdout and b"standard output is incomplete" in err and b"Broken pipe" in err, err
    assert b"panicked" not in err, err
    unchanged(saved)

    for cfg, args in ((config, stream), (existing, (*stream, *offline, "--at-least", "1"))):
        with Terminal(root, cmd(*args, cfg=cfg), redirect=True, blocked_pipe=True) as tty:
            tty.until(b"mnemonic")
            tty.send(phrase + b"\n")
            assert select.select([tty.pipe], [], [], 30)[0], "no bytes arrived at the blocked pipe"
            if cfg == existing:
                assert list(scratch.iterdir())
            tty.send(b"\x03")
            tty.deadline = time.monotonic() + 10
            tty.finish(1)
            prefix = os.read(tty.pipe, len(data))
            assert 0 < len(prefix) < len(data) and data.startswith(prefix)
            assert b"Interrupted. Standard output is incomplete." in tty.err.read_bytes()
        unchanged(saved)

    stdout, err = read(("-q", *stream, *offline, "--at-least", "1"), cfg=existing)
    assert stdout == data and b"Using the published catalog" not in err, err
    unchanged(saved)

    if os.geteuid() != 0:
        closed.chmod(0)
        try:
            denied_out = root / "denied"
            _, err = read(("restore", "t", str(path), "--literal", "--into", str(denied_out),
                           *offline, "--at-least", "1"), status=1)
            assert os.fsencode(witness) in err and b"Use --stdout" in err, err
            assert b"an account that can look up this path" in err and not denied_out.exists(), err
            stdout, _ = read((*stream, *offline, "--at-least", "1"))
            assert stdout == data
        finally:
            closed.chmod(0o700)
        unchanged(saved)

    stdout, err = read((*stream, *offline, "--at-least", "1"), status=1, closed_pipe=True)
    assert not stdout and b"standard output is incomplete" in err and b"Broken pipe" in err, err
    unchanged(saved)
    stdout, err = read(("view", "t", *offline, "--at-least", "1"), status=1, closed_pipe=True)
    assert not stdout and b"Broken pipe" in err and b"panicked" not in err, err
    unchanged(saved)
    stdout, err = read(("view", "t", "--from", str(disk), "--temp-dir", str(disk)), status=1)
    assert not stdout and b"outside the selected destination" in err, err
    unchanged(saved)

    for target in (source, source / "link"):
        rejected = subprocess.run(cmd("restore", "t", str(target), "--stdout"),
                                  capture_output=True)
        assert rejected.returncode == 1 and not rejected.stdout
        assert b"requires a single regular file" in rejected.stderr, rejected.stderr
    with Terminal(root, cmd(*stream, *offline, cfg=missing)) as tty:
        rejected = tty.finish(1)
        assert b"Standard output is a terminal" in rejected and b"mnemonic" not in rejected
    unchanged(saved)

    with sqlite3.connect(f"file:{config / 't.db'}?mode=ro", uri=True) as catalog:
        first, second = catalog.execute("""
            SELECT hex(p.hash), pe.offset, c.size
            FROM Entries AS f JOIN ContentChunks AS cc USING (content_id)
            JOIN Chunks AS c USING (chunk_id)
            JOIN Encodings AS e USING (chunk_id) JOIN PackEntries AS pe USING (enc_id)
            JOIN Packs AS p USING (pack_id)
            WHERE f.name = ? AND cc.seq IN (0, 1) ORDER BY cc.seq
            """, (os.fsencode(name),)).fetchall()
    pack, offset, _ = second
    pack = pack.lower()
    packed = next(disk.glob(f"*/packs/{pack[:2]}/{pack}"))
    with packed.open("r+b") as damaged:
        damaged.seek(offset)
        original_byte = damaged.read(1)
        damaged.seek(offset)
        damaged.write(bytes([original_byte[0] ^ 1]))
    damaged_tree = tree(disk)
    stdout, err = read((*stream, *offline, "--at-least", "1"), status=1)
    assert stdout == data[:first[2]], len(stdout)
    assert b"standard output is incomplete" in err and b"cannot read chunk 1" in err, err
    unchanged(damaged_tree)

    with packed.open("r+b") as repaired:
        repaired.seek(offset)
        repaired.write(original_byte)
    for _ in range(2):
        report = subprocess.run(cmd("run", "t", "--json"), capture_output=True, check=True)
    latest = json.loads(report.stdout)["destinations"][0]["catalog_code"]
    assert latest and latest != code
    old_head, = disk.glob("*/heads/1")
    prune = cmd("prune", "t", "--keep-last", "3")
    plan = b"Would remove 0 version(s). Oldest kept version: 1."
    preview = subprocess.run([*prune, "--dry-run"], capture_output=True, check=True)
    assert plan in preview.stdout
    with Terminal(root, prune) as tty:
        tty.until(b"Type yes to continue:")
        assert plan in tty.seen
        tty.send(b"no\n")
        assert b"Prune was not confirmed" in tty.finish(1)
    assert old_head.exists()
    with Terminal(root, prune) as tty:
        tty.until(b"Type yes to continue:")
        assert plan in tty.seen
        tty.send(b"yes\n")
        tty.finish()
    assert not old_head.exists()
    for args in (("view", "t", *offline), (*stream, *offline)):
        stdout, err = read((*args, "--exactly", code), status=1)
        assert not stdout and b"Catalog generation 1 is not at this destination: it was pruned, or never published there" in err, err
        assert b"Nothing was used" in err and b"Nothing was installed" not in err, err
        assert b"code of a newer run" in err, err
        assert not list(scratch.iterdir()) and not missing.exists()
    recovery_config = root / "recovery"
    recovery_config.mkdir(mode=0o700)
    _, err = read(("recover", "t", "--from", str(disk), "--exactly", code),
                  cfg=recovery_config, status=1)
    assert b"Nothing was installed" in err and b"pruned" in err, err
    assert {path.name for path in recovery_config.iterdir()} == {"t.lock"}
    summary, _ = read(("recover", "t", "--from", str(disk), "--exactly", latest),
                      cfg=recovery_config)
    assert b"catalog generation 3" in summary and (recovery_config / "t.db").is_file(), summary

    path.write_bytes(b"saved bytes of the torn reading")
    subprocess.run(cmd("run", "t"), capture_output=True, check=True)
    with sqlite3.connect(config / "t.db") as catalog:
        assert catalog.execute(
            "UPDATE Entries SET torn = 1 WHERE name = ? AND first_version = 4",
            (os.fsencode(path.name),),
        ).rowcount == 1
    stdout, err = read(("-q", *stream), cfg=config)
    assert stdout == path.read_bytes()
    escaped = b"raw-\\xFF" if name != "portable-name" else b"portable-name"
    assert b"1 selected file(s) in version 4 changed while being read" in err, err
    assert escaped in err, err

    for flags in ((), ("-q",)):
        with Terminal(root, cmd(*flags, "prune", "t", "--keep-last", "1"),
                      split=True, redirect=True) as tty:
            tty.until(b"Type yes to continue:")
            warning = bytes(tty.seen).split(b"Type yes to continue:", 1)[0]
            assert b"last whole reading of 1 file(s)" in warning, warning
            assert escaped in warning and b"--keep-version 3" in warning, warning
            tty.send(b"no\n")
            tty.finish(1)
    with sqlite3.connect(config / "t.db") as catalog:
        assert catalog.execute(
            "SELECT count(*) FROM Versions WHERE completed_at IS NOT NULL",
        ).fetchone() == (4,)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        exercise(sys.argv[1], Path(directory).resolve())
