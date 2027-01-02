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
from progress_terminal import Terminal, generated_words


def tree(root):
    return {path.relative_to(root): None if path.is_dir() else path.read_bytes()
            for path in root.rglob("*")}


def exercise(binary, root):
    config, source, disk, scratch = [root / name for name in ("config", "source", "disk", "scratch")]
    source.mkdir()
    disk.mkdir()
    # The directory for temporary files can lie behind a link, as on macOS.
    (root / "scratch-behind-a-link").mkdir()
    scratch.symlink_to(root / "scratch-behind-a-link")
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
    linked_names = ("images", "writer-lock", "reader-lock", "writer", "pending-writer")
    for name_to_restore in (*catalog_names, *linked_names):
        (protected / name_to_restore).write_bytes(b"archived file")

    def cmd(*args, cfg=config):
        return [binary, "-c", str(cfg), *args]

    created = subprocess.run(cmd("new", "t", "-d", str(source), "--to", str(disk),
                                 "--to", str(witness)),
                             capture_output=True, check=True)
    phrase = generated_words(created.stdout, created.stderr)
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
            prompt = b"24 founding recovery words" if "--from" in args else b"24 recovery words"
            tty.until(prompt)
            tty.send_secret(phrase)
            if confirm:
                tty.until(b"Use it? Type yes")
                assert b"catalog generation 1, latest version 1, completed" in tty.seen
                if before_yes is not None:
                    before_yes()
                tty.send(b"yes\n")
            terminal = tty.finish(status)
            assert terminal.count(prompt) == 1, terminal
            return tty.out.read_bytes(), tty.err.read_bytes()

    listing, err = read(("view", "t", "--depth", "0", *offline), confirm=True)
    assert (b"raw-\\xFF" if name != "portable-name" else b"portable-name") in listing, listing
    unchanged(saved)
    exact_listing, err = read(("view", "t", "--depth", "0", *offline, "--exactly", code))
    assert exact_listing == listing, exact_listing
    assert b"given with --exactly" in err and b"--at-least" not in err, err
    unchanged(saved)
    with Terminal(root, cmd("view", "t", *offline, cfg=missing), split=True) as tty:
        tty.until(b"24 ")
        tty.send_secret(phrase)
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
    assert b"Restored 9 of 9 file(s)" in summary, summary
    assert tree(subtree_out / protected.relative_to("/")) == tree(protected)
    unchanged(saved)

    links = root / "linked-config"
    links.mkdir()
    guarded = into / protected.relative_to("/")
    guarded.mkdir()
    for local, target in zip(("t.db", "t.images", "t.lock", "t.read", "t.writer", ".t.tmp.writer"),
                             (catalog_names[0], *linked_names)):
        (links / local).symlink_to(guarded / target)
    for name_to_keep in (*catalog_names, *linked_names):
        if name_to_keep != "local.db-shm":
            (guarded / name_to_keep).write_bytes(b"live backup file")
    before = tree(guarded)
    linked = {link.name: os.readlink(link) for link in links.iterdir()}
    summary, err = read(("restore", "t", str(protected), "--into", str(into),
                         "--overwrite", *offline, "--at-least", "1"), cfg=links, status=1)
    assert b"Restored 0 of 9 file(s)" in summary and b"belongs to the backup" in err, err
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
    # A complete restore from a head whose signature fails exits with 5.
    head, = disk.glob("*/heads/*/00000000000000000001")
    signed = head.read_bytes()
    # The ML-DSA-65 half of the signature comes first, the Ed25519 half last.
    for at, flags in ((-3373, ()), (-1, ()), (-1, ("-q",))):
        broken = bytearray(signed)
        broken[at] ^= 1
        head.write_bytes(broken)
        stdout, err = read((*flags, *stream, *offline, "--at-least", "1"), status=5)
        assert stdout == data and b"admitted by its tag" in err, err
    head.write_bytes(signed)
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
            tty.until(b"24 ")
            tty.send_secret(phrase)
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
        assert b"Standard output is a terminal" in rejected and b"24 " not in rejected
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
    old_head, = disk.glob("*/heads/*/00000000000000000001")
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
            "UPDATE Entries SET state = 1 WHERE name = ? AND first_version = 4",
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


def version_tree(root):
    entries = {}
    groups = {}
    for path in [root, *sorted(root.rglob("*"))]:
        if path.is_symlink():
            contents = os.readlink(path)
        elif path.is_dir():
            contents = None
        else:
            contents = path.read_bytes()
        rel = path.relative_to(root)
        st = path.lstat()
        linked = None
        if not path.is_symlink() and path.is_file():
            linked = groups.setdefault((st.st_dev, st.st_ino), rel)
        entries[rel] = (st.st_mode, st.st_uid, st.st_gid, st.st_mtime_ns, linked, contents)
    return entries


def history(binary, root, remote, layout):
    config, source, disk, scratch = [root / name for name in ("config", "source", "disk", "scratch")]
    source.mkdir(mode=0o750)
    source.chmod(0o750)
    # The directory for temporary files can lie behind a link, as on macOS.
    (root / "scratch-behind-a-link").mkdir()
    scratch.symlink_to(root / "scratch-behind-a-link")
    missing = root / "no-catalog"

    def cmd(*args, cfg=config):
        return [binary, "-c", str(cfg), *args]

    def checked(*args):
        result = subprocess.run(cmd(*args), capture_output=True)
        assert result.returncode == 0, result
        return result.stdout

    def with_phrase(args, phrase, *, cfg=config, prompt=b"24 "):
        with Terminal(root, cmd(*args, cfg=cfg), split=True, redirect=True) as tty:
            tty.until(prompt)
            tty.send_secret(phrase)
            tty.finish()
            return tty.out.read_bytes()

    def generate(*args):
        result = subprocess.run(cmd(*args), stdin=subprocess.DEVNULL, start_new_session=True,
                                capture_output=True, check=True)
        return generated_words(result.stdout, result.stderr), result.stdout

    targets = {"disk": (str(disk),), "bucket": (remote,), "both": (str(disk), remote)}[layout]
    destinations = [arg for target in targets for arg in ("--to", target)]
    founder, _ = generate("new", "t", "-d", str(source), *destinations)
    other, generated = generate("recipient", "--new")
    recipient = re.search(rb"^backup-recipient-\S+$", with_phrase(
        ("recipient",), other, prompt=b"recovery phrase"
    ), re.M)[0]
    assert recipient in generated.splitlines()
    added = with_phrase(("edit", "t", "--add-recipient", recipient.decode()), founder,
                        prompt=b"recovery phrase")
    reference = re.search(rb"^backup-ref-\S+$", added, re.M)[0].decode()

    folder = source / "nested"
    folder.mkdir()
    filename = os.fsdecode(b"raw-\xff")
    try:
        (folder / filename).touch()
    except OSError as err:
        if err.errno != errno.EILSEQ:
            raise
        filename = "portable-name"
    payload = folder / filename
    payload.touch()
    (folder / "link").symlink_to(filename)
    kept = (2, 3, 4, 6)
    snapshots = {}
    rng = random.Random(917)
    values = [b"", rng.randbytes(17), rng.randbytes(4097)]
    os.link(payload, folder / "alias")
    for version in range(1, 7):
        # Fixed seed keeps this history reproducible, including duplicate content,
        # metadata-only changes, deletions, and names reappearing after absence.
        for i in range(8):
            item = folder / f"item-{i}"
            operation = rng.randrange(4)
            if operation == 0:
                item.unlink(missing_ok=True)
            elif operation != 1 or not item.exists():
                item.write_bytes(rng.choice(values))
                item.chmod(rng.choice((0o600, 0o640, 0o751)))
        payload.write_bytes(rng.randbytes(100 + version))
        payload.chmod(0o640 if version % 2 == 0 else 0o751)
        folder.chmod(0o750 if version % 2 == 0 else 0o711)
        if version == 3:
            (source / "new").write_bytes(b"a new path")
        if version == 4:
            (source / "new").rename(source / "renamed")
        if version == 6:
            (source / "renamed").unlink()
        report = json.loads(checked("run", "t", "--json"))
        assert report["version"] == version, report
        assert all(site["sealed_latest"] for site in report["destinations"]), report
        snapshots[version] = version_tree(source)

    def restore_tree(target, code, version, into, phrase, extra=()):
        with_phrase(("restore", "t", "--into", str(into), "--version", str(version),
                     "--from", target, "--exactly", code, "--temp-dir", str(scratch), *extra),
                    phrase, cfg=missing)
        actual = version_tree(into / source.relative_to("/"))
        assert actual.keys() == snapshots[version].keys(), (target, version, "path set")
        for path, expected in snapshots[version].items():
            assert actual[path] == expected, (target, version, path, actual[path][:5], expected[:5])
        assert not missing.exists() and not list(scratch.iterdir())

    for site, target in enumerate(targets):
        code = report["destinations"][site]["catalog_code"]
        for version in snapshots:
            restore_tree(target, code, version, root / f"all-{site}-{version}", founder)
    if layout != "both":
        return

    checked("prune", "t", "--keep-last", "1", "--keep-version", "2", "--keep-version", "3",
            "--keep-version", "4", "--yes")
    with sqlite3.connect(config / "t.db") as catalog:
        assert tuple(row[0] for row in catalog.execute(
            "SELECT version_id FROM Versions WHERE completed_at IS NOT NULL ORDER BY version_id"
        )) == kept
    final = json.loads(checked("verify", "t", "--json"))
    codes = [site["catalog_code"] for site in final["destinations"]]
    code = codes[0]
    assert code and codes == [code, code], final

    def listing(version):
        return "--literal", str(source), "--depth", "0", "--version", str(version)

    listings = {version: checked("-q", "view", "t", *listing(version)) for version in kept}
    original = tree(disk)
    for site, target in enumerate(targets):
        for reader, (phrase, extra) in enumerate(((founder, ()), (other, ("--reference", reference)))):
            published = ("--from", target, "--exactly", code, "--temp-dir", str(scratch), *extra)
            prompt = b"24 recovery words of a recipient" if extra else b"24 founding recovery words"
            for version in kept:
                shown = with_phrase(("-q", "view", "t", *listing(version), *published),
                                    phrase, cfg=missing, prompt=prompt)
                assert shown == listings[version], (target, reader, version, shown)
                into = root / f"restored-{site}-{reader}-{version}"
                restore_tree(target, code, version, into, phrase, extra)
    assert tree(disk) == original


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        if len(sys.argv) == 4:
            history(sys.argv[1], root, sys.argv[2], sys.argv[3])
        else:
            exercise(sys.argv[1], root)
