#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
exec python3 -I - <<'PY'
import errno
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile

if sys.version_info < (3, 9):
    sys.exit("drill fixture tests require Python 3.9 or newer")

checker = os.path.abspath("drill-manifest.py")
generator = os.path.abspath("drill-generate.py")
root = os.geteuid() == 0
stamp = 1700000000123456789
byte_name = b"bad-\xff"
odd = (br"bad-\xff", b"a\nb", br"a\nb", b"-dash")
target = b"outside\n\xff\\xff"


def invoke(label, *args, status=0):
    result = subprocess.run([sys.executable, "-I", *args], capture_output=True, timeout=10)
    assert result.returncode == status, (label, status, result.returncode,
                                         result.stdout, result.stderr)
    return result


def run(label, *args, status=0):
    return invoke(label, *args, status=status).stdout


def rows(data):
    records = [json.loads(line) for line in data.splitlines()]
    paths = [bytes.fromhex(r["path"]) for r in records]
    assert paths == sorted(set(paths)), "unique byte order"
    return dict(zip(paths, records))


def without_link_modes(records):
    return {key: {field: value for field, value in row.items()
                  if field != "mode" or row["type"] != "link"}
            for key, row in records.items()}


def save(name, data):
    with open(name, "wb") as stream:
        stream.write(data)


def encode(records):
    return b"".join(json.dumps(row).encode() + b"\n" for row in records)


def fixture(root, byte_names, reverse=False):
    os.makedirs(root + b"/dir")
    names = (*odd, byte_name) if byte_names else odd
    for name in reversed(names) if reverse else names:
        save(root + b"/" + name, name)
    for name in (b"one", b"other", b"two"):
        save(root + b"/" + name, b"same")
    os.link(root + b"/one", root + b"/dir/alias")
    os.link(root + b"/two", root + b"/two-alias")
    os.mkfifo(root + b"/pipe")
    os.symlink(target, root + b"/link")
    os.symlink(b"dir", root + b"/to-dir")
    with open(root + b"/hole", "wb") as stream:
        if reverse:
            stream.write(bytes(65536))
        else:
            stream.seek(65536)
        stream.write(b"x")
    for name in [b"dir/alias", *os.listdir(root), b"."]:
        os.utime(root + b"/" + name, ns=(stamp, stamp), follow_symlinks=False)


def reported(case, report, key, field):
    assert any(line.startswith(f"{key!r}: {field}".encode()) for line in report.splitlines()), (
        case, key, field, report)


def check(byte_names):
    src = os.getcwdb() + b"/source"
    out = b"out" + src
    fixture(src, byte_names)
    fixture(out, byte_names, reverse=True)
    before = run("no symlink traversal", checker, "write", src)
    after = run("restore placement", checker, "write", src, "--into", "out")
    records = rows(before)
    assert src in records and records[src]["mtime_ns"] == stamp, "root row"
    assert all(src + b"/" + name in records for name in odd), "byte names"
    assert (src + b"/" + byte_name in records) == byte_names, "byte-name probe outcome"
    assert bytes.fromhex(records[src + b"/link"]["target"]) == target, "link bytes"
    assert src + b"/to-dir/alias" not in records, "link traversal"
    assert records[src + b"/hole"]["sha256"] == hashlib.sha256(bytes(65536) + b"x").hexdigest()
    save("before", before)
    save("after", after)
    compare = (checker, "compare", "before", "after")
    run("baseline with different inodes", *compare)
    assert without_link_modes(records) == without_link_modes(rows(after)), "allocation leaked"
    save("after", encode(reversed(list(records.values()))))
    run("reordered records", *compare)
    save("after", after + after)
    run("duplicate key", *compare, status=2)
    save("after", b"{not json}\n")
    run("malformed manifest", *compare, status=2)
    # An unexpected exception is not an ordinary difference either.
    boundary = """
import json, runpy, sys
def fail(*args, **kwargs):
    raise RuntimeError("injected unexpected exception")
json.loads = fail
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""
    result = invoke("unexpected exception", "-c", boundary, *compare, status=2)
    assert not result.stdout and b"unexpected RuntimeError" in result.stderr

    def mismatch(case, changed, *expected):
        save("after", encode(changed.values()))
        report = run(case, *compare, status=1)
        for key, field in expected:
            reported(case, report, key, field)

    single = src + b"/other"
    pipe = src + b"/pipe"
    link = src + b"/link"
    for case, key, field, value in (
        ("content", single, "sha256", hashlib.sha256(b"else").hexdigest()),
        ("length", single, "size", 5),
        ("permissions", single, "mode", 0o400),
        ("setuid", single, "mode", 0o4600),
        ("setgid", single, "mode", 0o2600),
        ("sticky", src, "mode", 0o1700),
        ("mtime ns", single, "mtime_ns", stamp + 1),
        ("directory mtime", src, "mtime_ns", stamp + 1),
        ("symlink mtime", link, "mtime_ns", stamp + 1),
        ("FIFO mtime", pipe, "mtime_ns", stamp + 1),
        ("FIFO mode", pipe, "mode", 0o400),
        ("link bytes", link, "target", (target + b"!").hex()),
        ("type", pipe, "type", "dir"),
    ):
        mismatch(case, {**records, key: dict(records[key], **{field: value})}, (key, field + " "))
    for kind, key in (("file", single), ("directory", src), ("symlink", link), ("FIFO", pipe)):
        for field in ("uid", "gid"):
            changed = dict(records[key], **{field: records[key][field] + 1})
            mismatch(f"{kind} {field}", {**records, key: changed}, (key, field + " "))
    for kind, key in (("file", single), ("directory", src + b"/dir"), ("symlink", link)):
        changed = dict(records[pipe], path=key.hex())
        mismatch(f"{kind} type", {**records, key: changed}, (key, "type "))
    save("after", encode(dict(row, mode=row["mode"] ^ 0o77) if key == link else row
                         for key, row in records.items()))
    run("symlink mode ignored", *compare)
    mismatch("all fields", {**records, src: dict(records[src], mode=0o500, mtime_ns=stamp+1),
                            pipe: dict(records[pipe], mode=0o400)},
             (src, "mtime_ns "), (src, "mode "), (pipe, "mode "))
    for key in (single, src):
        missing = records.copy()
        del missing[key]
        mismatch("missing", missing, (key, "missing entry"))

    debris = b"out/.backup-restore.left.tmp"
    save(debris, b"")
    save("after", run("staging debris", checker, "write", src, "--into", "out"))
    report = run("unexpected sibling", *compare, status=1)
    assert b".backup-restore.left.tmp" in report and b"extra entry" in report
    os.unlink(debris)

    # Same data, metadata, and number of names per set; only membership changes.
    for exchange in (True, False):
        for name, first, second in ((b"dir/alias", b"one", b"two"),
                                    (b"two-alias", b"two", b"one")):
            path = out + b"/" + name
            os.unlink(path)
            os.link(out + b"/" + (second if exchange else first), path)
            os.utime(os.path.dirname(path), ns=(stamp, stamp))
        if exchange:
            case = "equal-size hard-link exchange"
            save("after", run(case, checker, "write", src, "--into", "out"))
            report = run(case, *compare, status=1)
            for name in (b"one", b"two", b"two-alias"):
                reported(case, report, src + b"/" + name, "group ")

    for case, name in (("split", b"dir/alias"), ("merge", b"other")):
        path = out + b"/" + name
        os.unlink(path)
        if case == "split":
            save(path, b"same")
        else:
            os.link(out + b"/one", path)
        for item in (path, os.path.dirname(path)):
            os.utime(item, ns=(stamp, stamp))
        save("after", run(case, checker, "write", src, "--into", "out"))
        report = run(case, *compare, status=1)
        assert all(b"group" in line for line in report.splitlines()) and report, report
        reported(case, report, src + (b"/one" if case == "split" else b"/other"), "group ")
        if case == "split":
            os.unlink(path)
            os.link(out + b"/one", path)
            os.utime(out + b"/dir", ns=(stamp, stamp))

    for name in (() if root else (b"one", b"dir")):
        path = src + b"/" + name
        found = os.lstat(path)
        mode = found.st_mode
        # Every name of what is made unreadable fails (a file's other names
        # too: one is also dir/alias); which the walk meets first is the
        # directory's listing order, so the error may name any of them.
        names = [src + b"/" + n for n in (b"one", b"dir/alias", b"dir")
                 if os.path.samestat(os.lstat(src + b"/" + n), found)]
        os.chmod(path, 0)
        try:
            result = invoke(f"read failure {name!r}", checker, "write", src, status=2)
            assert not result.stdout and b"Permission denied" in result.stderr and any(
                result.stderr.endswith(b": " + repr(n).encode() + b"\n") for n in names), result
        finally:
            os.chmod(path, mode)
    os.symlink(src, "alias")
    run("root link", checker, "write", "alias", status=2)
    run("ancestor link", checker, "write", "alias/dir", status=2)
    run("missing source directory", checker, "write", "absent", status=2)

    sockname = b"/sock\n" + (b"\xff" if byte_names else b"") + b"\\xFF"
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(b"source" + sockname)
    os.utime(src, ns=(stamp, stamp))
    special = rows(run("socket", checker, "write", src))
    assert special[src + sockname]["type"] == "socket"
    for kind in ("block", "char"):
        device = src + b"/" + kind.encode()
        special[device] = dict(records[pipe], path=device.hex(), type=kind)
    save("before", encode(special.values()))
    save("after", after)
    socket_reason = b"a socket is made by the program that listens on it"
    device_reason = b"devices are recorded, not restored"
    lines = [b"Left out: " + src + br"/sock\x0A" + (br"\xFF" if byte_names else b"") +
             br"\\xFF" + b": " + socket_reason + b"\n"]
    lines.extend(b"Left out: " + src + b"/" + kind + b": devices are recorded, not restored\n"
                 for kind in (b"block", b"char"))
    save("omitted", b"".join(lines))
    reported("missing report", run("missing report", *compare, status=1),
             src + sockname, "omission ")
    compare += ("--omitted", "omitted")
    run("exact omissions", *compare)
    for key in special.keys() - records.keys():
        mismatch("omitted path present", {**records, key: special[key]}, (key, "must be absent"))
    key = src + sockname
    mismatch("substitute", {**records, key: dict(records[pipe], path=key.hex())},
             (key, "must be absent"))
    save("after", after)
    for case, index, path, expected, wrong in (
        ("socket with device reason", 0, key, socket_reason, device_reason),
        ("device with socket reason", 1, src + b"/block", device_reason, socket_reason),
    ):
        changed = lines.copy()
        changed[index] = changed[index].replace(expected, wrong)
        save("omitted", b"".join(changed))
        reported(case, run(case, *compare, status=1), path, f"omission expected {expected!r}, got {wrong!r}")
    save("omitted", b"".join(lines).replace(b"/sock", b"/wrong"))
    reported("wrong report", run("wrong report", *compare, status=1), key, "omission ")

    save("after", encode(row for path, row in records.items() if path != pipe))
    save("omitted", b"".join(lines) + b"Left out: " + pipe + b": pipes are not restored on macOS\n")
    if sys.platform == "darwin":
        run("exact macOS pipe omission", *compare)
    else:
        reported("macOS pipe reason on another platform",
                 run("macOS pipe reason on another platform", *compare, status=1), pipe, "omission ")


def swapped_files():
    # Replace the path after lstat but before open. Use real descriptors
    # and inodes; the hook only makes the otherwise racy swap deterministic.
    script = r"""
import os
import runpy
import sys

checker, replacement = sys.argv[1:]
real_open = os.open
def swap(path, flags, *args, **kwargs):
    if path == os.path.abspath(b"swap/victim"):
        os.replace(replacement, path)
    return real_open(path, flags, *args, **kwargs)

os.open = swap
sys.argv = [checker, "write", "swap"]
runpy.run_path(checker, run_name="__main__")
"""
    os.mkdir("swap")
    for kind in ("regular", "FIFO", "symlink"):
        save("swap/victim", b"same")
        if kind == "regular":
            save("replacement", b"same")
        elif kind == "FIFO":
            os.mkfifo("replacement")
        else:
            os.link("swap/victim", "original")
            os.symlink("../original", "replacement")
        result = invoke(f"swap to {kind}", "-c", script, checker, "replacement", status=2)
        assert not result.stdout and b"/swap/victim" in result.stderr, (kind, result)
        os.unlink("swap/victim")


def generation(byte_names):
    def generate(parent, version, seed=91, status=0):
        result = invoke("version " + str(version), generator, parent + "/tree", str(version),
                        "--seed", str(seed), "--mib", "1", "--small", "9", status=status)
        if status == 0:
            assert (b"EILSEQ" in result.stderr) == (not byte_names), result
        return result.stdout

    def snapshot(parent):
        return run("generated manifest", checker, "write", "/tree", "--into", parent)

    for parent in ("left", "right", "different"):
        os.mkdir(parent)
    run("upper bound", generator, "unused", "1", "--mib", "8193", status=2)
    assert not os.path.lexists("unused")
    generate("different", 1, 92)
    different = rows(snapshot("different"))
    for version in range(1, 6):
        v = str(version).encode()
        parent_time = os.stat("left").st_mtime_ns
        assert (b"owners=multiple" if root else b"owners=skipped") in generate("left", version)
        assert os.listdir("left") == ["tree"], "unexpected sibling of tree"
        if version > 1:
            assert os.stat("left").st_mtime_ns == parent_time, "byte probe modified tree parent"
        generate("right", version)
        captured = snapshot("left")
        tree = rows(captured)
        assert without_link_modes(tree) == without_link_modes(rows(snapshot("right"))), (
            "determinism", version)
        assert (b"/tree/name-\xff" in tree) == byte_names, "generated byte-name probe outcome"
        assert br"/tree/name-\xff" in tree, "literal escape name"
        if root:
            for name in (b"restricted", b"empty-dir", b"dangling", b"pipe", b"set-id"):
                row = tree[b"/tree/" + name]
                owner = (1002, 1001) if name == b"set-id" and version % 2 == 0 else (1001, 1002)
                assert (row["uid"], row["gid"]) == owner, (name, version, row)
        assert tree[b"/tree/random-a"]["sha256"] != different[b"/tree/random-a"]["sha256"]
        assert tree[b"/tree/set-id"]["mode"] == 0o6700
        assert tree[b"/tree/sticky"]["mode"] == 0o1700
        assert tree[b"/tree/restricted"]["mode"] == 0o400
        assert tree[b"/tree/read-only"]["mode"] == 0o555
        assert tree[b"/tree/read-only/child"]["sha256"] == hashlib.sha256(b"filled").hexdigest()
        assert tree[b"/tree/permissions"]["mode"] == (0o640 if version % 2 else 0o400)
        assert len([k for k in tree if k.startswith(b"/tree/small/")]) == 9
        assert tree[b"/tree/current"]["target"] == (b"rename-" + v).hex()
        assert tree[b"/tree/sub/alias-" + v]["group"] == tree[
            b"/tree/second" if version % 2 else b"/tree/first"]["group"]
        for name, content in (
            (b"edit", b"version" + v), (b"delete-" + v, v), (b"rename-" + v, b"move"),
            (b"revert", b"1" if version % 2 else v),
            (b"log", b"".join(b"%d\n" % i for i in range(1, version + 1))),
            (b"version", b"drill 91 1 9 v" + v + b" bytes=%d\n" % byte_names),
        ):
            assert tree[b"/tree/" + name]["sha256"] == hashlib.sha256(content).hexdigest(), name
        identity = os.lstat(b"left/tree/rename-" + v)
        if version == 1:
            generate("left", 1, status=1)
            generate("left", 2, seed=92, status=1)
            assert without_link_modes(tree) == without_link_modes(rows(snapshot("left"))), (
                "refusal changed tree")
        else:
            assert os.path.samestat(previous, identity), "not renamed"
            for prefix in (b"delete-", b"rename-", b"sub/alias-"):
                assert b"/tree/" + prefix + str(version - 1).encode() not in tree
        previous = identity
    os.chmod("left/tree/set-id", 0o700)
    generate("left", 6, status=1)


with tempfile.TemporaryDirectory() as work:
    os.chdir(work)
    try:
        save(byte_name, b"")
    except OSError as error:
        if error.errno != errno.EILSEQ:
            raise
        byte_names = False
        print("drill fixture: omitting non-UTF-8 names: output volume returned EILSEQ")
    else:
        os.unlink(byte_name)
        byte_names = True
        print("drill fixture: output volume supports non-UTF-8 names")
    if root:
        save("owner-probe", b"")
        try:
            for owner in ((1001, 1002), (1002, 1001)):
                os.chown("owner-probe", *owner)
                info = os.stat("owner-probe")
                if (info.st_uid, info.st_gid) != owner:
                    sys.exit(f"cannot run drill fixture tests as root: volume did not keep {owner}")
        except OSError as error:
            sys.exit(f"cannot run drill fixture tests as root: need mapped owners 1001/1002: {error}")
        os.unlink("owner-probe")
        print("drill fixture: testing real owners; mode-000 read-denial cases require an unprivileged run")
    check(byte_names)
    swapped_files()
    generation(byte_names)
print("drill manifest and generator passed")
PY
