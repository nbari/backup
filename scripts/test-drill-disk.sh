#!/usr/bin/env bash
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
if (( $# )); then
    [[ $# == 4 && $1 == --integration ]] || exit 2
    [[ $(uname -s) == Linux ]] || { echo "disk integration requires Linux" >&2; exit 1; }
    archive=$(cd -- "$(dirname -- "$2")" && pwd)/$(basename -- "$2")
    checksums=$(cd -- "$(dirname -- "$3")" && pwd)/$(basename -- "$3")
fi
cd "$(dirname "$0")"
python3 -IB - <<'PY'
import hashlib
import io
import json
import os
import re
import runpy
import sys
import tarfile
import tempfile
import time
from pathlib import Path

sys.path.insert(0, os.getcwd())
from drill_archive import ArchiveError, verify
from drill_disk_proof import (
    CREDIT, Tip, handoff_term, heads, manifest_from_head, prune_report, pruned_refusal, recovery_refusal,
    retained_heads, scan_report, swept_objects, verify_report,
)
from drill_disk_session import DrillFailure, Procedure, Result
from drill_procedure import PROCEDURE, TYPES, ProcedureError, parse
from drill_disk import RECIPIENT, WORDS, old_enough
from drill_scale import MIB, Scale
from drill_s3_client import Client, local_profile
from drill_terminal import PatternFrame, TerminalError, TerminalFault, Turn, drive


def rejects(label, fault, test):
    try:
        test()
    except fault as error:
        print(f"mutation refused: {label}: {error}")
    else:
        raise AssertionError(f"mutation passed: {label}")


page = (Path("..") / PROCEDURE).read_text()
assert parse(page)["verify-deep"].expand({"CONFIG": "/catalog", "NAME": "safe"})[-1] == "--deep"
assert parse(page)["show"].expand({"CONFIG": "/catalog", "NAME": "safe"})[-2:] == ("show", "safe")
block = re.search(r"<!-- drill:verify -->\n```bash\n.*\n```\n", page)[0]
other = re.search(r"<!-- drill:verify-deep -->\n```bash\n.*\n```\n", page)[0]
for label, mutant in {
    "changed flag": page.replace(other, other.replace("--deep", "--repair")),
    "unnamed show": page.replace(' show "{NAME}"\n', ' show\n'),
    "extra command": page.replace(block, block.replace("\n```\n", "\nfalse\n```\n")),
    "bad quoting": page.replace(block, block.replace('"{NAME}"', '"{NAME}')),
    "missing block of the page": page.replace(block, ""),
    "reordered blocks": page.replace(block, "@block@").replace(other, block).replace("@block@", other),
    "substitution": page.replace(block, block.replace('"{NAME}"', '"$(id)"')),
    "redirection": page.replace(block, block.replace('"{NAME}"', '"{NAME}" > log')),
    "unknown placeholder": page.replace(block, block.replace('{NAME}', '{OTHER}')),
    "unmarked command block": page.replace(block, "```sh\nbackup verify rehearsal --repair\n```\n\n" + block),
    "unmarked tilde fence": page.replace(block, "  ~~~bash\nfalse\n  ~~~\n\n" + block),
    "unmarked indented command": page.replace(block, "    backup verify rehearsal --repair\n\n" + block),
    "unmarked HTML pre block": page.replace(block, "<PRE class='code'><code>backup run rehearsal</code></PRE>\n\n" + block),
    "unmarked HTML code block": page.replace(block, "<code>\nbackup verify rehearsal\n</code>\n\n" + block),
    "unmarked HTML sample": page.replace(block, "Run <SAMP>backup run rehearsal</SAMP>.\n" + block),
    "unmarked HTML keyboard": page.replace(block, "Type <kbd>backup verify rehearsal</kbd>.\n" + block),
    "unmarked quoted indented block": page.replace(block, ">     backup verify rehearsal\n\n" + block),
    "unmarked list item code": page.replace(block, "1.     backup verify rehearsal\n\n" + block),
}.items():
    rejects(label, ProcedureError, lambda: parse(mutant))

unversioned = (200, b"<VersioningConfiguration/>")
lock_off = (404, b"<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>")
local_profile(unversioned, lock_off)
for setting in (b"<Status>Enabled</Status>", b"<Status>Suspended</Status>",
                b"<MfaDelete>Disabled</MfaDelete>"):
    rejects("S3 unsupported versioning or MFA Delete", DrillFailure, lambda: local_profile(
        (200, b"<VersioningConfiguration>" + setting + b"</VersioningConfiguration>"), lock_off))
rejects("S3 Object Lock enabled", DrillFailure, lambda: local_profile(
    unversioned, (200, b"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>"
                       b"</ObjectLockConfiguration>")))
rejects("S3 Object Lock check denied", DrillFailure, lambda: local_profile(
    unversioned, (403, b"<Error><Code>AccessDenied</Code></Error>")))

assert not old_enough({"old": 0, "young": time.time_ns()}), "all pause witnesses must be old"
vectors = json.loads(Path("../tests/fixtures/format1/vectors.json").read_bytes())["done"]
assert re.fullmatch(RECIPIENT, vectors["string.recipient"]["out"].encode())
assert re.fullmatch(TYPES["REFERENCE"], vectors["string.ref"]["out"])
root = vectors["namespace"]["out"]
head = f"{root}/{vectors['head.1']['in']['path']}"
assert heads({head: []}) == {5: head}
same = {head: [], head[:-1] + "6": []}
changed = {head: [], f"{root}/heads/0000000002-f0f0f0f0f0f0f0f0/{6:020d}": []}
handoff_term(same, 5, 6, founder=False)
handoff_term(changed, 5, 6, founder=True)
rejects("co-owner started a term", DrillFailure, lambda: handoff_term(changed, 5, 6, founder=False))
rejects("founder reused a term", DrillFailure, lambda: handoff_term(same, 5, 6, founder=True))
rejects("same generation in two directories", DrillFailure,
        lambda: heads({head: [], head.replace("0000000001-", "0000000002-"): []}))
rejects("short generation name", DrillFailure, lambda: heads({head[:-1]: []}))
header = bytes.fromhex(vectors["head.1"]["out"])
digest = vectors["manifest"]["in"]["hash"]
assert manifest_from_head(head, header) == f"{root}/catalog-manifests/{digest[:2]}/{digest}"
rejects("truncated head", DrillFailure, lambda: manifest_from_head(head, header[:-1]))
rejects("wrong head suite", DrillFailure, lambda: manifest_from_head(head, header[:9] + b"\xff" + header[10:]))
obsolete = f"{root}/catalog-manifests/aa/" + "a" * 64
probe = f"{root}/.tmp/probe-" + "1" * 32
kept = {head: [8956, 1, "head"]}
before = kept | {obsolete: [256, 1, "obsolete"]}
probe_row = [5, 2, "probe"]
for after in (kept, kept | {probe: probe_row}):
    assert swept_objects(before, after, {obsolete: 1}, 1, probe_root=root) == [obsolete]
for label, after, probe_root in (
    ("two sweep probes", kept | {probe: probe_row, f"{root}/.tmp/probe-" + "2" * 32: probe_row}, root),
    ("malformed sweep probe", kept | {probe[:-1] + "A": probe_row}, root),
    ("sweep probe in another namespace", kept | {"other/" + probe: probe_row}, root),
    ("sweep probe on non-versioned storage", kept | {probe: probe_row}, None),
):
    rejects(label, DrillFailure, lambda: swept_objects(before, after, {obsolete: 1}, 1, probe_root=probe_root))

large = Scale(2048)
assert large.file_bytes >= 1024 * MIB and large.memory > 512 and large.small == 3000
assert large.free_bytes() > 28 * 1024 * MIB and large.free_bytes(resume=True) > 12 * 1024 * MIB
assert large.scratch > Scale().scratch and large.seconds > Scale().seconds
rejects("oversized payload", ValueError, lambda: Scale(2049))

def paged(kind, method, field, markers, row):
    def reply(_method, *, query):
        second = field in query
        if second:
            assert all(query[key] == value for _, key, value in markers)
        cursor = "".join(f"<{tag}>{value}</{tag}>" for tag, _, value in markers)
        return 200, (
            f"<{kind}><Bucket>b</Bucket><Prefix>run/</Prefix>"
            f"<IsTruncated>{'false' if second else 'true'}</IsTruncated>"
            f"{row.format(key='run/b' if second else 'run/a')}{'' if second else cursor}</{kind}>"
        ).encode()

    client = Client(None, b"A" * 20 + b"\n" + b"b" * 40 + b"\n", "b", "run/")
    client.request = reply
    assert len(getattr(client, method)()) == 2, f"S3 {method} listing dropped the second page"

paged("ListBucketResult", "objects", "continuation-token",
      (("NextContinuationToken", "continuation-token", "next"),),
      "<Contents><Key>{key}</Key><LastModified>2026-12-22T00:00:00Z</LastModified>"
      "<Size>1</Size><ETag>value</ETag></Contents>")
paged("ListVersionsResult", "versions", "key-marker",
      (("NextKeyMarker", "key-marker", "run/a"), ("NextVersionIdMarker", "version-id-marker", "null")),
      "<Version><Key>{key}</Key><VersionId>null</VersionId><IsLatest>true</IsLatest></Version>")
paged("ListMultipartUploadsResult", "uploads", "key-marker",
      (("NextKeyMarker", "key-marker", "run/a"), ("NextUploadIdMarker", "upload-id-marker", "id")),
      "<Upload><Key>{key}</Key><UploadId>id</UploadId></Upload>")
print("pass: object, version and multipart listings consume the second page")

audit = runpy.run_path("test-drill-disk-integration.py")["audit"]
with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    fixture = root / "nested" / "source"
    fixture.mkdir(parents=True)
    (fixture / "rename-1").write_bytes(b"move")
    credentials = [b"move " * 23 + b"orchid", b"onyx " * 23 + b"return",
                   b"backup-ref-1" + b"a" * 60, b"backup-recipient-1" + b"b" * 1954]
    assert re.fullmatch(WORDS, credentials[0]) and not re.fullmatch(WORDS, credentials[0][5:])
    assert not re.fullmatch(WORDS, b"other " + credentials[0])
    assert audit(root, credentials) == 0, "ordinary fixture data caused a credential false positive"
    for leaked in (b"move\n", b" 1. return\n", b"[ move ]\n", b"Founder phrase: move\n",
                   b"backup-writer-1" + b"a" * 10700):
        (root / "transcript").write_bytes(leaked)
        assert audit(root, credentials) == 1, "credential audit ignored a naked, grid or prompt word"
    print("pass: credential audit distinguishes literal fixture data from bare, grid and prompt leaks")

with tempfile.TemporaryDirectory() as temp:
    path = Path(temp)
    archive = path / "backup-0.6.0-x86_64-unknown-linux-musl.tar.gz"
    sums = path / "SHA256SUMS"
    def package(binary):
        directory = archive.name.removesuffix(".tar.gz")
        with tarfile.open(archive, "w:gz") as bundle:
            top = tarfile.TarInfo(directory)
            top.type = tarfile.DIRTYPE
            bundle.addfile(top)
            entry = tarfile.TarInfo(directory + "/backup")
            entry.size = len(binary)
            bundle.addfile(entry, io.BytesIO(binary))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        sums.write_text(f"{digest}  {archive.name}\n")
        return digest

    trusted = package(b"trusted executable")
    assert verify(archive, sums, trusted).digest == trusted
    wrong = package(b"substituted executable")
    assert verify(archive, sums, wrong).digest == wrong
    rejects("matching wrong archive/checksums pair", ArchiveError, lambda: verify(archive, sums, trusted))

    written = path / "answer"
    script = """
import pathlib,sys
with open('/dev/tty', 'r+b', buffering=0) as tty:
    tty.write(sys.argv[2].encode())
    pathlib.Path(sys.argv[1]).write_bytes(tty.readline())
"""
    ending = b"Install it? Type yes to continue: "

    def refused_screen(label, screen, pattern):
        written.unlink(missing_ok=True)
        try:
            drive((sys.executable, "-c", script, str(written), screen.decode()),
                  (Turn(PatternFrame(pattern, ending), b"yes", 2),), exit_timeout=2, total=3)
        except TerminalError as error:
            assert error.fault is TerminalFault.PROMPT and written.read_bytes() == b"no\n"
        else:
            raise AssertionError(f"{label} accepted")
        print(f"mutation refused: {label}: answered no")

    refused_screen("wrong generation", b"catalog generation 8\n" + ending,
                   re.escape(b"catalog generation 9\n" + ending))
    older = (b'\nAbout to install the catalog of "rehearsal" from /drill-disk:\n'
             b"  catalog generation 1, latest version 1, completed 2026-12-17 02:14:09 UTC "
             b"(by the backup host's clock)\n  completed versions: 1\n"
             b"  other destinations on record: none\n"
             b"Nothing here proves this is the newest catalog: a destination can show an older one.\n"
             b"If you noted a generation while the backup was healthy, recover with --at-least GENERATION.\n"
             + ending)
    assert re.fullmatch(Tip(1, 1, 1).question(), older)
    refused_screen("missing newer head warning", older, Tip(1, 1, 1).question(newer=2))

old = Tip(1, 1, 1)
warning = (b"/drill-disk holds generation 2, newer than generation 1. The next run publishes a new "
           b"writer term from generation 1, and later recoveries take that one: the versions only in "
           b"the newer generations are then reached only with `--generation 2`. As long as that newer "
           b"head is there, prune deletes nothing at that destination and applies no retention rule at any.\n")
before = re.escape(b"Nothing here proves")
after = b"/drill-disk holds all chunks of version 1.\n"
assert old.question().count(before) == old.recovered().count(after) == 1
assert old.question(newer=2) == old.question().replace(before, re.escape(warning) + before)
assert old.recovered(newer=2) == old.recovered().replace(after, after + warning)
assert old.question(newer=3) != old.question(newer=2)
assert old.recovered(newer=3) != old.recovered(newer=2)

tip = Tip(10, 7, 4)
report = (b'Checked 5 recorded pack copy(ies) across 1 destination(s) for "rehearsal".\n'
          b"Catalog heads:\n  /drill-disk: generation 10 (version 7), as on record\n")
code_line = b"Catalog code backup-catalog-10-" + b"-".join([b"abcd"] * 14) + b" (/drill-disk)\n"
for deep in (False, True):
    repair = b" --deep" if deep else b""
    verify_report(Result(0, report + code_line, b"", 0), tip, 5, reason="", deep=deep)
    rejects("missing authenticated head code", DrillFailure, lambda: verify_report(
        Result(0, report, b"", 0), tip, 5, reason="", deep=deep))
    rejects("catalog code names a different generation", DrillFailure, lambda: verify_report(
        Result(0, report + code_line.replace(b"-10-", b"-9-"), b"", 0),
        tip, 5, reason="", deep=deep))
    rejects("extra verify error", DrillFailure, lambda: verify_report(
        Result(0, report + code_line, b"Found damaged copy.\n", 0), tip, 5, reason="", deep=deep))
    credited = (report.splitlines(keepends=True)[0]
                + b"This catalog was recovered and has published nothing at 1 destination(s) since. "
                  b"The newest catalog head there is the one the recovery adopted. "
                  b"`backup run rehearsal` or `backup verify rehearsal --repair` publishes this catalog there:\n"
                  b"  /drill-disk: this catalog was recovered from generation 10 and has published nothing "
                  b"there since; the newest head there, generation 10, is the one on record\n"
                + b"".join(report.splitlines(keepends=True)[-2:]))
    credit_error = (b"Warning: /drill-disk: no confirmed catalog code. Keep the last code you recorded "
                    b"and run the backup again.\nError: " + CREDIT.encode()
                    + b"\nRun `backup verify rehearsal --repair" + repair + b"` to repair the destination(s).\n")
    verify_report(Result(1, credited, credit_error, 0), tip, 5, reason=CREDIT, deep=deep)
    rejects("new code claimed before a publication", DrillFailure, lambda: verify_report(
        Result(1, credited + code_line, credit_error, 0), tip, 5, reason=CREDIT, deep=deep))
    rejects("no warning about the unconfirmed code", DrillFailure, lambda: verify_report(
        Result(1, credited, credit_error.split(b"\n", 1)[1], 0), tip, 5, reason=CREDIT, deep=deep))
    rejects("retention pending instead of the expected adoption gap", DrillFailure, lambda: verify_report(
        Result(1, credited, credit_error.replace(CREDIT.encode(), b"Retention publication is pending."), 0),
        tip, 5, reason=CREDIT, deep=deep))
    rejects("credit missing plus pack damage", DrillFailure, lambda: verify_report(
        Result(1, credited + b"Gone or damaged pack copies: 1.\n", credit_error, 0), tip, 5,
        reason=CREDIT, deep=deep))

dest = dict.fromkeys(("canary", "earliest_retry", "deferred_packs", "kept_packs", "locked_heads",
                      "foreign_heads", "locked_count", "reasons", "timed", "held", "confirmations",
                      "uncertain", "blockers", "waiting_for_heads", "delete_samples"), 0)
dest.update(label="/drill-disk", catalog=2)
summary = dict(versions=0, retention_pending=None, selection_deferred=False, destinations=[dest])
def sweep(schema=2):
    return prune_report(Result(0, json.dumps(
        dict(schema=schema, ok=True, error=None, summary=summary)).encode(), b"", 0), 0, sweep=True)
assert sweep()["catalog"] == 2
rejects("another summary format taken", DrillFailure, lambda: sweep(schema=1))
dest["uncertain"] = 1
rejects("uncertain delete reported done", DrillFailure, sweep)
dest["uncertain"] = 0
dest["waiting_for_heads"] = True
rejects("deferred sweep reported done", DrillFailure, sweep)
dest.update(waiting_for_heads=False, catalog=0)
rejects("zero-object sweep reported done", DrillFailure, sweep)

scanned = "Scanned 27 files (27 read, the others unchanged).\n"
scan_report(scanned, 27)
for label, output in {
    "zero files scanned": scanned.replace("27", "0"),
    "only some placed files scanned": scanned.replace("27", "26"),
    "run skipped a source": scanned + "Skipped 1 entries. See log: skipped.log\n",
    "run read a torn file": scanned + "1 files changed while they were read: see log\n",
}.items():
    rejects(label, DrillFailure, lambda: scan_report(output, 27))
for reason in (b"no manifest slot opens", b"No authenticated head matches the requested publication", b"below generation floor"):
    recovery_refusal(Result(1, b"", reason, 0), re.escape(b"\n" + reason))
    rejects("wrong recovery refusal", DrillFailure,
            lambda: recovery_refusal(Result(1, b"", b"unrelated error", 0), re.escape(b"\n" + reason)))
with tempfile.TemporaryDirectory() as temp:
    output = Path(temp) / "expired-1"
    missing = b'Error: Backup "rehearsal" has no version 1'
    pruned = Result(1, b"", missing + b": version 1 was removed by prune.\n", 0)
    pruned_refusal(pruned, 1, output)
    for label, result in {
        "generic missing version after recovery": Result(1, b"", missing + b".\n", 0),
        "wrong version reported pruned": Result(1, b"", missing + b": version 2 was removed by prune.\n", 0),
        "unexpected output before prune refusal": Result(1, b"unexpected", pruned.err, 0),
        "successful exit for pruned version": Result(0, b"", pruned.err, 0),
    }.items():
        rejects(label, DrillFailure, lambda: pruned_refusal(result, 1, output))
    output.mkdir()
    rejects("restore created output for pruned version", DrillFailure, lambda: pruned_refusal(pruned, 1, output))
retained_heads({1, 2, 3}, {4, 5}, tip=Tip(3, 3, 3), summary=dict(witnesses=2, heads=3))
rejects("old head remains despite matching counts", DrillFailure,
        lambda: retained_heads({1, 2, 3}, {1, 5}, tip=Tip(3, 3, 3), summary=dict(witnesses=2, heads=2)))
print("disk drill offline contracts passed")
PY

if (( $# )); then
    exec python3 -EsB "$repo/scripts/test-drill-disk-integration.py" "$archive" "$checksums" "$4"
fi
