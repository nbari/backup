# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Minimum disk rehearsal, refusal preservation, and artifact audit."""

import fcntl
import json
import os
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
import termios
import time
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import drill_disk
from drill_disk_proof import inventory
from drill_disk_session import NAME, PYTHON, SOURCE, SOURCE_MOUNT, DrillFailure
from drill_runtime import Runtime
from drill_terminal import read_screen

SCRIPT = Path(__file__).resolve()
PY = (sys.executable, "-EsB")
PROMPTS = (b"Founder phrase: ", b"Recipient phrase: ", b"Backup reference: ")


def start_with_wrong_tree_control() -> int:
    place = drill_disk.Disk.place
    recover = drill_disk.Disk.recover

    def placement(disk, guest, restored, version):
        if guest.role.role == "A":
            try:
                place(disk, guest, "v1", version)
            except DrillFailure as error:
                assert "checker comparison rejected" in str(error), "wrong placed tree failed for another reason"
            else:
                raise DrillFailure("placed-tree recheck accepted the wrong version")
            guest.command((PYTHON, "-Bc", "import os,shutil,sys; shutil.rmtree(sys.argv[1]);"
                           "os.rmdir(os.path.dirname(sys.argv[1]))", SOURCE)).ok("remove negative fixture tree")
            print("pass: wrong placed tree refused before run", flush=True)
        return place(disk, guest, restored, version)

    def wrong_refusal(disk, guest, *args, **options):
        if options.get("failure"):
            command = guest.command

            def alter_reason(*argv, **wire):
                return replace(command(*argv, **wire), err=b"Error: unrelated refusal\n")

            with patch.object(guest, "command", alter_reason):
                try:
                    recover(disk, guest, *args, **options)
                except DrillFailure as error:
                    assert "unexpected reason" in str(error), "wrong refusal failed for another reason"
                else:
                    raise DrillFailure("recovery gate accepted unrelated refusal text")
        return recover(disk, guest, *args, **options)

    with patch.object(drill_disk.Disk, "place", placement), patch.object(drill_disk.Disk, "recover", wrong_refusal):
        return drill_disk.main()


def resume_with_young_witnesses(image_missing: bool, readme_root: str) -> int:
    # The installed binary, disk inventory and mtimes are never overridden.
    call = Runtime.call

    def image_absent(runtime, *args):
        if image_missing and args[:2] == ("image", "exists"):
            return subprocess.CompletedProcess(args, 1)
        return call(runtime, *args)

    with patch.object(drill_disk, "old_enough", return_value=True), patch.object(Runtime, "call", image_absent):
        if readme_root:
            drill_disk.SCRIPTS = Path(readme_root) / "scripts"
        return drill_disk.main()


def terminal_resume(argv: tuple[str, ...], answers: tuple[bytes | None, ...], log: Path) -> int:
    master, slave = os.openpty()
    end = time.monotonic() + 45

    def controlling_terminal():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    try:
        with log.open("wb") as transcript, subprocess.Popen(
            argv, stdin=slave, stdout=transcript, stderr=transcript, preexec_fn=controlling_terminal,
        ) as child:
            os.close(slave)
            slave = -1
            try:
                for prompt, answer in zip(PROMPTS, answers, strict=False):
                    screen = b""
                    while not screen.endswith(prompt):
                        block = read_screen(master, end)
                        if not block:
                            raise AssertionError("resume exited before a private terminal prompt")
                        transcript.write(block)
                        transcript.flush()
                        screen += block
                        assert len(screen) <= 4096, "unexpected terminal output"
                    typed = b"\x04" if answer is None else answer
                    os.write(master, typed if typed.endswith(b"\x04") else typed + b"\n")
                while block := read_screen(master, end):
                    transcript.write(block)
                return child.wait(timeout=max(0, end - time.monotonic()))
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)
    finally:
        if slave != -1:
            os.close(slave)
        os.close(master)


def audit(base: Path, credentials: list[bytes]) -> int:
    founder, recipient, reference, identity = credentials
    # Count each word in the contexts where a credential can be rendered.
    # A random mnemonic word can also be an ordinary word in the executable,
    # fixture data, or a diagnostic ("source", for example).
    word_lines = [re.compile(rb"(?m)(?:^[ \t]*(?:\[[ \t]*)?|"
                             rb"(?:^|[ \t])[0-9]{1,2}[.)][ \t]+|"
                             rb"^[ \t]*(?:Founder|Recipient|Recovery) phrase:[ \t]+)"
                             + re.escape(word) + rb"(?:[ \t]*\])?[ \t\r]*(?=$|[0-9]{1,2}\.)")
                  for phrase in (founder, recipient) for word in phrase.split()]
    fragments = [part for phrase in (founder, recipient) for part in (
        phrase, *[a + b" " + b for a, b in zip(phrase.split(), phrase.split()[1:])],
    )]
    secrets = fragments + [reference, identity, reference.removeprefix(b"backup-ref-"),
                           identity.removeprefix(b"backup-recipient-")]

    def fail_walk(error: OSError) -> None:
        raise error

    leaks = set()
    files = 0
    for root, dirs, names in os.walk(base, onerror=fail_walk):
        for name in dirs + names:
            path = Path(root, name)
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                data = os.fsencode(os.readlink(path))
            elif stat.S_ISREG(mode):
                files += 1
                data = path.read_bytes()
            else:
                data = b""
            if (any(secret in data or secret in os.fsencode(path.name) for secret in secrets)
                    or any(word.search(data) for word in word_lines)):
                # Give an artifact class, never a potentially secret path.
                leaks.add("transcript" if path.name == "transcript" else
                          "argv record" if path.name == "argv.jsonl" else "disk-run artifact")
    if leaks:
        print("credential leak in " + ", ".join(sorted(leaks)), file=sys.stderr)
        return 1
    print(f"pass: no credentials in {files} disk-run artifacts, including logs, pause, transcript and argv")
    return 0


def integration(args: list[str]) -> None:
    with tempfile.TemporaryDirectory(prefix=".backup-drill-disk-test-", dir=Path.home().resolve()) as tmp:
        base = Path(tmp)
        os.environ["XDG_STATE_HOME"] = tmp
        launch = (*PY, str(SCRIPT.with_name("drill_disk.py")))
        worker = (*PY, str(SCRIPT))
        root = base / "backup-drill"
        transcript = base / "transcript"
        try:
            rd, wr = os.pipe()
            try:
                with transcript.open("wb") as log:
                    start = subprocess.run((*worker, "--start-worker", "--archive", args[0],
                                            "--checksums", args[1], "--trusted-digest", args[2],
                                            "--credentials-out-fd", str(wr)),
                                           stdout=log, stderr=log, pass_fds=(wr,), timeout=140)
            finally:
                os.close(wr)
                with os.fdopen(rd, "rb") as private:
                    credentials = private.read().splitlines()
            if start.returncode != 0:
                # Only expose the known diagnostic this negative control can produce.
                assert b"placed-tree recheck accepted the wrong version" not in transcript.read_bytes(), (
                    "placed-tree recheck accepted the wrong version")
                assert b"recovery gate accepted unrelated refusal text" not in transcript.read_bytes(), (
                    "recovery gate accepted unrelated refusal text")
                raise AssertionError("initial disk rehearsal failed")
            run, = root.iterdir()
            assert SOURCE_MOUNT in {str(path) for path in Path(SOURCE).parent.parents}
            with closing(sqlite3.connect((run / f"creator-config/{NAME}.db").as_uri() + "?mode=ro",
                                         uri=True)) as catalog:
                assert catalog.execute("SELECT DISTINCT path FROM MountPoints").fetchall() == [
                    (SOURCE_MOUNT.encode(),),
                ], "creator did not record the ancestor mount"
            pause = run / "manifests/pause.json"
            evidence = pause.read_bytes()
            original = inventory(run / "disk")
            argv = (*worker, "--resume-worker", "0", "", "--resume", run.name)

            def paused(label, status, log, reason):
                assert status != 0 and run.is_dir(), (label, "resume did not leave the run paused")
                journal = json.loads((run / "ownership.json").read_bytes())
                assert journal["state"] == "paused" and not journal["containers"], label
                assert any(reason in error for error in journal["errors"]), (label, journal["errors"])
                assert pause.read_bytes() == evidence and inventory(run / "disk") == original, label
                assert not (run / "manifests/sweep.json").exists(), label
                output = log.read_bytes()
                assert f"drill: paused: {run.name}".encode() in output and reason.encode() in output, label
                assert b"cleanup verified" not in output and b"disk B sweep" not in output, label
                print(f"pass: resume {label} re-paused: {reason}", flush=True)

            def no_tty(label, command, reason, *, check=True):
                log = base / label
                with log.open("wb") as stream:
                    result = subprocess.run(command, stdin=subprocess.DEVNULL, start_new_session=True,
                                            stdout=stream, stderr=stream, timeout=30)
                if check:
                    paused(label, result.returncode, log, reason)
                return result.returncode, log

            status, log = no_tty("runtime-resume", (*PY, str(SCRIPT.with_name("drill_runtime.py")),
                                                    "--resume", run.name), "", check=False)
            assert status and b"run is fenced" in log.read_bytes() and pause.read_bytes() == evidence
            no_tty("early", (*launch, "--resume", run.name), "not yet older than 24 hours")
            no_tty("no-terminal", argv, "needs a private terminal")
            no_tty("missing-image", (*worker, "--resume-worker", "1", "", "--resume", run.name),
                   "pinned image not installed")

            readme = base / "README.md"
            readme.write_bytes(SCRIPT.parent.parent.joinpath("README.md").read_bytes() + b"\nChanged.\n")
            no_tty("changed-readme", (*worker, "--resume-worker", "0", str(base), "--resume", run.name),
                   "README changed since pause")
            checksums = run / "inputs/SHA256SUMS"
            saved = base / "original-checksums"
            checksums.rename(saved)
            try:
                no_tty("missing-input", argv, "paused installation inputs changed")
                checksums.write_bytes(b"changed checksums\n")
                no_tty("changed-input", argv, "paused installation inputs changed")
            finally:
                saved.rename(checksums)
            marker = run / "disk/unexpected"
            marker.touch()
            try:
                status, log = no_tty("changed-store", argv, "", check=False)
            finally:
                marker.unlink()
            paused("changed-store", status, log, "destination does not hold exactly one namespace")

            founder, recipient, reference, identity = credentials
            good = (founder, recipient, reference)
            for index in range(3):
                label = f"eof-{index + 1}"
                log = base / label
                paused(label, terminal_resume(argv, (*good[:index], None), log), log,
                       "credential input ended")
            partial = base / "eof-after-partial-word"
            paused("partial-eof", terminal_resume(argv, (b"part\x04",), partial), partial,
                   "credential input ended")
            catalog = run / f"b-config/{NAME}.db"
            saved = base / "original-b-catalog"
            catalog.rename(saved)
            try:
                log = base / "b-verify-refusal"
                paused("b-verify-refusal", terminal_resume(argv, good, log), log,
                       "published verify did not pass")
            finally:
                saved.rename(catalog)
            for label, answers, reason in (
                ("wrong-phrase", (recipient, recipient, reference), "with the founder phrase"),
                ("malformed-reference", (founder, recipient, b"mistyped"), "invalid resume reference"),
                ("wrong-reference", (founder, recipient, reference[:-1] +
                                     (b"0" if reference[-1:] != b"0" else b"1")), "with the recipient phrase and reference"),
                ("young-no-sweep", good, "no catalog objects swept"),
            ):
                log = base / label
                paused(label, terminal_resume(argv, answers, log), log, reason)
            log = (base / "young-no-sweep").read_bytes()
            assert b"disk A recover" in log and b"disk D recover" in log and b"disk B verify" in log
            assert log.count(b"result=installed") == 2, "transient recoveries did not both install"

            engine = Runtime()
            audit_cmd = (*engine.argv, "unshare", *worker, "--audit", str(base))
            private = b"\n".join((founder, recipient, reference, identity)) + b"\n"
            result = subprocess.run(audit_cmd, input=private, env=engine.env, timeout=30)
            assert result.returncode == 0, "disk credential audit failed"
            records = [json.loads(line) for line in (run / "manifests/argv.jsonl").read_bytes().splitlines()]
            recovered = [row["argv"] for row in records if row["block"].startswith("recover")]
            assert any(row[-2:] == ["--generation", "1"] for row in recovered)
            assert any(row[-2:] == ["--at-least", "5"] for row in recovered)
            assert any(row[2] == "/drill-config" and row[4:7] == ["rehearsal", "--from", "/drill-disk"]
                       and row[-1] == "{REFERENCE}" for row in recovered)
            print("pass: argv has actual non-secret values and appended flags")

            # Validate the scanner on the two exact leak surfaces and on every
            # individual grid word without retaining any injected test secret.
            record = run / "manifests/argv.jsonl"
            for artifact, area in ((transcript, b"transcript"), (record, b"argv record"),
                                   (base / "grid-test", b"disk-run artifact")):
                with artifact.open("ab") as stream:
                    length = stream.tell()
                    stream.write(b"\n" + (reference if artifact.name != "grid-test"
                                          else b" 1. " + founder.split()[0]) + b"\n")
                    try:
                        stream.flush()
                        result = subprocess.run(audit_cmd, input=private, env=engine.env,
                                                capture_output=True, timeout=30)
                        assert result.returncode == 1 and b"credential leak in " + area in result.stderr, (
                            "credential-audit negative control was accepted")
                        print(f"pass: credential audit rejects injected {area.decode()} leak")
                    finally:
                        stream.truncate(length)
            for line in transcript.read_text().splitlines():
                if line.startswith(("disk ", "manifest v", "pass: ")):
                    print(line)
        finally:
            if root.exists():
                for run in root.iterdir():
                    subprocess.run((*launch, "--teardown", run.name), timeout=40, check=True)


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[0] == "--start-worker":
        sys.argv = [sys.argv[0], *args[1:]]
        sys.exit(start_with_wrong_tree_control())
    if args[0] == "--resume-worker":
        sys.argv = [sys.argv[0], *args[3:]]
        sys.exit(resume_with_young_witnesses(args[1] == "1", args[2]))
    if args[0] == "--audit":
        sys.exit(audit(Path(args[1]), sys.stdin.buffer.read().splitlines()))
    integration(args)
