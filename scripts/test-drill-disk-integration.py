# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Minimum disk rehearsal, refusal preservation, and artifact audit."""

import fcntl
import json
import mmap
import multiprocessing
import os
import re
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import termios
import time
from contextlib import closing, contextmanager
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import drill_disk
from drill_disk_proof import DAY_NS, heads, inventory
from drill_procedure import PROCEDURE
from drill_disk_session import NAME, PYTHON, SOURCE, SOURCE_MOUNT, DrillFailure, Session
from drill_runtime import Runtime
from drill_workspace import RUN_ID
from drill_terminal import TerminalError, read_screen

SCRIPT = Path(__file__).resolve()
PY = (sys.executable, "-EsB")
PROMPTS = (b"Founder phrase: ", b"Recipient phrase: ", b"Backup reference: ",
           b"S3 access key: ", b"S3 secret key: ")
START_LIMIT = 420
RESUME_LIMIT = 240


def diagnostic(log: Path | bytes) -> str:
    """Select the launcher's sanitized error, never a terminal or guest excerpt."""
    lines = log.read_bytes() if isinstance(log, Path) else log
    for line in lines.splitlines():
        if line.startswith(b"drill: ") and not line.startswith(
            (b"drill: paused:", b"drill: still paused:", b"drill: cleanup verified")
        ):
            return line.decode("ascii", errors="replace")
    return "no drill error line"


def start_with_wrong_tree_control() -> int:
    place = drill_disk.Disk.place
    recover = drill_disk.Disk.recover
    verify = drill_disk.Disk.verify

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
            if disk.store and "--generation" in options.get("extra", ()) and guest.role.role == "A":
                print("pass: S3 removed-head recovery rejected an unrelated refusal", flush=True)
        return recover(disk, guest, *args, **options)

    def extra_verify_error(disk, guest, *args, **options):
        if disk.store and guest.role.role == "A" and options.get("reason"):
            command = guest.command

            def add_error(*argv, **wire):
                result = command(*argv, **wire)
                return replace(result, err=result.err + b"Unexpected damaged pack.\n")

            with patch.object(guest, "command", add_error):
                try:
                    verify(disk, guest, *args, **options)
                except DrillFailure as error:
                    assert "sole expected deficiency" in str(error), "verify failed for another reason"
                else:
                    raise DrillFailure("S3 verify accepted an additional error")
            print(f"pass: S3 verify deep={options['deep']} rejected an additional error", flush=True)
        return verify(disk, guest, *args, **options)

    with (patch.object(drill_disk.Disk, "place", placement),
          patch.object(drill_disk.Disk, "recover", wrong_refusal),
          patch.object(drill_disk.Disk, "verify", extra_verify_error)):
        return drill_disk.main()


def test_binding(base: Path, run_id: str) -> list:
    base_info = base.stat()
    run_info = (base / "backup-drill" / run_id).lstat()
    return [str(base), base_info.st_dev, base_info.st_ino, run_id, run_info.st_dev, run_info.st_ino]


def resume_with_young_witnesses(binding: list, run_id: str, mode: str, procedure_root: str) -> int:
    # The installed binary, disk inventory and mtimes are never overridden.
    # This worker is forked from the test that created the run. There is
    # deliberately no command-line entry for executing it.
    try:
        if not RUN_ID.fullmatch(run_id):
            raise ValueError
        base = Path(os.environ["XDG_STATE_HOME"])
        if (not base.is_absolute() or base != base.resolve() or base.parent != Path.home().resolve()
                or not base.name.startswith(".backup-drill-test-")
                or binding != test_binding(base, run_id)):
            raise ValueError
    except (OSError, KeyError, ValueError):
        print("test resume refused: not the test's own run", file=sys.stderr)
        return 2
    call = Runtime.call
    from drill_s3 import S3
    recover = drill_disk.recover_and_restore
    run = base / "backup-drill" / run_id

    if mode == "kill-after-sweep":
        assert (run / "disk").is_dir() and not (run / "disk").is_symlink()
        pause = run / "manifests/pause.json"
        evidence = json.loads(pause.read_bytes())
        for name, row in evidence["after"].items():
            path = run / "disk" / name
            assert path.resolve() == path and path.is_file()
            stamp = row[1] - 25 * 3600 * 10**9
            os.utime(path, ns=(stamp, stamp), follow_symlinks=False)
            row[1] = stamp
            if name in evidence["witness"]:
                evidence["witness"][name] = stamp
        evidence["simulated_ages"] = True
        pause.write_text(json.dumps(evidence))
        print("simulated ages: backdated only this test's disk store and pause stamps", flush=True)

    def image_absent(runtime, *args, **kwargs):
        if mode == "image-missing" and args[:2] == ("image", "exists"):
            return subprocess.CompletedProcess(args, 1)
        if mode == "runtime-timeout" and args[:2] == ("container", "exists"):
            raise subprocess.TimeoutExpired(args, 20)
        if (mode == "guest-timeout" and args[:2] == ("container", "exists")
                and args[-1] == f"{run_id}-a" and call(runtime, *args).returncode == 0):
            raise subprocess.TimeoutExpired(args, 20)
        result = call(runtime, *args, **kwargs)
        if mode == "lost-service-create" and args[0] == "create" and not result.returncode:
            from drill_s3 import IMAGE
            if IMAGE in args:
                raise subprocess.TimeoutExpired(args, 20)
        return result

    def fail_handoff(disk, role, *args, **kwargs):
        result = recover(disk, role, *args, **kwargs)
        if mode == "kill-after-sweep" and role == "C":
            os.kill(os.getpid(), signal.SIGKILL)
        if mode == "changed-in-D" and role == "D":
            path = run / "disk" / sorted(disk.inventory())[0]
            os.utime(path, ns=(1, 1))
        return result

    run_version = drill_disk.Disk.run_version

    def check_c_fence(disk, guest, *args):
        if guest.role.role == "C":
            record = json.loads((run / "ownership.json").read_bytes())
            require = drill_disk.require
            require(record["resume_writing"], "C run entered without a synced write fence")
        return run_version(disk, guest, *args)

    guest_command = Session.command

    def interrupt_write(guest, argv, **kwargs):
        if guest.role.role == "B" and "prune" in argv:
            if mode == "kill-before-write":
                raise AssertionError("pre-write kill did not happen")
            if mode == "kill-during-sweep":
                write = os.write

                def dispatch(fd, data):
                    count = write(fd, data)
                    if b'"prune"' in bytes(data):
                        os.kill(os.getpid(), signal.SIGKILL)
                    return count

                with patch.object(os, "write", dispatch):
                    return guest_command(guest, argv, **kwargs)
        result = guest_command(guest, argv, **kwargs)
        if mode in {"kill-before-write", "shutdown"} and guest.role.role == "B" and "verify" in argv:
            if mode == "shutdown":
                parent = guest.role.run
                assert call(parent.runtime, "stop", "--time=1", parent.store["id"]).returncode == 0
            os.kill(os.getpid(), signal.SIGKILL)
        return result

    usage = drill_disk.shutil.disk_usage

    def low_space(path):
        return usage(path)._replace(free=1024)

    from contextlib import nullcontext
    age = (patch.object(drill_disk, "old_enough", return_value=True)
           if mode not in {"kill-after-sweep", "changed-in-D", "complete", "restart"} else nullcontext())
    def test_only_s3_checkpoint(disk, evidence):
        assert disk.store and disk.inventory() == evidence["after"]
        # A real first prune supplied the retained generation. The second
        # prune is not simulated at the service; test only the later stages.
        drill_disk.save_evidence(disk.manifests / "sweep.json",
                                 dict(after=evidence["after"], gone=[], seconds=0, catalog_swept=0,
                                      age=drill_disk.age_evidence(evidence, time.time_ns())))
        print("test-only S3 retained-tip checkpoint; no catalog sweep proved", flush=True)

    sweep_fixture = (patch.object(drill_disk, "sweep", test_only_s3_checkpoint)
                     if mode == "s3-finish" else nullcontext())
    space = patch.object(drill_disk.shutil, "disk_usage", low_space) if mode == "low-space" else nullcontext()
    with (age, sweep_fixture, space, patch.object(drill_disk, "recover_and_restore", fail_handoff),
          patch.object(Runtime, "call", image_absent),
          patch.object(Session, "command", interrupt_write),
          patch.object(drill_disk.Disk, "run_version", check_c_fence),
          patch.object(sys, "argv", [sys.argv[0], "--resume", run_id, "--report", str(base / "report.json")])):
        if procedure_root:
            drill_disk.SCRIPTS = Path(procedure_root) / "scripts"
        return drill_disk.main()


@contextmanager
def resume_child(action, source, log, *, terminal=False):
    def worker():
        os.setsid()
        os.dup2(source, 0)
        os.dup2(log.fileno(), 1)
        os.dup2(log.fileno(), 2)
        if terminal:
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        try:
            sys.exit(action())
        finally:
            sys.stdout.flush()
            sys.stderr.flush()

    sys.stdout.flush()
    sys.stderr.flush()
    process = multiprocessing.get_context("fork").Process(target=worker)
    process.start()
    try:
        yield process
    finally:
        if process.is_alive():
            process.kill()
        process.join(5)
        process.close()


def terminal_resume(action, answers: tuple[bytes | None, ...], log: Path) -> int:
    master, slave = os.openpty()
    end = time.monotonic() + RESUME_LIMIT
    try:
        def closed_master():
            os.close(master)
            return action()
        with log.open("wb") as transcript, resume_child(closed_master, slave, transcript, terminal=True) as child:
            os.close(slave)
            slave = -1
            for prompt, answer in zip(PROMPTS, answers, strict=False):
                screen = b""
                while not screen.endswith(prompt):
                    block = read_screen(master, end)
                    if not block:
                        raise AssertionError(f"resume exited before a private terminal prompt: {diagnostic(log)}")
                    transcript.write(block)
                    transcript.flush()
                    screen += block
                    assert len(screen) <= 4096, "unexpected terminal output"
                typed = b"\x04" if answer is None else answer
                os.write(master, typed if typed.endswith(b"\x04") else typed + b"\n")
            # The fork worker reopens /dev/tty itself. It owns the slave
            # descriptor until exit, at which point read_screen sees EOF.
            while block := read_screen(master, end):
                transcript.write(block)
            child.join(max(0, end - time.monotonic()))
            assert child.exitcode is not None, f"resume worker did not exit: {diagnostic(log)}"
            return child.exitcode
    except TerminalError:
        raise AssertionError(f"resume terminal failed: {diagnostic(log)}") from None
    finally:
        if slave != -1:
            os.close(slave)
        os.close(master)


def audit(base: Path, credentials: list[bytes]) -> int:
    founder, recipient, reference, identity, *s3 = credentials
    # Count each word in the contexts where a credential can be rendered.
    # A random mnemonic word can also be an ordinary word in the executable,
    # fixture data, or a diagnostic ("source", for example).
    words = rb"(?:" + b"|".join(re.escape(word) for phrase in (founder, recipient) for word in phrase.split()) + rb")"
    rendered_word = re.compile(rb"(?m)(?:^[ \t]*\[[ \t]*|"
                               rb"(?:^|[ \t])[0-9]{1,2}[.)][ \t]+|"
                               rb"^[ \t]*(?:Founder|Recipient|Recovery) phrase:[ \t]+)"
                               + words + rb"(?:[ \t]*\])?[ \t\r]*(?=$|[0-9]{1,2}\.)")
    bare_word = re.compile(rb"(?m)^[ \t]*" + words + rb"[ \t\r]*$")
    fragments = [part for phrase in (founder, recipient) for part in (
        phrase, *[a + b" " + b for a, b in zip(phrase.split(), phrase.split()[1:])],
    )]
    secrets = fragments + [reference, identity, reference.removeprefix(b"backup-ref-1"),
                           identity.removeprefix(b"backup-recipient-1"), *s3]
    writer = re.compile(rb"backup-writer-1[a-z2-7]{64}")

    def fail_walk(error: OSError) -> None:
        raise error

    copied = {"recovery.md": SCRIPT.parent.parent / PROCEDURE}
    for name in ("drill_guest.py", "drill_terminal.py", "drill_disk_guest.py", "drill_scale.py",
                 "drill-generate.py", "drill-manifest.py", "drill_s3_wire.py"):
        copied[name] = SCRIPT.parent / name

    def incidental(path: Path, data: mmap.mmap) -> bool:
        # Exempt only exact, independently known public bytes from the
        # otherwise ambiguous bare-word check. Structured leaks still fail.
        if (path.parent.name in {"inputs", base.name} or path == base / PROCEDURE) and path.name in copied:
            reference = copied[path.name].read_bytes()
            return len(data) == len(reference) and data[:] == reference
        if ("nested", "source") not in tuple(zip(path.parts, path.parts[1:])) or len(data) > 6:
            return False
        name = path.name
        expected = {"restricted": b"secret", "set-id": b"data", "child": b"filled",
                    "leaf": b"deep", "twin": b"twins", "first": b"twins", "second": b"twins",
                    "second-alias": b"twins"}.get(name)
        if re.fullmatch(r"rename-[1-8]", name):
            expected = b"move"
        if re.fullmatch(r"alias-[1-8]", name):
            expected = b"twins"
        return data[:] == expected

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
                with path.open("rb") as stream:
                    if os.fstat(stream.fileno()).st_size:
                        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
                            private_writer = (path.name == f"{NAME}.writer"
                                              and path.parent.name.endswith("-config")
                                              and path.parent.parent.parent == base / "backup-drill"
                                              and stat.S_IMODE(mode) == 0o600)
                            data = (any(mapped.find(secret) >= 0 for secret in secrets)
                                    or (not private_writer and writer.search(mapped) is not None)
                                    or rendered_word.search(mapped) is not None
                                    or (bare_word.search(mapped) is not None and not incidental(path, mapped)))
                    else:
                        data = False
            else:
                data = False
            if (any(secret in os.fsencode(path.name) for secret in secrets)
                    or (data if isinstance(data, bool) else
                        any(secret in data for secret in secrets) or rendered_word.search(data)
                        or bare_word.search(data))):
                # Give an artifact class, never a potentially secret path.
                leaks.add("transcript" if path.name == "transcript" else
                          "argv record" if path.name == "argv.jsonl" else "disk-run artifact")
    if leaks:
        print("credential leak in " + ", ".join(sorted(leaks)), file=sys.stderr)
        return 1
    print(f"pass: no credentials in {files} disk-run artifacts, including logs, pause, transcript and argv")
    return 0


def integration(args: list[str], *, s3: bool = False, s3_finish: bool = False) -> None:
    with tempfile.TemporaryDirectory(prefix=".backup-drill-test-", dir=Path.home().resolve()) as tmp:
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
                                            "--credentials-out-fd", str(wr),
                                            *(("--payload-mib", "2") if not s3 else ()),
                                            "--destination", "s3" if s3 else "disk"),
                                           stdout=log, stderr=log, pass_fds=(wr,), timeout=START_LIMIT)
            except subprocess.TimeoutExpired:
                raise AssertionError(f"initial rehearsal timed out: {diagnostic(transcript)}") from None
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
                assert b"S3 verify accepted an additional error" not in transcript.read_bytes(), (
                    "S3 verify accepted an additional error")
                assert b"install private S3 host data rejected" not in transcript.read_bytes(), (
                    "S3 guest rejected a config.yml that was not owner-only")
                raise AssertionError(f"initial rehearsal failed: {diagnostic(transcript)}")
            run, = root.iterdir()
            binding = test_binding(base, run.name)
            pause = run / "manifests/pause.json"
            evidence = pause.read_bytes()
            paused_state = json.loads(evidence)
            assert set(heads(paused_state["before"])) == set(range(1, 9))
            assert set(heads(paused_state["after"])) == {9, 10}
            assert paused_state["tip"] == dict(generation=10, version=7, completed=4)

            def resume(mode="normal", procedure_root="", *, run_id=run.name):
                return lambda: resume_with_young_witnesses(binding, run_id, mode, procedure_root)

            if s3:
                if s3_finish:
                    log = base / "simulated-host-shutdown"
                    assert terminal_resume(resume("shutdown"), tuple(credentials[:3]), log) == -signal.SIGKILL, (
                        diagnostic(log))
                    state = json.loads((run / "ownership.json").read_bytes())
                    assert state["state"] == "active" and not state["resume_writing"]
                    runtime = Runtime()
                    assert not runtime.running(state["store"]["id"])
                    log = base / "retained-s3"
                    assert terminal_resume(resume("s3-finish"), tuple(credentials[:3] + credentials[4:]), log) == 0, (
                        diagnostic(log))
                    report = json.loads((base / "report.json").read_bytes())
                    assert report["catalog_swept"] == 0 and not run.exists()
                    assert report["final_tip"] == dict(generation=11, version=8, completed=5)
                    for role in ("C", "D"):
                        assert f"s3 {role} refused pruned versions 1, 2, 3" in report["transcript"]
                        assert f"s3 {role} restore version=4" in report["transcript"]
                    assert subprocess.run((*runtime.argv, "unshare", *worker, "--audit", str(base)),
                                          input=b"\n".join(credentials), env=runtime.env, timeout=30).returncode == 0
                    print("pass: S3 retained C/D and completion checks from test-only checkpoint; no sweep proved")
                    return
                from drill_s3_test import s3_cases
                s3_cases(base, run, launch, resume, credentials, transcript, worker, terminal_resume, diagnostic)
                return
            assert SOURCE_MOUNT in {str(path) for path in Path(SOURCE).parent.parents}
            with closing(sqlite3.connect((run / f"creator-config/{NAME}.db").as_uri() + "?mode=ro",
                                         uri=True)) as catalog:
                assert catalog.execute("SELECT DISTINCT path FROM MountPoints").fetchall() == [
                    (SOURCE_MOUNT.encode(),),
                ], "creator did not record the ancestor mount"
            assert paused_state["payload_mib"] == 2
            assert any(row["size"] == 1024 * 1024 and bytes.fromhex(row["path"]).endswith(b"/random-a")
                       for line in (run / "manifests/v1").read_text().splitlines()
                       if (row := json.loads(line))["type"] == "file"), "payload did not reach the generator"
            original = inventory(run / "disk")
            test_resume = resume()

            def paused(label, status, log, reason):
                assert status != 0 and run.is_dir(), (label, diagnostic(log))
                journal = json.loads((run / "ownership.json").read_bytes())
                assert journal["state"] == "paused" and not journal["containers"], label
                assert any(reason in error for error in journal["errors"]), (label, diagnostic(log))
                assert pause.read_bytes() == evidence and inventory(run / "disk") == original, label
                assert not (run / "manifests/sweep.json").exists(), label
                output = log.read_bytes()
                assert f"drill: paused: {run.name}".encode() in output and reason.encode() in output, label
                assert b"cleanup verified" not in output and b"disk B sweep" not in output, label
                print(f"pass: resume {label} re-paused: {reason}", flush=True)

            def no_tty(label, command, reason, *, check=True):
                log = base / label
                with log.open("wb") as stream:
                    if callable(command):
                        with open(os.devnull, "rb") as source, resume_child(command, source.fileno(), stream) as child:
                            child.join(RESUME_LIMIT)
                            assert child.exitcode is not None, f"resume worker did not exit: {diagnostic(log)}"
                            status = child.exitcode
                    else:
                        status = subprocess.run(command, stdin=subprocess.DEVNULL, start_new_session=True,
                                                stdout=stream, stderr=stream, timeout=RESUME_LIMIT).returncode
                if check:
                    paused(label, status, log, reason)
                return status, log

            status, log = no_tty("runtime-resume", (*PY, str(SCRIPT.with_name("drill_runtime.py")),
                                                    "--resume", run.name), "", check=False)
            assert status and b"run is fenced" in log.read_bytes() and pause.read_bytes() == evidence
            ownership = run / "ownership.json"
            unmodified = ownership.read_bytes()
            report_path = base / "report.json"
            for label, extra, reason in (
                ("missing-report", (), b"requires --report"),
                ("bad-report-parent", ("--report", str(base / "missing/report.json")), b"--report parent does not exist"),
                ("report-parent-file", ("--report", str(transcript / "report.json")), b"--report parent is not a directory"),
                ("existing-report", ("--report", str(transcript)), b"--report already exists"),
            ):
                status, log = no_tty(label, (*launch, "--resume", run.name, *extra), "", check=False)
                assert status and reason in log.read_bytes(), diagnostic(log)
                assert ownership.read_bytes() == unmodified and pause.read_bytes() == evidence, label
            def failed_terminal():
                print("private fixture output, never a diagnostic")
                return drill_disk.main()

            with patch.object(sys, "argv", [sys.argv[0], "--resume", run.name]):
                try:
                    terminal_resume(failed_terminal, (None,), base / "unexpected-terminal")
                except AssertionError as error:
                    assert "resume requires --report" in str(error)
                    assert "private fixture output" not in str(error)
                else:
                    raise AssertionError("unexpected terminal exit accepted")
            report_arg = ("--report", str(report_path))
            no_tty("early", (*launch, "--resume", run.name, *report_arg), "not yet older than 24 hours")
            no_tty("no-terminal", test_resume, "needs a private terminal")
            no_tty("missing-image", resume("image-missing"),
                   "pinned image not installed")

            page = base / PROCEDURE
            page.parent.mkdir()
            page.write_bytes(SCRIPT.parent.parent.joinpath(PROCEDURE).read_bytes() + b"\nChanged.\n")
            no_tty("changed-procedure", resume("normal", str(base)),
                   f"{PROCEDURE} changed since pause")
            page.write_bytes(SCRIPT.parent.parent.joinpath(PROCEDURE).read_bytes())
            import shutil
            shutil.copytree(SCRIPT.parent, base / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
            altered = base / "scripts/drill_scale.py"
            with altered.open("a") as stream:
                stream.write("\n# test change\n")
            no_tty("changed-script", resume("normal", str(base)), "drill_scale.py changed since pause")
            shutil.rmtree(base / "scripts")
            no_tty("changed-payload", (*launch, "--resume", run.name, "--payload-mib", "3", *report_arg),
                   "payload size changed since pause")
            guest_source = run / "inputs/drill_guest.py"
            pinned = guest_source.read_bytes()
            try:
                guest_source.write_bytes(pinned + b"\n# test change\n")
                no_tty("changed-guest-copy", test_resume, "paused copy of drill_guest.py changed")
            finally:
                guest_source.write_bytes(pinned)
            no_tty("low-space", resume("low-space"), "insufficient space to finish the rehearsal")
            checksums = run / "inputs/SHA256SUMS"
            saved = base / "original-checksums"
            checksums.rename(saved)
            try:
                no_tty("missing-input", test_resume, "paused installation inputs changed")
                checksums.write_bytes(b"changed checksums\n")
                no_tty("changed-input", test_resume, "paused installation inputs changed")
            finally:
                saved.rename(checksums)
            marker = run / "disk/unexpected"
            marker.touch()
            try:
                status, log = no_tty("changed-store", test_resume, "", check=False)
            finally:
                marker.unlink()
            paused("changed-store", status, log, "destination does not hold exactly one namespace")

            founder, recipient, reference, identity = credentials
            good = (founder, recipient, reference)
            log = base / "guest-timeout"
            assert terminal_resume(resume("guest-timeout"), good, log) == 1, diagnostic(log)
            pending = json.loads(ownership.read_bytes())
            assert pending["state"] == "paused" and set(pending["containers"]) == {"A"}
            assert pause.read_bytes() == evidence and inventory(run / "disk") == original
            status, log = no_tty("stop-still-uncertain", resume("runtime-timeout"), "", check=False)
            assert status and b"role shutdown not verified" in log.read_bytes(), diagnostic(log)
            assert json.loads(ownership.read_bytes())["containers"] == pending["containers"]
            assert json.loads(ownership.read_bytes())["state"] == "paused"
            print("pass: inconclusive guest stop preserved the pause and blocked the next resume")
            log = base / "kill-before-write"
            assert terminal_resume(resume("kill-before-write"), good, log) == -signal.SIGKILL, diagnostic(log)
            pending = json.loads(ownership.read_bytes())
            assert pending["state"] == "active" and not pending["resume_writing"] and "B" in pending["containers"]
            assert inventory(run / "disk") == original
            # A different process cannot enter while a launcher still owns the run.
            from drill_runtime import Run
            owner = Run(None, run.name)
            try:
                status, log = no_tty("concurrent-resume", (*launch, "--resume", run.name, *report_arg),
                                     "", check=False)
                assert status and b"still owns the run" in log.read_bytes(), diagnostic(log)
                assert json.loads(ownership.read_bytes()) == pending
            finally:
                os.close(owner.workspace.fd)
            log = base / "retry-killed-resume"
            paused("retry-killed-resume", terminal_resume(test_resume, good, log), log, "no catalog objects swept")
            for index in range(3):
                label = f"eof-{index + 1}"
                log = base / label
                paused(label, terminal_resume(test_resume, (*good[:index], None), log), log,
                       "credential input ended")
            partial = base / "eof-after-partial-word"
            paused("partial-eof", terminal_resume(test_resume, (b"part\x04",), partial), partial,
                   "credential input ended")
            catalog = run / f"b-config/{NAME}.db"
            saved = base / "original-b-catalog"
            catalog.rename(saved)
            try:
                log = base / "b-verify-refusal"
                paused("b-verify-refusal", terminal_resume(test_resume, good, log), log,
                       "published verify did not pass")
            finally:
                saved.rename(catalog)
            for label, answers, reason in (
                ("wrong-phrase", (recipient, recipient, reference), "with the founder phrase"),
                ("malformed-reference", (founder, recipient, b"mistyped"), "invalid resume reference"),
                ("wrong-reference", (founder, recipient, reference[:-1] +
                                     (b"a" if reference[-1:] != b"a" else b"q")), "with the recipient phrase and reference"),
                ("young-no-sweep", good, "no catalog objects swept"),
            ):
                log = base / label
                paused(label, terminal_resume(test_resume, answers, log), log, reason)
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
            assert any(row[-2:] == ["--at-least", "6"] for row in recovered)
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
            for mode, expected in (("kill-after-sweep", -signal.SIGKILL), ("changed-in-D", 1), ("complete", 0)):
                log = base / mode
                assert terminal_resume(resume(mode), good, log) == expected, (mode, diagnostic(log))
                if expected:
                    state = json.loads(ownership.read_bytes())
                    assert state["state"] == ("active" if expected < 0 else "paused") and not state["resume_writing"], mode
                    assert (run / "manifests/sweep.json").exists(), mode
                if mode == "changed-in-D":
                    assert b"D changed the store" in log.read_bytes(), diagnostic(log)
                    c = json.loads((run / "manifests/c.json").read_bytes())
                    name = sorted(c["after"])[0]
                    stamp = c["after"][name][1]
                    os.utime(run / "disk" / name, ns=(stamp, stamp))
                print(f"pass: simulated ages disk {mode}")
            report = json.loads((base / "report.json").read_bytes())
            assert not run.exists() and report["final_tip"] == dict(generation=11, version=8, completed=5)
            assert report["catalog_swept"] >= len(report["witnesses"]) > 0
            assert report["simulated_ages"] is True and report["age_limit_ns"] == DAY_NS
            assert 0 <= report["measured_wait_ns"] < DAY_NS < report["youngest_witness_age_ns"]
            assert "C run version=8" in report["transcript"] and "D restore version=8" in report["transcript"]
            assert report["transcript"].count("B sweep seconds=") == 1
            assert subprocess.run(audit_cmd, input=private, env=engine.env, timeout=30).returncode == 0
            print(f"simulated ages: swept={report['catalog_swept']} seconds={report['sweep_seconds']:.4f} "
                  f"witnesses={len(report['witnesses'])}; inventories=" + " ".join(
                      f"{stage}:{len(objects)}/{sum(row[0] for row in objects.values())}B"
                      for stage, objects in report["inventories"].items()))
            print("pass: simulated ages C and D completed, report audited, state removed")
        finally:
            if root.exists():
                for run in root.iterdir():
                    subprocess.run((*launch, "--teardown", run.name), timeout=RESUME_LIMIT, check=True)


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[0] == "--start-worker":
        sys.argv = [sys.argv[0], *args[1:]]
        sys.exit(start_with_wrong_tree_control())
    if args[0] == "--resume-worker":
        sys.exit("test resume refused: no external worker entry")
    if args[0] == "--audit":
        sys.exit(audit(Path(args[1]), sys.stdin.buffer.read().splitlines()))
    if args[0] == "--s3":
        integration(args[1:], s3=True)
        integration(args[1:], s3=True, s3_finish=True)
    else:
        integration(args)
