#!/usr/bin/env bash
# PTY, event channel and ownership tests without a container engine.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
python3 -IB - "$@" <<'PY'
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.getcwd())
import drill_runtime
from drill_guest import terminal_test
from drill_runtime import Event, Fault, Role, Run, Runtime, RuntimeFault
from drill_terminal import TerminalError, TerminalFault, Turn, drive
from drill_workspace import ForeignEntries, OwnershipError, Workspace, WorkspaceBusy

stub = Path("drill-runtime-stub.py").absolute()
secret = b" ".join(b"dummy-" + secrets.token_hex(8).encode() for _ in range(4))
grid = b"01 " + secret.split()[0]


def terminal_protocol():
    for task, expected in (("success", 0), ("exit", 17), ("wrong", 30),
                           ("eof", 31), ("hang", 32), ("extra", 30), ("partial-tail", 31)):
        with tempfile.TemporaryFile() as supplied:
            supplied.write(secret + b"\n")
            supplied.seek(0)
            try:
                status = terminal_test(task, str(stub), input_fd=supplied.fileno())
            except TerminalError as error:
                status = error.fault
        assert status == expected, ("local PTY", task, status, expected)

    for argv, turns in (
        ([sys.executable, "-c", "import signal; signal.pause()"], (Turn(b"never", b"yes", 10),)),
        ([sys.executable, "-c", "import os,signal; [os.close(i) for i in (0,1,2)]; signal.pause()"], ()),
    ):
        try:
            drive(argv, turns, exit_timeout=10, total=0.5)
        except TerminalError as error:
            assert error.fault is TerminalFault.TIMEOUT
        else:
            raise AssertionError("whole deadline did not bound terminal or child exit")


def event_allowlist():
    # Real subprocess stream; only the engine and guest preflight are absent.
    run = Run(Runtime.__new__(Runtime))
    run.journal()
    try:
        for line in (secret, grid, b"x" * 150):
            with subprocess.Popen([sys.executable, "-c", "import sys; sys.stdout.buffer.write("
                                   "b'preflight-ok\\n' + sys.stdin.buffer.read())"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
                guest = Role(run, "A", child, timeout=2)
                guest.send(line + b"\n")
                assert guest.receive() is Event.PREFLIGHT
                try:
                    guest.wait()
                except RuntimeFault as error:
                    assert error.fault is Fault.EVENTS
                else:
                    raise AssertionError("unallowlisted guest event was accepted")
            assert line not in (run.path / "events").read_bytes(), "guest event leaked to transcript"
    finally:
        try:
            run.workspace.remove()
        finally:
            os.close(run.workspace.fd)


def ownership_changed():
    run = Run(Runtime.__new__(Runtime))
    run.journal()
    owned = run.directory("owned") / "payload"
    owned.write_text("preserve")
    record = run.path / "ownership.json"
    original = record.read_bytes()
    for binding in ("record", "directory"):
        if binding == "record":
            record.write_bytes(original + b"\n")
        else:
            run.path.chmod(0o750)
        try:
            try:
                run.workspace.remove()
            except OwnershipError:
                assert owned.read_text() == "preserve" and record.exists()
            else:
                raise AssertionError(f"changed ownership {binding} authorized removal")
        finally:
            if run.path.exists():
                record.write_bytes(original)
                run.path.chmod(0o700)
    run.workspace.remove()
    os.close(run.workspace.fd)


def owned_only():
    first = Run(Runtime.__new__(Runtime))
    first.journal()
    outside = Path(os.environ["XDG_STATE_HOME"]) / "outside"
    outside.mkdir()
    (outside / "payload").write_text("preserve")
    owned = first.directory("owned")
    (owned / "link").symlink_to(outside)
    foreign = first.path / "foreign"
    foreign.write_text("unrecorded")
    try:
        try:
            first.workspace.remove()
        except ForeignEntries:
            assert foreign.read_text() == "unrecorded", "foreign entry was modified"
            assert not owned.exists() and (outside / "payload").read_text() == "preserve"
        else:
            raise AssertionError("workspace certified cleanup with an unrecorded entry")
    finally:
        if first.path.exists():
            foreign.unlink(missing_ok=True)
            first.workspace.remove()
        os.close(first.workspace.fd)


def private_state():
    space = Workspace()
    try:
        assert space.path.parent == Path(os.environ["XDG_STATE_HOME"]) / "backup-drill"
        assert space.path.stat().st_mode & 0o777 == 0o700
        space.journal("paused", {}, ())
        try:
            Workspace(space.path.name)
        except WorkspaceBusy:
            pass
        else:
            raise AssertionError("a second launcher acquired the same run")
        space.remove()
    finally:
        os.close(space.fd)


def writable_ancestor():
    base = Path(os.environ["XDG_STATE_HOME"])
    base.chmod(0o770)
    try:
        try:
            Workspace()
        except OwnershipError:
            return
        raise AssertionError("group-writable state ancestor admitted")
    finally:
        base.chmod(0o700)


def base_exception_teardown():
    paths = []

    def abort(run):
        paths.append(run.path)
        run.directory("work")
        raise SystemExit(71)

    with patch.object(drill_runtime, "Runtime", return_value=Runtime.__new__(Runtime)):
        try:
            drill_runtime.execute(abort)
        except SystemExit as error:
            assert error.code == 71
        else:
            raise AssertionError("launcher swallowed SystemExit")
    assert paths and not paths[0].exists(), "BaseException skipped teardown"


cases = {case.__name__: case for case in (terminal_protocol, event_allowlist, ownership_changed,
                                        owned_only, private_state, writable_ancestor,
                                        base_exception_teardown)}
with tempfile.TemporaryDirectory(prefix=".backup-drill-offline-", dir=Path.home().resolve()) as state:
    os.environ["XDG_STATE_HOME"] = state
    for name in sys.argv[1:] or cases:
        cases[name]()
        print(f"pass: {name}", flush=True)
    if sys.platform != "linux":
        print("skip: Linux namespace, mapped removal and container runtime cases (separate suite)")
PY
if [[ $# == 0 ]]; then
    python3 -EsB ./drill_remote_test.py
    python3 -EsB ./drill_remote_execute_test.py
fi
