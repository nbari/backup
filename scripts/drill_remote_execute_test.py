"""Offline launcher regressions with durable state and a loopback fake wire."""

from __future__ import annotations

import contextlib
import errno
import io
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from drill_disk import Transcript, first_pass, main as drill_main, resume_inventory, save_evidence
from drill_disk_proof import Tip
from drill_disk_session import DrillFailure
from drill_disk_steps import Disk
from drill_remote import Remote
from drill_remote_profile import Budget, Profile
from drill_remote_test import (
    KEYS, MARKER, NAMESPACE, UPLOAD, VERSION, AlreadyIsolated, PlainTestSocket, approval, fake_wire, refuses,
)
from drill_remote_wire import verified_context
from drill_runtime import Fault, Run, execute
from drill_s3 import S3


def tls_trust(base):
    default = verified_context()
    assert default.verify_mode == ssl.CERT_REQUIRED and default.check_hostname
    empty = base / "empty-ca-dir"
    empty.mkdir()
    missing = empty / "missing.pem"
    paths = ssl.get_default_verify_paths()._replace(cafile=str(missing), capath=str(empty))
    with patch("ssl.get_default_verify_paths", return_value=paths):
        refuses("no TLS trust source", verified_context, detail="TLS trust store")
        profile = approval()
        with patch("drill_runtime.Runtime", AlreadyIsolated), patch(
            "drill_remote_relay.connect_origin", side_effect=OSError("TLS preflight fixture never dials"),
        ), patch("drill_remote.claim_attempt") as claim:
            def start(run):
                run.directory("manifests")
                Remote.start(run, profile, KEYS)
                return 0

            assert execute(start) == 1
            claim.assert_not_called()
    for variable, value in (("SSL_CERT_FILE", missing), ("SSL_CERT_DIR", empty)):
        with patch.dict(os.environ, {variable: str(value)}), \
                patch("drill_runtime.Runtime", AlreadyIsolated), \
                patch("drill_remote_relay.connect_origin", side_effect=OSError("TLS preflight fixture never dials")), \
                patch("drill_remote.claim_attempt") as claim, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            assert execute(start) == 1
        assert "remote TLS forbids" in err.getvalue() and variable in err.getvalue()
        claim.assert_not_called()
    openssl = shutil.which("openssl")
    if openssl is None:
        print("TLS handshake fixture skipped: certificate generator not installed; verified context settings checked")
        return
    cert, key = base / "test-ca.pem", base / "test-ca.key"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=example.invalid", "-addext", "subjectAltName=DNS:example.invalid",
                    "-keyout", str(key), "-out", str(cert)],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=10)
    name_hash = subprocess.check_output([openssl, "x509", "-in", str(cert), "-hash", "-noout"],
                                        timeout=5).decode().strip()
    (empty / f"{name_hash}.0").symlink_to(cert)
    with patch("ssl.get_default_verify_paths", return_value=paths):
        context = verified_context()
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname, "TLS verification disabled"
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)

    def handshake(client, hostname, *, accept):
        def serve(peer):
            with peer:
                try:
                    with server.wrap_socket(peer, server_side=True) as session:
                        session.sendall(b"trusted")
                except OSError:
                    return

        peer, local = socket.socketpair()
        peer.settimeout(3)
        local.settimeout(3)
        thread = threading.Thread(target=serve, args=(peer,))
        thread.start()
        try:
            with local:
                if accept:
                    with client.wrap_socket(local, server_hostname=hostname) as connection:
                        assert connection.recv(64) == b"trusted"
                else:
                    try:
                        with client.wrap_socket(local, server_hostname=hostname):
                            raise AssertionError("TLS accepted an untrusted certificate or name")
                    except ssl.SSLCertVerificationError:
                        pass
        finally:
            thread.join(timeout=4)
            assert not thread.is_alive()

    handshake(context, "example.invalid", accept=True)
    handshake(context, "other.invalid", accept=False)
    handshake(default, "example.invalid", accept=False)


def durable_claim_and_shutdown():
    profile = replace(approval("r2"), attempts=2)
    runtime = AlreadyIsolated()
    state = Path(os.environ["XDG_STATE_HOME"])
    put_claim_proofs = []
    synced_after_replace = set()
    original_sync = os.fsync
    first_run = None

    def observe_sync(fd):
        original_sync(fd)
        if first_run is not None and fd == first_run.workspace.fd:
            record = json.loads((first_run.path / "ownership.json").read_bytes())
            if (record.get("store") or {}).get("claimed"):
                synced_after_replace.add(first_run.run_id)

    def observe_call(method, key, _):
        if method == "PUT":
            assert first_run is not None
            ownership = json.loads((first_run.path / "ownership.json").read_bytes())
            put_claim_proofs.append((ownership["store"]["claimed"], first_run.run_id in synced_after_replace))
        if method == "DELETE" and key.endswith("/data"):
            # A live listener here would still let a guest send work.
            directory = first_run.path / "relay"
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                path = f"/proc/self/fd/{fd}/link" if sys.platform == "linux" else str(directory / "link")
                with socket.socket(socket.AF_UNIX) as guest:
                    guest.settimeout(2)
                    refuses("guest relay stopped before cleanup", lambda: guest.connect(path))
            finally:
                os.close(fd)

    with fake_wire(profile) as wire, patch("drill_runtime.Runtime", return_value=runtime), patch(
        "drill_workspace.os.fsync", observe_sync,
    ):
        wire.before_answer = observe_call

        def fail(run):
            nonlocal first_run
            first_run = run
            run.directory("manifests")
            store = Remote.start(run, profile, KEYS)
            with store.client() as client:
                assert client.request("PUT", key=store.prefix + "data", body=b"example")[0] == 200
            raise DrillFailure("start stopped after first backup write")

        assert execute(fail) == 1
        assert first_run is not None and not first_run.path.exists() and not wire.objects, \
            "start failure skipped automatic remote teardown"
        probes = [call for call in wire.calls if call[0] == "PUT" and "drill-probe-" in call[2]]
        assert len(probes) == 2, "R2 did not prove create/delete in both owned roots"
        assert len(put_claim_proofs) == 3 and all(all(pair) for pair in put_claim_proofs), \
            "first PUT reached the wire before the ownership claim was journaled and synced"
        assert not list((state / "backup-drill").iterdir())

        def interrupt(run):
            try:
                fail(run)
            except DrillFailure:
                assert wire.objects, "nothing was written before the interrupt"
                os.kill(os.getpid(), signal.SIGINT)
                run.check_active()

        first_run = None
        assert execute(interrupt) == 128 + signal.SIGINT
        assert not first_run.path.exists() and not wire.objects, \
            "an interrupt before the pause stopped its own automatic teardown"


def pending_cleanup_notices() -> None:
    def pending(work: Callable[[Run], int], *, claimed: bool = False) -> Path:
        paths: list[Path] = []

        def start(run: Run) -> int:
            paths.append(run.path)
            return work(run)

        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            assert execute(start) == 1
        path, = paths
        record = json.loads((path / "ownership.json").read_bytes())
        assert record["state"] == "pending-cleanup"
        assert err.getvalue().count(f"drill: pending cleanup: {path.name}") == 1
        if claimed:
            assert err.getvalue().count(
                f"remote objects may remain and cost storage; retry with --teardown {path.name}"
            ) == 1, err.getvalue()
        output = out.getvalue() + err.getvalue()
        assert output.count("cost storage") == int(claimed), output
        return path

    def disk(run: Run) -> int:
        run.directory("disk")
        (run.path / "foreign").touch()
        return 0

    def local_s3(run: Run) -> int:
        run.directory("inputs")
        (run.path / "foreign").touch()
        S3.start(run)
        raise AssertionError("local fixture started a service")

    with patch("drill_runtime.Runtime", AlreadyIsolated):
        pending(disk)

    local = AlreadyIsolated()
    with patch("drill_runtime.Runtime", return_value=local), \
            patch.object(local, "owned_container", return_value=None, create=True), \
            patch.object(local, "call", return_value=subprocess.CompletedProcess((), 0, stdout=b"")), \
            patch.object(S3, "launch", side_effect=DrillFailure("stopped before starting the private service")):
        pending(local_s3)

    profile = approval()
    with fake_wire(profile) as wire, patch("drill_runtime.Runtime", AlreadyIsolated):
        def unclaimed(run: Run) -> int:
            run.directory("manifests")
            (run.path / "foreign").touch()
            wire.fail = "bucket changed"
            Remote.start(run, profile, KEYS)
            raise AssertionError("invalid bucket accepted")

        path = pending(unclaimed)
        assert json.loads((path / "ownership.json").read_bytes())["store"]["claimed"] is False
        assert not wire.objects and all(method == "GET" for method, *_ in wire.calls)

    profile = approval("r2")
    with fake_wire(profile) as wire, patch("drill_runtime.Runtime", AlreadyIsolated):
        def double_interrupt(run: Run) -> int:
            run.directory("manifests")
            store = Remote.start(run, profile, KEYS)
            first, second = (store.prefix + name for name in ("first", "second"))
            with store.client() as client:
                for key in (first, second):
                    assert client.request("PUT", key=key, body=b"example")[0] == 200
            # Model two Ctrl-Cs without relying on timing: the second comes
            # after cleanup has already deleted its first object.
            wire.after_delete = lambda _: os.kill(os.getpid(), signal.SIGINT)
            signal.raise_signal(signal.SIGINT)
            run.check_active()
            return 0

        mask = signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGINT})
        try:
            with patch.object(Run, "finish", autospec=True, side_effect=Run.finish) as finish:
                path = pending(double_interrupt, claimed=True)
            assert finish.call_args.args[1] == Fault.INTERRUPTED.value, "first interrupt did not stop work"
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        assert [key.rsplit("/", 1)[-1] for key in wire.objects] == ["second"]
        wire.after_delete = lambda _: None
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            assert execute(lambda _: 0, run_id=path.name, teardown=True, remote_keys=lambda: KEYS) == 0
        assert "cost storage" not in out.getvalue() + err.getvalue()
        assert not path.exists() and not wire.objects


def fenced_cleanup_notices() -> None:
    profile = approval("r2")
    runtime = AlreadyIsolated()
    with fake_wire(profile) as wire, patch("drill_runtime.Runtime", return_value=runtime):
        run = Run(runtime)
        run.directory("manifests")
        remote = Remote.start(run, profile, KEYS)
        key = remote.prefix + "data"
        wire.objects[key] = True
        remote.close()
        guest = f"{run.run_id}-a"
        run.roles["A"] = guest
        run.resume_writing = True
        record = run.path / "ownership.json"
        calls = len(wire.calls)
        notice = f"remote objects may remain and cost storage; retry with --teardown {run.run_id}"
        for state in ("pending-cleanup", "fenced"):
            run.state = state
            run.journal()
            before = record.read_bytes()
            # Release only the launcher lock so execute opens the durable record.
            os.close(run.workspace.fd)
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err, \
                    patch.object(Run, "finish", autospec=True) as finish:
                assert execute(lambda _: 0, run_id=run.run_id, resume_ready=lambda _: True) == 1
                finish.assert_not_called()
            assert Fault.RESUME_WRITE.value in err.getvalue() and notice in err.getvalue(), err.getvalue()
            assert (out.getvalue() + err.getvalue()).count("cost storage") == 1
            assert record.read_bytes() == before and len(wire.calls) == calls
            run = Run(runtime, run.run_id)
        os.close(run.workspace.fd)

        def lose_ownership(name: str, identity: str) -> None:
            assert (name, identity) == (guest, run.run_id)
            record.chmod(0o640)  # The guest is gone, but recording that fact must fail.

        teardown = dict(run_id=run.run_id, teardown=True, remote_keys=lambda: KEYS)
        with patch.object(runtime, "owned_container", side_effect=lose_ownership, create=True), \
                contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            assert execute(lambda _: 0, **teardown) == 1
        assert f"drill cleanup: {Fault.LOCAL.value}" in err.getvalue()
        assert f"drill: pending cleanup: {run.run_id}" in err.getvalue() and notice in err.getvalue()
        assert (out.getvalue() + err.getvalue()).count("cost storage") == 1
        assert record.read_bytes() == before and len(wire.calls) == calls and set(wire.objects) == {key}

        record.chmod(0o600)
        with patch.object(runtime, "owned_container", return_value=None, create=True), \
                patch.object(Profile, "current", return_value=False), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            assert execute(lambda _: 0, **teardown) == 0, err.getvalue()
        assert not run.path.exists() and not wire.objects and "--remote-profile" not in err.getvalue()


def resume_and_teardown(base):
    profile = approval()
    runtime = AlreadyIsolated()
    saved = {}
    run_path = None
    with fake_wire(profile) as wire, patch("drill_runtime.Runtime", return_value=runtime):
        def start(run):
            nonlocal run_path
            run_path = run.path
            manifests = run.directory("manifests")
            remote = Remote.start(run, profile, KEYS)
            saved["key"] = remote.prefix + NAMESPACE + "/data"
            saved["probe"] = remote.prefix + NAMESPACE + "/.tmp/probe-" + "1" * 32
            wire.objects[saved["key"]] = True
            wire.versions[saved["key"], VERSION] = "Version", True
            wire.versions[saved["probe"], VERSION] = "Version", False
            wire.versions[saved["probe"], MARKER] = "DeleteMarker", True
            saved["inventory"] = remote.inventory()
            saved["binding"] = remote.binding()
            save_evidence(manifests / "pause.json",
                          {"safe_resume_until_ns": profile.safe_resume_until(time.time_ns())})
            run.pause()
            return 0

        assert execute(start) == 0
        assert run_path is not None and not (run_path / "relay" / "link").exists()
        record = lambda: json.loads((run_path / "ownership.json").read_bytes())
        counters = lambda: json.loads((run_path / "manifests" / "remote-budget.json").read_bytes())
        requests = counters()["own_requests"]
        params = {"run_id": run_path.name}

        def ready(run):
            run.remote = Remote(run, KEYS)
            run.remote.activate()
            resume_inventory(run, saved["inventory"], saved["binding"])
            return True

        def fail(why):
            def work(_):
                raise DrillFailure(why)
            return work

        def paused():
            assert record()["state"] == "paused" and not record()["containers"]
            assert not (run_path / "relay" / "link").exists()
            assert not any(call[0] == "DELETE" for call in wire.calls), "read-only resume deleted remote data"
            assert wire.objects.get(saved["key"])

        wire.fail = "outage"
        assert execute(fail("reached work during outage"), resume_ready=ready, **params) == 1
        assert "listing" in " ".join(record()["errors"])
        paused()
        wire.fail = ""
        checked_guests = []
        runtime.owned_container = lambda name, identity: checked_guests.append((name, identity))

        def wrong_phrase(run):
            run.roles["A"] = f"{run.run_id}-a"
            run.journal()
            raise DrillFailure("wrong recovery phrase")

        with contextlib.redirect_stdout(io.StringIO()) as output, contextlib.redirect_stderr(io.StringIO()) as err:
            assert execute(wrong_phrase, resume_ready=ready, **params) == 1
        assert output.getvalue().count(
            f"remote objects stay and cost storage until resume or --teardown {run_path.name}"
        ) == 1
        assert (output.getvalue() + err.getvalue()).count("cost storage") == 1
        assert record()["errors"] == ["wrong recovery phrase"]
        assert checked_guests == [(f"{run_path.name}-a", run_path.name)]
        paused()
        assert counters()["own_requests"] > requests, "failed resume lost its traffic"

        def interrupt(_):
            os.kill(os.getpid(), signal.SIGTERM)
            return 0

        assert execute(interrupt, resume_ready=ready, **params) == 128 + signal.SIGTERM
        paused()

        def rejects_inventory(detail):
            assert execute(fail("unsafe inventory accepted"), resume_ready=ready, **params) == 1
            assert detail in " ".join(record()["errors"]), record()["errors"]

        extra = saved["key"] + "-extra"
        wire.objects[extra] = True
        wire.versions[extra, VERSION] = "Version", True
        rejects_inventory("inventory changed")
        del wire.objects[extra], wire.versions[extra, VERSION]
        del wire.objects[saved["key"]], wire.versions[saved["key"], VERSION]
        rejects_inventory("inventory changed")
        wire.objects[saved["key"]] = True
        wire.versions[saved["key"], UPLOAD] = "Version", True
        rejects_inventory("inventory changed")
        del wire.versions[saved["key"], UPLOAD]
        wire.versions[saved["key"], VERSION] = "Version", True
        wire.versions[extra, VERSION] = "Version", False
        wire.versions[extra, MARKER] = "DeleteMarker", True
        rejects_inventory("unexpected AWS delete marker name")
        del wire.versions[extra, VERSION], wire.versions[extra, MARKER]
        wire.versions[saved["probe"], UPLOAD] = "Version", False
        rejects_inventory("probe history gained or changed")
        del wire.versions[saved["probe"], UPLOAD]
        wire.versions[saved["probe"], MARKER] = "DeleteMarker", False
        wire.versions[saved["probe"], VERSION] = "Version", True
        wire.objects[saved["probe"]] = True
        rejects_inventory("probe history changed its latest entry")
        paused()

        # A vanished marker exposes the surviving probe version; that's
        # still only a loss at the pinned name, not new backup data.
        del wire.versions[saved["probe"], MARKER]
        wire.versions[saved["probe"], VERSION] = "Version", True
        wire.objects[saved["probe"]] = True
        with contextlib.redirect_stdout(io.StringIO()) as output:
            assert execute(lambda run: (run.pause(), 0)[1], resume_ready=ready, **params) == 0
        assert "history entries lost: 1" in output.getvalue()
        del wire.versions[saved["probe"], VERSION], wire.objects[saved["probe"]]
        paused()

        path = base / "resume-approval.json"
        path.write_text(json.dumps(asdict(profile)))
        path.chmod(0o600)
        checkpoint = run_path / "manifests" / "pause.json"
        checkpoint.unlink()
        save_evidence(checkpoint, {"safe_resume_until_ns": time.time_ns() - 1})
        argv = ["drill", "--destination", "aws", "--remote-profile", str(path), "--resume",
                run_path.name, "--report", str(base / "unused-report.json")]
        wire_before = len(wire.calls)
        with patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()) as err:
            assert drill_main() == 1
        assert "lifecycle safe resume time passed" in err.getvalue() and len(wire.calls) == wire_before
        paused()
        checkpoint.unlink()
        save_evidence(checkpoint, {"safe_resume_until_ns": None})
        with patch.object(Profile, "current", return_value=False), patch.object(sys, "argv", argv), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            assert drill_main() == 1
        assert "approval expired" in err.getvalue() and len(wire.calls) == wire_before
        paused()

        def success(run):
            runtime.escaped = True
            return 0

        assert execute(success, resume_ready=ready, **params) == 1
        assert record()["state"] == "pending-cleanup" and not wire.deleted
        runtime.escaped = False
        assert execute(lambda _: 0, teardown=True, remote_keys=lambda: KEYS, **params) == 0
        assert not run_path.exists() and not wire.objects and not wire.versions


def resume_automatic_cleanup():
    for condition in ("work ceiling", "resume write fence", "success"):
        profile = approval()
        with fake_wire(profile) as wire, patch("drill_runtime.Runtime", AlreadyIsolated):
            run = Run(AlreadyIsolated())
            run.directory("manifests")
            store = Remote.start(run, profile, KEYS)
            key = store.prefix + "example-data"
            wire.objects[key] = True
            wire.versions[key, VERSION] = "Version", True
            run.pause()
            os.close(run.workspace.fd)

            def ready(reopened):
                reopened.remote = Remote(reopened, KEYS)
                if condition == "work ceiling":
                    reopened.remote.budget.charge("own_requests", profile.max_own_requests)
                reopened.remote.activate()
                return True

            def work(reopened):
                if condition == "success":
                    return 0
                reopened.resume_writing = True
                reopened.journal()
                raise DrillFailure("failed after resume write fence")

            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                status = execute(work, run_id=run.run_id, resume_ready=ready)
            assert (status == 0) == (condition == "success")
            assert wire.deleted and not wire.objects and not run.path.exists(), condition
            assert "cleanup verified" in out.getvalue(), condition
            assert "cost storage" not in out.getvalue() + err.getvalue(), (condition, err.getvalue())


def refused_resume_after_lost_launcher() -> None:
    for claimed in (True, False):
        profile = approval("r2")
        with fake_wire(profile) as wire, patch("drill_runtime.Runtime", AlreadyIsolated):
            run = Run(AlreadyIsolated())
            run.directory("manifests")
            store = Remote.start(run, profile, KEYS)
            wire.objects[store.prefix + "data"] = True
            store.close()
            run.store["claimed"] = claimed
            run.journal()
            record = run.path / "ownership.json"
            before, calls = record.read_bytes(), len(wire.calls)
            assert json.loads(before)["state"] == "active"
            os.close(run.workspace.fd)

            def no_checkpoint(_: Run) -> None:
                raise DrillFailure("no durable pause checkpoint; use --teardown")

            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                assert execute(lambda _: 0, run_id=run.run_id, resume_check=no_checkpoint,
                               resume_ready=lambda _: True) == 1
            output = out.getvalue() + err.getvalue()
            assert output.count("cost storage") == int(claimed), output
            assert (f"to clean up, use --teardown {run.run_id}" in err.getvalue()) == claimed, output
            assert "until resume" not in output, output
            assert record.read_bytes() == before and len(wire.calls) == calls and wire.objects


def lifecycle_from_start(base: Path) -> None:
    profile = replace(approval(), current_object_expiry_days=3)
    start = 1_800_000_000_123_456_789
    pause = start + 9 * 3600 * 10**9
    obsolete = "example/catalog-manifests/old"
    row = [1, pause - 60 * 10**9, "example"]
    directory = f"{NAMESPACE}/heads/0000000001-aaaaaaaaaaaaaaaa/"
    before = {name: row for name in (directory + f"{1:020}", directory + f"{2:020}", obsolete)}
    after = {name: row for name in (directory + f"{2:020}", directory + f"{3:020}", obsolete)}
    (base / "manifests").mkdir()
    save_evidence(base / "manifests" / "procedure.json", {"started_at_ns": start})
    run = SimpleNamespace(path=base, scale=SimpleNamespace(mib=1), remote=SimpleNamespace(approval=profile),
                          pause=lambda: None)
    snapshots = iter((before, after))
    guest = SimpleNamespace(command=lambda _: SimpleNamespace(seconds=1))
    store = SimpleNamespace(client=lambda: contextlib.nullcontext(SimpleNamespace(profile=lambda: None)),
                            record={"data": [], "token": "example"})
    disk = SimpleNamespace(
        run=run, store=store, inventory=lambda: next(snapshots), kind="aws", address="example",
        guest=lambda *_args, **_kwargs: contextlib.nullcontext(guest),
        verify=lambda *_: None, pruned=lambda *_: None, restore=lambda *_, **_kwargs: None,
        recover=lambda *_, **_kwargs: None, named_manifest=lambda head: head + "-manifest",
        procedure=SimpleNamespace(archive=profile), file_totals=lambda _: (1, 1),
    )
    summary = dict(heads=1, witnesses=2, young=1, packs=0, catalog=0)
    with patch("drill_disk.prune_report", return_value=summary), patch("drill_disk.time.time_ns", return_value=pause):
        first_pass(disk, Tip(2, 7, 4), SimpleNamespace(founder="", recipient=""), obsolete, {})
    checkpoint = json.loads((base / "manifests" / "pause.json").read_bytes())
    assert checkpoint["safe_resume_until_ns"] == 1_800_259_200_123_456_789, checkpoint


def accounting_failure() -> None:
    for case, one_shot, fenced, explicit_teardown in (
        ("one failed sync", True, False, False),
        ("full through pause", False, False, False),
        ("transient behind write fence", True, True, False),
        ("full behind write fence", False, True, False),
        ("full in teardown", False, False, True),
    ):
        profile = approval()
        with fake_wire(profile) as wire, patch("drill_runtime.Runtime", AlreadyIsolated):
            run = Run(AlreadyIsolated())
            run.directory("manifests")
            store = Remote.start(run, profile, KEYS)
            key = store.prefix + "data"
            wire.objects[key] = True
            wire.versions[key, VERSION] = "Version", True
            run.pause()
            os.close(run.workspace.fd)
            calls = len(wire.calls)
            before = store.budget.counters.copy()
            failed = False
            failed_counters = None
            cleanup_counters = None
            synced = 0
            original_sync, original_journal = Remote.sync, Run.journal
            original_charge = Budget.charge

            def full_disk() -> OSError:
                return OSError(errno.ENOSPC, "test disk full")

            def sync(remote: Remote) -> None:
                nonlocal failed, failed_counters, synced
                # For teardown, let the request and connection be counted;
                # deny the relay's first byte charge before it can forward.
                if explicit_teardown and synced < 2:
                    original_sync(remote)
                    synced += 1
                    return
                if not failed or not one_shot:
                    failed = True
                    failed_counters = remote.budget.counters.copy()
                    raise full_disk()
                original_sync(remote)

            def charge(budget: Budget, field: str, amount: int, *, cleanup: bool = False) -> None:
                nonlocal cleanup_counters
                if cleanup and cleanup_counters is None:
                    cleanup_counters = budget.counters.copy()
                original_charge(budget, field, amount, cleanup=cleanup)

            def journal(reopened: Run, *, errors: tuple[str, ...] = ()) -> None:
                if failed and (case == "full through pause" or explicit_teardown):
                    raise full_disk()
                original_journal(reopened, errors=errors)

            def ready(reopened: Run) -> bool:
                reopened.remote = Remote(reopened, KEYS)
                reopened.remote.activate()
                return True

            def work(reopened: Run) -> int:
                if fenced:
                    reopened.resume_writing = True
                    reopened.journal()
                assert reopened.remote is not None
                with reopened.remote.client() as client:
                    try:
                        client.profile()
                    except DrillFailure:
                        # Even if the next sync would succeed, this launcher
                        # must not send more traffic under the failed budget.
                        client.profile()
                raise AssertionError("unaccounted request was not refused")

            resume = dict(run_id=run.run_id, resume_ready=ready)
            teardown = dict(run_id=run.run_id, teardown=True, remote_keys=lambda: KEYS)
            output, err = io.StringIO(), io.StringIO()
            with patch.object(Remote, "sync", sync), patch.object(Run, "journal", journal), \
                    patch.object(Budget, "charge", charge), \
                    contextlib.redirect_stdout(output), contextlib.redirect_stderr(err):
                assert (execute(lambda _: 0, **teardown) if explicit_teardown else
                        execute(work, **resume)) == 1
            assert failed
            assert "remote accounting could not be synced" in err.getvalue(), (case, err.getvalue())
            assert "budget reached" not in err.getvalue()
            if fenced and one_shot:
                assert failed_counters and all(failed_counters.values()), failed_counters
                assert cleanup_counters == failed_counters, (failed_counters, cleanup_counters)
                assert not run.path.exists() and not wire.objects and not wire.versions
                assert "cleanup verified" in output.getvalue()
                line = next(row for row in output.getvalue().splitlines()
                            if row.startswith("remote teardown counters "))
                final = json.loads(line.removeprefix("remote teardown counters "))
                # The failed sync consumed one own request without sending it.
                assert final["own_requests"] == before["own_requests"] + 1 + len(wire.calls) - calls, (before, final)
                assert all(final[field] > before[field] for field in before), (before, final)
                continue
            assert len(wire.calls) == calls, (case, wire.calls[calls:])
            assert "cleanup verified" not in output.getvalue()
            record = json.loads((run.path / "ownership.json").read_bytes())
            if fenced or explicit_teardown:
                assert f"pending cleanup: {run.run_id}" in err.getvalue()
                if fenced:
                    assert record["resume_writing"] and execute(work, **resume) == 1
                assert execute(lambda _: 0, **teardown) == 0
            else:
                assert record["state"] == ("active" if case == "full through pause" else "paused")
                assert not record["resume_writing"] and wire.objects.get(key)
                assert not (run.path / "relay" / "link").exists()

                def pause_again(reopened: Run) -> int:
                    with reopened.remote.client() as client:
                        client.profile()
                    reopened.pause()
                    return 0

                assert execute(pause_again, **resume) == 0
                assert wire.objects.get(key) and not wire.deleted
                assert execute(lambda _: 0, **teardown) == 0
            assert not run.path.exists() and not wire.objects and not wire.versions


def cleanup_retry_uses_replacement_ceiling() -> None:
    profile = approval("r2")
    replacement = replace(profile, max_own_requests=profile.max_own_requests + 100)
    with fake_wire(profile) as wire, patch("drill_runtime.Runtime", AlreadyIsolated):
        run = Run(AlreadyIsolated())
        run.directory("manifests")
        store = Remote.start(run, profile, KEYS)
        key = store.prefix + "data"
        wire.objects[key] = True
        store.budget.charge("own_requests", profile.max_own_requests - store.budget.counters["own_requests"],
                            cleanup=True)
        run.pause()
        os.close(run.workspace.fd)

        def approve(reopened: Run) -> None:
            replacement.admit_teardown(profile)
            reopened.teardown_approval = replacement

        def fail_sync_before_cleanup(reopened: Run) -> int:
            reopened.remote = remote = Remote(reopened, KEYS)
            remote.activate()
            with patch.object(remote.budget, "sync", side_effect=OSError(errno.ENOSPC, "test disk full")), \
                    remote.client(cleanup=True) as client:
                client.objects()
            raise AssertionError("cleanup request was sent despite the failed sync")

        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            assert execute(fail_sync_before_cleanup, run_id=run.run_id, teardown=True, resume_check=approve) == 1
        assert "remote accounting could not be synced" in err.getvalue(), err.getvalue()
        assert "cleanup verified" in out.getvalue(), err.getvalue()
        assert not run.path.exists() and not wire.objects


def closed_output():
    @contextlib.contextmanager
    def closed_pipe():
        reader, writer = os.pipe()
        os.close(reader)
        with io.TextIOWrapper(os.fdopen(writer, "wb", buffering=0), write_through=True) as stream:
            yield stream

    profile = approval("r2")
    paths = []
    with patch("drill_runtime.Runtime", AlreadyIsolated):
        def local(run):
            paths.append(run.path)
            run.directory("disk")
            print("work", flush=True)
            return 0

        with closed_pipe() as stdout, closed_pipe() as stderr, contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            assert execute(local) != 0
        assert not paths[-1].exists(), "broken output skipped local cleanup"

        with fake_wire(profile) as wire:
            def remote(run):
                paths.append(run.path)
                run.directory("manifests")
                with contextlib.redirect_stdout(io.StringIO()):
                    store = Remote.start(run, profile, KEYS)
                with store.client() as client:
                    assert client.request("PUT", key=store.prefix + "example-data", body=b"data")[0] == 200
                print("work output", flush=True)
                return 0

            transcript = io.StringIO()
            with closed_pipe() as stdout, closed_pipe() as stderr, contextlib.redirect_stdout(
                Transcript(stdout, transcript),
            ), contextlib.redirect_stderr(stderr):
                assert execute(remote) != 0
            assert not paths[-1].exists() and not wire.objects, "broken transcript skipped remote cleanup"
            assert "cleanup verified" in transcript.getvalue()

        with fake_wire(profile) as wire:
            def pause(run):
                paths.append(run.path)
                run.directory("manifests")
                with contextlib.redirect_stdout(io.StringIO()):
                    store = Remote.start(run, profile, KEYS)
                with store.client() as client:
                    assert client.request("PUT", key=store.prefix + "example-data", body=b"data")[0] == 200
                run.pause()
                return 0

            with closed_pipe() as stdout, closed_pipe() as stderr, contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr):
                assert execute(pause) == 0 and wire.objects
                assert json.loads((paths[-1] / "ownership.json").read_bytes())["state"] == "paused"
                assert execute(lambda _: 0, run_id=paths[-1].name, teardown=True, remote_keys=lambda: KEYS) == 0
            assert not paths[-1].exists() and not wire.objects


def writing_profile_and_expiry():
    profile = approval()
    with fake_wire(profile) as wire:
        run = Run(AlreadyIsolated())
        try:
            run.directory("manifests")
            remote = Remote.start(run, profile, KEYS)
            disk = Disk(run, SimpleNamespace(), remote)
            wire.fail = "bucket changed"
            with patch.object(run, "start", side_effect=AssertionError(
                "writing guest launched against changed settings",
            )) as start:
                def guest():
                    with disk.guest("B", write=True, transient=True):
                        raise AssertionError("writing guest launched against changed settings")
                refuses("changed settings before writing guest", guest, detail="versioning")
                start.assert_not_called()
            wire.fail = ""
            with patch.object(Profile, "current", return_value=False):
                before = len(wire.calls)
                with remote.client() as client:
                    refuses("expired during work", client.profile, detail="expired")
                assert len(wire.calls) == before and not remote.budget.hit
        finally:
            assert not run.finish(None)
            os.close(run.workspace.fd)


def r2_delete_guards():
    profile = approval("r2")
    with fake_wire(profile) as wire:
        run = Run(AlreadyIsolated())
        try:
            run.directory("manifests")
            remote = Remote.start(run, profile, KEYS)
            remote.relay.stop_guests()
            key = remote.prefix + "guard"
            with remote.client(cleanup=True) as client:
                before = len(wire.calls)
                refuses("cleanup attempted PUT", lambda: client.request("PUT", key=key), detail="cannot create")
                assert len(wire.calls) == before
                wire.objects[key] = True
                wire.fail = "R2 version signal"
                refuses("R2 version-qualified answer", lambda: client.request("DELETE", key=key),
                        detail="returned a version")
            wire.fail = ""
        finally:
            assert not run.finish(None)
            os.close(run.workspace.fd)


def retry_deletion(base):
    profile = approval("r2")
    with fake_wire(profile) as wire, patch("drill_runtime.Runtime", AlreadyIsolated):
        run = Run(AlreadyIsolated())
        run.directory("manifests")
        remote = Remote.start(run, profile, KEYS)
        blocked, later, last = (remote.prefix + name for name in ("a/blocked", "z/later", "zz/last"))
        wire.objects.update(dict.fromkeys((blocked, later, last), True))
        run.pause()
        os.close(run.workspace.fd)
        wire.fail = "refused delete"
        with contextlib.redirect_stderr(io.StringIO()) as err:
            assert execute(lambda _: 0, run_id=run.run_id, teardown=True, remote_keys=lambda: KEYS) == 1
        assert "1 owned deletions or aborts" in err.getvalue() and set(wire.objects) == {blocked}

        unanswered = remote.prefix + "0/unanswered"
        wire.objects[unanswered] = True
        wire.fail = "drop delete answer"
        with contextlib.redirect_stderr(io.StringIO()) as err:
            assert execute(lambda _: 0, run_id=run.run_id, teardown=True, remote_keys=lambda: KEYS) == 1
        assert "remote request did not complete" in err.getvalue()
        assert set(wire.objects) == {blocked}, "teardown continued after an unanswered delete"

        wire.fail = ""
        wire.objects.update(dict.fromkeys((later, last), True))
        deleted, released = threading.Event(), threading.Event()

        def cut_first_delete(_):
            deleted.set()
            released.wait(8)

        wire.after_delete = cut_first_delete
        child = subprocess.Popen([sys.executable, "-EsB", str(Path(__file__)), "--delete-child",
                                  run.run_id, str(wire.port)], stdout=subprocess.DEVNULL)
        try:
            assert deleted.wait(10), "no deletion reached the wire before killing launcher"
            child.kill()
            assert child.wait(timeout=5) == -signal.SIGKILL
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            released.set()
            wire.after_delete = lambda _: None
        assert set(wire.objects) == {later, last}
        assert json.loads((run.path / "ownership.json").read_bytes())["state"] == "fenced"

        # Interrupt while the first DELETE is waiting for an answer. Even
        # if that answer subsequently arrives, no second request may start.
        deleted.clear()
        released.clear()
        wire.after_delete = cut_first_delete
        with subprocess.Popen([sys.executable, "-EsB", str(Path(__file__)), "--delete-child",
                               run.run_id, str(wire.port)], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as child:
            try:
                assert deleted.wait(10), "provider did not receive the first delete"
                child.send_signal(signal.SIGINT)
                released.set()
                output, err = child.communicate(timeout=5)
                assert child.returncode and b"cleanup verified" not in output
                assert f"pending cleanup: {run.run_id}".encode() in err and b"run interrupted" in err
            finally:
                released.set()
                if child.poll() is None:
                    child.kill()
        wire.after_delete = lambda _: None
        assert set(wire.objects) == {last}
        assert json.loads((run.path / "ownership.json").read_bytes())["state"] == "pending-cleanup"

        hanging = remote.prefix + "0/hanging"
        wire.objects[hanging] = True
        deleted.clear()
        released.clear()

        def hold_answer(_: str) -> None:
            deleted.set()
            released.wait(30)

        wire.after_delete = hold_answer
        child = subprocess.Popen([sys.executable, "-EsB", str(Path(__file__)), "--delete-child",
                                  run.run_id, str(wire.port)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            assert deleted.wait(10)
            child.send_signal(signal.SIGINT)
            output, err = child.communicate(timeout=23)  # One 20-second request plus process shutdown.
            assert child.returncode and b"cleanup verified" not in output
            assert f"pending cleanup: {run.run_id}".encode() in err and b"run interrupted" in err
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            released.set()
        wire.after_delete = lambda _: None
        assert set(wire.objects) == {last}
        assert json.loads((run.path / "ownership.json").read_bytes())["state"] == "pending-cleanup"

        # Exhaust an allowance left on disk, then renew only ceilings and
        # expiry through the real teardown CLI, without resetting counters.
        budget_path = run.path / "manifests" / "remote-budget.json"
        counters = json.loads(budget_path.read_bytes())
        counters["own_requests"] = profile.max_own_requests - 4  # R2 lists both roots before deletion.
        budget_path.write_text(json.dumps(counters))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            assert execute(lambda _: 0, run_id=run.run_id, teardown=True, remote_keys=lambda: KEYS) == 1
        assert "cleanup budget exhausted" in err.getvalue()
        assert err.getvalue().splitlines()[-1] == (
            f"remote objects may remain and cost storage; retry with --teardown {run.run_id}, "
            "adding --remote-profile FILE only if the cleanup allowance is exhausted"
        ), err.getvalue()
        assert err.getvalue().count("--teardown") == 1
        assert set(wire.objects) == {last}
        replacement = replace(profile, max_own_requests=profile.max_own_requests + 100,
                              expires_at="2099-01-01T00:00:00Z")
        path = base / "teardown-approval.json"
        path.write_text(json.dumps(asdict(replace(replacement, prefix_base="other-example"))))
        path.chmod(0o600)
        reader, writer = os.pipe()
        with os.fdopen(writer, "wb") as stream:
            stream.write(KEYS)
        argv = ["drill", "--teardown", run.run_id, "--remote-profile", str(path), "--credentials-in-fd", str(reader)]
        try:
            with patch.object(sys, "argv", argv):
                before = (run.path / "ownership.json").read_bytes()
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    assert drill_main() == 1 and set(wire.objects) == {last}
                assert err.getvalue().count("cost storage") == 1 and f"--teardown {run.run_id}" in err.getvalue()
                assert (run.path / "ownership.json").read_bytes() == before
                path.write_text(json.dumps(asdict(replacement)))
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    assert drill_main() == 0
            line = next(row for row in output.getvalue().splitlines() if row.startswith("remote teardown counters "))
            assert json.loads(line.removeprefix("remote teardown counters "))["own_requests"] > profile.max_own_requests
        finally:
            os.close(reader)
        assert not wire.objects and not run.path.exists()
        last_delete = max(i for i, call in enumerate(wire.calls) if call[0] == "DELETE")
        assert {call[3]["prefix"][0] for call in wire.calls[last_delete + 1:]} == set(remote.roots)


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:2] == ["--delete-child"]:
        _, run_id, port = sys.argv[1:]
        with patch("drill_runtime.Runtime", AlreadyIsolated), patch(
            "drill_remote_relay.connect_origin", lambda _: socket.create_connection(("127.0.0.1", int(port))),
        ), patch("drill_remote.verified_context", return_value=PlainTestSocket(approval("r2").host)):
            sys.exit(execute(lambda _: 0, run_id=run_id, teardown=True, remote_keys=lambda: KEYS))
    with tempfile.TemporaryDirectory(prefix=".backup-drill-execute-test-", dir=Path.home()) as tmp:
        os.environ["XDG_STATE_HOME"] = tmp
        root = Path(tmp)
        cases = {
            "TLS trust": lambda: tls_trust(root),
            "claim and shutdown": durable_claim_and_shutdown,
            "pending cleanup notices": pending_cleanup_notices,
            "fenced cleanup notices": fenced_cleanup_notices,
            "resume and teardown": lambda: resume_and_teardown(root),
            "resume automatic cleanup": resume_automatic_cleanup,
            "refused resume after lost launcher": refused_resume_after_lost_launcher,
            "lifecycle cutoff from start": lambda: lifecycle_from_start(root),
            "accounting failure": accounting_failure,
            "cleanup retry uses replacement ceiling": cleanup_retry_uses_replacement_ceiling,
            "closed output": closed_output,
            "write profile and expiry": writing_profile_and_expiry,
            "R2 delete guards": r2_delete_guards,
            "kill during delete and renew": lambda: retry_deletion(root),
        }
        for case in sys.argv[1:] or cases:
            cases[case]()
            print(f"pass: remote {case}")
