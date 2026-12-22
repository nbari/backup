"""Container test controls for the local S3 rehearsal."""

import io
import json
import os
import subprocess
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from unittest.mock import patch

from drill_disk_session import DrillFailure
from drill_runtime import Fault, Run, Runtime, execute
from drill_s3 import S3
from drill_s3_client import Client


def cleanup_controls(run_id):
    client = S3.client
    for fault in ("late write", "failed listing", "late upload"):
        opened = []
        attempted = []

        @contextmanager
        def intercept(store, *args):
            assert store.run.state == "fenced" and set(store.run.roles) == {"service"}
            if len(opened) == 1 and fault in {"late write", "late upload"}:
                # Deliver a request already accepted by the service after
                # writer shutdown and after the deleting client is gone.
                with client(store) as late:
                    if fault == "late upload":
                        assert late.request("POST", key=store.prefix + "late-upload", query={"uploads": ""})[0] == 200
                    else:
                        assert late.request("PUT", key=store.prefix + "late-commit")[0] == 200
            with client(store, *args) as guest:
                opened.append(guest.guest.role.client.pid)
                if len(opened) == 2:
                    request = guest.request

                    def failed_list(method, **kwargs):
                        if kwargs.get("query", {}).get("list-type") == "2":
                            attempted.append("listing")
                            if fault == "failed listing":
                                return 503, b""
                        if method == "DELETE":
                            attempted.append("delete")
                        return request(method, **kwargs)

                    guest.request = failed_list
                yield guest

        output = io.StringIO()
        with patch.object(S3, "client", intercept), redirect_stdout(output), redirect_stderr(output):
            status = execute(lambda _: 0, run_id=run_id, teardown=True)
        assert status == 1 and len(set(opened)) == 2, f"{fault}: independent listing not attempted"
        assert attempted == ["listing"], f"{fault}: bucket deletion attempted without an empty fresh listing"
        assert Fault.STORE.value in output.getvalue() and "cleanup verified" not in output.getvalue(), (
            f"cleanup certified through {fault}")
        parent = Run(Runtime(), run_id)
        try:
            assert parent.state == "pending-cleanup" and set(parent.roles) == {"service"}
            assert parent.check_service() is not None and not parent.store["proved"]
        finally:
            os.close(parent.workspace.fd)
        print(f"pass: S3 {fault} withheld cleanup receipt and kept service running")


def s3_cases(base, run, launch, resume, credentials, transcript, worker, terminal_resume):
    pause = run / "manifests/pause.json"
    paused = pause.read_bytes()
    with open(run / "ownership.json", "rb") as record:
        state = json.load(record)
    assert state["state"] == "paused" and set(state["containers"]) == {"service"}
    assert len(json.loads(paused)["witness"]) > 0

    runtime = Runtime()
    owned = Run(runtime, run.name)
    try:
        store = S3(owned)
        secret_lines = store.credentials().splitlines()
        assert credentials[4:] == secret_lines, "private output did not carry the service keys"
        assert store.service() == state["paused_service"]
        metadata = runtime.call("container", "inspect", state["paused_service"])
        assert metadata.returncode == 0 and all(secret not in metadata.stdout for secret in secret_lines), (
            "S3 credential persisted in service metadata")
        # A stand-in foreign ID. No inspect, exec or request may reach it.
        foreign = "f" * 64
        def no_contact(*args):
            raise AssertionError("attempted inspection of a substituted service")

        with patch.object(owned, "check_service", return_value=foreign), patch.object(runtime, "call", no_contact):
            try:
                store.service()
            except DrillFailure as error:
                assert str(error) == "S3 service identity changed"
            else:
                raise AssertionError("foreign service accepted")
        print("pass: substituted gate service identity refused before contact")
        with patch.object(runtime, "owned_container", return_value=None):
            try:
                store.stopped()
            except DrillFailure as error:
                assert str(error) == "recorded S3 service absence not verified"
            else:
                raise AssertionError("missing S3 service name hid a live recorded ID")
        call = runtime.call
        for isolation in ("network", "ports"):
            def altered(*args):
                reply = call(*args)
                if args[:3] == ("container", "inspect", "--format") and ".HostConfig.NetworkMode" in args[3]:
                    image, network, ports, mounts = reply.stdout.split(b" ", 3)
                    return subprocess.CompletedProcess(args, 0, b" ".join((
                        image, b"host" if isolation == "network" else network,
                        b'{"9000/tcp":[]}' if isolation == "ports" else ports, mounts)))
                return reply
            with patch.object(runtime, "call", altered):
                try:
                    store.service()
                except DrillFailure as error:
                    assert "image, isolation or mount changed" in str(error)
                else:
                    raise AssertionError(f"S3 service accepted changed {isolation}")
        with store.client() as client:
            assert client.request("PUT", key=store.prefix + "test-changed-inventory")[0] == 200
    finally:
        os.close(owned.workspace.fd)

    changed = subprocess.run((*launch, "--resume", run.name), capture_output=True, timeout=30)
    assert changed.returncode == 1 and b"paused S3 binding or inventory changed" in changed.stderr
    print("pass: S3 resume rejected a changed inventory")
    owned = Run(runtime, run.name)
    try:
        store = S3(owned)
        with store.client() as client:
            assert client.request("DELETE", key=store.prefix + "test-changed-inventory")[0] == 204
        assert store.inventory() == json.loads(paused)["after"]
    finally:
        os.close(owned.workspace.fd)

    early = subprocess.run((*launch, "--resume", run.name), capture_output=True, timeout=30)
    assert early.returncode == 1 and b"not yet older than 24 hours" in early.stderr
    assert pause.read_bytes() == paused
    print("pass: real S3 resume refused before 24 hours")
    out = io.StringIO()
    with redirect_stdout(out), redirect_stderr(out):
        assert resume("runtime-timeout")() == 1
    assert json.loads((run / "ownership.json").read_bytes())["state"] == "paused"
    print("pass: timed-out S3 inspection left the healthy pause resumable")

    for action in ("stop", "rm"):
        old = json.loads((run / "ownership.json").read_bytes())["paused_service"]
        flags = ("--force", "--time=1") if action == "rm" else ("--time=1",)
        assert runtime.call(action, *flags, old).returncode == 0
        if action == "stop":
            log = base / "lost-service-create"
            assert terminal_resume(resume("lost-service-create"), tuple(credentials[:3] + credentials[4:]), log) == 1
            pending = json.loads((run / "ownership.json").read_bytes())
            assert pending["state"] == "paused" and pending["store"]["id"] is None
            print("pass: lost S3 create reply left a retryable pause without starting that service")
        log = base / f"{action}-before-resume"
        assert terminal_resume(resume("restart"), tuple(credentials[:3] + credentials[4:]), log) == 1
        assert b"not yet older than 24 hours" in log.read_bytes(), log.read_bytes()[-800:]
        assert json.loads((run / "ownership.json").read_bytes())["paused_service"] != old
        assert pause.read_bytes() == paused
        print(f"pass: S3 {action} before resume recreated service and proved paused inventory")
    # The old CLI is gone, and the worker bound to this actual run cannot
    # authorize a different one even inside the same private state base.
    legacy = subprocess.run((*worker, "--resume-worker", "0", "", "--resume", run.name),
                            capture_output=True, timeout=30)
    assert legacy.returncode != 0 and b"no external worker entry" in legacy.stderr
    foreign_run = run.with_name("backup-drill-foreign0")
    foreign_run.mkdir(mode=0o700)
    try:
        rejection = io.StringIO()
        with redirect_stderr(rejection):
            assert resume(run_id=foreign_run.name)() == 2
        assert "not the test's own run" in rejection.getvalue()
        assert not list(foreign_run.iterdir()), "test worker touched the foreign run"
    finally:
        foreign_run.rmdir()
    print("pass: test resume worker refused a foreign run")

    young_log = base / "young-resume"
    assert terminal_resume(resume(), tuple(credentials[:3]), young_log) == 1
    resumed = young_log.read_bytes()
    assert b"no catalog objects swept" in resumed and resumed.count(b"result=installed") == 2
    assert b"s3 B verify" in resumed and b"drill: paused:" in resumed
    assert pause.read_bytes() == paused and not (run / "manifests/sweep.json").exists()
    print("pass: real young S3 prune swept nothing and stayed resumable")

    assert terminal_resume(resume("changed-after-sweep"), tuple(credentials[:3]), base / "changed-resume") == 1
    refused = subprocess.run((*launch, "--resume", run.name), capture_output=True, timeout=30)
    assert refused.returncode == 1 and Fault.RESUME_WRITE.value.encode() in refused.stderr
    assert json.loads((run / "ownership.json").read_bytes())["resume_writing"]
    print("pass: failure after S3 changed says only teardown and a new run remain")

    audit = (*runtime.argv, "unshare", *worker, "--audit", str(base))
    private = b"\n".join(credentials) + b"\n"
    checked = subprocess.run(audit, input=private, env=runtime.env, timeout=30, capture_output=True)
    assert checked.returncode == 0, "S3 credential audit failed"
    print(checked.stdout.decode().strip())
    token = state["store"]["token"].encode()
    for artifact in (transcript, run / "manifests/argv.jsonl", run / "manifests/transcript"):
        assert token not in artifact.read_bytes(), "S3 address leaked in transcript or argv"
    artifact = base / "injected-leak"
    for secret in secret_lines:
        try:
            artifact.write_bytes(secret)
            negative = subprocess.run(audit, input=private, env=runtime.env, timeout=30, capture_output=True)
            assert negative.returncode == 1 and b"credential leak" in negative.stderr, (
                "S3 credential audit accepted leaked access or secret key")
        finally:
            artifact.unlink()
    print("pass: artifact audit rejected the injected S3 access key and secret")

    # A foreign bucket must stop the *first* pass, before any owned deletes.
    owned = Run(runtime, run.name)
    try:
        store = S3(owned)
        owned.state = "fenced"
        with store.client() as client:
            other = Client(client.guest, b"\n".join(secret_lines) + b"\n", "drill-extra-test", store.prefix)
            assert other.request("PUT")[0] == 200
            own_objects = client.objects()
    finally:
        os.close(owned.workspace.fd)
    foreign = subprocess.run((*launch, "--teardown", run.name), capture_output=True, timeout=60)
    assert foreign.returncode == 1 and b"store absence not verified" in foreign.stderr
    owned = Run(runtime, run.name)
    try:
        owned.state = "fenced"
        with S3(owned).client() as client:
            untouched = client.objects() == own_objects
            other = Client(client.guest, b"\n".join(secret_lines) + b"\n", "drill-extra-test", store.prefix)
            assert other.request("DELETE")[0] == 204
    finally:
        os.close(owned.workspace.fd)
    assert untouched, "first cleanup pass touched data despite a foreign bucket"
    print("pass: S3 foreign bucket blocked first cleanup pass before deletes")

    cleanup_controls(run.name)
    done = subprocess.run((*launch, "--teardown", run.name), capture_output=True, timeout=60)
    if done.returncode != 0 and run.exists():
        # Do not strand the injected upload when running a broken teardown.
        owned = Run(runtime, run.name)
        try:
            owned.state = "fenced"
            store = S3(owned)
            with store.client() as client:
                for name, upload in client.uploads():
                    assert name == store.prefix + "late-upload"
                    assert client.request("DELETE", key=name, query={"uploadId": upload})[0] == 204
        finally:
            os.close(owned.workspace.fd)
    assert done.returncode == 0 and b"cleanup verified" in done.stdout and not run.exists(), (
        "S3 explicit retry did not abort outstanding multipart upload and prove absence")
    print("pass: S3 explicit retry aborted outstanding multipart upload and proved absence")

    for action in ("stop", "rm"):
        fixture_id = []

        def pause_service(parent):
            parent.prepare()
            store = S3.start(parent)
            with store.client() as client:
                assert client.request("PUT", key=store.prefix + "disposable")[0] == 200
            fixture_id.append((parent.run_id, store.service()))
            parent.pause()
            return 0

        assert execute(pause_service) == 0
        run_id, engine_id = fixture_id[0]
        try:
            flags = ("--force", "--time=1") if action == "rm" else ("--time=1",)
            assert runtime.call(action, *flags, engine_id).returncode == 0
        finally:
            gone = subprocess.run((*launch, "--teardown", run_id), capture_output=True, timeout=60)
        assert gone.returncode == 0 and b"service and clients offline" in gone.stdout
        assert b"cleanup verified" in gone.stdout and not (run.parent / run_id).exists()
        print(f"pass: S3 {action} before teardown proved offline data removal without keys")

    def failed_start(parent):
        parent.prepare()
        fixture = S3.start(parent)
        with fixture.client() as client:
            assert client.request("PUT", key=fixture.prefix + "failed-start")[0] == 200
        raise DrillFailure("injected S3 primary failure")

    output = io.StringIO()
    with redirect_stdout(output), redirect_stderr(output):
        status = execute(failed_start)
    assert status == 1 and "injected S3 primary failure" in output.getvalue()
    assert "cleanup verified" in output.getvalue() and not list(run.parent.iterdir()), (
        "failure teardown did not prove and remove the private store")
    print("pass: failure teardown preserved the primary failure and proved store absence")
    for line in transcript.read_text().splitlines():
        if line.startswith(("s3 ", "manifest v", "pass: ")):
            print(line)
