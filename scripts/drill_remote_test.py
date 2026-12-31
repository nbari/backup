"""Offline remote profiles, private relay and scoped cleanup contracts."""

from __future__ import annotations

import contextlib
import base64
import datetime as dt
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from dataclasses import asdict, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlsplit
from xml.sax.saxutils import escape

from drill_archive import Archive
from drill_disk import Transcript, completion_report, multipart_control, private_pipe, save_evidence
from drill_disk_proof import Tip
from drill_disk_session import PYTHON, DrillFailure, Procedure, Session
from drill_disk_steps import Disk
from drill_procedure import PROCEDURE, ProcedureError, parse
from drill_remote import Remote
from drill_remote_profile import Budget, COUNTERS, KEYS as ADMITTED, Profile, load_profile
from drill_remote_relay import Relay, connect_origin
from drill_remote_wire import RemoteClient, check_profile
from drill_runtime import SCRIPTS, Role, Run, execute

ACCESS = b"EXAMPLEACCESSID874321"
SECRET = b"example-secret+distinctive/marker_123456="
KEYS = ACCESS + b"\n" + SECRET + b"\n"
ACCOUNT = "00000000000000000000000000000000"
BUCKET = "example-approved-bucket"
PREFIX = "example-prefix"
VERSION = "exampleVersion+%/="
MARKER = "exampleMarker+%/="
UPLOAD = "exampleUpload+%/="
INITIATED = "exampleInitiated+%/="
REQUEST = "example-distinctive-request"
NAMESPACE = "a" * 32
ENABLED = b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"
LOCKED = b"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>"
DENIED = b"<Error><Code>AccessDenied</Code><RequestId>" + REQUEST.encode() + b"</RequestId></Error>"


def approval(kind="aws"):
    region = "us-example-9" if kind == "aws" else "auto"
    endpoint = (f"https://s3.{region}.amazonaws.com" if kind == "aws"
                else f"https://{ACCOUNT}.r2.cloudflarestorage.com")
    expires_at = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return Profile(kind, endpoint, region, BUCKET, PREFIX, 1, 1, "none", 3, 700, 1000, 30 << 20,
                   80 << 20, 20 << 20, expires_at)


def refuses(what, action, *, detail=None):
    try:
        action()
    except (DrillFailure, OSError) as error:
        assert detail is None or detail in str(error), f"{what}: unexpected refusal"
    else:
        raise AssertionError(f"{what}: unsafe acceptance")


def profiles(base):
    profile = approval()
    record = asdict(profile)
    raw = json.dumps(record).encode()
    assert Profile.parse(raw) == profile
    for field in record:
        refuses(f"missing {field}", lambda: Profile.parse(json.dumps(
            {key: value for key, value in record.items() if key != field}).encode()))
        refuses(f"duplicate {field}", lambda: Profile.parse(
            raw[:-1] + f', "{field}": {json.dumps(record[field])}'.encode() + b"}"))
    refuses("unknown field", lambda: Profile.parse(raw[:-1] + b', "dummy": true}'))
    for field, wrong in {
        "endpoint": "https://127.0.0.1", "bucket": "example/bucket", "region": "wrong",
        "prefix_base": "example/../other", "payload_mib": 17, "retention": "governance",
        "attempts": True, "max_own_requests": -1, "max_guest_and_own_connections": 0,
        "current_object_expiry_days": 2, "max_download_bytes": 0,
        "max_upload_bytes": 0, "max_stored_bytes": 0, "expires_at": "tomorrow",
    }.items():
        refuses(f"invalid {field}", lambda: Profile.parse(json.dumps(record | {field: wrong}).encode()))
    for endpoint in ("http://example.invalid", profile.endpoint + ":444", profile.endpoint + "/other"):
        refuses("wrong origin", lambda: replace(profile, endpoint=endpoint).validate())
    refuses("malformed region even with a matching origin", lambda: replace(
        profile, region="wrong", endpoint="https://s3.wrong.amazonaws.com",
    ).validate())
    refuses("AWS as R2", lambda: profile.admit("r2", 1))
    refuses("payload differs", lambda: profile.admit("aws", 2))
    for field, value in {"bucket": "example-other-bucket", "prefix_base": "example-other-prefix",
                         "region": "us-otherexample-8", "endpoint": "https://example.invalid",
                         "payload_mib": 2}.items():
        refuses(f"changed {field} at resume", lambda: replace(profile, **{field: value}).admit_resume(
            profile, "aws", 1), detail="approval differs")
    refuses("expired", lambda: replace(profile, expires_at="2000-01-01T00:00:00Z").admit("aws", 1))
    root = approval("r2").new_roots()
    assert len(root) == 2 and root[1] == root[0][:-1] + ".tmp/", "R2 sibling root was lost"
    assert root[0].startswith(PREFIX + "/ci/") and "-drill-r2-" in root[0]
    path = base / "approval.json"
    path.write_bytes(raw)
    path.chmod(0o600)
    assert load_profile(path, Path.cwd()) == profile
    path.chmod(0o640)
    refuses("shared profile", lambda: load_profile(path, Path.cwd()))
    path.chmod(0o600)
    link = base / "link-profile"
    link.symlink_to(path)
    refuses("linked profile", lambda: load_profile(link, Path.cwd()))
    refuses("checkout profile", lambda: load_profile(path, base))
    # A second process, not a new in-memory object in the original process.
    other = base / "renamed-approval.json"
    shutil.copy2(path, other)
    command = (sys.executable, "-EsB", "-c",
               "import sys; from pathlib import Path; from types import SimpleNamespace; "
               "from unittest.mock import patch; from drill_remote_profile import *; "
               "p = load_profile(Path(sys.argv[1]), Path.cwd()); "
               "try_code = 'try:\\n claim_attempt(p)\\nexcept DrillFailure:\\n sys.exit(7)'; "
               "home = patch('drill_remote_profile.pwd.getpwuid', "
               "return_value=SimpleNamespace(pw_dir=sys.argv[2])); home.start(); exec(try_code)")
    assert subprocess.run((*command, str(path), str(base)), cwd=SCRIPTS, timeout=10).returncode == 0
    assert subprocess.run((*command, str(other), str(base)), cwd=SCRIPTS, timeout=10).returncode == 7, \
        "attempt was not counted across restart"
    read_fd, write_fd = os.pipe()
    try:
        assert private_pipe(read_fd) and private_pipe(write_fd), "private inherited pipe refused"
    finally:
        os.close(read_fd)
        os.close(write_fd)
    fifo = base / "shared-fifo"
    os.mkfifo(fifo)
    fifo.chmod(0o666)
    with os.fdopen(os.open(fifo, os.O_RDWR | os.O_NONBLOCK), "r+b", buffering=0) as stream:
        assert not private_pipe(stream.fileno()), "shared credential pipe accepted"
    print("pass: strict remote approval and durable attempt exhaustion")


def settings():
    check_profile("aws", (200, ENABLED), (200, LOCKED))
    check_profile("r2", (403, DENIED), (403, DENIED))
    faults = (
        (200, b"<VersioningConfiguration/>"),
        (200, ENABLED.replace(b"Enabled", b"Suspended")),
        (200, ENABLED.replace(b"</Versioning", b"<MfaDelete>Enabled</MfaDelete></Versioning")),
        (200, ENABLED.replace(b"</Versioning", b"<Status>Enabled</Status></Versioning")),
        (200, ENABLED.replace(b"</Versioning", b"<MfaDelete>Disabled</MfaDelete><MfaDelete>Enabled</MfaDelete></Versioning")),
        (403, DENIED),
    )
    for response in faults:
        refuses("AWS wrong versioning", lambda: check_profile("aws", response, (200, LOCKED)))
    for response in ((404, DENIED), (200, b"<ObjectLockConfiguration/>"), (
        200, LOCKED.replace(b"</ObjectLockConfiguration>", b"<Rule/><" b"/ObjectLockConfiguration>"),
    )):
        refuses("AWS default or unavailable lock", lambda: check_profile("aws", (200, ENABLED), response))
    for response in ((200, ENABLED), (403, b"<Error/>"), (403, DENIED.replace(b"AccessDenied", b"ExpiredToken")),
                     (403, DENIED.replace(b"</Error>", b"<Code>AccessDenied</Code></Error>")), (501, DENIED)):
        refuses("unexpected R2 capability", lambda: check_profile("r2", response, (403, DENIED)))
    print("pass: AWS versioned strict lock proof and R2 checked denials")


def private_configuration():
    block = parse((SCRIPTS.parent / PROCEDURE).read_text())["s3-host"]
    values = dict(HOST="drill", ENDPOINT=approval("r2").endpoint, REGION="auto", ACCESS_KEY=ACCESS.decode())
    accepted = ""
    for char in map(chr, range(256)):
        secret = char + "a" * 38 + char
        admitted = ADMITTED.fullmatch(ACCESS + b"\n" + secret.encode() + b"\n") is not None
        accepted += char if admitted else ""
        if admitted:
            assert f'secret_key: "{secret}"\n'.encode() in block.s3_config(values | {"SECRET_KEY": secret})
        elif char not in ".:":  # these two are for the other values
            try:
                block.s3_config(values | {"SECRET_KEY": secret})
            except ProcedureError as error:
                assert secret not in str(error), "refusal quoted a secret"
            else:
                raise AssertionError(f"unsafe secret character {char!r} configured")
    assert set("+/=_-") < set(accepted) and len(accepted) == 67, "admitted key alphabet changed"


class AlreadyIsolated:
    escaped = False

    def call(self, *args, **kwargs):
        assert args[:2] == ("ps", "--all")
        return subprocess.CompletedProcess(args, 0, stdout=b"unexpected-container\n" if self.escaped else b"")


class PlainTestSocket:
    def wrap_socket(self, stream, *, server_hostname):
        assert server_hostname == self.host, "wrong name at the TLS handoff"
        return stream

    def __init__(self, host):
        self.host = host


class Wire:
    def __init__(self, kind):
        self.kind = kind
        self.calls = []
        self.fail = ""
        self.objects = {}
        self.versions = {}
        self.uploads = {}
        self.deleted = False
        self.continuation = False
        self.sibling = None
        self.seen_scopes = set()
        self.before_answer = lambda *_: None
        self.after_delete = lambda *_: None
        self.initiate = None  # a case arms one upload; it is listed, as at R2, under another ID

    def answer(self, method, path, request):
        url = urlsplit(path)
        bucket, _, key = url.path.removeprefix("/").partition("/")
        key = unquote(key)
        q = parse_qs(url.query, keep_blank_values=True)
        self.calls.append((method, bucket, key, q))
        self.before_answer(method, key, q)
        assert bucket == BUCKET, "wire requested the wrong bucket or needed bucket enumeration"
        assert key or method == "GET", "wire tried to create, delete, or configure the bucket"
        assert request.headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=" +
                                                          ACCESS.decode() + "/"), "wrong private credentials"
        if "versioning" in q:
            if self.fail == "bucket changed":
                return 200, b"<VersioningConfiguration/>"
            return (200, ENABLED) if self.kind == "aws" else (403, DENIED)
        if "object-lock" in q:
            return (200, LOCKED) if self.kind == "aws" else (403, DENIED)
        if key and method == "PUT":
            self.objects[key] = True
            return 200, b""
        if key and method == "POST":
            initiate, self.initiate = self.initiate, None
            assert "uploads" in q and initiate is not None, "unexpected remote POST"
            initiate(key)
            identity = "" if self.fail == "no upload id" else INITIATED
            return 200, (f"<InitiateMultipartUploadResult><Bucket>{bucket}</Bucket><Key>{escape(key)}</Key>"
                         f"<UploadId>{escape(identity)}</UploadId></InitiateMultipartUploadResult>").encode()
        if key and method == "DELETE":
            if self.fail == "refused delete" and key.endswith("/blocked"):
                return 403, DENIED
            self.deleted = True
            if "uploadId" in q:
                assert self.uploads.pop(key) == q["uploadId"][0], "wrong upload id"
            elif self.kind == "aws":
                assert "versionId" in q, "AWS used key-only deletion"
                identity = q["versionId"][0]
                self.versions.pop((key, identity))
                self.objects.pop(key, None)
            else:
                self.objects.pop(key)
            self.after_delete(key)
            return 204, b""
        assert method == "GET" and "prefix" in q, "unscoped request"
        prefix = q["prefix"][0]
        self.seen_scopes.add(prefix)
        if "list-type" in q:
            if self.fail == "outage" or self.deleted and self.fail == "failed listing":
                return 503, DENIED
            if self.deleted and self.fail == "late write":
                self.fail = ""
                name = prefix + NAMESPACE + "/late"
                self.objects[name] = True
                if self.kind == "aws":
                    self.versions[name, VERSION] = "Version", True
            names = sorted(name for name in self.objects if name.startswith(prefix))
            if self.fail == "foreign":
                names += ["example-foreign/object"]
            header = "ListBucketResult"
            rows = [f"<Contents><Key>{escape(name)}</Key><LastModified>2026-01-01T00:00:00Z</LastModified>"
                    "<Size>5</Size><ETag>example-object-tag</ETag></Contents>" for name in names]
            cursor = "<NextContinuationToken>example+opaque</NextContinuationToken>"
            param = "continuation-token"
        elif "versions" in q:
            header = "ListVersionsResult"
            rows = [f"<{tag}><Key>{escape(name)}</Key><VersionId>{escape(identity)}</VersionId>"
                    f"<IsLatest>{str(latest).lower()}</IsLatest></{tag}>"
                    for (name, identity), (tag, latest) in sorted(self.versions.items()) if name.startswith(prefix)]
            cursor = (f"<NextKeyMarker>{prefix}example</NextKeyMarker>"
                      "<NextVersionIdMarker>example+opaque</NextVersionIdMarker>")
            param = "version-id-marker"
        else:
            assert "uploads" in q
            header = "ListMultipartUploadsResult"
            rows = [f"<Upload><Key>{escape(name)}</Key><UploadId>{escape(identity)}</UploadId></Upload>"
                    for name, listed in sorted(self.uploads.items()) if name.startswith(prefix)
                    for identity in ([listed] if isinstance(listed, str) else listed)]
            cursor = (f"<NextKeyMarker>{prefix}example</NextKeyMarker>"
                      "<NextUploadIdMarker>example+opaque</NextUploadIdMarker>")
            param = "upload-id-marker"
        if self.fail == "missing cursor":
            rows = ["<IsTruncated>true</IsTruncated>"]
        elif self.fail == "repeated cursor":
            rows = ["<IsTruncated>true</IsTruncated>", cursor]
        elif self.continuation and rows and param not in q:
            rows = ["<IsTruncated>true</IsTruncated>", cursor]  # first page has no entries
        else:
            rows.append("<IsTruncated>false</IsTruncated>")
        return 200, (f"<{header}><Name>{bucket}</Name><Prefix>{escape(prefix)}</Prefix>"
                     + "".join(rows) + f"</{header}>").encode()


@contextlib.contextmanager
def fake_wire(profile):
    wire = Wire(profile.kind)

    class Handler(BaseHTTPRequestHandler):
        def handle_request(self):
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            status, body = wire.answer(self.command, self.path, self)
            if self.command == "DELETE" and wire.fail == "drop delete answer":
                self.close_connection = True
                return
            self.send_response(status)
            if self.command == "DELETE" and wire.fail == "R2 version signal":
                self.send_header("x-amz-version-id", VERSION)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except BrokenPipeError:
                return

        do_GET = do_PUT = do_POST = do_DELETE = handle_request

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        wire.port = server.server_port
        serving = threading.Thread(target=server.serve_forever)
        serving.start()

        def dial(host):
            assert host == profile.host, "relay was directed at an unapproved host"
            return socket.create_connection(server.server_address, timeout=2)

        try:
            with tempfile.TemporaryDirectory(dir=os.environ["XDG_STATE_HOME"]) as ledger, patch(
                "drill_remote_profile.pwd", SimpleNamespace(getpwuid=lambda _: SimpleNamespace(pw_dir=ledger)),
            ), patch("drill_remote_relay.connect_origin", dial), patch(
                "drill_remote.verified_context", return_value=PlainTestSocket(profile.host),
            ):
                yield wire
        finally:
            server.shutdown()
            serving.join()


def clean_contract(kind, fault=""):
    profile = approval(kind)
    capture = io.StringIO()
    with fake_wire(profile) as wire, contextlib.redirect_stdout(capture):
        run = Run(AlreadyIsolated())
        try:
            run.directory("manifests")
            store = Remote.start(run, profile, KEYS)
            root = store.prefix
            other = root + NAMESPACE + "/objects/kept"
            deleted_probe = root + NAMESPACE + "/.tmp/probe-" + "1" * 32
            wire.objects[other] = True
            wire.uploads[store.roots[-1] + NAMESPACE + "/open"] = UPLOAD
            if kind == "aws":
                wire.versions[other, VERSION] = "Version", True
                wire.versions[deleted_probe, MARKER] = "DeleteMarker", True
                wire.versions[deleted_probe, VERSION] = "Version", False
            wire.continuation = True
            if fault in {"missing cursor", "repeated cursor", "foreign"}:
                wire.fail = fault
            elif fault == "late write":
                wire.fail = fault
            elif fault == "failed listing":
                wire.fail = fault
            elif fault == "missing keys":
                store.close()
                run.remote = None
            before = len(wire.calls)
            with store.client() if run.remote is not None else contextlib.nullcontext() as client:
                if client is not None:
                    refuses("all buckets", client.buckets)
                    refuses("bucket-wide listing", lambda: client.request("GET", query={"list-type": "2"}))
                    refuses("delete shared bucket", lambda: client.request("DELETE"))
                    refuses("create shared bucket", lambda: client.request("PUT"))
                    qualification = {"versionId": VERSION} if kind == "aws" else {}
                    refuses("delete foreign object", lambda: client.request("DELETE", key="example-foreign/object",
                                                                            query=qualification))
                    if kind == "aws":
                        refuses("AWS key-only delete", lambda: client.request("DELETE", key=other))
            assert len(wire.calls) == before, "forbidden requests reached the wire"
            requests = []
            request = RemoteClient.request

            def trace(client, method, **kwargs):
                requests.append((client, method))
                return request(client, method, **kwargs)

            with patch.object(RemoteClient, "request", trace):
                errors = run.finish(None)
            if fault:
                assert errors and run.path.is_dir(), f"{fault}: pending state removed without proof"
                assert json.loads((run.path / "ownership.json").read_bytes())["state"] == "pending-cleanup"
                wire.fail = ""
                if run.remote is None:
                    run.remote_keys = lambda: KEYS
                with patch.object(RemoteClient, "request", trace):
                    assert not run.finish(None), f"{fault}: cleanup retry failed"
            else:
                assert not errors, "clean remote teardown failed"
            assert not run.path.exists(), "local state remained after complete cleanup"
            assert not (wire.objects or wire.uploads or wire.versions), "successful teardown left remote entries"
            assert all(call[2].startswith(store.roots) for call in wire.calls if call[0] == "DELETE")
            last = max(i for i, call in enumerate(wire.calls) if call[0] == "DELETE")
            proof = wire.calls[last + 1:]
            assert {call[3]["prefix"][0] for call in proof} == set(store.roots), \
                "fresh second client did not list every owned root"
            last_delete = max(i for i, (_, method) in enumerate(requests) if method == "DELETE")
            deleting_clients = {client for client, method in requests[:last_delete + 1] if method == "DELETE"}
            witnesses = {client for client, method in requests[last_delete + 1:] if method == "GET"}
            assert witnesses and witnesses.isdisjoint(deleting_clients), "absence proof reused a deleting client"
            if kind == "aws":
                assert any(call[3].get("versionId") == [MARKER] for call in wire.calls), \
                    "AWS cleanup omitted a delete marker"
            for token in (ACCESS, SECRET, VERSION.encode(), MARKER.encode(), UPLOAD.encode(),
                          REQUEST.encode(), BUCKET.encode(), profile.host.encode(), root.encode()):
                assert token not in capture.getvalue().encode(), "remote identifier leaked to stdout"
        finally:
            if run.remote:
                run.remote.close()
            os.close(run.workspace.fd)


def ownership():
    for kind, entry in (("aws", "object"), ("aws", "marker"), ("aws", "upload"), ("r2", "sibling")):
        p = approval(kind)
        roots = p.new_roots()
        name = roots[-1] + "example-entry"
        with fake_wire(p) as wire, patch.object(Profile, "new_roots", return_value=roots):
            if entry == "marker":
                wire.versions[name, MARKER] = "DeleteMarker", True
            elif entry == "upload":
                wire.uploads[name] = UPLOAD
            else:
                wire.objects[name] = True
            run = Run(AlreadyIsolated())
            try:
                run.directory("manifests")
                refuses(f"existing {entry}", lambda: Remote.start(run, p, KEYS), detail="not empty")
                assert not run.store["claimed"] and not run.finish(None)
                assert all(method == "GET" for method, *_ in wire.calls), "unowned root was mutated"
            finally:
                if run.remote:
                    run.remote.close()
                os.close(run.workspace.fd)


def interrupted_upload():
    listings = {
        "listed under another ID": lambda wire, key: {key: UPLOAD},
        "not listed": lambda wire, key: {},
        "another key": lambda wire, key: {key + "0": UPLOAD},
        "two at the key": lambda wire, key: {key: [UPLOAD, UPLOAD + "2"]},
        "another beside it": lambda wire, key: {key: UPLOAD, key + "0": UPLOAD},
        "no upload id": lambda wire, key: {key: UPLOAD},
    }
    for kind in ("aws", "r2"):
        for case, listing in listings.items():
            p = approval(kind)
            with fake_wire(p) as wire:
                run = Run(AlreadyIsolated())
                try:
                    run.directory("manifests")
                    store = Remote.start(run, p, KEYS)
                    wire.initiate = lambda key: wire.uploads.update(listing(wire, key))
                    wire.fail = case
                    head = store.prefix + NAMESPACE + "/heads/0000000001-aaaaaaaaaaaaaaaa/00000000000000000005"

                    def control():
                        multipart_control(store, Tip(5, 5, 5), {head.removeprefix(store.prefix): [1, 1, "x"]})

                    if case == "listed under another ID":
                        control()
                        key, = wire.uploads
                        folder = store.roots[-1] + NAMESPACE + ("/.tmp/" if kind == "aws" else "/")
                        assert key.startswith(folder + "probe-"), "probe outside what a run sweeps"
                        refuses("upload that a run left", store.inventory, detail="unexpected remote temporary work")
                        assert not run.finish(None) and not wire.uploads, "cleanup missed the listed upload ID"
                    else:
                        refuses(case, control, detail="no upload ID" if case == "no upload id" else "not listed")
                finally:
                    if run.remote:
                        run.remote.close()
                    os.close(run.workspace.fd)


def budget_and_relay(base):
    p = approval()
    with contextlib.redirect_stdout(io.StringIO()):
        p.admit("aws", 1)
        refuses("cleanup reserve plan", lambda: replace(p, max_own_requests=500).admit("aws", 1))
    counters = dict.fromkeys(COUNTERS, 0)
    sync = []
    budget = Budget(p, counters, lambda: sync.append(dict(counters)))
    budget.charge("own_requests", p.max_own_requests - Budget.reserve["own_requests"])
    refuses("work reserve enforced", lambda: budget.charge("own_requests", 1))
    budget.charge("own_requests", 1, cleanup=True)
    assert sync[-1]["own_requests"] == p.max_own_requests - Budget.reserve["own_requests"] + 1
    with patch("drill_remote_relay.socket.getaddrinfo", return_value=[
        (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 443)),
    ]) as resolve, patch("drill_remote_relay.socket.socket") as forbidden_socket:
        refuses("non-public origin address", lambda: connect_origin(p.host))
        assert resolve.call_args.args == (p.host, 443), "relay did not pin name and port"
        forbidden_socket.assert_not_called()
    ipv6 = (socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("2001:4860::1", 443, 0, 0))
    ipv4 = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 443))
    upstream = SimpleNamespace(settimeout=lambda _: None, connect=lambda address: address == ipv4[-1])
    with patch("drill_remote_relay.socket.getaddrinfo", return_value=[ipv6, ipv4]), patch(
        "drill_remote_relay.socket.socket", side_effect=[OSError("no IPv6"), upstream],
    ):
        assert connect_origin(p.host) is upstream, "socket creation error did not fall back to the next address"
    with fake_wire(p) as wire:
        path = base / "meter"
        counters = dict.fromkeys(COUNTERS, 0)
        budget = Budget(replace(p, max_stored_bytes=10), counters, lambda: None)
        relay = Relay(path, budget)
        try:
            with socket.socket(socket.AF_UNIX) as guest:
                guest.settimeout(3)
                guest.connect(str(path))
                guest.sendall(b"GET /blocked HTTP/1.0\r\n\r\n")
                assert guest.recv(128) == b"", "relay forwarded a segment above the byte ceiling"
            assert budget.hit and not wire.calls, "byte ceiling was not enforced before forwarding"
        finally:
            relay.close()
        assert not path.exists(), "relay socket remained usable after launcher exit"
    killed = base / "launcher-link"
    cmd = (sys.executable, "-EsB", "-c",
           "from pathlib import Path; import os,sys; from drill_remote_test import approval; "
           "from drill_remote_profile import Budget,COUNTERS; from drill_remote_relay import Relay; "
           "relay=Relay(Path(sys.argv[1]), Budget(approval(), dict.fromkeys(COUNTERS,0), lambda: None)); "
           "os._exit(0)", str(killed))
    assert subprocess.run(cmd, cwd=SCRIPTS, timeout=10).returncode == 0
    with socket.socket(socket.AF_UNIX) as stale:
        refuses("relay after abrupt launcher exit", lambda: stale.connect(str(killed)))
    killed.unlink()
    print("pass: pinned origin, no loopback override, byte ceiling and cleanup reserve")


def budget_restart():
    profile = approval()
    with fake_wire(profile):
        first = Run(AlreadyIsolated())
        try:
            first.directory("manifests")
            store = Remote.start(first, profile, KEYS)
            first.pause()
            store.close()
            before = dict(store.budget.counters)
            assert before["own_requests"] and before["download_bytes"], "remote accounting did not charge the wire"
        finally:
            if first.remote:
                first.remote.close()
            os.close(first.workspace.fd)
        resumed = Run(AlreadyIsolated(), first.run_id)
        try:
            refuses("replacement remote key", lambda: Remote(resumed, KEYS.replace(ACCESS, b"EXAMPLEOTHERKEY8765")))
            resumed.remote = Remote(resumed, KEYS)
            assert resumed.remote.budget.counters == before, "remote accounting was lost after reopening"
            assert not resumed.finish(None)
            assert resumed.remote.budget.counters["own_requests"] > before["own_requests"], \
                "teardown did not charge the durable counters"
        finally:
            if resumed.remote:
                resumed.remote.close()
            os.close(resumed.workspace.fd)
    print("pass: durable accounting and private key binding across pause and teardown")


def audit_identifiers():
    profile = approval("r2")
    with fake_wire(profile) as wire:
        run = Run(AlreadyIsolated())
        external = run.path.parent.parent / "example-report"
        try:
            manifests = run.directory("manifests")
            store = Remote.start(run, profile, KEYS)
            archive = Archive("example.tar.gz", "0.0.0", "a" * 64, "example/backup", "b" * 64)
            blocks = parse((SCRIPTS.parent / PROCEDURE).read_text())
            procedure = Procedure(blocks, archive, manifests / "argv.jsonl")
            disk = Disk(run, procedure, store)
            forbidden = (ACCESS, SECRET, ACCOUNT.encode(), profile.host.encode(), BUCKET.encode(),
                         PREFIX.encode(), store.prefix.split("/")[-2].encode(),
                         VERSION.encode(), MARKER.encode(), UPLOAD.encode(), REQUEST.encode())
            capture = io.StringIO()
            snippet = (
                "import sys,time,os; sys.stdout.buffer.write(b'preflight-ok\\n');sys.stdout.flush();"
                "payload=sys.stdin.buffer.readline(); sys.stdin.buffer.readline();"
                "mid=len(payload)//2; os.write(1,payload[:mid]);time.sleep(.03);os.write(1,payload[mid:]);"
                "sys.stdin.buffer.readline()"
            )
            raw = b"\n".join(forbidden)
            with (manifests / "transcript").open("w") as transcript, contextlib.redirect_stdout(
                Transcript(capture, transcript),
            ), contextlib.redirect_stderr(capture):
                for status in (0, 1):
                    with subprocess.Popen((sys.executable, "-c", snippet), stdin=subprocess.PIPE,
                                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
                        guest = Session(Role(run, "A", child, timeout=3))
                        argv = procedure.args(guest, "recover")
                        assert store.address in argv, "command did not use fitted remote target"
                        reply = json.dumps(dict(status=status, seconds=0.03,
                                                out=base64.b64encode(raw if not status else b"").decode(),
                                                err=base64.b64encode(raw if status else b"").decode())).encode()
                        assert child.stdin is not None
                        # The reply is controlled independently of the command and
                        # goes through the private session response parser in pieces.
                        child.stdin.write(reply + b"\n")
                        child.stdin.flush()
                        result = guest.command(argv)
                        if status:
                            refuses("failed private command", lambda: result.ok("remote admission"))
                        else:
                            assert result.ok("remote success") == raw
                        child.stdin.close()
                        assert child.wait(timeout=3) == 0
                transcript.flush()
                save_evidence(manifests / "sweep.json", dict(age={}, after={}, gone=[], seconds=0, catalog_swept=1))
                save_evidence(manifests / "c.json", dict(tip={}, after={}))
                completion_report(disk, external, dict(paused_at_ns=0, safe_resume_until_ns=None,
                                                      archive={}, sources={}, tip={},
                                                      before={}, after={}, witness={}))
            outputs = [capture.getvalue().encode(), external.read_bytes()]
            outputs += [path.read_bytes() for path in run.path.rglob("*")
                        if path.is_file() and path.name != "ownership.json"]
            assert not any(token in data for token in forbidden for data in outputs), \
                "remote identifier leaked to an artifact"
            assert not run.finish(None) and not wire.objects
        finally:
            if run.remote:
                run.remote.close()
            os.close(run.workspace.fd)
            external.unlink(missing_ok=True)
    print("pass: identifier audit of split success and error streams, argv, state evidence and report")


def guest_route():
    profile = approval()

    def check(run):
        run.prepare()
        run.directory("manifests")
        shutil.copyfile(SCRIPTS / "drill_remote_guest.py", run.path / "inputs" / "drill_remote_guest.py")
        scope = Remote.start(run, profile, KEYS)
        session = Session(run.start("A", "disk-fresh", remote=True))
        assert run.scale.seconds < session.role.command_seconds == profile.command_seconds <= 600
        assert not (run.path / "relay" / "hosts").exists(), "private hosts file kept after guest preflight"
        payload = (scope.approval.host + "\n" + BUCKET + "\n" + ACCESS.decode()).encode()
        op = (
            "import http.client, socket, sys; host,bucket,access=sys.stdin.read().splitlines();"
            "assert socket.gethostbyname(host)=='127.0.0.1';"
            "conn=http.client.HTTPConnection(host,443,timeout=3);"
            'conn.request("GET","/"+bucket+"?versioning=",'
            'headers={"Authorization":"AWS4-HMAC-SHA256 Credential="+access+"/x"});'
            "print(conn.getresponse().status)"
        )
        assert session.command((PYTHON, "-Bc", op), data=payload).ok("isolated relay guest") == b"200\n"
        print("pass: network-none guest accessed only the local fixture over the private relay")
        return 0

    with fake_wire(profile):
        assert execute(check) == 0


if __name__ == "__main__":
    old_umask = os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix=".backup-drill-remote-test-", dir=Path.home()) as tmp:
        os.environ["XDG_STATE_HOME"] = tmp
        if sys.argv[1:] == ["--container"]:
            guest_route()
            sys.exit(0)
        root = Path(tmp)
        cases = {"profile": lambda: profiles(root), "settings": settings,
                 "private configuration": private_configuration,
                 "budget": lambda: budget_and_relay(root), "budget restart": budget_restart,
                 "audit": audit_identifiers,
                 "ownership": ownership, "interrupted upload": interrupted_upload,
                 "aws": lambda: clean_contract("aws"), "r2": lambda: clean_contract("r2")}
        faults = ("missing cursor", "repeated cursor", "foreign", "failed listing", "late write", "missing keys")
        cases.update({fault: (lambda name=fault: clean_contract("aws", name)) for fault in faults})
        for case in sys.argv[1:] or cases:
            cases[case]()
            print(f"pass: remote {case}")
