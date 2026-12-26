"""A disposable loopback S3 destination with checked container ownership."""

from __future__ import annotations

import contextlib
import http.client
import os
import re
import secrets
import socket
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from urllib.parse import quote, urlencode

from drill_disk_session import DrillFailure
from drill_s3 import IMAGE
from drill_s3_client import Client, new_credentials
from drill_s3_wire import REGION, signed_headers
from measure_tree import MeasurementError

OWNER = "io.backup.measure.run"
LOOPBACK = "127.0.0.1"
REMOVAL_WAITS = (5, 15, 30, 60)


class LoopbackClient(Client):
    def __init__(self, credentials: bytes, port: int, guard: Callable[[], None]) -> None:
        self.access, self.secret = credentials.decode("ascii").splitlines()
        self.port = port
        self.guard = guard
        self.bucket = "backup-scale"
        self.prefix = "scale/"

    def request(self, method: str, *, key: str = "", query: dict[str, str] | None = None,
                service: bool = False, headers: dict[str, str] | None = None,
                body: bytes = b"", timeout: float = 60) -> tuple[int, bytes]:
        self.guard()
        if key and not self.owns(key):
            raise MeasurementError("S3 inventory escaped the private prefix")
        path = "/" if service else "/" + self.bucket
        if key:
            path += "/" + quote(key, safe="/")
        if query:
            path += "?" + urlencode(sorted(query.items()), quote_via=quote)
        signed = signed_headers(method, path, f"{LOOPBACK}:{self.port}", REGION,
                                self.access, self.secret, headers or {}, body)
        conn = http.client.HTTPConnection(LOOPBACK, self.port, timeout=timeout)
        try:
            conn.request(method, path, body=body or None, headers=signed)
            response = conn.getresponse()
            data = response.read(1024 * 1024 + 1)
            if len(data) > 1024 * 1024:
                raise MeasurementError("private S3 response is too large")
            return response.status, data
        finally:
            conn.close()


class RustFS:
    def __init__(self, root: Path, guard: Callable[[], None], memory: int = 2) -> None:
        self.guard = guard
        self.root = root
        self.name = "backup-scale-" + secrets.token_hex(16)
        self.id: str | None = None
        self.created = False
        self.memory = memory
        self.data = root / "s3-data"
        self.home = root / "s3m"
        self.private = root / "credentials"
        self.hooks = root / "hooks"
        self.env = {key: os.environ[key] for key in (
            "PATH", "HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
        ) if key in os.environ}
        self.client = LoopbackClient(new_credentials(), 0, guard)

    @property
    def target(self) -> str:
        return f"s3://scale/{self.client.bucket}/{self.client.prefix.rstrip('/')}"

    def call(self, *args: str) -> subprocess.CompletedProcess[bytes]:
        try:
            return subprocess.run(("podman", "--remote=false", *args), env=self.env,
                                  stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, check=False, timeout=45,
                                  start_new_session=True)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise MeasurementError(f"private RustFS runtime failed ({type(error).__name__})") from None

    def checked(self, *args: str) -> bytes:
        reply = self.call(*args)
        if reply.returncode:
            raise MeasurementError(f"private RustFS {args[0]} failed (exit {reply.returncode})")
        return reply.stdout

    def owned(self) -> str | None:
        lookup = self.id or self.name
        reply = self.call("container", "exists", lookup)
        if reply.returncode == 1:
            return None
        if reply.returncode != 0:
            raise MeasurementError("could not prove private RustFS container presence")
        template = '{{.Id}} {{index .Config.Labels "' + OWNER + '"}}'
        identity = self.checked("inspect", "--type=container", "--format", template,
                                lookup).decode("ascii").split()
        if (len(identity) != 2 or not re.fullmatch(r"[a-f0-9]{64}", identity[0])
                or identity[1] != self.name or (self.id is not None and self.id != identity[0])):
            raise MeasurementError("private RustFS container ownership could not be proved")
        return identity[0]

    def setup(self) -> None:
        self.guard()
        if os.geteuid() == 0:
            raise MeasurementError("private RustFS requires rootless Podman")
        if self.call("image", "exists", IMAGE).returncode != 0:
            raise MeasurementError("pinned RustFS image is not in the local image store")
        for directory in (self.data, self.home, self.private, self.hooks):
            directory.mkdir(mode=0o700)
        with socket.socket() as reservation:
            reservation.bind((LOOPBACK, 0))
            self.client.port = reservation.getsockname()[1]
        for name, value in (("access", self.client.access), ("secret", self.client.secret)):
            (self.private / name).write_text(value + "\n", encoding="ascii")
        (self.home / "config.yml").write_text(
            f"hosts:\n  scale:\n    endpoint: http://{LOOPBACK}:{self.client.port}\n"
            f"    region: {REGION}\n    access_key: '{self.client.access}'\n"
            f"    secret_key: '{self.client.secret}'\n", encoding="ascii",
        )
        if self.call("container", "exists", self.name).returncode != 1:
            raise MeasurementError("could not reserve a fresh RustFS container name")
        self.guard()
        self.created = True
        self.checked(
            "create", "--pull=never", "--log-driver=none", "--http-proxy=false",
            "--unsetenv-all", "--image-volume=ignore", "--sdnotify=ignore",
            "--security-opt=no-new-privileges", "--cap-drop=all", "--user=0:0",
            "--no-hosts", "--pids-limit=128", f"--memory={self.memory}g",
            f"--memory-swap={self.memory}g",
            "--ulimit=core=0:0", "--read-only", f"--hooks-dir={self.hooks}",
            f"--name={self.name}", f"--label={OWNER}={self.name}",
            f"--publish={LOOPBACK}:{self.client.port}:9000",
            f"--volume={self.data}:/data:rw,noexec,nosuid,nodev,rprivate",
            f"--volume={self.private}:/run/scale:ro,noexec,nosuid,nodev,rprivate",
            "--env=RUSTFS_VOLUMES=/data", "--env=RUSTFS_ADDRESS=0.0.0.0:9000",
            "--env=RUSTFS_CONSOLE_ENABLE=false", "--env=RUSTFS_ACCESS_KEY_FILE=/run/scale/access",
            "--env=RUSTFS_SECRET_KEY_FILE=/run/scale/secret",
            "--entrypoint=/usr/bin/rustfs", IMAGE, "server", "/data",
        )
        self.id = self.owned()
        self.start()
        if self.client.buckets() or self.client.request("PUT")[0] != 200:
            raise MeasurementError("could not initialize the empty private S3 bucket")
        self.client.profile()

    def start(self) -> None:
        self.guard()
        owned = self.owned()
        if owned is None or owned != self.id:
            raise MeasurementError("private RustFS container is absent")
        self.checked("start", owned)
        end = time.monotonic() + 30
        while time.monotonic() < end:
            self.guard()
            try:
                # A quick look first: a request to a starting service can hang.
                if self.client.request("GET", service=True, timeout=3)[0] == 200:
                    self.client.buckets()
                    return
            except (OSError, http.client.HTTPException, DrillFailure):
                pass
            time.sleep(0.1)
        raise MeasurementError("private RustFS did not become ready")

    def stop(self) -> None:
        owned = self.owned()
        if owned is None:
            raise MeasurementError("private RustFS container disappeared before copy")
        state_args = ("inspect", "--type=container", "--format", "{{.State.Running}}", owned)
        state = self.checked(*state_args)
        if state.strip() == b"true":
            self.checked("stop", "--time=3", owned)
            state = self.checked(*state_args)
        if state.strip() != b"false":
            raise MeasurementError("private RustFS did not stop before copy")

    def close(self) -> None:
        """Remove the container, trying again while the runtime is slow."""
        for wait in REMOVAL_WAITS:
            try:
                return self.remove()
            except MeasurementError as error:
                # The terminal can be gone; the container still has to go.
                with contextlib.suppress(OSError):
                    print(f"container {self.name}: {error}; trying again in {wait} s",
                          file=sys.stderr, flush=True)
                time.sleep(wait)
        self.remove()

    def remove(self) -> None:
        if not self.created:
            return
        owned = self.owned()
        if owned is not None:
            self.checked("rm", "--force", owned)
        if self.owned() is not None:
            raise MeasurementError("private RustFS removal could not be proved")
        self.created = False

    def failure_state(self) -> str:
        if not self.created:
            return "RustFS running: no; OOM-killed: no (not started)"
        try:
            owned = self.owned()
            if owned is not None:
                state = self.checked("inspect", "--type=container", "--format",
                                     "{{.State.Running}} {{.State.OOMKilled}}", owned).split()
                if len(state) == 2 and all(value in {b"true", b"false"} for value in state):
                    running, oom = ("yes" if value == b"true" else "no" for value in state)
                    return f"RustFS running: {running}; OOM-killed: {oom}"
            else:
                return "RustFS running: no; OOM-killed: unknown (absent)"
        except MeasurementError:
            pass
        return "RustFS running: unknown; OOM-killed: unknown"

    def remove_credentials(self) -> None:
        failure = None
        for path in (self.private / "access", self.private / "secret", self.home / "config.yml"):
            try:
                path.unlink(missing_ok=True)
            except OSError as error:
                failure = error
        if failure is not None:
            raise failure

    def inventory(self) -> tuple[int, int]:
        self.guard()
        objects = self.client.objects()
        return len(objects), sum(int(row[0]) for row in objects.values())
