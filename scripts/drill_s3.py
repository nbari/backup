"""Own the disposable RustFS service and prove its S3 roots absent before removal."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import time
from contextlib import contextmanager

from drill_disk_session import DrillFailure, Session, diagnostic, require
from drill_runtime import OWNER, SCRIPTS, Run
from drill_remote_wire import check_profile, history, pinned_history
from drill_s3_client import Client, SECRET, xml

IMAGE = ("ghcr.io/rustfs/rustfs:1.0.0@"
         "sha256:8cc9801755448b71a786705ce76692c77e14936cccd87cf2fc31842e58f4d1ff")
DATA = "s3-data"
PRIVATE = "/run/drill"
CREDENTIALS = (PRIVATE + "/access", PRIVATE + "/secret")
BOOT = f"""
set -eu
umask 077
IFS= read -r access
IFS= read -r secret
printf '%s\\n' "$access" > {CREDENTIALS[0]}
printf '%s\\n' "$secret" > {CREDENTIALS[1]}
unset access secret
exec /usr/bin/rustfs server /data
"""


class S3:
    def __init__(self, run: Run) -> None:
        self.run = run
        record = run.store
        require(isinstance(record, dict)
                and set(record) - {"versioned_rehearsal"} == {
                    "id", "data", "token", "bucket_intended", "proved", "key_digest",
                }
                and record.get("versioned_rehearsal", True) is True
                and re.fullmatch(r"[a-f0-9]{24}", record["token"]) is not None
                and re.fullmatch(r"[a-f0-9]{64}", record["key_digest"]) is not None
                and (record["id"] is None or re.fullmatch(r"[a-f0-9]{64}", record["id"]) is not None)
                and type(record["bucket_intended"]) is bool and type(record["proved"]) is bool,
                "invalid S3 ownership record")
        self.record = record
        self.versioned_rehearsal = "versioned_rehearsal" in record
        self.bucket = "drill-" + record["token"]
        self.prefix = "run-" + record["token"] + "/"
        self.address = f"s3://drill/{self.bucket}/{self.prefix.rstrip('/')}"

    @staticmethod
    def start(run: Run, *, versioned_rehearsal: bool = False) -> S3:
        shutil.copyfile(SCRIPTS / "drill_s3_wire.py", run.path / "inputs" / "drill_s3_wire.py")
        root = run.directory(DATA)
        info = root.lstat()
        credentials = f"{secrets.token_hex(16)}\n{secrets.token_hex(32)}\n".encode()
        run.store = dict(id=None, data=[info.st_dev, info.st_ino], token=secrets.token_hex(12),
                         bucket_intended=False, proved=False, key_digest=hashlib.sha256(credentials).hexdigest())
        if versioned_rehearsal:
            run.store["versioned_rehearsal"] = True
        store = S3(run)
        store.launch(credentials)
        # A lost create reply is covered: the fresh service had no buckets,
        # no other client can create one, and this intent precedes the PUT.
        with store.client(credentials) as client:
            require(not client.buckets(), "private S3 service was not empty")
            store.record["bucket_intended"] = True
            run.journal()
            require(client.request("PUT")[0] == 200, "could not create the private S3 bucket")
            if versioned_rehearsal:
                require(client.request("PUT", query={"versioning": ""},
                                       body=b"<VersioningConfiguration><Status>Enabled</Status>"
                                            b"</VersioningConfiguration>")[0] == 200,
                        "could not enable the private rehearsal bucket's versioning")
            client.profile()
            require(not client.objects() and not client.uploads() and not client.versions(),
                    "new S3 bucket was not empty")
        mode = "versioned AWS-shaped rehearsal" if versioned_rehearsal else "never versioned"
        print(f"s3 profile: private RustFS; literal loopback; {mode}; Object Lock off", flush=True)
        return store

    def data_root(self):
        self.run.workspace.revalidate()
        root = self.run.path / DATA
        info = root.lstat()
        require(stat.S_ISDIR(info.st_mode) and [info.st_dev, info.st_ino] == self.record["data"],
                "S3 data binding changed")
        return root

    def stopped(self) -> bool:
        run = self.run
        name = run.roles.get("service", f"{run.run_id}-service")
        container = run.runtime.owned_container(name, run.run_id)
        recorded = self.record["id"]
        if container is not None and recorded is None:
            # The create reply may have been lost. The launcher doesn't
            # start a new container until its ID is recorded and synced.
            require(not run.runtime.running(container), "unrecorded S3 service is live")
            return True
        require(container in (None, recorded), "S3 service identity changed")
        if container is None and recorded is not None:
            require(run.runtime.call("container", "exists", recorded).returncode == 1,
                    "recorded S3 service absence not verified")
        return container is None or not run.runtime.running(container)

    def resume_service(self, credentials: bytes) -> None:
        require(SECRET.fullmatch(credentials) is not None and secrets.compare_digest(
            hashlib.sha256(credentials).hexdigest(), self.record["key_digest"]), "private S3 keys do not match")
        if self.stopped():
            self.data_root()
            if "service" in self.run.roles:
                self.run.stop("service")
            self.launch(credentials)

    def launch(self, credentials: bytes) -> None:
        run = self.run
        runtime = run.runtime
        root = self.data_root()
        require(runtime.call("image", "exists", IMAGE).returncode == 0, "pinned RustFS image not installed")
        name = f"{run.run_id}-service"
        require(runtime.call("container", "exists", name).returncode == 1, "S3 service name already exists")
        run.roles["service"] = name
        self.record["id"] = None
        run.journal()
        memory = 512 + run.scale.mib // 4
        created = runtime.call(
            "create", "--pull=never", "--interactive", "--log-driver=none", "--http-proxy=false",
            "--unsetenv-all", "--image-volume=ignore", "--sdnotify=ignore", "--network=none",
            "--security-opt=no-new-privileges", "--cap-drop=all", "--user=0:0",
            "--uidmap=0:0:1003", "--gidmap=0:0:1003", "--pid=private", "--ipc=private",
            "--uts=private", "--cgroupns=private", "--read-only", "--read-only-tmpfs=false",
            "--no-hosts", "--pids-limit=64", "--cpus=1", f"--memory={memory}m", f"--memory-swap={memory}m",
            "--ulimit=core=0:0", f"--name={name}", f"--label={OWNER}={run.run_id}",
            f"--hooks-dir={run.path / 'hooks'}", f"--volume={root}:/data:rw,noexec,nosuid,nodev,rprivate",
            f"--tmpfs={PRIVATE}:rw,noexec,nosuid,nodev,size=64k,mode=0700",
            "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m,mode=0700",
            "--env=PATH=/usr/local/bin:/usr/bin:/bin", "--env=RUSTFS_VOLUMES=/data",
            "--env=RUSTFS_ADDRESS=127.0.0.1:9000", "--env=RUSTFS_CONSOLE_ENABLE=false",
            f"--env=RUSTFS_ACCESS_KEY_FILE={CREDENTIALS[0]}",
            f"--env=RUSTFS_SECRET_KEY_FILE={CREDENTIALS[1]}",
            "--entrypoint=/bin/sh", IMAGE, "-c", BOOT, lock_fd=run.workspace.fd,
        )
        require(created.returncode == 0, "could not create private S3 service")
        container = runtime.owned_container(name, run.run_id)
        require(container is not None, "private S3 service not found")
        self.record["id"] = container
        run.journal()
        attach = subprocess.Popen(
            (*runtime.argv, "start", "--attach", "--interactive", "--sig-proxy=false", container),
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=runtime.env, close_fds=True, start_new_session=True,
        )
        run.clients["service"] = attach
        assert attach.stdin is not None
        attach.stdin.write(credentials)
        attach.stdin.close()
        end = time.monotonic() + 30
        while time.monotonic() < end:
            run.check_active()
            require(attach.poll() is None, "private S3 service stopped during startup")
            if runtime.running(container):
                try:
                    with self.client(credentials) as client:
                        client.buckets()
                except DrillFailure:
                    time.sleep(0.25)
                    continue
                return
            time.sleep(0.25)
        raise DrillFailure("private S3 service did not become ready")

    def service(self) -> str:
        run = self.run
        run.workspace.revalidate()
        container = run.check_service()
        require(container is not None and container == self.record["id"], "S3 service identity changed")
        root = self.data_root()
        runtime = run.runtime
        pinned = runtime.call("image", "inspect", "--format", "{{.Id}}", IMAGE)
        inspect = runtime.call("container", "inspect", "--format",
                               "{{.Image}} {{.HostConfig.NetworkMode}} {{json .HostConfig.PortBindings}} {{json .Mounts}}",
                               container)
        require(not pinned.returncode and not inspect.returncode, "cannot inspect the owned S3 service")
        image, network, ports, mounts = inspect.stdout.decode().split(" ", 3)
        binds = [(m["Source"], m["Destination"]) for m in json.loads(mounts) if m["Type"] == "bind"]
        require(image.removeprefix("sha256:") == pinned.stdout.decode().strip().removeprefix("sha256:")
                and network == "none" and not json.loads(ports) and binds == [(str(root), "/data")],
                "S3 service image, isolation or mount changed")
        return container

    def credentials(self) -> bytes:
        reply = self.run.runtime.call("exec", self.service(), "/bin/cat", *CREDENTIALS)
        require(not reply.returncode and SECRET.fullmatch(reply.stdout) is not None,
                "private S3 service credentials unavailable")
        return reply.stdout

    @contextmanager
    def client(self, credentials: bytes | None = None):
        credentials = self.credentials() if credentials is None else credentials
        self.service()
        role = self.run.start("store", "s3-client", loopback=True, timeout=30)
        try:
            client = VersionedRehearsalClient if self.versioned_rehearsal else Client
            yield client(Session(role), credentials, self.bucket, self.prefix)
        finally:
            self.run.stop("store")

    def inventory(self) -> dict[str, list[int | str]]:
        with self.client() as client:
            objects = client.objects()
            require(not client.uploads(), "S3 inventory disagrees with history")
            if self.versioned_rehearsal:
                proof, _ = pinned_history([
                    type(row)(row.name.removeprefix(self.prefix), row.version_id, row.marker, row.latest)
                    for row in history(client)
                ], {name.removeprefix(self.prefix): row for name, row in objects.items()}, {})
                for name, digest in proof.items():
                    if self.prefix + name in objects:
                        objects[self.prefix + name][2] = digest
                    else:
                        objects[self.prefix + "history/" + name] = [0, 0, digest]
            else:
                require(set(objects) == client.versions(), "S3 inventory disagrees with history")
            return objects

    def cleanup(self) -> None:
        require(self.run.state == "fenced" and not self.run.roles.keys() - {"service"},
                "S3 cleanup attempted before writers stopped")
        run = self.run
        if self.stopped():
            live = run.runtime.call("ps", "--quiet", "--filter", f"label={OWNER}={run.run_id}")
            require(not live.returncode and not live.stdout.strip(), "a private S3 client or service is still live")
            if not self.record["proved"] or os.path.lexists(run.path / DATA):
                self.data_root()
            self.record["proved"] = True
            run.journal()
            diagnostic("s3 cleanup: service and clients offline; proving absence by removal of owned data")
            return
        self.data_root()
        if not self.record["bucket_intended"]:
            return
        markers = 0
        with self.client() as cleanup:
            buckets = cleanup.buckets()
            require(buckets <= {self.bucket}, "unexpected bucket at the owned S3 service")
            if self.bucket in buckets:
                cleanup.profile()
                objects = cleanup.objects()
                if not self.versioned_rehearsal:
                    require(set(objects) == cleanup.versions(), "S3 cleanup inventory disagrees with history")
                for name, upload in sorted(cleanup.uploads()):
                    require(cleanup.request("DELETE", key=name, query={"uploadId": upload})[0] == 204,
                            "S3 multipart abort was not confirmed")
                if self.versioned_rehearsal:
                    for entry in history(cleanup):
                        require(cleanup.request("DELETE", key=entry.name,
                                                query={"versionId": entry.version_id})[0] == 204,
                                "qualified rehearsal deletion was not acknowledged")
                        markers += int(entry.marker)
                else:
                    for name in sorted(objects):
                        require(cleanup.request("DELETE", key=name)[0] == 204, "S3 deletion was not acknowledged")
        # Close and reap the deleting client before opening a fresh one.
        with self.client() as witness:
            buckets = witness.buckets()
            require(buckets <= {self.bucket}, "unexpected bucket in S3 cleanup proof")
            if self.bucket in buckets:
                witness.profile()
                require(not witness.objects() and not witness.uploads() and not witness.versions(),
                        "a fresh S3 listing still sees objects, uploads or versions")
                require(witness.request("DELETE")[0] == 204, "owned S3 bucket was not removed")
        with self.client() as witness:
            require(not witness.buckets(), "fresh S3 listing does not prove bucket absence")
        if self.versioned_rehearsal:
            diagnostic(f"versioned rehearsal cleanup: delete_markers={markers}; fresh listings empty")
        self.record["proved"] = True
        self.run.journal()


class VersionedRehearsalClient(Client):
    """Only the isolated RustFS fixture can choose the lock-off proof."""

    def profile(self) -> None:
        check_profile("rehearsal", self.request("GET", query={"versioning": ""}),
                      self.request("GET", query={"object-lock": ""}))

    def versions(self):
        return history(self)
