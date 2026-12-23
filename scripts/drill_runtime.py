# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Run the offline recovery-drill runtime preflight (no backup operations).

    python3 -EsB scripts/drill_runtime.py
"""

from __future__ import annotations

import enum
import json
import math
import os
import pwd
import re
import select
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from drill_disk_session import DrillFailure, diagnostic
from drill_guest import ENV, PYTHON, ROLE_OUTPUT, SCRATCH
from drill_scale import Scale
from drill_workspace import (
    REMOVE_DEADLINE_EXIT, ROOT, ForeignEntries, OwnershipError, Workspace, WorkspaceBusy, recorded_roots,
)

if TYPE_CHECKING:
    from drill_remote import Remote
    from drill_remote_profile import Profile

IMAGE = ("docker.io/library/rockylinux@"
         "sha256:03303863808e9cd79f0c58c833db3e5f9cde9f2abe16804a267b05dc54af86e4")
OWNER = "io.backup.drill.run"
ROLES = frozenset({"creator", "recipient", "A", "B", "C", "D", "checker", "service", "store"})
SCRIPTS = Path(__file__).resolve().parent
GUEST_SCRIPTS = ("drill_guest.py", "drill_terminal.py", "drill_disk_guest.py", "drill_scale.py")


class Fault(enum.Enum):
    HOST = "unsafe host environment"
    RUNTIME = "local rootless runtime unavailable"
    IMAGE = "pinned image not installed"
    CREATE = "role creation failed"
    FENCED = "run is fenced"
    BUSY = "another launcher or its local operation still owns the run"
    INTERRUPTED = "run interrupted"
    DEADLINE = "role deadline expired"
    EVENTS = "invalid guest event"
    STOP = "role shutdown not verified"
    ATTACH = "attach shutdown timed out; container removal verified"
    STORE = "store absence not verified"
    RESUME_WRITE = "resume may have changed the store; only --teardown and a new run remain"
    LOCAL = "local ownership or absence not verified"
    FOREIGN = "unrecorded entries in run parent left untouched"
    JOURNAL = "could not update pending-cleanup record"
    REMOVE_DEADLINE = "mapped removal exceeded its deadline"
    PRIMARY = "run failed"


class RuntimeFault(Exception):
    def __init__(self, fault: Fault):
        self.fault = fault
        super().__init__(fault.value)


class Event(enum.Enum):
    PREFLIGHT = "preflight-ok"
    TERMINAL = "terminal-complete"
    READY = "role-ready"
    EXIT = "role-exited"
    FAILED = "role-failed"


class Runtime:
    """Only this local executable is allowed to manage containers."""

    def __init__(self) -> None:
        if sys.platform != "linux":
            raise RuntimeFault(Fault.RUNTIME)
        uid = os.getuid()
        if (not uid or uid != os.geteuid() or any(
            name.upper().startswith(("BACKUP_TEST_S3_", "AWS_", "CONTAINER_", "PODMAN_"))
            or name.upper().endswith("_PROXY") or name.upper() in {"PROXY", "DOCKER_HOST"}
            for name in os.environ
        )):
            raise RuntimeFault(Fault.HOST)
        self.env = {
            "PATH": "/usr/bin:/bin", "LANG": "C", "HOME": pwd.getpwuid(uid).pw_dir,
            "XDG_RUNTIME_DIR": f"/run/user/{uid}",
            "CONTAINERS_CONF": "/dev/null", "CONTAINERS_MOUNTS_CONF": "/dev/null",
        }
        binary = shutil.which("podman", path=self.env["PATH"] + ":/usr/local/bin")
        if binary is None:
            raise RuntimeFault(Fault.RUNTIME)
        self.argv = (binary, "--remote=false")
        result = self.call("info", "--format", "{{.Host.Security.Rootless}} {{.Host.ServiceIsRemote}}")
        if result.returncode or result.stdout.strip() != b"true false":
            raise RuntimeFault(Fault.RUNTIME)
        if self.call("image", "exists", IMAGE).returncode:
            raise RuntimeFault(Fault.IMAGE)

    def call(self, *args: str, lock_fd: int | None = None) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            (*self.argv, *args), env=self.env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            pass_fds=() if lock_fd is None else (lock_fd,), start_new_session=True, timeout=20,
        )

    def owned_container(self, name: str, run_id: str) -> str | None:
        found = self.call("container", "exists", name).returncode
        if found == 1:
            return None
        if found == 0:
            result = self.call("container", "inspect", "--format",
                               f'{{{{.ID}}}} {{{{index .Config.Labels "{OWNER}"}}}}', name)
            fields = result.stdout.decode("ascii").split()
            if not result.returncode and len(fields) == 2 and fields[1] == run_id:
                return fields[0]
        raise RuntimeFault(Fault.STOP)

    def running(self, container: str) -> bool:
        result = self.call("container", "inspect", "--format", "{{.State.Running}}", container)
        value = result.stdout.strip()
        if result.returncode or value not in {b"true", b"false"}:
            raise RuntimeFault(Fault.STOP)
        return value == b"true"


class Run:
    """Lifecycle authority for one private parent and its named resources."""

    def __init__(self, runtime: Runtime | None, run_id: str | None = None) -> None:
        self._runtime = runtime
        self.workspace = Workspace(run_id)
        self.path = self.workspace.path
        self.run_id = self.path.name
        self.roles: dict[str, str] = {}
        self.clients: dict[str, subprocess.Popen[bytes]] = {}
        self.state = "active"
        self.interrupted = 0
        self.store_proof: Callable[[], bool] | None = None
        self.previous_errors: tuple[str, ...] = ()
        self.paused_service: str | None = None
        self.store: dict | None = None
        self.remote: Remote | None = None
        self.remote_keys: Callable[[], bytes] | None = None
        self.teardown_approval: Profile | None = None
        self.resume_writing = False
        self.keep_pause = False
        self.scale = Scale()
        if run_id is not None:
            try:
                assert self.workspace.record is not None
                record = json.loads(self.workspace.record)
                if any(record.get(key) != value for key, value in self.workspace.binding(os.getuid()).items()):
                    raise OwnershipError
                self.workspace.roots = recorded_roots(record)
                self.state = record["state"]
                self.roles = record["containers"]
                self.previous_errors = tuple(record["errors"])
                self.paused_service = record["paused_service"]
                self.store = record.get("store")
                self.resume_writing = record.get("resume_writing", False)
                self.scale = Scale(record.get("payload_mib", 1))
                if (self.state not in {"paused", "pending-cleanup", "active", "fenced"}
                        or type(self.resume_writing) is not bool
                        or (self.store is not None and
                            ("relay" if self.remote_record else "s3-data") not in self.workspace.roots)
                        or not isinstance(self.roles, dict)
                        or any(role not in ROLES or name != f"{self.run_id}-{role.lower()}"
                               for role, name in self.roles.items())
                        or (self.paused_service is not None and
                            (not isinstance(self.paused_service, str)
                             or not re.fullmatch(r"[0-9a-f]{64}", self.paused_service)))
                        or (self.state == "paused"
                            and ("service" in self.roles) != (self.paused_service is not None)
                            and not (self.store and self.store.get("id") is None
                                     and self.paused_service is None))):
                    raise OwnershipError
            except (OSError, OwnershipError, ValueError, TypeError, AttributeError, KeyError):
                os.close(self.workspace.fd)
                raise RuntimeFault(Fault.LOCAL) from None

    @property
    def remote_record(self) -> bool:
        return isinstance(self.store, dict) and "remote" in self.store

    @property
    def runtime(self) -> Runtime:
        if self._runtime is None:
            self._runtime = Runtime()
        return self._runtime

    def journal(self, *, errors: tuple[str, ...] = ()) -> None:
        self.workspace.journal(self.state, self.roles, errors, paused_service=self.paused_service,
                               store=self.store, resume_writing=self.resume_writing, payload_mib=self.scale.mib)

    def check_interrupted(self) -> None:
        if self.interrupted:
            raise DrillFailure(Fault.INTERRUPTED.value)

    def check_active(self) -> None:
        if self.interrupted:
            raise RuntimeFault(Fault.INTERRUPTED)
        if self.state != "active":
            raise RuntimeFault(Fault.FENCED)

    def directory(self, name: str) -> Path:
        self.check_active()
        if not ROOT.fullmatch(name) or name in self.workspace.roots:
            raise RuntimeFault(Fault.LOCAL)
        self.workspace.revalidate()
        self.workspace.roots.add(name)
        self.journal()
        os.mkdir(name, 0o700, dir_fd=self.workspace.fd)
        return self.path / name

    def event(self, role: str, event: Event) -> None:
        if role not in ROLES:
            raise RuntimeFault(Fault.EVENTS)
        fd = os.open("events", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW,
                     0o600, dir_fd=self.workspace.fd)
        with os.fdopen(fd, "w") as output:
            output.write(f"{role} {event.value}\n")

    def start(self, role: str, task: str = "preflight", *,
              loopback: bool = False, remote: bool = False, timeout: float = 15,
              mounts: dict[str, tuple[str, str]] | None = None) -> Role:
        self.check_client(role)
        if not math.isfinite(timeout) or timeout <= 0:
            raise RuntimeFault(Fault.DEADLINE)
        mounts = mounts or {}
        if remote:
            if self.remote is None or self.remote.relay is None or loopback or role in {"checker", "store", "service"}:
                raise RuntimeFault(Fault.FENCED)
            mounts = {**mounts, "/drill-relay": ("relay", "ro")}
        checking = role == "checker" and task == "disk-check"
        inspecting = role == "store" and task == "s3-client" and loopback and not mounts
        if (role not in ROLES or role in self.roles
                or (role == "store" and not inspecting)
                or (set(self.roles) - {"service"} and not checking and not inspecting)
                or (self.state != "active" and (not inspecting or set(self.roles) != {"service"}))):
            raise RuntimeFault(Fault.FENCED)
        self.workspace.revalidate()
        for target, (root, access) in mounts.items():
            path = self.path / root
            if (root not in self.workspace.roots or path.resolve() != path or not path.is_dir()
                    or ":" in str(path) or "\n" in str(path)
                    or access not in {"ro", "rw"}
                    or target not in {"/drill-data", "/drill-output", "/drill-config", "/drill-disk",
                                      *({"/drill-relay"} if remote else set())}
                    or (checking and access != "ro")):
                raise RuntimeFault(Fault.LOCAL)
        network = "none"
        if loopback:
            if role == "service" or "service" not in self.roles:
                raise RuntimeFault(Fault.FENCED)
            service_id = self.check_service()
            if service_id is None:
                raise RuntimeFault(Fault.FENCED)
            network = f"container:{service_id}"
        name = f"{self.run_id}-{role.lower()}"
        self.roles[role] = name
        self.journal()
        scratch = SCRATCH if role in ROLE_OUTPUT else SCRATCH[:2] + ("/tmp",)
        args = [
            "--pull=never", "--interactive", "--log-driver=none", "--http-proxy=false",
            "--unsetenv-all", "--image-volume=ignore", "--sdnotify=ignore",
            "--security-opt=no-new-privileges", "--cap-drop=all", "--cap-add=CHOWN",
            "--cap-add=DAC_OVERRIDE", "--cap-add=FOWNER", "--cap-add=FSETID",
            "--user=0:0", "--uidmap=0:0:1003", "--gidmap=0:0:1003",
            "--pid=private", "--ipc=private", "--uts=private", "--cgroupns=private",
            "--read-only", "--read-only-tmpfs=false", "--workdir=/",
            "--hostname=drill",
            "--pids-limit=32", "--cpus=1", f"--memory={self.scale.memory}m",
            f"--memory-swap={self.scale.memory}m", "--shm-size=4m", "--ulimit=core=0:0",
            f"--ulimit=fsize={self.scale.file_bytes}:{self.scale.file_bytes}",
            "--tmpfs=/sys:ro,noexec,nosuid,nodev,size=64k",
            f"--name={name}", f"--label={OWNER}={self.run_id}", f"--network={network}",
            "--entrypoint=" + PYTHON, f"--hooks-dir={self.path / 'hooks'}",
            f"--volume={self.path / 'inputs'}:/drill:ro,noexec,nosuid,nodev,rprivate",
        ]
        if remote:
            assert self.remote is not None
            args.extend(("--cap-add=NET_BIND_SERVICE", f"--hosts-file={self.remote.guest_hosts()}"))
        else:
            args.append("--no-hosts")
        for path in scratch:
            if path not in mounts:
                size = self.scale.scratch if path == "/tmp" and task.startswith("disk-") else 16
                args.append(f"--tmpfs={path}:rw,noexec,nosuid,nodev,size={size}m,mode=0700")
        if task in {"disk-fresh", "disk-continue"}:
            args.append("--tmpfs=/usr/local/bin:rw,exec,nosuid,nodev,size=32m,mode=0755")
        for target, (root, access) in mounts.items():
            args.append(f"--volume={self.path / root}:{target}:{access},noexec,nosuid,nodev,rprivate")
        args.extend(f"--env={key}={value}" for key, value in ENV.items())
        # A killed launcher must not leave a create racing the next owner's
        # absence proof. Attach only starts the exact ID, which stop removes.
        seconds = self.remote.approval.command_seconds if remote and self.remote else self.scale.seconds
        result = self.runtime.call("create", *args, IMAGE, "-B", "/drill/drill_guest.py",
                                   role, "remote" if remote else "loopback" if loopback or role == "service"
                                   else "disk", task,
                                   json.dumps({k: v[1] for k, v in mounts.items()}), str(self.scale.mib),
                                   *((str(seconds),) if remote else ()), lock_fd=self.workspace.fd)
        if result.returncode:
            raise RuntimeFault(Fault.CREATE)
        container = self.runtime.owned_container(name, self.run_id)
        self.check_client(role)
        if not container:
            raise RuntimeFault(Fault.CREATE)
        client = subprocess.Popen(
            (*self.runtime.argv, "start", "--attach", "--interactive", "--sig-proxy=false", container),
            env=self.runtime.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True,
        )
        self.clients[role] = client
        return Role(self, role, client, timeout=timeout, command_seconds=seconds if remote else None)

    def check_client(self, role: str) -> None:
        if self.remote is not None:
            self.remote.budget.check_work()
        if role == "store" and self.store and self.state in {"paused", "fenced"}:
            if self.interrupted and self.state == "paused":
                raise RuntimeFault(Fault.INTERRUPTED)
        else:
            self.check_active()

    def prepare(self, stub: Path | None = None) -> None:
        self.directory("hooks")
        inputs = self.directory("inputs")
        for name in GUEST_SCRIPTS:
            shutil.copyfile(SCRIPTS / name, inputs / name)
        if stub is not None:
            shutil.copyfile(stub, inputs / "stub.py")

    def detach(self, role: str) -> None:
        client = self.clients.get(role)
        if client is not None:
            if client.poll() is None:
                client.kill()
            client.wait(timeout=3)
            for stream in (client.stdin, client.stdout):
                if stream is not None:
                    stream.close()
            del self.clients[role]

    def stop(self, role: str) -> None:
        name = self.roles[role]
        attach_failed = False
        # The attach client could still be inside `start`. Fence it first,
        # but do not let an unresponsive client skip the forced removal.
        try:
            self.detach(role)
        except (OSError, subprocess.SubprocessError):
            attach_failed = True
        container = self.runtime.owned_container(name, self.run_id)
        if role == "service" and self.paused_service is not None and container not in (None, self.paused_service):
            raise RuntimeFault(Fault.STOP)
        if container is not None:
            result = self.runtime.call("rm", "--force", "--time=1", container, lock_fd=self.workspace.fd)
            if result.returncode or self.runtime.owned_container(name, self.run_id) is not None:
                raise RuntimeFault(Fault.STOP)
        if attach_failed:
            raise RuntimeFault(Fault.ATTACH)
        del self.roles[role]
        if role == "service":
            self.paused_service = None
        self.journal()

    def pause(self, reason: str | None = None) -> None:
        """A planned pause preserves owned state; it is not a cleanup receipt."""
        if reason is None:
            self.check_active()
        try:
            for role in tuple(self.roles.keys() - {"service"}):
                self.stop(role)
        finally:
            if self.remote is not None:
                self.remote.close()
        if "service" in self.roles:
            self.detach("service")
            if self.store is None or reason is None:
                self.paused_service = self.check_service()
            else:
                self.paused_service = self.store["id"]
        self.state = "paused"
        try:
            self.journal(errors=(reason,) if reason else ())
        except (OSError, OwnershipError):
            self.state = "fenced"
            raise

    def check_service(self) -> str | None:
        if "service" in self.roles:
            service = self.runtime.owned_container(self.roles["service"], self.run_id)
            if (service is None or self.paused_service not in (None, service)
                    or not self.runtime.running(service)):
                raise RuntimeFault(Fault.STOP)
            return service
        return None

    def remove_mapped(self, *selected: str) -> None:
        assert self.workspace.record is not None
        # The helper and engine share one process group. Kill the group and
        # reap its leader before changing the ownership record on a timeout.
        argv = (*self.runtime.argv, "unshare", sys.executable, "-IB",
                str(SCRIPTS / "drill_workspace.py"), str(self.path),
                "-", str(os.getuid()), "175", *selected)
        with subprocess.Popen(argv, env=self.runtime.env, stdin=subprocess.PIPE,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              pass_fds=(self.workspace.fd,), start_new_session=True) as child:
            try:
                child.communicate(input=self.workspace.record, timeout=180)
                status = child.returncode
                if status == REMOVE_DEADLINE_EXIT:
                    raise RuntimeFault(Fault.REMOVE_DEADLINE)
                if status:
                    raise OwnershipError
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait()
                raise RuntimeFault(Fault.REMOVE_DEADLINE) from None

    def reset_guest(self, role: str) -> None:
        self.check_active()
        if self.roles.keys() - {"service"} or role not in {"C", "D"}:
            raise RuntimeFault(Fault.FENCED)
        selected = {f"{role.lower()}-{suffix}" for suffix in ("config", "data", "output")} & self.workspace.roots
        if selected:
            self.workspace.revalidate()
            try:
                self.workspace.remove_roots(selected)
            except PermissionError:
                self.remove_mapped(*sorted(selected))
            if selected & set(os.listdir(self.workspace.fd)):
                raise OwnershipError
            self.workspace.roots.difference_update(selected)
            self.journal()

    def finish(self, primary: str | None) -> tuple[str, ...]:
        errors: list[str] = []
        self.state = "fenced"
        if self.remote_record:
            # The interrupt that stopped the work must not stop its cleanup.
            # Only a further one does.
            self.interrupted = 0
        try:
            self.journal()
        except (OSError, OwnershipError):
            if not self.remote_record:
                return (Fault.JOURNAL.value,)
            errors.append(Fault.JOURNAL.value)
        for role in tuple(self.roles.keys() - {"service"}):
            try:
                self.stop(role)
            except RuntimeFault as error:
                errors.append(error.fault.value)
            except OwnershipError:
                errors.append(Fault.LOCAL.value)
            except (OSError, subprocess.SubprocessError):
                errors.append(Fault.STOP.value)
        try:
            self.workspace.revalidate()
        except (OSError, OwnershipError):
            errors.append(Fault.LOCAL.value)
        try:
            if not errors:
                if self.remote_record:
                    listed = self.runtime.call("ps", "--all", "--quiet", "--filter",
                                               f"label={OWNER}={self.run_id}")
                    if listed.returncode or listed.stdout.strip():
                        raise RuntimeFault(Fault.STOP)
                    if self.store.get("claimed") is not False:
                        if self.remote is None:
                            from drill_remote import Remote
                            if self.remote_keys is None:
                                raise RuntimeFault(Fault.STORE)
                            self.remote = Remote(self, self.remote_keys())
                        try:
                            self.remote.cleanup()
                            self.check_interrupted()
                        finally:
                            self.remote.close()
                    elif self.remote is not None:
                        self.remote.close()
                elif self.store is not None:
                    from drill_s3 import S3
                    S3(self).cleanup()
                if self.store_proof is not None and not self.store_proof():
                    errors.append(Fault.STORE.value)
        except DrillFailure as error:
            if self.remote_record:
                errors.append(str(error))
            errors.append(Fault.STORE.value)
        except Exception:  # noqa: BROAD_EXCEPT_OK — a failed proof can never certify cleanup
            errors.append(Fault.STORE.value)
        if not errors and "service" in self.roles:
            try:
                self.stop("service")
            except RuntimeFault as error:
                errors.append(error.fault.value)
            except OwnershipError:
                errors.append(Fault.LOCAL.value)
            except (OSError, subprocess.SubprocessError):
                errors.append(Fault.STOP.value)
        if not errors:
            try:
                self.workspace.remove(self.remove_mapped)
            except ForeignEntries:
                errors.append(Fault.FOREIGN.value)
            except RuntimeFault as error:
                errors.append(error.fault.value)
            except (OSError, OwnershipError, subprocess.SubprocessError):
                errors.append(Fault.LOCAL.value)
        if errors:
            if "service" in self.clients:
                try:
                    self.detach("service")
                except (OSError, subprocess.SubprocessError):
                    errors.append(Fault.STOP.value)
            self.state = "pending-cleanup"
            try:
                self.journal(errors=tuple(([primary] if primary else []) + errors))
            except (OSError, OwnershipError):
                errors.append(Fault.JOURNAL.value)
        return tuple(errors)


class Role:
    def __init__(self, run: Run, role: str, client: subprocess.Popen[bytes], *, timeout: float,
                 command_seconds: int | None = None) -> None:
        self.run, self.role, self.client = run, role, client
        self.pending = b""
        self.end = time.monotonic() + timeout
        self.command_seconds = command_seconds if command_seconds is not None else run.scale.seconds
        self.remote = command_seconds is not None
        self.events: set[Event] = set()

    def send(self, data: bytes = b"") -> None:
        if len(data) > 1024:
            raise RuntimeFault(Fault.EVENTS)
        assert self.client.stdin is not None
        self.client.stdin.write(data)
        self.client.stdin.close()

    def receive(self) -> Event | None:
        assert self.client.stdout is not None
        fd = self.client.stdout.fileno()
        while b"\n" not in self.pending:
            self.run.check_client(self.role)
            if time.monotonic() >= self.end:
                raise RuntimeFault(Fault.DEADLINE)
            if not select.select([fd], [], [], 0.1)[0]:
                continue
            block = os.read(fd, 64)
            if not block and not self.pending:
                return None
            if not block or len(self.pending) + len(block) > 128:
                raise RuntimeFault(Fault.EVENTS)
            self.pending += block
        line, self.pending = self.pending.split(b"\n", 1)
        for event in (Event.PREFLIGHT, Event.TERMINAL, Event.READY):
            if line == event.value.encode("ascii") and event not in self.events:
                if event is not Event.PREFLIGHT and Event.PREFLIGHT not in self.events:
                    break
                self.events.add(event)
                if event is Event.PREFLIGHT and self.remote and self.run.remote is not None:
                    self.run.remote.forget_hosts()
                self.run.event(self.role, event)
                return event
        raise RuntimeFault(Fault.EVENTS)

    def wait(self) -> int:
        while self.receive() is not None:
            continue
        while (status := self.client.poll()) is None:
            self.run.check_client(self.role)
            if time.monotonic() >= self.end:
                raise RuntimeFault(Fault.DEADLINE)
            try:
                self.client.wait(timeout=0.1)
            except subprocess.TimeoutExpired:
                continue
        if status == 0 and Event.PREFLIGHT not in self.events:
            raise RuntimeFault(Fault.EVENTS)
        self.run.event(self.role, Event.EXIT if status == 0 else Event.FAILED)
        return status


def execute(work: Callable[[Run], int], *, run_id: str | None = None, teardown: bool = False,
            resume_check: Callable[[Run], None] | None = None,
            resume_ready: Callable[[Run], bool] | None = None,
            remote_keys: Callable[[], bytes] | None = None) -> int:
    os.umask(0o077)
    interrupted = 0
    run = None

    def fence(signum: int, _frame: object) -> None:
        nonlocal interrupted
        interrupted = signum
        if run is not None:
            run.interrupted = signum

    previous = {sig: signal.signal(sig, fence) for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    primary = None
    result = 1
    armed = False
    disk_resume = False
    try:
        try:
            run = Run(None if resume_ready is not None else Runtime(), run_id)
            run.remote_keys = remote_keys
            if run_id is not None:
                if teardown:
                    if Fault.STORE.value in run.previous_errors and run.store is None:
                        raise RuntimeFault(Fault.STORE)
                    if resume_check is not None:
                        resume_check(run)
                    run.state = "fenced"
                else:
                    if run.resume_writing:
                        raise RuntimeFault(Fault.RESUME_WRITE)
                    resumable = {"paused", "active"} if resume_ready is not None else {"paused"}
                    if run.state not in resumable or (resume_ready is None and
                            ("disk" in run.workspace.roots or run.store is not None or
                             run.roles.keys() - {"service"})):
                        raise RuntimeFault(Fault.FENCED)
                    if resume_check is not None:
                        resume_check(run)
                    disk_resume = resume_ready is not None
                    if disk_resume:
                        # Names are recorded before creation. Check that no
                        # labelled container has escaped those name bindings.
                        listed = run.runtime.call("ps", "--all", "--format", "{{.Names}}",
                                                  "--filter", f"label={OWNER}={run.run_id}")
                        if listed.returncode or set(listed.stdout.decode("ascii").split()) - set(run.roles.values()):
                            raise RuntimeFault(Fault.STOP)
                        for role in sorted(run.roles.keys() - {"service"}):
                            run.stop(role)
                    if not disk_resume:
                        run.check_service()
                    run.state = "active"
                    run.interrupted = interrupted
                    if disk_resume:
                        run.journal()
                        run.check_active()
                    if resume_ready is not None and not resume_ready(run):
                        diagnostic(f"drill: still paused: {run.run_id}")
                        primary = "catalog sweep witnesses are not yet older than 24 hours"
                        return 1
            armed = True
            if not disk_resume:
                run.journal()
            run.interrupted = interrupted
            if not teardown:
                run.check_active()
            result = work(run)
            if not teardown and run.remote is not None:
                run.remote.budget.check_work()
            if result:
                primary = f"role exit {result}"
        except RuntimeFault as error:
            primary = error.fault.value
        except DrillFailure as error:
            primary = str(error)
        except WorkspaceBusy:
            primary = Fault.BUSY.value
        except subprocess.TimeoutExpired:
            primary = Fault.STOP.value
        except (OwnershipError, OSError):
            primary = Fault.LOCAL.value
        except Exception:  # noqa: BROAD_EXCEPT_OK — never print command or guest data
            primary = Fault.PRIMARY.value
        except BaseException:  # noqa: BROAD_EXCEPT_OK — re-raise only after teardown
            primary = Fault.PRIMARY.value
            raise
        finally:
            if interrupted:
                primary = Fault.INTERRUPTED.value
                result = 128 + interrupted
            if primary:
                diagnostic(f"drill: {primary}", error=True)
            errors: tuple[str, ...] | None = None  # None until finish() runs
            remote_cleanup = (run is not None and run.remote_record and
                              (run.resume_writing or (run.remote is not None and run.remote.budget.hit)))
            if run is not None and (disk_resume or run.keep_pause) and primary and not remote_cleanup:
                try:
                    if run.resume_writing:
                        for role in tuple(run.roles.keys() - {"service"}):
                            run.stop(role)
                        run.detach("service")
                        run.state = "fenced"
                        run.journal(errors=(primary, Fault.RESUME_WRITE.value))
                        diagnostic(f"drill: {Fault.RESUME_WRITE.value}: {run.run_id}", error=True)
                    else:
                        run.pause(primary)
                        diagnostic(f"drill: paused: {run.run_id}")
                except (RuntimeFault, OwnershipError, OSError, subprocess.SubprocessError):
                    # Leave every unconfirmed guest recorded for the next
                    # resume to stop. An unproven store write still fences.
                    run.state = "fenced" if run.resume_writing else "paused"
                    if run.store:
                        run.paused_service = run.store["id"] if "service" in run.roles else None
                    try:
                        run.journal(errors=(primary, Fault.STOP.value))
                    except (OwnershipError, OSError):
                        diagnostic(f"drill: {Fault.JOURNAL.value}", error=True)
                    diagnostic(f"drill: {Fault.STOP.value}: {run.run_id}", error=True)
                    if not run.resume_writing:
                        diagnostic(f"drill: paused: {run.run_id}")
                result = result or 1
            elif run is not None and (armed or (disk_resume and remote_cleanup)):
                if run.state == "paused" and not teardown and not remote_cleanup:
                    diagnostic(f"drill: paused: {run.run_id}")
                else:
                    errors = run.finish(primary)
                    if errors:
                        for error in errors:
                            diagnostic(f"drill cleanup: {error}", error=True)
                        diagnostic(f"drill: pending cleanup: {run.run_id}", error=True)
                        result = 1
                    else:
                        if interrupted and result != 128 + interrupted:
                            diagnostic(f"drill: {Fault.INTERRUPTED.value}", error=True)
                            result = 128 + interrupted
                        diagnostic("drill: cleanup verified")
            if run is not None and run.remote_record:
                refused = (primary and not armed and errors is None and
                           (run.resume_writing or run.state in {"fenced", "pending-cleanup"}))
                if errors or refused:
                    if run.store.get("claimed") is True:
                        diagnostic(f"remote objects may remain and cost storage; retry with --teardown {run.run_id}, "
                                   "adding --remote-profile FILE only if the cleanup allowance is exhausted",
                                   error=True)
                elif run.state == "active" and run.store.get("claimed") is True:
                    # A lost launcher leaves the record active, with or
                    # without a pause that a corrected resume can use.
                    diagnostic(f"remote objects may still cost storage; to clean up, use --teardown {run.run_id}",
                               error=True)
                elif run.state == "paused":
                    diagnostic(f"remote objects stay and cost storage until resume or --teardown {run.run_id}")
        return result
    finally:
        try:
            if run is not None:
                try:
                    if run.remote is not None:
                        run.remote.close()
                except OSError:
                    diagnostic(f"drill: {Fault.LOCAL.value}", error=True)
                finally:
                    if run.remote is not None:
                        run.remote.keys = b""
                    os.close(run.workspace.fd)
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)


def smoke(run: Run) -> int:
    if "inputs" not in run.workspace.roots:
        run.prepare()
    for role in ("creator", "recipient", "A", "B", "C", "D", "checker"):
        guest = run.start(role)
        guest.send()
        status = guest.wait()
        run.stop(role)
        if status:
            return status
    return 0


if __name__ == "__main__":
    match sys.argv[1:]:
        case []:
            sys.exit(execute(smoke))
        case ["--resume", run_id]:
            sys.exit(execute(smoke, run_id=run_id))
        case ["--teardown", run_id]:
            sys.exit(execute(lambda _: 0, run_id=run_id, teardown=True))
        case _:
            sys.exit(2)
