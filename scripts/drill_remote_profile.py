"""Offline admission and durable accounting for an approved remote drill."""

from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import json
import os
import pwd
import re
import secrets
import stat
import threading
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Literal

from drill_disk_session import DrillFailure, require

Kind = Literal["aws", "r2"]
MIB = 1 << 20
MAX_REMOTE_MIB = 16
ROOT_PART = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}", re.ASCII)
KEYS = re.compile(rb"[A-Za-z0-9]{16,128}\n[A-Za-z0-9+/=_-]{32,128}\n")
COUNTERS = ("own_requests", "guest_and_own_connections", "upload_bytes", "download_bytes")
CEILINGS = tuple("max_" + field for field in (*COUNTERS, "stored_bytes"))


def unique(pairs: list[tuple[str, str | int]]) -> dict[str, str | int]:
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate remote profile key")
        result[key] = value
    return result


@dataclass(frozen=True, slots=True, repr=False)
class Profile:
    kind: Kind
    endpoint: str
    region: str
    bucket: str
    prefix_base: str
    payload_mib: int
    attempts: int
    retention: str
    current_object_expiry_days: int | Literal["none"]
    max_own_requests: int
    max_guest_and_own_connections: int
    max_upload_bytes: int
    max_download_bytes: int
    max_stored_bytes: int
    expires_at: str

    @classmethod
    def parse(cls, raw: bytes) -> Profile:
        try:
            data = json.loads(raw, object_pairs_hook=unique)
            require(type(data) is dict and set(data) == {f.name for f in fields(cls)},
                    "remote profile fields do not match the approval schema")
            for name, value in data.items():
                if name == "current_object_expiry_days":
                    continue
                integer = name.startswith("max_") or name in {"payload_mib", "attempts"}
                require(type(value) is (int if integer else str), "invalid remote profile field type")
            profile = cls(**data)
        except (ValueError, UnicodeError, RecursionError):
            raise DrillFailure("invalid remote profile") from None
        profile.validate()
        return profile

    def validate(self) -> None:
        require(self.kind in {"aws", "r2"}, "invalid remote provider")
        if self.kind == "aws":
            require(re.fullmatch(r"(?:af|ap|ca|eu|il|me|mx|sa|us)-[a-z]+-[1-9][0-9]?", self.region)
                    is not None and self.endpoint == f"https://s3.{self.region}.amazonaws.com",
                    "AWS approval needs its exact HTTPS regional endpoint")
        else:
            require(self.region == "auto" and re.fullmatch(
                r"https://[a-f0-9]{32}\.r2\.cloudflarestorage\.com", self.endpoint) is not None,
                "R2 approval needs a direct HTTPS account endpoint and region auto")
        require(re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", self.bucket) is not None,
                "invalid approved bucket spelling")
        require(len(self.prefix_base) <= 192 and (not self.prefix_base or all(
            ROOT_PART.fullmatch(part) for part in self.prefix_base.split("/"))),
            "invalid approved prefix base")
        require(self.retention == "none", "remote approval must specify retention none")
        days = self.current_object_expiry_days
        require(days == "none" or type(days) is int and 3 <= days <= 36500,
                "current-object lifecycle expiry must be at least 3 whole days or none")
        require(1 <= self.payload_mib <= MAX_REMOTE_MIB and 1 <= self.attempts <= 10,
                "remote payload or attempt count outside the drill limit")
        require(all(0 < getattr(self, field) < 1 << 50 for field in CEILINGS),
                "invalid remote approval ceiling")
        require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",
                             self.expires_at) is not None, "invalid remote approval expiry")
        try:
            dt.datetime.fromisoformat(self.expires_at)
        except ValueError:
            raise DrillFailure("invalid remote approval expiry") from None

    @property
    def host(self) -> str:
        return self.endpoint.removeprefix("https://")

    @property
    def digest(self) -> str:
        return hashlib.sha256(json.dumps(asdict(self), sort_keys=True).encode()).hexdigest()

    def admit(self, destination: str, mib: int) -> None:
        require(destination == self.kind and mib == self.payload_mib,
                "provider or payload differs from the remote approval")
        require(self.current(), "remote approval expired")
        Budget.plan(self)

    def current(self) -> bool:
        return dt.datetime.now(dt.timezone.utc) < dt.datetime.fromisoformat(self.expires_at)

    def admit_resume(self, recorded: Profile, destination: str, mib: int) -> None:
        require(self.digest == recorded.digest, "remote approval differs from the pause")
        require(destination == self.kind and mib == self.payload_mib,
                "provider or payload differs from the remote approval")
        require(self.current(), "remote approval expired; the pause is kept and --teardown still works")

    def admit_teardown(self, recorded: Profile) -> None:
        require(all(getattr(self, field.name) == getattr(recorded, field.name)
                    for field in fields(self) if field.name not in (*CEILINGS, "expires_at")),
                "teardown approval may change only ceilings and expiry")
        require(self.current(), "replacement teardown approval expired")

    def safe_resume_until(self, started_at_ns: int) -> int | None:
        days = self.current_object_expiry_days
        # Use the rehearsal start (before any writes), without assuming
        # the provider rounds expiration up to the next UTC midnight.
        return None if days == "none" else started_at_ns + days * 86400 * 10**9

    @property
    def total_request_estimate(self) -> int:
        return (2500 if self.kind == "aws" else 1300) + 100 * (self.payload_mib - 1)

    @property
    def command_seconds(self) -> int:
        # Allow a quarter second per estimated request in one slow command,
        # without letting a larger approval create an unbounded wait.
        return min(600, (self.total_request_estimate + 3) // 4)

    def new_roots(self) -> tuple[str, ...]:
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        base = self.prefix_base + "/" if self.prefix_base else ""
        root = f"{base}ci/{stamp}-drill-{self.kind}-{secrets.token_hex(16)}"
        return (root + "/", root + ".tmp/") if self.kind == "r2" else (root + "/",)


def open_private(path: Path, flags: int) -> int:
    fd = os.open(path, (flags & ~os.O_TRUNC) | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    info = os.fstat(fd)
    if not (stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_uid == os.getuid() and info.st_nlink == 1):
        os.close(fd)
        raise DrillFailure("remote approval or ledger is not a private owned file")
    if flags & os.O_TRUNC:
        try:
            os.ftruncate(fd, 0)
        except OSError:
            os.close(fd)
            raise
    return fd


def load_profile(path: Path, checkout: Path) -> Profile:
    try:
        parent = path.absolute().parent.resolve(strict=True)
        path = parent / path.name
        require(not path.is_relative_to(checkout), "remote approval must be outside the checkout")
        for directory in (parent, *parent.parents):
            info = directory.stat()
            require(info.st_uid in {0, os.getuid()} and not info.st_mode & 0o022,
                    "remote approval needs a trusted directory")
        with os.fdopen(open_private(path, os.O_RDONLY), "rb") as stream:
            raw = stream.read(8193)
        require(len(raw) <= 8192, "remote approval is too large")
    except (OSError, RuntimeError, ValueError):
        raise DrillFailure("cannot open private remote approval") from None
    return Profile.parse(raw)


def claim_attempt(profile: Profile) -> None:
    # Key by approval contents, not the profile's filename or the disposable
    # run base. Sync the append before a request or container start.
    try:
        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        for directory in (home, *home.parents):
            info = directory.stat()
            require(info.st_uid in {0, os.getuid()} and not info.st_mode & 0o022,
                    "remote attempt ledger needs a trusted home")
        directory = home / ".backup-drill-approvals"
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
                and info.st_uid == os.getuid(), "remote attempt ledger needs a private directory")
        ledger = directory / profile.digest
        with os.fdopen(open_private(ledger, os.O_RDWR | os.O_CREAT), "r+b") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX)
            used = stream.read(profile.attempts + 1)
            require(used == b"+" * len(used) and len(used) < profile.attempts,
                    "remote approval attempt limit reached or ledger invalid")
            stream.write(b"+")
            stream.flush()
            os.fsync(stream.fileno())
        for parent in (directory, home):
            fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    except OSError:
        raise DrillFailure("cannot sync remote approval attempt") from None


class BudgetHit(DrillFailure):
    """An approved traffic limit was reached."""


class AccountingFailed(DrillFailure):
    """The current launcher can no longer durably count traffic."""


class Budget:
    # Allow a second fresh inventory and bounded per-entry cleanup; a
    # provider refusal or a larger inventory leaves explicit pending work.
    reserve = dict(own_requests=384, guest_and_own_connections=384,
                   upload_bytes=4 * MIB, download_bytes=16 * MIB)

    @staticmethod
    def plan(p: Profile) -> None:
        estimated = {
            "own_requests": 200 + 10 * (p.payload_mib - 1),
            "guest_and_own_connections": 400 + 20 * (p.payload_mib - 1),
            "upload_bytes": (3 * p.payload_mib + 8) * MIB,
            "download_bytes": (16 * p.payload_mib + 24) * MIB,
            "stored_bytes": (2 * p.payload_mib + 4) * MIB,
        }
        for field, amount in estimated.items():
            ceiling = getattr(p, "max_" + field)
            require(amount + Budget.reserve.get(field, 0) <= ceiling,
                    "remote estimate plus cleanup reserve exceeds approval")
        # Upload wire bytes are an upper bound on newly stored payload,
        # including versions and incomplete multipart. Count cumulatively.
        require(estimated["upload_bytes"] <= p.max_stored_bytes,
                "remote upload bound exceeds stored-byte approval")
        for field, amount in estimated.items():
            print(f"remote plan {field} estimate={amount} ceiling={getattr(p, 'max_' + field)} "
                  f"cleanup_reserve={Budget.reserve.get(field, 0)}", flush=True)
        print(f"remote plan payload_mib={p.payload_mib} storage_hours_estimate=25 "
              f"current_object_expiry_days={p.current_object_expiry_days}", flush=True)
        print(f"remote plan guest_requests estimate={p.total_request_estimate - estimated['own_requests']} "
              f"total_requests estimate={p.total_request_estimate}; guest requests are not enforced; "
              "wire bytes are enforced", flush=True)

    def __init__(self, profile: Profile, counters: dict[str, int], sync) -> None:
        require(set(counters) == set(COUNTERS)
                and all(type(n) is int and n >= 0 for n in counters.values()), "invalid remote budget record")
        self.profile, self.counters, self.sync = profile, counters, sync
        self.lock = threading.Lock()
        self.hit = False
        self.cleanup_hit = False
        self.accounting_failed = False

    def charge(self, field: str, amount: int, *, cleanup: bool = False) -> None:
        with self.lock:
            self.check_traffic(cleanup=cleanup)
            limit = getattr(self.profile, "max_" + field)
            if not cleanup:
                limit -= self.reserve[field]
                if field == "upload_bytes":
                    limit = min(limit, self.profile.max_stored_bytes)
            if self.counters[field] + amount > limit:
                if cleanup:
                    self.cleanup_hit = True
                else:
                    self.hit = True
                self.check_traffic(cleanup=cleanup)
            self.counters[field] += amount
            try:
                self.sync()
            except (OSError, DrillFailure):
                self.accounting_failed = True
                raise AccountingFailed("remote accounting could not be synced") from None

    def check_traffic(self, *, cleanup: bool) -> None:
        if self.accounting_failed:
            raise AccountingFailed("remote accounting could not be synced")
        if cleanup:
            if self.cleanup_hit:
                raise BudgetHit("remote cleanup budget exhausted; use --teardown RUN_ID --remote-profile FILE")
        elif self.hit:
            raise BudgetHit("remote work budget reached")
        else:
            require(self.profile.current(), "remote approval expired; --teardown still works")

    def check_work(self) -> None:
        self.check_traffic(cleanup=False)
