"""One remote ownership record, its scoped inventory, and cleanup proof."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import TYPE_CHECKING

from drill_disk_session import DrillFailure, diagnostic, require
from drill_remote_profile import Budget, COUNTERS, KEYS, Profile, claim_attempt, open_private
from drill_remote_relay import Relay
from drill_remote_wire import RemoteClient, pinned_history, verified_context

if TYPE_CHECKING:
    from drill_runtime import Run


class Remote:
    def __init__(self, run: Run, supplied: bytes) -> None:
        self.run = run
        record = run.store
        require(isinstance(record, dict) and set(record) == {
            "remote", "roots", "key_digest", "claimed",
        } and type(record["claimed"]) is bool, "invalid remote ownership record")
        self.record = record
        self.approval = Profile.parse(json.dumps(record["remote"]).encode())
        self.kind = self.approval.kind
        self.roots = tuple(record["roots"])
        self.prefix = self.roots[0]
        base = self.approval.prefix_base + "/" if self.approval.prefix_base else ""
        require(re.fullmatch(re.escape(base) + rf"ci/[0-9]{{8}}T[0-9]{{6}}Z-drill-{self.kind}-[a-f0-9]{{32}}/",
                             self.prefix) is not None
                and self.roots == ((self.prefix, self.prefix[:-1] + ".tmp/") if self.kind == "r2"
                                   else (self.prefix,)), "invalid recorded remote ownership roots")
        self.address = f"s3://drill/{self.approval.bucket}/{self.prefix[:-1]}"
        require(KEYS.fullmatch(supplied) is not None and secrets.compare_digest(
            hashlib.sha256(supplied).hexdigest(), record["key_digest"]), "private remote keys do not match")
        self.keys = supplied
        self.budget_path = run.path / "manifests" / "remote-budget.json"
        with os.fdopen(open_private(self.budget_path, os.O_RDONLY), "rb") as stream:
            counters = json.loads(stream.read(4096))
        self.budget = Budget(run.teardown_approval or self.approval, counters, self.sync)
        self.tls = verified_context()
        self.relay = None
        self.hosts_path: Path | None = None
        self.pins: dict[str, list[str]] = {}
        self.remaining_probes: dict[str, list[str]] = {}

    @classmethod
    def start(cls, run: Run, approval: Profile, supplied: bytes) -> Remote:
        require(KEYS.fullmatch(supplied) is not None, "invalid private remote credentials")
        run.directory("relay")
        path = run.path / "manifests" / "remote-budget.json"
        with path.open("x") as stream:
            json.dump(dict.fromkeys(COUNTERS, 0), stream)
            stream.flush()
            os.fsync(stream.fileno())
        sync_directory(path.parent)
        run.store = dict(remote=asdict(approval), roots=approval.new_roots(),
                         key_digest=hashlib.sha256(supplied).hexdigest(), claimed=False)
        run.journal()
        store = cls(run, supplied)
        run.remote = store
        store.activate()
        store.guest_hosts()
        store.forget_hosts()
        run.check_active()
        store.budget.check_work()
        claim_attempt(approval)
        with store.client() as client:
            client.profile()
        require(not store.contents(), "approved remote roots were not empty")
        store.record["claimed"] = True
        run.journal()
        if store.kind == "r2":
            print("r2 bucket lock rules cannot be read; unlocked scope is the owner's approval", flush=True)
            for root in store.roots:
                with store.client(root) as client:
                    probe = root + "drill-probe-" + secrets.token_hex(16)
                    require(client.request("PUT", key=probe, headers={"if-none-match": "*"}, body=b"drill")[0] == 200,
                            "R2 scope probe was not created")
                    require(client.request("DELETE", key=probe)[0] == 204, "R2 scope probe was not deleted")
            require(not store.contents(), "R2 scope probe absence not verified")
        return store

    def activate(self) -> None:
        self.run.workspace.revalidate()
        socket_path = self.run.path / "relay" / "link"
        try:
            info = socket_path.lstat()
        except FileNotFoundError:
            pass
        else:
            require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid(), "invalid private relay entry")
            socket_path.unlink()
        self.relay = Relay(socket_path, self.budget)

    def guest_hosts(self) -> str:
        if self.hosts_path is None:
            path = self.run.path / "relay" / "hosts"
            with os.fdopen(open_private(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC), "w") as output:
                print(f"127.0.0.1 {self.approval.host}", file=output)
            self.hosts_path = path
        return str(self.hosts_path)

    def forget_hosts(self) -> None:
        if self.hosts_path is not None:
            self.hosts_path.unlink(missing_ok=True)
            self.hosts_path = None

    def sync(self) -> None:
        path = self.budget_path.with_suffix(".next")
        with os.fdopen(open_private(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC), "w") as stream:
            json.dump(self.budget.counters, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(path, self.budget_path)
        sync_directory(path.parent)

    def credentials(self) -> bytes:
        return self.keys

    @contextmanager
    def client(self, root: str | None = None, *, cleanup: bool = False):
        require(self.relay is not None and (root is None or root in self.roots), "unowned remote client scope")
        yield RemoteClient(self.relay, self.approval, self.keys, root or self.prefix,
                           tls=self.tls, cleanup=cleanup, check_interrupted=self.run.check_interrupted)

    def contents(self, *, cleanup: bool = False):
        all_roots = []
        for root in self.roots:
            with self.client(root, cleanup=cleanup) as client:
                objects, uploads = client.objects(), client.uploads()
                versions = client.history() if self.kind == "aws" else []
            if objects or uploads or versions:
                all_roots.append((root, objects, uploads, versions))
        return all_roots

    def inventory(self, *, expected: dict | None = None) -> dict:
        if expected is not None:
            self.pins = {name.removeprefix("history/"): row[2] for name, row in expected.items()
                         if name.startswith("history/")}
            self.remaining_probes = self.pins
        rows = {}
        observed = {}
        for root, objects, uploads, versions in self.contents():
            require(not uploads and root == self.prefix, "unexpected remote temporary work")
            relative = {name.removeprefix(root): row for name, row in objects.items()}
            require(not any(name.startswith("history/") for name in relative),
                    "unexpected remote object at a history evidence name")
            proofs, observed = (pinned_history([
                type(row)(row.name.removeprefix(root), row.version_id, row.marker, row.latest)
                for row in versions
            ], relative, self.remaining_probes) if self.kind == "aws" else ({}, {}))
            for key, row in relative.items():
                if key not in self.pins:
                    rows[key] = [row[0], row[1], digest((row[2], proofs.get(key)))]
        # Keep the original evidence for workflow comparisons; probe loss
        # is not a catalog sweep or a change to backup data.
        lost = sum(len(members) - len(observed.get(name, ()))
                   for name, members in self.remaining_probes.items())
        self.remaining_probes = {name: observed.get(name, []) for name in self.pins}
        for name, members in (observed | self.pins).items():
            rows["history/" + name] = [0, 0, members]
        if lost:
            diagnostic(f"remote AWS probe history entries lost: {lost}")
        return rows

    def object_name(self, name: str) -> str:
        return self.prefix + name

    def binding(self) -> str:
        return digest((self.approval.digest, self.roots))

    def cleanup(self) -> None:
        require(self.run.state == "fenced" and not self.run.roles, "remote cleanup attempted with writers present")
        if not self.record["claimed"]:
            return
        if self.budget.accounting_failed:
            # Retire the failed work relay. Cleanup may retry accounting
            # after fencing, but must sync again before its first request.
            self.close()
            self.budget = Budget(self.budget.profile, self.budget.counters, self.sync)
        if self.relay is None:
            self.activate()
        assert self.relay is not None
        self.relay.stop_guests()
        # This first snapshot closes and all deletion clients are thrown
        # away before the independent proof opens fresh clients.
        refused = 0
        for root, objects, uploads, versions in self.contents(cleanup=True):
            with self.client(root, cleanup=True) as client:
                if self.kind == "aws":
                    require({row.name for row in versions if row.latest and not row.marker} == set(objects),
                            "remote version history disagrees with current objects")
                entries = [(name, {"uploadId": identity}) for name, identity in sorted(uploads)]
                if self.kind == "aws":
                    entries.extend((row.name, {"versionId": row.version_id}) for row in versions)
                else:
                    entries.extend((name, {}) for name in sorted(objects))
                for name, query in entries:
                    if client.request("DELETE", key=name, query=query)[0] != 204:
                        refused += 1
        require(not refused, f"remote teardown could not confirm {refused} owned deletions or aborts")
        require(not self.contents(cleanup=True), "fresh remote listing still sees owned entries")
        diagnostic(f"remote teardown counters {json.dumps(self.budget.counters, sort_keys=True)}")

    def close(self) -> None:
        try:
            if self.relay is not None:
                self.relay.close()
        finally:
            self.relay = None
            self.forget_hosts()


def sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def digest(value: tuple) -> str:
    return hashlib.sha256(repr(value).encode()).hexdigest()
