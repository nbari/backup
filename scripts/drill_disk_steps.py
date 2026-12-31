# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Operations shared by disk and S3 handoffs."""

import json
import re
from collections.abc import Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING

from drill_disk_proof import (
    Tip, inventory, manifest_from_head, manifest_named_by, recovery_refusal, scan_report, verify_report,
)
from drill_disk_session import (
    BACKUP, CHECKER, CONFIG, DISK, NAME, OUT, PYTHON, QUESTION, SOURCE, SOURCE_MOUNT,
    Answer, Procedure, Result, Session, require,
)
from drill_runtime import Run

if TYPE_CHECKING:
    from drill_remote import Remote
    from drill_s3 import S3


KEEP = b"Keep this recipient? Type yes or no: "
PERSON = rb"CoOwner \(unnamed\), added [0-9]+, fingerprint [0-9a-f]{4}(?:-[0-9a-f]{4}){7}"


def recovery_turns(phrase: bytes, reference: str, *, member: bool) -> tuple[Answer, ...]:
    prompt = (f'Enter the 24 recovery words of a recipient of "{NAME}": ' if reference
              else f'Enter the 24 founding recovery words for "{NAME}": ')
    turns = (Answer(prompt.encode(), phrase),)
    if member:
        turns += (Answer(rb"\nRecipient: " + PERSON + rb"\n" + re.escape(KEEP), b"yes", KEEP),)
    return turns


def install_question(tip: Tip, address: str) -> bytes:
    question = tip.question(address)
    if tip.version == 1:
        return question
    return rb"Retain recipient: " + PERSON + question


class Disk:
    def __init__(self, run: Run, procedure: Procedure, store: "S3 | Remote | None" = None) -> None:
        self.run = run
        self.procedure = procedure
        self.store = store
        self.address = store.address if store else DISK
        self.kind = run.remote.kind if run.remote else "s3" if store else "disk"
        procedure.address = self.address
        self.path = run.path / "disk"
        self.manifests = run.path / "manifests"
        self.ver = self.gen = 0

    @contextmanager
    def guest(self, role: str, *, key: str | None = None, write: bool = False,
              fresh: bool = True, transient: bool = False) -> Iterator[Session]:
        prefix = key or role.lower()
        mounts = {}
        connected = role != "recipient" or key is not None
        if connected:
            for target, suffix in ((CONFIG, "config"), (SOURCE_MOUNT, "data"), (OUT, "output")):
                if transient:
                    continue
                root = f"{prefix}-{suffix}"
                if root not in self.run.workspace.roots:
                    self.run.directory(root)
                mounts[target] = (root, "rw")
            if not self.store:
                mounts[DISK] = ("disk", "rw" if write else "ro")
        task = "disk-fresh" if fresh else "disk-continue"
        remote = self.run.remote if connected else None
        if remote and write:
            with remote.client() as client:
                client.profile()
        owned = self.run.start(role, task, mounts=mounts, timeout=30,
                               loopback=bool(self.store and connected and not remote), remote=bool(remote))
        try:
            guest = Session(owned)
            self.procedure.install(guest)
            if self.store and connected:
                origin = (remote.approval.endpoint, remote.approval.region) if remote else None
                self.procedure.configure_s3(guest, self.store.credentials(), origin=origin)
            yield guest
        finally:
            self.run.stop(role)

    def inventory(self) -> dict[str, list[int | str]]:
        return self.store.inventory() if self.store else inventory(self.path)

    def named_manifest(self, name: str) -> str:
        if not self.store:
            return manifest_named_by(self.path, name)
        with self.store.client() as client:
            status, head = client.request("GET", key=self.run.remote.object_name(name) if self.run.remote else name)
            require(status == 200, "cannot read S3 head for catalog manifest evidence")
            return manifest_from_head(name, head)

    def marked(self, guest: Session, action: str, **values: str) -> Result:
        return guest.command(self.procedure.args(guest, action, **values))

    def file_totals(self, version: int) -> tuple[int, int]:
        with (self.manifests / f"v{version}").open("rb") as manifest:
            sizes = [entry["size"] for line in manifest if (entry := json.loads(line))["type"] == "file"]
        return len(sizes), sum(sizes)

    def manifest(self, root: str, version: int, *, output: str = "") -> int:
        target = OUT if output else SOURCE_MOUNT
        role = self.run.start("checker", "disk-check", mounts={target: (root, "ro")}, timeout=30)
        try:
            checker = Session(role)
            args = (*CHECKER, "write", SOURCE, *(("--into", f"{OUT}/{output}") if output else ()))
            captured = checker.command(args)
            require(captured.status == 0, "checker could not capture the tree")
            metrics = json.loads(captured.err)
            require(set(metrics) == {"counts", "unique_bytes", "logical_bytes", "allocated_bytes"}
                    and set(metrics["counts"]) <= {"file", "dir", "link", "fifo"}
                    and all(type(n) is int and n >= 0 for n in (
                        metrics["unique_bytes"], metrics["logical_bytes"], metrics["allocated_bytes"],
                        *metrics["counts"].values(),
                    )), "unexpected checker metrics")
            actual = captured.out
            expected = self.manifests / f"v{version}"
            if not expected.exists() and not output:
                with expected.open("xb") as stream:
                    stream.write(actual)
                print(f"manifest v{version} {json.dumps(metrics, sort_keys=True)}", flush=True)
            else:
                # Give the expected reference to this checker alone, by stdin.
                checker.command((PYTHON, "-B", "/drill/drill-manifest.py", "compare",
                                 "/tmp/expected", "/tmp/actual"),
                                data=expected.read_bytes()).ok("checker comparison")
            return metrics["logical_bytes"]
        finally:
            self.run.stop("checker")

    def generate(self, guest: Session, version: int) -> None:
        if version == 1:
            Disk.source_parent(guest)
        guest.command((PYTHON, "-B", "/drill/drill-generate.py", SOURCE, str(version),
                       "--seed", "62", "--mib", str(self.run.scale.mib),
                       "--small", str(self.run.scale.small))).ok("fixture generation")

    @staticmethod
    def source_parent(guest: Session) -> None:
        guest.command((PYTHON, "-Bc", "import os,sys; os.mkdir(os.path.dirname(sys.argv[1]))",
                       SOURCE)).ok("create source parent below the mounted volume")

    def recover(self, guest: Session, tip: Tip, phrase: bytes, reference: str = "", *,
                extra: tuple[str, ...] = (), failure: bytes = b"", floor: bool = False) -> None:
        action = "recover-recipient" if reference else "recover"
        values = {"REFERENCE": reference} if reference else {}
        argv = self.procedure.args(guest, action, extra=extra, **values)
        turns = recovery_turns(phrase, reference, member=not failure and tip.version > 1)
        if not failure and not floor:
            turns += (Answer(install_question(tip, self.address), b"yes", QUESTION),)
        if floor:
            question = install_question(tip, self.address)
            marker = re.escape(b"If you noted a generation while the backup was healthy, recover with --at-least GENERATION.\n"
                               + QUESTION)
            promptless = question.removesuffix(marker)
            require(promptless != question, "could not construct reached floor report")
            tail = (promptless
                    + re.escape(b"It reaches the generation given with --at-least: it is installed without asking.\n"
                                + tip.recovered(self.address)))
        else:
            tail = failure or tip.recovered(self.address)
        result = guest.command(argv, turns=turns, tail=b"\n" if failure else tail,
                               regex=floor, split=bool(failure))
        require(result.status == int(bool(failure)), f"{guest.role.role} recovery gate exit {result.status}")
        if failure:
            recovery_refusal(result, failure)
        print(f"{self.kind} {guest.role.role} recover version={tip.version} generation={tip.generation} "
              f"logical_bytes={self.file_totals(tip.version)[1]} seconds={result.seconds:.4f} "
              f"retries=0 result={'refused' if failure else 'installed'}",
              flush=True)

    def wrong_generation(self, guest: Session, tip: Tip, phrase: bytes) -> None:
        wrong = Tip(tip.generation + 1, tip.version, tip.completed)
        argv = self.procedure.args(guest, "recover")
        turns = recovery_turns(phrase, "", member=tip.version > 1)
        outcome = guest.command(argv, turns=(*turns, Answer(install_question(wrong, self.address),
                                                           b"yes", QUESTION)),
                                tail=wrong.recovered(self.address))
        require(outcome.status == 30, "wrong-generation report was not refused by the terminal gate")

    def verify(self, guest: Session, tip: Tip, pack_count: int, *, reason: str = "", deep: bool = False) -> None:
        block = "verify-deep" if deep else ("verify" if reason else "verify-published")
        result = self.marked(guest, block)
        verify_report(result, tip, pack_count, reason=reason, deep=deep, address=self.address)
        print(f"{self.kind} {guest.role.role} verify deep={deep} generation={tip.generation} "
              f"version={tip.version} logical_bytes={self.file_totals(tip.version)[1]} "
              f"packs={pack_count} seconds={result.seconds:.4f} status={result.status}", flush=True)

    def restore(self, guest: Session, tip: Tip, version: int, phrase: bytes, *,
                key: str | None = None, suffix: str = "") -> str:
        folder = f"v{version}{suffix}"
        argv = self.procedure.args(guest, "restore", VERSION=str(version), OUTPUT=f"{OUT}/{folder}")
        result = guest.command(argv, turns=(Answer(
            f'Enter the 24 recovery words for "{NAME}" to restore: '.encode(), phrase),),
            tail=b"\n", split=True)
        result.ok(f"{guest.role.role} restore v{version}")
        logical = self.manifest(f"{key or guest.role.role.lower()}-output", version, output=folder)
        print(f"{self.kind} {guest.role.role} restore version={version} generation={tip.generation} "
              f"phase={'after-prune' if tip.completed < tip.version else 'before-prune'} "
              f"logical_bytes={logical} seconds={result.seconds:.4f} retries=0 result=matched", flush=True)
        return folder

    def pruned(self, guest: Session, key: str, *, recovered: bool = False) -> None:
        for version in (1, 2, 3):
            folder = f"expired-{version}"
            result = self.marked(guest, "restore", VERSION=str(version), OUTPUT=f"{OUT}/{folder}")
            # Only the working catalog which pruned the versions has its local
            # pruning log. A recovered catalog has the kept versions only.
            detail = "" if recovered else f": version {version} was removed by prune"
            expected = f'Error: Backup "{NAME}" has no version {version}{detail}.\n'.encode()
            require(result.status == 1 and not result.out and result.err == expected
                    and not (self.run.path / f"{key}-output" / folder).exists(),
                f"v{version} was not refused as pruned before output or phrase")
        print(f"{self.kind} {guest.role.role} refused pruned versions 1, 2, 3", flush=True)

    def place(self, guest: Session, restored: str, version: int) -> None:
        shown = self.marked(guest, "show").ok("show configured source")
        require("  Directories:\n  └── ".encode() + SOURCE.encode() + b"\n" in shown
                and b"\n  Files:" not in shown, "unexpected configured source")
        require(f"Nearest recorded mount: {SOURCE_MOUNT} (mounted)\n".encode() in shown,
                "source mount is not recorded at the expected path and mounted")
        self.source_parent(guest)
        guest.command((PYTHON, "-Bc", "import os,sys; "
                       "sys.exit(os.path.lexists(sys.argv[1]))", SOURCE)).ok("fresh source placement")
        self.marked(guest, "place", RESTORED_SOURCE=f"{OUT}/{restored}{SOURCE}").ok("place checked source")
        self.manifest(f"{guest.role.role.lower()}-data", version)

    def run_version(self, guest: Session, version: int, completed: int) -> Tip:
        output = self.marked(guest, "first-run")
        text = output.ok(f"{guest.role.role} run v{version}").decode()
        pattern = (rf"  {re.escape(self.address)}: [0-9]+ pack\(s\) stored, version {version} "
                   r"can be recovered from here alone, catalog generation ([1-9][0-9]*)")
        matches = [m for line in text.splitlines() if (m := re.fullmatch(pattern, line))]
        count, logical = self.file_totals(version)
        scanned = scan_report(text, count)
        require(len(matches) == 1, "run did not seal the expected version")
        generation = int(matches[0][1])
        require(generation > self.gen, "run generation did not advance")
        self.gen, self.ver = generation, version
        print(f"{self.kind} {guest.role.role} run version={version} generation={generation} "
              f"logical_bytes={logical} seconds={output.seconds:.4f} "
              f"scanned={scanned} skipped=0 torn=0 result=sealed", flush=True)
        return Tip(generation, version, completed)
