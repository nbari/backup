# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Operations shared by the disk handoffs."""

import json
import re
from collections.abc import Iterator
from contextlib import contextmanager

from drill_disk_proof import Tip, recovery_refusal, scan_report, verify_report
from drill_disk_session import (
    BACKUP, CHECKER, CONFIG, DISK, NAME, OUT, PYTHON, QUESTION, SOURCE, SOURCE_MOUNT,
    Answer, Procedure, Result, Session, require,
)
from drill_runtime import Run


class Disk:
    def __init__(self, run: Run, procedure: Procedure) -> None:
        self.run = run
        self.procedure = procedure
        self.path = run.path / "disk"
        self.manifests = run.path / "manifests"
        self.ver = self.gen = 0

    @contextmanager
    def guest(self, role: str, *, key: str | None = None, write: bool = False,
              fresh: bool = True, transient: bool = False) -> Iterator[Session]:
        prefix = key or role.lower()
        mounts = {}
        if role != "recipient" or key is not None:
            for target, suffix in ((CONFIG, "config"), (SOURCE_MOUNT, "data"), (OUT, "output")):
                if transient:
                    continue
                root = f"{prefix}-{suffix}"
                if root not in self.run.workspace.roots:
                    self.run.directory(root)
                mounts[target] = (root, "rw")
            mounts[DISK] = ("disk", "rw" if write else "ro")
        task = "disk-fresh" if fresh else "disk-continue"
        owned = self.run.start(role, task, mounts=mounts, timeout=10)
        try:
            guest = Session(owned)
            self.procedure.install(guest)
            yield guest
        finally:
            self.run.stop(role)

    def marked(self, guest: Session, action: str, **values: str) -> Result:
        return guest.command(self.procedure.args(guest, action, **values))

    def manifest(self, root: str, version: int, *, output: str = "") -> int:
        target = OUT if output else SOURCE_MOUNT
        role = self.run.start("checker", "disk-check", mounts={target: (root, "ro")}, timeout=10)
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

    @staticmethod
    def generate(guest: Session, version: int) -> None:
        if version == 1:
            Disk.source_parent(guest)
        guest.command((PYTHON, "-B", "/drill/drill-generate.py", SOURCE, str(version),
                       "--seed", "62", "--mib", "1", "--small", "1")).ok("fixture generation")

    @staticmethod
    def source_parent(guest: Session) -> None:
        guest.command((PYTHON, "-Bc", "import os,sys; os.mkdir(os.path.dirname(sys.argv[1]))",
                       SOURCE)).ok("create source parent below the mounted volume")

    def recover(self, guest: Session, tip: Tip, phrase: bytes, reference: str = "", *,
                extra: tuple[str, ...] = (), failure: bytes = b"", floor: bool = False) -> None:
        action = "recover-recipient" if reference else "recover"
        values = {"REFERENCE": reference} if reference else {}
        prompt = (f'Enter the recovery phrase of a recipient of "{NAME}": ' if reference
                  else f'Enter the recovery mnemonic for "{NAME}": ')
        argv = self.procedure.args(guest, action, extra=extra, **values)
        turns = (Answer(prompt.encode(), phrase),)
        if not failure and not floor:
            turns += (Answer(tip.question(), b"yes", QUESTION),)
        if floor:
            question = tip.question()
            marker = re.escape(b"If you noted a generation while the backup was healthy, recover with --at-least GENERATION.\n"
                               + QUESTION)
            promptless = question.removesuffix(marker)
            require(promptless != question, "could not construct reached floor report")
            tail = (promptless
                    + re.escape(b"It reaches the generation given with --at-least: it is installed without asking.\n"
                                + tip.recovered()))
        else:
            tail = failure or tip.recovered()
        result = guest.command(argv, turns=turns, tail=b"\n" if failure else tail,
                               regex=floor, split=bool(failure))
        require(result.status == int(bool(failure)), f"{guest.role.role} recovery gate exit {result.status}")
        if failure:
            recovery_refusal(result, failure)
        print(f"disk {guest.role.role} recover version={tip.version} generation={tip.generation} "
              f"seconds={result.seconds:.4f} retries=0 result={'refused' if failure else 'installed'}",
              flush=True)

    def wrong_generation(self, guest: Session, tip: Tip, phrase: bytes) -> None:
        wrong = Tip(tip.generation + 1, tip.version, tip.completed)
        argv = self.procedure.args(guest, "recover")
        prompt = f'Enter the recovery mnemonic for "{NAME}": '.encode()
        outcome = guest.command(argv, turns=(Answer(prompt, phrase),
                                             Answer(wrong.question(), b"yes", QUESTION)),
                                tail=wrong.recovered())
        require(outcome.status == 30, "wrong-generation report was not refused by the terminal gate")

    def verify(self, guest: Session, tip: Tip, pack_count: int, *, reason: str = "", deep: bool = False) -> None:
        block = "verify-deep" if deep else ("verify" if reason else "verify-published")
        result = self.marked(guest, block)
        verify_report(result, tip, pack_count, reason=reason, deep=deep)
        print(f"disk {guest.role.role} verify deep={deep} generation={tip.generation} "
              f"packs={pack_count} seconds={result.seconds:.4f} status={result.status}", flush=True)

    def restore(self, guest: Session, tip: Tip, version: int, phrase: bytes, *,
                key: str | None = None, suffix: str = "") -> str:
        folder = f"v{version}{suffix}"
        argv = self.procedure.args(guest, "restore", VERSION=str(version), OUTPUT=f"{OUT}/{folder}")
        result = guest.command(argv, turns=(Answer(
            f'Enter the recovery mnemonic for "{NAME}" to restore: '.encode(), phrase),),
            tail=b"\n", split=True)
        result.ok(f"{guest.role.role} restore v{version}")
        logical = self.manifest(f"{key or guest.role.role.lower()}-output", version, output=folder)
        print(f"disk {guest.role.role} restore version={version} generation={tip.generation} "
              f"phase={'after-prune' if tip.completed < tip.version else 'before-prune'} "
              f"logical_bytes={logical} seconds={result.seconds:.4f} retries=0 result=matched", flush=True)
        return folder

    def pruned(self, guest: Session, key: str) -> None:
        for version in (1, 2, 3):
            folder = f"expired-{version}"
            result = self.marked(guest, "restore", VERSION=str(version), OUTPUT=f"{OUT}/{folder}")
            require(result.status == 1 and not result.out and result.err == (
                f'Error: Backup "{NAME}" has no version {version}: version {version} was removed by prune.\n'
            ).encode() and not (self.run.path / f"{key}-output" / folder).exists(),
                f"v{version} was not refused as pruned before output or phrase")
        print(f"disk {guest.role.role} refused pruned versions 1, 2, 3", flush=True)

    def place(self, guest: Session, restored: str, version: int) -> None:
        shown = self.marked(guest, "show").ok("show configured source")
        require("  Directories:\n  └── ".encode() + SOURCE.encode() + b"\n" in shown
                and b"\n  Files:" not in shown, "unexpected configured source")
        self.source_parent(guest)
        guest.command((PYTHON, "-Bc", "import os,sys; "
                       "sys.exit(os.path.lexists(sys.argv[1]))", SOURCE)).ok("fresh source placement")
        self.marked(guest, "place", RESTORED_SOURCE=f"{OUT}/{restored}{SOURCE}").ok("place checked source")
        self.manifest(f"{guest.role.role.lower()}-data", version)

    def run_version(self, guest: Session, version: int, completed: int) -> Tip:
        output = self.marked(guest, "first-run")
        text = output.ok(f"{guest.role.role} run v{version}").decode()
        pattern = (rf"  {DISK}: [0-9]+ pack\(s\) stored, version {version} "
                   r"can be recovered from here alone, catalog generation ([1-9][0-9]*)")
        matches = [m for line in text.splitlines() if (m := re.fullmatch(pattern, line))]
        with (self.manifests / f"v{version}").open("rb") as manifest:
            scanned = scan_report(text, sum(json.loads(line)["type"] == "file" for line in manifest))
        require(len(matches) == 1, "run did not seal the expected version")
        generation = int(matches[0][1])
        require(generation > self.gen, "run generation did not advance")
        self.gen, self.ver = generation, version
        print(f"disk {guest.role.role} run version={version} generation={generation} "
              f"seconds={output.seconds:.4f} scanned={scanned} skipped=0 torn=0 result=sealed", flush=True)
        return Tip(generation, version, completed)
