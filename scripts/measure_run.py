"""Orchestrate one fixture, its backup operations and its history checkpoints."""

from __future__ import annotations

import os
import re
import shutil
import sqlite3
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

from drill_terminal import PatternFrame, Turn
from measure_host import Guard, Interrupted
from measure_process import STDERR_LIMIT, Runner, named_files
from measure_store import RustFS
from measure_tree import MIB, MeasurementError, Tree, compare

QUESTION = b"Install it? Type yes to continue: "
NAME = "scale"
STOPPED = "RustFS stopped for the copy of the state"
PHRASE = re.compile(rb"^\[ ([a-z]+(?: [a-z]+){23}) \]$", re.M)


def versions(config: Path) -> tuple[int, int]:
    with closing(sqlite3.connect((config / "scale.db").as_uri() + "?mode=ro", uri=True)) as db:
        count, latest = db.execute(
            "SELECT COUNT(*), COALESCE(MAX(version_id), 0)"
            " FROM Versions WHERE completed_at IS NOT NULL",
        ).fetchone()
    return count, latest


def racy_files(config: Path) -> tuple[int, int]:
    """How many files the next run reads again, and how many it knows."""
    with closing(sqlite3.connect((config / "scale.db").as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute("SELECT COUNT(*) FILTER (WHERE racy IS NOT 0), COUNT(*) FROM StatCache").fetchone()


def catalog_bytes(config: Path) -> int:
    return (config / "scale.db").stat().st_size


def state_bytes(config: Path) -> int:
    inodes = {(info.st_dev, info.st_ino): info.st_blocks * 512
              for info in named_files(config)}
    return sum(inodes.values())


@dataclass(frozen=True)
class Metric:
    operation: str
    argv: tuple[str | bytes, ...]
    check: Callable[[], None] | None = None
    turns: tuple[Turn, ...] = ()
    config: Path | None = None


class Experiment:
    def __init__(self, binary: Path, root: Path, guard: Guard, tree: Tree,
                 destination: str, emit: Callable[[dict], None], *,
                 timeout: float = 21600, service_memory: int = 2, keep: bool = False) -> None:
        self.binary = binary
        self.root = root
        self.guard = guard
        self.tree = tree
        self.destination = destination
        self.emit = emit
        self.keep = keep
        self.config = root / "cfg"
        self.disk = root / "disk"
        self.tmp = root / "tmp"
        self.service = RustFS(root, guard.check, service_memory) if destination == "s3" else None
        self.target = self.service.target if self.service else str(self.disk)
        self.runner = Runner({
            "PATH": os.defpath, "HOME": str(root), "XDG_CONFIG_HOME": str(root),
            "TMPDIR": str(self.tmp), "S3M_HOME": str(root / "s3m"), "LC_ALL": "C",
        }, self.tmp, guard.check, timeout)
        self.completed = 0
        self.latest = 0
        self.latest_time: float | None = None
        self.stage = "setup"
        self.size = tree.size
        self.fixture_written = 0.0
        self.phrase = b""
        self.failed_service: str | None = None

    def command(self, args: tuple[str | bytes, ...], config: Path) -> list[str | bytes]:
        return [str(self.binary), "-c", str(config), "-q", *args]

    def inventory(self) -> tuple[int, int]:
        if self.service is not None:
            return self.service.inventory()
        count, total = 0, 0
        for obj in named_files(self.disk):
            self.guard.check()
            count += 1
            total += obj.st_size
        return count, total

    def row(self) -> dict:
        return {"type": "command", "set": self.tree.kind, "size": self.size,
                "destination": self.destination, "operation": self.stage,
                "versions_before": self.completed}

    def progress(self, operation: str | None = None) -> None:
        if self.runner.elapsed is not None:
            print(f"{self.tree.kind} {self.size} {self.destination} "
                  f"{operation or self.stage} {self.runner.elapsed:.3f} s", file=sys.stderr, flush=True)

    def diagnostics(self) -> dict[str, str]:
        secrets = [self.phrase]
        if self.service:
            secrets.extend((self.service.client.access.encode(), self.service.client.secret.encode()))
        tail = self.runner.stderr_tail
        for secret in filter(None, secrets):
            # Of the same length: a shorter tail would show more of its front,
            # where a secret can be cut.
            tail = tail.replace(secret, b"[redacted]".ljust(len(secret), b"."))
        return {"stderr_tail": tail[-STDERR_LIMIT:].decode("utf-8", errors="replace"),
                **({"service_state": self.failed_service or self.service.failure_state()}
                   if self.service else {})}

    def needed(self, operation: str) -> int:
        catalog = catalog_bytes(self.config)
        match operation:
            case "first" | "changed" | "fill":
                # Stored packs and their queued spools share the input bound;
                # leave extra room for in-flight copies and catalog growth.
                return self.tree.input_bound + 512 * MIB + 4 * catalog + 8192 * self.tree.count
            case "unchanged":
                return 128 * MIB + 4 * catalog + 8192 * self.tree.count
            case "verify" | "verify_deep":
                return 64 * MIB
            case "restore_full" | "restore_one":
                output = (self.tree.file_size if self.tree.kind == "large" else 8192) \
                    if operation == "restore_one" else self.tree.input_bound
                return output + 128 * MIB + catalog
            case "recover":
                return 128 * MIB + 3 * catalog
            case "prune":
                return self.tree.input_bound + 512 * MIB + 4 * catalog
            case _:
                raise ValueError(f"no space bound for {operation}")

    def measure(self, metric: Metric) -> dict:
        self.stage = metric.operation
        self.runner.stderr_tail = b""
        self.guard.check(self.needed(metric.operation))
        config = metric.config or self.config
        row = self.row()
        os.sync()
        try:
            sample, _ = self.runner.execute(self.command(metric.argv, config),
                                            executable=self.binary, turns=metric.turns,
                                            config=config)
        finally:
            self.progress()
        if metric.check is not None:
            metric.check()
        if metric.argv[0] == "run":
            racy, known = racy_files(config)
            if racy or known != self.tree.files:
                raise MeasurementError(f"run left {racy} racy files and {known} known ones, "
                                       f"not 0 and {self.tree.files}")
            count, latest = versions(config)
            if count != self.completed + 1 or latest <= self.latest:
                raise MeasurementError("run did not add exactly one completed version")
            self.completed, self.latest, self.latest_time = count, latest, sample.wall_seconds
        objects, stored = self.inventory()
        return (row | {"status": "ok", "wall_seconds": sample.wall_seconds,
                       "peak_rss_bytes": sample.peak_rss_bytes, "peak_temp_bytes": sample.peak_temp_bytes,
                       "wait4_rss_bytes": sample.wait4_rss_bytes, "peak_state_bytes": sample.peak_state_bytes,
                       "catalog_bytes": catalog_bytes(config), "state_bytes": state_bytes(config),
                       "destination_bytes": stored,
                       "destination_objects": objects}
                | ({"latest_run_seconds": self.latest_time} if self.tree.kind == "history" else {}))

    def prepare(self) -> bytes:
        self.guard.check(128 * MIB + self.tree.input_bound)
        for directory in (self.config, self.tmp, self.disk):
            directory.mkdir()
        self.tree.create()
        self.fixture_written = time.monotonic()
        if self.service is not None:
            # Or the service starts while the fixture is still written back.
            os.sync()
            self.service.setup()
        self.stage = "new"
        try:
            self.runner.execute(self.command(
                ("new", NAME, "-d", self.tree.root, "-t", self.target), self.config), capture=True)
        finally:
            self.progress()
            phrases = PHRASE.findall(self.runner.stdout)
            if phrases:
                self.phrase = phrases[0]
        if len(phrases) != 1:
            raise MeasurementError("new did not give one private recovery phrase")
        self.phrase = phrases[0]
        self.completed, self.latest = versions(self.config)
        if self.completed != 0:
            raise MeasurementError("new catalog was not empty")
        return self.phrase

    def run_version(self, operation: str, *, change: bool = False) -> None:
        self.stage = operation
        self.runner.stderr_tail = b""
        if change:
            # In-place writes can allocate new blocks on a copy-on-write disk.
            changed = max(1, self.tree.count // 100)
            replacements = max(1, self.tree.count // 1000) if self.tree.kind == "history" else 0
            self.guard.check(8 * MIB + (self.tree.input_bound // 100 if self.tree.kind == "large"
                                        else 8192 * (changed + replacements)))
            self.tree.change()
            self.fixture_written = time.monotonic()
        while (remaining := self.fixture_written + 3.1 - time.monotonic()) > 0:
            self.guard.check()
            time.sleep(min(remaining, 0.1))
        self.emit(self.measure(Metric(operation, ("run", NAME, "--temp-dir", str(self.tmp)))))

    def stop_service(self, state: str = STOPPED) -> None:
        self.failed_service = state
        try:
            self.service.stop()
        except Interrupted:
            raise
        except MeasurementError:
            # It did not stop for the copy: ask it, unless its state is known.
            if state == STOPPED:
                self.failed_service = None
            raise

    @contextmanager
    def copied_state(self) -> Iterator[None]:
        paths = [self.config, self.disk]
        if self.service:
            paths.append(self.service.data)
        self.guard.check(128 * MIB + sum(max(info.st_size, info.st_blocks * 512)
                                        for path in paths for info in named_files(path)))
        if self.service:
            self.stop_service()
        moved = []
        settled = started = False
        try:
            for path in paths:
                self.guard.check()
                saved = path.with_name(path.name + ".original")
                path.rename(saved)
                moved.append((path, saved))
                try:
                    self.runner.execute(["cp", "-a", "--reflink=auto", "--", str(saved), str(path)])
                finally:
                    self.progress(f"copy_{path.name}")
            if self.service:
                started = True
                self.failed_service = None
                self.service.start()
            yield
            settled = True
        finally:
            # Taking the copy offline must succeed before touching its data.
            if self.service and moved:
                self.stop_service(self.service.failure_state() if started and not settled
                                  else STOPPED)
            for path, saved in reversed(moved):
                if path.exists():
                    if self.keep and not settled and self.guard.signum is None:
                        path.rename(path.with_name(path.name + ".failed-prune"))
                    else:
                        shutil.rmtree(path)
                saved.rename(path)
            if self.service and self.guard.signum is None and settled:
                self.failed_service = None
                self.service.start()

    def checkpoint(self, phrase: bytes, history: bool) -> None:
        self.emit(self.measure(Metric("verify", ("verify", NAME))))
        self.emit(self.measure(Metric("verify_deep", ("verify", NAME, "--deep"))))
        restore_turn = Turn(b'Enter the 24 recovery words for "scale" to restore: ', phrase, 3600)
        for operation, only in (("restore_full", None), ("restore_one", self.tree.single)):
            out = self.root / operation
            restored = os.fsencode(out) + self.tree.root
            args: tuple[str | bytes, ...] = ("restore", NAME, "--into", str(out),
                                             "--temp-dir", str(self.tmp))
            if only is not None:
                args += ("--literal", os.path.join(self.tree.root, only))

            def check() -> None:
                compare(self.tree.root, restored, self.guard.check, only)

            self.emit(self.measure(Metric(operation, args, check, (restore_turn,))))
            shutil.rmtree(out)
        recovered = self.root / "recovered"
        recovered.mkdir()
        confirmation = PatternFrame(
            rb'(?s)\n?About to install the catalog of "scale" from [^\n]+:\n'
            rb"  catalog generation [0-9]+, latest version %d, completed [^\n]+\n"
            rb"  completed versions: %d\n.*" % (self.latest, self.completed) + re.escape(QUESTION),
            QUESTION,
        )
        recover_turns = (Turn(b'Enter the 24 founding recovery words for "scale": ', phrase, 3600),
                         Turn(confirmation, b"yes", 3600))

        def check_recovered() -> None:
            if versions(recovered) != (self.completed, self.latest):
                raise MeasurementError("recovered catalog lists a different latest version or count")

        self.emit(self.measure(Metric("recover", ("recover", NAME, "--from", self.target),
                                      check_recovered, recover_turns, recovered)))
        shutil.rmtree(recovered)
        def check_pruned() -> None:
            if versions(self.config) != (1, self.latest):
                raise MeasurementError("prune did not leave exactly the latest version")

        prune = Metric("prune", ("prune", NAME, "--yes", "--keep-last", "1",
                                 "--allow-large", str(self.completed - 1)), check_pruned)
        self.stage = prune.operation
        self.runner.stderr_tail = b""
        if history:
            with self.copied_state():
                self.emit(self.measure(prune))
                self.stage = "put_back"
            self.guard.check()
        else:
            self.emit(self.measure(prune))

    def drive(self, checkpoints: tuple[int, ...]) -> None:
        phrase = self.prepare()
        history = self.tree.kind == "history"
        if history:
            self.size = 1
        self.run_version("first")
        for size in checkpoints:
            self.size = size
            if history:
                while self.completed < size - 2:
                    self.run_version("fill", change=True)
            self.run_version("unchanged")
            self.run_version("changed", change=True)
            self.checkpoint(phrase, history)
