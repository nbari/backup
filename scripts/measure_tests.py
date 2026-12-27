"""Offline checks for the scaler. No backup binary or container required."""

from __future__ import annotations

import json
import io
import math
import os
import shutil
import signal
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from measure_host import DISK_FS, Guard, Interrupted, ReserveError, filesystem, new_path, remove_owned
from measure_process import RSS_TOLERANCE, Runner, space_sample
from measure_run import STOPPED, Experiment, Metric, state_bytes
from measure_store import RustFS
from measure_table import growth, table
from measure_tree import GIB, MIB, MeasurementError, Tree, compare

SCRIPT = Path(__file__).with_name("measure-scale.py")
LAUNCH = """
import os, runpy, sys
from types import SimpleNamespace
sys.path.insert(0, os.path.dirname(sys.argv[1]))
import measure_run
clock = iter(range(0, 10000, 4))
measure_run.time = SimpleNamespace(monotonic=lambda: next(clock), sleep=lambda _: None)
import measure_store
measure_store.REMOVAL_WAITS = (0, 0)
os.sync = lambda: None
sys.argv.pop(0)
runpy.run_path(sys.argv[0], run_name="__main__")
"""
FAKE = r"""
import os, sqlite3, sys, time
from pathlib import Path
if sys.argv[1:] == ["--version"]:
    print("backup offline fixture")
    sys.exit()
config = Path(sys.argv[sys.argv.index("-c") + 1])
if "new" in sys.argv:
    with sqlite3.connect(config / "scale.db") as db:
        db.execute("CREATE TABLE Versions(version_id, completed_at)")
        db.execute("CREATE TABLE StatCache(racy)")
    print("[ " + " ".join(["private"] * 12) + " ]")
    sys.exit()
if "run" in sys.argv and Path(__file__).name == "interrupt":
    Path(__file__).with_name("child").write_text(str(os.getpid()))
    time.sleep(30)
if "run" in sys.argv and Path(__file__).name in {"racy", "bad-version"}:
    with sqlite3.connect(config / "scale.db") as db:
        db.executemany("INSERT INTO StatCache VALUES (?)",
                       [(int(Path(__file__).name == "racy" and not i),) for i in range(100)])
        db.execute("INSERT INTO Versions VALUES (1, 1)")
        if Path(__file__).name == "bad-version":
            db.execute("INSERT INTO Versions VALUES (2, 1)")
    sys.exit()
print("command failed: " + " ".join(["private"] * 12), file=sys.stderr)
sys.exit(17)
"""


class ScaleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.private = tempfile.TemporaryDirectory()
        self.addCleanup(self.private.cleanup)
        self.root = Path(self.private.name)
        self.work = self.root / "work"
        self.results = self.root / "results.jsonl"
        waits = patch("measure_store.REMOVAL_WAITS", (0, 0))
        waits.start()
        self.addCleanup(waits.stop)

    def command(self, binary: Path, *extra: str) -> list[str]:
        return [sys.executable, "-B", "-c", LAUNCH, str(SCRIPT), "run", "--binary", str(binary),
                "--work", str(self.work), "--results", str(self.results), "--smoke",
                "--sets", "small", "--destinations", "disk", "--keep-free", "0", *extra]

    def binary(self, name: str) -> Path:
        path = self.root / name
        path.write_text("#!" + sys.executable + "\n" + FAKE, encoding="ascii")
        path.chmod(0o700)
        return path

    def test_growth(self) -> None:
        self.assertAlmostEqual(growth(10, 2, 100, 20), 1.0)
        self.assertAlmostEqual(growth(10, 2, 20, 8), 2.0)
        self.assertAlmostEqual(growth(10, 8, 20, 2), -2.0)
        self.assertIsNone(growth(10, 1, 20, 5))
        self.assertIsNone(growth(10, 2, 20, None))
        self.assertIsNone(growth(20, 2, 20, 5))
        self.assertAlmostEqual(growth(10, 2, 100, 2 * math.pow(10, 1.3)), 1.3)

    def test_sampler(self) -> None:
        tmp = self.root / "scratch"
        tmp.mkdir()
        named = tmp / "named"
        named.write_bytes(b"x" * MIB)
        os.link(named, tmp / "same-named-inode")
        payload = (
            "import os,sys,time\n"
            "p = sys.argv[1] + '/unnamed'\n"
            "fd = os.open(p, os.O_WRONLY | os.O_CREAT, 0o600)\n"
            "os.unlink(p); duplicate = os.dup(fd)\n"
            "os.write(fd, os.urandom(2 * 1024**2)); os.fsync(fd)\n"
            "live = bytearray(os.urandom(24 * 1024**2)); time.sleep(0.2)\n"
        )
        runner = Runner(dict(os.environ), tmp, lambda: None)
        result, _ = runner.execute([sys.executable, "-I", "-c", payload, str(tmp)])
        self.assertGreaterEqual(result.peak_rss_bytes, 24 * MIB)
        # On filesystems with compression the allocated blocks of the live
        # named inode can be smaller than its logical size.
        self.assertEqual(result.peak_temp_bytes, 2 * MIB + named.stat().st_blocks * 512)

    def test_refusals(self) -> None:
        binary = self.binary("fixture")
        for flags, text in ((("--keep-free", "10000000"), "insufficient disk space"),
                            (("--sets", "unknown"), "--sets expects"),
                            (("--sizes", "small=1"), "cannot override --smoke"),
                            (("--large-files", "0"), "--large-files must be 1, 2 or 3"),
                            (("--large-files", "4"), "--large-files must be 1, 2 or 3")):
            result = subprocess.run(self.command(binary, *flags), capture_output=True, timeout=4)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(text.encode(), result.stderr)
            self.assertFalse(self.work.exists())
        self.work.mkdir()
        sentinel = self.work / "existing"
        sentinel.touch()
        result = subprocess.run(self.command(binary), capture_output=True, timeout=4)
        self.assertIn(b"must be new paths", result.stderr)
        self.assertTrue(sentinel.exists())
        sentinel.unlink()
        self.work.rmdir()
        self.results.write_bytes(b"untouched")
        result = subprocess.run(self.command(binary), capture_output=True, timeout=4)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.results.read_bytes(), b"untouched")
        self.assertFalse(self.work.exists())

    def test_debug_elf_refused_without_executing(self) -> None:
        binary = self.root / "debug"
        strings = b"\0.debug_info\0"
        binary.write_bytes(
            b"\x7fELF\x02\x01\x01" + bytes(9)
            + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0, 0, 64, 0, 64, 0, 0, 64, 2, 1)
            + bytes(64)
            + struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, 192, len(strings), 0, 0, 1, 0)
            + strings)
        binary.chmod(0o700)
        result = subprocess.run(self.command(binary), capture_output=True, timeout=4)
        self.assertIn(b".debug_info", result.stderr)
        self.assertFalse(self.work.exists())
        self.assertFalse(self.results.exists())

    def test_platform_refusal(self) -> None:
        code = f"import runpy, sys; sys.platform='darwin'; runpy.run_path({str(SCRIPT)!r}, run_name='__main__')"
        result = subprocess.run([sys.executable, "-c", code], capture_output=True, timeout=4)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"requires Linux", result.stderr)

    def test_failure_result_and_cleanup(self) -> None:
        result = subprocess.run(self.command(self.binary("failure")), capture_output=True, timeout=8)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(self.work.exists())
        header, row = map(json.loads, self.results.read_text().splitlines())
        self.assertEqual(header["version"], "backup offline fixture")
        self.assertEqual((row["operation"], row["status"], row["reason"]),
                         ("first", "failed", "command exited 17"))
        self.assertNotIn("wall_seconds", row)
        self.assertRegex(row["stderr_tail"], r"^command failed: \[redacted\]\.+\n$")
        self.assertNotIn("private private", self.results.read_text())
        result = subprocess.run([sys.executable, str(SCRIPT), "table", str(self.results)],
                                capture_output=True, timeout=4, check=True)
        self.assertIn(b"failed: command exited 17", result.stdout)

    def test_interrupt_reaps_process_and_removes_work_even_with_keep(self) -> None:
        child_path = self.root / "child"
        with subprocess.Popen(self.command(self.binary("interrupt"), "--keep"),
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as process:
            try:
                deadline = time.monotonic() + 6
                while not child_path.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(child_path.exists(), "first command did not start")
                process.send_signal(signal.SIGTERM)
                _, error = process.communicate(timeout=4)
                self.assertEqual(process.returncode, 130, error)
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.communicate(timeout=4)
        self.assertFalse(self.work.exists())
        pid = int(child_path.read_text())
        self.assertFalse(Path(f"/proc/{pid}").exists())
        row = json.loads(self.results.read_text().splitlines()[-1])
        self.assertEqual((row["operation"], row["status"]), ("first", "not_measured"))
        self.assertNotIn("wall_seconds", row)

    def test_compare_checks_byte_names_and_link_targets(self) -> None:
        a, b = [os.fsencode(self.root / name) for name in ("src", "dst")]
        for directory in (a, b):
            os.mkdir(directory)
            link = directory + b"/\xff"
            os.symlink(b"\xfe" if directory == a else b"\xfd", link)
            os.utime(link, ns=(0, 0), follow_symlinks=False)
            os.utime(directory, ns=(0, 0))
        with self.assertRaisesRegex(MeasurementError, "link target differs"):
            compare(a, b, lambda: None)

    def test_sampler_ignores_linked_open_files_outside_scratch(self) -> None:
        scratch = self.root / "scratch"
        scratch.mkdir()
        outside = self.root / "outside"
        outside.write_bytes(os.urandom(8192))
        with outside.open("rb"):
            self.assertEqual(space_sample(os.getpid(), scratch, None), (0, 0))

    def test_sampler_ignores_open_unlinked_file_on_another_device(self) -> None:
        scratch = self.root / "scratch"
        scratch.mkdir()
        outside = self.root / "outside"
        outside.write_bytes(os.urandom(8192))
        device = scratch.stat().st_dev
        stat_path = Path.stat
        with outside.open("rb") as file:
            outside.unlink()
            fd_path = Path(f"/proc/{os.getpid()}/fd/{file.fileno()}")
            info = os.fstat(file.fileno())
            foreign = SimpleNamespace(st_dev=device + 1, st_mode=info.st_mode,
                                      st_ino=info.st_ino, st_nlink=0, st_blocks=info.st_blocks)

            def fake_stat(path: Path, **kwargs: bool):
                return foreign if path == fd_path else stat_path(path, **kwargs)

            with patch.object(Path, "stat", fake_stat):
                self.assertEqual(space_sample(os.getpid(), scratch, None), (0, 0))

    def test_sampler_separates_config_and_implicit_scratch(self) -> None:
        scratch, config = self.root / "scratch", self.root / "config"
        scratch.mkdir()
        config.mkdir()
        (config / ".backup-scratch-plan").mkdir()
        (config / ".scale.publish").mkdir()
        (config / ".new-staging").mkdir()
        implicit = config / ".backup-scratch-plan" / "plan"
        implicit.write_bytes(os.urandom(8192))
        config_total = 0
        for name in ("scale.db", "scale.db-wal", "scale.db-shm", ".scale.publish/1",
                     ".new-staging/image", ".backup-scratch-prune-scale"):
            file = config / name
            file.write_bytes(os.urandom(8192))
            config_total += file.stat().st_blocks * 512
        self.assertEqual(space_sample(os.getpid(), scratch, config),
                         (implicit.stat().st_blocks * 512, config_total))
        implicit.unlink()
        self.assertEqual(state_bytes(config), config_total)

    def test_sampler_requires_the_measured_binary(self) -> None:
        runner = Runner(dict(os.environ), self.root, lambda: None)
        wrong = self.binary("wrong-exe")
        sample, _ = runner.execute([sys.executable, "-c", "import time; time.sleep(.10)"],
                                   executable=wrong)
        self.assertIsNone(sample.peak_rss_bytes)
        self.assertIsNone(sample.peak_temp_bytes)

    def test_sampler_keeps_peak_and_stops_on_proc_permission_denial(self) -> None:
        runner = Runner(dict(os.environ), self.root, lambda: None)
        seen = 0

        def samples(pid: int, *_args: object) -> tuple[int, int]:
            nonlocal seen
            seen += 1
            if seen == 3:
                raise PermissionError(13, "proc teardown", f"/proc/{pid}/fd")
            return (8192, 16384) if seen == 1 else (4096, 8192)

        with patch("measure_process.space_sample", samples):
            sample, _ = runner.execute([sys.executable, "-c", "import time; time.sleep(.12)"],
                                       config=self.root)
        self.assertEqual(seen, 3)
        self.assertEqual((sample.peak_temp_bytes, sample.peak_state_bytes), (8192, 16384))

    def test_independent_rss_self_check(self) -> None:
        runner = Runner(dict(os.environ), self.root, lambda: None)
        result = runner.self_check()
        self.assertGreaterEqual(result["vmhwm_bytes"], 48 * MIB)
        self.assertLess(result["launcher_vmhwm_bytes"], 24 * MIB)
        self.assertLessEqual(abs(result["vmhwm_bytes"] - result["wait4_rss_bytes"]), RSS_TOLERANCE)

    def table_for(self, points: list[tuple[int, float | None, int]]) -> list[list[str]]:
        header = {"type": "header", "schema": 1, "version": "fixture", "sha256": "", "seed": 0,
                  "sample_interval_seconds": 0.005, "machine": "fixture"}
        rows = [{"set": "history", "destination": "disk", "operation": "unchanged", "size": n,
                 "wall_seconds": seconds, "versions_before": n, "peak_rss_bytes": rss,
                 "status": "failed" if seconds is None else "ok", "reason": "fixture failure"}
                for n, seconds, rss in points]
        self.results.write_text("\n".join(map(json.dumps, [header, *rows])))
        with redirect_stdout(io.StringIO()) as output:
            table([self.results])
        return [line.strip("|").split("|") for line in output.getvalue().splitlines()
                if line.startswith("| history ")]

    def test_table_marks_exponent(self) -> None:
        _, last = self.table_for([(10, 2, 10), (20, 8, 10)])
        self.assertEqual(last[-3].strip(), "2.000 ?")

    def test_table_marks_steps_beyond_linear_and_rss_but_not_a_fixed_cost(self) -> None:
        # Not marked: under half a second, under half as much again, a fall.
        for curve, expected in ((lambda n: 2 + 2e-5 * n**2, "3.850 ?"),
                                (lambda n: 2 + 0.01 * n, "7.000"),
                                (lambda n: 2 if n < 500 else 2.4, "2.000"),
                                ({50: 10, 150: 20, 500: 60}.get, "55.000"),
                                ({50: 5, 150: 3, 500: 3.2}.get, "3.000")):
            _, middle, last = self.table_for([(n, curve(n), rss) for n, rss in
                                              ((50, 100), (150, 120), (500, 160))])
            self.assertNotIn("memory grows", middle[-1])
            self.assertEqual(middle[-2].strip(), "—")
            self.assertEqual(last[-2].strip(), expected)
            self.assertIn("memory grows", last[-1])

    def test_failed_row_breaks_exponent_and_linear(self) -> None:
        _, _, last = self.table_for([(50, 2.05, 50), (150, None, 0), (500, 7, 200)])
        self.assertEqual([cell.strip() for cell in last[-3:]], ["—", "—", "ok"])
        _, _, _, last = self.table_for([(50, 2, 10), (150, 3, 10), (250, None, 0), (500, 9, 10)])
        self.assertEqual(last[-2].strip(), "—")

    def test_refuses_personal_paths_without_accessing_them(self) -> None:
        with patch.object(Path, "home", return_value=self.root):
            for directory in (".backup-old", ".config/s3m"):
                personal = self.root / directory
                personal.mkdir(parents=True, mode=0o700)
                if directory.startswith(".config/"):
                    personal.parent.chmod(0o700)
                with self.assertRaisesRegex(MeasurementError, "personal"):
                    new_path(personal / "never-create")

    def test_refuses_untrusted_ancestor_by_name(self) -> None:
        ancestor = self.root / "writable"
        ancestor.mkdir()
        ancestor.chmod(0o777)
        parent = ancestor / "private"
        parent.mkdir()
        with self.assertRaisesRegex(MeasurementError, "writable.*group or others"):
            new_path(parent / "work")

    def test_removal_checks_original_directory_identity(self) -> None:
        self.work.mkdir()
        old = self.work.lstat()
        self.work.rename(self.root / "original")
        self.work.mkdir()
        witness = self.work / "witness"
        witness.touch()
        with self.assertRaisesRegex(MeasurementError, "identity changed"):
            remove_owned(self.work, old)
        self.assertTrue(witness.exists())

    def test_foreign_container_label_prevents_removal(self) -> None:
        service = RustFS(self.root, lambda: None)
        service.id = "a" * 64
        service.created = True
        service.env = {"PATH": str(self.root), "LOG": str(self.root / "removed")}
        stub = self.root / "podman"
        stub.write_text(f"""#!{sys.executable}
import os, sys
from pathlib import Path
if sys.argv[2:4] == ["container", "exists"]:
    sys.exit(int(Path(os.environ["LOG"]).exists()))
if sys.argv[2] == "inspect":
    print("a" * 64 + " another-run")
elif sys.argv[2] == "rm":
    Path(os.environ["LOG"]).touch()
""")
        stub.chmod(0o700)
        with self.assertRaisesRegex(MeasurementError, "ownership could not be proved"):
            service.close()
        self.assertFalse((self.root / "removed").exists())

    def experiment(self, destination: str = "disk") -> Experiment:
        guard = Guard(self.root, 0)
        tree = Tree(os.fsencode(self.root / "source"), "small", 100, 64, True, guard.check)
        return Experiment(Path(sys.executable), self.root, guard, tree, destination, lambda _: None)

    def test_large_file_count_sets_files_and_space(self) -> None:
        for count in (1, 3):
            root = self.root / f"large-{count}"
            tree = Tree(os.fsencode(root), "large", 1, 64, True, lambda: None, count)
            tree.create()
            tree.change()
            self.assertEqual(sorted(path.name for path in root.iterdir()),
                             [f"file-{i}" for i in range(count)])
            self.assertEqual(tree.files, count)
            self.assertEqual(tree.input_bound, sum(path.stat().st_size for path in root.iterdir()))

    def test_prune_swap_restores_original_state_after_interrupt(self) -> None:
        exp = self.experiment()
        exp.tmp.mkdir()
        exp.config.mkdir()
        exp.disk.mkdir()
        original = exp.config / "witness"
        original.write_bytes(b"original")
        info = original.stat()
        with self.assertRaises(Interrupted), exp.copied_state():
            self.assertFalse(os.path.samestat(info, original.stat()))
            original.write_bytes(b"modified copy")
            exp.guard.signal(signal.SIGTERM, None)
            exp.guard.check()
        self.assertTrue(original.exists(), "original directory was not put back")
        self.assertEqual(original.read_bytes(), b"original")
        self.assertTrue(os.path.samestat(info, original.stat()))
        self.assertFalse((self.root / "cfg.original").exists())

    def test_keep_retains_failed_history_prune_copy(self) -> None:
        exp = self.experiment()
        exp.keep = True
        for path in (exp.tmp, exp.config, exp.disk):
            path.mkdir()
        file = exp.config / "witness"
        file.write_bytes(b"original")
        with self.assertRaisesRegex(MeasurementError, "failed prune"), exp.copied_state():
            file.write_bytes(b"failed copy")
            raise MeasurementError("failed prune")
        self.assertEqual(file.read_bytes(), b"original")
        self.assertEqual((self.root / "cfg.failed-prune" / "witness").read_bytes(), b"failed copy")

    def test_racy_catalog_and_extra_versions_fail_first_run(self) -> None:
        for name, reason in (("racy", "1 racy files"), ("bad-version", "exactly one completed version")):
            with self.subTest(name=name):
                result = subprocess.run(self.command(self.binary(name), "--keep"),
                                        capture_output=True, timeout=8)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertTrue((self.work / "small-100-disk" / "cfg" / "scale.db").exists())
                _, row, *rest = map(json.loads, self.results.read_text().splitlines())
                self.assertEqual((row["status"], row["operation"]), ("failed", "first"))
                self.assertIn(reason, row["reason"])
                self.assertFalse(rest)
                self.work = self.root / "other-work"
                self.results = self.root / "other-results"

    def test_removal_that_fails_leaves_its_set_and_the_others_go_on(self) -> None:
        self.unproved_removal("", 1, [("s3", "setup"), ("s3", "cleanup"), ("disk", "first")])

    def test_removal_that_fails_on_a_signal_leaves_its_set(self) -> None:
        self.unproved_removal("kill -TERM $PPID; ", 130,
                              [("s3", "setup"), ("s3", "cleanup"), ("disk", "setup")])

    def unproved_removal(self, on_create: str, code: int, expected: list[tuple[str, str]]) -> None:
        calls = self.root / "calls"
        (self.root / "podman").write_text(
            f"#!/bin/sh\necho \"$2\" >> '{calls}'\n"
            '[ "$2 $3" = "container exists" ] && [ -e "$0.made" ] && exit 125\n'
            '[ "$2 $3" = "container exists" ] && exit 1\n'
            f'[ "$2" = create ] && : > "$0.made" && {{ {on_create}exit 1; }}\nexit 0\n')
        (self.root / "podman").chmod(0o700)
        argv = self.command(self.binary("failure"))
        argv[argv.index("--destinations") + 1] = "s3,disk"
        result = subprocess.run(argv, capture_output=True, timeout=15,
                                env=os.environ | {"PATH": f"{self.root}:{os.environ['PATH']}"})
        self.assertEqual(result.returncode, code, result.stderr)
        rows = list(map(json.loads, self.results.read_text().splitlines()))[1:]
        self.assertEqual([(row["destination"], row["operation"]) for row in rows],
                         expected)
        self.assertEqual([path.name for path in self.work.iterdir()], ["small-100-s3"])
        self.assertRegex(result.stderr, rb"removal of container backup-scale-[0-9a-f]{32}; left it and ")
        # Asked before the creation, once for the state and three times to remove it.
        self.assertEqual(calls.read_text().split().count("container"), 5)

    def test_space_and_write_back_come_before_a_timed_command(self) -> None:
        exp = self.experiment()
        exp.config.mkdir()
        (exp.config / "scale.db").write_bytes(b"")
        order = []
        stop = MeasurementError("enough")
        with patch.object(exp.guard, "check", lambda needed=0: order.append(needed)), \
                patch("os.sync", lambda: order.append("sync")), \
                patch.object(exp.runner, "execute", side_effect=stop), \
                self.assertRaisesRegex(MeasurementError, "enough"):
            exp.measure(Metric("verify", ("verify",)))
        self.assertEqual(order, [64 * MIB, "sync"])

    def test_service_is_stopped_for_the_copy_and_before_putting_back(self) -> None:
        exp = self.experiment("s3")
        assert exp.service is not None
        for path in (exp.tmp, exp.config, exp.disk, exp.service.data):
            path.mkdir()
        (exp.service.data / "witness").touch()
        saved = self.root / "s3-data.original"
        order = []
        with patch.object(exp.service, "stop", lambda: order.append(("stop", saved.exists()))), \
                patch.object(exp.service, "start", lambda: order.append(("start", saved.exists()))):
            with exp.copied_state():
                order.append("prune")
            self.assertEqual(order, [("stop", False), ("start", True), "prune",
                                     ("stop", True), ("start", False)])
            with patch.object(exp.runner, "execute", side_effect=MeasurementError("no copy")), \
                    self.assertRaisesRegex(MeasurementError, "no copy"), exp.copied_state():
                pass
            self.assertEqual(exp.diagnostics()["service_state"], STOPPED)
            # A failure while it should run is that of the service.
            with patch.object(exp.service, "failure_state", return_value="its state"), \
                    self.assertRaisesRegex(MeasurementError, "prune"), exp.copied_state():
                raise MeasurementError("prune")
            self.assertEqual(exp.diagnostics()["service_state"], "its state")
            # So is that of one that does not start again after a good prune.
            exp.failed_service = None
            with patch.object(exp.service, "start", side_effect=[None, MeasurementError("not ready")]), \
                    self.assertRaisesRegex(MeasurementError, "not ready"), exp.copied_state():
                pass
            with patch.object(exp.service, "failure_state", return_value="its state"):
                self.assertEqual(exp.diagnostics()["service_state"], "its state")
            # One that could not be stopped was not stopped for the copy.
            with patch.object(exp.service, "stop", side_effect=MeasurementError("disappeared")), \
                    self.assertRaisesRegex(MeasurementError, "disappeared"), exp.copied_state():
                pass
            with patch.object(exp.service, "failure_state", return_value="its state"):
                self.assertEqual(exp.diagnostics()["service_state"], "its state")
            # What a failed prune found is kept when the stop after it fails too.
            with patch.object(exp.service, "failure_state", side_effect=["killed", "gone"]), \
                    patch.object(exp.service, "stop", side_effect=[None, MeasurementError("no stop")]), \
                    self.assertRaisesRegex(MeasurementError, "no stop"), exp.copied_state():
                raise MeasurementError("prune")
            self.assertEqual(exp.diagnostics()["service_state"], "killed")
            for path in (exp.config, exp.disk, exp.service.data):
                shutil.rmtree(path)
                path.with_name(path.name + ".original").rename(path)
            exp.failed_service = None
            with patch.object(exp.service, "stop", side_effect=Interrupted("signal")), \
                    self.assertRaises(Interrupted), exp.copied_state():
                pass
            self.assertEqual(exp.diagnostics()["service_state"], STOPPED)
            # Stopped again after a prune that went well, and then a signal.
            with exp.copied_state():
                exp.guard.signal(signal.SIGTERM, None)
            self.assertEqual(exp.diagnostics()["service_state"], STOPPED)

    def test_a_good_prune_is_on_record_before_the_state_is_put_back(self) -> None:
        exp = self.experiment()
        for path in (exp.tmp, exp.config, exp.disk):
            path.mkdir()
        order = []
        exp.emit = lambda row: order.append((row, (self.root / "cfg.original").exists()))
        with patch.object(exp, "measure", lambda metric: metric.operation), \
                patch("measure_run.shutil.rmtree", lambda path, rmtree=shutil.rmtree:
                      rmtree(path, ignore_errors=True)):
            exp.checkpoint(b"phrase", True)
        self.assertEqual(order[-1], ("prune", True))
        self.assertEqual(exp.stage, "put_back")

    def test_removal_goes_on_without_a_terminal(self) -> None:
        service = RustFS(self.root, lambda: None)
        with patch.object(service, "remove", side_effect=[MeasurementError("slow"), None]) as remove, \
                patch("measure_store.time.sleep"), \
                patch("measure_store.print", side_effect=OSError(5, "gone"), create=True):
            service.close()
        self.assertEqual(remove.call_count, 2)

    def test_credentials_that_stay_are_not_a_container_that_stays(self) -> None:
        # The files are a directory here, so that they cannot be unlinked.
        (self.root / "podman").write_text("#!/bin/sh\n"
            '[ "$2 $3" = "container exists" ] && exit 1\n'
            f"[ \"$2\" = create ] && for f in '{self.work}'/*/credentials/access; do "
            'rm -f "$f"; mkdir "$f"; done && exit 1\nexit 0\n')
        (self.root / "podman").chmod(0o700)
        argv = [*self.command(self.binary("failure")), "--keep"]
        argv[argv.index("--destinations") + 1] = "s3"
        result = subprocess.run(argv, capture_output=True, timeout=15,
                                env=os.environ | {"PATH": f"{self.root}:{os.environ['PATH']}"})
        self.assertEqual(result.returncode, 1, result.stderr)
        row = json.loads(self.results.read_text().splitlines()[-1])
        self.assertEqual((row["operation"], row["status"]), ("cleanup", "failed"))
        self.assertIn("could not remove the S3 credential files below ", row["reason"])
        self.assertNotIn("container", row["reason"])
        self.assertNotIn(b"could not prove the removal", result.stderr)
        # One that stays does not keep the others.
        root = self.work / "small-100-s3"
        self.assertEqual([path.name for path in (root / "credentials").iterdir()], ["access"])
        self.assertFalse(list(root.glob("**/config.yml")))

    def test_readiness_waits_for_a_good_answer(self) -> None:
        service = RustFS(self.root, lambda: None)
        service.id = "a" * 64
        answers = [(503, b""), (200, b"")]
        with patch.object(service, "owned", return_value=service.id), patch.object(service, "checked"), \
                patch.object(service.client, "request", side_effect=lambda *_, **__: answers.pop(0)), \
                patch.object(service.client, "buckets") as buckets:
            service.start()
        self.assertEqual((answers, buckets.call_count), ([], 1))

    def test_files_the_catalog_does_not_know_fail_the_run(self) -> None:
        exp = self.experiment()
        exp.config.mkdir()
        with closing(sqlite3.connect(exp.config / "scale.db")) as db:
            db.execute("CREATE TABLE StatCache(racy)")
        sample = SimpleNamespace(wall_seconds=1.0)
        with patch("os.sync"), patch.object(exp.runner, "execute", return_value=(sample, b"")), \
                self.assertRaisesRegex(MeasurementError, "0 known ones, not 0 and 100"):
            exp.measure(Metric("first", ("run",)))

    def test_fixture_age_applies_to_first_and_each_write(self) -> None:
        exp = self.experiment()
        exp.tree.create()
        exp.fixture_written = 100.0
        now = 100.0
        observed = []

        def sleep(seconds: float) -> None:
            nonlocal now
            now += seconds

        def record(_metric: object) -> dict:
            observed.append(now)
            return {}

        with patch("measure_run.time", SimpleNamespace(monotonic=lambda: now, sleep=sleep)), \
                patch.object(exp, "measure", record):
            exp.run_version("first")
            exp.run_version("fill", change=True)
            exp.run_version("unchanged")
            exp.run_version("changed", change=True)
        self.assertGreater(observed[0] - 100, 3)
        self.assertGreater(observed[1] - observed[0], 3)
        self.assertEqual(observed[2], observed[1])
        self.assertGreater(observed[3] - observed[2], 3)

    def test_restore_checks_content_mode_and_nanosecond_mtime(self) -> None:
        left, right = self.root / "left", self.root / "right"
        for directory in (left, right):
            directory.mkdir()
            path = directory / "file"
            path.write_bytes(b"abc")
            path.chmod(0o600)
            os.utime(path, ns=(0, 0))
            os.utime(directory, ns=(0, 0))
        path = right / "file"
        a, b = os.fsencode(left), os.fsencode(right)
        path.write_bytes(b"axc")
        os.utime(path, ns=(0, 0))
        with self.assertRaisesRegex(MeasurementError, "content differs"):
            compare(a, b, lambda: None)
        path.write_bytes(b"abc")
        os.utime(path, ns=(0, 0))
        path.chmod(0o640)
        with self.assertRaisesRegex(MeasurementError, "attributes differ"):
            compare(a, b, lambda: None)
        path.chmod(0o600)
        os.utime(path, ns=(0, 1))
        with self.assertRaisesRegex(MeasurementError, "attributes differ"):
            compare(a, b, lambda: None)

    def test_change_rewrites_exactly_one_percent_of_the_smoke_files(self) -> None:
        exp = self.experiment()
        exp.tree.create()
        source = Path(os.fsdecode(exp.tree.root))
        before = {file: file.read_bytes() for file in source.glob("*/*")}
        exp.tree.change()
        self.assertEqual(sum(file.read_bytes() != content for file, content in before.items()), 1)

    def test_command_timeout_and_mid_command_reserve_failure(self) -> None:
        runner = Runner(dict(os.environ), self.root, lambda: None, 0.1)
        argv = [sys.executable, "-c", "import time; time.sleep(20)"]
        with self.assertRaisesRegex(MeasurementError, "command timed out"):
            runner.execute(argv)
        deadline = time.monotonic() + 0.03

        def reserve() -> None:
            if time.monotonic() >= deadline:
                raise ReserveError("test floor")

        with self.assertRaisesRegex(ReserveError, "test floor"):
            Runner(dict(os.environ), self.root, reserve, 1).execute(argv)

    def test_ignored_hangup_survives_until_command_timeout(self) -> None:
        child_path = self.root / "child"
        with subprocess.Popen(self.command(self.binary("interrupt"), "--command-timeout", "1.5"),
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                              preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_IGN)) as process:
            deadline = time.monotonic() + 5
            while not child_path.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(child_path.exists())
            process.send_signal(signal.SIGHUP)
            _, stderr = process.communicate(timeout=5)
        self.assertEqual(process.returncode, 1, stderr)
        row = json.loads(self.results.read_text().splitlines()[-1])
        self.assertEqual((row["status"], row["reason"]), ("failed", "command timed out"))
        self.assertFalse(Path(f"/proc/{int(child_path.read_text())}").exists())

    def test_s3_failure_reports_state_and_redacts_and_removes_credentials(self) -> None:
        exp = self.experiment("s3")
        service = exp.service
        assert service is not None
        service.created = True
        service.private.mkdir()
        service.home.mkdir()
        secrets = (service.client.access, service.client.secret, "private fixture phrase")
        exp.phrase = secrets[2].encode()
        paths = (service.private / "access", service.private / "secret", service.home / "config.yml")
        for path, value in zip(paths, secrets):
            path.write_text(value)
        exp.runner.stderr_tail = b"x" * 5000 + (" error: " + " ".join(secrets)).encode()
        result = subprocess.CompletedProcess((), 0, b"false true\n")
        with patch.object(service, "owned", return_value="a" * 64), \
                patch.object(service, "call", return_value=result):
            diagnostic = exp.diagnostics()
        self.assertEqual(diagnostic["service_state"], "RustFS running: no; OOM-killed: yes")
        self.assertEqual(len(diagnostic["stderr_tail"]), 4096)
        self.assertRegex(diagnostic["stderr_tail"], r"x error: \[redacted\]\.+ \[redacted\]\.+ \[redacted\]\.+$")
        # However many there are, no part of a cut one is left at the front.
        exp.runner.stderr_tail = (secrets[1].encode() * 200)[-4096 - 256:]
        with patch.object(service, "failure_state", return_value=""):
            tail = exp.diagnostics()["stderr_tail"]
        self.assertRegex(tail, r"^[][redacted.]+$")
        service.remove_credentials()
        self.assertTrue(all(not path.exists() for path in paths))


if __name__ == "__main__":
    repo = SCRIPT.resolve().parent.parent
    target = repo / "target"
    candidates = [target if target.is_dir() else repo,
                  os.environ.get("BACKUP_SCALE_TEST_TMPDIR"), os.environ.get("TMPDIR"),
                  "/tmp", "/var/tmp"]
    for candidate in filter(None, candidates):
        try:
            parent = Path(candidate).resolve(strict=True)
            new_path(parent / (".scale-test-probe-" + str(os.getpid())))
            if filesystem(parent) in DISK_FS and os.access(parent, os.W_OK | os.X_OK):
                tempfile.tempdir = str(parent)
                break
        except (OSError, MeasurementError):
            continue
    else:
        sys.exit(print("test-measure-scale: no supported local disk filesystem; skipped "
                       "(set BACKUP_SCALE_TEST_TMPDIR to a trusted directory on disk)"))
    unittest.main()
