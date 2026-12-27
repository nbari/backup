#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Measure a release binary on a private Linux disk and/or local RustFS."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import json
import math
import os
import pwd
import signal
import sqlite3
import stat
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

if sys.platform != "linux" or sys.version_info < (3, 11):
    sys.exit("measure-scale: requires Linux and Python 3.11 or newer")

sys.dont_write_bytecode = True

from drill_disk_session import DrillFailure
from drill_terminal import TerminalError
from measure_host import (DISK_FS, Guard, Interrupted, ReserveError, machine, new_path,
                          permitted, refuse_debug, remove_owned)
from measure_process import INTERVAL, Runner
from measure_run import Experiment
from measure_table import table
from measure_tree import DEFAULTS, GIB, SMOKE, MeasurementError, Tree


def selections(args: argparse.Namespace) -> dict[str, tuple[int, ...]]:
    names = args.sets.split(",")
    sizes = SMOKE if args.smoke else DEFAULTS
    if len(set(names)) != len(names) or any(name not in sizes for name in names):
        raise MeasurementError("--sets expects a comma-separated subset of small,large,deep,history")
    selected = {name: sizes[name] for name in names}
    if args.sizes:
        if args.smoke:
            raise MeasurementError("--sizes cannot override --smoke")
        seen = set()
        for pair in args.sizes.split(";"):
            name, sep, values = pair.partition("=")
            if not sep or name not in selected or name in seen:
                raise MeasurementError("--sizes expects SET=N,N[;SET=N,N] for selected sets")
            seen.add(name)
            try:
                points = tuple(sorted(map(int, values.split(","))))
            except ValueError:
                raise MeasurementError("--sizes must contain integer sizes") from None
            maximum = 50 if name == "large" else DEFAULTS[name][-1]
            if (not points or any(not 1 <= size <= maximum for size in points)
                    or len(set(points)) != len(points)
                    or (name == "history" and (points[0] < 3
                        or any(b - a < 2 for a, b in zip(points, points[1:]))))):
                raise MeasurementError("invalid or overlapping size checkpoints")
            selected[name] = points
    return selected


def lingers() -> bool:
    """Whether systemd keeps the user's containers after the last logout."""
    return Path("/var/lib/systemd/linger", pwd.getpwuid(os.geteuid()).pw_name).exists()


def benchmark(args: argparse.Namespace) -> int:
    chosen = selections(args)
    destinations = args.destinations.split(",")
    if not destinations or len(set(destinations)) != len(destinations) or set(destinations) - {"disk", "s3"}:
        raise MeasurementError("--destinations expects disk, s3, or disk,s3")
    if not 0 <= args.seed < 2**64 or args.keep_free < 0:
        raise MeasurementError("need an unsigned 64-bit seed and a nonnegative keep-free value")
    if not 1 <= args.large_files <= 3:
        raise MeasurementError("--large-files must be 1, 2 or 3")
    if not math.isfinite(args.command_timeout) or args.command_timeout <= 0 or args.service_memory <= 0:
        raise MeasurementError("command timeout and service memory must be positive and finite")
    work, results = new_path(args.work), new_path(args.results)
    if results.is_relative_to(work):
        raise MeasurementError("results must be outside the work directory")
    if "s3" in destinations and ":" in str(work):
        raise MeasurementError("RustFS bind paths cannot contain a colon")
    host = machine(work.parent)
    if host["filesystem"] not in DISK_FS:
        raise MeasurementError("work must be on a supported local disk filesystem")
    binary = args.binary.resolve(strict=True)
    if not permitted(binary) or not stat.S_ISREG(binary.stat().st_mode) or not os.access(binary, os.X_OK):
        raise MeasurementError("need an executable binary outside personal backup configuration")
    refuse_debug(binary)
    guard = Guard(work.parent, args.keep_free * GIB)
    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        if signum == signal.SIGHUP and signal.getsignal(signum) == signal.SIG_IGN:
            continue
        signal.signal(signum, guard.signal)
    guard.check()
    with binary.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    guard.check()
    if "s3" in destinations and not lingers():
        print("measure-scale: lingering is off or unknown: RustFS stops when your last session "
              "on this machine ends; keep one open, or see `loginctl enable-linger`", file=sys.stderr)
    work.mkdir(mode=0o700)
    identity = work.lstat()
    failed = False
    left = []
    kept = False
    try:
        initial = Runner({"PATH": os.defpath, "HOME": str(work), "XDG_CONFIG_HOME": str(work),
                          "S3M_HOME": str(work / "s3m"), "TMPDIR": str(work), "LC_ALL": "C"},
                         work, guard.check, args.command_timeout)
        _, version = initial.execute([str(binary), "--version"], capture=True)
        version = version.decode("ascii").strip()
        if not version.startswith("backup ") or "\n" in version:
            raise MeasurementError("binary did not report a backup version")
        self_check = initial.self_check()
        with results.open("x", encoding="utf-8", buffering=1) as stream:
            def emit(data: dict) -> None:
                stream.write(json.dumps(data, allow_nan=False) + "\n")

            emit({"type": "header", "schema": 1, "version": version, "sha256": digest, "machine": host,
                  "sample_interval_seconds": INTERVAL, "self_check": self_check, "seed": args.seed,
                  "settings": {"sets": chosen, "destinations": destinations, "smoke": args.smoke,
                               "large_files": args.large_files,
                               "keep_free_gib": args.keep_free, "keep": args.keep,
                               "command_timeout_seconds": args.command_timeout,
                               "service_memory_gib": args.service_memory}})
            for kind, sizes in chosen.items():
                for destination in destinations:
                    groups = (sizes,) if kind == "history" else tuple((size,) for size in sizes)
                    for group in groups:
                        root = work / f"{kind}-{group[0]}-{destination}"
                        tree = Tree(os.fsencode(root / "source"), kind, group[0], args.seed,
                                    args.smoke, guard.check, args.large_files)
                        experiment = Experiment(binary, root, guard, tree, destination, emit,
                                                timeout=args.command_timeout,
                                                service_memory=args.service_memory, keep=args.keep)
                        success = False
                        root.mkdir()
                        item_identity = root.lstat()
                        try:
                            experiment.drive(group)
                            success = True
                        except (MeasurementError, OSError, sqlite3.Error, DrillFailure, TerminalError,
                                http.client.HTTPException, ET.ParseError) as error:
                            reason = (str(error) if isinstance(error, (MeasurementError, DrillFailure, TerminalError))
                                      else type(error).__name__)
                            status = "not_measured" if isinstance(error, (ReserveError, Interrupted)) else "failed"
                            diagnostic = experiment.diagnostics()
                            emit(experiment.row() | {"status": status, "reason": reason} | diagnostic)
                            print(f"{kind}/{destination}/{experiment.stage}: {reason}", file=sys.stderr)
                            if diagnostic.get("service_state"):
                                print(diagnostic["service_state"], file=sys.stderr)
                            if diagnostic["stderr_tail"]:
                                print(f"command stderr: {diagnostic['stderr_tail']!r}", file=sys.stderr)
                            failed = True
                            if isinstance(error, Interrupted):
                                raise
                        finally:
                            if experiment.service:
                                reason = ""
                                try:
                                    experiment.service.close()
                                except (MeasurementError, OSError):
                                    left.append((experiment.service.name, root))
                                    reason = ("could not prove the removal of container "
                                              f"{experiment.service.name}; it can still run")
                                if args.keep:
                                    try:
                                        experiment.service.remove_credentials()
                                    except OSError:
                                        reason = "; ".join(filter(None, (
                                            reason, f"could not remove the S3 credential files below {root}")))
                                if reason:
                                    experiment.stage = "cleanup"
                                    failed = True
                                    emit(experiment.row() | {"status": "failed", "reason": reason})
                                    with contextlib.suppress(OSError):
                                        print(f"{kind}/{destination}/cleanup: {reason}", file=sys.stderr)
                            if left and left[-1][1] == root:
                                kept = True
                            elif not args.keep or guard.signum is not None:
                                remove_owned(root, item_identity)
                            else:
                                kept = True
                        if not success:
                            break
            if guard.signum is not None:
                guard.check()
    finally:
        for name, root in left:
            print(f"measure-scale: could not prove the removal of container {name}; "
                  f"left it and {root} in place", file=sys.stderr)
        if not left and (not kept or guard.signum is not None):
            remove_owned(work, identity)
    return int(failed)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    run = actions.add_parser("run", help="measure each selected set at independent destinations",
                             epilog="RustFS stops when your last session ends, unless lingering is on. "
                             "After an unhandled kill, see the cleanup instructions in docs/design/design-64.md.")
    for name in ("binary", "work", "results"):
        run.add_argument("--" + name, type=Path, required=True)
    run.add_argument("--sets", default="small,large,deep,history")
    run.add_argument("--sizes", help="override sizes: SET=N,N[;SET=N,N]; large sizes in GiB per file")
    run.add_argument("--large-files", type=int, default=3, metavar="N",
                     help="files in each large set, 1 to 3 (default: 3)")
    run.add_argument("--destinations", default="disk,s3")
    run.add_argument("--keep-free", type=int, default=60, metavar="GIB")
    run.add_argument("--keep", action="store_true", help="retain fixture data, not containers or credentials")
    run.add_argument("--service-memory", type=int, default=2, metavar="GIB",
                     help="RustFS memory limit in GiB (default: 2)")
    run.add_argument("--command-timeout", type=float, default=21600, metavar="SECONDS",
                     help="time limit per command in seconds (default: 21600)")
    run.add_argument("--smoke", action="store_true", help="use fixed, tiny sizes")
    run.add_argument("--seed", type=int, default=64)
    render = actions.add_parser("table", help="render Markdown tables for JSON Lines results")
    render.add_argument("results", type=Path, nargs="+")
    args = parser.parse_args()
    try:
        if args.action == "table":
            table(args.results)
            return 0
        os.umask(0o077)
        return benchmark(args)
    except Interrupted as error:
        print(f"measure-scale: {error}", file=sys.stderr)
        return 130
    except (MeasurementError, OSError, KeyError, UnicodeError) as error:
        print(f"measure-scale: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
