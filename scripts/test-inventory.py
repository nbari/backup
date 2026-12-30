#!/usr/bin/env python3
"""List checkout tests and account for every declaration removed since HEAD."""

import argparse
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent
CHANGES = ROOT / "scripts/test-inventory-changes.txt"
TEST = re.compile(
    r"^[ \t]*#\[(?:[\w:]+::)?test(?:\([^\n]*\))?\]\s*"
    r"(?:#\[[^\]]+\]\s*)*"
    r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)\s*\(",
    re.MULTILINE,
)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def doctests(source):
    opened = False
    for line, text in enumerate(source.splitlines(), start=1):
        fence = re.match(r"^\s*//[/!]\s*```(.*)$", text)
        if not fence:
            continue
        if opened:
            opened = False
            continue
        opened = True
        language = fence[1].strip().split(",", 1)[0]
        if language in {"", "rust", "compile_fail", "ignore", "no_run", "should_panic"}:
            yield f"doctest line {line}"


def inventory(paths, read):
    tests = set()
    for path in paths:
        if not path.endswith(".rs"):
            continue
        source = read(path)
        for name in [*TEST.findall(source), *doctests(source)]:
            test = f"{path}::{name}"
            if test in tests:
                raise ValueError(f"Ambiguous test declaration {test}")
            tests.add(test)
    return tests


def changes():
    group = None
    entries = {}
    for line in CHANGES.read_text().splitlines():
        if line.startswith("# "):
            group = line[2:]
        elif line:
            test, tab, reason = line.partition("\t")
            if not tab or not group or not reason or test in entries:
                raise ValueError(f"Invalid test inventory entry {line!r}")
            entries[test] = (group, reason)
    return entries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", default="HEAD")
    args = parser.parse_args()
    old_paths = git("ls-tree", "-r", "--name-only", "-z", args.baseline, "src", "tests")
    new_paths = git("ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "src", "tests")
    before = inventory(
        old_paths.decode().split("\0"),
        lambda path: git("show", f"{args.baseline}:{path}").decode(),
    )
    after = inventory(
        sorted({path for path in new_paths.decode().split("\0") if (ROOT / path).is_file()}),
        lambda path: (ROOT / path).read_text(),
    )
    for label, names in [("Before", before), ("After", after)]:
        print(f"{label} ({len(names)})")
        print(*sorted(names), sep="\n")
        print()

    entries = changes()
    missing = before - after
    valid = True
    for name in sorted(missing - entries.keys()):
        print(f"Unaccounted test: {name}", file=sys.stderr)
        valid = False

    grouped = {}
    for name in sorted(missing & entries.keys()):
        group, reason = entries[name]
        if reason.startswith("-> ") and reason[3:] not in after:
            print(f"Missing successor: {name} {reason}", file=sys.stderr)
            valid = False
        grouped.setdefault(group, []).append((name, reason))
    for group, records in grouped.items():
        print(f"{group} ({len(records)})")
        for name, reason in records:
            print(f"{name}\t{reason}")
        print()
    return 0 if valid else 1


if __name__ == "__main__":
    sys.exit(main())
