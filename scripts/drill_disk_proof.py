# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
"""Single-destination CLI and disk evidence; no destination writes here."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from drill_disk_session import DISK, NAME, QUESTION, Result, require

DAY_NS = 24 * 60 * 60 * 10**9
CREDIT = "This catalog was recovered and has published nothing at 1 destination(s) since."


@dataclass(frozen=True)
class Tip:
    generation: int
    version: int
    completed: int

    def founder_warning(self, address: str, newer: int | None) -> str:
        if newer is None:
            return ""
        return (f"{address} holds generation {newer}, newer than generation {self.generation}. "
                f"The next run publishes a new writer term from generation {self.generation}, and "
                "later recoveries take that one: the versions only in the newer generations are then "
                f"reached only with `--generation {newer}`. As long as that newer head is there, "
                "prune deletes nothing at that destination and applies no retention rule at any.\n")

    def question(self, address: str = DISK, *, newer: int | None = None) -> bytes:
        return (re.escape(
            f'\nAbout to install the catalog of "{NAME}" from {address}:\n'
            f"  catalog generation {self.generation}, latest version {self.version}, completed ".encode())
            + rb"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} UTC"
            + re.escape(
                f" (by the backup host's clock)\n  completed versions: {self.completed}\n"
                "  other destinations on record: none\n"
                f"{self.founder_warning(address, newer)}"
                "Nothing here proves this is the newest catalog: a destination can show an older one.\n"
                "If you noted a generation while the backup was healthy, recover with --at-least GENERATION.\n"
                .encode() + QUESTION))

    def recovered(self, address: str = DISK, *, newer: int | None = None) -> bytes:
        return (f'Recovered "{NAME}" from {address}: version {self.version} is its latest, as published '
                f"there (generation {self.generation}).\n"
                f"{address} holds all chunks of version {self.version}.\n"
                f"{self.founder_warning(address, newer)}"
                f"Destinations on record:\n  {address}\n"
                "Stop the scheduled runs of the former host before this backup is run or repaired "
                f"here: a backup has one writer. Then run `backup verify {NAME}` (with --deep to read "
                "all chunks) before relying on the other destinations.\n").encode()


def verify_report(result: Result, tip: Tip, packs: int, *, reason: str, deep: bool, address: str = DISK) -> None:
    if reason == CREDIT:
        detail = (f"{CREDIT} The newest catalog head there is the one the recovery adopted. "
                  f"`backup run {NAME}` or `backup verify {NAME} --repair` publishes this catalog "
                  f"there:\n  {address}: this catalog was recovered from generation {tip.generation} "
                  f"and has published nothing there since; the newest head there, generation "
                  f"{tip.generation}, is the one on record\n")
    else:
        require(reason == "", "unexpected verify contract")
        detail = ""
    out = (f'Checked {packs} recorded pack copy(ies) across 1 destination(s) for "{NAME}".\n'
           f"{detail}Catalog heads:\n  {address}: generation {tip.generation} "
           f"(version {tip.version}), as on record\n")
    error = (f"Error: {reason}\nRun `backup verify {NAME} --repair"
             f"{' --deep' if deep else ''}` to repair the destination(s).\n") if reason else ""
    code_line = rb"Catalog code backup-catalog-%d-(?:[a-z2-7]{4}-){13}[a-z2-7]{4} \(%s\)\n" % (
        tip.generation, re.escape(address.encode()))
    if reason == CREDIT:
        error = (f"Warning: {address}: no confirmed catalog code. Keep the last code you recorded "
                 "and run the backup again.\n" + error)
    expected_out = re.escape(out.encode()) + (b"" if reason == CREDIT else code_line)
    require(packs > 0 and re.fullmatch(expected_out, result.out) is not None
            and result.status == int(bool(reason)) and result.err == error.encode(),
            "verify output differs from its sole expected deficiency and exact head/pack counts"
            if reason else "published verify did not pass with the exact head and pack counts")


def inventory(root: Path) -> dict[str, list[int | str]]:
    seen = {}
    require(len(list(root.iterdir())) == 1, "destination does not hold exactly one namespace")
    for parent, dirs, files in os.walk(root, onerror=_walk_error):
        for name in dirs + files:
            path = Path(parent, name)
            info = path.lstat()
            if name in dirs:
                require(stat.S_ISDIR(info.st_mode), "unexpected non-directory in destination")
            else:
                require(stat.S_ISREG(info.st_mode), "unexpected non-file object in destination")
                with path.open("rb") as stream:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
                seen[str(path.relative_to(root))] = [info.st_size, info.st_mtime_ns, digest]
    return seen


def _walk_error(error: OSError) -> None:
    raise error


def heads(objects: dict[str, list[int | str]]) -> dict[int, str]:
    result = {}
    for name in objects:
        if "/heads/" in name:
            match = re.fullmatch(r"([0-9]{10})-[0-9a-f]{16}/([0-9]{20})", name.split("/heads/", 1)[1])
            require(match is not None, "unexpected head name")
            term, generation = map(int, match.groups())
            require(0 < term < 2**32 and 0 < generation <= 2**62 and generation not in result,
                    "out-of-range or ambiguous drill head")
            result[generation] = name
    return result


def packs(objects: dict[str, list[int | str]]) -> int:
    return sum("/packs/" in name for name in objects)


def handoff_term(objects: dict, before: int, after: int, *, founder: bool) -> None:
    locations = heads(objects)
    require(before in locations and after in locations, "handoff publication history is incomplete")
    old, new = (locations[g].rsplit("/", 2)[-2] for g in (before, after))
    if founder:
        require(int(new[:10]) == int(old[:10]) + 1 and new[11:] != old[11:],
                "founder handoff did not publish a fresh writer term")
    else:
        require(new == old, "co-owner handoff changed the writer term")


def swept_objects(before: dict[str, list[int | str]], after: dict[str, list[int | str]],
                  witnesses: dict[str, int], count: int, *, probe_root: str | None) -> list[str]:
    gone = before.keys() - after.keys()
    added = after.keys() - before.keys()
    require(not added or (probe_root is not None and len(added) == 1
                          and re.fullmatch(re.escape(probe_root) + r"/\.tmp/probe-[0-9a-f]{32}",
                                           next(iter(added))) is not None),
            "sweep added unexpected objects")
    require(witnesses.keys() <= gone and len(gone) == count
            and all(before[name] == after[name] for name in before.keys() & after.keys())
            and heads(after) == heads(before),
            "sweep counts, obsolete objects or retained heads differ")
    return sorted(gone)


def retained_heads(before: set[int], remaining: set[int], tip: Tip, summary: dict[str, int]) -> None:
    require(min(before) not in remaining and len(remaining) == summary["witnesses"] == 2
            and max(remaining) > tip.generation and len(before - remaining) == summary["heads"],
            "removed or retained head inventory differs from prune evidence")


def scan_report(text: str, expected_files: int) -> int:
    counts = re.findall(r"^Scanned ([0-9]+) files \([0-9]+ read, the others unchanged\)\.$",
                        text, re.MULTILINE)
    require(expected_files > 0 and counts == [str(expected_files)]
            and "Skipped" not in text and "changed while" not in text and "Enter " not in text,
            "run did not scan the expected files cleanly (wrong count, skipped entries, torn files or a prompt)")
    return expected_files


def pruned_refusal(result: Result, version: int, output: Path) -> None:
    # Recovery preserves the version allocation floor, so a missing allocated
    # version is still reported as pruned even without the local pruning log.
    expected = (f'Error: Backup "{NAME}" has no version {version}: '
                f'version {version} was removed by prune.\n').encode()
    require(result.status == 1 and not result.out and result.err == expected and not output.exists(),
            f"v{version} was not refused as pruned before output or phrase")


def recovery_refusal(result: Result, expected: bytes) -> None:
    require(not result.out and re.fullmatch(expected, b"\n" + result.err) is not None,
            "recovery was refused for an unexpected reason")


def manifest_named_by(root: Path, name: str) -> str:
    # The manifest hash occupies bytes 50..82 in the public head.
    # Authorization is separately proved by recover/verify, not this parse.
    with (root / name).open("rb") as stream:
        return manifest_from_head(name, stream.read(8957))


def manifest_from_head(name: str, head: bytes) -> str:
    require(len(head) == 8956 and head[:10] == b"backuph\0\x04\x01", "unexpected head framing")
    digest = head[50:82].hex()
    return f"{name.rsplit('/heads/', 1)[0]}/catalog-manifests/{digest[:2]}/{digest}"


def prune_report(result: Result, expired: int, *, sweep: bool, address: str = DISK,
                 allow_empty: bool = False) -> dict:
    report = json.loads(result.ok("prune summary"))
    require(report["schema"] == 2 and report["ok"] is True and report["error"] is None,
            "invalid prune summary")
    summary = report["summary"]
    require(summary["versions"] == expired and summary["retention_pending"] is None
            and summary["selection_deferred"] is False and len(summary["destinations"]) == 1,
            "prune retention differs or was deferred")
    dest = summary["destinations"][0]
    require(dest["label"] == address and not any(dest[key] for key in (
        "canary", "earliest_retry", "deferred_packs", "kept_packs", "locked_heads",
        "foreign_heads", "locked_count", "reasons", "timed", "held", "confirmations",
        "uncertain", "blockers", "waiting_for_heads", "delete_samples",
    )), "prune work was deferred")
    require(allow_empty or dest["catalog" if sweep else "heads"] > 0,
            "no catalog objects swept" if sweep else "no old heads removed")
    return dest
