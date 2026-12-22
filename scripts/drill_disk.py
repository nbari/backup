# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Opt-in disk recovery rehearsal, with a natural-age catalog sweep."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import select
import shutil
import sys
import termios
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

import drill_archive
from drill_disk_proof import (
    CREDIT, DAY_NS, RETENTION, Tip, heads, inventory, manifest_named_by, packs,
    prune_report, retained_heads,
)
from drill_disk_session import BACKUP, CONFIG, DISK, NAME, SOURCE, Answer, DrillFailure, Procedure, require
from drill_disk_steps import Disk
from drill_procedure import ProcedureError, parse
from drill_runtime import SCRIPTS, Run, execute


@dataclass(frozen=True, slots=True)
class Credentials:
    founder: bytes = field(repr=False)
    recipient: bytes = field(repr=False)
    reference: str = field(repr=False)
    identity: bytes = field(default=b"", repr=False)


def resume_credentials(run: Run) -> Credentials:
    try:
        tty = open("/dev/tty", "r+b", buffering=0)
    except OSError:
        raise DrillFailure("resume needs a private terminal") from None
    with tty:
        fd = tty.fileno()
        require(tty.isatty(), "resume needs a private terminal")
        original = termios.tcgetattr(fd)
        hidden = original.copy()
        hidden[3] = (hidden[3] | termios.ICANON) & ~(termios.ECHO | termios.ECHONL)
        termios.tcsetattr(fd, termios.TCSAFLUSH, hidden)
        try:
            answers = []
            for prompt in (b"Founder phrase: ", b"Recipient phrase: ", b"Backup reference: "):
                tty.write(prompt)
                while not select.select([fd], [], [], 0.1)[0]:
                    run.check_active()
                answer = tty.read(4096)
                tty.write(b"\n")
                require(answer.endswith(b"\n"), "resume credential input ended before an answer")
                answers.append(answer.rstrip(b"\r\n"))
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, original)
    require(all(re.fullmatch(rb"[a-z]+(?: [a-z]+)*", phrase) for phrase in answers[:2]),
            "invalid resume phrase")
    require(re.fullmatch(rb"backup-ref-[a-f0-9]{104}", answers[2]) is not None,
            "invalid resume reference")
    return Credentials(answers[0], answers[1], answers[2].decode("ascii"))


def one(pattern: bytes, output: bytes) -> bytes:
    found = re.findall(pattern, output, re.MULTILINE)
    require(len(found) == 1, "private identity output is malformed")
    return found[0]


def credential_pipe(fd: int, credentials: Credentials) -> None:
    # Optional caller-owned private channel, never stdout/stderr or a mount.
    import stat
    require(fd > 2 and stat.S_ISFIFO(os.fstat(fd).st_mode), "credentials output must be a private pipe")
    with os.fdopen(os.dup(fd), "wb") as stream:
        stream.write(b"\n".join((credentials.founder, credentials.recipient,
                                 credentials.reference.encode(), credentials.identity)) + b"\n")


def create(disk: Disk) -> tuple[Credentials, Tip, str]:
    with disk.guest("recipient") as guest:
        output = guest.command((*BACKUP, "-q", "recipient", "--new")).ok("recipient generation")
        recipient = one(rb"^\[ ([a-z ]+) \]$", output)
        identity = one(rb"^(backup-recipient-[a-f0-9]{72})$", output)
    with disk.guest("creator", write=True) as guest:
        disk.generate(guest, 1)
        output = guest.command((*BACKUP, "new", NAME, "-d", SOURCE, "-t", DISK)).ok("create backup")
        founder = one(rb"^\[ ([a-z ]+) \]$", output)
        require(founder != recipient, "founder and recipient are not distinct")
        disk.manifest("creator-data", 1)
        first = disk.run_version(guest, 1, 1)
        first_objects = inventory(disk.path)
        first_manifest = manifest_named_by(disk.path, heads(first_objects)[first.generation])
        disk.verify(guest, first, packs(first_objects))
        prompt = f'Enter the recovery phrase of an active recipient of "{NAME}" (yours, not the new recipient\'s): '
        guest.command((*BACKUP, "-q", "edit", NAME, "--add-recipient", identity.decode()),
                      turns=(Answer(prompt.encode(), founder),), tail=b"\n").ok("activate recipient")
        state = guest.command((*BACKUP, "edit", NAME)).ok("read active recipient")
        require(identity + b" (active)\n" in state, "recipient was not active")
        reference = one(rb"^  Reference: (backup-ref-[a-f0-9]{104})$", state).decode()
    keys = Credentials(founder, recipient, reference, identity)
    with disk.guest("A", key="oldest-readable") as guest:
        disk.recover(guest, first, founder)
    with disk.guest("recipient", key="before-add-missing-slot") as guest:
        failure = (
            f"\nError: Head {first.generation} at {DISK} has no slot this phrase opens: it was published "
            "before this recipient was added, the recipient was removed, or this phrase is "
            "for a different backup. If the publication predates the add, a successful new "
            "publication there can help; running again will not help with a different backup's phrase\n"
        )
        disk.recover(guest, first, recipient, reference, extra=("--generation", str(first.generation)),
                     failure=re.escape(failure.encode()))
    require(not (disk.run.path / "before-add-missing-slot-config" / f"{NAME}.db").exists(),
            "pre-add recipient refusal installed a catalog")
    with disk.guest("creator", write=True, fresh=False) as guest:
        for v in range(2, 6):
            disk.generate(guest, v)
            disk.manifest("creator-data", v)
            tip = disk.run_version(guest, v, v)
        disk.verify(guest, tip, packs(inventory(disk.path)), deep=True)
    return keys, tip, first_manifest


def recover_and_restore(disk: Disk, role: str, tip: Tip, keys: Credentials,
                        *, retained: bool = False) -> str:
    recipient = role in {"B", "D"}
    phrase = keys.recipient if recipient else keys.founder
    with disk.guest(role) as guest:
        disk.recover(guest, tip, phrase, keys.reference if recipient else "")
        count = packs(inventory(disk.path))
        for deep in (False, True):
            disk.verify(guest, tip, count, reason=RETENTION if retained else CREDIT, deep=deep)
        if retained:
            disk.pruned(guest, role.lower())
        folder = disk.restore(guest, tip, tip.version, phrase)
        disk.restore(guest, tip, 4 if retained else 1, phrase)
        return folder


def publish(disk: Disk, role: str, tip: Tip, folder: str) -> Tip:
    with disk.guest(role, write=True, fresh=False) as guest:
        disk.place(guest, folder, tip.version)
        disk.generate(guest, tip.version + 1)
        disk.manifest(f"{role.lower()}-data", tip.version + 1)
        new = disk.run_version(guest, tip.version + 1, tip.completed + 1)
        disk.verify(guest, new, packs(inventory(disk.path)))
        return new


def save_evidence(path: Path, evidence: dict) -> None:
    with path.open("x") as out:
        json.dump(evidence, out, sort_keys=True)
        out.flush()
        os.fsync(out.fileno())
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def first_pass(disk: Disk, tip: Tip, keys: Credentials, obsolete: str, revision: str) -> None:
    before = inventory(disk.path)
    old = min(heads(before))
    with disk.guest("B", write=True, fresh=False) as guest:
        result = guest.command((*BACKUP, "prune", NAME, "--keep-last", "4", "--json"))
        summary = prune_report(result, 3, sweep=False)
        after = inventory(disk.path)
        remaining = heads(after)
        retained_heads(set(heads(before)), set(remaining), tip, summary)
        tip = Tip(max(remaining), 7, 4)
        disk.verify(guest, tip, packs(after))
        disk.pruned(guest, "b")
        disk.restore(guest, tip, 4, keys.recipient, suffix="-survivor")
    with disk.guest("A", key="expired-head") as guest:
        disk.recover(guest, Tip(old, 1, 1), keys.founder, extra=("--generation", str(old)),
                     failure=re.escape(
                         (f"\nError: {DISK}: head {old}\n\nCaused by:\n"
                          f"    cannot open {DISK}/{heads(before)[old]}: No such file or directory (os error 2)\n"
                          ).encode()))
    require(not (disk.run.path / "expired-head-config" / f"{NAME}.db").exists(),
            "removed head refusal installed a catalog")
    pinned_manifests = {manifest_named_by(disk.path, head) for head in remaining.values()}
    require(obsolete in after and obsolete not in pinned_manifests and summary["young"] > 0,
            "no identified young, unpinned manifest")
    young = {name: after[name][1] for name in after if name in before
             and "/catalog-manifests/" in name and name not in pinned_manifests
             and 0 <= time.time_ns() - int(after[name][1]) <= DAY_NS}
    require(obsolete in young, "oldest manifest is not a young unpinned witness")
    save_evidence(disk.run.path / "manifests" / "pause.json", dict(
        before=before, after=after, witness=young, tip=asdict(tip),
        binding=binding(disk.path), archive=asdict(disk.procedure.archive), revision=revision,
    ))
    print(f"disk B prune seconds={result.seconds:.4f} expired=1,2,3 heads_removed={summary['heads']} "
          f"retained={','.join(str(n) for n in sorted(remaining))} "
          f"packs_removed={summary['packs']} catalog_swept={summary['catalog']} young={summary['young']} "
          f"identified_young_manifests={len(young)}", flush=True)
    for label, objects in (("before-prune", before), ("after-prune", after)):
        print(f"disk inventory {label} objects={len(objects)} "
              f"stored_bytes={sum(row[0] for row in objects.values())}", flush=True)
    disk.run.pause()


def binding(root: Path) -> list[list[int]]:
    entries = list(root.iterdir())
    require(len(entries) == 1, "destination does not hold exactly one namespace")
    namespace = entries[0]
    return [[info.st_dev, info.st_ino] for info in (root.lstat(), namespace.lstat())]


def reached(run: Run) -> bool:
    pause = json.loads((run.path / "manifests" / "pause.json").read_bytes())
    require(binding(run.path / "disk") == pause["binding"]
            and inventory(run.path / "disk") == pause["after"], "paused disk binding or inventory changed")
    return old_enough(pause["witness"])


def old_enough(witnesses: dict[str, int]) -> bool:
    now = time.time_ns()
    return bool(witnesses) and all(now - stamp > DAY_NS for stamp in witnesses.values())


def finish(disk: Disk, keys: Credentials, evidence: dict) -> None:
    tip = Tip(**evidence["tip"])
    # Authenticate the exact paused tip with both identities before B writes.
    # Use ephemeral config/source/output for these probes so failed
    # credentials can be resupplied without reusing a partial catalog.
    for role, phrase, reference in (("A", keys.founder, ""), ("D", keys.recipient, keys.reference)):
        with disk.guest(role, transient=True) as guest:
            try:
                disk.recover(guest, tip, phrase, reference)
            except DrillFailure as error:
                identity = "founder phrase" if role == "A" else "recipient phrase and reference"
                raise DrillFailure(f"paused tip could not be recovered with the {identity}: {error}") from error
    with disk.guest("B", write=True, fresh=False) as guest:
        disk.verify(guest, tip, packs(evidence["after"]))
        result = guest.command((*BACKUP, "prune", NAME, "--json"))
        summary = prune_report(result, 0, sweep=True)
    after = inventory(disk.path)
    gone = evidence["after"].keys() - after.keys()
    require(evidence["witness"].keys() <= gone
            and len(gone) == summary["catalog"] and heads(after) == heads(evidence["after"]),
            "sweep counts, obsolete objects or retained heads differ")
    save_evidence(disk.manifests / "sweep.json",
                  dict(catalog_swept=summary["catalog"], gone=sorted(gone), after=after))
    print(f"disk B sweep seconds={result.seconds:.4f} catalog_swept={summary['catalog']} "
          f"identified_witnesses_gone={len(evidence['witness'])}", flush=True)
    disk.gen = tip.generation
    folder = recover_and_restore(disk, "C", tip, keys, retained=True)
    tip = publish(disk, "C", tip, folder)
    recover_and_restore(disk, "D", tip, keys, retained=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resume", metavar="RUN_ID")
    parser.add_argument("--teardown", metavar="RUN_ID")
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--checksums", type=Path)
    parser.add_argument("--trusted-digest")
    parser.add_argument("--credentials-out-fd", type=int,
                        help="private pipe for the two phrases, reference, and recipient string (one per line)")
    args = parser.parse_args()
    if args.teardown:
        return execute(lambda _: 0, run_id=args.teardown, teardown=True)
    if not args.resume and (args.archive is None or args.checksums is None or args.trusted_digest is None):
        parser.error("start requires --archive, --checksums and --trusted-digest")
    def work(run: Run) -> int:
        try:
            readme = (SCRIPTS.parent / "README.md").read_bytes()
            revision = hashlib.sha256(readme).hexdigest()
            print(f"README SHA256 {revision}", flush=True)
            if args.resume:
                evidence = json.loads((run.path / "manifests" / "pause.json").read_bytes())
                require(evidence["revision"] == revision, "README changed since pause")
                blocks = parse(readme.decode())
                resumed = drill_archive.Archive(**evidence["archive"])
                try:
                    verified = drill_archive.verify(run.path / "inputs" / resumed.name,
                                                    run.path / "inputs" / "SHA256SUMS", resumed.digest)
                except (OSError, ValueError, EOFError) as error:
                    raise DrillFailure("paused installation inputs changed") from error
                require(resumed == verified, "paused installation inputs changed")
                credentials = resume_credentials(run)
                finish(Disk(run, Procedure(blocks, resumed, run.path / "manifests" / "argv.jsonl")),
                       credentials, evidence)
            else:
                blocks = parse(readme.decode())
                archive = drill_archive.verify(args.archive, args.checksums, args.trusted_digest)
                require(shutil.disk_usage(run.path).free >= 256 * 2**20,
                        "insufficient space for the minimum rehearsal")
                print(f"rehearsal version={archive.version} archive_sha256={archive.digest} "
                      f"binary_sha256={archive.binary_digest} seed=62 random_mib=1 small_files=1", flush=True)
                run.prepare()
                for name in ("disk", "manifests"):
                    run.directory(name)
                save_evidence(run.path / "manifests" / "procedure.json", dict(
                    readme_sha256=revision, blocks={name: block.digest for name, block in blocks.items()},
                ))
                for name in ("drill_disk_guest.py", "drill-generate.py", "drill-manifest.py"):
                    shutil.copyfile(SCRIPTS / name, run.path / "inputs" / name)
                shutil.copyfile(args.archive, run.path / "inputs" / archive.name)
                shutil.copyfile(args.checksums, run.path / "inputs" / "SHA256SUMS")
                disk = Disk(run, Procedure(blocks, archive, run.path / "manifests" / "argv.jsonl"))
                credentials, tip, obsolete = create(disk)
                if args.credentials_out_fd is not None:
                    credential_pipe(args.credentials_out_fd, credentials)
                with disk.guest("D", key="creator-tip-recipient") as guest:
                    disk.recover(guest, tip, credentials.recipient, credentials.reference)
                with disk.guest("A", key="founder-reference-floor") as guest:
                    disk.recover(guest, tip, credentials.founder, credentials.reference,
                                 extra=("--at-least", str(tip.generation)), floor=True)
                with disk.guest("A", key="unreachable-floor") as guest:
                    least = tip.generation + 1
                    disk.recover(guest, tip, credentials.founder, extra=("--at-least", str(least)),
                                 failure=re.escape(
                                     (f"\nError: {DISK}: the newest authenticated catalog there is generation "
                                      f"{tip.generation}, below generation {least} given with --at-least: "
                                      "the destination was rolled back, or that catalog was never published "
                                      "there. Nothing was installed\n").encode()))
                require(not (run.path / "unreachable-floor-config" / f"{NAME}.db").exists(),
                        "unreachable floor installed a catalog")
                with disk.guest("A", key="wrong-generation") as guest:
                    disk.wrong_generation(guest, tip, credentials.founder)
                require(not (run.path / "wrong-generation-config" / f"{NAME}.db").exists(),
                        "wrong generation installed a catalog")
                print("mutation refused: wrong generation at confirmation; nothing installed", flush=True)
                for role in ("A", "B"):
                    folder = recover_and_restore(disk, role, tip, credentials)
                    tip = publish(disk, role, tip, folder)
                first_pass(disk, tip, credentials, obsolete, revision)
            return 0
        except (ProcedureError, drill_archive.ArchiveError) as error:
            raise DrillFailure(str(error)) from error

    return execute(work, run_id=args.resume, resume_ready=reached if args.resume else None)


if __name__ == "__main__":
    sys.exit(main())
