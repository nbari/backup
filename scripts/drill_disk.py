# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Opt-in disk or local S3 recovery rehearsal, with a natural-age catalog sweep."""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import re
import secrets
import select
import shutil
import stat
import sys
import termios
import time
from contextlib import redirect_stdout
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

import drill_archive
from drill_disk_proof import (
    CREDIT, DAY_NS, RETENTION, Tip, heads, inventory, packs,
    prune_report, retained_heads, swept_objects,
)
from drill_disk_session import BACKUP, NAME, SOURCE, Answer, DrillFailure, Procedure, diagnostic, require
from drill_disk_steps import Disk
from drill_procedure import PROCEDURE, ProcedureError, parse
from drill_remote import Remote
from drill_remote_profile import MAX_REMOTE_MIB, Profile, load_profile
from drill_runtime import GUEST_SCRIPTS, SCRIPTS, Run, execute
from drill_scale import MAX_MIB, Scale
from drill_s3 import S3
from drill_s3_client import xml

DATA_SCRIPTS = ("drill-generate.py", "drill-manifest.py")


@dataclass(frozen=True, slots=True)
class Credentials:
    founder: bytes = field(repr=False)
    recipient: bytes = field(repr=False)
    reference: str = field(repr=False)
    identity: bytes = field(default=b"", repr=False)
    s3: bytes = field(default=b"", repr=False)


def private_answers(prompts: tuple[bytes, ...], *, run: Run | None = None,
                    pipe: int | None = None) -> list[bytes]:
    if pipe is not None:
        require(private_pipe(pipe), "credentials input must be a private pipe")
        with os.fdopen(os.dup(pipe), "rb", buffering=0) as stream:
            answers = []
            for _ in prompts:
                line = bytearray()
                end = time.monotonic() + 90
                while not line.endswith(b"\n"):
                    if run is not None:
                        run.check_active()
                    require(len(line) < 4096 and time.monotonic() < end, "private credential pipe timed out")
                    if select.select([pipe], [], [], 0.1)[0]:
                        char = stream.read(1)
                        require(bool(char), "private credential input ended before an answer")
                        line.extend(char)
                answers.append(bytes(line[:-1]))
            return answers
    terminal_required = ("resume needs a private terminal"
                         if run is not None and not run.remote_record else "credential input needs a private terminal")
    try:
        tty = open("/dev/tty", "r+b", buffering=0)
    except OSError:
        raise DrillFailure(terminal_required) from None
    with tty:
        fd = tty.fileno()
        require(tty.isatty(), terminal_required)
        original = termios.tcgetattr(fd)
        hidden = original.copy()
        hidden[3] = (hidden[3] | termios.ICANON) & ~(termios.ECHO | termios.ECHONL)
        termios.tcsetattr(fd, termios.TCSAFLUSH, hidden)
        try:
            answers = []
            for prompt in prompts:
                tty.write(prompt)
                end = time.monotonic() + 90
                while not select.select([fd], [], [], 0.1)[0]:
                    require(time.monotonic() < end, "private credential input timed out")
                    if run is not None:
                        run.check_active()
                answer = tty.read(4096)
                tty.write(b"\n")
                require(answer.endswith(b"\n"), "resume credential input ended before an answer")
                answers.append(answer.rstrip(b"\r\n"))
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, original)
    return answers


KEY_PROMPTS = (b"S3 access key: ", b"S3 secret key: ")


def private_pipe(fd: int) -> bool:
    if fd <= 2:
        return False
    info = os.fstat(fd)
    return stat.S_ISFIFO(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077


def resume_credentials(run: Run, *, s3: bool = False, pipe: int | None = None) -> Credentials:
    prompts = (b"Founder phrase: ", b"Recipient phrase: ", b"Backup reference: ")
    answers = private_answers(prompts + (KEY_PROMPTS if s3 else ()), run=run, pipe=pipe)
    require(all(re.fullmatch(rb"[a-z]+(?: [a-z]+)*", phrase) for phrase in answers[:2]),
            "invalid resume phrase")
    require(re.fullmatch(rb"backup-ref-[a-f0-9]{104}", answers[2]) is not None,
            "invalid resume reference")
    return Credentials(answers[0], answers[1], answers[2].decode("ascii"),
                       s3=b"\n".join(answers[3:]) + b"\n" if s3 else b"")


def one(pattern: bytes, output: bytes) -> bytes:
    found = re.findall(pattern, output, re.MULTILINE)
    require(len(found) == 1, "private identity output is malformed")
    return found[0]


def credential_pipe(fd: int, credentials: Credentials) -> None:
    # Optional caller-owned private channel, never stdout/stderr or a mount.
    require(fd > 2 and stat.S_ISFIFO(os.fstat(fd).st_mode), "credentials output must be a private pipe")
    with os.fdopen(os.dup(fd), "wb") as stream:
        stream.write(b"\n".join((credentials.founder, credentials.recipient,
                                 credentials.reference.encode(), credentials.identity)) + b"\n" + credentials.s3)


def create(disk: Disk) -> tuple[Credentials, Tip, str]:
    with disk.guest("recipient") as guest:
        output = guest.command((*BACKUP, "-q", "recipient", "--new")).ok("recipient generation")
        recipient = one(rb"^\[ ([a-z ]+) \]$", output)
        identity = one(rb"^(backup-recipient-[a-f0-9]{72})$", output)
    with disk.guest("creator", write=True) as guest:
        disk.generate(guest, 1)
        output = guest.command((*BACKUP, "new", NAME, "-d", SOURCE, "-t", disk.address)).ok("create backup")
        founder = one(rb"^\[ ([a-z ]+) \]$", output)
        require(founder != recipient, "founder and recipient are not distinct")
        disk.manifest("creator-data", 1)
        first = disk.run_version(guest, 1, 1)
        first_objects = disk.inventory()
        first_manifest = disk.named_manifest(heads(first_objects)[first.generation])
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
            f"\nError: Head {first.generation} at {disk.address} has no slot this phrase opens: it was published "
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
        disk.verify(guest, tip, packs(disk.inventory()), deep=True)
    return keys, tip, first_manifest


def recover_and_restore(disk: Disk, role: str, tip: Tip, keys: Credentials,
                        *, retained: bool = False) -> str:
    recipient = role in {"B", "D"}
    phrase = keys.recipient if recipient else keys.founder
    with disk.guest(role) as guest:
        disk.recover(guest, tip, phrase, keys.reference if recipient else "")
        count = packs(disk.inventory())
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
        if role == "C":
            disk.run.resume_writing = True
            disk.run.journal()
        new = disk.run_version(guest, tip.version + 1, tip.completed + 1)
        disk.verify(guest, new, packs(disk.inventory()))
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


def first_pass(disk: Disk, tip: Tip, keys: Credentials, obsolete: str, sources: dict) -> None:
    before = disk.inventory()
    old = min(heads(before))
    if disk.store:
        with disk.store.client() as client:
            client.profile()
    with disk.guest("B", write=True, fresh=False) as guest:
        result = guest.command((*BACKUP, "prune", NAME, "--yes", "--keep-last", "4", "--allow-large", "3", "--json"))
        summary = prune_report(result, 3, sweep=False, address=disk.address)
        after = disk.inventory()
        remaining = heads(after)
        retained_heads(set(heads(before)), set(remaining), tip, summary)
        tip = Tip(max(remaining), 7, 4)
        disk.verify(guest, tip, packs(after))
        disk.pruned(guest, "b")
        disk.restore(guest, tip, 4, keys.recipient, suffix="-survivor")
    with disk.guest("A", key="expired-head") as guest:
        reason = (f"could not read head {old} at {disk.address}: there is no object at its name"
                  if disk.store else
                  f"cannot open {disk.address}/{heads(before)[old]}: No such file or directory (os error 2)")
        disk.recover(guest, Tip(old, 1, 1), keys.founder, extra=("--generation", str(old)),
                     failure=re.escape(f"\nError: {disk.address}: head {old}\n\nCaused by:\n    {reason}\n".encode()))
    require(not (disk.run.path / "expired-head-config" / f"{NAME}.db").exists(),
            "removed head refusal installed a catalog")
    pinned_manifests = {disk.named_manifest(head) for head in remaining.values()}
    require(obsolete in after and obsolete not in pinned_manifests and summary["young"] > 0,
            "no identified young, unpinned manifest")
    young = {name: after[name][1] for name in after if name in before
             and "/catalog-manifests/" in name and name not in pinned_manifests
             and 0 <= time.time_ns() - int(after[name][1]) <= DAY_NS}
    require(obsolete in young, "oldest manifest is not a young unpinned witness")
    remote_pause = {}
    if disk.run.remote is not None:
        started = read_evidence(disk.run, "procedure")["started_at_ns"]
        remote_pause["safe_resume_until_ns"] = disk.run.remote.approval.safe_resume_until(started)
    save_evidence(disk.run.path / "manifests" / "pause.json", dict(
        before=before, after=after, witness=young, tip=asdict(tip),
        binding=store_binding(disk.store) if disk.store else binding(disk.path),
        archive=asdict(disk.procedure.archive), sources=sources, payload_mib=disk.run.scale.mib,
        paused_at_ns=time.time_ns(), simulated_ages=False, **remote_pause,
    ))
    disk.run.keep_pause = True
    print(f"{disk.kind} B prune seconds={result.seconds:.4f} expired=1,2,3 heads_removed={summary['heads']} "
          f"logical_bytes={disk.file_totals(tip.version)[1]} "
          f"retained={','.join(str(n) for n in sorted(remaining))} "
          f"packs_removed={summary['packs']} catalog_swept={summary['catalog']} young={summary['young']} "
          f"identified_young_manifests={len(young)}", flush=True)
    for label, objects in (("before-prune", before), ("after-prune", after)):
        print(f"{disk.kind} inventory {label} objects={len(objects)} "
              f"stored_bytes={sum(row[0] for row in objects.values())}", flush=True)
    if remote_pause:
        assert disk.run.remote is not None
        show_safe_resume(remote_pause["safe_resume_until_ns"], disk.run.remote.approval.expires_at)
    disk.run.pause()


def binding(root: Path) -> list[list[int]]:
    entries = list(root.iterdir())
    require(len(entries) == 1, "destination does not hold exactly one namespace")
    namespace = entries[0]
    return [[info.st_dev, info.st_ino] for info in (root.lstat(), namespace.lstat())]


def store_binding(store: S3 | Remote) -> dict | str:
    if isinstance(store, Remote):
        return store.binding()
    return {key: store.record[key] for key in ("data", "token")}


def resume_inventory(run: Run, expected: dict, original_binding) -> None:
    if run.remote is not None:
        with run.remote.client() as client:
            client.profile()
        require(run.remote.binding() == original_binding and run.remote.inventory(expected=expected) == expected,
                "paused remote binding or inventory changed")
    elif run.store:
        store = S3(run)
        with store.client() as client:
            require(client.buckets() == {store.bucket}, "paused S3 bucket set changed")
            client.profile()
        require(store_binding(store) == original_binding and store.inventory() == expected,
                "paused S3 binding or inventory changed")
    else:
        require(binding(run.path / "disk") == original_binding
                and inventory(run.path / "disk") == expected, "paused disk binding or inventory changed")


def checkpoint(run: Run, name: str, evidence: dict) -> None:
    save_evidence(run.path / "manifests" / f"{name}.json", evidence)
    run.resume_writing = False
    run.journal()


def read_evidence(run: Run, name: str) -> dict:
    try:
        return json.loads((run.path / "manifests" / f"{name}.json").read_bytes())
    except FileNotFoundError:
        return {}


def old_enough(witnesses: dict[str, int], now: int | None = None) -> bool:
    now = time.time_ns() if now is None else now
    return bool(witnesses) and all(now - stamp > DAY_NS for stamp in witnesses.values())


def show_safe_resume(until: int | None, approval_expiry: str) -> None:
    safe = ("no lifecycle cutoff" if until is None else
            dt.datetime.fromtimestamp(until // 10**9, dt.timezone.utc).isoformat())
    diagnostic(f"remote latest safe resume time: {safe}; approval expires at {approval_expiry}")


def authenticate(disk: Disk, keys: Credentials, tip: Tip) -> None:
    # Use ephemeral config/source/output even when retrying a checkpoint.
    for role, phrase, reference in (("A", keys.founder, ""), ("D", keys.recipient, keys.reference)):
        with disk.guest(role, transient=True) as guest:
            try:
                disk.recover(guest, tip, phrase, reference)
            except DrillFailure as error:
                identity = "founder phrase" if role == "A" else "recipient phrase and reference"
                raise DrillFailure(f"paused tip could not be recovered with the {identity}: {error}") from error


def age_evidence(evidence: dict, now: int) -> dict:
    require(type(evidence["simulated_ages"]) is bool, "pause age provenance is missing")
    return dict(age_limit_ns=DAY_NS, measured_wait_ns=now - evidence["paused_at_ns"],
                youngest_witness_age_ns=now - max(evidence["witness"].values()),
                simulated_ages=evidence["simulated_ages"])


def sweep(disk: Disk, evidence: dict) -> None:
    tip = Tip(**evidence["tip"])
    with disk.guest("B", write=True, fresh=False) as guest:
        disk.verify(guest, tip, packs(evidence["after"]))
        now = time.time_ns()
        require(old_enough(evidence["witness"], now), "catalog sweep witnesses are not yet older than 24 hours")
        age = age_evidence(evidence, now)
        disk.run.resume_writing = True
        disk.run.journal()
        result = guest.command((*BACKUP, "prune", NAME, "--yes", "--json"))
        summary = prune_report(result, 0, sweep=True, address=disk.address, allow_empty=True)
    after = disk.inventory()
    if not summary["catalog"] and after == evidence["after"]:
        disk.run.resume_writing = False
        disk.run.journal()
        raise DrillFailure("no catalog objects swept")
    versioned = (disk.kind == "aws"
                 or isinstance(disk.store, S3) and disk.store.versioned_rehearsal)
    probe_root = heads(evidence["after"])[tip.generation].rsplit("/heads/", 1)[0] if versioned else None
    gone = swept_objects(evidence["after"], after, evidence["witness"], summary["catalog"],
                         probe_root=probe_root)
    checkpoint(disk.run, "sweep",
               dict(catalog_swept=summary["catalog"], gone=gone, after=after,
                    seconds=result.seconds, age=age))
    print(f"{disk.kind} B sweep seconds={result.seconds:.4f} catalog_swept={summary['catalog']} "
          f"logical_bytes={disk.file_totals(tip.version)[1]} "
          f"identified_witnesses_gone={len(evidence['witness'])}", flush=True)


def finish(disk: Disk, keys: Credentials, evidence: dict) -> None:
    run = disk.run
    published = read_evidence(run, "c")
    authenticate(disk, keys, Tip(**(published or evidence)["tip"]))
    if not read_evidence(run, "sweep"):
        sweep(disk, evidence)
    if not published:
        run.reset_guest("C")
        tip = Tip(**evidence["tip"])
        disk.gen = tip.generation
        folder = recover_and_restore(disk, "C", tip, keys, retained=True)
        tip = publish(disk, "C", tip, folder)
        after = disk.inventory()
        require(max(heads(after)) == tip.generation, "C publication tip changed")
        checkpoint(run, "c", dict(tip=asdict(tip), after=after))
    else:
        tip = Tip(**published["tip"])
    # D never writes the store. Its partial local tree can always be discarded.
    run.reset_guest("D")
    recover_and_restore(disk, "D", tip, keys, retained=True)
    require(disk.inventory() == read_evidence(run, "c")["after"], "D changed the store")


def multipart_control(store: S3 | Remote, tip: Tip, objects: dict) -> None:
    root = heads(objects)[tip.generation].rsplit("/heads/", 1)[0]
    if isinstance(store, Remote):
        scope = store.roots[-1]
        prefix = scope + root + ("/" if store.kind == "r2" else "/.tmp/")
        connection = store.client(scope)
    else:
        prefix = root + "/.tmp/"
        connection = store.client()
    with connection as client:
        key = prefix + "probe-" + secrets.token_hex(16)
        status, body = client.request("POST", key=key, query={"uploads": ""})
        require(status == 200, "could not start the interrupted multipart probe")
        upload = xml(body, "InitiateMultipartUploadResult").findtext("UploadId")
        # R2 lists an open upload under another ID than it returned here, so
        # only the new key identifies it. The caller's inventory had none open.
        require(bool(upload), "interrupted multipart probe has no upload ID")
        require([name for name, _ in client.uploads()] == [key], "multipart probe was not listed")


def source_digests(recorded: dict | None = None) -> dict:
    paths = {PROCEDURE: SCRIPTS.parent / PROCEDURE}
    for name in ("drill-recovery.sh", *DATA_SCRIPTS):
        paths[name] = SCRIPTS / name
    paths.update((path.name, path) for path in SCRIPTS.glob("drill_*.py") if not path.stem.endswith("_test"))
    if recorded is not None:
        require(PROCEDURE in recorded, "paused with another procedure page: resume with the checkout that paused it")
        for name in (PROCEDURE, *sorted((paths.keys() | recorded.keys()) - {PROCEDURE})):
            require(name in paths and paths[name].is_file()
                    and hashlib.sha256(paths[name].read_bytes()).hexdigest() == recorded.get(name),
                    f"{name} changed since pause")
        return recorded
    return {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in paths.items()}


class Transcript:
    def __init__(self, output, artifact):
        self.output, self.artifact = output, artifact

    def write(self, text):
        self.artifact.write(text)
        return self.output.write(text)

    def flush(self):
        self.artifact.flush()
        self.output.flush()


def report_path(run: Run, path: Path | None) -> Path:
    require(path is not None, "resume requires --report for completion")
    require(bool(path.name), "--report must name a new file")
    try:
        parent = path.absolute().parent.resolve(strict=True)
        require(parent.is_dir(), "--report parent is not a directory")
        require(os.access(parent, os.W_OK | os.X_OK), "--report parent is not writable or searchable")
    except FileNotFoundError:
        raise DrillFailure("--report parent does not exist") from None
    except NotADirectoryError:
        raise DrillFailure("--report parent is not a directory") from None
    except PermissionError:
        raise DrillFailure("--report parent is not searchable") from None
    except (OSError, RuntimeError, ValueError):
        raise DrillFailure("--report parent could not be checked") from None
    output = parent / path.name
    require(not output.is_relative_to(run.path.parent), "--report must be outside the drill state")
    try:
        output.lstat()
    except FileNotFoundError:
        return output
    except OSError:
        raise DrillFailure("--report output could not be checked") from None
    raise DrillFailure("--report already exists")


def completion_report(disk: Disk, path: Path, evidence: dict) -> None:
    def scoped(objects):
        return {name.removeprefix(disk.store.prefix if disk.store else ""): row
                for name, row in objects.items()}

    sweep_record = read_evidence(disk.run, "sweep")
    c = read_evidence(disk.run, "c")
    manifests = disk.manifests
    remote = disk.run.remote
    remote_evidence = (dict(approval_sha256=remote.approval.digest, scope_sha256=remote.binding(),
                            counters_before_teardown=dict(remote.budget.counters),
                            safe_resume_until_ns=evidence["safe_resume_until_ns"]) if remote else {})
    save_evidence(path, dict(
        destination=disk.kind, payload_mib=disk.run.scale.mib, paused_at_ns=evidence["paused_at_ns"],
        finished_at_ns=time.time_ns(),
        **sweep_record["age"],
        archive=evidence["archive"], procedure=read_evidence(disk.run, "procedure"),
        sources=evidence["sources"], paused_tip=evidence["tip"], final_tip=c["tip"],
        inventories={stage: scoped(objects) for stage, objects in (
            ("before_prune", evidence["before"]), ("after_prune", evidence["after"]),
            ("after_sweep", sweep_record["after"]), ("after_c_and_d", c["after"]))},
        witnesses=scoped(evidence["witness"]),
        swept=sorted(scoped(dict.fromkeys(sweep_record["gone"]))),
        sweep_seconds=sweep_record["seconds"], catalog_swept=sweep_record["catalog_swept"],
        transcript=(manifests / "transcript").read_text(),
        commands=[json.loads(line) for line in (manifests / "argv.jsonl").read_text().splitlines()],
        **remote_evidence,
    ))


def main(*, versioned_rehearsal: bool = False) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", choices=("disk", "s3", "aws", "r2"))
    parser.add_argument("--remote-profile", type=Path, metavar="FILE")
    parser.add_argument("--resume", metavar="RUN_ID")
    parser.add_argument("--teardown", metavar="RUN_ID")
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--checksums", type=Path)
    parser.add_argument("--trusted-digest")
    parser.add_argument("--payload-mib", type=int,
                        help=f"random payload in MiB (default 1, maximum {MAX_MIB}; remote {MAX_REMOTE_MIB})")
    parser.add_argument("--report", type=Path, help="new completion report outside drill state (resume)")
    parser.add_argument("--credentials-out-fd", type=int,
                        help="private pipe: phrases, reference, recipient string, then S3 access and secret if used")
    parser.add_argument("--credentials-in-fd", type=int, help="private remote credential input pipe")
    args = parser.parse_args()
    def input_keys(run: Run | None = None) -> bytes:
        return b"\n".join(private_answers(KEY_PROMPTS, run=run, pipe=args.credentials_in_fd)) + b"\n"

    if args.teardown:
        if args.destination or args.payload_mib is not None or args.resume:
            parser.error("teardown uses the recorded destination and payload")

        def check_teardown(run: Run) -> None:
            if args.remote_profile is not None:
                require(run.remote_record, "replacement approval is only for remote teardown")
                replacement = load_profile(args.remote_profile, SCRIPTS.parent)
                recorded = Profile.parse(json.dumps(run.store["remote"]).encode())
                replacement.admit_teardown(recorded)
                run.teardown_approval = replacement

        return execute(lambda _: 0, run_id=args.teardown, teardown=True, remote_keys=input_keys,
                       resume_check=check_teardown)
    remote_requested = args.destination in {"aws", "r2"}
    if versioned_rehearsal and (remote_requested or args.destination != "s3"):
        parser.error("versioned rehearsal requires the private local S3 service")
    if remote_requested != (args.remote_profile is not None):
        parser.error("remote destination and --remote-profile must be supplied together")
    if args.credentials_in_fd is not None and not remote_requested:
        parser.error("--credentials-in-fd is for remote runs")
    if remote_requested and not args.resume:
        if args.credentials_out_fd is None or args.credentials_out_fd <= 2:
            parser.error("remote start needs --credentials-out-fd for the new recovery phrases")
        try:
            if not private_pipe(args.credentials_out_fd):
                parser.error("credentials output must be a private pipe")
            if fcntl.fcntl(args.credentials_out_fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY:
                parser.error("credentials output needs the write end of a private pipe")
        except OSError:
            parser.error("credentials output must be an inherited private pipe")
    if not args.resume and (args.archive is None or args.checksums is None or args.trusted_digest is None):
        parser.error("start requires --archive, --checksums and --trusted-digest")
    try:
        requested = Scale(args.payload_mib) if args.payload_mib is not None else None
    except ValueError as error:
        parser.error(str(error))
    supplied = None
    output = None
    profile = None
    if remote_requested:
        try:
            profile = load_profile(args.remote_profile, SCRIPTS.parent)
            if not args.resume:
                profile.admit(args.destination, (requested or Scale()).mib)
        except DrillFailure as error:
            diagnostic(f"drill: {error}", error=True)
            return 1

    def check_resume(run: Run) -> None:
        nonlocal output
        output = report_path(run, args.report)
        evidence = read_evidence(run, "pause")
        require(bool(evidence), "no durable pause checkpoint; use --teardown")
        require(run.remote_record == remote_requested, "resume must repeat the approved remote selection")
        if run.remote_record:
            assert profile is not None
            require(requested in (None, run.scale), "remote requested size differs from the pause")
            recorded = Profile.parse(json.dumps(run.store["remote"]).encode())
            until = evidence["safe_resume_until_ns"]
            show_safe_resume(until, profile.expires_at)
            require(until is None or time.time_ns() < until,
                    "remote lifecycle safe resume time passed; the pause is kept and --teardown still works")
            profile.admit_resume(recorded, args.destination, run.scale.mib)

    def ready(run: Run) -> bool:
        nonlocal supplied
        evidence = read_evidence(run, "pause")
        source_digests(evidence["sources"])
        store_files = ("drill_remote_guest.py", "drill_s3_wire.py") if run.remote_record else (
            ("drill_s3_wire.py",) if run.store else ())
        for name in (*GUEST_SCRIPTS, *DATA_SCRIPTS, *store_files):
            path = run.path / "inputs" / name
            require(not path.is_symlink() and path.is_file()
                    and hashlib.sha256(path.read_bytes()).hexdigest() == evidence["sources"][name],
                    f"paused copy of {name} changed")
        require(evidence["payload_mib"] == run.scale.mib and requested in (None, run.scale),
                "payload size changed since pause")
        require(shutil.disk_usage(run.path).free >= run.scale.free_bytes(resume=True),
                "insufficient space to finish the rehearsal")
        if run.remote_record:
            if not old_enough(evidence["witness"]):
                return False
            supplied = resume_credentials(run, s3=True, pipe=args.credentials_in_fd)
            run.remote = Remote(run, supplied.s3)
            run.remote.activate()
        elif run.store:
            store = S3(run)
            require(store_binding(store) == evidence["binding"], "paused S3 binding or inventory changed")
            if store.stopped():
                supplied = resume_credentials(run, s3=True)
                store.resume_service(supplied.s3)
        stage = read_evidence(run, "c") or read_evidence(run, "sweep")
        resume_inventory(run, (stage or evidence)["after"], evidence["binding"])
        return old_enough(evidence["witness"])

    def work(run: Run) -> int:
        try:
            page = (SCRIPTS.parent / PROCEDURE).read_bytes()
            revision = hashlib.sha256(page).hexdigest()
            if args.resume:
                evidence = read_evidence(run, "pause")
                blocks = parse(page.decode())
                resumed = drill_archive.Archive(**evidence["archive"])
                try:
                    verified = drill_archive.verify(run.path / "inputs" / resumed.name,
                                                    run.path / "inputs" / "SHA256SUMS", resumed.digest)
                except (OSError, ValueError, EOFError) as error:
                    raise DrillFailure("paused installation inputs changed") from error
                require(resumed == verified, "paused installation inputs changed")
                credentials = supplied or resume_credentials(run)
                assert output is not None
                disk = Disk(run, Procedure(blocks, resumed, run.path / "manifests" / "argv.jsonl"),
                            run.remote or (S3(run) if run.store else None))
                with (disk.manifests / "transcript").open("a") as log, redirect_stdout(Transcript(sys.stdout, log)):
                    finish(disk, credentials, evidence)
                    log.flush()
                    completion_report(disk, output, evidence)
            else:
                run.scale = requested or Scale()
                blocks = parse(page.decode())
                archive = drill_archive.verify(args.archive, args.checksums, args.trusted_digest)
                require(shutil.disk_usage(run.path).free >= run.scale.free_bytes(),
                        "insufficient space for the whole rehearsal")
                run.prepare()
                for name in (("manifests",) if args.destination in {"s3", "aws", "r2"} else ("disk", "manifests")):
                    run.directory(name)
                with (run.path / "manifests" / "transcript").open("x") as log, redirect_stdout(Transcript(sys.stdout, log)):
                    start(run, archive, blocks, revision)
                    log.flush()
                    os.fsync(log.fileno())
            return 0
        except (ProcedureError, drill_archive.ArchiveError) as error:
            raise DrillFailure(str(error)) from error

    def start(run, archive, blocks, revision):
        sources = source_digests()
        print(f"{PROCEDURE} SHA256 {revision}", flush=True)
        print(f"rehearsal version={archive.version} archive_sha256={archive.digest} "
              f"binary_sha256={archive.binary_digest} seed=62 random_mib={run.scale.mib} "
              f"small_files={run.scale.small}", flush=True)
        save_evidence(run.path / "manifests" / "procedure.json", dict(
            procedure_path=PROCEDURE, procedure_sha256=revision, blocks={name: block.digest for name, block in blocks.items()},
            started_at_ns=time.time_ns(), sources=sources,
        ))
        for name in DATA_SCRIPTS:
            shutil.copyfile(SCRIPTS / name, run.path / "inputs" / name)
        shutil.copyfile(args.archive, run.path / "inputs" / archive.name)
        shutil.copyfile(args.checksums, run.path / "inputs" / "SHA256SUMS")
        if profile is not None:
            run.remote_keys = input_keys
            keys = input_keys(run)
            for name in ("drill_remote_guest.py", "drill_s3_wire.py"):
                shutil.copyfile(SCRIPTS / name, run.path / "inputs" / name)
            store = Remote.start(run, profile, keys)
        else:
            store = S3.start(run, versioned_rehearsal=versioned_rehearsal) if args.destination == "s3" else None
        disk = Disk(run, Procedure(blocks, archive, run.path / "manifests" / "argv.jsonl"), store)
        credentials, tip, obsolete = create(disk)
        if args.credentials_out_fd is not None:
            if store and not run.remote_record:
                credentials = replace(credentials, s3=store.credentials())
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
                             (f"\nError: {disk.address}: the newest authenticated catalog there is generation "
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
            if role == "A" and store:
                multipart_control(store, tip, disk.inventory())
            tip = publish(disk, role, tip, folder)
            if role == "A" and store:
                print(f"{disk.kind} A run: interrupted multipart upload listed then aborted", flush=True)
        first_pass(disk, tip, credentials, obsolete, sources)

    return execute(work, run_id=args.resume, resume_check=check_resume if args.resume else None,
                   resume_ready=ready if args.resume else None)


if __name__ == "__main__":
    sys.exit(main())
