# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
"""The private disk guest channel and evidence from reviewed commands."""

from __future__ import annotations

import base64
import json
import os
import re
import select
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from drill_archive import Archive
from drill_procedure import BIN, Block

if TYPE_CHECKING:
    from drill_runtime import Role

NAME = "rehearsal"
CONFIG = "/drill-config"
DISK = "/drill-disk"
SOURCE_MOUNT = "/drill-data"
SOURCE = SOURCE_MOUNT + "/nested/source"
OUT = "/drill-output"
BACKUP = (BIN, "-c", CONFIG)
PYTHON = "/usr/bin/python3"
CHECKER = (PYTHON, "-B", "/drill/drill-manifest.py")
QUESTION = b"Install it? Type yes to continue: "
LIMIT = 2 ** 21


class DrillFailure(Exception):
    """A named drill check failed; never include untrusted command output."""


def require(passed: bool, stage: str) -> None:
    if not passed:
        raise DrillFailure(stage)


def diagnostic(message: str, *, error: bool = False) -> None:
    try:
        print(message, file=sys.stderr if error else sys.stdout, flush=True)
    except (OSError, ValueError):
        # A closed terminal or pipe must not interrupt lifecycle work.
        return


def encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


@dataclass(frozen=True)
class Answer:
    prompt: bytes
    response: bytes = field(repr=False)
    ending: bytes = b""


@dataclass(frozen=True)
class Result:
    status: int
    out: bytes
    err: bytes
    seconds: float

    def ok(self, stage: str) -> bytes:
        require(self.status == 0 and not self.err, f"{stage} rejected (exit {self.status})")
        return self.out


class Session:
    def __init__(self, role: Role) -> None:
        from drill_runtime import Event

        self.role = role
        require(role.receive() is Event.PREFLIGHT, f"{role.role} preflight failed")
        require(not role.pending, "unexpected data after preflight")
        self.pending = bytearray()

    def command(self, argv: tuple[str, ...], *, cwd: str = "/", data: bytes = b"",
                turns: tuple[Answer, ...] = (), tail: bytes = b"", regex: bool = False,
                split: bool = False) -> Result:
        client = self.role.client
        assert client.stdin is not None and client.stdout is not None
        request = json.dumps(dict(argv=argv, action="tty" if turns else "exec",
                                  cwd=cwd, data=encode(data), tail=encode(tail),
                                  pattern=regex, split=split,
                                  turns=[(encode(a.prompt), encode(a.ending), encode(a.response))
                                         for a in turns])).encode() + b"\n"
        require(len(request) <= LIMIT, "private request exceeds size limit")
        end = time.monotonic() + self.role.command_seconds + 70
        pipe = client.stdin.fileno()
        os.set_blocking(pipe, False)
        pending = memoryview(request)
        while pending:
            self.role.run.check_client(self.role.role)
            require(time.monotonic() < end, "private command input timed out")
            if select.select([], [pipe], [], 0.1)[1]:
                pending = pending[os.write(pipe, pending):]
        fd = client.stdout.fileno()
        while b"\n" not in self.pending:
            self.role.run.check_client(self.role.role)
            require(time.monotonic() < end, "private command timed out")
            if not select.select([fd], [], [], 0.1)[0]:
                continue
            block = os.read(fd, 65536)
            require(bool(block) and len(self.pending) + len(block) <= LIMIT,
                    f"{self.role.role} private command response missing or too long")
            self.pending.extend(block)
        line, _, remainder = self.pending.partition(b"\n")
        self.pending = remainder
        reply = json.loads(line)
        return Result(reply["status"], base64.b64decode(reply["out"], validate=True),
                      base64.b64decode(reply["err"], validate=True), reply["seconds"])


class Procedure:
    def __init__(self, blocks: dict[str, Block], archive: Archive, evidence: Path) -> None:
        self.blocks = blocks
        self.archive = archive
        self.evidence = evidence
        self.address = DISK

    def args(self, session: Session, step: str, *, extra: tuple[str, ...] = (),
             **values: str) -> tuple[str, ...]:
        block = self.blocks[step]
        args = block.expand(dict(NAME=NAME, ADDRESS=self.address, CONFIG=CONFIG, SOURCE=SOURCE,
                                 ARCHIVE=self.archive.name, EXTRACTED_BINARY=self.archive.binary,
                                 **values))
        safe = [template if template == "{REFERENCE}" or (template == "{ADDRESS}" and self.address != DISK) else arg
                for template, arg in zip(block.argv, args)] + list(extra)
        with self.evidence.open("a") as log:
            log.write(json.dumps(dict(role=session.role.role, block=step, digest=block.digest,
                                      argv=safe), sort_keys=True) + "\n")
        print(f"procedure {session.role.role} {step} {block.digest} argv {json.dumps(safe)}", flush=True)
        return (*args, *extra)

    def configure_s3(self, session: Session, credentials: bytes, *, origin: tuple[str, str] | None = None) -> None:
        from drill_s3_wire import ENDPOINT, REGION

        access, secret = credentials.decode("ascii").splitlines()
        block = self.blocks["s3-host"]
        endpoint, region = origin or (ENDPOINT, REGION)
        data = block.s3_config(dict(HOST="drill", ENDPOINT=endpoint, REGION=region,
                                    ACCESS_KEY=access, SECRET_KEY=secret))
        session.command((PYTHON, "-Bc",
                         "import os,sys; fd=os.open(os.environ['S3M_HOME']+'/config.yml',"
                         "os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);"
                         "import stat; assert stat.S_IMODE(os.fstat(fd).st_mode)==0o600;"
                         "f=os.fdopen(fd,'wb'); f.write(sys.stdin.buffer.read()); f.close()"),
                        data=data).ok("install private S3 host data")
        print(f"procedure {session.role.role} s3-host {block.digest} configured", flush=True)

    def install(self, session: Session) -> None:
        # Run the checks in the writable extraction directory, with the
        # read-only archive and checksum linked by the guest, not a shell.
        session.command((PYTHON, "-Bc",
                         "import os,sys; [os.symlink('/drill/'+n, '/tmp/'+n) for n in sys.argv[1:]]",
                         self.archive.name, "SHA256SUMS")).ok("prepare installation")
        for step in ("archive-digest", "checksums", "extract", "install", "version"):
            data = session.command(self.args(session, step), cwd="/tmp").ok(step)
            if step == "archive-digest":
                require(data == f"{self.archive.digest}  {self.archive.name}\n".encode(),
                        "guest archive does not match trusted digest")
            if step == "version":
                require(re.fullmatch(rb"backup " + re.escape(self.archive.version.encode())
                                     + rb"(?: \([0-9a-f]+ [0-9-]+\))?\n", data) is not None,
                        "unexpected installed backup version")
        installed = session.command(("sha256sum", "--", BIN)).ok("installed executable")
        require(installed == f"{self.archive.binary_digest}  {BIN}\n".encode(),
                "installed executable differs from the verified archive member")
