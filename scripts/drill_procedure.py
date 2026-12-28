# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
"""Compile the reviewed blocks of docs/recovery.md to argv; never evaluate shell text."""

from __future__ import annotations

import hashlib
import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass

# The page with the procedure, from the root of the repository.
PROCEDURE = "docs/recovery.md"
BIN = "/usr/local/bin/backup"
CONFIGURED = (BIN, "-c", "{CONFIG}")
GRAMMAR = {
    "archive-digest": ("sha256sum", "--", "{ARCHIVE}"),
    "checksums": ("sha256sum", "--check", "--ignore-missing", "SHA256SUMS"),
    "extract": ("tar", "-xzf", "{ARCHIVE}"),
    "install": ("install", "-m", "0755", "{EXTRACTED_BINARY}", BIN),
    "version": (BIN, "--version"),
    "s3-host": (),
    "recover": (*CONFIGURED, "recover", "{NAME}", "--from", "{ADDRESS}"),
    "recover-recipient": (*CONFIGURED, "recover", "{NAME}", "--from", "{ADDRESS}", "--reference", "{REFERENCE}"),
    "verify": (*CONFIGURED, "verify", "{NAME}"),
    "verify-deep": (*CONFIGURED, "verify", "{NAME}", "--deep"),
    "restore": (*CONFIGURED, "restore", "{NAME}", "--version", "{VERSION}", "--into", "{OUTPUT}"),
    "show": (*CONFIGURED, "show", "{NAME}"),
    "place": ("cp", "-aT", "--", "{RESTORED_SOURCE}", "{SOURCE}"),
    "first-run": (*CONFIGURED, "run", "{NAME}"),
    "verify-published": (*CONFIGURED, "verify", "{NAME}"),
}
S3_HOST = (
    'hosts:\n  "{HOST}":\n    endpoint: "{ENDPOINT}"\n    region: "{REGION}"\n'
    '    access_key: "{ACCESS_KEY}"\n    secret_key: "{SECRET_KEY}"\n'
)
SLOT = re.compile(r"\{([A-Z_]+)\}")
REL = r"[A-Za-z0-9][A-Za-z0-9._-]*"
PART = r"[A-Za-z0-9_-][A-Za-z0-9._-]*"
ABS = rf"(?:/{PART})+"
INDENTED_CODE = re.compile(
    r"^(?:[ \t]*>[ \t]?)*(?: {4}| {0,3}\t|\s*(?:[-+*]|\d{1,9}[.)]) {5})\s*\S"
)
TYPES = {
    "ARCHIVE": REL + r"\.tar\.gz",
    "EXTRACTED_BINARY": REL + r"/backup",
    "NAME": r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}",
    "ADDRESS": ABS + rf"|s3://{PART}(?:/{PART})+",
    "REFERENCE": r"backup-ref-[a-f0-9]{104}",
    "VERSION": r"[1-9][0-9]{0,18}",
    "OUTPUT": ABS,
    "RESTORED_SOURCE": ABS,
    "SOURCE": ABS,
    "CONFIG": ABS,
}


class ProcedureError(ValueError):
    """The procedure is not the reviewed recipe."""


@dataclass(frozen=True)
class Block:
    argv: tuple[str, ...]
    digest: str
    data: str = ""

    def expand(self, values: Mapping[str, str]) -> tuple[str, ...]:
        args = []
        for token in self.argv:
            slot = SLOT.fullmatch(token)
            if slot:
                name = slot[1]
                value = values.get(name, "")
                if not re.fullmatch(TYPES[name], value):
                    raise ProcedureError(f"invalid {name}")
                args.append(value)
            else:
                args.append(token)
        return tuple(args)

    def s3_config(self, values: Mapping[str, str]) -> bytes:
        # This block is already pinned to the reviewed YAML grammar. All
        # local values fit the double-quoted scalar without escapes. Secret
        # keys use the base64 alphabet, as at AWS.
        def expand(match: re.Match[str]) -> str:
            value = values.get(match[1], "")
            if not re.fullmatch(r"[A-Za-z0-9:/._+=-]+", value):
                raise ProcedureError(f"invalid S3 host value for {match[1]}")
            return value

        return SLOT.sub(expand, self.data).encode()


def parse(text: str) -> dict[str, Block]:
    lines = text.splitlines(keepends=True)
    heading = "## Recovering on a new machine\n"
    if lines.count(heading) != 1:
        raise ProcedureError("missing or duplicate recovery procedure section")
    start = lines.index(heading) + 1
    end = next((i for i in range(start, len(lines)) if re.match(r"^#{1,2} ", lines[i])),
               len(lines))
    blocks = {}
    keys = iter(GRAMMAR)
    fenced = set()
    for i in range(start, end):
        line = lines[i]
        if "<!-- drill:" not in line:
            if i not in fenced and (re.search(r"`{3,}|~{3,}|<\s*/?\s*(?:pre|code|samp|kbd)\b", line, re.I)
                                    or INDENTED_CODE.match(line)):
                raise ProcedureError("unmarked code block in recovery procedure")
            continue
        name = next(keys, None)
        fence = "yaml" if name == "s3-host" else "bash"
        if name is None or line != f"<!-- drill:{name} -->\n" or lines[i + 1:i + 2] != [f"```{fence}\n"]:
            raise ProcedureError("missing, unknown, duplicate or reordered block")
        try:
            close = lines.index("```\n", i + 2, end)
            body = "".join(lines[i + 2:close])
            tokens = () if name == "s3-host" else tuple(shlex.split(body, comments=False))
        except ValueError:
            raise ProcedureError(f"malformed {name} block") from None
        if name == "s3-host":
            if body != S3_HOST:
                raise ProcedureError("unexpected S3 host data")
        elif (tokens != GRAMMAR[name] or len(body.splitlines()) != 1
              or re.search(r"[$`;|&<>\\]", body)
              or any(f'"{match[0]}"' not in body for match in SLOT.finditer(body))):
            raise ProcedureError(f"unexpected {name} command")
        blocks[name] = Block(tokens, hashlib.sha256(body.encode()).hexdigest(),
                             body if name == "s3-host" else "")
        fenced.update(range(i + 1, close + 1))
    if next(keys, None) is not None:
        raise ProcedureError("missing block")
    return blocks
