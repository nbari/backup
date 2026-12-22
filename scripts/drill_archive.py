# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
"""Verify the offline release input against a separately supplied digest."""

import hashlib
import re
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO


class ArchiveError(ValueError):
    """An archive or its checksum is not the authorized release input."""


@dataclass(frozen=True)
class Archive:
    name: str
    version: str
    digest: str
    binary: str
    binary_digest: str


def sha256(stream: BinaryIO) -> str:
    digest = hashlib.sha256()
    while data := stream.read(65536):
        digest.update(data)
    return digest.hexdigest()


def verify(archive: Path, checksums: Path, trusted: str) -> Archive:
    name = archive.name
    match = re.fullmatch(r"backup-([0-9]+\.[0-9]+\.[0-9]+)-x86_64-unknown-linux-musl\.tar\.gz", name)
    if match is None or not re.fullmatch(r"[0-9a-f]{64}", trusted):
        raise ArchiveError("invalid archive name or trusted digest")
    with archive.open("rb") as source:
        if sha256(source) != trusted:
            raise ArchiveError("archive differs from the independently trusted digest")
        rows = checksums.read_text("ascii").splitlines()
        if [row for row in rows if row.endswith("  " + name)] != [f"{trusted}  {name}"]:
            raise ArchiveError("no exact matching archive entry in SHA256SUMS")
        if any(not re.fullmatch(r"[a-f0-9]{64}  [A-Za-z0-9][A-Za-z0-9._-]*", row) for row in rows):
            raise ArchiveError("invalid SHA256SUMS row")
        source.seek(0)
        directory = name.removesuffix(".tar.gz")
        binary = directory + "/backup"
        with tarfile.open(fileobj=source, mode="r:gz") as bundle:
            top, member, *extra = bundle.getmembers()
            if (extra or top.name != directory or not top.isdir() or member.name != binary
                    or not member.isreg() or not 0 < member.size < 32 * 2 ** 20):
                raise ArchiveError("unexpected archive member")
            stream = bundle.extractfile(member)
            if stream is None:
                raise ArchiveError("could not read archived executable")
            binary_digest = sha256(stream)
    return Archive(name, match[1], trusted, binary, binary_digest)
