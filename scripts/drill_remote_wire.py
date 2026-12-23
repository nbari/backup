"""Bucket-scoped S3 observations and deletes for the remote drill."""

from __future__ import annotations

import hashlib
import http.client
import os
import re
import ssl
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote

from drill_disk_session import DrillFailure, require
from drill_remote_profile import KEYS, Profile
from drill_remote_relay import Relay
from drill_s3_client import Client, xml
from drill_s3_wire import signed_headers


def checked_xml(body: bytes, tag: str):
    require(b"<!" not in body, "unexpected declaration in S3 proof")
    try:
        return xml(body, tag)
    except ET.ParseError:
        raise DrillFailure("malformed S3 proof XML") from None


def check_profile(kind: str, versioning: tuple[int, bytes], lock: tuple[int, bytes]) -> None:
    if kind == "r2":
        for status, body in (versioning, lock):
            require(status == 403, "R2 bucket proof needs checked access denials")
            fields = checked_xml(body, "Error")
            require([row.text for row in fields.findall("Code")] == ["AccessDenied"]
                    and all(row.tag in {"Code", "Message", "Resource", "RequestId", "HostId", "BucketName"}
                            and not len(row) for row in fields),
                    "R2 bucket proof needs checked access denials")
        return
    status, version = versioning
    require(status == 200, "cannot prove AWS versioning")
    version = checked_xml(version, "VersioningConfiguration")
    require([row.text for row in version.findall("Status")] == ["Enabled"]
            and [row.text for row in version.findall("MfaDelete")] in ([], ["Disabled"])
            and all(row.tag in {"Status", "MfaDelete"} and not len(row) for row in version),
            "AWS needs Enabled versioning and MFA Delete absent or disabled")
    status, body = lock
    if kind == "rehearsal":
        from drill_s3_client import local_profile
        local_profile((200, b"<VersioningConfiguration/>"), lock)
        return
    require(status == 200, "cannot prove AWS Object Lock")
    document = checked_xml(body, "ObjectLockConfiguration")
    require([(row.tag, row.text, len(row)) for row in document] == [("ObjectLockEnabled", "Enabled", 0)],
            "AWS needs Object Lock enabled with no default retention")


@dataclass(frozen=True, slots=True)
class Version:
    name: str
    version_id: str = field(repr=False)
    marker: bool
    latest: bool


def verified_context() -> ssl.SSLContext:
    require(not {"SSL_CERT_FILE", "SSL_CERT_DIR"} & os.environ.keys(),
            "remote TLS forbids SSL_CERT_FILE and SSL_CERT_DIR")
    try:
        paths = ssl.get_default_verify_paths()
        context = ssl.create_default_context(
            cafile=paths.cafile if paths.cafile and Path(paths.cafile).is_file() else None,
            capath=paths.capath if paths.capath and Path(paths.capath).is_dir() else None,
        )
        # OpenSSL loads hashed certificate directories lazily. Load one
        # usable anchor now if there was no bundle or platform trust store.
        if not context.cert_store_stats()["x509_ca"] and paths.capath:
            for certificate in Path(paths.capath).glob("*"):
                if not re.fullmatch(r"[0-9a-f]{8}\.[0-9]+", certificate.name):
                    continue
                try:
                    context.load_verify_locations(cafile=str(certificate))
                except OSError:
                    continue
                if context.cert_store_stats()["x509_ca"]:
                    break
        require(context.cert_store_stats()["x509_ca"] > 0, "remote TLS trust store has no usable CA")
        require(context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname,
                "remote TLS certificate and hostname verification are required")
        return context
    except OSError:
        raise DrillFailure("remote TLS trust store could not be loaded") from None


class RemoteClient(Client):
    page_xml = staticmethod(checked_xml)

    def __init__(self, relay: Relay, profile: Profile, credentials: bytes, root: str, *,
                 tls: ssl.SSLContext, cleanup: bool, check_interrupted: Callable[[], None]):
        require(KEYS.fullmatch(credentials) is not None, "invalid private remote credentials")
        self.access, self.secret = credentials.decode("ascii").splitlines()
        self.relay, self.approval, self.cleanup = relay, profile, cleanup
        self.bucket, self.prefix = profile.bucket, root
        self.tls = tls
        self.check_interrupted = check_interrupted

    def request(self, method: str, *, key: str = "", query: dict[str, str] | None = None,
                service: bool = False, headers: dict[str, str] | None = None,
                body: bytes = b"") -> tuple[int, bytes]:
        self.check_interrupted()
        query = query or {}
        require(not service and method in {"GET", "PUT", "POST", "DELETE"},
                "remote requests must be bucket scoped")
        require(not self.cleanup or method in {"GET", "DELETE"}, "remote cleanup cannot create objects")
        if not key:
            settings = {"object-lock", "versioning"}
            lists = {"list-type", "uploads", "versions"}
            require(method == "GET" and len(query.keys() & (settings | lists)) == 1,
                    "remote bucket mutation or unsupported read")
            if query.keys() & lists:
                require(query.get("prefix") == self.prefix, "unowned remote listing")
            else:
                require(set(query) <= settings, "unsupported remote bucket settings read")
        else:
            require(self.owns(key), "object is outside the recorded S3 prefix")
            if method == "DELETE":
                allowed = ({"uploadId"}, {"versionId"}) if self.approval.kind == "aws" else (
                    {"uploadId"}, set(),
                )
                require(set(query) in allowed and all(query.values()), "remote delete is not qualified")
        target = "/" + self.bucket + ("/" + quote(key, safe="/") if key else "")
        if query:
            encoded = sorted((quote(name, safe=""), quote(value, safe="")) for name, value in query.items())
            target += "?" + "&".join(f"{name}={value}" for name, value in encoded)
        host = self.approval.host
        signed = signed_headers(method, target, host, self.approval.region,
                                self.access, self.secret, headers or {}, body)
        self.relay.budget.charge("own_requests", 1, cleanup=self.cleanup)
        try:
            with self.relay.local(cleanup=self.cleanup) as stream:
                with self.tls.wrap_socket(stream, server_hostname=host) as tls:
                    conn = http.client.HTTPConnection(host, 443, timeout=20)
                    conn.sock = tls
                    conn.auto_open = False
                    try:
                        conn.request(method, target, body=body, headers=signed)
                        reply = conn.getresponse()
                        require(reply.getheader("x-amz-delete-marker") is None
                                or (self.approval.kind == "aws" and method == "DELETE" and "versionId" in query),
                                "unexpected delete marker signal")
                        if self.approval.kind == "r2" and method == "DELETE":
                            require(reply.getheader("x-amz-version-id") is None, "R2 delete returned a version")
                        response = reply.read((1 << 20) + 1)
                        require(len(response) <= 1 << 20, "remote response exceeds evidence limit")
                        self.check_interrupted()
                        return reply.status, response
                    finally:
                        conn.close()
        except ssl.SSLCertVerificationError:
            raise DrillFailure("remote TLS certificate or hostname could not be verified") from None
        except (OSError, http.client.HTTPException):
            self.check_interrupted()
            self.relay.budget.check_traffic(cleanup=self.cleanup)
            raise DrillFailure("remote request did not complete") from None

    def profile(self) -> None:
        check_profile(self.approval.kind, self.request("GET", query={"versioning": ""}),
                      self.request("GET", query={"object-lock": ""}))

    def history(self) -> list[Version]:
        return history(self)

    def pages(self, kind, query, cursors):
        common = {"Name", "Bucket", "Prefix", "IsTruncated", "Delimiter", "EncodingType", "CommonPrefixes"}
        specific = {
            "ListBucketResult": {"Contents", "KeyCount", "MaxKeys", "ContinuationToken",
                                 "NextContinuationToken", "StartAfter"},
            "ListMultipartUploadsResult": {"Upload", "MaxUploads", "KeyMarker", "UploadIdMarker",
                                           "NextKeyMarker", "NextUploadIdMarker"},
            "ListVersionsResult": {"Version", "DeleteMarker", "MaxKeys", "KeyMarker", "VersionIdMarker",
                                   "NextKeyMarker", "NextVersionIdMarker"},
        }[kind]
        for page in super().pages(kind, query, cursors):
            require(all(row.tag in common | specific for row in page), "unknown remote listing field")
            require(not page.findtext("Delimiter") and not page.findtext("EncodingType"),
                    "remote listing changed encoding or grouping")
            marker = page.findtext("NextKeyMarker")
            require(not marker or self.owns(marker), "remote listing escaped its owned cursor scope")
            yield page


def history(client: Client) -> list[Version]:
    entries = []
    ids = set()
    for page in client.pages("ListVersionsResult", {"versions": "", "prefix": client.prefix},
                             (("NextKeyMarker", "key-marker"), ("NextVersionIdMarker", "version-id-marker"))):
        require(page.find("CommonPrefixes") is None, "hidden remote version listing prefix")
        for row in page:
            if row.tag not in {"Version", "DeleteMarker"}:
                require(row.tag in {"Name", "Prefix", "KeyMarker", "VersionIdMarker",
                                    "NextKeyMarker", "NextVersionIdMarker", "MaxKeys", "IsTruncated",
                                    "EncodingType", "Delimiter"} and not len(row),
                        "unexpected remote version listing field")
                continue
            name, identity, latest = (row.findtext(tag, "") for tag in ("Key", "VersionId", "IsLatest"))
            require(all(len(row.findall(tag)) == 1 for tag in ("Key", "VersionId", "IsLatest"))
                    and client.owns(name) and identity not in {"", "null"} and len(identity) <= 1024
                    and all(32 < ord(ch) < 127 for ch in identity) and latest in {"true", "false"}
                    and (name, identity) not in ids, "ambiguous remote version history")
            ids.add((name, identity))
            entries.append(Version(name, identity, row.tag == "DeleteMarker", latest == "true"))
    return entries


def pinned_history(entries: list[Version], objects: dict,
                   probes: dict[str, list[str]]) -> tuple[dict[str, str], dict[str, list[str]]]:
    grouped: dict[str, list[Version]] = {}
    for row in entries:
        grouped.setdefault(row.name, []).append(row)
    present = set()
    proof = {}
    observed = {}
    for name, versions in grouped.items():
        latest = [row for row in versions if row.latest]
        require(len(latest) == 1, "remote version history has no unique latest entry")
        if not latest[0].marker:
            present.add(name)
        if name in probes or latest[0].marker:
            require(re.fullmatch(r"b[a-f0-9]{32}/\.tmp/probe-[a-f0-9]{32}", name) is not None,
                    "unexpected AWS delete marker name")
            # Latest changes when one member of the pair expires; the
            # version ID and its kind must not change.
            fingerprints = sorted(hashlib.sha256(repr((row.version_id, row.marker)).encode()).hexdigest()
                                  for row in versions)
            if name in probes:
                require(set(fingerprints) <= set(probes[name]),
                        "paused remote probe history gained or changed entries")
                require(len(versions) == 1 or latest[0].marker,
                        "paused remote probe history changed its latest entry")
            else:
                require(sum(row.marker for row in versions) == 1 and len(versions) == 2,
                        "unexpected AWS delete marker or noncurrent version")
            observed[name] = fingerprints
        else:
            require(len(versions) == 1, "unexpected history beneath a current AWS object")
        proof[name] = hashlib.sha256(repr(sorted(
            (row.version_id, row.marker, row.latest) for row in versions)).encode()).hexdigest()
    require(present == set(objects), "AWS version history disagrees with current inventory")
    return proof, observed
