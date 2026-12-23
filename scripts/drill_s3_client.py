"""Independent loopback S3 client used for rehearsal evidence and cleanup."""

from __future__ import annotations

import base64
import datetime
import json
import re
import secrets
import string
import xml.etree.ElementTree as ET
from urllib.parse import quote, urlencode

from drill_disk_session import PYTHON, Session, require

XMLNS = "{http://s3.amazonaws.com/doc/2006-03-01/}"
KEY = re.compile(r"[A-Za-z0-9._/-]+")
SECRET = re.compile(rb"[A-Z0-9]{20}\n[A-Za-z0-9+/]{40}\n")


def new_credentials() -> bytes:
    # Shaped like AWS keys. Every rehearsal carries both characters that a
    # hexadecimal secret would never show to the configuration and guests.
    access = "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(20))
    secret = base64.b64encode(secrets.token_bytes(30)).decode("ascii")[:38]
    return f"{access}\n{secret[:19]}+/{secret[19:]}\n".encode()


def xml(body: bytes, tag: str) -> ET.Element:
    root = ET.fromstring(body)
    require(root.tag in {tag, XMLNS + tag}, "unexpected S3 XML response")
    for row in root.iter():
        row.tag = row.tag.removeprefix(XMLNS)
    return root


def local_profile(versioning: tuple[int, bytes], lock: tuple[int, bytes]) -> None:
    status, body = versioning
    require(status == 200 and not len(xml(body, "VersioningConfiguration")),
            "S3 bucket is not proved never-versioned with MFA Delete absent")
    status, body = lock
    require((status == 404 and xml(body, "Error").findtext("Code") in
             {"ObjectLockConfigurationNotFoundError", "NoSuchObjectLockConfiguration"})
            or (status == 200 and not len(xml(body, "ObjectLockConfiguration"))),
            "S3 Object Lock is not proved off")


class Client:
    page_xml = staticmethod(xml)

    def __init__(self, guest: Session, credentials: bytes, bucket: str, prefix: str) -> None:
        require(SECRET.fullmatch(credentials) is not None, "invalid private store credentials")
        self.access, self.secret = credentials.decode("ascii").splitlines()
        self.guest, self.bucket, self.prefix = guest, bucket, prefix

    def request(self, method: str, *, key: str = "", query: dict[str, str] | None = None,
                service: bool = False, headers: dict[str, str] | None = None,
                body: bytes = b"") -> tuple[int, bytes]:
        path = "/" if service else "/" + self.bucket
        if key:
            require(self.owns(key), "object is outside the recorded S3 prefix")
            path += "/" + quote(key, safe="/")
        suffix = "?" + urlencode(sorted(query.items()), quote_via=quote) if query else ""
        request = dict(method=method, path=path + suffix, headers=headers or {},
                       access=self.access, secret=self.secret, body=body.hex())
        response = self.guest.command((PYTHON, "-IB", "/drill/drill_s3_wire.py"),
                                      data=json.dumps(request).encode())
        body, _, status = response.ok("loopback S3 request").rpartition(b"\n")
        require(re.fullmatch(rb"[1-5][0-9]{2}", status) is not None, "missing S3 response status")
        return int(status), body

    def owns(self, key: str) -> bool:
        return key.startswith(self.prefix) and KEY.fullmatch(key) is not None and all(
            part not in {"", ".", ".."} for part in key.split("/")
        )

    def buckets(self) -> set[str]:
        status, body = self.request("GET", service=True)
        require(status == 200, "S3 bucket listing failed")
        root = xml(body, "ListAllMyBucketsResult")
        buckets = root.findall("Buckets")
        require(len(buckets) == 1 and root.find("ContinuationToken") is None
                and root.findtext("IsTruncated", "false") == "false", "incomplete S3 bucket listing")
        names = [row.findtext("Name") for row in buckets[0]]
        require(all(names) and len(set(names)) == len(names), "malformed S3 bucket listing")
        return set(names)

    def profile(self) -> None:
        local_profile(self.request("GET", query={"versioning": ""}),
                      self.request("GET", query={"object-lock": ""}))

    def pages(self, kind: str, query: dict[str, str], cursors: tuple[tuple[str, str], ...]):
        seen = set()
        for _ in range(100):
            status, body = self.request("GET", query=query)
            require(status == 200, "S3 scoped listing failed")
            page = self.page_xml(body, kind)
            require(page.findtext("Name", page.findtext("Bucket")) == self.bucket
                    and [row.text for row in page.findall("Prefix")] == [self.prefix]
                    and len(page.findall("Name") + page.findall("Bucket")) == 1, "S3 listing scope changed")
            require(len(page.findall("IsTruncated")) == 1
                    and all(len(page.findall(tag)) <= 1 for tag, _ in cursors), "ambiguous S3 listing")
            yield page
            truncated = page.findtext("IsTruncated")
            if truncated == "false":
                return
            require(truncated == "true", "unconfirmed S3 listing completeness")
            values = tuple(page.findtext(tag) for tag, _ in cursors)
            require(all(values) and values not in seen, "S3 listing cursor did not advance")
            seen.add(values)
            query.update({param: value for (_, param), value in zip(cursors, values)})
        require(False, "S3 listing exceeded the page limit")

    def objects(self) -> dict[str, list[int | str]]:
        seen = {}
        for page in self.pages("ListBucketResult", {"list-type": "2", "prefix": self.prefix},
                               (("NextContinuationToken", "continuation-token"),)):
            require(page.find("CommonPrefixes") is None, "S3 listing contains a hidden prefix")
            for row in page.findall("Contents"):
                name, stamp, size, etag = (row.findtext(tag, "") for tag in
                                           ("Key", "LastModified", "Size", "ETag"))
                match = re.fullmatch(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z", stamp)
                require(self.owns(name) and name not in seen and size.isdecimal() and etag
                        and match is not None, "malformed S3 object evidence")
                assert match is not None
                timestamp = datetime.datetime.fromisoformat(match[1] + "+00:00")
                epoch = timestamp - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
                nanos = (epoch.days * 86400 + epoch.seconds) * 10**9 + int((match[2] or "").ljust(9, "0"))
                seen[name] = [int(size), nanos, etag]
        return seen

    def uploads(self) -> set[tuple[str, str]]:
        seen = set()
        for page in self.pages("ListMultipartUploadsResult", {"uploads": "", "prefix": self.prefix},
                               (("NextKeyMarker", "key-marker"), ("NextUploadIdMarker", "upload-id-marker"))):
            require(page.find("CommonPrefixes") is None, "S3 upload listing contains a hidden prefix")
            for row in page.findall("Upload"):
                entry = (row.findtext("Key", ""), row.findtext("UploadId", ""))
                require(self.owns(entry[0]) and entry[1] and entry not in seen,
                        "malformed S3 multipart evidence")
                seen.add(entry)
        return seen

    def versions(self) -> set[str]:
        seen = set()
        for page in self.pages("ListVersionsResult", {"versions": "", "prefix": self.prefix},
                               (("NextKeyMarker", "key-marker"), ("NextVersionIdMarker", "version-id-marker"))):
            require(page.find("CommonPrefixes") is None and page.find("DeleteMarker") is None,
                    "unexpected S3 history in never-versioned bucket")
            for row in page.findall("Version"):
                key = row.findtext("Key", "")
                require(self.owns(key) and key not in seen and row.findtext("VersionId") == "null"
                        and row.findtext("IsLatest") == "true", "unexpected S3 object version")
                seen.add(key)
        return seen
