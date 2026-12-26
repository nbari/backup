#!/usr/bin/env python3
"""Run the full S3 round through a local proxy that ignores the completion condition."""

import http.client
import os
import re
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock, Thread
from typing import Final
from urllib.parse import parse_qsl, quote, quote_from_bytes, unquote_to_bytes, urlsplit

from drill_s3_wire import signed_headers

LIMIT: Final = 64 << 20  # The end-to-end round never sends a larger body.
REGION: Final = "us-east-1"
VARIABLES: Final = tuple(f"BACKUP_TEST_S3_{name}" for name in ("ENDPOINT", "KEY", "SECRET", "BUCKET"))
LISTINGS: Final = {
    "list-type": "ListBucketResult",
    "uploads": "ListMultipartUploadsResult",
    "versions": "ListVersionsResult",
}


def main() -> int:
    for name in VARIABLES:
        if not os.environ.get(name):
            print(f"test-s3-completion-fallback: {name} is not set, skipped")
            return 0
    endpoint = urlsplit(os.environ["BACKUP_TEST_S3_ENDPOINT"])
    host = endpoint.hostname
    if (
        endpoint.scheme != "http"
        or host not in ("127.0.0.1", "::1")
        or endpoint.username is not None
        or endpoint.password is not None
        or endpoint.query
        or endpoint.fragment
    ):
        raise SystemExit("Use a dedicated test service on a literal loopback HTTP endpoint.")
    port = endpoint.port or 80
    changed: set[str] = set()
    lock = Lock()

    class Proxy(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args: str) -> None:
            # Request paths and headers need not appear in test output.
            return

        def relay(self) -> None:
            target = urlsplit(self.path)
            query = target.query
            completion = self.command == "POST" and query.startswith("uploadId=")
            parameters = {pair.partition("=")[0] for pair in query.split("&")}
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 <= length <= LIMIT or self.headers.get("Transfer-Encoding"):
                    self.send_error(400)
                    return
                body = self.rfile.read(length)
                if len(body) != length:
                    self.send_error(400)
                    return
                headers = {name.lower(): value for name, value in self.headers.items()}
                if completion:
                    if headers.pop("if-none-match", None) != "*":
                        self.send_error(400)
                        return
                    signed = headers.pop("authorization").split("SignedHeaders=", 1)[1]
                    extra = {
                        name: headers[name]
                        for name in signed.split(",", 1)[0].split(";")
                        if name not in {
                            "host", "if-none-match", "x-amz-date", "x-amz-content-sha256",
                        }
                    }
                    canonical_query = "&".join(sorted(
                        f"{quote(name, safe='')}={quote(value, safe='')}"
                        for name, value in parse_qsl(query, keep_blank_values=True)
                    ))
                    canonical_path = quote_from_bytes(unquote_to_bytes(target.path), safe="/")
                    headers.update(signed_headers(
                        self.command, f"{canonical_path}?{canonical_query}", headers["host"], REGION,
                        os.environ["BACKUP_TEST_S3_KEY"], os.environ["BACKUP_TEST_S3_SECRET"],
                        extra, body,
                    ))
                upstream = http.client.HTTPConnection(host, port, timeout=60)
                try:
                    upstream.request(self.command, self.path, body=body or None, headers=headers)
                    reply = upstream.getresponse()
                    answer = reply.read(LIMIT + 1)
                    if len(answer) > LIMIT:
                        self.send_error(502)
                        return
                    if completion and reply.status == 200 and b"<CompleteMultipartUploadResult" in answer:
                        with lock:
                            changed.add("completion")
                    if (
                        self.command == "GET"
                        and reply.status == 200
                        and reply.getheader("Content-Encoding", "identity") == "identity"
                    ):
                        for parameter in parameters & LISTINGS.keys():
                            root = LISTINGS[parameter]
                            pattern = rb"</((?:[\w.-]+:)?)" + root.encode() + rb"\s*>(?=\s*$)"
                            answer, count = re.subn(
                                pattern,
                                rb"<\g<1>ServerSideEncryptionEnabled>true"
                                rb"</\g<1>ServerSideEncryptionEnabled>\g<0>",
                                answer,
                                count=1,
                            )
                            if count:
                                with lock:
                                    changed.add(root)
                                break
                    self.send_response_only(reply.status)
                    for name, value in reply.getheaders():
                        if name.lower() not in {"connection", "transfer-encoding", "content-length"}:
                            self.send_header(name, value)
                    length = reply.getheader("Content-Length", "0") if self.command == "HEAD" else str(len(answer))
                    self.send_header("Content-Length", length)
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(answer)
                finally:
                    upstream.close()
            except (OSError, http.client.HTTPException, ValueError, KeyError, IndexError):
                self.close_connection = True

        do_GET = do_HEAD = do_PUT = do_POST = do_DELETE = relay

    with ThreadingHTTPServer(("127.0.0.1", 0), Proxy) as server:
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            env = os.environ.copy()
            env.pop("AWS_ACCESS_KEY_ID", None)
            env.pop("AWS_SECRET_ACCESS_KEY", None)
            env["CARGO_BUILD_JOBS"] = "8"
            env["BACKUP_TEST_S3_ENDPOINT"] = f"http://127.0.0.1:{server.server_port}{endpoint.path}"
            script = Path(__file__).with_name("test-s3-e2e.sh")
            result = subprocess.run(["bash", str(script)], env=env, check=False).returncode
        finally:
            server.shutdown()
            worker.join()
    if result == 0 and changed != {"completion", *LISTINGS.values()}:
        print("test-s3-completion-fallback: the round did not exercise every proxy change.")
        return 1
    return result


if __name__ == "__main__":
    raise SystemExit(main())
