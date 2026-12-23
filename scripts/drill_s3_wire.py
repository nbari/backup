"""One signed, bounded HTTP request in the isolated S3 client guest."""

import datetime
import hashlib
import hmac
import http.client
import json
import sys

HOST = "127.0.0.1"
PORT = 9000
REGION = "us-east-1"
ENDPOINT = f"http://{HOST}:{PORT}"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def signed_headers(method, target, host, region, access, secret, extra, body=b""):
    path, _, query = target.partition("?")
    now = datetime.datetime.now(datetime.timezone.utc)
    date, stamp = now.strftime("%Y%m%d"), now.strftime("%Y%m%dT%H%M%SZ")
    digest = hashlib.sha256(body).hexdigest() if body else EMPTY_SHA256
    headers = {
        "host": host,
        "x-amz-content-sha256": digest,
        "x-amz-date": stamp,
    }
    headers.update(extra)
    signed = ";".join(sorted(headers))
    canonical = "\n".join((method, path, query,
                           "".join(f"{key}:{headers[key]}\n" for key in sorted(headers)),
                           signed, digest))
    scope = f"{date}/{region}/s3/aws4_request"
    scheme = "AWS4-HMAC-SHA256"
    message = "\n".join((scheme, stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()))
    key = ("AWS4" + secret).encode()
    for part in (date, region, "s3", "aws4_request"):
        key = hmac.digest(key, part.encode(), "sha256")
    signature = hmac.digest(key, message.encode(), "sha256").hex()
    headers["authorization"] = (f"{scheme} Credential={access}/{scope}, "
                                f"SignedHeaders={signed}, Signature={signature}")
    return headers


def main() -> int:
    request = json.load(sys.stdin)
    ifname = request["path"]
    if not ifname.startswith("/") or "\r" in ifname or "\n" in ifname:
        return 1
    body = bytes.fromhex(request.get("body", ""))
    headers = signed_headers(request["method"], ifname, f"{HOST}:{PORT}", REGION,
                             request["access"], request["secret"], request["headers"], body)
    conn = http.client.HTTPConnection(HOST, PORT, timeout=5)
    try:
        conn.request(request["method"], ifname, headers=headers, body=body or None)
        response = conn.getresponse()
        body = response.read(1024 * 1024 + 1)
        if len(body) > 1024 * 1024:
            return 1
        sys.stdout.buffer.write(body + f"\n{response.status}".encode())
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
