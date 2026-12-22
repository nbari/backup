# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
"""Private request/response stream. Command output is never a runtime event."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from drill_terminal import PatternFrame, TerminalError, Turn, drive

BIN = "/usr/local/bin/backup"
CHECKER = (sys.executable, "-B", "/drill/drill-manifest.py")
LIMIT = 2 ** 21


def decode(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def serve(checker: bool, *, store: bool = False, seconds: int = 120) -> int:
    for line in iter(lambda: sys.stdin.buffer.readline(LIMIT + 1), b""):
        if len(line) > LIMIT:
            return 34
        try:
            request = json.loads(line)
            argv = request["argv"]
            action = request["action"]
            data = decode(request["data"])
            start = time.monotonic()
            err = out = b""
            if checker:
                if argv[:3] != list(CHECKER) or action != "exec":
                    return 34
                if data:
                    Path("/tmp/expected").write_bytes(data)
            elif store:
                if argv != [sys.executable, "-IB", "/drill/drill_s3_wire.py"] or action != "exec":
                    return 34
            elif argv[0] not in {BIN, sys.executable, "sha256sum", "tar", "install", "cp"}:
                return 34
            if action == "exec":
                result = subprocess.run(argv, input=b"" if checker else data, capture_output=True, timeout=seconds,
                                        cwd=request["cwd"])
                status, out, err = result.returncode, result.stdout, result.stderr
                if checker and argv[3] == "write" and status == 0:
                    Path("/tmp/actual").write_bytes(out)
            elif action == "tty":
                turns = []
                for prompt, ending, answer in request["turns"]:
                    frame = PatternFrame(decode(prompt), decode(ending)) if ending else decode(prompt)
                    turns.append(Turn(frame, decode(answer), 40))
                tail = decode(request["tail"])
                output = [] if request["split"] else None
                status = drive(argv, turns, tail=PatternFrame(tail) if request["pattern"] else tail,
                               exit_timeout=seconds, total=seconds + 60, output=output)
                if output is not None:
                    out, err = output
            else:
                return 34
        except TerminalError as error:
            status = int(error.fault)
        except (OSError, ValueError, subprocess.SubprocessError, KeyError):
            return 34
        response = {"status": status, "seconds": round(time.monotonic() - start, 4),
                    "out": base64.b64encode(out).decode(), "err": base64.b64encode(err).decode()}
        print(json.dumps(response), flush=True)
    return 0
