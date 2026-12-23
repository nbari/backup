"""Opt-in AWS-shaped RustFS rehearsal; no access to remote profiles."""

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def run(argv: tuple[str, ...], env: dict[str, str], fds: tuple[int, ...] = ()) -> subprocess.CompletedProcess:
    return subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, pass_fds=fds, start_new_session=True, timeout=420)


def main() -> int:
    archive, sums, trusted = sys.argv[1:]
    scripts = Path(__file__).resolve().parent
    launcher = (sys.executable, "-EsB", str(scripts / "drill_disk.py"))
    test_start = (sys.executable, "-EsB", "-c",
                  "import sys; sys.path.insert(0, sys.argv.pop(1)); import drill_disk; "
                  "sys.exit(drill_disk.main(versioned_rehearsal=True))", str(scripts))
    workspace = tempfile.mkdtemp(prefix=".backup-drill-test-", dir=Path.home())
    env = {**os.environ, "XDG_STATE_HOME": workspace}
    # Do not auto-remove this directory on failure: a failed store proof
    # must leave the ownership record available for a targeted retry.
    parent = Path(workspace) / "backup-drill"
    read_fd, write_fd = os.pipe()
    status = 1
    try:
        try:
            started = run((*test_start, "--destination", "s3", "--archive", archive,
                           "--checksums", sums, "--trusted-digest", trusted,
                           "--credentials-out-fd", str(write_fd)), env, (write_fd,))
        finally:
            os.close(write_fd)
        paused = re.findall(rb"^drill: paused: (backup-drill-[a-z0-9_]{8})$", started.stdout, re.M)
        if started.returncode or len(paused) != 1:
            for line in started.stdout.splitlines():
                if line.startswith((b"drill:", b"drill cleanup:", b"versioned rehearsal cleanup:")):
                    print(line.decode("ascii"))
            raise AssertionError("versioned RustFS did not reach the pause")
        name = paused[0].decode()
        checkpoint = json.loads((parent / name / "manifests" / "pause.json").read_bytes())
        assert any("/history/" in key for key in checkpoint["after"]), "no AWS-shaped probe history was pinned"
        early = run((*launcher, "--resume", name, "--report", str(Path(workspace) / "unused.json")), env)
        assert early.returncode == 1 and b"not yet older than 24 hours" in early.stdout, \
            "versioned rehearsal did not refuse early resume"
        print("versioned rehearsal: reached pause; early resume refused; probe history pinned")
        status = 0
    finally:
        os.close(read_fd)
        for child in parent.iterdir() if parent.is_dir() else ():
            # This parent was just created and was made available only to
            # this test's launcher. Inspect and tear down only its run.
            cleaned = run((*launcher, "--teardown", child.name), env)
            if cleaned.returncode or b"drill: cleanup verified" not in cleaned.stdout:
                print("versioned rehearsal: pending cleanup; keep the private rehearsal state", file=sys.stderr)
                status = 1
            else:
                proof = re.findall(rb"^versioned rehearsal cleanup: delete_markers=([1-9][0-9]*); "
                                   rb"fresh listings empty$", cleaned.stdout, re.M)
                if not proof:
                    print("versioned rehearsal did not prove deletion of probe markers", file=sys.stderr)
                    status = 1
                else:
                    print(f"versioned rehearsal: deleted {int(proof[0])} markers and proved empty")
        if parent.is_dir() and not any(parent.iterdir()):
            parent.rmdir()
        if not any(Path(workspace).iterdir()):
            Path(workspace).rmdir()
    return status


if __name__ == "__main__":
    sys.exit(main())
