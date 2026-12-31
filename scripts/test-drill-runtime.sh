#!/usr/bin/env bash
# Opt-in Linux/rootless integration test; the pinned image must be local.
set -euo pipefail
umask 077
if [[ $(uname -s) != Linux ]]; then
    echo "drill runtime requires Linux" >&2
    exit 1
fi
cd "$(dirname "$0")"
python3 -IB - "$@" <<'PY'
import contextlib
import io
import json
import os
import pwd
import secrets
import select
import signal
import subprocess
import sys
import tempfile
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, os.getcwd())
import drill_runtime as drill

stub = Path("drill-runtime-stub.py").absolute()
launcher = Path("drill_runtime.py").absolute()
secret = b" ".join(b"dummy-" + secrets.token_hex(8).encode() for _ in range(4))
grid = [b"%02d " % i + word for i, word in enumerate(secret.split(), 1)]


def audit(root):
    # Scan every artifact before disposal, including the ownership record,
    # events and copied inputs. Do not follow a test's planted links.
    for base, _, files in os.walk(root):
        for name in files:
            path = Path(base) / name
            if not path.is_symlink():
                data = path.read_bytes()
                assert not any(token in data for token in [secret, *secret.split(), *grid]), (
                    "secret in runtime artifact", name)


def scenario(label, work):
    paths = []

    def exercise(run):
        paths.append(run.path)
        run.prepare(stub)
        try:
            work(run)
        finally:
            audit(run.path)
        return 0

    # execute sanitizes the diagnostics, but the test must retain its own
    # assertions outside that boundary so a mutant names the failed case.
    failure = []

    def checked(run):
        try:
            return exercise(run)
        except Exception as error:
            failure.append(error)
            return 1

    status = drill.execute(checked)
    assert paths, (label, "launcher refused the host before starting a run")
    if failure:
        raise AssertionError(label) from failure[0]
    assert not any(os.path.lexists(path) for path in paths), (label, "owned parent survived")
    assert status == 0, (label, status)
    print(f"pass: {label}", flush=True)


def terminal(run):
    for task, code in (("success", 0), ("exit", 17), ("wrong", 30), ("eof", 31),
                       ("hang", 32), ("extra", 30), ("partial-tail", 31)):
        guest = run.start("A", task)
        guest.send(secret + b"\n")
        try:
            status = guest.wait()
        except drill.RuntimeFault as error:
            raise AssertionError((task, error.fault.value)) from None
        assert status == code, (task, code, status)
        run.stop("A")
        audit(run.path)


def planted(run):
    entry = run.path / "inputs/drill_guest.py"
    saved = entry.with_name("original_guest.py")
    entry.rename(saved)
    call = run.runtime.call
    for path in ("/drill-config/stale.db", "/drill-config/NAME.writer",
                 "/drill-config/.NAME.publish", "/drill-output/previous",
                 "/drill-home/file", "/root/.backup", "/drill-data/source"):
        def with_test_root(*args, **kwargs):
            if args[0] == "create" and path == "/root/.backup":
                args = (*args[:1], "--tmpfs=/root:rw,noexec,nosuid,nodev,mode=0700", *args[1:])
            return call(*args, **kwargs)

        # The immutable image has no /root/.backup. Only for that fixture
        # supply an empty private /root and hide its extra mount from the
        # mount check so the real path-absence check must reject the entry.
        overlay = (
            "mounts = guest.mount_table\n"
            "guest.mount_table = lambda: {k:v for k,v in mounts().items() if k != '/root'}\n"
        ) if path == "/root/.backup" else ""
        plant = f"os.mkdir({path!r})\n" if path.endswith((".publish", ".backup", "/source")) \
            else f"open({path!r}, 'xb').close()\n"
        entry.write_text(
            "import os,sys\nimport original_guest as guest\n"
            f"{overlay}{plant}sys.exit(guest.main())\n",
            encoding="ascii",
        )
        with patch.object(run.runtime, "call", with_test_root):
            guest = run.start("A")
        guest.send()
        assert guest.wait() == 33, ("planted state accepted", path)
        run.stop("A")


def isolation(run):
    service = run.start("service", "listen")
    service.send()
    assert service.receive() is drill.Event.PREFLIGHT
    assert service.receive() is drill.Event.READY
    guest = run.start("A", "isolation")
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    forbidden = [home, home / ".backup", launcher.parent.parent, run.path, Path("/checkout")]
    guest.send(("\n".join(map(str, forbidden)) + "\n").encode())
    assert guest.wait() == 0, "disk role has host visibility or shared network"
    run.stop("A")
    guest = run.start("B", "connect", loopback=True)
    guest.send()
    status = guest.wait()
    assert status == 0, ("guest could not reach its own private loopback service", status)
    run.stop("B")


def applied_limits(run):
    call = run.runtime.call
    for expected, degraded in (("--cpus=1", "--cpus=2"),
                               ("--memory=256m", "--memory=128m"),
                               ("--pids-limit=32", "--pids-limit=64")):
        def without_limit(*args, **kwargs):
            if args[0] == "create":
                args = tuple(degraded if arg == expected else arg for arg in args)
            return call(*args, **kwargs)

        with patch.object(run.runtime, "call", without_limit):
            guest = run.start("A")
        guest.send()
        assert guest.wait() == 33, ("guest accepted unexpected applied limit", degraded)
        run.stop("A")


def output_owners(run):
    expected = None
    for role in ("creator", "A", "checker"):
        guest = hold(run, role)
        container = run.runtime.owned_container(run.roles[role], run.run_id)
        assert container is not None
        maps = []
        for kind in ("uid", "gid"):
            result = run.runtime.call("exec", container, "/usr/bin/cat", f"/proc/self/{kind}_map")
            assert result.returncode == 0
            rows = [tuple(map(int, line.split())) for line in result.stdout.splitlines()]
            assert any(start <= 1001 and start + count > 1002 for start, _, count in rows)
            maps.append(rows)
        assert expected is None or maps == expected, (role, "numeric owner mapping changed")
        expected = maps
        run.stop(role)

    entry = run.path / "inputs/drill_guest.py"
    entry.rename(entry.with_name("original_guest.py"))
    entry.write_text(
        "import os,sys\nfrom original_guest import main\n"
        "chown = os.chown\n"
        "def narrow(path, uid, gid):\n"
        "    if path.startswith(b'/drill-output/'):\n"
        "        raise PermissionError\n"
        "    chown(path, uid, gid)\n"
        "os.chown = narrow\n"
        "sys.exit(main())\n",
        encoding="ascii",
    )
    guest = run.start("A")
    guest.send()
    assert guest.wait() == 33, "preflight missed an output volume that rejects owners"
    run.stop("A")


def teardown():
    with tempfile.TemporaryDirectory(prefix="drill-decoy-", dir="/tmp") as private:
        outside = Path(private) / "untouched"
        outside.write_bytes(b"decoy")
        for how, expected in (("failure", 17), ("SIGTERM", 143), ("SIGINT", 130),
                              ("SIGHUP", 129), ("SystemExit", 71)):
            paths = []
            names = []

            def fail(run):
                paths.append(run.path)
                run.prepare(stub)
                (run.directory("work") / "outside").symlink_to(outside.parent, target_is_directory=True)
                writer = run.start("creator", "hold")
                names.append(run.roles["creator"])
                writer.send()
                assert writer.receive() is drill.Event.PREFLIGHT
                assert writer.receive() is drill.Event.READY
                if how == "SystemExit":
                    raise SystemExit(expected)
                if how != "failure":
                    os.kill(os.getpid(), getattr(signal, how))
                    writer.wait()
                return 17

            try:
                status = drill.execute(fail)
                assert how != "SystemExit", "SystemExit was not re-raised"
            except SystemExit as error:
                assert how == "SystemExit"
                status = error.code
            assert status == expected, how
            assert paths and not os.path.lexists(paths[0]), (how, "owned parent survived")
            assert outside.is_file() and outside.read_bytes() == b"decoy", (
                how, "teardown followed a link outside its parent")
            assert names and drill.Runtime().owned_container(names[0], paths[0].name) is None, how
            print(f"pass: fenced teardown on {how}", flush=True)


def late(run):
    service = run.start("service", "late-service")
    assert service.receive() is drill.Event.PREFLIGHT
    assert service.receive() is drill.Event.READY
    writer = run.start("creator", "late-writer", loopback=True)
    writer.send()
    assert writer.receive() is drill.Event.PREFLIGHT
    assert writer.receive() is drill.Event.READY
    name = run.roles["creator"]
    service_id = run.runtime.owned_container(run.roles["service"], run.run_id)
    assert service_id is not None
    observed = []

    def absent():
        return run.runtime.call("exec", service_id, "/usr/bin/test", "!", "-e", "/tmp/late").returncode == 0

    def check():
        assert run.runtime.owned_container(name, run.run_id) is None, "writer not reaped before proof"
        assert service.client.poll() is None, "service stopped before proof"
        stream = service.client.stdout
        assert stream is not None and select.select([stream], [], [], 3)[0]
        assert stream.readline() == b"terminal-complete\n"
        observed.append(absent())
        return observed[-1]

    assert absent(), "write completed before writer was stopped"
    run.store_proof = check
    try:
        assert run.finish("injected primary") == (drill.Fault.STORE.value,), "false clean receipt"
        assert observed == [False], "independent listing did not find a late write after writer shutdown"
        record = (run.path / "ownership.json").read_text()
        assert "pending-cleanup" in record and "injected primary" in record and drill.Fault.STORE.value in record
        assert not absent() and run.runtime.running(service_id)
    finally:
        run.runtime.call("exec", service_id, "/usr/bin/rm", "-f", "/tmp/late")
        run.store_proof = absent


def planned_pause():
    for after, expected, action in (("return", 0, "--resume"),
                                    ("failure", 17, "--teardown"),
                                    ("signal", 143, "--teardown")):
        paths = []
        roles = []
        clients = []
        failures = []

        def pause(run):
            paths.append(run.path)
            run.prepare(stub)
            kept = run.directory("retained-state") / "state"
            kept.write_text("deferred, not complete")
            service = hold(run, "service", "listen")
            writer = hold(run, "B")
            roles.extend((run.roles["service"], run.roles["B"]))
            clients.extend((service.client, writer.client))
            run.pause()
            try:
                run.start("C")
            except drill.RuntimeFault as error:
                assert error.fault is drill.Fault.FENCED
            else:
                raise AssertionError("pause accepted a new writer")
            if after == "signal":
                os.kill(os.getpid(), signal.SIGTERM)
            return 17 if after == "failure" else 0

        def work(run):
            try:
                return pause(run)
            except Exception as error:
                failures.append(error)
                return 1

        output = io.StringIO()
        try:
            with contextlib.redirect_stdout(output):
                status = drill.execute(work)
            if failures:
                raise AssertionError("pause failed before launcher returned") from failures[0]
            assert status == expected, (after, status)
            root, = paths
            assert root.is_dir(), (after, "launcher removed paused parent")
            assert "cleanup verified" not in output.getvalue(), (after, "false cleanup receipt")
            record = json.loads((root / "ownership.json").read_text())
            assert record["state"] == "paused" and record["containers"] == {"service": roles[0]}
            assert (root / "retained-state/state").read_text() == "deferred, not complete"
            assert all(client.poll() is not None for client in clients), "orphaned attach client"
            runtime = drill.Runtime()
            service = runtime.owned_container(roles[0], root.name)
            assert service is not None and runtime.running(service), "paused service was lost"
            assert record["paused_service"] == service, "pause did not pin the running service"
            assert runtime.owned_container(roles[1], root.name) is None, "paused writer survived"
            result = subprocess.run([sys.executable, "-EsB", str(launcher), action, root.name],
                                    capture_output=True, timeout=40)
            assert result.returncode == 0 and b"cleanup verified" in result.stdout, result.stderr
            assert not root.exists() and runtime.owned_container(roles[0], root.name) is None
        finally:
            for path in paths:
                if path.exists():
                    drill.execute(lambda _: 0, run_id=path.name, teardown=True)
        print(f"pass: launcher preserves pause after {after} and accepts {action}", flush=True)


def hold(run, role, task="hold"):
    guest = run.start(role, task)
    guest.send()
    assert guest.receive() is drill.Event.PREFLIGHT
    assert guest.receive() is drill.Event.READY
    return guest


def writer_fence(run):
    hold(run, "B")
    try:
        run.start("C")
    except drill.RuntimeFault as error:
        assert error.fault is drill.Fault.FENCED
    else:
        raise AssertionError("second writer started")
    assert run.runtime.owned_container(f"{run.run_id}-c", run.run_id) is None


def mapped():
    with tempfile.TemporaryDirectory(prefix="drill-decoy-") as private:
        outside = Path(private) / "untouched"
        outside.write_text("untouched")

        def plant(run):
            root = run.directory("mapped")
            # Foreign-to-host ownership is real, including non-searchable subtrees.
            for uid in (1001, 1002):
                tree = root / str(uid)
                tree.mkdir(mode=0o700)
                (tree / "file").write_text("owned")
                (tree / "link").symlink_to(outside)
                assert run.runtime.call("unshare", "/usr/bin/chown", "-hR", f"{uid}:{uid}", str(tree)).returncode == 0
                try:
                    os.listdir(tree)
                except PermissionError:
                    pass
                else:
                    raise AssertionError("fixture is accessible without mapped ownership")
            # Even the permission fallback must leave an unrecorded sibling alone.
            foreign = run.path / "foreign"
            foreign.write_text("untouched")
            try:
                assert run.finish(None) == (drill.Fault.FOREIGN.value,)
                assert foreign.read_text() == "untouched" and not root.exists()
            finally:
                foreign.unlink(missing_ok=True)
                if root.exists():
                    run.remove_mapped()

        scenario("teardown removes mapped-owner trees", plant)
        assert outside.read_text() == "untouched", "mapped sweep followed a link"

def mapped_acl():
    binary = os.environ.get("BACKUP_TEST_ACL_BINARY")
    if not binary:
        print("skip: provide the library test executable in BACKUP_TEST_ACL_BINARY")
        return
    test = "engine::restore::tests::extended::mapped_ids_receive_only_the_recorded_acl_access"
    result = drill.Runtime().call("unshare", str(Path(binary).resolve()), "--exact", test,
                                  "--nocapture")
    assert result.returncode == 0 and b"1 passed" in result.stdout, result
    assert b"mapped access probes passed" in result.stdout, result
    print("pass: restored ACL access under mapped IDs")


def attach_timeout(run):
    guest = hold(run, "B")
    name = run.roles["B"]
    with patch.object(guest.client, "wait", side_effect=subprocess.TimeoutExpired("attach", 3)):
        errors = run.finish("injected primary")
    assert errors == (drill.Fault.ATTACH.value,), errors
    assert run.runtime.owned_container(name, run.run_id) is None, "writer survived attach timeout"
    assert drill.Fault.ATTACH.value in json.loads((run.path / "ownership.json").read_text())["errors"]
    run.detach("B")


def mapped_deadline(run):
    with tempfile.TemporaryDirectory(prefix="drill-deadline-") as private:
        helper = Path(private) / "drill_workspace.py"
        helper.write_text(
            "import runpy, shutil, sys, time\n"
            "sys.argv[-1] = '1'\n"
            "shutil.rmtree = lambda *args, **kwargs: time.sleep(30)\n"
            "shutil.rmtree.avoids_symlink_attacks = True\n"
            f"runpy.run_path({str(launcher.with_name('drill_workspace.py'))!r}, run_name='__main__')\n"
        )
        owned = run.directory("mapped")
        tree = owned / "denied"
        tree.mkdir(mode=0o700)
        assert run.runtime.call("unshare", "/usr/bin/chown", "1001:1001", str(tree)).returncode == 0
        with patch.object(drill, "SCRIPTS", helper.parent):
            errors = run.finish("injected primary")
        assert errors == (drill.Fault.REMOVE_DEADLINE.value,), errors
        journal = json.loads((run.path / "ownership.json").read_bytes())
        assert journal["state"] == "pending-cleanup" and journal["errors"] == [
            "injected primary", drill.Fault.REMOVE_DEADLINE.value,
        ]


def wrong_namespace_binding(run):
    first = run.directory("data")
    second = drill.Run(run.runtime)
    second.journal()
    other = second.directory("data")
    other_record = second.workspace.record
    try:
        first_record = run.workspace.record.decode()
        helper = (sys.executable, "-IB", str(stub.with_name("drill_workspace.py")))
        def remove(path):
            return run.runtime.call("unshare", *helper, str(path), first_record, str(os.getuid()))

        assert remove(second.path).returncode == 1 and other.is_dir(), "wrong target admitted"
        (second.path / "ownership.json").write_text(first_record)
        assert remove(second.path).returncode == 1 and other.is_dir(), "copied record admitted"
        assert first.is_dir()
    finally:
        (second.path / "ownership.json").write_bytes(other_record)
        second.workspace.remove()
        os.close(second.workspace.fd)


def killed_launcher():
    child_code = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import drill_runtime as d
def launch(run):
    run.prepare(Path(sys.argv[1]) / 'drill-runtime-stub.py')
    guest = run.start('B', 'hold')
    guest.send()
    assert guest.receive() is d.Event.PREFLIGHT
    assert guest.receive() is d.Event.READY
    if sys.argv[2] == 'fenced':
        run.state = 'fenced'
        run.journal()
    # Model the next journal interrupted before its atomic rename.
    (run.path / '.ownership-new').write_text("partial journal")
    print(run.run_id, flush=True)
    import signal
    signal.pause()
    return 1
sys.exit(d.execute(launch))
"""
    for state in ("active", "fenced"):
        with subprocess.Popen([sys.executable, "-IBc", child_code, str(stub.parent), state],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
            try:
                assert select.select([child.stdout], [], [], 15)[0], "launcher never reached kill point"
                run_id = child.stdout.readline().decode().strip()
                assert run_id.startswith("backup-drill-")
            finally:
                child.kill()
                assert child.wait(timeout=5) == -signal.SIGKILL
        runtime = drill.Runtime()
        name = f"{run_id}-b"
        assert runtime.owned_container(name, run_id) is not None
        result = subprocess.run([sys.executable, "-EsB", str(launcher), "--teardown", run_id],
                                capture_output=True, timeout=30)
        assert result.returncode == 0 and b"cleanup verified" in result.stdout
        assert runtime.owned_container(name, run_id) is None
        assert not (Path(os.environ["XDG_STATE_HOME"]) / "backup-drill" / run_id).exists()
    print("pass: tear down active and fenced runs after SIGKILL", flush=True)


def bad_event():
    for line in (secret, grid[0], b"x" * 150):
        def work(run):
            run.prepare(stub)
            guest = run.start("A", "bad-event")
            guest.send(line + b"\n")
            try:
                return guest.wait()
            finally:
                audit(run.path)
                assert line not in (run.path / "events").read_bytes()

        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            status = drill.execute(work)
        assert status == 1 and drill.Fault.EVENTS.value in errors.getvalue(), (
            "host did not fail the run for an unallowlisted guest event")
    print("pass: reject unallowlisted guest events without logging", flush=True)

def refused():
    base = {"HOME": os.environ["HOME"], "PATH": "/usr/bin:/bin", "LANG": "C",
            "XDG_STATE_HOME": os.environ["XDG_STATE_HOME"]}
    for key in ("BACKUP_TEST_S3_KEY", "AWS_ACCESS_KEY_ID", "DOCKER_HOST", "CONTAINER_HOST",
                "PODMAN_TEST", "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy",
                "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy", "PROXY", "proxy"):
        env = {**base, key: ""}
        result = subprocess.run([sys.executable, "-EsB", str(launcher)], env=env,
                                capture_output=True, timeout=5)
        assert result.returncode == 1 and b"unsafe host environment" in result.stderr, key
        assert not result.stdout, (key, "launcher started a run")
    print("pass: prohibited environment, including empty values", flush=True)


cases = {"refusal": refused, "terminal": lambda: scenario("terminal and artifact privacy", terminal),
         "planted": lambda: scenario("every planted preflight path is refused", planted),
         "isolation": lambda: scenario("disk and private loopback isolation", isolation),
         "teardown": teardown, "late": lambda: scenario("late write blocks cleanup receipt", late),
         "pause": planned_pause, "writer": lambda: scenario("only one writer at a time", writer_fence),
         "mapped": mapped, "mapped-acl": mapped_acl,
         "binding": lambda: scenario("namespace removal requires the recorded binding",
                                                       wrong_namespace_binding),
         "mapped-deadline": lambda: scenario("mapped removal reports its own deadline", mapped_deadline),
         "killed": killed_launcher,
         "attach": lambda: scenario("forced removal after attach timeout", attach_timeout),
         "limits": lambda: scenario("guest rejects wrong applied limits", applied_limits),
         "owners": lambda: scenario("roles agree on owners and probe the output", output_owners),
         "events": bad_event}
with tempfile.TemporaryDirectory(prefix=".backup-drill-test-", dir=Path.home()) as state:
    os.environ["XDG_STATE_HOME"] = state
    for case in sys.argv[1:] or cases:
        cases[case]()
print("drill runtime passed")
PY
if [[ $# == 0 ]]; then
    python3 -EsB ./drill_remote_test.py --container
fi
