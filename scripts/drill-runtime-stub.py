# /// script
# requires-python = ">=3.9"
# dependencies = []
# ///
"""Offline fixture executed only in the runtime test's guests."""

import errno
import os
import select
import signal
import socket
import sys
import termios
import time

mode = sys.argv[1]
if mode == "generate":
    phrase = sys.stdin.buffer.readline().strip()
    print("[ " + phrase.decode("ascii") + " ]")
    for index, word in enumerate(phrase.split(), 1):
        print(f"{index:02} {word.decode('ascii')}")
    sys.exit(0 if phrase else 60)

if mode == "hold":
    print("role-ready", flush=True)
    signal.pause()
    sys.exit(61)

if mode == "bad-event":
    sys.stdout.buffer.write(sys.stdin.buffer.read())
    sys.exit(0)

if mode in {"listen", "connect", "late-service", "late-writer"}:
    # Private loopback only. No DNS lookup, host socket, published port or S3.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
        stream.settimeout(10)
        if mode in {"listen", "late-service"}:
            stream.bind(("127.0.0.1", 47621))
            stream.listen(1)
            print("role-ready", flush=True)
            connection, _ = stream.accept()
            with connection:
                if mode == "late-service":
                    assert connection.recv(16) == b"queued"
                connection.sendall(b"owned loopback")
                if mode == "late-service":
                    # The writer keeps its end open until killed. Its actual
                    # disconnect releases the previously accepted write.
                    assert connection.recv(1) == b""
                    with open("/tmp/late", "xb"):
                        pass
                    print("terminal-complete", flush=True)
            signal.pause()
        else:
            stream.connect(("127.0.0.1", 47621))
            if mode == "late-writer":
                stream.sendall(b"queued")
            assert stream.recv(14, socket.MSG_WAITALL) == b"owned loopback"
            if mode == "late-writer":
                print("role-ready", flush=True)
                signal.pause()
    sys.exit(0)

if mode == "isolation":
    for path in sys.stdin.read().splitlines():
        assert not os.path.lexists(path)
    assert not os.listdir(os.environ["HOME"])
    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.5)
        assert probe.connect_ex(("127.0.0.1", 47621)) == errno.ECONNREFUSED
    assert set(os.listdir("/proc/self/fd")) == {"0", "1", "2", "3"}
    sys.exit(0)

with open("/dev/tty", "r+b", buffering=0) as tty:
    assert os.tcgetpgrp(tty.fileno()) == os.getpgrp()
    assert not termios.tcgetattr(tty)[3] & (termios.ECHO | termios.ECHONL)
    if mode == "wrong":
        tty.write(b"Other prompt: ")
        signal.pause()
    if mode == "eof":
        tty.write(b"Recovery drill\r")
        sys.exit(0)
    if mode == "hang":
        tty.write(b"Recovery drill\r")
        signal.pause()
    tty.write(b"Recovery drill\r")
    # A complete input line before the complete prompt is an error. The
    # bounded select simultaneously forces the CR/LF and prompt split.
    if select.select([tty], [], [], 0.12)[0]:
        sys.exit(62)
    tty.write(b"\nEnter ph")
    if select.select([tty], [], [], 0.12)[0]:
        sys.exit(62)
    tty.write(b"rase: ")
    phrase = tty.readline().rstrip(b"\n")
    if not phrase:
        sys.exit(63)
    tty.write(b"\nprivate: " + phrase + b"\r\nTrust this run? ")
    assert tty.readline() == b"yes\n"
    time.sleep(0.2)  # model quiet work after confirmation, before its report
    if mode == "partial-tail":
        tty.write(b"Recovered test")
        sys.exit(0)
    tty.write(b"Recovered test backup\r\n")
    if mode == "extra":
        tty.write(b"Repeat phrase: " + phrase)
        sys.exit(0)
    if mode == "exit":
        sys.exit(17)
    assert mode == "success"
