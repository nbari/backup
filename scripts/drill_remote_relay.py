"""Forward TLS unchanged between isolated guests and one approved origin."""

from __future__ import annotations

import ipaddress
import os
import socket
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

from drill_disk_session import DrillFailure
from drill_remote_profile import Budget
from drill_remote_guest import forward


def connect_origin(host: str) -> socket.socket:
    # No proxy, redirects, alternate port or client-supplied destination.
    records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    for family, kind, protocol, _, address in records:
        ip = ipaddress.ip_address(address[0])
        if not ip.is_global or ip.is_multicast:
            continue
        upstream = None
        try:
            upstream = socket.socket(family, kind, protocol)
            upstream.settimeout(8)
            upstream.connect(address)
            return upstream
        except OSError:
            if upstream is not None:
                upstream.close()
    raise OSError("approved origin is not reachable at a public address")


class Relay:
    """The listener exists only inside the owned private directory and launcher."""

    def __init__(self, path: Path, budget: Budget) -> None:
        self.path, self.budget = path, budget
        self.gate = threading.BoundedSemaphore(12)
        self.pool = ThreadPoolExecutor(max_workers=12)
        self.lock = threading.Lock()
        self.sockets: set[socket.socket] = set()
        self.stop = threading.Event()
        self.listener = socket.socket(socket.AF_UNIX)
        try:
            if sys.platform == "linux":
                directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    self.listener.bind(f"/proc/self/fd/{directory}/{path.name}")
                finally:
                    os.close(directory)
            else:
                self.listener.bind(str(path))
            path.chmod(0o600)
            self.listener.listen(12)
            self.listener.settimeout(0.2)
        except OSError:
            self.listener.close()
            self.pool.shutdown(wait=False)
            raise
        self.worker = threading.Thread(target=self.accept, daemon=True)
        self.worker.start()

    def accept(self) -> None:
        while not (self.stop.is_set() or self.budget.hit or self.budget.accounting_failed):
            try:
                client, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            if self.gate.acquire(blocking=False):
                self.pool.submit(self.tunnel, client)
            else:
                client.close()

    def tunnel(self, client: socket.socket, *, cleanup: bool = False) -> None:
        try:
            with client:
                with self.lock:
                    self.sockets.add(client)
                if self.stop.is_set() and not cleanup:
                    return
                self.budget.charge("guest_and_own_connections", 1, cleanup=cleanup)
                with connect_origin(self.budget.profile.host) as upstream:
                    client.settimeout(8)
                    with self.lock:
                        self.sockets.add(upstream)
                    try:
                        if cleanup or not self.stop.is_set():
                            forward(client, upstream,
                                    lambda field, n: self.budget.charge(field, n, cleanup=cleanup))
                    finally:
                        with self.lock:
                            self.sockets.remove(upstream)
        except (OSError, DrillFailure):
            return
        finally:
            with self.lock:
                self.sockets.discard(client)
            self.gate.release()

    @contextmanager
    def local(self, *, cleanup: bool = False):
        """Connect a fresh in-process client without giving guests a cleanup path."""
        if not self.gate.acquire(timeout=10):
            raise OSError("remote relay is busy")
        try:
            peer, tunnel = socket.socketpair()
        except OSError:
            self.gate.release()
            raise
        with peer:
            try:
                self.pool.submit(self.tunnel, tunnel, cleanup=cleanup)
            except RuntimeError:
                tunnel.close()
                self.gate.release()
                raise
            peer.settimeout(20)
            yield peer

    def stop_guests(self) -> None:
        if self.stop.is_set():
            return
        self.stop.set()
        self.listener.close()
        self.worker.join()
        self.shutdown_streams()
        self.pool.shutdown(wait=True)
        self.pool = ThreadPoolExecutor(max_workers=12)

    def shutdown_streams(self) -> None:
        with self.lock:
            for stream in self.sockets:
                try:
                    stream.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def close(self) -> None:
        self.stop_guests()
        self.shutdown_streams()
        self.pool.shutdown(wait=True)
        self.path.unlink(missing_ok=True)
