"""The isolated guest's loopback end of the run's private TLS relay."""

import select
import socket
import threading
from concurrent.futures import ThreadPoolExecutor


def forward(left: socket.socket, right: socket.socket, meter=lambda _side, _length: None) -> None:
    """Forward whole admitted segments, preserving each direction's EOF."""
    read = [left, right]
    while read:
        ready, _, _ = select.select(read, [], [], 20)
        if not ready:
            return
        for source in ready:
            destination = right if source is left else left
            block = source.recv(65536)
            if block:
                meter("upload_bytes" if source is left else "download_bytes", len(block))
                destination.sendall(block)
            else:
                read.remove(source)
                destination.shutdown(socket.SHUT_WR)


def tunnel(local: socket.socket) -> None:
    try:
        with local, socket.socket(socket.AF_UNIX) as host:
            local.settimeout(10)
            host.settimeout(10)
            host.connect("/drill-relay/link")
            forward(local, host)
    except OSError:
        pass


def listen() -> socket.socket:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 443))
    listener.listen(12)

    def serve() -> None:
        pool = ThreadPoolExecutor(max_workers=12)
        gate = threading.BoundedSemaphore(12)

        def connected(client: socket.socket) -> None:
            try:
                tunnel(client)
            finally:
                gate.release()

        try:
            while True:
                client, _ = listener.accept()
                if gate.acquire(blocking=False):
                    pool.submit(connected, client)
                else:
                    client.close()
        except OSError:
            pool.shutdown(wait=False)

    threading.Thread(target=serve, daemon=True).start()
    return listener
