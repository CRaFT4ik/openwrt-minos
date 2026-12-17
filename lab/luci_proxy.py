"""Short-lived loopback relay for the disposable guest's own uhttpd TLS stream."""
from contextlib import contextmanager
import os
import select
import socketserver
from threading import BoundedSemaphore, Thread
import time


@contextmanager
def luci_proxy(lan):
    if os.geteuid() == 0 or lan.role != "lan":
        raise RuntimeError("unprivileged isolated LAN required")
    slots = BoundedSemaphore(8)

    class Relay(socketserver.BaseRequestHandler):
        def handle(self):
            if self.client_address[0] != "127.0.0.1" or not slots.acquire(False):
                return
            try:
                # Windows localhost forwarding may make an empty readiness connection.
                self.request.settimeout(10)
                data = self.request.recv(65536)
                if not data or data[0] != 22:  # TLS handshake
                    return
                with lan.request("luci") as guest:
                    guest.settimeout(10)
                    guest.sendall(data)
                    peers = {self.request: guest, guest: self.request}
                    remaining = 8 * 1024 * 1024 - len(data)
                    deadline = time.monotonic() + 180
                    while remaining and time.monotonic() < deadline:
                        ready, _, _ = select.select(list(peers), [], [], 30)
                        if not ready:
                            return
                        for src in ready:
                            data = src.recv(min(65536, remaining))
                            if not data:
                                return
                            remaining -= len(data)
                            peers[src].sendall(data)
            except OSError:
                # Chromium closes speculative sockets and cancels in-flight requests.
                return
            finally:
                slots.release()

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Relay) as server:
        worker = Thread(target=server.serve_forever, args=(.1,))
        worker.start()
        try:
            yield "https://127.0.0.1:" + str(server.server_address[1])
        finally:
            server.shutdown()
            worker.join()
