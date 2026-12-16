"""Run as root under unshare -n with only lo up, passing the Rust test binary."""
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time


def main():
    from test_xray_policy import serve
    if socket.if_nameindex() != [(1, "lo")]:
        sys.exit("requires loopback-only namespace")
    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        cert, key, fail = tmp/"ca.pem", tmp/"key", tmp/"fail"
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048",
                        "-subj", "/CN=origin.test", "-addext", "subjectAltName=DNS:origin.test",
                        "-days", "1", "-keyout", key, "-out", cert],
                       stderr=subprocess.DEVNULL, check=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        seen = set()

        class Origin(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                peer = self.client_address[0]
                if self.server.server_port == 22080:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"origin")
                    return
                seen.add(peer)
                if self.path == "/hang":
                    time.sleep(3)
                    return
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "/ok")
                elif peer == "127.0.0.3" and fail.exists():
                    self.send_response(503)
                else:
                    self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()

        for port in (22080, 22443):
            server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", port), Origin))
            if port == 22443:
                server.socket = ctx.wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            stack.callback(server.shutdown)
        for n in range(2):
            port = 22100 + n
            stack.enter_context(serve({
                "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks"}],
                "outbounds": [{"protocol": "freedom", "sendThrough": f"127.0.0.{2+n}"}]
            }, port))
        # Test-only stand-in for the controller's certified digest.
        engine = Path(os.environ["MINOS_TOOLS"]) / "xray-dist/xray"
        (tmp/"certified.sha256").write_bytes(hashlib.sha256(engine.read_bytes()).digest())
        subprocess.run([sys.argv[1], "--ignored", "--exact", "supervised"],
                       env=dict(os.environ, LAB_CA=str(cert), LAB_FAIL=str(fail),
                                HTTPS_PROXY="http://127.0.0.1:29999"), check=True, timeout=40)
        assert seen == {"127.0.0.2", "127.0.0.3"}


if __name__ == "__main__":
    main()
