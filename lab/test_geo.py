"""Synthetic GitHub pair over two independent numeric SOCKS listeners."""
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import threading
import unittest


@unittest.skipUnless(os.environ.get("MINOS_GEO_LAB"), "isolated Geo driver")
class TestGeo(unittest.TestCase):
    def test_isolated_geo(self):
        isolated()
        sp.run(["unshare", "-n", sys.executable, __file__], check=True, timeout=60)


    @unittest.skipUnless(os.environ.get("MINOS_TOOLS"), "cached GeoView and Xray")
    def test_isolated_tools(self):
        isolated()
        sp.run(["unshare", "-n", sys.executable, __file__,"tools"], check=True, timeout=100)


def tool_trial(ctx):
    import shutil
    cache = Path(os.environ["MINOS_TOOLS"])
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        shutil.copy(cache / "xray-dist/xray", root / "xray")
        sp.run(["bash", "-c", 'source ~/.cache/minos/tooling/env-minos-aws && exec rustc --edition 2021 "$@"',
                "build", Path(__file__).with_name("geo_tool.rs"), "-o", root / "geoview"],
               check=True, timeout=30)
        os.environ["MINOS_GEO_FIXTURES"] = str(root)
        trial(ctx, "verify", 6)
        run = sp.run([os.environ["MINOS_GEO_LAB"], "--ignored", "--exact", "tool_checks::isolated_tools"],
                     capture_output=True, timeout=60)
        output=run.stdout+run.stderr
        if any(s in output for s in [b"private-keyword",b"secret-error",b"sample.invalid",b"only.invalid"]):
            raise RuntimeError("private diagnostic leaked")
        if run.returncode or b"1 passed" not in output:
            raise RuntimeError("Geo tool checks failed")


def isolated():
    ns = os.stat("/proc/self/ns/net").st_ino
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("fresh loopback-only namespace required")
    if os.geteuid() == 0:
        if ns == os.stat("/proc/1/ns/net").st_ino:
            raise RuntimeError("isolated network required")
    elif sys.argv[1:] != [str(ns)]:
        raise RuntimeError("namespace changed")
    return ns


REPO = "runetfreedom/russia-v2ray-rules-dat"
API = "https://api.github.com/repos/" + REPO + "/releases/"
WEB = "https://github.com/" + REPO + "/releases/download/"
CDN = "https://release-assets.githubusercontent.com/github-production-release-asset/456/"
NAMES = ["geoip.dat", "geosite.dat"]
TAG = "202612160935"


def field(n, data):
    return bytes([8*n+2, len(data)]) + data


def fixture(mode, index):
    previous = mode == "upgrade" and index == 0
    tag = "202612160934" if previous else TAG
    if mode == "older" and index == 0:
        tag = "202612160936"
    ip = field(1, bytes([192, 0, 2, 0])) + b"\x10\x18"
    site = b"\x08\x02" + field(2, b"private.invalid")
    blobs = [field(1, field(1, b"LOCAL") + field(2, item)) for item in (ip, site)]
    if mode == "invalid":
        blobs[1] += b"\x0a"
    assets = []
    for i, (name, data) in enumerate(zip(NAMES, blobs)):
        digest = hashlib.sha256(data).hexdigest()
        if (mode in {"conflict", "review-changed"} and index == 0) or (mode == "mixed" and index == 1):
            digest = "f"*64
        asset_id = i+10 if previous else i+1
        assets.append(dict(id=asset_id, name=name, state="uploaded", size=len(data),
                           digest="sha256:" + digest,
                           url=API + "assets/" + str(asset_id),
                           browser_download_url=WEB + tag + "/" + name))
    idx = 776 if previous else 777
    meta = dict(id=idx, tag_name=tag, url=API + str(idx), assets=assets, prerelease=False, draft=False)
    meta.update(assets_url=meta["url"] + "/assets", html_url=WEB.replace("/download/", "/tag/") + tag)
    return json.dumps(meta).encode(), blobs


def trial(ctx, mode, count):
    seen = []
    errors = []

    def serve(listener, i):
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                with conn:
                    conn.settimeout(3)
                    if conn.recv(3, socket.MSG_WAITALL) != b"\x05\x01\x00":
                        raise ValueError()
                    conn.sendall(b"\x05\x00")
                    if conn.recv(10, socket.MSG_WAITALL) != bytes([5,1,0,1,11,12,13,14,1,187]):
                        raise ValueError()
                    conn.sendall(bytes([5,0,0,1,127,0,0,1,0,80]))
                    with ctx.wrap_socket(conn, server_side=True) as peer:
                        request = bytearray()
                        while not request.endswith(b"\r\n\r\n"):
                            data = peer.recv(8192)
                            if not data or len(request) > 8192:
                                raise ValueError()
                            request.extend(data)
                        host = peer.expected
                        lines = request.decode("ascii").split("\r\n")
                        if (lines[1] != "Host: " + host or not lines[2].startswith("User-Agent: Minos/")
                                or lines[3:] != ["Accept-Encoding: identity", "Connection: close", "", ""]):
                            raise ValueError()
                        url = "https://" + host + lines[0].split()[1]
                        meta, blobs = fixture(mode, len(seen))
                        name = NAMES[i]
                        redirect = None
                        code = "200 OK"
                        body = b""
                        if url == API + "latest":
                            seen.append(str(i))
                            if mode == "rate":
                                code = "403 Forbidden"
                            elif mode == "redirect":
                                redirect = API + "elsewhere"
                            elif mode == "large":
                                body = b" "*(512*1024) + meta
                            else:
                                body = meta
                        elif url == WEB + TAG + "/" + name:
                            seen.append("a" + str(i))
                            redirect = {
                                "wrong": "https://other.invalid/out",
                                "relative": "/elsewhere",
                                "traversal": CDN + "%2e%2e?sig=private-test",
                            }.get(mode, CDN + name + "?sig=private-test")
                        elif url == CDN + name + "?sig=private-test":
                            seen.append("b" + str(i))
                            if mode == "cross-back":
                                redirect = WEB + TAG + "/another"
                            else:
                                body = blobs[i]
                                if mode == "digest" and i == 0:
                                    body = body[:-1] + b"\x19"
                                if mode == "size" and i == 1:
                                    body += body
                        else:
                            raise ValueError()
                        if redirect:
                            code = "302 Found\r\nLocation: " + redirect
                        header = f"HTTP/1.1 {code}\r\nConnection: close\r\nContent-Length: {len(body)}\r\n\r\n"
                        try:
                            peer.sendall(header.encode() + body)
                        except (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError):
                            if mode != "large":
                                raise
            except Exception as e:
                errors.append(type(e).__name__)
                return

    with socket.create_server(("127.0.0.1", 0)) as a, socket.create_server(("127.0.0.1", 0)) as b:
        servers = [threading.Thread(target=serve, args=(listener, i)) for i,listener in enumerate((a,b))]
        for server in servers:
            server.start()
        try:
            control = f"{mode} {a.getsockname()[1]} {b.getsockname()[1]}\n".encode()
            result = sp.run([os.environ["MINOS_GEO_LAB"], "--ignored", "--exact", "exchange::isolated_geo"],
                            input=control + Path("ca.pem").read_bytes(), capture_output=True, timeout=30 if mode == "verify" else 7)
        finally:
            a.shutdown(socket.SHUT_RDWR)
            b.shutdown(socket.SHUT_RDWR)
            for server in servers:
                server.join(4)
    output = result.stdout + result.stderr
    if any(secret in output for secret in [b"private-test", b"private.invalid", b"github.com"]):
        raise RuntimeError("Geo diagnostics leaked")
    if errors or result.returncode or b"1 passed" not in output or len(seen) != count:
        raise RuntimeError(f"failed {mode}, {seen}, {errors}, status {result.returncode}")


if __name__ == "__main__":
    ns = isolated()
    if os.geteuid() == 0:
        if sys.argv[1:] == ["tools"]:
            os.environ["MINOS_GEO_TEST_TOOLS"] = "1"
        sp.run(["ip", "link", "set", "lo", "up"], check=True)
        os.execvp("setpriv", ["setpriv", "--reuid=eldar", "--regid=eldar",
                              "--init-groups", "--no-new-privs", "env", "HOME=/home/eldar", sys.executable, __file__, str(ns)])
    with tempfile.TemporaryDirectory() as work:
        os.chdir(work)

        def openssl(*args):
            sp.run(["/usr/bin/openssl", *args], check=True, capture_output=True, timeout=6)

        key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1"]
        openssl("req", "-x509", *key, "-subj", "/CN=Test CA",
                "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", "ca.key", "-out", "ca.pem")
        openssl("req", "-new", *key, "-subj", "/CN=lab.invalid", "-keyout", "host.key", "-out", "host.csr")
        Path("ext").write_text("subjectAltName=DNS:api.github.com,DNS:github.com,DNS:release-assets.githubusercontent.com\n"
                               "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n")
        openssl("x509", "-req", "-in", "host.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-extfile", "ext", "-days", "1", "-out", "host.pem")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("host.pem", "host.key")
        ctx.set_servername_callback(lambda sock, name, _: setattr(sock, "expected", name))
        if os.environ.get("MINOS_GEO_TEST_TOOLS"):
            tool_trial(ctx)
            sys.exit(0)
        for mode, count in {
            "ok":6, "review":7, "manual-only":0, "wrong-proof":1, "check-only":0,
            "same":3, "older":3, "conflict":3, "mixed":2, "invalid":6, "rate":1,
            "large":1, "redirect":1, "wrong":3, "relative":3, "traversal":3,
            "cross-back":4, "digest":4, "size":6, "upgrade":7,
            "review-changed":3, "different-doc":1, "disabled":0,
        }.items():
            trial(ctx, mode, count)
