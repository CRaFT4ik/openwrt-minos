"""Synthetic TLS lab. Run via unittest under unshare -n with MINOS_DOWNLOAD_LAB."""
import base64
import os
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path


def isolated():
    own = os.stat("/proc/self/ns/net").st_ino
    if os.geteuid() and sys.argv[1:] != [str(own)]:
        raise RuntimeError("namespace changed after privilege drop")
    if os.geteuid() == 0 and own == os.stat("/proc/1/ns/net").st_ino:
        raise RuntimeError("fresh network namespace required")
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("only disposable loopback allowed")


@unittest.skipUnless(os.environ.get("MINOS_DOWNLOAD_LAB"), "isolated download driver")
class TestDownload(unittest.TestCase):
    def test_isolated_tls(self):
        isolated()
        sp.run(["unshare", "-n", sys.executable, __file__], timeout=50, check=True)


    def test_isolated_routes(self):
        isolated()
        sp.run(["unshare", "-n", sys.executable, __file__, "routes"], timeout=55, check=True)


def certificates():
    def openssl(*args):
        sp.run(["/usr/bin/openssl", *args], check=True, timeout=5,
               stdout=sp.DEVNULL, stderr=sp.DEVNULL)

    key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    for ca in ["trusted", "untrusted"]:
        openssl("req", "-x509", *key, "-subj", "/CN=Test " + ca,
                "-days", "1", "-addext", "basicConstraints=critical,CA:TRUE",
                "-keyout", ca + ".key", "-out", ca + ".pem")
    openssl("req", "-new", *key, "-subj", "/CN=lab.invalid",
            "-keyout", "host.key", "-out", "host.csr")
    Path("ext").write_text("subjectAltName=DNS:lab.invalid\nbasicConstraints=critical,CA:FALSE\n"
                           "extendedKeyUsage=serverAuth\n", encoding="ascii")
    expired = ["-not_before", "20220101000000Z", "-not_after", "20230101000000Z"]
    for name, validity in [("valid", ["-days", "1"]), ("expired", expired)]:
        openssl("x509", "-req", "-in", "host.csr", "-CA", "trusted.pem",
                "-CAkey", "trusted.key", "-CAcreateserial", "-extfile", "ext",
                *validity, "-out", name + ".pem")


def trial(mode, want):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("expired.pem" if mode == "expired" else "valid.pem", "host.key")
    if mode == "tls12":
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_servername_callback(lambda sock, name, _: setattr(sock, "lab_name", name))
    errors = []
    observed = []
    status = b"HTTP/1.1 200 OK\r\n"
    body = b"secret123"
    node = (b"vless://12345678-1234-1234-1234-123456789abc@host.invalid:443?security=reality"
            b"&type=tcp&encryption=none&flow=xtls-rprx-vision&sni=front.invalid&fp=chrome"
            b"&pbk=hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo&sid=01af#Test")
    length = b"Content-Length: 9\r\n\r\n"
    ok = status + length + body
    chunk = status + b"Transfer-Encoding: chunked\r\n\r\n"
    redirect = b"HTTP/1.1 302 Found\r\nLocation: "
    end = b"\r\nContent-Length: 0\r\n\r\n"
    cases = {
        "chunk": chunk + b"3\r\nsec\r\n6\r\nret123\r\n0\r\n\r\n",
        "short": status + b"Content-Length: %d\r\n\r\n" % (len(node)+1) + node,
        "noend": chunk + b"%x\r\n" % len(node) + node + b"\r\n",
        "tecl": status + b"Transfer-Encoding: chunked\r\n" + length + body,
        "range": status + b"Content-Range: bytes 0-8/16\r\n" + length + body,
        "duplicate": redirect + b"/other\r\nLocation: /wrong" + end,
        "redirect": redirect + b"/next" + end,
        "escape": redirect + b"https://other.invalid/new" + end,
        "cycle": redirect + b"/cycle%2F?x=%2b+%20" + end,
        "huge": status + b"Content-Length: 99999999\r\n\r\n",
        "extra": ok + b"x",
        "compression": status + b"Content-Encoding: gzip\r\n" + length + body,
        "partial": b"HTTP/1.1 206 Partial Content\r\n" + length + body,
    }

    def serve(listener, port):
        try:
            for index in range({"redirect": 2, "slowchain": 2, "wire": 4}.get(mode, 1)):
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(3)
                    if mode == "stale":
                        if conn.recv(1):
                            raise RuntimeError("stale lease sent bytes")
                        return
                    if mode == "handshake":
                        time.sleep(1.2)
                        return
                    with ctx.wrap_socket(conn, server_side=True) as peer:
                        if mode in {"expired", "wrong", "untrusted"}:
                            raise RuntimeError("handshake should have failed")
                        data = bytearray()
                        while not data.endswith(b"\r\n\r\n"):
                            packet = peer.recv(8192)
                            if not packet or len(data) > 8192:
                                raise RuntimeError("incomplete request")
                            data.extend(packet)
                        target = b"/next" if index else b"/" + mode.encode() + b"%2F?x=%2b+%20"
                        if mode == "wire" and index:
                            target = b"/block%d" % index
                        ua = b"Minos/" if mode == "database" else b"private-agent\r\n"
                        if (peer.lab_name != "lab.invalid"
                                or not data.startswith(b"GET " + target + b" HTTP/1.1\r\n")
                                or b"Host: lab.invalid:%d\r\n" % port not in data
                                or b"User-Agent: " + ua not in data
                                or b"x-hwid" in data.lower()):
                            raise RuntimeError("request mismatch")
                        observed.append(index)
                        payload = ok if index else cases.get(mode, ok)
                        if mode == "slowchain":
                            time.sleep(.54)
                            if not index:
                                payload = redirect + b"/next" + end
                        if mode == "database":
                            peer.sendall(chunk)
                            for _ in range(1024):
                                peer.sendall(b"1000\r\n" + b"x"*4096 + b"\r\n")
                            peer.sendall(b"0\r\n\r\n")
                            return
                        if mode == "wire":
                            peer.sendall(redirect + b"/block%d\r\n" % (index+1)
                                         + b"Content-Length: 1398106\r\n\r\n"
                                         + b"x"*1398106)
                            continue
                        for byte in payload:
                            peer.sendall(bytes([byte]))
                            if mode == "slow":
                                time.sleep(.08)
                        if mode == "broken":
                            # Transport EOF halfway through the next TLS record.
                            with socket.socket(fileno=peer.detach()) as raw:
                                raw.sendall(b"\x17\x03\x03\x00\x20abc")
                        if mode == "notify":
                            try:
                                peer.unwrap()
                            except OSError:
                                pass
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass
        except Exception as exc:
            errors.append(type(exc).__name__)

    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(3)
        port = listener.getsockname()[1]
        server = threading.Thread(target=serve, args=(listener, port))
        server.start()
        roots = Path("untrusted.pem" if mode == "untrusted" else "trusted.pem").read_bytes()
        result = sp.run([os.environ["MINOS_DOWNLOAD_LAB"], "--ignored", "--exact",
                         "exchange::isolated_download"],
                        input=f"{mode} {port} {want}\n".encode() + roots, capture_output=True, timeout=5)
        server.join(4)
    output = result.stdout + result.stderr
    if any(secret in output for secret in [body, node[:8], b"private-agent", b"lab.invalid", b"wrong.invalid"]):
        raise RuntimeError("redaction failed")
    if errors or server.is_alive() or result.returncode or b"1 passed" not in output:
        raise RuntimeError(f"download case failed: {mode}, {errors}, status {result.returncode}")
    if mode not in {"handshake", "wrong", "expired", "untrusted", "stale"} and not observed:
        raise RuntimeError("missing request")


def route_server(mode):
    # Every service runs as an ordinary uid without capabilities. The proxy
    # terminates the numeric CONNECT tunnel at our own synthetic TLS server.
    if os.geteuid() == 0:
        raise RuntimeError("unprivileged service required")
    certificates()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("valid.pem", "host.key")
    ctx.set_servername_callback(lambda sock, name, _: setattr(sock, "lab_name", name))
    v6 = mode in {"direct6", "socks6"}
    family = socket.AF_INET6 if v6 else socket.AF_INET
    target = "2606:4700:4700::1111" if v6 else "8.8.8.8"
    direct = mode in {"direct4", "direct6"}
    addr = (target, 17943) if direct else ("::1" if v6 else "127.0.0.1", 17944)

    def recv(peer, count):
        data = peer.recv(count, socket.MSG_WAITALL)
        if len(data) != count:
            raise RuntimeError("short SOCKS request")
        return data

    with socket.create_server(addr, family=family) as server:
        server.settimeout(4)
        print(base64.b64encode(Path("trusted.pem").read_bytes()).decode(), flush=True)
        if mode in {"unmarked", "closed"}:
            # No listener on the actual requested endpoint in these cases.
            return
        conn, _ = server.accept()
        with conn:
            conn.settimeout(3)
            if not direct:
                if recv(conn, 3) != bytes([5, 1, 0]):
                    raise RuntimeError("SOCKS negotiation")
                if mode == "stall":
                    time.sleep(1.2)
                    return
                if mode == "auth":
                    conn.sendall(bytes([5, 2]))
                    return
                conn.sendall(bytes([5, 0]))
                payload = socket.inet_pton(family, target) + (17943).to_bytes(2, "big")
                expected = bytes([5, 1, 0, 4 if v6 else 1]) + payload
                if recv(conn, len(expected)) != expected:
                    raise RuntimeError("SOCKS target mismatch")
                if mode == "refused":
                    conn.sendall(bytes([5, 5, 0, 1]))
                    return
                if mode == "domain":
                    conn.sendall(bytes([5, 0, 0, 3]))
                    return
                for byte in bytes([5, 0, 0, 4 if v6 else 1]) + payload:
                    conn.sendall(bytes([byte]))
            with ctx.wrap_socket(conn, server_side=True) as peer:
                request = bytearray()
                while not request.endswith(b"\r\n\r\n"):
                    data = peer.recv(8192)
                    if not data or len(request) > 8192:
                        raise RuntimeError("incomplete HTTP request")
                    request.extend(data)
                if (peer.lab_name != "lab.invalid"
                        or not request.startswith(b"GET /private-token HTTP/1.1\r\n")
                        or b"Host: lab.invalid:17943\r\n" not in request):
                    raise RuntimeError("TLS identity mismatch")
                body = (b"vless://12345678-1234-1234-1234-123456789abc@host.invalid:443?security=reality"
                        b"&type=tcp&encryption=none&flow=xtls-rprx-vision&sni=front.invalid&fp=chrome"
                        b"&pbk=hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo&sid=01af#Test")
                if mode == "malformed":
                    body += b"\nunsupported"
                size = len(body) + int(mode == "short")
                peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size + body)


def routes():
    isolated()
    for command in [["ip", "addr", "add", "8.8.8.8/32", "dev", "lo"],
                    ["ip", "-6", "addr", "add", "2606:4700:4700::1111/128", "dev", "lo", "nodad"]]:
        sp.run(command, timeout=3, check=True)
    # Reject any unmarked SYN even if the client attempts a direct fallback.
    sp.run(["nft", "-f", "-"], timeout=3, check=True, input=b"""
table inet download_lab {
    counter forbidden {}
    counter marked {}
    chain output {
        type filter hook output priority 0;
        tcp dport 17943 meta mark != 0x04000000 counter name forbidden drop
        tcp dport 17943 meta mark 0x04000000 counter name marked
    }
}
""")

    def count(name):
        stats = sp.check_output(["nft", "list", "counter", "inet", "download_lab", name], timeout=3)
        return int(stats.split(b"packets ")[1].split()[0])

    ns = str(os.stat("/proc/self/ns/net").st_ino)
    user = ["setpriv", "--reuid=1000", "--regid=1000", "--clear-groups", "--no-new-privs"]
    for mode in ["direct4", "direct6", "socks4", "socks6", "unmarked", "closed", "stall",
                 "auth", "domain", "refused", "check", "denied", "preflight", "stale-review",
                 "stale-stage", "expired", "malformed", "short"]:
        with sp.Popen(user + [sys.executable, __file__, ns], stdin=sp.PIPE, stdout=sp.PIPE,
                      env={**os.environ, "MINOS_ROUTE_PEER": "1"}) as peer:
            peer.stdin.write((mode+"\n").encode())
            peer.stdin.close()
            roots = base64.b64decode(peer.stdout.readline())
            if not roots:
                raise RuntimeError("missing test issuer")
            if mode in {"closed", "unmarked"}:
                peer.wait(timeout=3)
            direct = mode in {"direct4", "direct6"}
            marked = count("marked")
            # CAP_NET_RAW is needed only for SO_MARK on the client.
            cap = ["--inh-caps=+net_raw", "--ambient-caps=+net_raw"] if direct else []
            result = sp.run(user + cap + [os.environ["MINOS_DOWNLOAD_LAB"], "--ignored",
                                           "--exact", "pinned::isolated_routes"],
                            input=(mode+"\n").encode()+roots, capture_output=True, timeout=5)
            if peer.wait(timeout=5) or result.returncode or b"1 passed" not in result.stdout:
                raise RuntimeError("route case failed: " + mode)
            if count("forbidden") or (count("marked") > marked) != direct:
                raise RuntimeError("unexpected route: " + mode)
    print("18 pinned route checks passed")


if __name__ == "__main__":
    isolated()
    if os.geteuid() == 0:
        sp.run(["ip", "link", "set", "lo", "up"], timeout=3, check=True)
        if sys.argv[1:] == ["routes"]:
            routes()
            sys.exit(0)
        os.execvp("setpriv", ["setpriv", "--reuid=1000", "--regid=1000", "--clear-groups",
                              "--no-new-privs", sys.executable, __file__,
                              str(os.stat("/proc/self/ns/net").st_ino)])
    with tempfile.TemporaryDirectory() as work:
        os.chdir(work)
        if os.environ.get("MINOS_ROUTE_PEER"):
            route_server(sys.stdin.readline().strip())
            sys.exit(0)
        certificates()
        for case in ["length", "chunk", "redirect", "tls12", "notify"]:
            trial(case, "ok")
        for case in ["wrong", "untrusted", "expired", "broken"]:
            trial(case, "Tls")
        for case in ["short", "noend", "tecl", "range", "duplicate", "extra", "compression"]:
            trial(case, "Framing")
        for case in ["cycle", "escape"]:
            trial(case, "Redirect")
        trial("huge", "Limit")
        trial("partial", "Status")
        trial("slow", "Timeout")
        trial("handshake", "Timeout")
        trial("slowchain", "Timeout")
        trial("wire", "Limit")
        trial("stale", "Route")
        trial("database", "ok")
        print("26 isolated TLS checks passed")
