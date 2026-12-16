"""Private stdin test driver for the ignored Rust real_xray_policy test."""
import contextlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

LOCAL = "127.0.0.1"
ORIGIN = 21999


def field(number, data):
    assert len(data) < 128
    return bytes([8 * number + 2, len(data)]) + data


def assets(path):
    def entry(name, value):
        return field(1, field(1, name.upper().encode()) + field(2, value))

    sites = ["ad0", "private0", "blocked0", "ru0", "ru1", "de0", "de1"]
    Path(path, "geosite.dat").write_bytes(b"".join(
        entry(name, b"\x08\x03" + field(2, (("ad0" if name == "ru1" else name) + ".test").encode()))
        for name in sites))  # ad0 matches both deny and the later direct group
    Path(path, "geoip.dat").write_bytes(b"".join(
        entry(name, field(1, socket.inet_aton(f"127.0.0.{i}")) + b"\x10\x20")
        for i, name in enumerate(["private", "blocked", "ru"], 5)))


@contextlib.contextmanager
def serve(config, port):
    cmd = [os.environ["MINOS_TOOLS"] + "/xray-dist/xray", "run", "-config", "stdin:"]
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as proc:
        try:
            proc.stdin.write(json.dumps(config).encode())
            proc.stdin.close()
            for _ in range(100):
                if proc.poll() is not None:
                    sys.exit("engine startup failed")
                if any(f":{port:04X} " in row.split()[1] + " " and row.split()[3] == "0A"
                       for family in ("tcp", "tcp6")
                       for row in Path("/proc/net", family).read_text().splitlines()[1:]):
                    break
                time.sleep(.02)
            else:
                sys.exit("startup timeout")
            yield
            assert proc.poll() is None
        finally:
            proc.kill()


def dns(server):
    while True:
        q, peer = server.recvfrom(4096)
        end = q.index(0, 12) + 5
        a = q[end-4:end-2] == b"\x00\x01"
        ip = "127.0.0.5" if b"lookup" in q else LOCAL
        answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x05\x00\x04" + socket.inet_aton(ip)
        server.sendto(q[:2] + b"\x81\x80\x00\x01" + bytes([0, a]) +
                      bytes(4) + q[12:end] + (answer if a else b""), peer)


def check(origin, port, name, expected, http=False, auth=False, reject=False, source=LOCAL,
          web=False):
    data = os.urandom(24)
    if web:
        data = b"GET / HTTP/1.1\r\nHost: " + name.encode() + b"\r\n\r\n" + data
    with socket.create_connection((LOCAL, port), timeout=3, source_address=(source, 0)) as c:
        if http:
            cred = b"Proxy-Authorization: Basic bGFiOmZpeHR1cmU=\r\n" if auth else b""
            host = f"{name}:{ORIGIN}".encode()
            c.sendall(b"CONNECT " + host + b" HTTP/1.1\r\nHost: " + host + b"\r\n" + cred + b"\r\n")
            response = c.recv(4096)
            assert response.startswith(b"HTTP/1.1 " + (b"407" if reject else b"200"))
        else:
            c.sendall(b"\x05\x01\x02" if auth else b"\x05\x01\x00")
            method = c.recv(2, socket.MSG_WAITALL)
            if auth:
                assert method == b"\x05\x02"
                c.sendall(b"\x01\x03lab\x07" + (b"invalid" if reject else b"fixture"))
                result = c.recv(2, socket.MSG_WAITALL)
                assert result[:1] == bytes([1]) and (result[1] != 0) == reject
            else:
                assert method == b"\x05\x00"
            if not reject:
                c.sendall(bytes([5, 1, 0, 3, len(name)]) + name.encode() + ORIGIN.to_bytes(2, "big"))
                assert c.recv(10, socket.MSG_WAITALL)[:2] == bytes([5, 0])
        if not reject:
            c.sendall(data)
        origin.settimeout(.4 if expected is None else 3)
        try:
            conn, peer = origin.accept()
        except TimeoutError:
            if expected is None:
                return
            sys.exit("missing origin connection")
        with conn:
            assert peer[0] == f"127.0.0.{expected}", "wrong egress"
            conn.settimeout(3)
            assert conn.recv(len(data), socket.MSG_WAITALL) == data
            conn.sendall(data)
            assert c.recv(len(data), socket.MSG_WAITALL) == data


def udp_proxy():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as origin, \
         socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client, \
         socket.create_connection((LOCAL, 10801), timeout=3) as control:
        origin.bind((LOCAL, ORIGIN))
        origin.settimeout(3)
        client.settimeout(3)
        header = bytes([0, 0, 0, 1]) + socket.inet_aton(LOCAL) + ORIGIN.to_bytes(2, "big")
        payload = os.urandom(18)
        control.sendall(bytes([5, 1, 0]))
        assert control.recv(2) == bytes([5, 0])
        control.sendall(bytes([5, 3, 0, 1]) + bytes(6))
        reply = control.recv(10, socket.MSG_WAITALL)
        assert reply[:2] == bytes([5, 0])
        relay = (LOCAL, int.from_bytes(reply[-2:], "big"))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
            other.bind(("127.0.0.7", 0))
            other.sendto(header + os.urandom(18), relay)
            origin.settimeout(.4)
            try:
                origin.recvfrom(1024)
            except TimeoutError:
                pass
            else:
                sys.exit("unauthorized UDP sender")
            origin.settimeout(3)
        client.sendto(header + payload, relay)
        request, peer = origin.recvfrom(1024)
        assert request == payload and peer[0] == LOCAL
        origin.sendto(request, peer)
        assert client.recv(1024) == header + payload


def main(mode):
    if socket.if_nameindex() != [(1, "lo")]:
        sys.exit("isolated loopback namespace required")
    config = json.load(sys.stdin)
    with contextlib.ExitStack() as stack:
        path = stack.enter_context(tempfile.TemporaryDirectory())
        assets(path)
        os.environ["XRAY_LOCATION_ASSET"] = path
        server = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        server.bind((LOCAL, 21553))
        threading.Thread(target=dns, args=(server,), daemon=True).start()
        for i in range(3):
            port = 21011 + i
            node = {"log": config["log"], "inbounds": [
                {"listen": LOCAL, "port": port, "protocol": "socks", "settings": {}}],
                "outbounds": [{"protocol": "freedom", "sendThrough": f"127.0.0.{i+2}",
                               "settings": {"redirect": f"{LOCAL}:{ORIGIN}"}}]}
            stack.enter_context(serve(node, port))
        if mode == "direct_udp":
            stack.enter_context(serve(config, 10801))
            udp_proxy()
            return
        stack.enter_context(serve(config, 10800))
        origin = stack.enter_context(socket.create_server(("0.0.0.0", ORIGIN)))
        if mode == "imported":
            for name, peer in [("warp0.invalid", 2), ("de0.test", 3), ("private0.test", 1),
                               ("ad0.test", None), ("blocked0.test", 4), ("lookup.test", 1),
                               ("default.test", 4), ("canary20.invalid", 4)]:
                check(origin, 10800, name, peer)
            check(origin, 10801, "default.test", 1)
            check(origin, 10802, "default.test", 1, http=True)
        elif mode == "authenticated":
            for port, http in [(10801, False), (10801, True), (10802, True)]:
                check(origin, port, "default.test", 1, http=http, auth=True)
                check(origin, port, "default.test", None, http=http, auth=not http, reject=True)
        else:
            check(origin, 10800, "ok.test", 1, web=True)
            check(origin, 10800, "ok.test", None)
            check(origin, 10800, "ok.test", None, source="127.0.0.8", web=True)
            check(origin, 10800, "excluded.test", None, web=True)


if __name__ == "__main__":
    main(sys.argv[1])
