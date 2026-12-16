"""Private stdin fixture for the ignored real_xray_transports Rust test."""
import contextlib
import json
import os
import socket
import subprocess
import sys
import time

if socket.if_nameindex() != [(1, "lo")]:
    sys.exit("isolated loopback namespace required")

CMD = [os.environ["MINOS_TOOLS"] + "/xray-dist/xray", "run", "-config", "stdin:"]
QUIET = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
LOCAL = "127.0.0.1"


@contextlib.contextmanager
def serve(config, port):
    with subprocess.Popen(CMD, stdin=subprocess.PIPE, **QUIET) as proc:
        try:
            proc.stdin.write(json.dumps(config).encode())
            proc.stdin.close()
            for _ in range(100):
                if proc.poll() is not None:
                    sys.exit("unexpected engine exit")
                with open("/proc/net/tcp", encoding="ascii") as sockets:
                    if any(f"0100007F:{port:04X} 00000000:0000 0A" in line for line in sockets):
                        break
                time.sleep(.02)
            else:
                sys.exit("startup timeout")
            yield
            if proc.poll() is not None:
                sys.exit("engine exited during probe")
        finally:
            proc.kill()


data = sys.stdin.buffer.read()
if subprocess.run(CMD + ["-test"], input=data, timeout=5, **QUIET).returncode:
    sys.exit("preflight rejected")
client = json.loads(data)
client["inbounds"] = [{"listen": LOCAL, "port": 21002, "protocol": "dokodemo-door",
                      "settings": {"address": LOCAL, "port": 21003}}]
client["routing"] = {"rules": [{"network": "tcp", "outboundTag": sys.argv[1]}]}
for password in ("fixture", "incorrect"):
    node = {"log": client["log"], "inbounds": [{
        "listen": LOCAL, "port": 21001, "protocol": "socks",
        "settings": {"auth": "password", "accounts": [{"user": "lab", "pass": password}]}
    }], "outbounds": [{"protocol": "freedom", "sendThrough": "127.0.0.2"}]}
    with serve(node, 21001), serve(client, 21002), socket.create_server((LOCAL, 21003)) as origin:
        origin.settimeout(2)
        with socket.create_connection((LOCAL, 21002), timeout=3) as probe:
            probe.sendall(b"payload")
            if password == "incorrect":
                try:
                    if probe.recv(1):
                        sys.exit("unexpected response")
                except ConnectionResetError:
                    pass
                try:
                    origin.accept()
                except TimeoutError:
                    continue
                sys.exit("unauthorized connection")
            conn, peer = origin.accept()
            with conn:
                conn.settimeout(3)
                if peer[0] != "127.0.0.2" or conn.recv(7, socket.MSG_WAITALL) != b"payload":
                    sys.exit("wrong egress")
                conn.sendall(b"reply")
            if probe.recv(5, socket.MSG_WAITALL) != b"reply":
                sys.exit("incorrect response")
