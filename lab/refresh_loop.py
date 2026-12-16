"""Private REALITY peer for refresh_loop.rs. Exit 10 requires explicit rejection."""
import json
import os
import select
import socket
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

if socket.if_nameindex() != [(1, "lo")]:
    sys.exit("requires a fresh loopback-only namespace")

XRAY = os.environ["MINOS_TOOLS"] + "/xray-dist/xray"
LOCAL = "127.0.0.1"
QUIET = dict(stdout=sp.DEVNULL, stderr=sp.DEVNULL)


def start(stack, cmd, port, config=None, capture=False, **kw):
    out = sp.PIPE if capture else sp.DEVNULL
    proc = stack.enter_context(sp.Popen(cmd, stdin=sp.PIPE, stdout=out, stderr=sp.DEVNULL, **kw))
    stack.callback(proc.kill)
    if config is not None:
        proc.stdin.write(json.dumps(config).encode())
    proc.stdin.close()
    for _ in range(150):
        if proc.poll() is not None:
            sys.exit("lab service exited")
        if any(f"0100007F:{port:04X} 00000000:0000 0A" in row
               for row in Path("/proc/net/tcp").read_text().splitlines()):
            return proc
        time.sleep(.02)
    sys.exit("lab startup timeout")


def probe(config, tag, private_key):
    with ExitStack() as stack:
        tmp = stack.enter_context(tempfile.TemporaryDirectory())
        sp.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                "-subj", "/CN=front.invalid", "-keyout", "key", "-out", "cert"],
               cwd=tmp, timeout=5, check=True, **QUIET)
        front = start(stack, ["openssl", "s_server", "-accept", LOCAL + ":23442",
                              "-cert", "cert", "-key", "key", "-alpn", "h2,http/1.1",
                              "-tls1_3", "-groups", "X25519", "-www", "-quiet"], 23442, cwd=tmp)
        inbound = dict(listen=LOCAL, port=23441, protocol="vless", settings=dict(
            clients=[dict(id="12345678-1234-1234-1234-123456789abc", flow="xtls-rprx-vision")],
            decryption="none"), streamSettings=dict(network="raw", security="reality",
            realitySettings=dict(target=LOCAL + ":23442", serverNames=["front.invalid"],
                                 privateKey=private_key, shortIds=["abcd"])))
        server = dict(log=dict(loglevel='info'), inbounds=[inbound], outbounds=[dict(
            protocol="freedom", settings=dict(finalRules=[dict(action="allow")]),
            sendThrough="127.0.0.2")])
        cmd = [XRAY, "run", "-format", "json", "-config", "stdin:"]
        node = start(stack, cmd, 23441, server, capture=True)
        origin = stack.enter_context(socket.create_server((LOCAL, 0)))

        config["inbounds"] = [dict(listen=LOCAL, port=23443, protocol="dokodemo-door",
                                   settings=dict(address=LOCAL, port=origin.getsockname()[1]))]
        config["routing"] = dict(rules=[dict(network="tcp", outboundTag=tag)])
        client = start(stack, cmd, 23443, config)
        sock = stack.enter_context(socket.create_connection((LOCAL, 23443), timeout=24))
        data = os.urandom(96)
        sock.sendall(data)
        # A slow handshake or a dead fixture is not evidence of key rejection.
        deadline = time.monotonic() + 22
        events = bytearray()
        while True:
            ready, _, _ = select.select([origin, node.stdout], [], [], max(0, deadline - time.monotonic()))
            if origin in ready:
                peer, address = origin.accept()
                break
            if node.stdout not in ready or time.monotonic() >= deadline:
                sys.exit("authentication probe timeout")
            chunk = os.read(node.stdout.fileno(), 4096)
            if not chunk or len(events) + len(chunk) > 32768:
                sys.exit("unexpected server output")
            events.extend(chunk)
            if b"authentication failed" in events:
                if select.select([origin], [], [], 1)[0]:
                    sys.exit("unexpected fallback connection")
                if any(p.poll() is not None for p in (front, node, client)):
                    sys.exit("fixture process failed")
                sys.exit(10)
        with peer:
            peer.settimeout(4)
            if address[0] != "127.0.0.2" or peer.recv(len(data), socket.MSG_WAITALL) != data:
                sys.exit("wrong path or payload")
            peer.sendall(data[::-1])
            if sock.recv(len(data), socket.MSG_WAITALL) != data[::-1]:
                sys.exit("wrong response")


private, public = [line.split()[-1].decode() for line in
                   sp.check_output([XRAY, "x25519"], timeout=5).splitlines()[:2]]
print(public, flush=True)
candidate = json.load(sys.stdin)
routes = {}
for outbound in candidate["outbounds"]:
    if outbound["protocol"] == "vless":
        reality = outbound["streamSettings"]["realitySettings"]
        if reality["serverName"] != "front.invalid":
            sys.exit("stale server name")
        routes.setdefault(reality["fingerprint"], []).append(outbound["tag"])
if {k: len(v) for k, v in routes.items()} != {"chrome": 6, "firefox": 1}:
    sys.exit("manual fingerprint was lost")
for tags in routes.values():
    probe(candidate, tags[0], private)
