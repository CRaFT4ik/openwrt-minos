"""Run as an ordinary user with MINOS_TOOLS set. No network setup outside unshare."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile

import arm_peer


def refused(directory):
    try:
        with arm_peer.server(directory):
            raise AssertionError("foreign namespace accepted")
    except RuntimeError as err:
        if str(err) != "expected isolated WAN namespace":
            raise


def client(stack, node):
    profile = {
        "inbounds": [dict(listen="127.0.0.1", port=25003, protocol="socks",
                          settings=dict(auth="noauth"))],
        "outbounds": [dict(protocol="vless", settings=dict(vnext=[dict(
            address=node["host"], port=node["port"], users=[dict(
                id=node["uuid"], flow=node["flow"], encryption="none")])]),
            streamSettings=dict(network="raw", security="reality",
                                realitySettings=dict(serverName=node["server_name"],
                                                     publicKey=node["public_key"],
                                                     shortId=node["short_id"],
                                                     fingerprint=node["fingerprint"])))],
    }
    return arm_peer._xray(stack, profile, "127.0.0.1", 25003)


def exercise(directory):
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("expected an empty namespace")

    def run(*args):
        sp.run(["ip", *args], check=True, timeout=5)

    run("link", "set", "lo", "up")
    refused(directory)
    run("tuntap", "add", "tap0", "mode", "tap")
    run("addr", "add", "198.51.100.2/24", "dev", "tap0")
    run("addr", "add", "2001:db8:4::2/64", "dev", "tap0")
    run("link", "set", "tap0", "up")
    run("link", "add", "foreign", "type", "dummy")
    refused(directory)
    run("link", "del", "foreign")
    run("route", "add", "default", "dev", "tap0")
    refused(directory)
    run("route", "del", "default", "dev", "tap0")

    with arm_peer.server(directory) as peer, ExitStack() as stack:
        assert json.loads((directory / "client.json").read_text()) == peer
        client(stack, peer)
        target = peer["echo_host"], peer["echo_port"]
        with socket.create_connection(target, timeout=3) as sock:
            try:
                sock.sendall(b"direct")
                assert not sock.recv(1)
            except ConnectionResetError:
                pass
        result = sp.check_output([
            "curl", "-q", "--silent", "--show-error", "--fail", "--cacert",
            str(directory / "ca.pem"), "--socks5", "127.0.0.1:25003",
            "--noproxy", "", "--write-out", "%{http_code}", peer["health"],
        ], timeout=22, env={"PATH": os.defpath})
        assert result == b"204"
        with socket.create_connection(("127.0.0.1", 25003), timeout=12) as sock:
            sock.sendall(b"\x05\x01\x00")
            assert sock.recv(2, socket.MSG_WAITALL) == b"\x05\x00"
            sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(target[0])
                         + target[1].to_bytes(2, "big"))
            assert sock.recv(10, socket.MSG_WAITALL)[:2] == b"\x05\x00"
            message = os.urandom(6000)
            sock.sendall(message)
            with sock.makefile("rb") as stream:
                assert stream.read(len(message)) == message
    assert b"209.0.0." not in sp.check_output(["ip", "addr", "show", "lo"], timeout=3)


if __name__ == "__main__":
    if len(sys.argv) == 1 and os.geteuid() != 0:
        with tempfile.TemporaryDirectory() as tmp:
            refused(Path(tmp))
        sp.run(["unshare", "-Urn", sys.executable, "-B", __file__, "--isolated"],
               check=True, timeout=55)
    elif sys.argv[1:] == ["--isolated"]:
        arm_peer._require_private_namespace()
        with tempfile.TemporaryDirectory() as tmp:
            exercise(Path(tmp))
    else:
        sys.exit("run unprivileged")
