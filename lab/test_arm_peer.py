"""Run as an ordinary user with MINOS_TOOLS set. No network setup outside unshare."""
from contextlib import ExitStack
import base64
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time

import arm_peer

if not __debug__:
    raise RuntimeError("Run this regression with Python assertions enabled")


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
                          settings=dict(auth="noauth", udp=True))],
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


def no_shortcut(family, target):
    source = ("::1" if family == socket.AF_INET6 else "127.0.0.1", 0)
    with socket.create_connection(target, timeout=3, source_address=source) as sock:
        try:
            sock.sendall(b"direct")
            assert not sock.recv(1)
        except ConnectionResetError:
            pass
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.bind(source)
        sock.settimeout(.3)
        sock.sendto(b"direct", target)
        try:
            sock.recvfrom(1024)
            raise AssertionError("direct UDP succeeded")
        except TimeoutError:
            pass


def socks_echo(family, target, udp):
    with socket.create_connection(("127.0.0.1", 25003), timeout=12) as sock, \
            sock.makefile("rb") as stream:
        sock.sendall(b"\x05\x01\x00")
        assert stream.read(2) == b"\x05\x00"
        kind = b"\x01" if family == socket.AF_INET else b"\x04"
        dest = kind + socket.inet_pton(family, target[0]) + target[1].to_bytes(2, "big")
        request = b"\x03\x00\x01" + bytes(6) if udp else b"\x01\x00" + dest
        sock.sendall(b"\x05" + request)
        assert stream.read(4) == b"\x05\x00\x00\x01"
        relay = socket.inet_ntoa(stream.read(4)), int.from_bytes(stream.read(2), "big")
        if udp:
            assert relay[0] == "127.0.0.1" and relay[1] > 0
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
                datagram.settimeout(8)
                datagram.connect(relay)
                for size in (128, 1200):
                    packet = bytes(3) + dest + os.urandom(size)
                    datagram.send(packet)
                    assert datagram.recv(2048) == packet
        else:
            message = os.urandom(6000)
            sock.sendall(message)
            assert stream.read(len(message)) == message


def check_dns(directory, dns):
    arm_peer._require_private_namespace()
    # Emulate the guest only inside this netns, after peer admission.
    sp.run(["ip", "addr", "add", "198.51.100.1/32", "dev", "lo"], check=True, timeout=5)
    question = bytes.fromhex("cafe01000001000000000000") + b"\x07private\x05Minos\x04test\0\0\1\0\1"
    expected = bytes.fromhex("cafe81800001000100000000") + question[12:] + bytes.fromhex("c00c00010001000000000004")

    def request(index, source, post=True, path="/dns-query"):
        url = f"https://198.51.100.2:{18443+index}{path}"
        cmd = ["curl", "-q", "--silent", "--show-error", "--fail", "--cacert",
               str(directory / "ca.pem"), "--noproxy", ""]
        if source:
            cmd.extend(["--interface", source])
        else:
            cmd.extend(["--socks5", "127.0.0.1:25003"])
        if post:
            cmd.extend(["-H", "Content-Type: application/dns-message", "--data-binary", "@-"])
        else:
            url += "?dns=" + base64.urlsafe_b64encode(question).decode().rstrip("=")
        return sp.run(cmd+[url], input=question if post else b"", stdout=sp.PIPE,
                      stderr=sp.PIPE, timeout=12, env={"PATH": os.defpath})

    for i in range(3):
        answer = request(i, "198.51.100.1", post=i != 1)
        assert answer.returncode == 0 and answer.stdout == expected + bytes([209, 0, 0, 11+i]), answer.stderr
    assert request(1, None).stdout == expected + bytes([209, 0, 0, 12])
    assert request(2, "127.0.0.1").returncode
    assert request(2, "198.51.100.1", path="/other").returncode
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.sendto(question, (arm_peer.WAN, 53))
        assert sock.recv(512)[3] == 0x83
    with socket.create_connection((arm_peer.WAN, 53), timeout=3) as sock:
        sock.sendall(len(question).to_bytes(2, "big") + question)
        with sock.makefile("rb") as reader:
            assert reader.read(6)[5] == 0x83
    assert dns.snapshot() == dict(direct=[1, 1, 1], tunnel=[0, 1, 0], wrong=2,
                                  udp53=1, tcp53=1, leaks=2, local=6), dns.snapshot()
    rows = dns.plain_questions()
    assert [row["path"] for row in rows] == ["udp53", "tcp53"]
    assert all(row["source"] == arm_peer.WAN and row["port"] > 0
               and row["name"] == "private.minos.test" and row["qtype"] == 1 for row in rows)
    question = question[:12] + b"\x012\x07openwrt\x04pool\x03ntp\x03org\0\0\1\0\1"
    result = request(0, "198.51.100.1")
    assert result.returncode == 0 and result.stdout[-4:] == socket.inet_aton("209.0.0.6")
    routes = json.loads(arm_peer._ip("-j", "-4", "route", "show", "table", "all"))
    local, = [route for route in routes if route["dst"] == "209.0.0.6"]
    assert local["dev"] == "lo" and local["type"] == "local" and local["protocol"] == "kernel"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as clock:
        clock.bind(("198.51.100.1", 0))
        clock.connect(("209.0.0.6", 123))
        clock.settimeout(3)
        clock.send(b"\x23")
        clock.send(b"\x24" + bytes(47))
        for version in (3, 4):
            stamp = os.urandom(8)
            clock.send(bytes([(version << 3) | 3]) + bytes(39) + stamp)
            reply = clock.recv(512)
            assert len(reply) == 48 and reply[:2] == bytes([(version << 3) | 4, 1])
            assert reply[24:32] == stamp and reply[16:24] <= reply[32:40] <= reply[40:48]
            assert abs(int.from_bytes(reply[40:44], "big") - 2208988800 - time.time()) < 3
    assert dns.ntp_snapshot() == dict(requests=4, bad=2, replies=2, doh=[1, 0, 0])


def exercise(directory):
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("expected an empty namespace")

    def run(*args):
        sp.run(["ip", *args], check=True, timeout=5)

    run("link", "set", "lo", "up")
    refused(directory)
    run("tuntap", "add", "tap0", "mode", "tap")
    run("addr", "add", "198.51.100.2/24", "dev", "tap0")
    run("addr", "add", "2001:db8:4::2/64", "dev", "tap0", "nodad")
    run("link", "set", "tap0", "up")
    run("link", "add", "foreign", "type", "dummy")
    refused(directory)
    run("link", "del", "foreign")
    run("route", "add", "default", "dev", "tap0")
    refused(directory)
    run("route", "del", "default", "dev", "tap0")

    from arm_doh import Counters
    dns = Counters()
    with arm_peer.server(directory, dns=dns) as peer, ExitStack() as stack:
        assert json.loads((directory / "client.json").read_text()) == peer
        client(stack, peer)
        assert peer["echo_host6"] == "2001:db8:5::5"
        result = sp.check_output([
            "curl", "-q", "--silent", "--show-error", "--fail", "--cacert",
            str(directory / "ca.pem"), "--socks5", "127.0.0.1:25003",
            "--noproxy", "", "--write-out", "%{http_code}", peer["health"],
        ], timeout=22, env={"PATH": os.defpath})
        assert result == b"204"
        check_dns(directory, dns)
        for family, key in [(socket.AF_INET, "echo_host"), (socket.AF_INET6, "echo_host6")]:
            target = peer[key], peer["echo_port"]
            no_shortcut(family, target)
            for udp in (False, True):
                socks_echo(family, target, udp)
    loopback = sp.check_output(["ip", "addr", "show", "lo"], timeout=3)
    assert b"209.0.0." not in loopback and b"2001:db8:5:" not in loopback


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
