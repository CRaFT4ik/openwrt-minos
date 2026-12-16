"""Disposable forwarding fixture. Run inside an outer unshared network namespace."""
import fcntl
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from lab.net import Topology
from lab.oracle import _join, _syn, PACKET_STATISTICS, SOL_PACKET


FAMILIES = [(socket.AF_INET, "198.51.100.2", "198.51.100.1", "192.0.2.1"),
            (socket.AF_INET6, "2001:db8:4::2", "2001:db8:4::1", "2001:db8:1::1")]
RULE = "pref 1 not iif lo prohibit protocol 243"


@unittest.skipUnless(os.environ.get("MINOS_RESCUE_LAB"), "requires minos-core libtest")
class Rescue(unittest.TestCase):
    def setUp(self):
        self.net = self.enterContext(Topology())
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def command(self, cmd):
        return self.net.run("router", cmd.split()).stdout

    def guard(self, action, early=False):
        namespace = ["unshare", "-n"] if early else ["ip", "netns", "exec", self.net.names["router"]]
        command = [*namespace, "env",
                   "MINOS_RESCUE_LAB=isolated", f"MINOS_RESCUE_DIR={self.root}",
                   f"MINOS_RESCUE_ACTION={action}", os.environ["MINOS_RESCUE_LAB"],
                   "--ignored", "--exact", "rescue::tests::kernel", "--nocapture"]
        result = subprocess.run(command, timeout=30, capture_output=True, text=True)
        killed = action.startswith("cut-")
        self.assertEqual(result.returncode, -signal.SIGKILL if killed else 0, result.stderr)
        if killed:
            self.assertIn(action, result.stderr.splitlines())
        else:
            self.assertIn("1 passed", result.stdout)

    def state(self):
        return [self.command(cmd) for cmd in
                ["ip -4 -d rule", "ip -6 -d rule", "nft -nja list ruleset"]]

    def test_before_interfaces(self):
        # A fresh network namespace has only a down loopback.
        self.guard("install", early=True)
        # Its owner record cannot be transferred to the router namespace.
        self.denied()

    def test_watcher_cannot_issue_or_restore_boot_authority(self):
        old = self.state()
        self.guard("no-gate")
        self.assertEqual(self.state(), old)
        self.guard("install")
        self.guard("no-gate")
        self.guard("fixture-admit")
        self.command(f"ip -4 rule del {RULE}")
        self.command(f"ip -6 rule del {RULE}")
        self.guard("maintain")
        self.guard("verify")
        self.command("nft delete table inet minos_rescue")
        self.guard("maintain")
        self.guard("verify")
        self.guard("fixture-withdraw")
        self.command("nft delete table inet minos_rescue")
        old = self.state()
        self.guard("no-gate")
        self.assertEqual(self.state(), old)

    def test_withdrawal_survives_watcher_restart(self):
        self.guard("install")
        self.guard("fixture-admit")
        for complete in [False, True]:
            for family in ["-4", "-6"]:
                self.command(f"ip {family} rule del {RULE}")
            self.guard("fixture-release")
            if complete:
                self.command("nft delete table inet minos_rescue")
                old = self.state()
                self.guard("withdrawn")
                self.assertEqual(self.state(), old)
            else:
                self.guard("maintain")
                self.guard("verify")

    def test_interrupted(self):
        self.guard("cut-nft")
        self.guard("invalid")
        self.guard("cut-v4")
        self.guard("invalid")
        self.guard("install")
        old = self.state()
        self.guard("install")
        self.guard("verify")
        self.assertEqual(old, self.state())
        (self.root / "owner.witness").unlink()
        self.guard("invalid")
        self.guard("denied")
        self.assertEqual(old, self.state())

    def denied(self):
        old = self.state()
        self.guard("invalid")
        self.guard("denied")
        self.assertEqual(old, self.state())

    def test_foreign(self):
        self.guard("untrusted")
        for family in ["-4", "-6"]:
            for args in [RULE, "pref 1 lookup main", "pref 0 lookup main",
                         "pref 50 lookup main protocol 243"]:
                self.command(f"ip {family} rule add {args}")
                self.denied()
                self.command(f"ip {family} rule del {args}")
        self.command("nft add table inet minos_rescue")
        self.denied()
        self.assertFalse((self.root / "owner").exists())

    def test_local_table_and_broadcast(self):
        for command in ["ip -4 route add 203.0.113.42/32 dev wan table local",
                        "ip -6 route add 2001:db8:deca::1/128 dev wan table local"]:
            self.command(command)
            self.denied()
            self.command(command.replace(" add ", " del "))
        self.command("sysctl -qw net.ipv4.conf.all.bc_forwarding=1")
        self.denied()

    def test_lock(self):
        self.guard("install")
        old = self.state()
        with (self.root / "writer").open("rb") as f:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.guard("locked")
        self.assertEqual(self.state(), old)
        self.guard("verify")

    def test_replay(self):
        self.guard("install")
        listing = self.command("nft list table inet minos_rescue")
        self.command("nft delete table inet minos_rescue")
        subprocess.run(["ip", "netns", "exec", self.net.names["router"], "nft", "-f", "-"],
                       input=listing, text=True, timeout=3, check=True)
        self.denied()

    def test_drift(self):
        self.guard("install")
        self.command("nft add chain inet minos_rescue unexpected")
        self.denied()
        self.command("nft delete chain inet minos_rescue unexpected")
        self.command("ip -4 rule add pref 1 lookup main")
        self.denied()
        self.command("ip -4 rule del pref 1 lookup main")
        self.guard("verify")
        (self.root / "owner").unlink()
        self.denied()

    def sock(self, role, *args):
        with ThreadPoolExecutor(1, initializer=_join, initargs=(self.net.names[role],)) as worker:
            s = self.enterContext(worker.submit(socket.socket, *args).result(timeout=3))
            s.settimeout(2)
            return s

    def connection(self, role, target, family, host):
        listener = self.sock(target, family, socket.SOCK_STREAM)
        listener.bind((host, 0))
        listener.listen()
        client = self.sock(role, family, socket.SOCK_STREAM)
        client.connect(listener.getsockname())
        server, _ = listener.accept()
        self.enterContext(server)
        server.settimeout(2)
        listener.close()
        self.exchange(client, server)
        return client, server

    def exchange(self, a, b):
        for sender, receiver in [(a, b), (b, a)]:
            marker = os.urandom(24)
            sender.sendall(marker)
            self.assertEqual(receiver.recv(len(marker), socket.MSG_WAITALL), marker)

    def drain(self):
        for side, receiver in enumerate(self.capture):
            for _ in range(4096):
                try:
                    frame, addr = receiver.recvfrom(65536)
                except BlockingIOError:
                    break
                if addr[2] == socket.PACKET_OUTGOING:
                    continue
                syn = _syn(frame)
                for key, counts in self.seen.items():
                    if (key == syn if isinstance(key, tuple) else key in frame):
                        counts[side] += 1
            else:
                self.fail("capture failed to drain")
            _, drops = struct.unpack("II", receiver.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
            self.assertEqual(drops, 0)

    def probe(self, stage, allow):
        for pair in self.management:
            self.exchange(*pair)
        for family, host, router, lan in FAMILIES:
            for role, address in [("wan", router), ("lan", lan)]:
                self.connection(role, "router", family, address)
            for port in [53, 443, 31020]:
                marker = os.urandom(24)
                self.seen[marker] = [0, 0, allow, stage, family, port]
                self.senders[family].sendto(marker, (host, port))
            # Exactly one new SYN and one packet on an established stream.
            with self.sock("lan", family, socket.SOCK_STREAM) as fresh:
                fresh.setblocking(False)
                port = 31021 + len(self.seen)
                fresh.connect_ex((host, port))
                key = (*fresh.getsockname()[:2], host, port)
                self.seen[key] = [0, 0, allow, stage, family, "SYN"]
            client, peer = self.streams[family].pop()
            marker = os.urandom(24)
            self.seen[marker] = [0, 0, allow, stage, family, "TCP"]
            client.sendall(marker)
            if allow:
                self.assertEqual(peer.recv(24, socket.MSG_WAITALL), marker)
            # Do not let a retransmission become a new positive after cleanup.
            client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            client.close()
            peer.close()

        end = time.monotonic() + 3
        while time.monotonic() < end:
            select.select(self.capture, [], [], 0.1)
            self.drain()
            if all(i and (not yes or o) for i, o, yes, *_ in self.seen.values()):
                break
        time.sleep(0.2)
        self.drain()
        for i, o, yes, *label in self.seen.values():
            self.assertEqual((i, o), (1, int(yes)), label)

    def test_transit(self):
        self.seen = {}
        self.capture = []
        self.management = []
        self.streams = {}
        self.senders = {}
        for role, device in [("router", "lan"), ("wan", "eth0")]:
            capture = self.sock(role, socket.AF_PACKET, socket.SOCK_RAW, 0)
            capture.bind((device, 3))
            capture.setblocking(False)
            self.capture.append(capture)
        for family, host, router, lan in FAMILIES:
            self.management.append(self.connection("wan", "router", family, router))
            self.management.append(self.connection("lan", "router", family, lan))
            self.senders[family] = self.sock("lan", family, socket.SOCK_DGRAM)
            for port in [53, 443, 31020]:
                self.sock("wan", family, socket.SOCK_DGRAM).bind((host, port))
            self.streams[family] = [self.connection("lan", "wan", family, host) for _ in range(5)]
        self.probe("before", True)
        self.guard("install")
        self.probe("both", False)
        self.command("nft flush ruleset")
        self.guard("invalid")
        # A forged mark selects a permissive lookup below priority 1.
        # The independent routing barrier must stop it before that lookup.
        for family in ["-4", "-6"]:
            self.command(f"ip {family} rule add pref 2 fwmark 0xffffffff lookup main")
        self.command("nft add table inet injector")
        self.command("nft add chain inet injector pre { type filter hook prerouting priority -200 ; }")
        self.command("nft add rule inet injector pre iifname lan meta mark set 0xffffffff")
        self.probe("routing", False)
        self.guard("install")
        for family in ["-4", "-6"]:
            self.command(f"ip {family} rule del {RULE}")
        self.guard("invalid")
        self.probe("nft", False)
        self.guard("install")
        self.guard("verify")
        # No release API. Only the isolated fixture removes its own objects.
        self.command("nft delete table inet minos_rescue")
        for family in ["-4", "-6"]:
            self.command(f"ip {family} rule del {RULE}")
        self.probe("after", True)
