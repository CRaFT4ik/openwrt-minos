"""Set MINOS_DISPATCH_LAB to cargo test --test dispatch --no-run's executable."""
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import unittest

from lab import test_acl, test_dns_capture as dns
from lab.test_guard import apply, nft
from lab.test_xray_policy import assets


class Generated(unittest.TestCase):
    setUp = dns.DnsCapture.setUp
    query = dns.DnsCapture.query
    responder = dns.DnsCapture.responder
    guarded = test_acl.OrderedAcl.guarded

    def transition(self, proc):
        owned = self.s.owned
        foreign = dict(reserved_bits=0, tables=[], rules=[])
        observed = dict(v4=foreign, v6=foreign, owned=owned.rpdb if owned else [],
                        nft=owned.nft if owned else "absent")
        proc.stdin.write(json.dumps([dict(self.policy, bypass=[]), observed]) + "\n")
        proc.stdin.flush()
        while select.select([proc.stdout], [], [], 45)[0]:
            line = proc.stdout.readline()
            if not line:
                break
            if "PLAN " in line:
                self.s.owned = apply(self.s.net, json.loads(line.split("PLAN ")[1]), owned)
                return
        self.fail("no plan received")

    def test_import(self):
        with tempfile.TemporaryDirectory() as path:
            assets(path)
            run = self.s.net.run("router", ["env", "DISPATCH_ASSETS=" + path,
                                             os.environ["MINOS_DISPATCH_LAB"], "--ignored",
                                             "--exact", "imported_configs"], timeout=35)
            self.assertIn("1 passed", run.stdout)

    def test_engines(self):
        self.exercise(True)

    def test_without_local(self):
        self.exercise(False)

    def exercise(self, local):
        net = self.s.net
        for dev in ("all", "default", *net.networks):
            key = f"net.ipv4.conf.{dev}.route_localnet"
            self.assertEqual(net.run("router", ["sysctl", "-n", key]).stdout.strip(), "0")
        # Require positive ICMP port-unreachable evidence for each UDP
        # probe. Disable rate limiting only in this disposable router.
        net.run("router", ["sysctl", "-qw", "net.ipv4.icmp_ratelimit=0",
                           "net.ipv6.icmp.ratelimit=0"])
        self.s.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        ssh = self.s.ssh()
        self.s.check_ssh(ssh)
        self.responder("wan", 5454)
        for host, udp in dns.CASES:
            self.query(host, udp, dns.DIRECT, "router", port=5454)
        env = os.environ.copy()
        if not local:
            env["NO_LOCAL"] = "1"
        proc = self.s.launch("router", os.environ["MINOS_DISPATCH_LAB"],
                             "--ignored", "--exact", "engines", "--nocapture",
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             env=env, text=True)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.stdin.close)
        for stage in ("guard", "live", "stop"):
            self.transition(proc)
            for host, udp in dns.CASES:
                self.query(host, udp, dns.LOCAL)
                self.query(host, udp, dns.DIRECT, "docker", port=5353)
                if stage == "live":
                    self.query(host, udp, dns.DIRECT, port=5353)
                    for role in ("router", "bypass"):
                        self.blocked(host, udp, role)
                else:
                    self.guarded(host, udp, "lan")
                    self.query(host, udp, dns.DIRECT, "router", port=5353)
            if stage in ("live", "stop"):
                # The engines still own these sockets until the final acknowledgment.
                for address in ("192.0.2.1", "2001:db8:1::1"):
                    with self.s.socket("lan", address) as sock:
                        sock.settimeout(.18)
                        with self.assertRaises(TimeoutError):
                            sock.connect((address, 17992))
            if stage == "live":
                if local:
                    with self.s.connect("router", "127.0.0.1", 10800) as sock:
                        sock.sendall(bytes.fromhex("050100"))
                        self.assertEqual(sock.recv(2, socket.MSG_WAITALL), bytes([5, 0]))
                else:
                    with self.assertRaises(ConnectionRefusedError):
                        self.s.connect("router", "127.0.0.1", 10800)
        # Only the disposable router child loses its firewall. Keep the
        # engines running until every socket has been challenged.
        self.assertNotEqual(net.run("router", ["readlink", "/proc/self/ns/net"]).stdout.strip(),
                            os.readlink("/proc/self/ns/net"))
        self.s.check_ssh(ssh)
        nft(net, "flush ruleset\n")
        for host, udp in dns.CASES:
            address = "2001:db8:1::1" if ":" in host else "192.0.2.1"
            for port in range(17991, 17994):
                with self.subTest(address=address, udp=udp, port=port):
                    with self.s.socket("lan", address, udp) as sock:
                        sock.settimeout(1)
                        with self.assertRaises(ConnectionRefusedError):
                            sock.connect((address, port))
                            if udp:
                                sock.sendall(os.urandom(24))
                                sock.recv(128)
        listeners = net.run("router", ["ss", "-Hlnut"]).stdout.splitlines()
        for port in range(17991, 17994):
            endpoints = [(row[0], row[4]) for line in listeners if
                         (row := line.split())[4].endswith(f":{port}")]
            self.assertCountEqual(endpoints, [(proto, f"{address}:{port}")
                                              for proto in ("tcp", "udp")
                                              for address in ("127.0.0.1", "[::1]")])
        if local:
            with self.s.connect("router", "127.0.0.1", 10800) as sock:
                sock.sendall(bytes.fromhex("050100"))
                self.assertEqual(sock.recv(2, socket.MSG_WAITALL), bytes([5, 0]))
        self.s.check_ssh(ssh)
        self.s.check_ssh(self.s.ssh())
        proc.stdin.write("done\n")
        proc.stdin.flush()
        self.assertEqual(proc.wait(timeout=5), 0)

    def blocked(self, host, udp, role):
        with self.s.socket(role, host, udp) as sock:
            sock.settimeout(.3)
            before = len(self.tap.syns)
            token = os.urandom(24)
            try:
                sock.connect((host, 5454))
                sock.sendall(token if udp else len(token).to_bytes(2) + token)
                self.assertFalse(sock.recv(128))
            except (TimeoutError, ConnectionResetError):
                pass
            self.assertEqual(self.tap.count(token), 0)
            syns = self.tap.syns[before:]
            self.assertFalse(any(s[2:4] == (host, 5454) for s in syns), (host, udp, role, syns))
