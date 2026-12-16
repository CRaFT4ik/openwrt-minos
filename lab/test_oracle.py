import subprocess
import unittest

from lab.net import Topology
from lab.oracle import Capture


class OracleTests(unittest.TestCase):
    def test_positive_control(self):
        with Topology() as net, Capture(net) as capture:
            controls = capture.verify_controls()
            self.assertEqual(set(controls), {(4, "tcp"), (4, "udp"),
                                             (6, "tcp"), (6, "udp")})
            self.assertEqual(len(set(controls.values())), 4)
            for token in controls.values():
                self.assertGreater(capture.count(token), 0)
            for src, dst in [("192.0.2.2", "198.51.100.2"),
                             ("2001:db8:1::2", "2001:db8:4::2")]:
                self.assertTrue(any(s == src and d == dst and dp == 10801
                                    for s, sp, d, dp in capture.syns))
            self.assertEqual(capture.count(b"absent-marker"), 0)

    def test_silent_capture_rejected(self):
        with Topology() as net, Capture(net) as capture:
            with self.assertRaises(RuntimeError):
                capture.count(b"missing-control")
            net.run("router", ["ip", "link", "set", "wan", "down"])
            with self.assertRaises((RuntimeError, OSError, subprocess.SubprocessError)):
                capture.verify_controls()

    def test_cleanup_on_error(self):
        with self.assertRaisesRegex(ValueError, "forced"):
            with Topology() as net:
                names = set(net.names.values())
                self.assertEqual(len(names), 6)
                raise ValueError("forced")
        listing = subprocess.check_output(["ip", "netns", "list"], text=True)
        self.assertTrue(names.isdisjoint(line.split()[0] for line in listing.splitlines()))

    def test_dead_capture_rejected(self):
        with Topology() as net, Capture(net) as capture:
            capture.verify_controls()
            net.run("wan", ["ip", "link", "set", "eth0", "down"])
            with self.assertRaises((RuntimeError, OSError)):
                capture.count(b"absent-marker")

    def test_overflow_invalidates_capture(self):
        with Topology() as net, Capture(net) as capture:
            capture.verify_controls()
            net.run("lan", ["python3", "-c", """
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
    for _ in range(5000):
        sender.sendto(b"x" * 1200, ("198.51.100.2", 10801))
"""])
            with self.assertRaisesRegex(RuntimeError, "dropped"):
                capture.count(b"absent-marker")
            with self.assertRaises(RuntimeError):
                capture.count(b"absent-marker")

    def test_broken_peer_rejected(self):
        with Topology() as net, Capture(net) as capture:
            capture.verify_controls()
            net.run("router", ["ip", "link", "set", "wan", "down"])
            with self.assertRaises((RuntimeError, OSError)):
                capture.count(b"absent-marker")

    def test_partial_controls_rejected(self):
        with Topology() as net, Capture(net) as capture:
            net.run("router", ["nft", "add table ip6 lab"])
            net.run("router", ["nft", "add chain ip6 lab forward { type filter hook forward priority 0; }"])
            net.run("router", ["nft", "add rule ip6 lab forward udp dport 10801 drop"])
            with self.assertRaisesRegex(RuntimeError, "IPv6 udp"):
                capture.verify_controls()
            with self.assertRaises(RuntimeError):
                capture.count(b"absent-marker")
