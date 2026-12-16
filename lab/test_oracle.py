import subprocess
import unittest
from unittest.mock import patch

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

            with self.assertRaises(RuntimeError):
                capture.verify_controls()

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

    def test_carrier_gap_rejected_at_exit(self):
        with Topology() as net:
            with self.assertRaises(RuntimeError):
                with Capture(net) as capture:
                    capture.verify_controls()
                    for state in ("down", "up"):
                        net.run("router", ["ip", "link", "set", "wan", state])

    def test_tcp_control_requires_fresh_syn(self):
        with Topology() as net, Capture(net) as capture:
            capture.verify_controls()
            with patch("lab.oracle._syn", return_value=None):
                with self.assertRaisesRegex(RuntimeError, "SYN"):
                    capture.verify_controls()

    def test_destination_options_syn(self):
        with Topology() as net, Capture(net) as capture:
            capture.verify_controls()
            net.run("lan", ["python3", "-c", """
import errno, socket
with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as client:
    client.settimeout(1)
    client.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_DSTOPTS, bytes(8))
    client.bind(("::", 41020))
    assert client.connect_ex(("2001:db8:4::2", 31020)) == errno.ECONNREFUSED
"""])
            self.assertIn(("2001:db8:1::2", 41020, "2001:db8:4::2", 31020), capture.syns)

    def test_fragment_boundaries(self):
        from lab.oracle import _syn

        tcp = bytes.fromhex("1234 0050") + bytes(8) + bytes([80, 2]) + bytes(6)
        ip6 = bytes(12) + bytes.fromhex("86dd 60000000 0024 2c40") + bytes(32)
        options = bytes([6]) + bytes(7)
        first = bytes.fromhex("3c00 0001") + bytes(4)
        later = bytes.fromhex("3c00 0008") + bytes(4)
        frame = ip6 + first + options + tcp
        self.assertEqual(_syn(frame), ("::", 4660, "::", 80))
        self.assertIsNone(_syn(ip6 + later + options + tcp))
        for end in range(len(frame)):
            self.assertIsNone(_syn(frame[:end]))
        ip4 = bytes(12) + bytes.fromhex("0800 4500 0028 0000 0001 4006") + bytes(10)
        self.assertIsNone(_syn(ip4 + tcp))

    def test_carrier_gap_before_controls(self):
        for role, dev in (("wan", "eth0"), ("router", "wan")):
            with self.subTest(role=role), Topology() as net:
                with self.assertRaises((RuntimeError, OSError)):
                    with Capture(net):
                        for state in ("down", "up"):
                            net.run(role, ["ip", "link", "set", dev, state])
