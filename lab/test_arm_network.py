"""Exercise Minos' disconnected QEMU network without an OpenWrt image."""
from pathlib import Path
import errno
import io
import json
import os
import socket
import signal
import subprocess
import tempfile
import unittest

from arm_network import Segment, inspect, ports
from arm_doh import Counters, listen, negative_answer
from unittest.mock import Mock, patch


class Network(unittest.TestCase):
    def test_offline_resolver_preserves_question_and_never_forwards(self):
        header = bytes.fromhex("cafe01000001000000000001")
        query = b"\x04test\x07invalid\0\0\x01\0\x01"
        edns = bytes.fromhex("00002904d0000000000000")
        self.assertEqual(negative_answer(header + query + edns),
                         bytes.fromhex("cafe81830001000000000000") + query)
        for invalid in (b"", header, header + query[:-1], header + b"\xc0\x0c\0\1\0\1",
                        bytes.fromhex("cafe81830001000000000000") + query):
            self.assertIsNone(negative_answer(invalid))

    def test_dns_counts_only_fixture_queries_and_never_opens_host_sockets(self):
        dns = Counters()
        with patch("socket.socket") as sock:
            with self.assertRaises(RuntimeError):
                listen(None, dns, None, None)
            sock.assert_not_called()
        header = bytes.fromhex("000001000001000000000001")
        tail = bytes.fromhex("0001000100002904d0000000000000")
        ordinary = header + b"\x05minos\x04test\x07invalid\0" + tail
        probe = header + b"\x02ab\x05MINOS\x07example\0" + tail
        self.assertEqual(dns.answer(ordinary, "udp53"), negative_answer(ordinary))
        self.assertEqual(dns.answer(ordinary, "direct", 1), negative_answer(ordinary))
        self.assertEqual(dns.answer(probe, "tcp53"), negative_answer(probe))
        before = dns.snapshot()
        self.assertEqual(dns.answer(probe, "direct", 2)[-4:], bytes([209, 0, 0, 13]))
        self.assertEqual(before, dict(direct=[0, 0, 0], tunnel=[0, 0, 0], wrong=0,
                                      udp53=1, tcp53=1, leaks=1, local=0))
        self.assertEqual(dns.snapshot()["direct"], [0, 0, 1])
        local = header + b"\x07private\x05minos\x04test\0" + tail
        dns.answer(local, "direct", 1)
        self.assertEqual(dns.snapshot()["local"], 1)

    def test_only_exact_guest_time_servers_get_doh_answers(self):
        dns = Counters()
        header = bytes.fromhex("cafe01000001000000000000")
        tail = b"\x07OpenWrt\x04pool\x03ntp\x03org\0\0\1\0\1"
        for i in range(4):
            query = header + b"\x01" + str(i).encode() + tail
            self.assertEqual(dns.answer(query, "direct", i % 3)[-4:], socket.inet_aton("209.0.0.6"))
        for wrong in [b"\x014", b"\x0200", b"\x01a\x010", b""]:
            query = header + wrong + tail
            self.assertEqual(dns.answer(query, "direct", 1), negative_answer(query))
        query = header + b"\x010" + tail
        self.assertEqual(dns.answer(query, "udp53"), negative_answer(query))
        aaaa = query[:-4] + b"\0\x1c\0\1"
        self.assertEqual(dns.answer(aaaa, "direct", 0), aaaa[:2] + b"\x81\x80" + aaaa[4:])
        self.assertEqual(dns.ntp_snapshot()["doh"], [2, 1, 1])
        self.assertEqual(dns.snapshot()["udp53"], 1)
        self.assertEqual(dns.snapshot()["direct"], [0, 0, 0])

    def test_plain_dns_trace_is_bounded_and_excludes_https(self):
        dns = Counters()
        header = bytes.fromhex("010001000001000000000000")
        query = header + b"\x03ntp\x07example\0\0\x1c\0\1"
        dns.answer(query, "direct", 1)
        with patch("arm_doh.monotonic_ns", return_value=123456789):
            dns.answer(query, "udp53", source=("198.51.100.1", 53222))
        first = dns.plain_questions()
        self.assertEqual(first, [dict(seq=1, monotonic_ms=123, path="udp53", source="198.51.100.1",
                                      port=53222, name="ntp.example", qtype=28)])
        dns.answer(b"bad", "tcp53", source=("198.51.100.1", 45678))
        self.assertIsNone(dns.plain_questions()[-1]["name"])
        self.assertEqual(len(first), 1)
        long = header + (b"\x3f" + b"\xff"*63)*3 + b"\0\xff\xff\0\1"
        for _ in range(20):
            dns.answer(long, "udp53", source=("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 65535))
        rows = dns.plain_questions()
        self.assertEqual([r["seq"] for r in rows], list(range(9, 23)))
        self.assertLess(len(json.dumps(dict(value=rows))), 4096)

    @unittest.skipUnless(os.environ.get("MINOS_TOOLS"), "requires isolated Xray fixture")
    def test_wan_dns_witness_separate_from_bypass_counters(self):
        with tempfile.TemporaryDirectory() as tmp, Segment("wan", Path(tmp)) as wan:
            self.assertEqual(wan.request("dns_plain_questions"), [])
            self.assertEqual(wan.request("ntp"), dict(requests=0, bad=0, replies=0, doh=[0, 0, 0]))
            self.assertEqual(wan.request("dns"), dict(direct=[0, 0, 0], tunnel=[0, 0, 0],
                             wrong=0, udp53=0, tcp53=0, leaks=0, local=0))
            self.assertEqual(wan.request("hits"), dict(direct=0, direct6=0, direct_udp=0, direct_udp6=0))

    def test_explicit_rejection_only_counts_for_direct_controls(self):
        with patch("arm_network._require_private_namespace"), \
                patch("socket.if_nameindex", return_value=[(1, 'lo'), (2, 'tap0')]), \
                patch("arm_network.ip", return_value='[{"dev":"tap0","gateway":"192.168.1.1","prefsrc":"192.168.1.2"}]'), \
                patch("socket.socket") as sock:
            connect = sock.return_value.__enter__.return_value.connect
            for code in (errno.EHOSTUNREACH, errno.EACCES, errno.ENETUNREACH):
                connect.side_effect = OSError(code, "denied")
                self.assertFalse(inspect("lan", "direct"))
                with self.assertRaises(OSError):
                    inspect("lan", "echo")
            connect.side_effect = OSError(errno.ENFILE, "file limit")
            with self.assertRaises(OSError):
                inspect("lan", "direct")
            sock.side_effect = PermissionError(errno.EACCES, "local socket creation")
            for action in ("direct", "direct_udp"):
                with self.assertRaises(PermissionError):
                    inspect("lan", action)

    def test_worker_timeout_terminates_private_service_group(self):
        segment = Segment("wan", ".")
        segment.control = Mock()
        segment.fd = None
        segment.proc = Mock(pid=34567)
        segment.proc.wait.side_effect = [subprocess.TimeoutExpired("worker", 10), -9]
        with patch("os.killpg") as terminate:
            with self.assertRaises(subprocess.TimeoutExpired):
                segment.__exit__(None, None, None)
            terminate.assert_called_once_with(34567, signal.SIGKILL)
        self.assertEqual(segment.proc.wait.call_count, 2)

    def test_echo_requires_isolation(self):
        with patch("socket.socket") as connect:
            with self.assertRaises(RuntimeError):
                inspect("lan", "echo")
            connect.assert_not_called()

    def test_both_families_require_the_guest_gateway(self):
        for action in ('echo', 'echo6', 'udp', 'udp6', 'direct', 'direct6', 'direct_udp', 'direct_udp6'):
            with self.subTest(action=action), patch('arm_network._require_private_namespace'), \
                    patch('socket.if_nameindex', return_value=[(1, 'lo'), (2, 'tap0')]), \
                    patch('arm_network.ip', return_value='[{"dev":"other"}]'), \
                    patch('socket.socket') as sock, patch('socket.create_connection') as connect:
                with self.assertRaises(RuntimeError):
                    inspect('lan', action)
                sock.assert_not_called()
                connect.assert_not_called()

    def test_lan_dns_requires_fixed_destination_interface_and_role(self):
        with patch("arm_network._require_private_namespace"), \
                patch("socket.if_nameindex", return_value=[(1, "lo"), (2, "tap0")]), \
                patch("arm_network.ip", return_value='[{"dev":"other"}]') as route, \
                patch("socket.socket") as sock:
            for role, action in [("wan", "dns_router_udp"), ("lan", "dns_external_tcp:1.2.3.4")]:
                with self.assertRaises(ValueError):
                    inspect(role, action)
            route.assert_not_called()
            for action in ("dns_router_udp", "dns_external_tcp6"):
                with self.assertRaises(RuntimeError):
                    inspect("lan", action)
            sock.assert_not_called()

    def test_lan_dns_verifies_complete_frames_and_both_answers(self):
        def response(q):
            local = b"\x07private\x05minos\x04test" in q
            address = "192.0.2.21" if local else "209.0.0.13"
            return (q[:2] + bytes.fromhex("81800001000100000000") + q[12:]
                    + bytes.fromhex("c00c00010001000000000004") + socket.inet_aton(address))

        with patch("arm_network._require_private_namespace"), \
                patch("socket.if_nameindex", return_value=[(1, "lo"), (2, "tap0")]), \
                patch("arm_network.ip") as route, patch("socket.socket") as sock:
            channel = sock.return_value.__enter__.return_value
            route.return_value = '[{"dev":"tap0","prefsrc":"192.168.1.2"}]'
            channel.recv.side_effect = lambda _: response(channel.sendall.call_args.args[0])
            self.assertEqual(inspect("lan", "dns_router_udp"), ["209.0.0.13", "192.0.2.21"])
            channel.connect.assert_called_with(("192.168.1.1", 53))
            for alter in (lambda a: a[:-1], lambda a: a+b"x", lambda a: a[:-1]+b"\x0a",
                          lambda a: bytes([a[0]^1])+a[1:], lambda a: a[:2]+b"\x83"+a[3:],
                          lambda a: a[:13]+b"x"+a[14:], lambda a: a[:-16]+bytes(12)+a[-4:]):
                channel.recv.side_effect = lambda _: alter(response(channel.sendall.call_args.args[0]))
                with self.assertRaises(ConnectionError):
                    inspect("lan", "dns_router_udp")
            route.return_value = '[{"dev":"tap0","gateway":"2001:db8:1::1","prefsrc":"2001:db8:1::2"}]'

            def framed(*args):
                q = channel.sendall.call_args.args[0]
                self.assertEqual(int.from_bytes(q[:2], "big"), len(q)-2)
                answer = response(q[2:])
                return io.BytesIO(len(answer).to_bytes(2, "big") + answer)

            channel.makefile.side_effect = framed
            self.assertEqual(inspect("lan", "dns_external_tcp6"), ["209.0.0.13", "192.0.2.21"])
            channel.connect.assert_called_with(("2001:db8:53::53", 53))
            for frame in (b"\x01", b"\x02\x01", b"\0\x10abc"):
                channel.makefile.side_effect = lambda *_: io.BytesIO(frame)
                with self.assertRaises(ConnectionError):
                    inspect("lan", "dns_external_tcp6")

    def test_udp_checks_entire_datagram(self):
        with patch("arm_network._require_private_namespace"), \
                patch("socket.if_nameindex", return_value=[(1,'lo'),(2,'tap0')]), \
                patch("arm_network.ip",return_value='[{"dev":"tap0","gateway":"2001:db8:1::1","prefsrc":"2001:db8:1::2"}]'), \
                patch("socket.socket") as sock:
            channel = sock.return_value.__enter__.return_value
            channel.recv.return_value = b'wrong payload'
            with self.assertRaises(ConnectionError):
                inspect('lan','udp6')
            channel.connect.assert_called_once_with(('2001:db8:5::5',18088))
            channel.recv.side_effect = lambda limit: channel.sendall.call_args.args[0]
            self.assertEqual(inspect('lan','udp6'), 1100)

    def test_isolated_lifetime(self):
        before = socket.if_nameindex()
        with tempfile.TemporaryDirectory() as tmp:
            with Segment("lan", Path(tmp)) as lan:
                fd = lan.fd
                self.assertNotEqual(os.stat('/proc/self/ns/net').st_ino,
                                    os.stat(f'/proc/{lan.proc.pid}/ns/net').st_ino)
                self.assertEqual(socket.if_nameindex(), before)
                self.assertEqual(lan.request('links'), ['lo', 'tap0'])
                self.assertEqual(lan.request('route'), '192.168.1.1')
                self.assertEqual(lan.request('route6'), '2001:db8:1::1')
                self.assertEqual(lan.request('accept_ra'), 0)
                with self.assertRaises(ValueError), ports(lan, lan):
                    self.fail("duplicate port accepted")
                with self.assertRaises(ValueError):
                    lan.request('unexpected')
                with self.assertRaises(ValueError):
                    lan.request('dns')
                with self.assertRaises(ValueError):
                    lan.request('dns_plain_questions')
                with self.assertRaises(ValueError):
                    lan.request('ntp')
            with self.assertRaises(OSError):
                os.fstat(fd)
            self.assertEqual(lan.proc.returncode, 0)
        self.assertEqual(socket.if_nameindex(), before)


if __name__ == '__main__':
    unittest.main()
