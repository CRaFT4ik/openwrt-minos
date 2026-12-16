import secrets
import unittest

from lab.net import Topology
from lab.oracle import Capture
from lab.services import Services, WAN, WAN6, stop
from lab.test_guard import nft


class Transit(unittest.TestCase):
    def setUp(self):
        net = self.enterContext(Topology())
        self.capture = self.enterContext(Capture(net))
        self.capture.verify_controls()
        self.s = self.enterContext(Services(net))

    def exchange(self, sock, direct=False):
        token = secrets.token_hex(16).encode()
        sock.sendall(token)
        self.assertEqual(sock.recv(128), token)
        self.assertEqual(self.capture.count(token) > 0, direct)

    def test_transparent(self):
        start = len(self.capture.syns)
        for role in ["lan", "docker", "router"]:
            for addr in [WAN, WAN6]:
                for udp in [False, True]:
                    with self.subTest(role=role, addr=addr, udp=udp):
                        self.exchange(self.s.connect(role, addr, udp=udp))
        self.assertEqual(len(self.capture.syns), start)
        self.capture.verify_controls("bypass")

    def test_dnat_reply(self):
        nft(self.s.net, """table ip published {
chain pre {
 type nat hook prerouting priority dstnat;
 iifname "wan" ip daddr 198.51.100.1 tcp dport 18444 dnat to 192.0.2.6:18210
}
}""")
        def published():
            return self.s.connect("wan", "198.51.100.1", 18444)

        old = published()
        self.exchange(old, True)
        for proc in [self.s.upstream, self.s.core]:
            stop(proc)
            self.exchange(old, True)
            self.exchange(published(), True)
        self.s.configure(transparent_port=None, router_vpn=False)
        self.exchange(old, True)
        self.exchange(published(), True)

    def test_ssh_survives(self):
        old = self.s.ssh()
        self.s.check_ssh(old)
        self.s.blackhole()
        self.unavailable("router")
        for proc in [None, self.s.upstream, self.s.core]:
            if proc:
                stop(proc)
            self.s.check_ssh(old)
            self.s.check_ssh(self.s.ssh())

    def test_explicit_proxy_only(self):
        for port in [10800, 10801, 10802, 17808, 17809]:
            for socks in [False, True]:
                if socks and port in [10802, 17809]:
                    continue
                self.exchange(self.s.proxy(port, socks), port != 10800)
            start = len(self.capture.syns)
            for udp in [False, True]:
                self.exchange(self.s.connect(port=port, udp=udp))
            self.assertEqual(len(self.capture.syns), start)
        nft(self.s.net, """table inet native {
chain input {
 type filter hook input priority filter;
 iifname "lan" tcp dport { 10800,10801,10802,17808,17809 } reject with tcp reset
}
}""")
        for port in [10800, 10801, 10802, 17808, 17809]:
            with self.assertRaises(ConnectionRefusedError):
                self.s.connect("lan", "192.0.2.1", port)
        nft(self.s.net, "delete table inet native\n")
        self.exchange(self.s.proxy(10801), True)
        self.capture.verify_controls("bypass")

    def unavailable(self, role, host=WAN, udp=False):
        start = len(self.capture.syns)
        token = secrets.token_hex(16).encode()
        with self.assertRaises((TimeoutError, ConnectionError)):
            sock = self.s.connect(role, host, udp=udp)
            sock.settimeout(.18)
            sock.sendall(token)
            if not sock.recv(128):
                raise ConnectionError("closed by proxy")
        self.assertEqual(self.capture.count(token), 0)
        self.assertEqual(len(self.capture.syns), start)

    def test_dead_upstream(self):
        self.exchange(self.s.connect())
        self.s.blackhole()
        for role in ["lan", "router"]:
            for udp in [True, False]:
                self.unavailable(role, udp=udp)
        self.assertIsNone(self.s.core.poll())
        self.exchange(self.s.proxy(10802, role="router"), True)
        self.exchange(self.s.proxy(10801, socks=True), True)
        self.exchange(self.s.connect(port=18211), True)
        self.capture.verify_controls("bypass")

    def test_core_exit(self):
        self.exchange(self.s.connect())
        stop(self.s.core)
        self.s.configure(router_vpn=False)
        for host in [WAN, WAN6]:
            for udp in [True, False]:
                self.unavailable("docker", host, udp)
                self.exchange(self.s.connect("router", host, udp=udp), True)
                self.exchange(self.s.connect("bypass", host, udp=udp), True)
        self.capture.verify_controls("router")

    def test_direct_revoked(self):
        self.s.configure(sources=[dict(dev="lan", address="192.0.2.2")])
        old = [self.s.connect(udp=udp) for udp in [True, False]]
        for sock in old:
            self.exchange(sock, True)
        ssh = self.s.ssh()
        self.s.check_ssh(ssh)
        self.s.configure()
        for sock in old:
            token = secrets.token_hex(16).encode()
            sock.sendall(token)
            sock.settimeout(.2)
            try:
                sock.recv(128)
            except (TimeoutError, ConnectionError):
                pass
            self.assertEqual(self.capture.count(token), 0)
        self.s.check_ssh(ssh)
        self.exchange(self.s.connect())
        self.capture.verify_controls("bypass")

    def test_xray_direct_revoked(self):
        old = self.s.connect(port=18211)
        self.exchange(old, True)
        ssh = self.s.ssh()
        self.s.check_ssh(ssh)
        self.s.revoke_xray_direct()
        token = secrets.token_hex(16).encode()
        try:
            old.sendall(token)
            self.assertEqual(old.recv(128), b"")
        except ConnectionError:
            pass
        self.assertEqual(self.capture.count(token), 0)
        self.exchange(self.s.connect(port=18211))
        self.s.check_ssh(ssh)
        self.capture.verify_controls("bypass")

    def test_existing_router_origin(self):
        self.s.configure(router_vpn=False)
        old = self.s.connect("router")
        self.exchange(old, True)
        self.s.configure()
        self.exchange(old, True)
        self.exchange(self.s.connect("router"))
