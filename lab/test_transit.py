import errno
import secrets
import socket
import struct
import time
import unittest

from lab.net import Topology
from lab.oracle import Capture
from lab.services import Services, WAN, WAN6, stop
from lab.test_guard import nft

PUBLISHED = """table ip published {
chain pre {
 type nat hook prerouting priority dstnat;
 iifname "wan" ip daddr 198.51.100.1 tcp dport 18444 dnat to 192.0.2.6:18210
}
}"""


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

    def test_switch_round_trip(self):
        old = self.s.ssh()
        for enabled in (True, False, True):
            self.s.configure(kill_switch=enabled)
            for host in (WAN, WAN6):
                for udp in (False, True):
                    self.exchange(self.s.connect("lan", host, udp=udp))
            self.exchange(self.s.proxy(10800))
            self.exchange(self.s.proxy(10801, socks=True), True)
            self.s.check_ssh(old)
            self.s.check_ssh(self.s.ssh())
        for enabled in (True, False):
            self.s.configure(kill_switch=enabled)
            self.exchange(self.s.connect())
            stop(self.s.core)
            self.s.configure(transparent_port=None, router_vpn=False, kill_switch=enabled)
            for host in (WAN, WAN6):
                for udp in (False, True):
                    if enabled:
                        self.unavailable("docker", host, udp)
                    else:
                        self.exchange(self.s.connect("docker", host, udp=udp), True)
            self.s.check_ssh(old)
            self.s.check_ssh(self.s.ssh())
            self.capture.verify_controls("bypass")
            if enabled:
                self.s.start_core(self.s.key, allow_direct=True)
        self.s.configure(transparent_port=None, router_vpn=False, kill_switch=True)
        self.unavailable("docker", WAN6, True)
        self.s.check_ssh(old)

    def test_reenable_blocks_held_native_sockets(self):
        ssh = self.s.ssh()
        self.s.configure(kill_switch=False)
        stop(self.s.upstream)
        for host in (WAN, WAN6):
            for udp in (False, True):
                self.unavailable("lan", host, udp)
        self.s.check_ssh(ssh)
        self.exchange(self.s.proxy(10801, socks=True), True)
        stop(self.s.core)
        self.s.configure(transparent_port=None, router_vpn=False, kill_switch=False)
        held = [self.s.connect("lan", host, udp=udp)
                for host in (WAN, WAN6) for udp in (False, True)]
        for sock in held:
            self.exchange(sock, True)
        self.s.configure(transparent_port=None, router_vpn=False, kill_switch=True)
        tokens = [secrets.token_hex(16).encode() for _ in held]
        for sock, token in zip(held, tokens, strict=True):
            sock.sendall(token)
        time.sleep(.6)
        for token in tokens:
            self.assertEqual(self.capture.count(token), 0)
        self.s.check_ssh(ssh)
        self.s.check_ssh(self.s.ssh())
        self.capture.verify_controls("bypass")

    def test_disabled_does_not_override_fw4(self):
        nft(self.s.net, """table inet fw4 {
 chain input { type filter hook input priority filter;
  iifname lan tcp dport 10801 reject with tcp reset
 }
 chain forward { type filter hook forward priority filter;
  iifname lan oifname wan drop
 }
}""")
        self.s.configure(kill_switch=False)
        with self.assertRaises(ConnectionRefusedError):
            self.s.connect("lan", "192.0.2.1", 10801)
        self.exchange(self.s.connect())
        stop(self.s.core)
        self.s.configure(kill_switch=False, transparent_port=None, router_vpn=False)
        for host in (WAN, WAN6):
            self.unavailable("lan", host, True)
            self.exchange(self.s.connect("docker", host, udp=True), True)
        nft(self.s.net, "delete table inet fw4")
        self.exchange(self.s.connect(), True)

    def test_transparent(self):
        start = len(self.capture.syns)
        for role in ["lan", "docker", "router"]:
            for addr in [WAN, WAN6]:
                for udp in [False, True]:
                    with self.subTest(role=role, addr=addr, udp=udp):
                        self.exchange(self.s.connect(role, addr, udp=udp))
        self.assertEqual(len(self.capture.syns), start)
        self.capture.verify_controls("bypass")

    def test_udp_destination_isolation(self):
        self.capture.verify_controls("bypass")
        for host, alias in [(WAN, "198.51.100.10"), (WAN6, "2001:db8:4::10")]:
            prefix = alias + ("/128" if ":" in alias else "/32")
            self.s.net.run("wan", ["ip", "addr", "add", prefix, "dev", "lo"])
            self.s.net.run("router", ["ip", "route", "add", prefix, "via", host])
            direct = (host, 18211)
            for other in (host, alias):
                for port in (18210, 18212):  # tunnel echo, explicit deny
                    target = (other, port)
                    # Check that a leak to this exact address and port is observable.
                    with self.s.socket("bypass", other, udp=True) as control:
                        marker = secrets.token_hex(16).encode()
                        control.sendto(marker, target)
                        time.sleep(.05)
                        self.assertGreater(self.capture.count(marker), 0)
                    for pair in ((direct, target), (target, direct)):
                        with self.subTest(pair=pair):
                            self.check_udp_pair(host, pair, direct)
        self.capture.verify_controls("bypass")

    def check_udp_pair(self, host, pair, direct):
        observations = []
        # Services holds each socket open, so every order starts on a fresh port.
        sock = self.s.socket("lan", host, udp=True)
        for destination in pair * 2:
            token = secrets.token_hex(16).encode()
            sock.sendto(token, destination)
            sock.settimeout(.25 if destination[1] == 18212 else 1)
            try:
                reply, peer = sock.recvfrom(128)
                echoed = reply == token and peer[:2] == destination
            except TimeoutError:
                echoed = None
            observations.append((token, echoed))
        self.assertEqual(
            [(self.capture.count(token) > 0, echoed) for token, echoed in observations],
            [(dest == direct, None if dest[1] == 18212 else True) for dest in pair * 2])

    def test_dnat_reply(self):
        nft(self.s.net, PUBLISHED)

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
        try:
            sock = self.s.connect(role, host, udp=udp)
            sock.settimeout(.18)
            sock.sendall(token)
            self.assertFalse(sock.recv(128))
        except (ConnectionError, TimeoutError):
            pass
        except OSError as err:
            if err.errno not in (errno.EHOSTUNREACH, errno.EACCES):
                raise
        self.assertEqual(self.capture.count(token), 0)
        self.assertEqual(len(self.capture.syns), start)

    def test_udp_dnat_and_source_outage(self):
        nft(self.s.net, PUBLISHED.replace("tcp dport 18444", "udp dport 18445"))

        def published():
            return self.s.connect("wan", "198.51.100.1", 18445, True)

        old = published()
        self.s.configure(sources=[dict(dev="lan", address="192.0.2.2")])
        for stage in ["healthy", "blackhole", "upstream", "core", "disabled"]:
            if stage == "blackhole":
                self.s.blackhole()
            if stage in ("upstream", "core"):
                stop(getattr(self.s, stage))
            if stage == "disabled":
                self.s.configure(transparent_port=None, router_vpn=False)
            self.exchange(old, True)
            self.exchange(published(), True)
            for udp in [False, True]:
                if stage == "disabled":
                    self.unavailable("lan", WAN, udp)
                else:
                    self.exchange(self.s.connect(udp=udp), True)
                if stage == "healthy":
                    self.exchange(self.s.connect("lan", WAN6, udp=udp))
                else:
                    self.unavailable("lan", WAN6, udp)
                    self.unavailable("docker", WAN, udp)
            self.capture.verify_controls("bypass")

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


class ExistingPublication(unittest.TestCase):
    def push_across_activation(self, guard, hairpin=False, mismatch=False):
        net = self.enterContext(Topology())
        capture = self.enterContext(Capture(net))
        capture.verify_controls()
        service = Services(net)
        self.addCleanup(service.stack.close)
        native = PUBLISHED.replace("18210", "18219")
        if hairpin:
            native = native.replace('iifname "wan"', 'iifname { "wan", "lan" }')
        nft(net, native)
        service.published = [dict(wan="wan", external="198.51.100.1", port=18444,
                                  transport="tcp", zone=int(mismatch), dev="docker",
                                  server="192.0.2.6", server_port=18219)]
        with service.socket("docker") as listener:
            listener.bind(("192.0.2.6", 18219))
            listener.listen()
            listener.settimeout(1)
            client = service.connect("lan" if hairpin else "wan", "198.51.100.1", 18444)
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
            with listener.accept()[0] as server:
                def push():
                    token = secrets.token_hex(16).encode()
                    server.sendall(token)
                    self.assertEqual(client.recv(128), token)
                    self.assertEqual(capture.count(token) > 0, not hairpin)

                push()
                # Wait until even the last WAN ACK has been consumed before
                # activating. The first subsequent packet must be a server push.
                server.settimeout(1)
                for _ in range(100):
                    info = server.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 28)
                    if struct.unpack_from("=I", info, 24)[0] == 0:  # tcpi_unacked
                        break
                    time.sleep(.01)
                else:
                    self.fail("unacknowledged TCP data")
                net.run("router", ["sysctl", "-qw", "net.ipv4.conf.wan.rp_filter=0"])
                if hairpin:
                    # Internal routing should work without any trusted mark.
                    nft(net, """table inet witness {
chain pre {
 type filter hook prerouting priority -149;
 iifname "docker" meta mark & 0x02000000 != 0 drop
}
}""")
                if guard:
                    service.configure(transparent_port=None, router_vpn=False)
                else:
                    service.start()
                if mismatch:
                    token = secrets.token_hex(16).encode()
                    server.sendall(token)
                    with self.assertRaises(TimeoutError):
                        client.recv(128)
                    self.assertEqual(capture.count(token), 0)
                    capture.verify_controls("bypass")
                    return
                push()
                client.sendall(b"request")
                self.assertEqual(server.recv(128), b"request")
                push()

    def test_guard_push(self):
        self.push_across_activation(True)

    def test_transparent_push(self):
        self.push_across_activation(False)

    def test_hairpin_not_trusted(self):
        self.push_across_activation(True, hairpin=True)

    def test_wrong_zone_transparent(self):
        self.push_across_activation(False, mismatch=True)

    def test_wrong_zone_blocked(self):
        self.push_across_activation(True, mismatch=True)
