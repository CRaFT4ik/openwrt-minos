"""Run in an outer disposable network namespace only."""
import json
import os
import secrets
from pathlib import Path
import subprocess
import tempfile
import unittest

from lab import test_topology
from lab.oracle import Capture
from lab.services import Services
from lab.test_guard import nft


@unittest.skipUnless(os.environ.get("MINOS_PUBLICATIONS_LAB"), "requires publication driver")
class Publications(unittest.TestCase):
    command = test_topology.KernelTopology.command
    bridge = test_topology.KernelTopology.bridge

    def setUp(self):
        test_topology.KernelTopology.setUp(self)
        test_topology.KernelTopology.setup_policy(self)
        self.work = self.enterContext(tempfile.TemporaryDirectory())

    def check(self, producer, stage):
        try:
            result = self.net.run("router", ["env", f"PRODUCER={producer}", f"STAGE={stage}",
                                  os.environ["MINOS_PUBLICATIONS_LAB"], "--ignored",
                                  "--exact", "kernel", "--nocapture"], timeout=20)
        except subprocess.CalledProcessError as error:
            self.fail(error.stdout + error.stderr)
        self.assertIn("1 passed", result.stdout)

    def fw(self):
        nft(self.net, """
table inet fw4 {
 chain dstnat {
    type nat hook prerouting priority -100; policy accept;
    iifname "wan" jump dstnat_wan
 }
 chain dstnat_wan {
    meta nfproto ipv4 tcp dport 18443 counter dnat ip to 192.0.2.6:9443
    meta nfproto ipv4 udp dport 18120 counter dnat ip to 192.0.2.6:18120
    meta nfproto ipv6 tcp dport 18443 counter dnat ip6 to [2001:db8:2::2]:9443
    meta nfproto ipv6 udp dport 18120 counter dnat ip6 to [2001:db8:2::2]:18120
 }
}
""")

    def test_native(self):
        self.fw()
        self.check("fw", "install")

    def test_ambiguous(self):
        self.fw()
        for rule in [
                "add rule inet fw4 dstnat_wan meta nfproto ipv4 tcp dport 18443 counter dnat ip to 192.0.2.6:9443",
                'add rule inet fw4 dstnat iifname "lan" jump dstnat_wan',
                'add chain inet fw4 x { type nat hook prerouting priority -110; }',
                'add chain inet fw4 input { type filter hook prerouting priority -301; }',
                'add chain inet fw4 z { type filter hook prerouting priority raw; }\nadd rule inet fw4 z ct zone set 1']:
            nft(self.net, rule + "\n")
            self.check("fw", "deny")
            self.command("nft delete table inet fw4")
            self.fw()

    def xt(self, port, publish=True):
        xt = Path(os.environ["MINOS_TOOLS"]) / "xt-lab/usr"
        libs = xt / "lib/x86_64-linux-gnu"
        for tool, prefix, local, backend in [
                ("iptables", "192.0.2.4/30", "127.0.0.0/8", "192.0.2.6"),
                ("ip6tables", "2001:db8:2::/64", "::1/128", "[2001:db8:2::2]")]:
            rules = f"""-A DOCKER ! -i containers -p tcp -m tcp --dport 18443 -j DNAT --to-destination {backend}:9443
-A DOCKER ! -i containers -p udp -m udp --dport 18120 -j DNAT --to-destination {backend}:{port}""" if publish else ""
            subprocess.run(["ip", "netns", "exec", self.net.names["router"],
                            "env", f"LD_LIBRARY_PATH={libs}", f"XTABLES_LIBDIR={libs}/xtables",
                            f"XTABLES_LOCKFILE={self.work}/lock", xt / f"sbin/{tool}-nft-restore"],
                           check=True, timeout=5, text=True, input=f"""*nat
:PREROUTING ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A OUTPUT ! -d {local} -m addrtype --dst-type LOCAL -j DOCKER
-A POSTROUTING -s {prefix} ! -o containers -j MASQUERADE
{rules}
COMMIT
""")

    def test_masquerade_without_publications(self):
        self.xt(18120, publish=False)
        self.check("xt", "masquerade")

    def test_xt(self):
        self.xt(18121)
        self.check("xt", "deny")
        self.xt(18120)
        self.check("xt", "install")

    def test_historical_replies(self):
        capture = self.enterContext(Capture(self.net))
        capture.verify_controls()
        service = Services(self.net)
        self.addCleanup(service.stack.close)
        self.xt(18121)
        nft(self.net, """table inet legacy {
 chain pre { type filter hook prerouting priority -151;
 iifname "wan" udp dport 18120 ct mark set 0x02000000
 }
}
""")

        def connect(host, backend, port):
            client = service.connect("wan", host, 18120, udp=True)
            server = service.socket("docker", host, udp=True)
            server.bind((backend, port))
            client.send(b"init")
            msg, peer = server.recvfrom(128)
            self.assertEqual(msg, b"init")
            return server, peer, client

        def push(flow, allow):
            server, peer, client = flow
            token = secrets.token_hex(16).encode()
            server.sendto(token, peer)
            if allow:
                self.assertEqual(client.recv(128), token)
            else:
                with self.assertRaises(TimeoutError):
                    client.recv(128)
            self.assertEqual(capture.count(token) > 0, allow)

        addresses = [("198.51.100.1", "192.0.2.6"),
                     ("2001:db8:4::1", "2001:db8:2::2")]
        stale = [connect(*pair, 18121) for pair in addresses]
        for flow in stale:
            push(flow, True)
        self.command("nft delete table inet legacy")
        self.xt(18120)
        approved = [connect(*pair, 18120) for pair in addresses]
        self.check("xt", "install")
        for flow in stale:
            push(flow, False)
        for flow in approved:
            push(flow, True)
        # A valid tuple from the wrong ingress cannot acquire the bypass.
        for (_, backend), (_, peer, client) in zip(addresses, approved):
            attacker = service.socket("lan", backend, udp=True)
            attacker.setsockopt(0, 19, 1)  # IP_TRANSPARENT
            attacker.bind((backend, 18120))
            push((attacker, peer, client), False)
        # Observe route validation before forwarding, independent of delivery.
        nft(self.net, """table inet witness {
 chain pre { type filter hook prerouting priority -149;
 udp sport 18120 meta mark & 0x02000000 == 0 counter
 udp sport 18120 meta mark & 0x02000000 != 0 counter
 }
}
""")
        for family, host, flow in zip(("-4", "-6"), ("198.51.100.2", "2001:db8:4::2"), approved):
            self.command(f"ip {family} route add {host} dev tunnel")
            push(flow, False)
            self.command(f"ip {family} route del {host} dev tunnel")
            push(flow, True)
        rules = self.net.run("router", ["nft", "-nj", "list", "table", "inet", "witness"])
        self.assertEqual([stmt["counter"]["packets"] for entry in json.loads(rules.stdout)["nftables"]
                          for stmt in entry.get("rule", {}).get("expr", []) if "counter" in stmt], [2, 2])
        self.command("ip link del containers")
        self.bridge("containers", "docker", "192.0.2.5")
        self.command("ip addr add 2001:db8:2::1/64 dev containers nodad")
        for flow in approved:
            push(flow, False)
