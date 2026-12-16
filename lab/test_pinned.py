"""Run only in an outer disposable network namespace."""
import json
import os
import select
import subprocess
import time
import unittest

from lab import test_topology
from lab.test_guard import nft


@unittest.skipUnless(os.environ.get("MINOS_PIN_LAB"), "requires pinned driver")
class Pinned(unittest.TestCase):
    command = test_topology.KernelTopology.command
    bridge = test_topology.KernelTopology.bridge

    def setUp(self):
        test_topology.KernelTopology.setUp(self)
        test_topology.KernelTopology.setup_policy(self)
        nft(self.net, """
table inet native {
 chain publication {
 type nat hook prerouting priority dstnat;
 iifname "wan" udp dport {8443,8444} dnat ip to 192.0.2.6:8000
 iifname "wan" udp dport {8443,8444} dnat ip6 to [2001:db8:2::2]:8000
 }
}
""")

    def instrument(self):
        nft(self.net, """
table inet probe {
 chain before { type filter hook prerouting priority -151; udp dport 443 meta mark set 0x72000000; }
 chain after {
 type filter hook prerouting priority -149;
 udp dport 443 meta mark 0x72000000 counter
 udp dport 443 meta mark 0x70000000 counter
 udp dport 444 meta mark & 0x2000000 == 0 counter
 udp sport 8000 meta mark & 0x2000000 != 0 counter
 udp dport 8443 ct mark & 0x2000000 != 0 counter
 }
 chain forwarded {
 type filter hook forward priority -149;
 udp dport 8000 counter
 }
 chain egress {
 type filter hook forward priority -148;
 udp dport 443 counter
 }
 chain dns {
 type filter hook prerouting priority -89;
 udp dport 53 fib daddr type local counter
 }
 chain incoming {
 type filter hook prerouting priority -151;
 udp dport 8443 counter
 }
 chain outgoing {
 type filter hook output priority -149;
 udp dport 9999 meta mark & 0x1000000 != 0 counter
 tcp sport 2222 ct direction reply meta mark & 0x1000000 == 0 counter
 }
 chain loop {
 type filter hook prerouting priority -151;
 iifname "lo" udp dport 9999 meta mark & 0x1000000 != 0 counter
 }
}
""")

    def install(self, stage):
        try:
            result = self.net.run("router", ["env", f"PIN_STAGE={stage}",
                         os.environ["MINOS_PIN_LAB"], "--ignored",
                         "--exact", "kernel", "--nocapture"])
        except subprocess.CalledProcessError as e:
            self.fail(e.stdout + e.stderr)
        self.assertIn("1 passed", result.stdout)
        self.instrument()

    def send(self, role, sport, dport, spoof=False):
        self.net.run(role, ["python3", "-c", f"""
import socket
for source,target in [('192.0.2.6','198.51.100.1'),('2001:db8:2::2','2001:db8:4::1')]:
    if '{role}'=='tunnel': source='2001:db8:5::2' if ':' in target else '203.0.113.2'
    elif '{role}'=='wan': source=target[:-1]+'2'
    elif {dport} >= 10000 or {dport} < 1000: target=target[:-1]+'2'
    s=socket.socket(socket.AF_INET6 if ':' in target else socket.AF_INET,socket.SOCK_DGRAM)
    if {spoof}: s.setsockopt(socket.SOL_IP,19,1)
    s.bind((source,{sport}))
    s.sendto(b'pin',(target,{dport}))
"""])

    def counts(self, role="router", table="probe"):
        time.sleep(0.15)
        body = self.net.run(role, ["nft", "-nj", "list", "table", "inet", table]).stdout
        return [v["counter"]["packets"] for entry in json.loads(body)["nftables"]
                for v in entry.get("rule", {}).get("expr", []) if "counter" in v]

    def test_replacement(self):
        self.install("reserve")
        self.send("docker", 11000, 443)
        self.send("docker", 11000, 444)
        self.send("docker", 11020, 53)
        self.assertEqual(self.counts()[7], 2)
        self.net.run("lan", ["ping", "-6", "-c1", "-W1", "2001:db8:1::1"])
        self.send("lan", 11001, 443, True)
        self.send("wan", 11002, 8443)
        self.send("docker", 8000, 11002)
        self.assertEqual(self.counts()[:6], [2, 2, 2, 2, 2, 2])
        self.command("ip link del containers")
        self.bridge("containers", "docker", "192.0.2.5")
        self.command("ip addr add 2001:db8:2::1/64 dev containers nodad")
        self.send("docker", 11003, 443)
        self.send("docker", 11021, 53)
        self.assertEqual(self.counts()[7], 2)
        self.send("wan", 11004, 8443)
        self.send("docker", 8000, 11004)
        self.assertEqual(self.counts()[:6], [2, 4, 2, 2, 4, 2])

    def test_same_index_bridge(self):
        self.install("reserve")
        self.send("docker", 11000, 443)
        self.send("docker", 11020, 53)
        self.send("wan", 11002, 8443)
        self.send("docker", 8000, 11002)
        before = self.counts()
        self.assertEqual(before[:8], [2, 0, 0, 2, 2, 2, 2, 2])
        index = self.index("containers")
        self.command("ip link del containers")
        self.command(f"ip link add containers index {index} type bridge")
        self.command("ip link set docker master containers")
        self.command("ip link set containers up")
        self.command("ip addr add 192.0.2.5/30 dev containers")
        self.command("ip addr add 2001:db8:2::1/64 dev containers nodad")
        self.assertEqual(self.index("containers"), index)
        for group in [0, 99999]:
            if group:
                self.command("ip link set dev containers group 99999")
            self.send("docker", 11003, 443)
            self.send("docker", 11021, 53)
            self.send("wan", 11004, 8443)
            self.send("docker", 8000, 11002)
            after = self.counts()
            self.assertEqual(after[:8], [2, before[1] + 2, 0, 2, before[4] + 2, 2, 2, 2])
            before = after

    def index(self, name):
        link = self.net.run("router", ["ip", "-o", "link", "show", name])
        return int(link.stdout.split(":")[0])

    def test_same_index_wan(self):
        self.install("reserve")
        self.net.run("wan", ["nft", """
table inet peer {
 chain input {
 type filter hook input priority filter;
 ip saddr 192.0.2.6 udp dport 443 counter
 ip6 saddr 2001:db8:2::2 udp dport 443 counter
 meta nfproto ipv4 udp dport 11007 counter
 meta nfproto ipv6 udp dport 11007 counter
 }
}
"""])
        self.send("docker", 11001, 443)
        self.send("wan", 11007, 8443)
        self.send("docker", 8000, 11007)
        self.assertEqual(self.counts()[3:7], [2, 2, 2, 2])
        self.assertEqual(self.counts("wan", "peer"), [1, 1, 1, 1])
        index = self.index("wan")
        self.command("ip link del wan")
        self.command(f"ip link add wan index {index} type veth peer name eth0 netns {self.net.names['wan']}")
        self.command("ip link set wan up")
        self.command("ip addr add 198.51.100.1/30 dev wan")
        self.command("ip addr add 2001:db8:4::1/64 dev wan nodad")
        self.assertEqual(self.index("wan"), index)
        for cmd in ["ip link set eth0 up", "ip addr add 198.51.100.2/30 dev eth0",
                    "ip addr add 2001:db8:4::2/64 dev eth0 nodad"]:
            self.net.run("wan", cmd.split())
        for family, target in [("-4", "198.51.100.2"), ("-6", "2001:db8:4::2")]:
            self.net.run("router", ["ping", family, "-c1", "-W1", target])
        self.send("docker", 11003, 443)
        self.send("docker", 8000, 11007)
        self.send("wan", 11008, 8443)
        after = self.counts()
        self.assertEqual(after[8], 4)
        # Both bypass and exact DNAT replies still qualify in prerouting.
        # Neither may reach the peer through the replacement WAN.
        self.assertEqual([after[0], after[3]], [4, 4])
        self.assertEqual(after[4:7], [2, 2, 2])
        self.assertEqual(self.counts("wan", "peer"), [1, 1, 1, 1])

    def test_existing_mapping(self):
        self.send("wan", 11005, 8443)
        self.send("wan", 11009, 8444)
        nft(self.net, """
table inet previous {
 chain old { type filter hook prerouting priority -151; udp dport 8444 ct mark set 0x02000000; }
}
""")
        self.send("wan", 11006, 8444)
        self.command("nft delete table inet previous")
        self.install("rpdb")
        before = self.counts()[3]
        self.send("docker", 8000, 11005)
        accepted = self.counts()[3]
        self.assertEqual(accepted - before, 2)
        self.send("docker", 8000, 11006)
        self.send("docker", 8000, 11009)
        self.assertEqual(self.counts()[3] - accepted, 0)

    def test_live(self):
        self.install("live")
        self.send("docker", 11000, 443)
        self.send("docker", 11000, 444)
        self.assertEqual(self.counts()[:3], [2, 0, 0])

    def test_wan_replacement(self):
        self.install("reserve")
        self.send("docker", 11001, 443)
        self.send("wan", 11007, 8443)
        self.assertEqual(self.counts()[6], 2)
        time.sleep(.15)
        self.command("ip link set wan down")
        self.command("ip link set wan name old")
        self.command("ip addr flush dev old")
        self.command("ip link set tunnel down")
        self.command("ip link set tunnel name wan")
        self.command("ip link set wan up")
        self.command("ip addr add 198.51.100.1/30 dev wan")
        self.command("ip addr add 2001:db8:4::1/64 dev wan nodad")
        self.send("docker", 11003, 443)
        self.send("docker", 8000, 11007)
        self.send("tunnel", 11008, 8443)
        self.assertEqual(self.counts()[3:5], [0, 2])
        self.assertEqual(self.counts()[6], 2)

    def test_incomplete(self):
        self.install("incomplete")

    def test_conflict(self):
        self.install("conflict")

    def test_retirement(self):
        self.install("stale")

    def test_opt_out(self):
        # Count actual WAN peer delivery for protected and bypass traffic.
        self.net.run("wan", ["nft", """
table inet delivery {
 chain input {
 type filter hook input priority filter;
 ip saddr 192.0.2.6 udp dport 444 counter
 ip6 saddr 2001:db8:2::2 udp dport 444 counter
 ip saddr 192.0.2.6 udp dport 443 counter
 ip6 saddr 2001:db8:2::2 udp dport 443 counter
 }
}
"""])
        args = ["ip", "netns", "exec", self.net.names["router"], "env",
                "PIN_STAGE=replace", os.environ["MINOS_PIN_LAB"],
                "--ignored", "--exact", "kernel", "--nocapture"]
        with subprocess.Popen(args, stdin=subprocess.PIPE, stderr=subprocess.PIPE,
                              stdout=subprocess.PIPE, text=True) as proc:
            try:
                for step, phase in enumerate(["guarded", "nft-only", "opted-out"], 1):
                    self.assertTrue(select.select([proc.stderr], [], [], 5)[0])
                    self.assertEqual(proc.stderr.readline().strip(), phase)
                    for family in ["-4", "-6"]:
                        rule = self.net.run("router", ["ip", family, "rule", "show",
                                                       "priority", "15"])
                        self.assertEqual("prohibit" in rule.stdout, step == 1)
                    self.send("docker", 11300 + step, 444)
                    self.send("docker", 11400 + step, 443)
                    time.sleep(.15)
                    listing = self.net.run("wan", "nft -nj list table inet delivery".split())
                    packets = [v["counter"]["packets"]
                               for entry in json.loads(listing.stdout)["nftables"]
                               for v in entry.get("rule", {}).get("expr", []) if "counter" in v]
                    self.assertEqual(packets, [int(step == 3)] * 2 + [step] * 2)
                    proc.stdin.write("continue\n")
                    proc.stdin.flush()
                stdout, stderr = proc.communicate(timeout=5)
                self.assertEqual(proc.returncode, 0, stdout + stderr)
                self.assertIn("1 passed", stdout)
            finally:
                if proc.poll() is None:
                    proc.kill()

    def test_router(self):
        self.install("live")
        self.net.run("router", ["python3", "-c", """
import socket
for host in ('198.51.100.2','2001:db8:4::2'):
    s=socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET,socket.SOCK_DGRAM)
    s.sendto(b'router',(host,9999))
"""])
        self.net.run("wan", ["python3", "-c", """
import socket
for host in ('198.51.100.1','2001:db8:4::1'):
    s=socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET)
    s.settimeout(.5)
    assert s.connect_ex((host,2222))==111
"""])
        self.assertEqual(self.counts()[-3:], [2, 2, 2])
