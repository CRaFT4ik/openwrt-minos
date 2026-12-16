import os
import subprocess
import unittest

from lab.net import Topology


@unittest.skipUnless(os.environ.get("MINOS_TOPOLOGY_LAB"), "requires topology test binary")
class KernelTopology(unittest.TestCase):
    def setUp(self):
        self.net = self.enterContext(Topology())

    def command(self, command):
        self.net.run("router", command.split())

    def verify(self, stage, *extra):
        try:
            result = self.net.run("router", ["env", f"STAGE={stage}", *extra,
                                  os.environ["MINOS_TOPOLOGY_LAB"], "--ignored",
                                  "--exact", "kernel"])
        except subprocess.CalledProcessError as error:
            self.fail(error.stdout + error.stderr)
        self.assertIn("1 passed", result.stdout)

    def test_dynamic(self):
        self.verify("initial")
        self.command("ip address add 198.51.100.77/28 dev wan valid_lft 600 preferred_lft 0")
        self.command("ip link set docker down")
        self.command("sysctl -qw net.ipv4.conf.default.route_localnet=1 net.ipv4.conf.lan.forwarding=0")
        self.verify("changed")

    def test_bridge(self):
        self.command("ip link add br0 type bridge vlan_filtering 1")
        self.command("ip link set docker master br0")
        self.verify("bridge")

    def test_vrf(self):
        self.command("ip link add red type vrf table 44")
        self.command("ip link set wan master red")
        self.verify("conflict")

    def test_mq(self):
        self.command("tc qdisc add dev lan root handle 1: mq")
        self.verify("mq")
        self.command("tc qdisc replace dev lan parent 1:1 handle 2: prio")
        self.verify("conflict")

    def test_qdiscs(self):
        self.command("tc qdisc add dev lan root fq_codel")
        self.verify("initial")
        self.command("tc qdisc add dev wan clsact")
        self.verify("conflict")

    def test_explicit_root_filter(self):
        self.command("tc qdisc add dev lan root handle 1: fq_codel")
        self.verify("initial")
        self.command("tc filter add dev lan parent 1: matchall action skbedit mark 42")
        self.verify("conflict")

    def test_implicit_root_filter(self):
        self.command("ip tuntap add dev testtap mode tap")
        self.command("ip link set testtap up")
        self.verify("initial")
        self.command("tc filter add dev testtap matchall action skbedit mark 42")
        self.verify("conflict")

    def test_mq_child_filter(self):
        self.command("tc qdisc add dev lan root handle 1: mq")
        self.command("tc qdisc replace dev lan parent 1:1 handle 2: fq_codel")
        self.verify("mq")
        self.command("tc filter add dev lan parent 2: matchall action skbedit mark 42")
        self.verify("conflict")

    def bridge(self, name, port, address):
        self.command(f"ip link add {name} type bridge")
        self.command(f"ip addr flush dev {port}")
        self.command(f"ip link set {port} master {name}")
        self.command(f"sysctl -qw net.ipv6.conf.{port}.disable_ipv6=1")
        self.command(f"ip link set {name} up")
        self.command(f"ip addr add {address}/30 dev {name}")

    def setup_policy(self):
        for dev in ["all", "default", "lo", *self.net.networks]:
            self.command(f"sysctl -qw net.ipv4.conf.{dev}.rp_filter=0")
        self.bridge("clients", "lan", "192.0.2.1")
        self.bridge("containers", "docker", "192.0.2.5")
        self.command("ip addr add 2001:db8:1::1/64 dev clients nodad")
        self.command("ip addr add 2001:db8:2::1/64 dev containers nodad")
        self.command("ip addr del 198.51.100.1/30 dev wan")
        self.command("ip addr add 198.51.100.1/30 dev wan valid_lft 600 preferred_lft 500")

    def test_policy(self):
        self.setup_policy()
        self.verify("approved")
        self.command("ip addr del 198.51.100.1/30 dev wan")
        self.command("ip addr add 198.51.100.2/30 dev wan valid_lft 600 preferred_lft 500")
        self.verify("replaced")
        self.command("ip addr del 198.51.100.2/30 dev wan")
        self.command("ip addr add 198.51.100.1/30 dev wan")
        self.command("ip addr add 192.0.2.22/24 dev wan")
        self.verify("denied")

    def test_address_state(self):
        self.setup_policy()
        self.verify("approved")
        self.command("ip addr add 2001:db8:40::1/64 dev wan preferred_lft 0 nodad")
        self.verify("denied")
        self.command("ip addr del 2001:db8:40::1/64 dev wan")
        self.command("ip addr add 10.77.88.2 peer 10.77.88.3 dev clients")
        self.verify("denied")

    def test_isolation(self):
        self.setup_policy()
        self.verify("approved")
        for dev in ["all", "default", "clients", "docker", "wan"]:
            self.command(f"sysctl -qw net.ipv4.conf.{dev}.route_localnet=1")
            self.verify("denied")
            self.command(f"sysctl -qw net.ipv4.conf.{dev}.route_localnet=0")
        for control in ["ipv4.conf.all.rp_filter", "ipv6.fwmark_reflect",
                        "ipv4.conf.lan.accept_local", "ipv4.conf.default.src_valid_mark"]:
            self.command(f"sysctl -qw net.{control}=1")
            self.verify("denied")
            self.command(f"sysctl -qw net.{control}=0")
        self.command("ip link set clients type bridge vlan_filtering 1")
        self.verify("denied")

    def test_recreation(self):
        self.setup_policy()
        self.verify("approved")
        previous = self.net.run("router", ["ip", "-o", "link", "show", "containers"])
        stale_index = int(previous.stdout.split(":")[0])
        self.command("ip link del containers")
        self.verify("denied")
        self.bridge("containers", "docker", "192.0.2.5")
        self.command("ip addr add 2001:db8:2::1/64 dev containers nodad")
        self.verify("approved")
        self.verify("approved", f"STALE_INDEX={stale_index}")
        self.command("ip link add unknown type dummy")
        self.verify("denied")

    def test_cold(self):
        self.setup_policy()
        self.command("sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0")
        self.verify("cold")

    def test_dormant(self):
        self.setup_policy()
        self.command("ip link add empty type bridge")
        self.command("ip addr add 10.77.88.1/24 dev empty")
        self.command("ip link set empty up")
        self.verify("approved")
        self.command("ip link set clients down")
        self.verify("denied")

    def test_loopback(self):
        self.setup_policy()
        self.command("ip addr del ::1/128 dev lo")
        self.verify("denied")
        self.command("ip addr add ::1/1 dev lo scope host nodad")
        self.verify("denied")
        self.command("ip addr del ::1/1 dev lo")
        self.command("ip addr add ::1/128 dev lo scope host nodad preferred_lft 0")
        self.verify("denied")
        self.command("ip addr del ::1/128 dev lo")
        self.command("ip addr add ::1/128 dev lo scope host nodad")
        self.command("ip addr del 127.0.0.1/8 dev lo")
        self.verify("denied")
        self.command("ip addr add 127.0.0.1/7 dev lo scope host")
        self.verify("denied")
        self.command("ip addr del 127.0.0.1/7 dev lo")
        self.command("ip addr add 127.0.0.1/8 dev lo scope host")
        self.verify("approved")

    def test_switches(self):
        self.setup_policy()
        self.verify("switches")
