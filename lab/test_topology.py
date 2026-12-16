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

    def verify(self, stage):
        try:
            result = self.net.run("router", ["env", f"STAGE={stage}",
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
