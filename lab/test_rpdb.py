import os
import subprocess
import unittest

from lab.net import Topology


@unittest.skipUnless(os.environ.get("MINOS_RPDB_LAB"), "requires rpdb test binary")
class RoutingInventory(unittest.TestCase):
    def test_kernel_inventory(self):
        net = self.enterContext(Topology())
        for family, src in [("-4", "192.0.2.2"), ("-6", "2001:db8:1::2")]:
            for args in [
                "rule add priority 100 nop protocol 242",
                "rule add priority 10 fwmark 0x1000000/0x1000000 lookup 21001 protocol 242",
                f"rule add priority 11 iif lan from {src} goto 100 protocol 242",
                "rule add priority 12 lookup 21002 suppress_prefixlength 0 protocol 242",
                "rule add priority 13 not iif lan prohibit",
                "route add local default dev lo table 21001 proto 242",
            ]:
                net.run("router", ["ip", family, *args.split()])

        try:
            result = net.run("router", [os.environ["MINOS_RPDB_LAB"], "--ignored",
                                        "--exact", "mixed_inventory"])
        except subprocess.CalledProcessError as error:
            self.fail(error.stdout + error.stderr)
        self.assertIn("1 passed", result.stdout)

    def test_journal(self):
        net = self.enterContext(Topology())

        def verify(stage):
            try:
                result = net.run("router", ["env", f"RPDB_STAGE={stage}",
                                             os.environ["MINOS_RPDB_LAB"], "--ignored",
                                             "--exact", "live_comparison"])
            except subprocess.CalledProcessError as error:
                self.fail(error.stdout + error.stderr)
            self.assertIn("1 passed", result.stdout)

        verify("cold")
        for family, prefix in [("-4", "192.0.2.0/30"), ("-6", "2001:db8:1::/64")]:
            for args in [
                "rule add priority 100 nop protocol 242",
                "rule add priority 12 iif lo goto 100 protocol 242",
                "rule add priority 15 prohibit protocol 242",
                "rule add priority 11 fwmark 0x1000000/0x1000000 prohibit protocol 242",
                "route add local default dev lo table 21001 proto 242",
                "rule add priority 10 fwmark 0x1000000/0x1000000 lookup 21001 protocol 242",
                f"route add {prefix} dev lan table 21002 proto 242",
                "rule add priority 14 lookup 21002 suppress_prefixlength 0 protocol 242",
                "rule add priority 13 fwmark 0x2000000/0x2000000 goto 100 protocol 242",
                "rule add priority 108 fwmark 2/255 lookup 119",
            ]:
                net.run("router", ["ip", family, *args.split()])
        verify("active")
        for family, src, dst, prefix in [
            ("-4", "192.0.2.2", "198.51.100.2", "198.51.100.0/30"),
            ("-6", "2001:db8:1::2", "2001:db8:4::2", "2001:db8:4::/64"),
        ]:
            lookup = ["ip", family, "route", "get", dst, "from", src, "iif", "lan"]
            for target in ["default", prefix]:
                with self.subTest(family=family, target=target):
                    with self.assertRaises(subprocess.CalledProcessError):
                        net.run("router", lookup)
                    route = [target, "dev", "wan", "table", "local"]
                    net.run("router", ["ip", family, "route", "add", *route])
                    try:
                        self.assertIn("dev wan", net.run("router", lookup).stdout)
                        verify("conflict")
                    finally:
                        net.run("router", ["ip", family, "route", "del", *route])
                    verify("active")
        # Userspace can request type anycast and protocol kernel, yet the
        # resulting route forwards to wan instead of delivering locally.
        route = ["anycast", "2001:db8:4::2", "dev", "wan", "table", "local",
                 "proto", "kernel", "metric", "0"]
        net.run("router", ["ip", "-6", "route", "add", *route])
        lookup = ["ip", "-6", "route", "get", "2001:db8:4::2", "from", "2001:db8:1::2", "iif", "lan"]
        self.assertIn("dev wan", net.run("router", lookup).stdout)
        verify("conflict")
        net.run("router", ["ip", "-6", "route", "del", *route])
        verify("active")
        net.run("router", ["ip", "-6", "rule", "del", "priority", "15"])
        verify("lost")
        net.run("router", ["ip", "-6", "rule", "add", "priority", "15", "prohibit"])
        verify("conflict")
