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
