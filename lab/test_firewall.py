import os
import subprocess
import unittest


@unittest.skipUnless(os.environ.get("MINOS_FIREWALL_TEST"), "requires firewall test binary")
class Firewall(unittest.TestCase):
    def test_receipt(self):
        result = subprocess.run(
            ["unshare", "-n", "env", "MINOS_FIREWALL_LAB=isolated",
             os.environ["MINOS_FIREWALL_TEST"], "--ignored", "--exact", "kernel_receipt"],
            timeout=20, check=True, capture_output=True,
        )
        self.assertIn(b"1 passed", result.stdout)
