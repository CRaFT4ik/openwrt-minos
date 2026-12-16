import os
import subprocess
import unittest


@unittest.skipUnless(os.environ.get("MINOS_FIREWALL_TEST"), "requires firewall test binary")
class Firewall(unittest.TestCase):
    def run_isolated(self, case):
        result = subprocess.run(
            ["unshare", "-n", "env", "MINOS_FIREWALL_LAB=isolated",
             os.environ["MINOS_FIREWALL_TEST"], "--ignored", "--exact", case],
            timeout=20, check=True, capture_output=True,
        )
        self.assertIn(b"1 passed", result.stdout)

    def test_receipt(self):
        self.run_isolated("kernel_receipt")

    def test_foreign(self):
        self.run_isolated("kernel_foreign")
