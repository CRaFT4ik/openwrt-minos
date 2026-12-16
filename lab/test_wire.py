import os
import subprocess
import unittest


@unittest.skipUnless(os.environ.get("MINOS_WIRE_TEST"), "requires wire test binary")
class Wire(unittest.TestCase):
    def test_retirement(self):
        result = subprocess.run(
            ["unshare", "-n", "env", "MINOS_WIRE_LAB=isolated",
             os.environ["MINOS_WIRE_TEST"], "--ignored", "--exact", "kernel_wire"],
            timeout=30, check=True, stdout=subprocess.PIPE,
        )
        self.assertIn(b"1 passed", result.stdout)
