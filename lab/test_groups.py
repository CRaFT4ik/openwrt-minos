import os
import subprocess
import unittest


@unittest.skipUnless(os.environ.get("MINOS_GROUP_LAB"), "requires groups test binary")
class Groups(unittest.TestCase):
    def test_kernel(self):
        result = subprocess.run(
            ["unshare", "-n", "env", "MINOS_GROUP_LAB=isolated",
             os.environ["MINOS_GROUP_LAB"], "--ignored", "--exact", "kernel"],
            capture_output=True, timeout=30, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 passed", result.stdout)
