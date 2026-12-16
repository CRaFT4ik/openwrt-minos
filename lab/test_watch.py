import os
import subprocess
import unittest


@unittest.skipUnless(os.environ.get("MINOS_WATCH_LAB"), "requires watch test binary")
class KernelWatch(unittest.TestCase):
    def verify(self, name):
        run = subprocess.run(
            ["unshare", "-n", "env", "MINOS_WATCH_LAB=isolated",
             os.environ["MINOS_WATCH_LAB"], "--ignored", "--exact", name],
            timeout=10, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("1 passed", run.stdout)

    def test_reuse(self):
        self.verify("kernel")

    def test_notifications(self):
        self.verify("changes")

    def test_scope(self):
        self.verify("scope")

    def test_overflow(self):
        self.verify("overflow")
