"""Run under unshare -n as root, passing minos-core lib and runtime test binaries."""
import os
import socket
import subprocess
import sys
import tempfile
import unittest


def inventory():
    # ip netns list reports unrelated named namespaces from other labs.
    # This worker uses only an anonymous namespace. Check the caller directly.
    commands = [
        ["nft", "list", "ruleset"], ["ip", "address"],
        *[["ip", family, *query] for family in ("-4", "-6")
          for query in (["route", "show", "table", "all"], ["rule"])],
    ]
    return (os.readlink("/proc/thread-self/ns/net"),
            [subprocess.check_output(cmd, timeout=3) for cmd in commands])


@unittest.skipUnless(__name__ == "__main__", "requires explicit unshare -n driver")
class Sandbox(unittest.TestCase):
    def exercise(self, test, *prefix, runtime=False):
        before = inventory()
        sentinel = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            with tempfile.TemporaryDirectory() as tmp, sentinel:
                result = subprocess.run(
                    [*prefix, sys.argv[2 if runtime else 1], "--ignored", "--exact",
                     test if runtime else f"xray::sandbox::tests::{test}"],
                    pass_fds=(sentinel.fileno(),), capture_output=True, timeout=25, text=True,
                    env={"MINOS_TOOLS": os.environ["MINOS_TOOLS"], "LAB_TMP": tmp,
                         "MINOS_SYNTHETIC_SECRET": "sentinel", "PATH": "/invalid"})
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("1 passed", result.stdout)
        finally:
            self.assertEqual(inventory(), before)

    @unittest.skipUnless(len(sys.argv) > 2, "pass runtime test executable as second argument")
    def test_automatic(self):
        self.exercise("automatic", runtime=True)

    def test_qualifies(self):
        self.exercise("qualifies")

    def test_rejects_cone(self):
        self.exercise("rejects_cone")

    def test_lost_receipt(self):
        self.exercise("lost_receipt")

    def test_early_exit(self):
        self.exercise("early_exit")

    def test_denied(self):
        self.exercise("denied", "/usr/bin/setpriv", "--bounding-set=-all", "--no-new-privs")

    def test_success(self):
        self.exercise("success")

    def test_failure(self):
        self.exercise("failure")

    def test_timeout(self):
        self.exercise("timeout")


if __name__ == "__main__":
    if socket.if_nameindex() != [(1, "lo")] or os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net"):
        sys.exit("requires a fresh unshare -n namespace")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    unittest.main(argv=[sys.argv[0]], verbosity=2)
