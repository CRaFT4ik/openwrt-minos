"""Run under unshare -n as root, passing cargo test -p minos-core --lib --no-run's executable."""
import os
import socket
import subprocess
import sys
import unittest


def inventory():
    commands = [
        ["nft", "list", "ruleset"], ["ip", "netns", "list"], ["ip", "address"],
        *[["ip", family, *query] for family in ("-4", "-6")
          for query in (["route", "show", "table", "all"], ["rule"])],
    ]
    return (os.readlink("/proc/thread-self/ns/net"),
            [subprocess.check_output(cmd, timeout=3) for cmd in commands])


@unittest.skipUnless(__name__ == "__main__", "requires explicit unshare -n driver")
class Sandbox(unittest.TestCase):
    def exercise(self, test, *prefix):
        before = inventory()
        sentinel = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            result = subprocess.run(
                [*prefix, sys.argv[1], "--ignored", "--exact", f"xray::sandbox::tests::{test}"],
                pass_fds=(sentinel.fileno(),), capture_output=True, timeout=10, text=True,
                env={"MINOS_SYNTHETIC_SECRET": "sentinel", "PATH": "/invalid"})
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("1 passed", result.stdout)
        finally:
            sentinel.close()
            self.assertEqual(inventory(), before)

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
