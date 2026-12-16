import fcntl
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest


def wait_for(predicate):
    deadline = time.monotonic() + 4
    while not predicate():
        if time.monotonic() >= deadline:
            raise TimeoutError("commit probe timed out")
        time.sleep(0.01)


def interrupted(driver):
    with tempfile.TemporaryDirectory() as name:
        work = Path(name)
        with subprocess.Popen(
            [driver, "--ignored", "--exact", "transaction::run::interrupted"],
            env=dict(os.environ, MINOS_TEST_DIR=name),
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
        ) as controller:
            try:
                ready = work / "ready"
                wait_for(lambda: ready.exists() and ready.stat().st_size == 1)
                controller.kill()
                controller.wait(timeout=2)
                with (work / "writer").open("r+") as writer:
                    def acquire():
                        try:
                            fcntl.flock(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            return True
                        except BlockingIOError:
                            return False

                    if acquire():
                        raise AssertionError("orphaned writer lost lock")
                    controller.stdin.write(b"x")
                    controller.stdin.flush()
                    wait_for(acquire)
                    subprocess.run(["nft", "list", "table", "inet", "minos"],
                                   check=True, stdout=subprocess.DEVNULL)
            finally:
                if controller.poll() is None:
                    controller.kill()


@unittest.skipUnless(os.environ.get("MINOS_TRANSACTION_LAB"), "requires minos-core libtest")
class Transaction(unittest.TestCase):
    def test_kernel(self):
        result = subprocess.run(
            [sys.executable, __file__, "isolated"],
            capture_output=True, timeout=30, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("1 passed", result.stdout)


if __name__ == "__main__" and sys.argv[1:] == ["isolated"]:
    os.unshare(os.CLONE_NEWNET)
    driver = os.environ["MINOS_TRANSACTION_LAB"]
    os.environ["MINOS_TRANSACTION_LAB"] = "isolated"
    for args in (["set", "lo", "up"], ["add", "b0", "type", "bridge"],
                 ["set", "b0", "addrgenmode", "none"], ["set", "b0", "up"]):
        subprocess.run(["ip", "link", *args], check=True)
    subprocess.run([driver, "--ignored", "--exact", "transaction::tests::kernel"], check=True)
    interrupted(driver)
