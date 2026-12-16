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
    def test_apply(self):
        self.run_stage([])

    def test_interrupted(self):
        self.run_stage(["MINOS_FAULTS=1"])

    def test_group_recovery(self):
        for phase in ["pending", "recorded"]:
            with self.subTest(phase=phase):
                self.run_stage([f"MINOS_GROUP_RENAME={phase}"])

    @unittest.skipUnless(os.environ.get("MINOS_TOOLS"), "requires isolated Xray")
    def test_engines(self):
        self.run_stage(["MINOS_ENGINES=1"])

    def run_stage(self, flags):
        from lab import test_topology
        setup = test_topology.KernelTopology()
        setup.setUp()
        self.addCleanup(setup.doCleanups)
        setup.setup_policy()
        try:
            tools = [f"MINOS_TOOLS={os.environ['MINOS_TOOLS']}"] if "MINOS_TOOLS" in os.environ else []
            result = setup.net.run("router", ["env", "MINOS_TRANSACTION_LAB=isolated", *tools, *flags,
                    os.environ["MINOS_TRANSACTION_LAB"], "--ignored", "--exact",
                    "transaction::apply::tests::kernel", "--nocapture"], timeout=90)
        except subprocess.CalledProcessError as error:
            self.fail(error.stdout + error.stderr)
        self.assertIn("1 passed", result.stdout)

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
