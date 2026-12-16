import errno
import fcntl
import os
import signal
from pathlib import Path
import subprocess
import select
import socket
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock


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

    @unittest.skipUnless(os.environ.get("MINOS_TOOLS"), "requires isolated Xray")
    def test_handoff(self):
        self.switching(True)

    @unittest.skipUnless(os.environ.get("MINOS_TOOLS"), "requires isolated Xray")
    def test_switching(self):
        self.switching(False)

    def switching(self, handoff):
        from lab import test_topology
        setup = test_topology.KernelTopology()
        setup.setUp()
        self.addCleanup(setup.doCleanups)
        setup.setup_policy()
        names = setup.net.names
        captures = []
        senders = []
        # Hold sockets in their own namespaces, restore the outer lab before
        # starting the service. No commands or probes on the host network.
        with open("/proc/self/ns/net", "rb") as outer:
            try:
                for role in ["router", "lan"]:
                    with open(f"/var/run/netns/{names[role]}", "rb") as ns:
                        os.setns(ns.fileno(), os.CLONE_NEWNET)
                    if role == "router":
                        for dev in ["lan", "wan"]:
                            s = self.enterContext(socket.socket(
                                socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)))
                            s.bind((dev, 0))
                            s.setblocking(False)
                            captures.append(s)
                    else:
                        for family in [socket.AF_INET, socket.AF_INET6]:
                            senders.append(self.enterContext(socket.socket(family, socket.SOCK_DGRAM)))
            finally:
                os.setns(outer.fileno(), os.CLONE_NEWNET)

        counts = {}
        def drain():
            for index, receiver in enumerate(captures):
                for _ in range(4096):
                    try:
                        packet, addr = receiver.recvfrom(65536)
                    except BlockingIOError:
                        break
                    if (addr[2] == socket.PACKET_OUTGOING) == bool(index):
                        for token, count in counts.items():
                            if token in packet:
                                count[3 + index] += 1
                else:
                    self.fail("capture did not drain")
                _, drops = struct.unpack("II", receiver.getsockopt(263, 6, 8))
                self.assertEqual(drops, 0)

        def probe(name, permitted):
            for sender, host in zip(senders, ["198.51.100.2", "2001:db8:4::2"]):
                marker = os.urandom(24)
                counts[marker] = [name, host, permitted, 0, 0]
                for i in range(10):
                    sender.sendto(marker, (host, 31100 + i))
            # Wait for the original controls, without resending. Check all
            # earlier tokens on every drain to catch delayed forwarding.
            end = time.monotonic() + 3
            while time.monotonic() < end:
                select.select(captures, [], [], 0.1)
                drain()
                if all(i >= 10 and (not allow or e >= 10)
                       for _, _, allow, i, e in counts.values()):
                    break
            time.sleep(0.2)
            drain()
            for stage, host, allowed, ingress, egress in counts.values():
                self.assertEqual((ingress, egress), (10, 10 if allowed else 0), (stage, host))

        # A newly enslaved port can emit a delayed RTM_NEWLINK after
        # the default 15 s forward delay. Start the lifetime watch only
        # after fixture setup settles, never discard an event once live.
        time.sleep(17)
        probe("before", True)
        if handoff:
            self.enterContext(mock.patch.dict(os.environ, MINOS_HANDOFF="1"))
        with subprocess.Popen(["ip", "netns", "exec", names["router"], "env",
                               "MINOS_TRANSACTION_LAB=isolated", os.environ["MINOS_TRANSACTION_LAB"],
                               "--ignored", "--exact", "transaction::apply::tests::switching", "--nocapture"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as driver:
            output = b""
            try:
                for name in ["guarded", "opted-out", *(["fenced-again"] if handoff else []), "rearmed", "rejected", "launched", "outage", "retired"]:
                    end = time.monotonic() + 50
                    while name.encode() not in output.splitlines():
                        self.assertTrue(select.select([driver.stdout], [], [], max(0, end-time.monotonic()))[0], output)
                        block = os.read(driver.stdout.fileno(), 4096)
                        self.assertTrue(block, output)
                        output += block
                    if handoff:
                        fenced = name in ("fenced-again", "retired")
                        tables = setup.net.run("router", ["nft", "list", "tables"]).stdout
                        self.assertEqual("table inet minos_rescue" in tables, fenced)
                        for family in ["-4", "-6"]:
                            rules = setup.net.run("router", ["ip", family, "rule"]).stdout
                            self.assertEqual(any(line.startswith("1:") for line in rules.splitlines()), fenced)
                    probe(name, name == "opted-out" or (name == "retired" and not handoff))
                    driver.stdin.write(b"continue\n")
                    driver.stdin.flush()
                output += driver.communicate(timeout=10)[0]
                self.assertEqual(driver.returncode, 0, output)
                self.assertIn(b"1 passed", output)
                self.assertIn(b"submit timed out", output)
            finally:
                if driver.poll() is None:
                    driver.kill()

    def test_handoff_refusal(self):
        for phase in ["stale", "weakened"]:
            with mock.patch.dict(os.environ, MINOS_HANDOFF="1"):
                self.crash(phase)

    @unittest.skipUnless(os.environ.get("MINOS_TOOLS"), "requires isolated service fixture")
    def test_handoff_exceptions(self):
        from lab import test_topology
        from lab.oracle import Capture
        from lab.services import ECHO, Services
        from lab.test_publications import Publications
        setup = test_topology.KernelTopology()
        setup.setUp()
        self.addCleanup(setup.doCleanups)
        setup.setup_policy()
        Publications.fw(setup)
        net = setup.net
        capture = self.enterContext(Capture(net))
        capture.verify_controls()
        capture.verify_controls("docker")
        service = Services(net)
        self.addCleanup(service.stack.close)
        for role, port in [("docker", 9443), ("docker", 18120), ("wan", 31111)]:
            service.ready(service.launch(role, "python3", "-c", ECHO, str(port)), role, port)

        def publications():
            return [service.connect("wan", address, port, udp)
                    for address in ("198.51.100.1", "2001:db8:4::1")
                    for port, udp in [(18443, False), (18120, True)]]

        def echo(sock):
            token = os.urandom(24)
            sock.sendall(token)
            self.assertEqual(sock.recv(24, socket.MSG_WAITALL), token)
            self.assertGreater(capture.count(token), 0)

        existing = publications()
        for sock in existing:
            echo(sock)
        denied = []
        root = self.enterContext(tempfile.TemporaryDirectory())
        cmd = ["ip", "netns", "exec", net.names["router"], "env",
               "MINOS_TRANSACTION_LAB=isolated", "MINOS_HANDOFF=1", f"MINOS_TEST_DIR={root}",
               os.environ["MINOS_TRANSACTION_LAB"], "--ignored", "--exact",
               "transaction::apply::tests::handoff_exceptions", "--nocapture"]
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as driver:
            try:
                output = b""
                for stage in ["protected", "docker-bypass"]:
                    end = time.monotonic() + 50
                    while stage.encode() not in output.splitlines():
                        self.assertTrue(select.select([driver.stdout], [], [], max(0, end-time.monotonic()))[0], output)
                        block = os.read(driver.stdout.fileno(), 4096)
                        self.assertTrue(block, output)
                        output += block
                    self.assertNotIn("minos_rescue", net.run("router", ["nft", "list", "tables"]).stdout)
                    for sock in existing + publications():
                        echo(sock)
                    for host in ("198.51.100.2", "2001:db8:4::2"):
                        for role in ("lan", "docker"):
                            sock = service.connect(role, host, 31111, True)
                            if role == "docker" and stage == "docker-bypass":
                                echo(sock)
                                echo(service.connect(role, host, 31111))
                            else:
                                token = os.urandom(24)
                                denied.append(token)
                                sock.sendall(token)
                                with self.assertRaises(OSError) as exc:
                                    sock.recv(24)
                                if not isinstance(exc.exception, TimeoutError):
                                    self.assertIn(exc.exception.errno, (errno.EHOSTUNREACH, errno.EACCES))
                    for token in denied:
                        self.assertEqual(capture.count(token), 0)
                    driver.stdin.write(b"continue\n")
                    driver.stdin.flush()
                output += driver.communicate(timeout=10)[0]
                self.assertEqual(driver.returncode, 0, output)
                self.assertIn(b"1 passed", output)
            finally:
                if driver.poll() is None:
                    driver.kill()

    def test_quarantined_handoff(self):
        from lab import test_topology
        setup = test_topology.KernelTopology()
        setup.setUp()
        self.addCleanup(setup.doCleanups)
        setup.setup_policy()
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        rescue = root / "rescue"
        rescue.mkdir(mode=0o700)
        binary = os.environ["MINOS_TRANSACTION_LAB"]

        def guard(action):
            result = setup.net.run("router", ["env", "MINOS_RESCUE_LAB=isolated",
                                   f"MINOS_RESCUE_DIR={rescue}", f"MINOS_RESCUE_ACTION={action}",
                                   binary, "--ignored", "--exact", "rescue::tests::kernel", "--nocapture"])
            self.assertIn("1 passed", result.stdout)

        guard("install")
        guard("fixture-admit")
        cmd = ["ip", "netns", "exec", setup.net.names["router"], "env",
               "MINOS_TRANSACTION_LAB=isolated", "MINOS_HANDOFF=1", f"MINOS_RECOVERY_PATH={root}",
               "MINOS_RECOVERY=factory-uncertain", binary, "--ignored", "--exact",
               "transaction::apply::tests::recovery", "--nocapture"]
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as driver:
            try:
                output = b""
                end = time.monotonic() + 50
                while b"quarantined" not in output.splitlines():
                    self.assertTrue(select.select([driver.stdout], [], [], max(0, end-time.monotonic()))[0], output)
                    block = os.read(driver.stdout.fileno(), 4096)
                    self.assertTrue(block, output)
                    output += block
                with (rescue / "writer").open("rb") as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                guard("verify")
                for loss in ["ip -4 rule del pref 1 not iif lo prohibit protocol 243",
                             "nft delete table inet minos_rescue"]:
                    setup.command(loss)
                    guard("invalid")
                    guard("maintain")
                    guard("verify")
                output += driver.communicate(b"continue\n", timeout=10)[0]
                self.assertEqual(driver.returncode, 0, output)
                self.assertIn(b"1 passed", output)
            finally:
                if driver.poll() is None:
                    driver.kill()

    def test_partial_handoff(self):
        with mock.patch.dict(os.environ, MINOS_HANDOFF="1"):
            self.crash("partial")

    def test_recovery(self):
        for phase in ["prepare", "before", "after", "release"]:
            with self.subTest(phase=phase):
                self.crash(phase)

    def crash(self, phase):
        from lab import test_topology
        with tempfile.TemporaryDirectory() as name, self.subTest(stage=phase):
            setup = test_topology.KernelTopology()
            setup.setUp()
            try:
                setup.setup_policy()
                if phase == "release":
                    # This variant crosses the default bridge forward-delay
                    # interval with four independent controller lifetimes.
                    time.sleep(17)

                def run(mode, marker, killed=False):
                    command = ["ip", "netns", "exec", setup.net.names["router"], "env",
                               "MINOS_TRANSACTION_LAB=isolated", f"MINOS_RECOVERY_PATH={name}",
                               f"MINOS_RECOVERY={mode}", os.environ["MINOS_TRANSACTION_LAB"],
                               "--ignored", "--exact", "transaction::apply::tests::recovery", "--nocapture"]
                    p = subprocess.run(command, timeout=100, capture_output=True, text=True)
                    self.assertEqual(p.returncode, -signal.SIGKILL if killed else 0, p.stderr)
                    self.assertIn(marker, p.stderr.splitlines())
                    if phase in ("stale", "weakened"):
                        self.assertIn("changed-before-release", p.stderr.splitlines())
                    if mode == "expire-retired":
                        self.assertIn("recovery-denied", p.stderr.splitlines())
                    if not killed:
                        self.assertIn("1 passed", p.stdout)

                def table():
                    return setup.net.run("router", ["nft", "-a", "list", "table", "inet", "minos"]).stdout

                if phase in ("stale", "weakened"):
                    run("factory-" + phase, "recovery-denied")
                    self.assertIn("policy drop", setup.net.run("router", ["nft", "list", "table", "inet", "minos_rescue"]).stdout)
                    for family in ["-4", "-6"]:
                        rules = setup.net.run("router", ["ip", family, "rule"]).stdout
                        self.assertTrue(any(line.startswith("1:") for line in rules.splitlines()))
                    return
                run("factory-" + phase, "cut-" + phase, True)
                previous = table()
                if phase == "partial":
                    self.assertIn("policy drop", setup.net.run("router", ["nft", "list", "table", "inet", "minos_rescue"]).stdout)
                for refusal in ["lost-custody", "lost-lifetime"]:
                    run(refusal, "recovery-denied")
                    self.assertEqual(table(), previous)
                if phase == "prepare":
                    setup.command("ip -4 rule add priority 14 lookup main")
                    run("recover-denied", "recovery-denied")
                    self.assertIn("14:", setup.net.run("router", ["ip", "-4", "rule"]).stdout)
                    self.assertEqual(table(), previous)
                    setup.command("ip -4 rule del priority 14 lookup main")
                if phase == "after":
                    group = setup.net.run("router", ["cat", "/sys/class/net/wan/netdev_group"]).stdout.strip()
                    self.assertGreater(int(group), 0)
                    setup.command(f"ip link set lan group {group}")
                    run("recover-denied", "recovery-denied")
                    self.assertEqual(table(), previous)
                    self.assertEqual(group, setup.net.run("router", ["cat", "/sys/class/net/lan/netdev_group"]).stdout.strip())
                    setup.command("ip link set lan group 0")
                if phase == "before":
                    setup.command("nft add chain inet minos unexpected")
                    altered = table()
                    run("recover-denied", "recovery-denied")
                    self.assertEqual(table(), altered)
                    setup.command("nft delete chain inet minos unexpected")
                run("reconcile-cut", "cut-reconcile", True)
                with self.assertRaises(subprocess.CalledProcessError):
                    table()
                if phase == "partial":
                    run("expire-retired", "expired-after-retirement")
                    with self.assertRaises(subprocess.CalledProcessError):
                        table()
                    self.assertIn("policy drop", setup.net.run("router", ["nft", "list", "table", "inet", "minos_rescue"]).stdout)
                    for family in ["-4", "-6"]:
                        rules = setup.net.run("router", ["ip", family, "rule"]).stdout
                        self.assertTrue(any(line.startswith("1:") for line in rules.splitlines()))
                selected = "on" if phase in ["prepare", "before"] else "off"
                run("recover-" + selected, "fresh-" + selected)
                self.assertNotEqual(table(), previous)
                if phase == "after":
                    incumbent = table()
                    run("store-conflict", "recovery-denied")
                    self.assertEqual(table(), incumbent)
                if phase == "release":
                    run("rearm-prepare", "cut-prepare", True)
                    run("recover-off", "fresh-off")
            finally:
                setup.doCleanups()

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
