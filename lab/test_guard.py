import json
import os
import secrets
import subprocess
import time
import unittest
from dataclasses import dataclass
from unittest.mock import patch
from threading import Event
from concurrent.futures import ThreadPoolExecutor

from lab.net import Topology
from lab.oracle import Capture


POLICY = {"bypass": ["bypass"], "internal": [
    {"dev": "bypass", "network": "192.0.2.8", "prefix": 30},
    {"dev": "bypass", "network": "2001:db8:3::", "prefix": 64},
    {"dev": "lan", "network": "192.0.2.0", "prefix": 30},
    {"dev": "lan", "network": "2001:db8:1::", "prefix": 64},
]}


@dataclass
class Inventory:
    rpdb: list
    nft: str


def plan(policy=POLICY, owned=None):
    foreign = {"reserved_bits": 0, "tables": [500], "rules": [{"priority": 500, "table": 500, "mask": 8}]}
    observed = {"v4": foreign, "v6": foreign,
                "owned": owned.rpdb if owned else [], "nft": owned.nft if owned else "absent"}
    result = subprocess.run([os.environ["MINOS_TRANSIT_LAB"]],
                            input=json.dumps(dict(policy=policy, observed=observed)),
                            text=True, capture_output=True, timeout=5)
    if result.returncode:
        raise RuntimeError(result.stderr)
    return json.loads(result.stdout)


def nft(net, batch, stages=(["-c"], [])):
    for flags in stages:
        result = subprocess.run(["ip", "netns", "exec", net.names["router"],
                                 "nft", *flags, "-f", "-"], input=batch,
                                text=True, capture_output=True, timeout=5)
        if result.returncode:
            raise RuntimeError(result.stderr)


def apply(net, compiled, owned=None):
    nft(net, compiled["nft_batch"], (["-c"],))
    # Synthetic inventory under exclusive control of this fixture.
    current = list(owned.rpdb) if owned else []
    completed = []
    try:
        for argv, undo in zip(compiled["rpdb"], compiled["undo"], strict=True):
            net.run("router", argv)
            completed.append(undo)
            if argv[3] == "add":
                current.append(argv)
            else:
                current.remove(undo)
        nft(net, compiled["nft_batch"], ([],))
    except (RuntimeError, ValueError, subprocess.CalledProcessError):
        for argv in reversed(completed):
            net.run("router", argv)
        raise
    # Only a successful atomic commit updates the synthetic nft generation.
    table = net.run("router", ["nft", "-j", "list", "table", "inet", "minos"])
    guarded = any(chain.get("name") == "guard" and chain.get("hook") == "forward"
                  and chain.get("policy") == "drop" and chain.get("prio") == -150
                  for entry in json.loads(table.stdout)["nftables"]
                  if (chain := entry.get("chain")))
    return Inventory(current, "owned_guarded" if guarded else "owned")


class DriverTests(unittest.TestCase):
    def test_rule_table_presence(self):
        for family in ["v4", "v6"]:
            for fields, valid in [({}, False), ({"table": None}, True),
                                  ({"table": 21001}, False), ({"table": 21002}, False)]:
                with self.subTest(family=family, fields=fields):
                    observed = {key: dict(reserved_bits=0, tables=[], rules=[])
                                for key in ["v4", "v6"]}
                    observed.update(owned=[], nft="absent")
                    observed[family]["rules"].append(dict(priority=500, mask=0, **fields))
                    result = subprocess.run([os.environ["MINOS_TRANSIT_LAB"]],
                                            input=json.dumps(dict(policy={}, observed=observed)),
                                            text=True, capture_output=True, timeout=5)
                    if valid:
                        self.assertEqual(result.returncode, 0)
                        self.assertIn("rpdb", json.loads(result.stdout))
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertEqual(result.stdout, "")

    def test_bad_request_no_plan(self):
        for policy in [{"bypass": ["bad*"]}, {"trusted": 1 << 24}]:
            empty = {"reserved_bits": 0, "tables": [], "rules": []}
            observed = dict(v4=empty, v6=empty, owned=[], nft="absent")
            result = subprocess.run([os.environ["MINOS_TRANSIT_LAB"]],
                                    input=json.dumps(dict(policy=policy, observed=observed)),
                                    text=True, capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.net = self.enterContext(Topology())
        self.capture = self.enterContext(Capture(self.net))
        self.capture.verify_controls()
        for family in ["-4", "-6"]:
            self.net.run("router", ["ip", family, "route", "add", "blackhole",
                                    "default", "table", "500"])
            self.net.run("router", ["ip", family, "rule", "add", "priority", "500",
                                    "fwmark", "8/8", "lookup", "500"])
        self.original = self.sentinels()
        self.owned = apply(self.net, plan())

    def sentinels(self):
        state = []
        for family in ["-4", "-6"]:
            for args in [["route", "show", "table", "500"], ["rule", "show", "pref", "500"]]:
                result = self.net.run("router", ["ip", family, "-j", *args])
                entries = json.loads(result.stdout)
                self.assertEqual(len(entries), 1)
                state.append(entries)
        return state

    def tearDown(self):
        self.assertEqual(self.original, self.sentinels())

    def send_probes(self, role, token):
        self.net.run(role, ["python3", "-c", """
import socket, sys
for family, addr in [(socket.AF_INET, "198.51.100.2"),
                     (socket.AF_INET6, "2001:db8:4::2")]:
    for port in [53, 443, 10801, 10802]:
        with socket.socket(family, socket.SOCK_DGRAM) as sender:
            sender.sendto(sys.argv[1].encode(), (addr, port))
        with socket.socket(family) as sender:
            sender.settimeout(.025)
            sender.connect_ex((addr, port))
""", token])

    def blocked(self, role):
        before = len(self.capture.syns)
        token = secrets.token_hex(16)
        self.send_probes(role, token)
        self.assertEqual(self.capture.count(token.encode()), 0)
        self.assertEqual(len(self.capture.syns), before)
        self.capture.verify_controls("router")

    def test_mark_cleanup(self):
        nft(self.net, """table inet witness {
 chain before { type filter hook prerouting priority -160; iifname lan meta mark set 0x87000010; }
 chain after { type filter hook prerouting priority -140; iifname lan meta mark 0x80000010 counter; }
}
""")
        self.blocked("lan")
        listing = self.net.run("router", ["nft", "-j", "list", "chain", "inet", "witness", "after"])
        rules = json.loads(listing.stdout)["nftables"]
        counts = [expr["counter"]["packets"] for entry in rules
                  for expr in entry.get("rule", {}).get("expr", []) if "counter" in expr]
        self.assertEqual(len(counts), 1)
        self.assertGreaterEqual(counts[0], 16)

    def test_interrupted_activation_needs_guarded_repair(self):
        off = dict(POLICY, kill_switch=False)
        owned = self.owned
        for pending in ((0,), (1,), (0, 1)):
            owned = apply(self.net, plan(off, owned), owned)
            self.capture.verify_controls("lan")
            activate = plan(POLICY, owned)
            for index in pending:
                cmd = activate["rpdb"][index]
                self.net.run("router", cmd)
                owned.rpdb.append(cmd)
            # Simulate fresh reconciliation after losing the apply journal.
            with self.assertRaisesRegex(RuntimeError, "MissingGuard"):
                plan(off, owned)
            owned = apply(self.net, plan(POLICY, owned), owned)
            self.blocked("lan")
        apply(self.net, plan(off, owned), owned)
        self.capture.verify_controls("lan")

    def test_partial_switch_rollback(self):
        owned = self.owned
        for enabled in (False, True):
            policy = dict(POLICY, kill_switch=enabled)
            for stage in ("second_family", "commit"):
                compiled = plan(policy, owned)
                if stage == "second_family":
                    compiled["rpdb"][1].append("invalid")
                    with self.assertRaises(subprocess.CalledProcessError):
                        apply(self.net, compiled, owned)
                else:
                    def fail_commit(net, batch, stages):
                        if stages == ([],):
                            batch += "add rule inet minos missing_chain drop\n"
                        nft(net, batch, stages)

                    with patch(f"{__name__}.nft", fail_commit), self.assertRaises(RuntimeError):
                        apply(self.net, compiled, owned)
                for family in ("-4", "-6"):
                    rule = self.net.run("router", ["ip", family, "rule", "show", "pref", "15"])
                    self.assertEqual("prohibit" in rule.stdout, not enabled)
                if enabled:
                    self.capture.verify_controls("lan")
                else:
                    self.blocked("lan")
            owned = apply(self.net, plan(policy, owned), owned)

    def test_switch_probes(self):
        # A listener outage alone cannot authorize native fallback. Keep
        # interception throughout, including while both barriers are off.
        nft(self.net, """table inet injector {
 chain pre { type filter hook prerouting priority -160;
  iifname lan udp dport 443 meta mark set 0x87000010
 }
}
table inet fw4 {}
""")
        owned = self.owned

        def toggle(step):
            nonlocal owned
            policy = dict(POLICY, kill_switch=bool(step % 2), transparent_port=17991)
            owned = apply(self.net, plan(policy, owned), owned)

        self.churn_with_probes(toggle)
        self.net.run("router", ["nft", "delete", "table", "inet", "minos"])
        self.net.run("router", ["nft", "delete", "table", "inet", "injector"])
        self.blocked("lan")

    def test_only_internal_link_routes(self):
        self.net.run("router", ["nft", "flush", "ruleset"])
        for family, src, dst, prefix in [
                ("-4", "192.0.2.2", "192.0.2.10", "192.0.2.8/30"),
                ("-6", "2001:db8:1::2", "2001:db8:3::2", "2001:db8:3::/64")]:
            route = ["ip", family, "route"]
            lookup = [*route, "get", dst, "from", src, "iif", "lan"]
            self.assertIn("dev bypass", self.net.run("router", lookup).stdout)
            self.net.run("router", [*route, "del", prefix, "dev", "bypass", "table", "21002"])
            with self.assertRaises(subprocess.CalledProcessError) as error:
                self.net.run("router", lookup)
            self.assertIn("Permission denied", error.exception.stderr)

    def test_unknown_ingress(self):
        for name in ["late1", "late2"]:
            if name == "late2":
                self.net.run("router", ["nft", "flush", "ruleset"])
            run = lambda *args: self.net.run("router", ["ip", *args])
            run("link", "add", name, "type", "bridge")
            run("link", "set", name, "up")
            run("link", "set", "docker", "master", name)
            for family, address in [("-4", "192.0.2.5/30"), ("-6", "2001:db8:2::1/64")]:
                run(family, "addr", "del", address, "dev", "docker")
                run(family, "addr", "add", address, "dev", name)
            self.net.run("docker", ["ip", "neigh", "flush", "dev", "eth0"])
            for addr in ["192.0.2.5", "2001:db8:2::1"]:
                self.net.run("docker", ["ping", "-c1", "-W1", addr])
            self.blocked("docker")
            if name == "late1":
                run("link", "del", name)
                run("addr", "add", "192.0.2.5/30", "dev", "docker")
                run("-6", "addr", "add", "2001:db8:2::1/64", "dev", "docker")

    def replace_and_witness(self, timeout=2, before_proxy=False):
        # Each transaction starts fresh counters. Both families must reach
        # this exact generation before the following replacement is allowed.
        witness = """delete table inet fw4
table inet fw4 {
 chain witness { type filter hook prerouting priority -110;
  iifname lan ip daddr 198.51.100.2 udp dport 443 counter
  iifname lan ip6 daddr 2001:db8:4::2 udp dport 443 counter
 }
}
"""
        # A listener outage drops probes at -150 in prerouting.
        nft(self.net, witness.replace("-110", "-155") if before_proxy else witness)
        deadline = time.monotonic() + timeout
        while True:
            listing = self.net.run("router", ["nft", "-j", "list", "chain", "inet", "fw4", "witness"])
            counts = [expr["counter"]["packets"] for entry in json.loads(listing.stdout)["nftables"]
                      for expr in entry.get("rule", {}).get("expr", []) if "counter" in expr]
            self.assertEqual(len(counts), 2)
            if min(counts) > 0:
                return
            if time.monotonic() >= deadline:
                self.fail(f"missing dual-stack probes during replacement: {counts}")
            time.sleep(.01)

    def churn_with_probes(self, transition=None):
        before = len(self.capture.syns)
        token = secrets.token_hex(16)
        ready, stop = Event(), Event()

        def stream():
            while not stop.is_set():
                self.send_probes("lan", token)
                ready.set()

        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(stream)
            try:
                self.assertTrue(ready.wait(5), "probe stream did not start")
                for step in range(6):
                    if transition:
                        transition(step)
                    self.replace_and_witness(before_proxy=bool(transition))
            finally:
                stop.set()
                future.result(timeout=6)
        self.assertEqual(self.capture.count(token.encode()), 0)
        self.assertEqual(len(self.capture.syns), before)
        self.capture.verify_controls("router")

    def test_stalled_sender_rejected(self):
        nft(self.net, "table inet fw4 {}")
        # A complete burst before replacement and clean WAN capture alone
        # cannot establish that probes continued through the transaction.
        self.blocked("lan")
        with self.assertRaisesRegex(AssertionError, "missing dual-stack probes"):
            self.replace_and_witness(timeout=.1)

    def test_guard_replay_and_route_loss(self):
        self.capture.verify_controls("router")
        for host in ["198.51.100.1", "2001:db8:4::1"]:
            self.net.run("wan", ["ping", "-c1", "-W1", host])
        # Linux reverse validation of return transit would look up the
        # external peer via protected iif without the trusted mark.
        self.net.run("router", ["sysctl", "-qw", "net.ipv4.conf.wan.rp_filter=0"])
        self.capture.verify_controls("bypass")
        self.blocked("lan")
        replay = plan(owned=self.owned)
        self.assertFalse(replay["rpdb"])
        apply(self.net, replay, self.owned)
        # Simulate transparent classification without a listener. Also set
        # trust so loss of priority 11 would let probes out through main.
        nft(self.net, """table inet injector {
 chain pre { type filter hook prerouting priority -120; iifname lan meta mark set 0x03000000; }
}
table inet fw4 {}
""")
        self.blocked("lan")
        for family in ["-4", "-6"]:
            self.net.run("router", ["ip", family, "route", "del", "local", "default",
                                    "dev", "lo", "table", "21001"])
        self.blocked("lan")
        self.churn_with_probes()
        self.net.run("router", ["nft", "flush", "ruleset"])
        self.blocked("lan")
