"""Dual-stack DNS clients, a synthetic authoritative responder and an independent WAN tap."""
import json
import os
import secrets
import socket
import subprocess
import unittest

from lab.net import Topology
from lab.oracle import Capture
from lab.services import ACTIVE, Services, WAN, WAN6, stop
from lab.test_guard import apply, nft

RESPONDER = """
import socket, sys, threading
def answer(query):
    return query[:2]+bytes.fromhex('81800001000100000000')+query[12:]+bytes.fromhex(
        'c00c00010001000000000004c00002')+bytes([int(sys.argv[2])])
def stream(c):
    with c:
        while size := c.recv(2, socket.MSG_WAITALL):
            reply = answer(c.recv(int.from_bytes(size), socket.MSG_WAITALL))
            c.sendall(len(reply).to_bytes(2)+reply)
def serve(s):
    while True:
        if s.type == socket.SOCK_STREAM:
            threading.Thread(target=stream,args=(s.accept()[0],),daemon=True).start()
        else:
            query,peer = s.recvfrom(1024)
            s.sendto(answer(query),peer)
for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET6,kind)
    # Permit Xray transparent UDP replies from the original resolver port
    # while the local wildcard listener is active, and TCP restart.
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('::',int(sys.argv[1])))
    if kind == socket.SOCK_STREAM:
        s.listen()
    threading.Thread(target=serve,args=(s,),daemon=True).start()
threading.Event().wait()
"""
LOCAL, DIRECT = 11, 22
CASES = [(host, udp) for host in (WAN, WAN6) for udp in (False, True)]


def configure(svc, policy, mode="forced", block=True, ingress=("lan", "docker")):
    foreign = dict(reserved_bits=0, tables=[], rules=[])
    observed = dict(v4=foreign, v6=foreign, owned=svc.owned.rpdb if svc.owned else [],
                    nft=svc.owned.nft if svc.owned else "absent")
    request = dict(policy=policy, observed=observed)
    request["capture"] = dict(ingress=ingress, mode=mode, block_853=block)
    result = subprocess.run([os.environ["MINOS_TRANSIT_LAB"]], input=json.dumps(request),
                            text=True, capture_output=True, timeout=5, check=True)
    svc.owned = apply(svc.net, json.loads(result.stdout), svc.owned)


class DnsCapture(unittest.TestCase):
    def setUp(self):
        net = self.enterContext(Topology())
        net.run("router", ["sysctl", "-qw", "net.ipv4.conf.wan.rp_filter=0"])
        self.s = Services(net)
        self.enterContext(self.s.stack)
        self.tap = self.enterContext(Capture(net))
        self.tap.verify_controls()
        self.policy = dict(ACTIVE, kill_switch=False, transparent_port=None, router_vpn=False)
        self.local = self.responder("router", 53)
        self.wan = self.responder("wan", 53)
        for port in (853, 5353):
            self.responder("wan", port)

    def responder(self, role, port):
        proc = self.s.launch(role, "python3", "-c", RESPONDER, str(port),
                             str(LOCAL if role == "router" else DIRECT))
        self.s.ready(proc, role, port)
        return proc

    def query(self, host, udp, expected, role="lan", port=53, existing=None):
        token = secrets.token_hex(16).encode()
        query = secrets.token_bytes(2) + bytes.fromhex("0100000100000000000020") + token
        query += b"\x04test\0\0\x01\0\x01"
        sock = existing or self.s.socket(role, host, udp)
        sock.settimeout(.18 if expected is None else 1)
        before = len(self.tap.syns)
        try:
            if not existing:
                sock.connect((host, port))
            sock.sendall(query if udp else len(query).to_bytes(2) + query)
            if udp:
                answer, peer = sock.recvfrom(1024)
                self.assertEqual(peer[:2], (host, port))
            else:
                size = int.from_bytes(sock.recv(2, socket.MSG_WAITALL), "big")
                answer = sock.recv(size, socket.MSG_WAITALL)
            self.assertIsNotNone(expected, (host, udp, port, answer[-1:]))
            self.assertEqual(answer[:2], query[:2])
            self.assertIn(token, answer)
            self.assertEqual(answer[-4:], bytes([192, 0, 2, expected]))
        except (TimeoutError, ConnectionRefusedError, ConnectionResetError):
            if expected is not None:
                raise
        self.assertEqual(self.tap.count(token) > 0, expected == DIRECT)
        if expected != DIRECT:
            self.assertFalse(any(syn[2] == host and syn[3] == port
                                 for syn in self.tap.syns[before:]))
        return sock

    def test_existing_nat(self):
        nft(self.s.net, """table inet native {
 chain pre {
  type nat hook prerouting priority -100; policy accept;
  iifname "docker" meta l4proto { tcp, udp } th dport 53 dnat to :5353
 }
 chain post { type nat hook postrouting priority 100; policy accept; }
 chain known {
  type filter hook forward priority 0; policy accept;
  ct state established,related accept
 }
}
""")
        flows = [(host, udp, self.query(host, udp, DIRECT, role))
                 for host, udp in CASES for role in ("lan", "docker")]
        configure(self.s, self.policy)
        for host, udp, sock in flows:
            with self.subTest(host=host, udp=udp, source=sock.getsockname()):
                self.query(host, udp, None, existing=sock)
        for host, udp in CASES:
            self.query(host, udp, LOCAL, "docker")

    def test_policy_transitions(self):
        configure(self.s, self.policy, mode="disabled")
        for host, udp in CASES:
            self.query(host, udp, DIRECT)
            self.query(host, udp, None, port=853)
        configure(self.s, self.policy, block=False, ingress=["lan"])
        for host, udp in CASES:
            self.query(host, udp, LOCAL)
            self.query(host, udp, DIRECT, "docker")
            self.query(host, udp, DIRECT, port=853)
            self.query(host, udp, DIRECT, "router")
        configure(self.s, self.policy, mode="blocked")
        for host, udp in CASES:
            self.query(host, udp, None)
            self.query(host, udp, DIRECT, "bypass")
            self.query(host, udp, DIRECT, port=5353)
        configure(self.s, self.policy)
        stop(self.local)
        for host, udp in CASES:
            self.query(host, udp, None)

    def test_service_reply_to_dns_port(self):
        stop(self.wan)
        self.responder("lan", 5353)
        configure(self.s, self.policy)
        for host, udp in CASES:
            peer = "192.0.2.2" if host == WAN else "2001:db8:1::2"
            sock = self.s.socket("wan", peer, udp)
            sock.bind((host, 53))
            sock.connect((peer, 5353))
            self.query(peer, udp, DIRECT, port=5353, existing=sock)

    def test_trust_and_untracked(self):
        self.policy.update(kill_switch=True,
                           sources=[dict(dev="lan", address=a)
                                    for a in ("192.0.2.2", "2001:db8:1::2")])
        configure(self.s, self.policy)
        for host, udp in CASES:
            self.query(host, udp, DIRECT)
            self.query(host, udp, LOCAL, "docker")
        nft(self.s.net, """table inet raw {
 chain pre {
  type filter hook prerouting priority raw; policy accept;
  iifname "docker" meta l4proto { tcp, udp } th dport 53 notrack
 }
}
""")
        configure(self.s, dict(self.policy, kill_switch=False))
        for host, udp in CASES:
            self.query(host, udp, None, "docker")

    def test_local_input_policy(self):
        nft(self.s.net, """table inet native {
 chain input {
  type filter hook input priority 0; policy accept;
  ip daddr 198.51.100.1 meta l4proto { tcp, udp } th dport 53 drop
  ip6 daddr 2001:db8:4::1 meta l4proto { tcp, udp } th dport 53 drop
 }
}
""")
        configure(self.s, self.policy)
        for udp in (False, True):
            self.query("192.0.2.1", udp, LOCAL)
            self.query("2001:db8:1::1", udp, LOCAL)
            self.query("198.51.100.1", udp, None)
            self.query("2001:db8:4::1", udp, None)

    def test_local_853_dnat(self):
        self.responder("router", 853)
        nft(self.s.net, """table inet native {
 chain pre {
  type nat hook prerouting priority -100; policy accept;
  ip daddr 198.51.100.1 meta l4proto { tcp, udp } th dport 853 dnat ip to 198.51.100.2:5353
  ip6 daddr 2001:db8:4::1 meta l4proto { tcp, udp } th dport 853 dnat ip6 to [2001:db8:4::2]:5353
 }
}
""")
        configure(self.s, self.policy, mode="disabled", block=False)
        flows = [(addr, udp, self.query(addr, udp, DIRECT, port=853))
                 for addr in ("198.51.100.1", "2001:db8:4::1") for udp in (False, True)]
        configure(self.s, self.policy, mode="disabled")
        before = len(self.tap.syns)
        for addr, udp, sock in flows:
            self.query("2001:db8:1::1" if ":" in addr else "192.0.2.1", udp, LOCAL, port=853)
            self.query(addr, udp, None, port=853, existing=sock)
            self.query(addr, udp, None, port=853)
        self.assertFalse(any(syn[3] == 5353 for syn in self.tap.syns[before:]))

    def test_live_transit(self):
        # A misclassified DNS request can reach the WAN via Xray direct.
        self.s.start(direct_dns=True)
        for host, udp in CASES:
            self.query(host, udp, DIRECT, port=853)
            self.query(host, udp, DIRECT)
        ssh = self.s.ssh()
        self.s.check_ssh(ssh)

        def check_paths(policy, expected):
            for host, udp in CASES:
                self.query(host, udp, DIRECT, "router")
                if expected == LOCAL:
                    self.query("::1" if ":" in host else "127.0.0.1", udp, LOCAL, "router")
                for role in ("lan", "docker"):
                    self.query(host, udp, expected, role)
                    with self.s.connect(role, host, udp=udp) as sock:
                        token = secrets.token_hex(16).encode()
                        sock.sendall(token)
                        self.assertEqual(sock.recv(128), token)
                        self.assertEqual(self.tap.count(token) > 0,
                                         policy["transparent_port"] is None)
                self.query(host, udp, None, port=853)
            self.s.check_ssh(ssh)
            self.s.check_ssh(self.s.ssh())

        for policy in (ACTIVE, dict(ACTIVE, router_vpn=False), self.policy):
            configure(self.s, policy)
            check_paths(policy, LOCAL)
            stop(self.local)
            check_paths(policy, None)
            configure(self.s, policy, mode="blocked")
            self.local = self.responder("router", 53)
            check_paths(policy, None)
            configure(self.s, policy)
            check_paths(policy, LOCAL)
        self.tap.verify_controls("bypass")
