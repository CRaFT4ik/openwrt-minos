"""Exercise ACL decisions with an independent WAN tap and real DNS exchanges."""
import errno
import json
import os
from pathlib import Path
import secrets
import socket
import tempfile
import subprocess
import time
import unittest

from lab import test_dns_capture as dns
from lab.test_guard import apply, nft
from lab.services import ECHO, PORT
from lab.test_transit import PUBLISHED

PROTECT = {"protect": {"profile": "private", "dns": "shared"}}


def rule(name, bridge=None, sources=(), ports=(), transport="both", action="bypass", enabled=True):
    selector = dict(bridge=bridge, sources=sources, transport=transport,
                    ports=[dict(start=a, end=b) for a, b in ports])
    return dict(id=name, selector=selector, action=action, enabled=enabled)


def configure(svc, policy, rules, l2=(), dispatch=None, reservation=None):
    foreign = dict(reserved_bits=0, tables=[], rules=[])
    observed = dict(v4=foreign, v6=foreign, owned=svc.owned.rpdb if svc.owned else [],
                    nft=svc.owned.nft if svc.owned else "absent")
    if dispatch is not None:
        dispatch = dict(dispatch, loopback_isolated=True)
    request = dict(dispatch=dispatch, policy=dict(policy, bypass=[]), observed=observed, acl=dict(rules=rules, l2=l2),
                   capture=dict(ingress=["lan", "docker"], mode="forced", block_853=True))
    if reservation:
        request["reservation"] = reservation
    result = subprocess.run([os.environ["MINOS_TRANSIT_LAB"]], input=json.dumps(request),
                            text=True, capture_output=True, timeout=5)
    if result.returncode:
        raise RuntimeError(result.stderr)
    svc.owned = apply(svc.net, json.loads(result.stdout), svc.owned)


class OrderedAcl(unittest.TestCase):
    setUp = dns.DnsCapture.setUp
    query = dns.DnsCapture.query
    responder = dns.DnsCapture.responder

    def test_address_on_wrong_ingress_stays_protected(self):
        # Send the same claimed address from another link. Observe one-way
        # traffic because replies will naturally return via LAN.
        self.s.net.run("docker", ["ip", "addr", "add", "192.0.2.2/32", "dev", "eth0"])
        self.s.net.run("router", ["sysctl", "-qw", "net.ipv4.conf.docker.rp_filter=0",
                                  "net.ipv4.conf.all.rp_filter=0"])
        for guarded in (False, True):
            configure(self.s, dict(self.policy, kill_switch=guarded),
                      [rule("client", sources=[dict(ip="192.0.2.2")])])
            sock = self.s.socket("docker", dns.WAN, True)
            sock.bind(("192.0.2.2", 0))
            token = secrets.token_hex(16).encode()
            sock.sendto(token, (dns.WAN, 5353))
            time.sleep(.15)
            self.assertEqual(self.tap.count(token) > 0, not guarded)

    def test_scoped_bypass_before_dns_and_no_stale_trust(self):
        guard = dict(self.policy, kill_switch=True)
        allow = rule("allow", sources=[dict(ip="192.0.2.2"), dict(ip="2001:db8:1::/64")],
                     ports=[(53, 53), (5352, 5353), (5353, 5354)])
        protect = rule("first", "lan", ports=[(53, 53)], transport="tcp", action=PROTECT)
        configure(self.s, guard, [rule("disabled", "docker", enabled=False), protect, allow])
        held = []
        for host, udp in dns.CASES:
            self.query(host, udp, dns.DIRECT if udp else dns.LOCAL)
            self.query(host, udp, dns.LOCAL, "docker")
            self.query(host, udp, None, port=853)
            held.append(self.query(host, udp, dns.DIRECT, port=5353))
        configure(self.s, guard, [rule("protect", "lan", action=PROTECT), allow])
        tokens = [secrets.token_hex(16).encode() for _ in held]
        for sock, token in zip(held, tokens, strict=True):
            sock.sendall(token)
        time.sleep(.6)
        for token in tokens:
            self.assertEqual(self.tap.count(token), 0)
        configure(self.s, self.policy, [allow, protect])
        for host, udp in dns.CASES:
            self.query(host, udp, dns.DIRECT)
            self.query(host, udp, dns.DIRECT, "docker", port=5353)

    def test_mac_and_bridge_with_missing_transparent_listener(self):
        mac = self.s.net.run("lan", ["cat", "/sys/class/net/eth0/address"]).stdout.strip()
        configure(self.s, dict(self.policy, kill_switch=True, transparent_port=17991),
                  [rule("client", "lan", [dict(mac=mac)], transport="udp"),
                   rule("container", "docker")], ["lan"])
        for host, udp in dns.CASES:
            self.query(host, udp, dns.DIRECT if udp else dns.LOCAL)
            self.query(host, udp, dns.DIRECT if udp else None, port=5353)
            self.query(host, udp, dns.DIRECT, "docker", port=853)
            self.query(host, udp, None, "bypass", port=5353)

    def guarded(self, host, udp, role):
        before = len(self.tap.syns)
        try:
            self.query(host, udp, None, role, port=5353)
        except OSError as exc:
            self.assertIn(exc.errno, (errno.EHOSTUNREACH, errno.EACCES, errno.ENETUNREACH))
            self.assertFalse(any(syn[2:4] == (host, 5353) for syn in self.tap.syns[before:]))

    def start_origins(self, bindings, addresses=("127.0.0.1", "::1")):
        inbound, outbound, routing = [], [], []
        for binding, answer in zip(bindings, [31, 32, 33], strict=True):
            tag = str(answer)
            port = 18000 + answer
            proc = self.s.launch("router", "python3", "-c", dns.RESPONDER, str(port), tag)
            self.s.ready(proc, "router", port)
            tags = []
            for index, address in enumerate(addresses):
                tags.append(f"{tag}-{index}")
                inbound.append(dict(protocol="dokodemo-door", tag=tags[-1], port=binding["port"],
                                    listen=address, settings=dict(network="tcp,udp", followRedirect=True),
                                    streamSettings=dict(sockopt=dict(tproxy="tproxy"))))
            outbound.append(dict(protocol="freedom", tag=tag, streamSettings=dict(
                sockopt=dict(mark=1 << 26)), settings=dict(
                    finalRules=[dict(action="allow")], redirect=f"127.0.0.1:{port}")))
            routing.append(dict(type="field", inboundTag=tags, outboundTag=tag))
        core = self.s.xray("router", inbound, outbound, routing)
        for binding in bindings:
            self.s.ready(core, "router", binding["port"])
        return core

    def test_private_ports(self):
        self.s.tmp = Path(self.s.stack.enter_context(tempfile.TemporaryDirectory()))
        bindings = [dict(origin=origin, port=17991 + i)
                    for i, origin in enumerate(["client", "router", dict(acl="first")])]
        rules = [rule("first", "lan", action=PROTECT), rule("direct", "docker")]
        # Deliberately leave a wildcard listener behind the INPUT fence
        # to test its independent enforcement, including during retirement.
        core = self.start_origins(bindings, addresses=("::",))
        for binding in bindings:
            self.responder("wan", binding["port"])
        # Positive control without the fence, each dedicated sink is reachable.
        for host, udp in dns.CASES:
            local = "2001:db8:1::1" if ":" in host else "192.0.2.1"
            for i in range(3):
                if udp:
                    self.query(local, udp, 31 + i, port=17991 + i)
                else:
                    self.s.connect("lan", local, 17991 + i).close()
        # Retire UDP reply sockets created during the unfenced control.
        dns.stop(core)
        config = json.loads((self.s.tmp / "router.json").read_text())
        core = self.s.xray("router", config["inbounds"], config["outbounds"], config["routing"]["rules"])
        self.s.ready(core, "router", 17991)
        self.responder("router", 10800)
        nft(self.s.net, """table inet admin {
 chain input {
  type filter hook input priority 0;
  iifname "docker" meta l4proto { tcp, udp } th dport 10800 drop
 }
}
""")
        for active in (True, False):
            if active:
                configure(self.s, dict(self.policy, router_vpn=True), rules,
                          dispatch=dict(client_vpn=True, transparent=bindings))
            else:
                configure(self.s, self.policy, rules, reservation=dict(
                    previous=[17992], candidate=[17991, 17993], services=[10800]))
            for host, udp in dns.CASES:
                local = "2001:db8:1::1" if ":" in host else "192.0.2.1"
                self.query(local, udp, dns.LOCAL, "lan", 10800)
                self.query(local, udp, None, "docker", 10800)
                for role, port, answer in [("lan", 17992, 33), ("docker", 17993, dns.DIRECT),
                                           ("bypass", 17991, 31), ("router", 17992, 32)]:
                    if not udp:
                        with self.s.socket(role, local) as sock:
                            sock.settimeout(.18)
                            with self.assertRaises(TimeoutError):
                                sock.connect((local, port))
                    else:
                        self.query(local, udp, None, role, port)
                    self.query(host, udp, answer if active else dns.DIRECT, role, port)

    def test_origins(self):
        self.s.tmp = Path(self.s.stack.enter_context(tempfile.TemporaryDirectory()))
        ssh = self.s.ssh()
        self.s.check_ssh(ssh)
        client = dict(origin="client", port=17991)
        router = dict(origin="router", port=17992)
        selected = dict(origin=dict(acl="first"), port=17993)
        core = self.start_origins([client, router, selected])
        self.s.ready(self.s.launch("docker", "python3", "-c", ECHO, str(PORT)), "docker", PORT)
        nft(self.s.net, PUBLISHED)
        rules = [rule("dns", "lan", ports=[(53, 53)], transport="udp"),
                 rule("first", "lan", action=PROTECT), rule("later", "lan")]
        for clients, local, kill in [(True, True, True), (False, True, True),
                                     (True, False, False), (True, True, True)]:
            ports = ([client, selected] if clients else []) + ([router] if local else [])
            configure(self.s, dict(self.policy, router_vpn=local, kill_switch=kill), rules,
                      dispatch=dict(client_vpn=clients, transparent=ports))
            self.s.check_ssh(ssh)
            self.s.check_ssh(self.s.ssh())
            with self.s.connect("wan", "198.51.100.1", 18444) as published:
                published.sendall(b"ok")
                self.assertEqual(published.recv(2, socket.MSG_WAITALL), b"ok")
            for host, udp in dns.CASES:
                self.query(host, udp, dns.DIRECT if udp else dns.LOCAL)
                if clients:
                    self.query(host, udp, 33, port=5353)
                    self.query(host, udp, 31, "docker", port=5353)
                else:
                    self.guarded(host, udp, "lan")
                    self.guarded(host, udp, "docker")
                self.query(host, udp, 32 if local else dns.DIRECT, "router", port=5353)
                with self.s.socket("router", host, udp) as marked:
                    marked.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, (1 << 26) | 8)
                    marked.connect((host, 5353))
                    self.query(host, udp, dns.DIRECT, "router", port=5353, existing=marked)
        # A missing selected socket must never fall back to the healthy default.
        configure(self.s, self.policy, rules, dispatch=dict(
            client_vpn=True, transparent=[client, dict(selected, port=17994)]))
        for host, udp in dns.CASES:
            self.query(host, udp, None, port=5353)
            self.query(host, udp, 31, "docker", port=5353)
        dns.stop(core)
        for host, udp in dns.CASES:
            self.query(host, udp, None, port=5353)
            self.query(host, udp, None, "docker", port=5353)
        configure(self.s, dict(self.policy, kill_switch=True), rules)
        self.s.check_ssh(ssh)
        for host, udp in dns.CASES:
            self.query(host, udp, dns.DIRECT, "router", port=5353)
            self.guarded(host, udp, "docker")

    def test_overlapping_protected_origins(self):
        self.s.tmp = Path(self.s.stack.enter_context(tempfile.TemporaryDirectory()))
        client = dict(origin="client", port=17991)
        a = dict(origin=dict(acl="a"), port=17992)
        b = dict(origin=dict(acl="b"), port=17993)
        self.start_origins([client, a, b])
        udp_only = rule("a", "lan", transport="udp", action=PROTECT)
        both = rule("b", "lan", action=PROTECT)
        for rules, port, answer in [([udp_only, both], 17992, 32),
                                    ([both, udp_only], 17992, 33),
                                    ([udp_only, both], 17994, None)]:
            configure(self.s, self.policy, rules + [rule("later", "lan")],
                      dispatch=dict(client_vpn=True, transparent=[b, client, dict(a, port=port)]))
            for host, udp in dns.CASES:
                self.query(host, udp, answer if udp else 33, port=5353)
                self.query(host, udp, 31, "docker", port=5353)
