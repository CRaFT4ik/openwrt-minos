"""Exercise ACL decisions with an independent WAN tap and real DNS exchanges."""
import json
import os
import secrets
import subprocess
import time
import unittest

from lab import test_dns_capture as dns
from lab.test_guard import apply

PROTECT = {"protect": {"profile": "private", "dns": "shared"}}


def rule(name, bridge=None, sources=(), ports=(), transport="both", action="bypass", enabled=True):
    selector = dict(bridge=bridge, sources=sources, transport=transport,
                    ports=[dict(start=a, end=b) for a, b in ports])
    return dict(id=name, selector=selector, action=action, enabled=enabled)


def configure(svc, policy, rules, l2=()):
    foreign = dict(reserved_bits=0, tables=[], rules=[])
    observed = dict(v4=foreign, v6=foreign, owned=svc.owned.rpdb if svc.owned else [],
                    nft=svc.owned.nft if svc.owned else "absent")
    request = dict(policy=dict(policy, bypass=[]), observed=observed, acl=dict(rules=rules, l2=l2),
                   capture=dict(ingress=["lan", "docker"], mode="forced", block_853=True))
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
