"""Disposable Linux links. All interfaces are born inside the lab."""
from contextlib import ExitStack
import secrets
import subprocess


class Topology:
    networks = {"lan": "192.0.2.0", "docker": "192.0.2.4",
                "bypass": "192.0.2.8", "wan": "198.51.100.0",
                "tunnel": "203.0.113.0"}

    def __init__(self):
        prefix = "minos-" + secrets.token_hex(8)
        self.names = {role: f"{prefix}-{role}" for role in ["router", *self.networks]}
        self.stack = ExitStack()

    def run(self, role: str, argv: list[str], timeout: float = 5) -> subprocess.CompletedProcess:
        return subprocess.run(["ip", "netns", "exec", self.names[role], *argv],
                              timeout=timeout, check=True, capture_output=True, text=True)

    def __enter__(self):
        try:
            for role, name in self.names.items():
                subprocess.run(["ip", "netns", "add", name], check=True, timeout=5)
                self.stack.callback(subprocess.run, ["ip", "netns", "del", name],
                                    check=True, timeout=5)
                self.run(role, ["ip", "link", "set", "lo", "up"])
                self.run(role, ["sysctl", "-qw", "net.ipv6.conf.default.accept_dad=0"])
            for index, (role, base) in enumerate(self.networks.items(), 1):
                self._connect(role, base, index)
            self.run("router", ["sysctl", "-qw", "net.ipv4.ip_forward=1",
                                "net.ipv6.conf.all.forwarding=1"])
            return self
        except BaseException:
            self.stack.close()
            raise

    def _connect(self, role, base, index):
        self.run("router", ["ip", "link", "add", role, "type", "veth",
                            "peer", "name", "eth0", "netns", self.names[role]])
        prefix, host = base.rsplit(".", 1)
        for offset, node, dev in [(1, "router", role), (2, role, "eth0")]:
            self.run(node, ["ip", "addr", "add", f"{prefix}.{int(host)+offset}/30",
                            "dev", dev])
            self.run(node, ["ip", "-6", "addr", "add", f"2001:db8:{index}::{offset}/64",
                            "dev", dev, "nodad"])
            self.run(node, ["ip", "link", "set", dev, "up"])
        self.run(role, ["ip", "route", "add", "default", "via", f"{prefix}.{int(host)+1}"])
        self.run(role, ["ip", "-6", "route", "add", "default", "via", f"2001:db8:{index}::1"])

    def __exit__(self, *exc):
        self.stack.close()
