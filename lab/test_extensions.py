"""Run Docker compatibility rules only inside a fresh network namespace."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


@unittest.skipUnless(os.environ.get("MINOS_EXTENSIONS_LAB"), "requires extensions driver")
class Extensions(unittest.TestCase):
    def test_same_json_different_backend(self):
        subprocess.run(["unshare", "-n", sys.executable, __file__], timeout=30, check=True)


def exercise(parent):
    if parent == os.readlink("/proc/thread-self/ns/net"):
        raise RuntimeError("expected private namespace")
    xt = Path(os.environ["MINOS_TOOLS"]) / "xt-lab/usr"
    libs = xt / "lib/x86_64-linux-gnu"

    def run(*args, **kwargs):
        return subprocess.run(args, check=True, stdout=subprocess.PIPE,
                              timeout=6, **kwargs).stdout

    with tempfile.TemporaryDirectory() as work:
        env = dict(os.environ, LD_LIBRARY_PATH=str(libs),
                   XTABLES_LIBDIR=str(libs / "xtables"), XTABLES_LOCKFILE=work+"/lock")
        for tool, prefix, local, first, second in (
                ("iptables", "172.18.0.0/16", "127.0.0.0/8", "172.18.0.3", "172.18.0.7"),
                ("ip6tables", "2001:db8:40::/64", "::1/128",
                 "[2001:db8:40::3]", "[2001:db8:40::7]")):
            run(xt / f"sbin/{tool}-nft-restore", env=env, input=f"""*nat
:PREROUTING ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A OUTPUT ! -d {local} -m addrtype --dst-type LOCAL -j DOCKER
-A POSTROUTING -s {prefix} ! -o br-dkr-lan -j MASQUERADE
-A DOCKER ! -i br-dkr-lan -p tcp -m tcp --dport 443 -j DNAT --to-destination {first}:443
-A DOCKER ! -i br-dkr-lan -p udp -m udp --dport 18120 -j DNAT --to-destination {second}:18120
COMMIT
*filter
:FORWARD DROP [0:0]
:DOCKER-CT - [0:0]
-A FORWARD -j DOCKER-CT
-A DOCKER-CT -o br-dkr-lan -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
COMMIT
""".encode())
        run("nft", "-f", "-", input=b"table inet fw4 { chain native { counter accept; }; }\n")

        def check(stage):
            result = run(os.environ["MINOS_EXTENSIONS_LAB"], "--ignored", "--exact",
                         "kernel_extensions", env=dict(os.environ, MINOS_EXTENSIONS_STAGE=stage))
            if b"1 passed" not in result:
                raise RuntimeError("missing kernel test")
            return run("nft", "-nj", "list", "ruleset")

        before = check("original")
        run(xt / "sbin/iptables-nft", "-t", "nat", "-R", "DOCKER", "1", "!", "-i",
            "br-dkr-lan", "-p", "tcp", "-m", "tcp", "--dport", "443", "-j", "DNAT",
            "--to-destination", "172.18.0.12:1443", env=env)
        if before != check("changed"):
            raise AssertionError("expected byte-identical JSON")
        run("nft", "-f", "-", input=b"""
add chain inet fw4 raw_output { type filter hook output priority raw; policy accept; }
add rule inet fw4 raw_output meta l4proto { tcp, udp } th dport {5053,5054} ip daddr 127.0.0.0/8 notrack
""")
        check("changed")
        run(xt / "sbin/iptables-nft", "-N", "DOCKER-USER", env=env)
        run(xt / "sbin/iptables-nft", "-I", "FORWARD", "-j", "DOCKER-USER", env=env)
        for mode, stage in (("icmp-port-unreachable", "reject"),
                            ("icmp-host-unreachable", "unsupported")):
            run(xt / "sbin/iptables-nft", "-F", "DOCKER-USER", env=env)
            run(xt / "sbin/iptables-nft", "-A", "DOCKER-USER", "-i", "eth1", "-o",
                "docker0", "-j", "REJECT", "--reject-with", mode, env=env)
            check(stage)


if __name__ == "__main__":
    exercise(os.readlink(f"/proc/{os.getppid()}/ns/net"))
