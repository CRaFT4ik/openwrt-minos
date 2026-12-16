"""Synthetic services confined to disposable lab network namespaces.

Requires Linux root, iproute2, nft TPROXY, Python with setns, OpenSSH,
util-linux and MINOS_TRANSIT_LAB as in test_guard. Set MINOS_TOOLS to the
trusted directory containing xray-dist/xray (26.11.9) and the extracted
Debian dropbear-dist/usr tree (Dropbear 2025.89 with -D and dependencies).
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import uuid

from lab.oracle import _join
from lab.test_guard import POLICY, apply, nft, plan

if not os.environ.get("MINOS_TOOLS"):
    raise RuntimeError("Set MINOS_TOOLS to the Xray and Dropbear directory (see lab.services)")
TOOLS = Path(os.environ["MINOS_TOOLS"])
WAN = "198.51.100.2"
WAN6 = "2001:db8:4::2"
LAN = "192.0.2.1"
PORT = 18210
ACTIVE = dict(POLICY, transparent_port=17991, router_vpn=True, wan=["wan", "tunnel"],
              internal=POLICY["internal"] + [
                  dict(dev="docker", network="192.0.2.4", prefix=30),
                  dict(dev="docker", network="2001:db8:2::", prefix=64)])

ECHO = """
import socket, sys, threading
def echo(c):
    with c:
        while msg := c.recv(4096):
            c.sendall(msg)
def serve(s):
    while True:
        if s.type == socket.SOCK_STREAM:
            threading.Thread(target=echo, args=(s.accept()[0],), daemon=True).start()
        else:
            data, peer = s.recvfrom(4096)
            s.sendto(data, peer)
for kind in [socket.SOCK_STREAM, socket.SOCK_DGRAM]:
    s = socket.socket(socket.AF_INET6, kind)
    s.bind(('::', int(sys.argv[1])))
    if kind == socket.SOCK_STREAM:
        s.listen()
    threading.Thread(target=serve, args=(s,), daemon=True).start()
threading.Event().wait()
"""


def stop(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=3)


class Services:
    def __init__(self, topology):
        self.net = topology
        self.stack = ExitStack()
        self.owned = None
        self.published = []

    def launch(self, role, *args, **kwargs):
        proc = subprocess.Popen(["ip", "netns", "exec", self.net.names[role], *args], **kwargs)
        self.stack.callback(stop, proc)
        return proc

    def socket(self, role, host=WAN, udp=False):
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
        with ThreadPoolExecutor(1, initializer=_join,
                                initargs=(self.net.names[role],)) as worker:
            sock = self.stack.enter_context(worker.submit(socket.socket, family, kind).result())
        sock.settimeout(1)
        return sock

    def connect(self, role="lan", host=WAN, port=PORT, udp=False):
        sock = self.socket(role, host, udp)
        sock.connect((host, port))
        return sock

    def ready(self, proc, role, port, host="127.0.0.1"):
        deadline = time.monotonic() + 4
        while proc.poll() is None and time.monotonic() < deadline:
            try:
                self.connect(role, host, port).close()
                return
            except ConnectionRefusedError:
                time.sleep(.025)
        raise RuntimeError(f"{role} listener {port} unavailable, status {proc.poll()}")

    def configure(self, **overrides):
        policy = dict(ACTIVE, published=self.published) | overrides
        compiled = plan(policy, self.owned)
        self.owned = apply(self.net, compiled, self.owned)

    def xray(self, role, inbounds, outbounds, rules):
        config = self.tmp / (role + ".json")
        config.write_text(json.dumps(dict(log=dict(loglevel="none"), inbounds=inbounds,
                                          outbounds=outbounds, routing=dict(rules=rules))))
        return self.launch(role, "env", "-i", "XRAY_CONE_DISABLED=true",
                           TOOLS / "xray-dist/xray", "run", "-c", config,
                           stdout=subprocess.DEVNULL)

    def start(self, *, direct_dns=False):
        self.tmp = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.net.run("router", ["sysctl", "-qw", "net.ipv4.conf.wan.rp_filter=0",
                                "net.ipv4.conf.tunnel.rp_filter=0"])
        for role in ["wan", "tunnel", "docker"]:
            self.ready(self.launch(role, "python3", "-c", ECHO, str(PORT)), role, PORT)

        self.ready(self.launch("wan", "python3", "-c", ECHO, "18211"), "wan", 18211)
        for role, addr, dev in [("router", "10.9.9.1", "tunnel"), ("tunnel", "10.9.9.2", "eth0")]:
            self.net.run(role, ["ip", "addr", "add", addr + "/30", "dev", dev])
        key = str(uuid.uuid4())
        self.upstream = self.xray("tunnel", [
            dict(protocol="vless", listen="10.9.9.2", port=17400,
                 settings=dict(clients=[dict(id=key)], decryption="none"))
        ], [dict(protocol="freedom", settings=dict(
            finalRules=[dict(action="allow")], redirect=f"203.0.113.2:{PORT}"))], [])
        self.ready(self.upstream, "tunnel", 17400, "10.9.9.2")
        self.start_core(key, allow_direct=True, direct_dns=direct_dns)
        self.configure()

    def start_core(self, key, allow_direct, *, direct_dns=False):
        self.key = key
        inbound = [dict(protocol="dokodemo-door", listen="::", port=ACTIVE["transparent_port"],
                        settings=dict(network="tcp,udp", followRedirect=True),
                        streamSettings=dict(sockopt=dict(tproxy="tproxy")))]
        for port in [10800, 10801, 10802, 17808, 17809]:
            protocol = "http" if port in [10802, 17809] else "socks"
            inbound.append(dict(protocol=protocol, listen=LAN, port=port, tag=str(port)))
        stream = dict(sockopt=dict(mark=1 << 26))
        rules = [dict(type="field", network="udp", port="18212", outboundTag="deny"),
                 dict(type="field", inboundTag=["10801", "10802", "17808", "17809"],
                      outboundTag="direct")]
        if allow_direct:
            ports = "18211,53,853" if direct_dns else "18211"
            rules.append(dict(type="field", port=ports, outboundTag="direct"))
        self.core = self.xray("router", inbound, [
            dict(protocol="vless", tag="vpn", streamSettings=stream, settings=dict(
                vnext=[dict(address="10.9.9.2", port=17400,
                            users=[dict(id=key, encryption="none")])])),
            dict(protocol="freedom", tag="direct", streamSettings=stream,
                 settings=dict(finalRules=[dict(action="allow")])),
            dict(protocol="blackhole", tag="deny")
        ], rules)
        self.ready(self.core, "router", ACTIVE["transparent_port"])

    def revoke_xray_direct(self):
        # Lab transition. Shut off client selection before retiring old sockets.
        self.configure(transparent_port=None, router_vpn=False)
        stop(self.core)
        self.start_core(self.key, allow_direct=False)
        self.configure()

    def __enter__(self):
        try:
            self.start()
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *exc):
        self.stack.close()

    def blackhole(self):
        nft(self.net, """table inet outage {
chain output {
 type filter hook output priority filter;
 oifname "tunnel" drop
}
}""")

    def start_ssh(self):
        # ip netns exec provides a private mount namespace. Supply a
        # disposable passwd entry so login never uses a host account/home.
        root = TOOLS / "dropbear-dist/usr"
        lib = "LD_LIBRARY_PATH=" + str(root / "lib/x86_64-linux-gnu")
        host, key = self.tmp / "host", self.tmp / "key"
        self.net.run("router", ["env", lib, root / "bin/dropbearkey", "-t", "ed25519",
                                "-f", host])
        pub = self.net.run("router", ["env", lib, root / "bin/dropbearkey", "-y",
                                      "-f", host]).stdout.splitlines()[1]
        (self.tmp / "known").write_text(f"198.51.100.1 {pub}\n")
        self.net.run("wan", ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key])
        home = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        home.chmod(0o755)
        (home / "authorized_keys").write_bytes((self.tmp / "key.pub").read_bytes())
        passwd = self.tmp / "passwd"
        passwd.write_text("root:x:0:0::/root:/bin/sh\n"
                          f"minoslab:synthetic:53991:53991::{home}:/bin/sh\n")
        server = self.launch("router", "unshare", "--mount", "--propagation", "private",
                             "sh", "-ec", 'mount --bind "$1" /etc/passwd; shift; exec "$@"',
                             "fixture", passwd, "env", lib, root / "sbin/dropbear",
                             "-F", "-E", "-s", "-j", "-k", "-w", "-m", "-c", "/bin/cat",
                             "-D", home, "-P", self.tmp / "pid", "-r", host,
                             "-p", "198.51.100.1:22")
        self.ready(server, "router", 22, "198.51.100.1")
        self.sshd = server

    def ssh(self):
        if not hasattr(self, "sshd"):
            self.start_ssh()
        client = self.launch(
            "wan", "ssh", "-T", "-F", "/dev/null", "-oBatchMode=yes",
            "-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-oStrictHostKeyChecking=yes",
            "-oGlobalKnownHostsFile=/dev/null", f"-oUserKnownHostsFile={self.tmp / 'known'}",
            "-i", self.tmp / "key", "-p", "22", "minoslab@198.51.100.1", "cat",
            stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.stack.callback(client.stdout.close)
        self.stack.callback(client.stdin.close)
        return client

    @staticmethod
    def check_ssh(client):
        import secrets
        import select
        token = secrets.token_hex(16).encode() + b"\n"
        client.stdin.write(token)
        client.stdin.flush()
        if not select.select([client.stdout], [], [], 3)[0] or client.stdout.readline() != token:
            raise RuntimeError("SSH challenge failed")

    def proxy(self, port, socks=False, role="lan"):
        sock = self.connect(role, LAN, port)
        if socks:
            sock.sendall(b"\x05\x01\x00")
            if sock.recv(2, socket.MSG_WAITALL) != b"\x05\x00":
                raise RuntimeError("SOCKS negotiation failed")
            sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(WAN) + PORT.to_bytes(2))
            if sock.recv(10, socket.MSG_WAITALL)[:2] != b"\x05\x00":
                raise RuntimeError("SOCKS connect failed")
        else:
            addr = f"{WAN}:{PORT}"
            sock.sendall(f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n".encode())
            with sock.makefile("rb") as reader:
                if reader.readline().split()[1] != b"200":
                    raise RuntimeError("HTTP CONNECT failed")
                while reader.readline() not in (b"", b"\r\n"):
                    pass
        return sock
