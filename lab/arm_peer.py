"""Synthetic, namespace-only WAN peer for a disposable ARM OpenWrt guest."""
from contextlib import contextmanager, ExitStack
import fcntl
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess as sp
import tempfile
from threading import Thread
import time
import uuid


WAN = "198.51.100.2"
HEALTH = "209.0.0.4"
ECHO = "209.0.0.5"
ECHO6 = "2001:db8:5::5"
ORIGIN6 = "2001:db8:5::2"
ORIGIN = "127.0.0.2"
LOCAL = "127.0.0.1"
NAME = "front.invalid"
QUIET = dict(stdout=sp.DEVNULL, stderr=sp.DEVNULL,
             env={"PATH": os.defpath, "LC_ALL": "C"})


def _require(ok):
    if not ok:
        raise RuntimeError("expected isolated WAN namespace")


def _require_private_namespace():
    mapped = Path("/proc/self/uid_map").read_text().split()
    _require(os.geteuid() == 0 and len(mapped) == 3 and mapped[0] == "0"
             and int(mapped[1]) > 0 and mapped[2] == "1")
    # NS_GET_USERNS. Reject a netns inherited from the real user.
    with open("/proc/self/ns/net", "rb") as network:
        user = fcntl.ioctl(network, 0xb701)
        try:
            _require(os.path.samestat(os.fstat(user), os.stat("/proc/self/ns/user")))
        finally:
            os.close(user)


def _ip(*args):
    return sp.check_output(["ip", *args], env={"PATH": os.defpath}, timeout=5)


def _wan():
    _require_private_namespace()
    _require({name for _, name in socket.if_nameindex()} == {"lo", "tap0"})
    tap, = json.loads(_ip("-j", "-d", "link", "show", "dev", "tap0"))
    info = tap.get("linkinfo", {})
    _require(info.get("info_kind") == "tun" and info["info_data"]["type"] == "tap"
             and "UP" in tap["flags"] and "master" not in tap)
    addrs = json.loads(_ip("-j", "addr", "show"))
    _require({(dev["ifname"], a["local"], a["prefixlen"])
              for dev in addrs for a in dev["addr_info"] if a["family"] == "inet"}
             == {("lo", LOCAL, 8), ("tap0", WAN, 24)})
    for dev in addrs:
        for a in dev["addr_info"]:
            if a["family"] == "inet6":
                _require(a["local"] in ("::1", "2001:db8:4::2") or a["scope"] == "link")
    for mode in ("-4", "-6"):
        for route in json.loads(_ip("-j", mode, "route", "show", "table", "all")):
            _require(route["dst"] != "default" and "gateway" not in route
                     and route.get("dev") in ("lo", "tap0")
                     and route.get("protocol") == "kernel")


def _binary():
    return str(Path(os.environ["MINOS_TOOLS"]).resolve() / "xray-dist/xray")


def _start(stack, cmd, host, port, profile=None):
    child = stack.enter_context(sp.Popen(cmd, stdin=sp.PIPE, **QUIET))
    stack.callback(child.kill)
    if profile is not None:
        child.stdin.write(json.dumps(profile).encode())
    child.stdin.close()
    key = f"{socket.inet_aton(host)[::-1].hex().upper()}:{port:04X}"
    deadline = time.monotonic() + 5
    while child.poll() is None and time.monotonic() < deadline:
        listeners = {line.split()[9] for line in Path("/proc/net/tcp").read_text().splitlines()[1:]
                     if line.split()[1] == key and line.split()[3] == "0A"}
        if listeners:
            for fd in Path(f"/proc/{child.pid}/fd").iterdir():
                try:
                    if os.readlink(fd) in {f"socket:[{ino}]" for ino in listeners}:
                        return child
                except FileNotFoundError:
                    pass
        time.sleep(.025)
    raise RuntimeError("synthetic peer failed to bind")


def _xray(stack, profile, host, port):
    return _start(stack, [_binary(), "run", "-format", "json", "-config", "stdin:"],
                  host, port, profile)


class _Loopback:
    def server_bind(self):
        # Even a guest spoofing an expected address cannot answer the challenge.
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"lo\x00")
        super().server_bind()

    def verify_request(self, request, client_address):
        return client_address[0] == (ORIGIN6 if self.address_family == socket.AF_INET6 else ORIGIN)

    def handle_error(self, request, client_address):
        # A dropped test connection must never dump a request or client identity.
        pass


class _Origin(_Loopback, socketserver.TCPServer):
    allow_reuse_address = True


class _Datagrams(_Loopback, socketserver.UDPServer):
    max_packet_size = 65535


class _EchoUDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


class _Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        while data := self.request.recv(16384):
            self.request.sendall(data)


class _Health(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        with self.server.tls.wrap_socket(self.request, server_side=True) as conn:
            data = bytearray()
            while b"\r\n\r\n" not in data:
                part = conn.recv(4096)
                if not part or len(data) + len(part) > 16384:
                    return
                data.extend(part)
            if data.startswith(b"GET /health HTTP/1.1\r\n"):
                conn.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")


def _serve(stack, ip, port, handler, tls=None):
    class Server(_Datagrams if handler is _EchoUDP else _Origin):
        address_family = socket.AF_INET6 if ip == ECHO6 else socket.AF_INET

    origin = stack.enter_context(Server((ip, port), handler))
    origin.tls = tls
    worker = Thread(target=origin.serve_forever, args=(.1,))
    worker.start()
    stack.callback(worker.join)
    stack.callback(origin.shutdown)


@contextmanager
def server(directory: Path, *, dns=None):
    """Requires unshare -Urn, lo up and a single private TAP. Leaves ca.pem and client.json."""
    _wan()
    with ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        key, cert = str(tmp / "key"), str(tmp / "cert")
        san = f"IP:{HEALTH},DNS:{NAME}" + (f",IP:{WAN}" if dns is not None else "")
        sp.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                "-subj", "/CN=" + NAME, "-addext", "subjectAltName=" + san,
                "-keyout", key, "-out", cert], check=True, timeout=5, **QUIET)
        if dns is not None:
            from arm_doh import listen
            listen(stack, dns, cert, key)
        for host in (HEALTH, ECHO):
            _ip("addr", "add", host + "/32", "dev", "lo")
            stack.callback(_ip, "addr", "del", host + "/32", "dev", "lo")
        for host in (ECHO6, ORIGIN6):
            _ip("-6", "addr", "add", host + "/128", "dev", "lo", "nodad")
            stack.callback(_ip, "-6", "addr", "del", host + "/128", "dev", "lo")
        _start(stack, ["openssl", "s_server", "-accept", LOCAL + ":23442",
                       "-cert", cert, "-key", key, "-alpn", "h2,http/1.1",
                       "-tls1_3", "-groups", "X25519", "-www", "-quiet"], LOCAL, 23442)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        _serve(stack, HEALTH, 9443, _Health, tls)
        for host in (ECHO, ECHO6):
            _serve(stack, host, 18088, _Echo)
            _serve(stack, host, 18088, _EchoUDP)
        keys = sp.check_output([_binary(), "x25519"], env=QUIET["env"],
                               stderr=sp.DEVNULL, timeout=5)
        private, public = [line.split()[-1].decode() for line in keys.splitlines()[:2]]
        client = dict(host=WAN, port=443, uuid=str(uuid.uuid4()), public_key=public,
                      short_id="abcd", server_name=NAME, fingerprint="chrome",
                      flow="xtls-rprx-vision", health=f"https://{HEALTH}:9443/health",
                      echo_host=ECHO, echo_host6=ECHO6, echo_port=18088)
        inbound = dict(listen=WAN, port=443, protocol="vless", settings=dict(
            clients=[dict(id=client["uuid"], flow=client["flow"])], decryption="none"),
            streamSettings=dict(network="raw", security="reality",
                                realitySettings=dict(target=LOCAL + ":23442", serverNames=[NAME],
                                                     privateKey=private, shortIds=[client["short_id"]])))
        profile = dict(
            log=dict(loglevel="none"), inbounds=[inbound],
            outbounds=[dict(protocol="blackhole", tag="deny"),
                       dict(protocol="freedom", tag="fixture", sendThrough=ORIGIN),
                       dict(protocol="freedom", tag="fixture6", sendThrough=ORIGIN6,
                            # Xray's default reserved-address policy excludes the
                            # synthetic documentation prefix. Permit only this target.
                            settings=dict(finalRules=[
                                dict(action="allow", ip=[ECHO6 + "/128"], port="18088"),
                                dict(action="block"),
                            ]))],
            routing=dict(rules=[
                dict(network="tcp", ip=[HEALTH + "/32"], port="9443", outboundTag="fixture"),
                dict(network="tcp,udp", ip=[ECHO + "/32"], port="18088", outboundTag="fixture"),
                dict(network="tcp,udp", ip=[ECHO6 + "/128"], port="18088", outboundTag="fixture6"),
            ]))
        if dns is not None:
            profile["outbounds"].append(dict(protocol="freedom", tag="doh", sendThrough=ORIGIN,
                settings=dict(finalRules=[dict(action="allow", ip=[WAN + "/32"], port="18443-18445"),
                                          dict(action="block")])))
            profile["routing"]["rules"].append(dict(network="tcp", ip=[WAN + "/32"],
                                                    port="18443-18445", outboundTag="doh"))
        _xray(stack, profile, WAN, 443)
        with (directory / "ca.pem").open("xb") as out:
            out.write(Path(cert).read_bytes())
        with (directory / "client.json").open("x") as out:
            json.dump(client, out)
        yield client
