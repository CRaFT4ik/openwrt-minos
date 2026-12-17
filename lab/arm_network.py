"""One disposable user and network namespace per QEMU interface, no host uplink."""
from contextlib import ExitStack, contextmanager, suppress
import errno
import fcntl
import json
import os
from pathlib import Path
import socket
import socketserver
import secrets
import signal
import struct
import subprocess as sp
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Lock, Thread

from arm_peer import _require_private_namespace
from arm_doh import Counters


def ip(*args):
    return sp.check_output(['ip', *args], text=True, timeout=5)


class Direct(BaseHTTPRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        super().handle()

    def do_GET(self):
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_):
        pass


class Outside(HTTPServer):
    hits = 0

    def verify_request(self, request, address):
        self.hits += 1
        return True


class Outside6(Outside):
    address_family = socket.AF_INET6


class DatagramEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, transport = self.request
        transport.sendto(data, self.client_address)


class UDPOutside(socketserver.UDPServer):
    hits = 0

    def verify_request(self, request, address):
        self.hits += 1
        return True


class UDPOutside6(UDPOutside):
    address_family = socket.AF_INET6


def controls(stack):
    _require_private_namespace()
    listeners = {}
    for family, address, http, udp in (
            ('', '198.51.100.2', Outside, UDPOutside),
            ('6', '2001:db8:4::2', Outside6, UDPOutside6)):
        for tag, transport, handler in (('direct', http, Direct), ('direct_udp', udp, DatagramEcho)):
            service = stack.enter_context(transport((address, 18090), handler))
            listeners[tag + family] = service
            thread = Thread(target=service.serve_forever, args=(.1,))
            thread.start()
            stack.callback(thread.join)
            stack.callback(service.shutdown)
    return listeners


def client(action):
    _require_private_namespace()
    v6 = action.endswith('6')
    direct = action.startswith('direct')
    if direct:
        destination = '2001:db8:4::2' if v6 else '198.51.100.2'
    else:
        destination = '2001:db8:5::5' if v6 else '209.0.0.5'
    route, = json.loads(ip('-j', 'route', 'get', destination))
    addresses = ('2001:db8:1::1', '2001:db8:1::2') if v6 else ('192.168.1.1', '192.168.1.2')
    if (route.get('dev'), route.get('gateway'), route.get('prefsrc')) != ('tap0', *addresses):
        raise RuntimeError(f'unexpected route to isolated server: {route}')
    if action in ('route', 'route6'):
        return route['gateway']
    target = destination, 18090 if direct else 18088
    timeout = 2 if direct else 12
    udp = 'udp' in action
    marker = secrets.token_bytes(1100 if udp else 6000)
    family = socket.AF_INET6 if v6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as channel:
        channel.settimeout(timeout)
        if udp:
            # Connecting a UDP socket only establishes a local destination.
            channel.connect(target)
        try:
            if udp:
                channel.sendall(marker)
                reply = channel.recv(65535)
            else:
                channel.connect(target)
                channel.sendall(b'GET / HTTP/1.0\r\n\r\n' if direct else marker)
                with channel.makefile('rb') as reader:
                    if direct:
                        return reader.readline(100) == b'HTTP/1.0 204 No Content\r\n'
                    reply = reader.read(len(marker))
        except (ConnectionRefusedError, ConnectionResetError, TimeoutError, BrokenPipeError):
            if direct:
                return False
            raise
        except OSError as exc:
            # The guest can send an ICMP error instead of timing out.
            # The WAN hit counters are checked independently.
            if direct and exc.errno in (errno.EHOSTUNREACH, errno.EACCES, errno.ENETUNREACH):
                print(f'SAMPLE {action} {errno.errorcode[exc.errno]}', flush=True)
                return False
            raise
    if reply != marker:
        raise ConnectionError('invalid echo')
    return True if direct else len(reply)


LAN_DNS = tuple(f"dns_{target}_{transport}{suffix}"
                for suffix in ("", "6") for target in ("router", "external")
                for transport in ("udp", "tcp"))


def _lan_dns(action):
    _require_private_namespace()
    if action not in LAN_DNS:
        raise ValueError("unsupported DNS control")
    v6, tcp = action.endswith("6"), "tcp" in action
    gateway, source, external = (("2001:db8:1::1", "2001:db8:1::2", "2001:db8:53::53") if v6
                                 else ("192.168.1.1", "192.168.1.2", "203.0.113.53"))
    remote = "external" in action
    destination = external if remote else gateway
    route, = json.loads(ip("-j", "route", "get", destination))
    if (route.get("dev"), route.get("gateway"), route.get("prefsrc")) != (
            "tap0", gateway if remote else None, source):
        raise RuntimeError(f"unexpected isolated DNS route: {route}")

    def ask(name, allowed):
        labels = b"".join(bytes([len(label)]) + label for label in name.split(b"."))
        q = secrets.token_bytes(2) + bytes.fromhex("01000001000000000000") + labels + b"\0\0\1\0\1"
        with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET,
                           socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as channel:
            channel.settimeout(5)
            channel.bind((source, 0))
            channel.connect((destination, 53))
            if tcp:
                channel.sendall(len(q).to_bytes(2, "big") + q)
                with channel.makefile("rb") as reader:
                    if reader.read(2) != (len(q)+16).to_bytes(2, "big"):
                        raise ConnectionError(f"invalid DNS frame via {action}")
                    a = reader.read(len(q)+16)
            else:
                channel.sendall(q)
                a = channel.recv(513)
        # Match the guest control: one complete IN A record, AA/RA and TTL may vary.
        if not (len(a) == len(q)+16 and a[:2] == q[:2] and a[2] in (0x81, 0x85)
                and a[3] in (0, 128) and a[4:12] == bytes.fromhex("0001000100000000")
                and a[12:-16] == q[12:] and a[-16:-10] == bytes.fromhex("c00c00010001")
                and a[-6:-4] == b"\0\4" and socket.inet_ntoa(a[-4:]) in allowed):
            raise ConnectionError(f"unexpected DNS answer for {name!r} via {action}")
        return socket.inet_ntoa(a[-4:])

    nonce = secrets.token_hex(8).encode()
    return [ask(b"q" + nonce + b".minos.example", ("209.0.0.11", "209.0.0.12", "209.0.0.13")),
            ask(b"private.minos.test", ("192.0.2.21",))]


def inspect(role, action, outside=None, dns=None, wire=None):
    _require_private_namespace()
    if {name for _, name in socket.if_nameindex()} != {'lo', 'tap0'}:
        raise RuntimeError('unexpected network in fixture')
    if action == 'links':
        return [name for _, name in socket.if_nameindex()]
    if action == 'accept_ra':
        return int(Path('/proc/sys/net/ipv6/conf/tap0/accept_ra').read_text())
    if role == 'wan' and action == 'ssh':
        with socket.create_connection(('198.51.100.1', 22), timeout=5) as conn:
            return conn.recv(128).startswith(b'SSH-2.0-')
    if role == 'wan' and action == 'hits':
        return {name: service.hits for name, service in outside.items()}
    if role == 'wan' and action == 'dns' and dns is not None:
        return dns.snapshot()
    if role == 'wan' and action == 'wire' and wire is not None:
        return wire.snapshot()
    if role == 'wan' and action == 'dns_plain_questions' and dns is not None:
        return dns.plain_questions()
    if role == 'wan' and action == 'ntp' and dns is not None:
        return dns.ntp_snapshot()
    if role == 'lan' and action in LAN_DNS:
        return _lan_dns(action)
    if role == 'lan' and action in ('route', 'route6', 'echo', 'echo6', 'udp', 'udp6',
                                    'direct', 'direct6', 'direct_udp', 'direct_udp6'):
        return client(action)
    raise ValueError('unsupported lab operation')


def _luci_socket(role):
    _require_private_namespace()
    if role != "lan" or {name for _, name in socket.if_nameindex()} != {"lo", "tap0"}:
        raise ValueError("isolated LAN required")
    route, = json.loads(ip("-j", "route", "get", "192.168.1.1"))
    if (route.get("dev"), route.get("gateway"), route.get("prefsrc")) != ("tap0", None, "192.168.1.2"):
        raise ValueError("unexpected LuCI route")
    return socket.create_connection(("192.168.1.1", 443), timeout=5, source_address=("192.168.1.2", 0))


def worker(role, directory, control):
    if (role not in ('lan', 'wan') or socket.if_nameindex() != [(1, 'lo')]
            or Path('/proc/self/uid_map').read_text().split()[2:] != ['1']
            or os.getuid() != 0):
        raise RuntimeError('requires a new loopback-only unprivileged user namespace')
    _require_private_namespace()
    with ExitStack() as stack:
        tap = stack.enter_context(open('/dev/net/tun', 'r+b', buffering=0))
        # TUNSETIFF, IFF_TAP | IFF_NO_PI. No persistent device.
        fcntl.ioctl(tap, 0x400454ca, struct.pack('16sH22x', b'tap0', 0x1002))
        # These private endpoints have fixed IPv6 addresses and gateways.
        # Do not let guest advertisements replace the source or next hop.
        Path('/proc/sys/net/ipv6/conf/tap0/accept_ra').write_text('0\n')
        ip('link', 'set', 'lo', 'up')
        ip('link', 'set', 'tap0', 'up')
        lan = role == 'lan'
        outside = None
        dns = None
        wire = None
        ip('addr', 'add', '192.168.1.2/24' if lan else '198.51.100.2/24', 'dev', 'tap0')
        ip('-6', 'addr', 'add', '2001:db8:1::2/64' if lan else '2001:db8:4::2/64',
           'dev', 'tap0', 'nodad')
        if lan:
            ip('route', 'add', 'default', 'via', '192.168.1.1')
            ip('-6', 'route', 'add', 'default', 'via', '2001:db8:1::1')
        else:
            from arm_peer import server
            from arm_wire import Wire
            wire = stack.enter_context(Wire())
            dns = Counters()
            stack.enter_context(server(directory, dns=dns))
            # IPv6 is routed. The guest does not masquerade its LAN prefix.
            ip('-6', 'route', 'add', '2001:db8:1::/64', 'via', '2001:db8:4::1')
            outside = controls(stack)
        socket.send_fds(control, [b'ready'], [tap.fileno()])
        while msg := control.recv(128):
            try:
                if msg == b"luci":
                    with _luci_socket(role) as conn:
                        socket.send_fds(control, [b"luci"], [conn.fileno()])
                    continue
                reply = dict(value=inspect(role, msg.decode('ascii'), outside, dns, wire))
            except ValueError:
                reply = dict(error=True)
            except OSError as exc:
                reply = dict(connection_error=f'{msg!r}: {type(exc).__name__} errno={exc.errno}')
            control.sendall(json.dumps(reply).encode())


class Segment:
    def __init__(self, role, directory):
        self.role = role
        self.directory = directory
        self.lock = Lock()

    def __enter__(self):
        if os.getuid() == 0:
            raise RuntimeError('start as an unprivileged user')
        self.fd = None
        self.control, child = socket.socketpair(type=socket.SOCK_SEQPACKET)
        self.control.settimeout(30)
        try:
            with child:
                self.proc = sp.Popen(['unshare', '-Urn', sys.executable, '-B', __file__,
                                      self.role, self.directory, str(child.fileno())],
                                     pass_fds=(child.fileno(),), stdin=sp.DEVNULL,
                                     start_new_session=True)
            data, fds, flags, _ = socket.recv_fds(self.control, 128, 1)
            if data != b'ready' or len(fds) != 1 or flags & socket.MSG_CTRUNC:
                for fd in fds:
                    os.close(fd)
                raise RuntimeError('isolated interface failed to start')
            self.fd, = fds
            os.set_inheritable(self.fd, False)
            return self
        except BaseException:
            self.__exit__(*sys.exc_info())
            raise

    def request(self, action):
        if action == "luci" and self.role != "lan":
            raise ValueError("isolated LAN required")
        with self.lock:
            self.control.sendall(action.encode('ascii'))
            data, fds, flags, _ = socket.recv_fds(self.control, 4096, 1, socket.MSG_CMSG_CLOEXEC)
        try:
            if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                raise ConnectionError("truncated isolated response")
            if action == "luci" and data == b"luci" and len(fds) == 1:
                conn = socket.socket(fileno=fds[0])
                fds.clear()
                try:
                    if conn.getpeername() != ("192.168.1.1", 443) or conn.getsockname()[0] != "192.168.1.2":
                        raise ConnectionError("unexpected LuCI socket")
                    return conn
                except BaseException:
                    conn.close()
                    raise
            if fds:
                raise ConnectionError("unexpected isolated descriptor")
        finally:
            for fd in fds:
                os.close(fd)
        result = json.loads(data)
        if 'error' in result:
            raise ValueError('unsupported lab operation')
        if 'connection_error' in result:
            raise ConnectionError(result['connection_error'])
        if action == "luci":
            raise ConnectionError("missing LuCI socket")
        return result['value']

    def __exit__(self, kind, value, trace):
        self.control.close()
        if self.fd is not None:
            os.close(self.fd)
        if hasattr(self, 'proc'):
            try:
                status = self.proc.wait(timeout=10)
            except sp.TimeoutExpired:
                with suppress(ProcessLookupError):
                    os.killpg(self.proc.pid, signal.SIGKILL)
                self.proc.wait()
                raise
            if status:
                with suppress(ProcessLookupError):
                    os.killpg(self.proc.pid, signal.SIGKILL)
                if kind is None:
                    raise RuntimeError('isolated interface failed')


@contextmanager
def ports(lan, wan):
    if (lan.role, wan.role) != ('lan', 'wan') or lan.fd == wan.fd:
        raise ValueError('two independent ordered interfaces required')
    args = []
    for i, segment in enumerate((lan, wan)):
        if segment.proc.poll() is not None:
            raise RuntimeError('missing isolated interface')
        args.extend(['-netdev', f'tap,id=dev{i},fd={segment.fd},vhost=off',
                     '-device', f'virtio-net-pci,netdev=dev{i},romfile='])
    yield args, [lan.fd, wan.fd]


if __name__ == '__main__':
    with socket.socket(fileno=int(sys.argv[3])) as channel:
        worker(sys.argv[1], Path(sys.argv[2]), channel)
