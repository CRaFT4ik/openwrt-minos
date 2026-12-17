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
from threading import Thread

from arm_peer import _require_private_namespace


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


def negative_answer(packet):
    """Answer one ordinary uncompressed question, dropping EDNS options."""
    if len(packet) < 17 or packet[2] & 0xf8 or packet[4:6] != b'\0\1':
        return None
    end = 12
    while end < len(packet) and packet[end]:
        if packet[end] > 63:
            return None
        end += 1 + packet[end]
    if end - 12 >= 255 or end + 5 > len(packet):
        return None
    flags = bytes([0x80 | (packet[2] & 1), 0x83])
    return packet[:2] + flags + b'\0\1' + bytes(6) + packet[12:end + 5]


class OfflineDNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, transport = self.request
        answer = negative_answer(data)
        if answer:
            transport.sendto(answer, self.client_address)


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
    # Match the guest's advertised WAN resolver. No recursion or host DNS.
    resolver = stack.enter_context(socketserver.UDPServer(('198.51.100.2', 53), OfflineDNS))
    worker = Thread(target=resolver.serve_forever, args=(.1,))
    worker.start()
    stack.callback(worker.join)
    stack.callback(resolver.shutdown)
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


def inspect(role, action, outside=None):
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
    if role == 'lan' and action in ('route', 'route6', 'echo', 'echo6', 'udp', 'udp6',
                                    'direct', 'direct6', 'direct_udp', 'direct_udp6'):
        return client(action)
    raise ValueError('unsupported lab operation')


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
        ip('addr', 'add', '192.168.1.2/24' if lan else '198.51.100.2/24', 'dev', 'tap0')
        ip('-6', 'addr', 'add', '2001:db8:1::2/64' if lan else '2001:db8:4::2/64',
           'dev', 'tap0', 'nodad')
        if lan:
            ip('route', 'add', 'default', 'via', '192.168.1.1')
            ip('-6', 'route', 'add', 'default', 'via', '2001:db8:1::1')
        else:
            from arm_peer import server
            stack.enter_context(server(directory))
            # IPv6 is routed. The guest does not masquerade its LAN prefix.
            ip('-6', 'route', 'add', '2001:db8:1::/64', 'via', '2001:db8:4::1')
            outside = controls(stack)
        socket.send_fds(control, [b'ready'], [tap.fileno()])
        while msg := control.recv(128):
            try:
                reply = dict(value=inspect(role, msg.decode('ascii'), outside))
            except ValueError:
                reply = dict(error=True)
            except OSError as exc:
                reply = dict(connection_error=f'{msg!r}: {type(exc).__name__} errno={exc.errno}')
            control.sendall(json.dumps(reply).encode())


class Segment:
    def __init__(self, role, directory):
        self.role = role
        self.directory = directory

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
        self.control.sendall(action.encode('ascii'))
        result = json.loads(self.control.recv(4096))
        if 'error' in result:
            raise ValueError('unsupported lab operation')
        if 'connection_error' in result:
            raise ConnectionError(result['connection_error'])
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
