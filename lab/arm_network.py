"""One disposable user and network namespace per QEMU interface, no host uplink."""
from contextlib import ExitStack, contextmanager, suppress
import fcntl
import json
import os
from pathlib import Path
import socket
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


def inspect(role, action, outside=None):
    _require_private_namespace()
    if {name for _, name in socket.if_nameindex()} != {'lo', 'tap0'}:
        raise RuntimeError('unexpected network in fixture')
    if action == 'links':
        return [name for _, name in socket.if_nameindex()]
    if role == 'wan' and action == 'ssh':
        with socket.create_connection(('198.51.100.1', 22), timeout=5) as conn:
            return conn.recv(128).startswith(b'SSH-2.0-')
    if role == 'wan' and action == 'hits':
        return outside.hits
    if action in ('route', 'echo', 'direct') and role == 'lan':
        destination = '198.51.100.2' if action == 'direct' else '209.0.0.5'
        route, = json.loads(ip('-j', 'route', 'get', destination))
        if (route.get('dev'), route.get('gateway'), route.get('prefsrc')) != (
                'tap0', '192.168.1.1', '192.168.1.2'):
            raise RuntimeError('unexpected route to isolated echo server')
        if action == 'route':
            return route['gateway']
    if role == 'lan' and action == 'direct':
        try:
            with socket.create_connection(('198.51.100.2', 18090), timeout=3) as conn:
                conn.sendall(b'GET / HTTP/1.0\r\n\r\n')
                with conn.makefile('rb') as reply:
                    return reply.readline(100) == b'HTTP/1.0 204 No Content\r\n'
        except (ConnectionRefusedError, ConnectionResetError, TimeoutError, BrokenPipeError):
            return False
    if action == 'echo' and role == 'lan':
        marker = secrets.token_bytes(6000)
        with socket.create_connection(('209.0.0.5', 18088), timeout=12) as stream:
            stream.sendall(marker)
            with stream.makefile('rb') as reader:
                reply = reader.read(len(marker))
            if reply != marker:
                raise ConnectionError('invalid tunnel echo')
            return len(reply)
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
            outside = stack.enter_context(Outside(('198.51.100.2', 18090), Direct))
            thread = Thread(target=outside.serve_forever, args=(.1,))
            thread.start()
            stack.callback(thread.join)
            stack.callback(outside.shutdown)
        socket.send_fds(control, [b'ready'], [tap.fileno()])
        while msg := control.recv(128):
            try:
                reply = dict(value=inspect(role, msg.decode('ascii'), outside))
            except ValueError:
                reply = dict(error=True)
            except OSError as exc:
                reply = dict(connection_error=type(exc).__name__)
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
