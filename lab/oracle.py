"""Independent observation of packets arriving at the upstream end of the veth."""
from concurrent.futures import ThreadPoolExecutor
import os
import secrets
import socket
import subprocess
import struct
import time

SOL_PACKET = 263
PACKET_STATISTICS = 6

_SEND = """
import socket, sys
host, proto, marker = sys.argv[1:]
family = socket.AF_INET6 if ':' in host else socket.AF_INET
kind = socket.SOCK_STREAM if proto == 'tcp' else socket.SOCK_DGRAM
with socket.socket(family, kind) as client:
    client.settimeout(1)
    client.connect((host, 10801))
    client.sendall(marker.encode())
"""


def _join(name):
    with open("/run/netns/" + name, "rb") as namespace:
        os.setns(namespace.fileno(), os.CLONE_NEWNET)


def _open_capture():
    receiver = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    try:
        receiver.bind(("eth0", 3))  # ETH_P_ALL, only after binding
        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 262144)
        receiver.setblocking(False)
        return receiver
    except BaseException:
        receiver.close()
        raise


def _ipv6_tcp(frame, end):
    pos, header = 54, frame[20]
    while header != 6:
        if pos + 8 > end:
            return None
        if header == 44:  # Fragment offset occupies the high 13 bits.
            if struct.unpack_from("!H", frame, pos + 2)[0] & 0xfff8:
                return None
            size = 8
        elif header in (0, 43, 60, 135, 139, 140):
            size = (frame[pos + 1] + 1) * 8
        elif header == 51:  # Authentication header lengths use 32-bit words.
            size = (frame[pos + 1] + 2) * 4
        else:
            return None
        header, pos = frame[pos], pos + size
    return pos


def _syn(frame):
    if len(frame) >= 34 and frame[12:14] == b"\x08\x00" and frame[23] == 6:
        pos = 14 + (frame[14] & 15) * 4
        end = 14 + struct.unpack_from("!H", frame, 16)[0]
        if pos < 34 or struct.unpack_from("!H", frame, 20)[0] & 0x1fff:
            return None
        src, dst = socket.inet_ntoa(frame[26:30]), socket.inet_ntoa(frame[30:34])
    elif len(frame) >= 54 and frame[12:14] == b"\x86\xdd":
        end = 54 + struct.unpack_from("!H", frame, 18)[0]
        pos = _ipv6_tcp(frame, min(end, len(frame)))
        src = socket.inet_ntop(socket.AF_INET6, frame[22:38])
        dst = socket.inet_ntop(socket.AF_INET6, frame[38:54])
    else:
        return None
    if pos is not None and pos + 20 <= end <= len(frame) and frame[pos + 13] & 0x12 == 2:
        sport, dport = struct.unpack_from("!HH", frame, pos)
        return src, sport, dst, dport


class Capture:
    """Kernel-queued capture. Drain at checkpoints, rejecting overflow permanently."""

    def __init__(self, topology):
        self.net = topology
        self.frames = []
        self._syns = []
        self.ready = False

    def __enter__(self):
        self.invalid = False
        self.link = self._link_state()
        self.frames.clear()
        self._syns.clear()
        # Only the temporary worker changes network namespace. The socket
        # stays attached to WAN when returned to the calling thread.
        with ThreadPoolExecutor(1, initializer=_join,
                                initargs=(self.net.names["wan"],)) as worker:
            self.receiver = worker.submit(_open_capture).result(timeout=5)
        return self

    def __exit__(self, *exc):
        try:
            if not self.invalid:
                self._drain()
        finally:
            self.ready = False
            self.receiver.close()

    def _link_state(self):
        # ip netns exec mounts sysfs for WAN. The kernel counter also covers
        # outages that begin and end between consecutive packet reads.
        paths = ["/sys/class/net/eth0/" + name
                 for name in ("ifindex", "carrier", "carrier_changes")]
        try:
            index, carrier, changes = map(int, self.net.run("wan", ["cat", *paths]).stdout.split())
        except subprocess.SubprocessError as error:
            raise RuntimeError("WAN link unavailable") from error
        if not carrier:
            raise RuntimeError("WAN link lost carrier")
        return index, changes

    def _drain(self):
        deadline = time.monotonic() + 2
        try:
            while time.monotonic() < deadline:
                try:
                    frame, addr = self.receiver.recvfrom(131072)
                except BlockingIOError:
                    break
                if addr[2] != socket.PACKET_OUTGOING:
                    self.frames.append(frame)
                    if syn := _syn(frame):
                        self._syns.append(syn)
            else:
                raise TimeoutError("WAN capture did not drain")
            stats = self.receiver.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
            _, drops = struct.unpack("II", stats)
            if drops:
                raise RuntimeError(f"WAN capture dropped {drops} packets")
            if self._link_state() != self.link:
                raise RuntimeError("WAN interface or carrier changed")
        except BaseException:
            self.invalid = True
            self.ready = False
            raise

    def verify_controls(self, role="lan"):
        self.ready = False
        if self.invalid:
            raise RuntimeError("invalid WAN capture requires a fresh context")
        controls = {}
        with ThreadPoolExecutor(1, initializer=_join,
                                initargs=(self.net.names["wan"],)) as worker:
            for version, family, host in [(4, socket.AF_INET, "198.51.100.2"),
                                          (6, socket.AF_INET6, "2001:db8:4::2")]:
                with worker.submit(socket.socket, family).result(timeout=5) as listener:
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    listener.bind((host, 10801))
                    listener.listen()
                    for proto in ("tcp", "udp"):
                        self._drain()
                        start = len(self._syns)
                        marker = secrets.token_hex(16)
                        self.net.run(role, ["python3", "-c", _SEND, host, proto, marker])
                        token = marker.encode()
                        self._drain()
                        if not any(token in frame for frame in self.frames):
                            raise RuntimeError(f"missing IPv{version} {proto} control")
                        if proto == "tcp":
                            listener.settimeout(1)
                            connection, peer = listener.accept()
                            with connection:
                                expected = (peer[0], peer[1], host, 10801)
                                if expected not in self._syns[start:]:
                                    raise RuntimeError(f"missing IPv{version} control SYN")
                        controls[version, proto] = token
        self.ready = True
        return controls

    def _checkpoint(self):
        if not self.ready:
            raise RuntimeError("WAN capture requires successful direct controls")
        self._drain()

    def count(self, token: bytes) -> int:
        self._checkpoint()
        return sum(token in frame for frame in self.frames)

    @property
    def syns(self):
        self._checkpoint()
        return tuple(self._syns)
