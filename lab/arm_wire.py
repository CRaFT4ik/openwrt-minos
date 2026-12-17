"""Passive port-53 evidence on the disposable WAN TAP, independent of servers."""
import select
import socket
import struct
from threading import Event, Lock, Thread

from arm_peer import _require_private_namespace


def classify(frame):
    """Return counters, including fragments that cannot prove DNS absence."""
    if len(frame) < 14:
        return "malformed"
    kind, offset = int.from_bytes(frame[12:14], "big"), 14
    while kind in (0x8100, 0x88a8) and offset < 22:
        if len(frame) < offset + 4:
            return "malformed"
        kind, offset = int.from_bytes(frame[offset+2:offset+4], "big"), offset + 4
    packet = frame[offset:]
    if kind in (0x8100, 0x88a8):
        return "malformed"
    if kind == 0x0800:
        if (len(packet) < 20 or packet[0] >> 4 != 4 or packet[0] & 15 < 5
                or not (20 <= int.from_bytes(packet[2:4], "big") <= len(packet))):
            return "malformed"
        if int.from_bytes(packet[6:8], "big") & 0x3fff:
            return "fragment"
        proto, offset, family = packet[9], (packet[0] & 15) * 4, "4"
        packet = packet[:int.from_bytes(packet[2:4], "big")]
        if offset > len(packet):
            return "malformed"
    elif kind == 0x86dd:
        if (len(packet) < 40 or packet[0] >> 4 != 6
                or 40 + int.from_bytes(packet[4:6], "big") > len(packet)):
            return "malformed"
        packet = packet[:40 + int.from_bytes(packet[4:6], "big")]
        proto, offset, family = packet[6], 40, "6"
        for _ in range(16):
            if proto == 44:
                return "fragment"
            if proto not in (0, 43, 60, 51):
                break
            if len(packet) < offset + 2:
                return "malformed"
            length = (packet[offset+1] + (2 if proto == 51 else 1)) * (4 if proto == 51 else 8)
            proto, offset = packet[offset], offset + length
            if offset > len(packet):
                return "malformed"
        else:
            return "malformed"
    elif kind == 0x0806:
        return None if len(packet) >= 28 else "malformed"
    else:
        return "malformed"
    if proto == (1 if family == "4" else 58):
        return None if len(packet) >= offset + 4 else "malformed"
    if proto not in (6, 17):
        return "malformed"
    if len(packet) < offset + (20 if proto == 6 else 8):
        return "malformed"
    if proto == 6:
        size = (packet[offset+12] >> 4) * 4
        if not (20 <= size <= len(packet)-offset):
            return "malformed"
    elif int.from_bytes(packet[offset+4:offset+6], "big") != len(packet)-offset:
        return "malformed"
    if packet[offset+2:offset+4] == b"\0\x35":
        return ("tcp" if proto == 6 else "udp") + family
    return None


class Wire:
    def __enter__(self):
        _require_private_namespace()
        if {name for _, name in socket.if_nameindex()} != {"lo", "tap0"}:
            raise RuntimeError("isolated TAP required")
        self.lock, self.stop = Lock(), Event()
        self.counts = dict(frames=0, udp4=0, tcp4=0, udp6=0, tcp6=0, fragment=0, malformed=0, dropped=0)
        self.failure = None
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        try:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
            self.sock.bind(("tap0", 0))
            self.sock.setblocking(False)
            self.thread = Thread(target=self._run)
            self.thread.start()
            return self
        except BaseException:
            self.sock.close()
            raise

    def _drain(self):
        while True:
            try:
                frame, _, flags, _ = self.sock.recvmsg(65568)
            except BlockingIOError:
                return
            self.counts["frames"] += 1
            key = "malformed" if flags & socket.MSG_TRUNC else classify(frame)
            if key:
                self.counts[key] += 1

    def _run(self):
        try:
            while not self.stop.is_set():
                if select.select([self.sock], [], [], .1)[0]:
                    with self.lock:
                        self._drain()
        except BaseException as error:
            self.failure = error

    def snapshot(self):
        with self.lock:
            if self.failure is not None or not self.thread.is_alive():
                raise RuntimeError("passive WAN observer failed")
            self._drain()
            # PACKET_STATISTICS resets these kernel counters on read.
            _, dropped = struct.unpack("II", self.sock.getsockopt(263, 6, 8))
            self.counts["dropped"] += dropped
            return self.counts.copy()

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(2)
        self.sock.close()
        if self.thread.is_alive():
            raise RuntimeError("passive WAN observer did not stop")
