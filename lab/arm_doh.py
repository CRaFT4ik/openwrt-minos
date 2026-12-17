"""Non-recursive synthetic DNS witnesses inside arm_peer's private WAN only."""
from base64 import b64decode
from collections import deque
from http.server import BaseHTTPRequestHandler
import re
import socket
import socketserver
import ssl
from threading import Lock, Thread
from time import monotonic_ns, time_ns
from urllib.parse import quote_from_bytes

from arm_peer import ORIGIN, WAN, _ip, _wan

POOL = {(str(i).encode(), b"openwrt", b"pool", b"ntp", b"org") for i in range(4)}
CLOCK = "209.0.0.6"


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


class Counters:
    def __init__(self):
        self.lock = Lock()
        # Bound the independent trace to fit one 4096-byte control reply.
        self.plain = deque(maxlen=14)
        self.ntp = dict(requests=0, bad=0, replies=0, doh=[0]*3)
        self.counts = dict(direct=[0]*3, tunnel=[0]*3, wrong=0, udp53=0, tcp53=0, leaks=0, local=0)

    def snapshot(self):
        with self.lock:
            return {k: v.copy() if isinstance(v, list) else v for k, v in self.counts.items()}

    def wrong(self):
        with self.lock:
            self.counts["wrong"] += 1

    def ntp_snapshot(self):
        with self.lock:
            return dict(self.ntp, doh=self.ntp["doh"].copy())

    def plain_questions(self):
        with self.lock:
            return [row.copy() for row in self.plain]

    def answer(self, data, path, index=None, source=None):
        reply = negative_answer(data)
        with self.lock:
            if index is None:
                self.counts[path] += 1
                self.plain.append(dict(seq=self.counts["udp53"] + self.counts["tcp53"],
                                       monotonic_ms=monotonic_ns() // 1_000_000, path=path,
                                       source=source[0] if source else None, port=source[1] if source else None,
                                       name=None, qtype=None))
            if not reply:
                return None
            labels = []
            offset = 12
            while reply[offset]:
                end = offset + 1 + reply[offset]
                labels.append(reply[offset+1:end].lower())
                offset = end
            if index is None:
                name = ".".join(quote_from_bytes(label, safe="").replace(".", "%2E") for label in labels)
                self.plain[-1].update(name=(name[:93] + "..." if len(name) > 96 else name or "."),
                                      qtype=int.from_bytes(reply[-4:-2], "big"))
            pool = tuple(labels) in POOL
            if not pool and labels[-2:] not in ([b"minos", b"test"], [b"minos", b"example"]):
                return reply
            if labels == [b"private", b"minos", b"test"]:
                self.counts["local"] += 1
            if index is None:
                if not pool:
                    self.counts["leaks"] += 1
                return reply
            if reply[-4:] != b"\0\1\0\1":
                # The pool entries exist, but have no IPv6 records.
                return reply[:3] + b"\x80" + reply[4:] if pool else reply
            if pool:
                self.ntp["doh"][index] += 1
                address = socket.inet_aton(CLOCK)
            else:
                self.counts[path][index] += 1
                address = bytes([209, 0, 0, 11+index])
        # A IN, TTL zero. Preserve the request ID, RD bit and original question.
        return (reply[:3] + b"\x80\0\1\0\1" + reply[8:]
                + bytes.fromhex("c00c00010001000000000004") + address)


def _timestamp():
    seconds, fraction = divmod(time_ns(), 1_000_000_000)
    return (((seconds + 2208988800) & 0xffffffff).to_bytes(4, "big")
            + ((fraction << 32) // 1_000_000_000).to_bytes(4, "big"))


class _Clock(socketserver.BaseRequestHandler):
    """Local clock for sysntpd. Accept only guest NTPv3/v4 client datagrams."""
    def handle(self):
        received = _timestamp()
        data, transport = self.request
        dns = self.server.dns
        with dns.lock:
            dns.ntp["requests"] += 1
            if (self.client_address[0] != "198.51.100.1" or len(data) != 48
                    or (data[0] & 0x3f) not in (0x1b, 0x23)):
                dns.ntp["bad"] += 1
                return
            # Synchronized, server mode, stratum 1, poll 64s, precision 2^-20.
            header = bytes([(data[0] & 0x38) | 4, 1, 6, 236]) + bytes(8) + b"LOCL"
            reply = header + received + data[40:48] + received + _timestamp()
            try:
                transport.sendto(reply, self.client_address)
            except OSError:
                dns.ntp["bad"] += 1
            else:
                dns.ntp["replies"] += 1


class _Plain(socketserver.BaseRequestHandler):
    def handle(self):
        if isinstance(self.request, tuple):
            data, transport = self.request
            answer = self.server.dns.answer(data, "udp53", source=self.client_address)
            if answer:
                transport.sendto(answer, self.client_address)
            return
        self.request.settimeout(3)
        with self.request.makefile("rb") as reader:
            size = int.from_bytes(reader.read(2), "big")
            answer = self.server.dns.answer(reader.read(size), "tcp53", source=self.client_address)
            if answer:
                self.request.sendall(len(answer).to_bytes(2, "big") + answer)


class _HTTPS(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle(self):
        self.source = {"198.51.100.1": "direct", ORIGIN: "tunnel"}.get(self.client_address[0])
        if not self.source:
            self.server.dns.wrong()
            return
        super().handle()

    def setup(self):
        self.request.settimeout(4)
        self.request = self.server.tls.wrap_socket(self.request, server_side=True)
        super().setup()

    def finish(self):
        try:
            super().finish()
        finally:
            self.request.close()

    def log_message(self, *_):
        pass

    def do_GET(self):
        match = re.fullmatch(r"/dns-query\?dns=([a-zA-Z0-9_-]{1,8192})", self.path)
        if match:
            value = match[1]
            try:
                return self.answer(b64decode(value + "=" * (-len(value) % 4), b"-_", validate=True))
            except ValueError:
                pass
        self.answer(b"")

    def do_POST(self):
        size = self.headers.get("Content-Length", "")
        if (self.path == "/dns-query" and self.headers.get_content_type() == "application/dns-message"
                and re.fullmatch(r"[1-9][0-9]{0,4}", size) and int(size) <= 65535):
            return self.answer(self.rfile.read(int(size)))
        self.answer(b"")

    def answer(self, data):
        answer = self.server.dns.answer(data, self.source, self.server.index)
        self.close_connection = True
        if not answer:
            self.server.dns.wrong()
            return self.send_error(400)
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(answer)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(answer)


def listen(stack, dns, cert, key):
    _wan()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    tls.set_alpn_protocols(["http/1.1"])

    def start(kind, address, port, index=None):
        class Listener(kind):
            address_family = socket.AF_INET6 if ":" in address else socket.AF_INET

            def handle_error(self, request, client_address):
                dns.wrong()

        handler = _Clock if port == 123 else _Plain if index is None else _HTTPS
        service = stack.enter_context(Listener((address, port), handler))
        service.dns, service.index, service.tls = dns, index, tls
        thread = Thread(target=service.serve_forever, args=(.1,))
        thread.start()
        stack.callback(thread.join)
        stack.callback(service.shutdown)

    # Validate the untouched WAN first. The only NTP address is a local /32
    # in this namespace, just like the peer's synthetic health and echo hosts.
    _ip("addr", "add", CLOCK + "/32", "dev", "lo")
    stack.callback(_ip, "addr", "del", CLOCK + "/32", "dev", "lo")
    start(socketserver.UDPServer, CLOCK, 123)
    for host in (WAN, "2001:db8:4::2"):
        start(socketserver.UDPServer, host, 53)
        start(socketserver.ThreadingTCPServer, host, 53)
    for i in range(3):
        start(socketserver.ThreadingTCPServer, WAN, 18443+i, i)
