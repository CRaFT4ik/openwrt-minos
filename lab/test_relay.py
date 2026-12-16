"""Run with the absolute path to the minos_core unit test executable inside unshare -n."""
import contextlib
import os
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from test_xray_policy import assets, check, dns, LOCAL, ORIGIN, udp_proxy


def udp(mode, reverse):
    with contextlib.ExitStack() as stack:
        def bind(ip, port):
            s = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            s.bind((ip, port))
            s.settimeout(3)
            return s
        allowed = bind('127.0.0.5', ORIGIN)
        denied = bind('127.0.0.5', 22000) if mode == 'ports' else bind(LOCAL, ORIGIN)
        c = stack.enter_context(socket.create_connection((LOCAL, 10800), 3))
        sender = bind(LOCAL, 0)
        source = socket.inet_aton(LOCAL) + sender.getsockname()[1].to_bytes(2, 'big')
        c.sendall(bytes.fromhex('05010005030001') + (source if reverse else bytes(6)))
        assert c.recv(2, socket.MSG_WAITALL) == bytes([5, 0])
        assert c.recv(10, socket.MSG_WAITALL) == bytes.fromhex('050000017f0000012a30')
        sender.connect((LOCAL, 10800))
        for ok in [not reverse, reverse] * 2:
            dest = bytes([1, 127, 0, 0, 5])
            if not ok and mode != 'ports':
                dest = b'\x03\x08ad0.test'
            packet = bytes(3) + dest + (allowed if ok else denied).getsockname()[1].to_bytes(2, 'big') + os.urandom(24)
            sender.send(packet)
            ready = select.select([allowed, denied, sender], [], [], 3 if ok else .5)[0]
            assert ready == ([allowed] if ok else []), (mode, ok, ready)
            if ok:
                data, peer = allowed.recvfrom(1024)
                assert data == packet[-24:] and peer[0] == LOCAL
                allowed.sendto(data, peer)
                assert sender.recv(1024) == packet
        c.close()
        time.sleep(.1)
        sender.send(bytes(3) + bytes([1, 127, 0, 0, 5]) + ORIGIN.to_bytes(2, 'big') + os.urandom(24))
        assert not select.select([allowed, denied], [], [], .25)[0]


def ipv6():
    with socket.create_connection(('::1', 10801), 3) as c, \
         socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client, \
         socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as origin:
        origin.bind((LOCAL, ORIGIN))
        origin.settimeout(3)
        client.settimeout(3)
        c.sendall(bytes.fromhex('05010005030004') + bytes(18))
        assert c.recv(2, socket.MSG_WAITALL) == bytes([5, 0])
        assert c.recv(22, socket.MSG_WAITALL) == bytes([5, 0, 0, 4]) + bytes(15) + bytes.fromhex('012a31')
        data = os.urandom(24)
        packet = bytes([0, 0, 0, 1]) + socket.inet_aton(LOCAL) + ORIGIN.to_bytes(2, 'big') + data
        client.connect(('::1', 10801))
        client.send(packet)
        payload, peer = origin.recvfrom(1024)
        assert payload == data and peer[0] == LOCAL
        origin.sendto(payload, peer)
        assert client.recv(1024) == packet


def exercise(mode):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind((LOCAL, 21553))
        threading.Thread(target=dns, args=(server,), daemon=True).start()
        with socket.create_server(('0.0.0.0', ORIGIN)) as origin:
            for port in (10800, 10801, 10802):
                check(origin, port, 'private0.test', 1, http=True)
                if port != 10802:
                    check(origin, port, 'private0.test', 1)
        udp_proxy()
        ipv6()
        for reverse in [False, True]:
            udp(mode, reverse)


if __name__ == '__main__':
    assert socket.if_nameindex() == [(1, 'lo')]
    arg = sys.argv[1]
    if arg in ('ports', 'import', 'restart'):
        exercise(arg)
    else:
        with tempfile.TemporaryDirectory() as d:
            assets(d)
            subprocess.run([arg, '--ignored', 'relay_engine', '--nocapture'],
                           env=dict(os.environ, RELAY_ASSETS=d), check=True, timeout=60, cwd='minos-core')
            for table in ('tcp', 'tcp6', 'udp', 'udp6'):
                assert not any(row.split()[3] in ('07', '0A') for row in
                               Path('/proc/net', table).read_text().splitlines()[1:])
