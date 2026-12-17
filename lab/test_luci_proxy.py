"""Loopback TLS relay and fixed private LAN admission, no VM or live service."""
import http.client
from http.server import BaseHTTPRequestHandler
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch

from arm_network import Segment, _luci_socket
from luci_proxy import luci_proxy


class Echo(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header('Set-Cookie', 'example=fixture; Secure; HttpOnly')
        self.end_headers()
        self.wfile.write(b'ready')

    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.headers['Cookie'].encode() + b':' + body)


class LocalTLS:
    role = 'lan'

    def __init__(self):
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with tempfile.TemporaryDirectory() as tmp:
            pem = Path(tmp) / 'fixture.pem'
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                            'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
                            '-subj', '/CN=localhost', '-keyout', pem, '-out', pem],
                           stderr=subprocess.DEVNULL, check=True, timeout=5)
            self.tls.load_cert_chain(pem)

    def request(self, action):
        if action != 'luci':
            raise ValueError(action)
        client, peer = socket.socketpair()

        def serve():
            peer.settimeout(4)
            with self.tls.wrap_socket(peer, server_side=True) as conn:
                Echo(conn, ('127.0.0.1', 0), None)

        Thread(target=serve).start()
        return client


class Proxy(unittest.TestCase):
    def test_isolation_and_route_precede_connect(self):
        with patch('socket.create_connection') as connect:
            with self.assertRaises(RuntimeError):
                _luci_socket('lan')
            with patch('arm_network._require_private_namespace'), \
                    patch('socket.if_nameindex', return_value=[(1, 'lo'), (2, 'tap0')]), \
                    patch('arm_network.ip', return_value='[{"dev":"other"}]') as route:
                for role in ('wan', 'lan'):
                    with self.assertRaises(ValueError):
                        _luci_socket(role)
                connect.assert_not_called()
                route.return_value = '[{"dev":"tap0","prefsrc":"192.168.1.2"}]'
                _luci_socket('lan')
                connect.assert_called_once_with(('192.168.1.1', 443), timeout=5, source_address=('192.168.1.2', 0))

    def test_foreign_socket_is_rejected(self):
        lan = Segment('lan', '.')
        control, peer = socket.socketpair(type=socket.SOCK_SEQPACKET)
        left, right = socket.socketpair()
        with control, peer, left, right:
            lan.control = control
            socket.send_fds(peer, [b'luci'], [left.fileno()])
            with self.assertRaises(ConnectionError):
                lan.request('luci')

    def test_https_cookie_and_body(self):
        with luci_proxy(LocalTLS()) as origin:
            self.assertTrue(origin.startswith("https://127.0.0.1:"))
            host = origin.removeprefix('https://')
            conn = http.client.HTTPSConnection(host, context=ssl._create_unverified_context(), timeout=4)
            self.addCleanup(conn.close)
            conn.request('GET', '/')
            response = conn.getresponse()
            cookie = response.getheader('Set-Cookie')
            self.assertEqual(cookie, 'example=fixture; Secure; HttpOnly')
            self.assertEqual(response.read(), b'ready')
            data = os.urandom(131072)
            conn.request('POST', '/sample', data, {'Cookie': cookie.split(';')[0]})
            self.assertEqual(conn.getresponse().read(), b'example=fixture:' + data)


if __name__ == '__main__':
    unittest.main()
