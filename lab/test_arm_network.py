"""Exercise Minos' disconnected QEMU network without an OpenWrt image."""
from pathlib import Path
import os
import socket
import signal
import subprocess
import tempfile
import unittest

from arm_network import Segment, inspect, ports
from unittest.mock import Mock, patch


class Network(unittest.TestCase):
    def test_worker_timeout_terminates_private_service_group(self):
        segment = Segment("wan", ".")
        segment.control = Mock()
        segment.fd = None
        segment.proc = Mock(pid=34567)
        segment.proc.wait.side_effect = [subprocess.TimeoutExpired("worker", 10), -9]
        with patch("os.killpg") as terminate:
            with self.assertRaises(subprocess.TimeoutExpired):
                segment.__exit__(None, None, None)
            terminate.assert_called_once_with(34567, signal.SIGKILL)
        self.assertEqual(segment.proc.wait.call_count, 2)

    def test_echo_requires_isolation(self):
        with patch("socket.create_connection") as connect:
            with self.assertRaises(RuntimeError):
                inspect("lan", "echo")
            connect.assert_not_called()

    def test_isolated_lifetime(self):
        before = socket.if_nameindex()
        with tempfile.TemporaryDirectory() as tmp:
            with Segment("lan", Path(tmp)) as lan:
                fd = lan.fd
                self.assertNotEqual(os.stat('/proc/self/ns/net').st_ino,
                                    os.stat(f'/proc/{lan.proc.pid}/ns/net').st_ino)
                self.assertEqual(socket.if_nameindex(), before)
                self.assertEqual(lan.request('links'), ['lo', 'tap0'])
                self.assertEqual(lan.request('route'), '192.168.1.1')
                with self.assertRaises(ValueError), ports(lan, lan):
                    self.fail("duplicate port accepted")
                with self.assertRaises(ValueError):
                    lan.request('unexpected')
            with self.assertRaises(OSError):
                os.fstat(fd)
            self.assertEqual(lan.proc.returncode, 0)
        self.assertEqual(socket.if_nameindex(), before)


if __name__ == '__main__':
    unittest.main()
