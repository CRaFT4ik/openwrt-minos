"""Independent WAN capture controls, including unroutable DNS destinations."""
import os
import struct
import tempfile
import time
import unittest

from arm_network import Segment
from arm_wire import classify


def frame(family, tcp=False, port=53):
    transport = struct.pack("!HH", 40001, port) + (bytes(8) + b"\x50\x02" + bytes(6) if tcp else b"\0\x08\0\0")
    protocol = 6 if tcp else 17
    if family == 4:
        ip = bytes([0x45, 0]) + (20+len(transport)).to_bytes(2, "big") + bytes(4)
        ip += bytes([64, protocol]) + bytes(2) + bytes([198, 51, 100, 1, 203, 0, 113, 99])
        kind = b"\x08\0"
    else:
        ip = b"\x60" + bytes(3) + len(transport).to_bytes(2, "big") + bytes([protocol, 64])
        ip += bytes.fromhex("20010db8000400000000000000000001")
        ip += bytes.fromhex("20010db8053000000000000000000099")
        kind = b"\x86\xdd"
    return bytes.fromhex("020000000002020000000001") + kind + ip + transport


class Capture(unittest.TestCase):
    def test_transport_to_any_destination_and_vlan(self):
        for family in (4, 6):
            for tcp in (False, True):
                packet = frame(family, tcp)
                expected = ("tcp" if tcp else "udp") + str(family)
                self.assertEqual(classify(packet), expected)
                self.assertEqual(classify(packet[:12] + b"\x81\0\0\1" + packet[12:]), expected)
                self.assertIsNone(classify(frame(family, tcp, 443)))
                self.assertEqual(classify(packet[:-2]), "malformed")

    def test_extensions_fragments_and_incomplete_headers_do_not_hide_dns(self):
        packet = frame(6)
        # A destination-options header before UDP.
        extended = bytearray(packet[:54] + bytes([17, 0]) + bytes(6) + packet[54:])
        extended[20] = 60
        extended[18:20] = (16).to_bytes(2, "big")
        self.assertEqual(classify(extended), "udp6")
        extended[20] = 44
        self.assertEqual(classify(extended), "fragment")
        packet = bytearray(frame(4))
        packet[20:22] = b"\x20\0"
        self.assertEqual(classify(packet), "fragment")
        for length in (0, 13, 14, 33):
            self.assertEqual(classify(frame(4)[:length]), "malformed")
        self.assertIsNone(classify(bytes(14)))

    @unittest.skipUnless(os.environ.get("MINOS_TOOLS"), "requires isolated WAN namespace")
    def test_real_tap_sees_all_four_unserved_destinations(self):
        with tempfile.TemporaryDirectory() as directory, Segment("wan", directory) as wan:
            baseline = wan.request("wire")
            for family in (4, 6):
                for tcp in (False, True):
                    os.write(wan.fd, frame(family, tcp))
            deadline = time.monotonic() + 3
            while True:
                sample = wan.request("wire")
                if all(sample[key] - baseline[key] == 1 for key in ("udp4", "tcp4", "udp6", "tcp6")):
                    break
                if time.monotonic() > deadline:
                    self.fail(f"missing passive evidence: {sample}")
                time.sleep(.02)
            self.assertGreaterEqual(sample["frames"] - baseline["frames"], 4)
            self.assertEqual(sample["malformed"], 0)
            self.assertEqual(sample["fragment"], 0)
            self.assertEqual(sample["dropped"], 0)


if __name__ == "__main__":
    unittest.main()
