"""Point MINOS_DNS_OBSERVE_LAB at cargo test --test dns_observe --no-run's executable."""
import os
import subprocess
import unittest


class SocketEvidence(unittest.TestCase):
    @unittest.skipUnless(os.getenv("MINOS_DNS_OBSERVE_LAB"), "requires dns_observe test executable")
    def test_kernel_sockets(self):
        # Changing lo and binding port 53 only takes place in a fresh netns.
        result = subprocess.run(
            ["unshare", "-n", "sh", "-ec", 'ip link set lo up && exec "$1" --ignored --exact kernel_sockets',
             "lab", os.environ["MINOS_DNS_OBSERVE_LAB"]],
            check=True, stdout=subprocess.PIPE, text=True, timeout=15,
        )
        self.assertIn("1 passed", result.stdout)
