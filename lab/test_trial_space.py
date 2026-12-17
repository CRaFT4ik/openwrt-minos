"""Verify first adoption under ENOSPC in a separate guest tmpfs."""
import sys
from test_adoption import guest

SCRIPT = """set -e
chmod 700 /tmp/check-arm
mkdir /tmp/minos-space
mount -t tmpfs -o size=256k,mode=0700 tmpfs /tmp/minos-space
/tmp/check-arm store::trial::space::full_trial_selector --exact --ignored >/tmp/result 2>&1 || {
 cat /tmp/result
 exit 1
}
grep '1 passed' /tmp/result
umount /tmp/minos-space
echo 'TEST=> trial space OK'
"""

if __name__ == "__main__":
    kernel, image, test = sys.argv[1:]
    guest(kernel, image, SCRIPT, b"TEST=> trial space OK", [(test, "check-arm")])
    print("ARM selector recovery after ENOSPC passed")
