"""Rehearse a lost browser and cold recovery with the synthetic owner.

Run as an ordinary Linux user with the ARM kernel, raw guest image and
minos-core --lib test binary. Both boots use one disposable disk copy.
"""
import sys
from test_adoption import SETUP, guest

COMMON = r"""
set -e
chmod 700 /tmp/check-arm
export MINOS_TRIAL_LAB=guest
mkdir -m 700 /tmp/minos-trial
mount -o bind /root/trial-fixture /tmp/minos-trial
run_case() {
 /tmp/check-arm "service::trial::guest::$1" --exact --ignored >/tmp/result 2>&1 || {
   cat /tmp/result /tmp/server.log
   exit 1
 }
 grep '1 passed' /tmp/result
}
server() {
 /tmp/check-arm service::trial::guest::controller --exact --ignored --nocapture >/tmp/server.log 2>&1 &
 daemon=$!
 for i in $(seq 1 50); do
   kill -0 "$daemon" || { cat /tmp/server.log; exit 1; }
   if test -S /tmp/minos-trial/control/control && test "$(cat /tmp/minos-trial/owner)" = "$1"; then return; fi
   sleep 1
 done
 cat /tmp/server.log
 exit 1
}
"""

FIRST = SETUP + "mkdir -m 700 /root/trial-fixture\n" + COMMON + r"""
server original
run_case lose_browser
echo 'SAMPLE confirmed recovery after missed heartbeat'
run_case leave_pending
test "$(cat /tmp/minos-trial/owner)" = testing
kill -0 "$daemon"
echo 'TEST=> trial power cut'
"""

SECOND = COMMON + r"""
test "$(cat /tmp/minos-trial/owner)" = testing
server restored
run_case after_reboot
echo 'SAMPLE previous owner recovered before accepting work'
kill -9 "$daemon"
wait "$daemon" || :
echo 'TEST=> trial recovered'
"""

if __name__ == "__main__":
    kernel, image, test = sys.argv[1:]
    guest(kernel, image, FIRST, b"TEST=> trial power cut", [(test, "check-arm")],
          recovery=(SECOND, b"TEST=> trial recovered"))
    print("ARM trial controller recovered the synthetic owner")
