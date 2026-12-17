"""Verify automatic first activation after late DNS on a disposable ARM image.

Arguments and CURL_REPO are the same as for test_runtime_boot.py.
"""
import sys

from arm_guest import guest
from test_runtime_boot import PREPARE, VERIFY, inputs


# Suppress only the next boot's dnsmasq trigger. Leave netifd, the signed
# controller, and the normal protected boot sequence alone.
DELAY = PREPARE + r"""
/etc/init.d/dnsmasq disable
if /etc/init.d/dnsmasq enabled; then exit 1; fi
sync
echo 'TEST=> DNS deferred'
"""

RECOVER = r"""set -e
seconds() {
 awk '{print int($1)}' /proc/uptime
}
controller() {
 pid=$(pidof minosd) || return 1
 case "$pid" in ''|*[!0-9]*) return 1 ;; esac
 test "$(readlink /proc/$pid/exe)" = /usr/sbin/minosd || return 1
 awk -v pid="$pid" '$1 == pid && $4 == 1 && $22 > 0 {print $1, $22; ok=1} END {exit !ok}' "/proc/$pid/stat"
}
guarded() {
 test "$(controller)" = "$identity"
 if pidof dnsmasq >/dev/null; then exit 1; fi
 test -s /etc/minos/runtime-new
 test ! -e /etc/minos/group-high-v1
 test ! -e /tmp/run/minos/network-v1
 nft list chain inet minos_rescue forward >/tmp/guard
 grep -q 'hook forward' /tmp/guard
 grep -q 'policy drop' /tmp/guard
 for family in -4 -6; do
  ip "$family" rule show >/tmp/guard-rules
  awk '$1=="1:" {n++; if ($0 ~ /not .*iif lo .*prohibit proto 243/) ok++}
       END {exit (n!=1 || ok!=1)}' /tmp/guard-rules
 done
}
until_time=$(($(seconds) + 100))
while ! identity=$(controller); do
 test "$(seconds)" -lt "$until_time"
 sleep 1
done
test -n "$identity"
sha256sum /etc/config/network /etc/config/dhcp /etc/config/firewall /etc/config/minos_rescue /etc/minos/runtime.json >/tmp/original
while :; do
 guarded
 test "$(seconds)" -lt "$until_time"
 if ubus call minos status >/tmp/status 2>/dev/null; then
  reason=$(jsonfilter -i /tmp/status -e '@.result.blocker' 2>/dev/null || :)
  if test "$reason" = resolver; then
   test "$(jsonfilter -i /tmp/status -e '@.result.revision')" = 0
   test -z "$(jsonfilter -i /tmp/status -e '@.result.runtime.client_vpn' 2>/dev/null || :)"
   break
  fi
 fi
 sleep 2
done
denied=$(seconds)
echo "SAMPLE resolver refused at uptime $denied, minosd PID and start ticks $identity"
# Measure from the observed refusal, not from init or VM startup. Avoid
# generating controller requests while the automatic retries are due.
while test "$(seconds)" -lt "$((denied + 32))"; do
 guarded
 sleep 2
done
guarded
logread >/tmp/before-dns
grep -Eq 'minos: runtime admission deferred Resolver (15|30|60)s' /tmp/before-dns
if grep -q 'minos: runtime first activation' /tmp/before-dns; then exit 1; fi
echo "SAMPLE DNS absent with guard held for $(($(seconds) - denied)) seconds after refusal"
/etc/init.d/dnsmasq start

# Allow 15/30/60 second backoff and slow virtual CPU checks. Wait for
# the journal transition before asking the service for live status.
until_time=$(($(seconds) + 210))
while :; do
 test "$(controller)" = "$identity"
 logread >/tmp/after-dns
 if grep -q 'minos: runtime first activation' /tmp/after-dns; then break; fi
 test "$(seconds)" -lt "$until_time"
 sleep 3
done
""" + VERIFY + r"""
test "$(controller)" = "$identity"
pidof dnsmasq >/dev/null
sha256sum -c /tmp/original
logread >/tmp/after-dns
awk '
 /minos: runtime admission deferred Resolver / {deferred=1}
 /minos: retrying runtime admission/ && deferred {retried=1}
 /minos: runtime first activation/ {activated++; if (!retried) bad=1}
 /minos: runtime recovery/ {bad=1}
 END {exit (bad || activated!=1)}
' /tmp/after-dns
test "$(jsonfilter -i /tmp/status -e '@.result.revision')" = 0
echo "SAMPLE same minosd $identity admitted after late DNS"
echo 'TEST=> late DNS recovered'
"""


def main(kernel, image, feed, key):
    guest(kernel, image, DELAY, b"TEST=> DNS deferred", inputs(feed, key),
          recovery=(RECOVER, b"TEST=> late DNS recovered"))


if __name__ == "__main__":
    main(*sys.argv[1:])
