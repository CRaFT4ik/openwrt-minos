"""Verify protected recovery when netifd starts late on a signed ARM guest.

Use the four arguments and CURL_REPO from test_runtime_boot.py. Only the
disposable disk clone receives the one-boot S96 hook.
"""
import sys

from arm_guest import guest
from test_runtime_boot import BOOT_EVIDENCE, PREPARE, VERIFY, inputs


IDENTITY = r"""
seconds() {
 awk '{print int($1)}' /proc/uptime
}
controller() {
 pid=$(pidof minosd) || return 1
 case "$pid" in ''|*[!0-9]*) return 1 ;; esac
 test "$(readlink /proc/$pid/exe)" = /usr/sbin/minosd || return 1
 awk -v pid="$pid" '$1 == pid && $4 == 1 && $22 > 0 {print $1, $22; ok=1} END {exit !ok}' "/proc/$pid/stat"
}
"""

# arm_guest cannot send console commands until the bridge starts forwarding.
# Run after S95minos, without relying on the network or a browser to wake it.
HOOK = r"""#!/bin/sh /etc/rc.common
START=96
""" + IDENTITY + r"""
isolated() {
 test "$(controller)" = "$identity"
 if pidof netifd >/dev/null; then exit 1; fi
 test ! -e /sys/class/net/br-lan
 test ! -e /etc/minos/runtime-new
 test ! -e /tmp/run/minos/network-v1
 test ! -e /tmp/run/minos/network-v1.witness
 sha256sum -c /root/late-net-groups >/dev/null
 nft list chain inet minos_rescue forward >/tmp/late-net-guard
 grep -q 'hook forward' /tmp/late-net-guard
 grep -q 'policy drop' /tmp/late-net-guard
 for family in -4 -6; do
  ip "$family" rule show >/tmp/late-net-rules
  awk '$1=="1:" {n++; if ($0 ~ /not .*iif lo .*prohibit proto 243/) ok++}
       END {exit (n!=1 || ok!=1)}' /tmp/late-net-rules
 done
}
boot() {
 set -e
 previous=$(cat /root/late-net-boot)
 current=$(cat /proc/sys/kernel/random/boot_id)
 test "${#previous}" = 36
 test "${#current}" = 36
 test "$previous" != "$current"
 until_time=$(($(seconds) + 100))
 while ! identity=$(controller); do
  test "$(seconds)" -lt "$until_time"
  sleep 1
 done
 test -n "$identity"
 while :; do
  isolated
  test "$(seconds)" -lt "$until_time"
  if ubus call minos status >/tmp/late-net-status 2>/dev/null; then
   reason=$(jsonfilter -i /tmp/late-net-status -e '@.result.blocker' 2>/dev/null || :)
   if test "$reason" = topology; then
    test "$(jsonfilter -i /tmp/late-net-status -e '@.result.revision')" = 0
    test -z "$(jsonfilter -i /tmp/late-net-status -e '@.result.runtime.client_vpn' 2>/dev/null || :)"
    break
   fi
  fi
  sleep 2
 done
 denied=$(seconds)
 while test "$(seconds)" -lt "$((denied + 32))"; do
  isolated
  sleep 2
 done
 isolated
 logread >/tmp/late-net-before
 grep -q 'minos: runtime admission deferred Topology 15s' /tmp/late-net-before
 grep -q 'minos: retrying runtime admission' /tmp/late-net-before
 if grep -Eq 'minos: runtime (first activation|recovery)' /tmp/late-net-before; then exit 1; fi
 echo "$identity" >/tmp/late-net-owner
 echo "$denied $(seconds)" >/tmp/late-net-times
 /etc/init.d/network enable
 /etc/init.d/minos-late-network disable
 /etc/init.d/network start
 echo "$current" >/tmp/late-net-started
}
"""

DELAY = VERIFY + BOOT_EVIDENCE + r"""
test "$(grep -c 'minos: runtime first activation' /tmp/boot-log)" = 1
if grep -q 'minos: runtime recovery' /tmp/boot-log; then exit 1; fi
test -s /tmp/run/minos/network-v1
echo "$boot" >/root/late-net-boot
sha256sum /etc/minos/group-high-v1 /etc/minos/group-high-v1.witness >/root/late-net-groups
sha256sum /etc/config/network /etc/config/dhcp /etc/config/firewall /etc/config/minos_rescue /etc/minos/runtime.json >/root/late-net-config
test ! -e /etc/init.d/minos-late-network
test ! -L /etc/init.d/minos-late-network
cat >/etc/init.d/minos-late-network <<'END_HOOK'
""" + HOOK + r"""END_HOOK
chmod 755 /etc/init.d/minos-late-network
/etc/init.d/minos-late-network enable
test -L /etc/rc.d/S96minos-late-network
/etc/init.d/network disable
if /etc/init.d/network enabled; then exit 1; fi
pidof netifd >/dev/null
sync
echo 'TEST=> netifd deferred'
"""

RECOVER = "set -e\n" + IDENTITY + r"""
until_time=$(($(seconds) + 10))
while ! test -s /tmp/late-net-started; do
 test "$(seconds)" -lt "$until_time"
 sleep 1
done
test "$(cat /tmp/late-net-started)" = "$(cat /proc/sys/kernel/random/boot_id)"
identity=$(cat /tmp/late-net-owner)
test -n "$identity"
test "$(controller)" = "$identity"
read -r denied started </tmp/late-net-times
test "$((started - denied))" -ge 30
echo "SAMPLE topology refused at $denied, netifd started at $started with both guard layers held"
/etc/init.d/network enabled
test ! -L /etc/rc.d/S96minos-late-network
rm /etc/init.d/minos-late-network
pidof netifd >/dev/null
test -e /sys/class/net/br-lan
until_time=$(($(seconds) + 210))
while :; do
 test "$(controller)" = "$identity"
 logread >/tmp/late-net-log
 if grep -q 'minos: runtime recovery' /tmp/late-net-log; then break; fi
 test "$(seconds)" -lt "$until_time"
 sleep 3
done
""" + VERIFY + r"""
test "$(controller)" = "$identity"
test "$(jsonfilter -i /tmp/status -e '@.result.revision')" = 0
test -s /tmp/run/minos/network-v1
test -s /tmp/run/minos/network-v1.witness
sha256sum -c /root/late-net-config
logread >/tmp/late-net-log
awk '
 /minos: runtime admission deferred Topology / {deferred=1}
 /minos: retrying runtime admission/ && deferred {retried=1}
 /minos: runtime first activation/ {bad=1}
 /minos: runtime recovery/ {recoveries++; if (!retried) bad=1}
 END {exit (bad || recoveries!=1)}
' /tmp/late-net-log
echo "SAMPLE same minosd PID and start ticks $identity after netifd recovery"
echo 'TEST=> late network recovered'
"""


def main(kernel, image, feed, key):
    guest(kernel, image, PREPARE, b"TEST=> prepared", inputs(feed, key),
          recovery=(DELAY, b"TEST=> netifd deferred"),
          subsequent=[(RECOVER, b"TEST=> late network recovered")])


if __name__ == "__main__":
    main(*sys.argv[1:])
