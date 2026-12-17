"""Verify automatic first activation after late DNS on a disposable ARM image.

Use the four arguments and CURL_REPO from test_runtime_boot.py. Append
--recovery to delay DNS on a commissioned reboot or --replace-grant to
require terminal refusal after a byte-identical grant replacement.
"""
import sys

from arm_guest import guest
from test_runtime_boot import BOOT_EVIDENCE, PREPARE, VERIFY, inputs


# Suppress only the next boot's dnsmasq trigger. Leave netifd, the signed
# controller, and the normal protected boot sequence alone.
DELAY = r"""
/etc/init.d/dnsmasq disable
if /etc/init.d/dnsmasq enabled; then exit 1; fi
sync
echo 'TEST=> DNS deferred'
"""

COMMISSION = VERIFY + BOOT_EVIDENCE + r"""
test "$(grep -c 'minos: runtime first activation' /tmp/boot-log)" = 1
if grep -q 'minos: runtime recovery' /tmp/boot-log; then exit 1; fi
echo "$boot" >/root/commissioned-boot
sha256sum /etc/minos/group-high-v1 /etc/minos/group-high-v1.witness >/root/commissioned-groups
test -s /tmp/run/minos/network-v1
echo 'SAMPLE saved commissioned allocation before reboot'
""" + DELAY

REFUSAL = r"""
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
 if test "$mode" = recovery; then
  test ! -e /etc/minos/runtime-new
  sha256sum -c /root/commissioned-groups >/dev/null
 else
  test -s /etc/minos/runtime-new
  test ! -e /etc/minos/group-high-v1
  test ! -e /etc/minos/group-high-v1.witness
 fi
 test ! -e /tmp/run/minos/network-v1
 test ! -e /tmp/run/minos/network-v1.witness
 nft list chain inet minos_rescue forward >/tmp/guard
 grep -q 'hook forward' /tmp/guard
 grep -q 'policy drop' /tmp/guard
 for family in -4 -6; do
  ip "$family" rule show >/tmp/guard-rules
  awk '$1=="1:" {n++; if ($0 ~ /not .*iif lo .*prohibit proto 243/) ok++}
       END {exit (n!=1 || ok!=1)}' /tmp/guard-rules
 done
}
absent() {
 guarded
 if pidof dnsmasq >/dev/null; then exit 1; fi
}
if test "$mode" = recovery; then
 previous=$(cat /root/commissioned-boot)
 current=$(cat /proc/sys/kernel/random/boot_id)
 test "${#previous}" = 36
 test "${#current}" = 36
 test "$current" != "$previous"
fi
until_time=$(($(seconds) + 100))
while ! identity=$(controller); do
 test "$(seconds)" -lt "$until_time"
 sleep 1
done
test -n "$identity"
sha256sum /etc/config/network /etc/config/dhcp /etc/config/firewall /etc/config/minos_rescue /etc/minos/runtime.json >/tmp/original
while :; do
 absent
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
if test "$mode" = replace-grant; then
 grant=/etc/minos/runtime.json
 old=$(ls -i "$grant")
 umask 077
 test ! -e "$grant.new" && test ! -L "$grant.new" || exit 1
 cp "$grant" "$grant.new"
 chmod 600 "$grant.new"
 mv "$grant.new" "$grant"
 test "$(ls -i "$grant")" != "$old"
 sha256sum -c /tmp/original
 echo 'SAMPLE identical runtime grant replaced on a new inode'
fi
# Measure from the observed refusal, not from init or VM startup. Avoid
# generating controller requests while the automatic retries are due.
while test "$(seconds)" -lt "$((denied + 32))"; do
 absent
 sleep 2
done
absent
logread >/tmp/before-dns
grep -Eq 'minos: runtime admission deferred Resolver (15|30|60)s' /tmp/before-dns
if grep -Eq 'minos: runtime (first activation|recovery)' /tmp/before-dns; then exit 1; fi
echo "SAMPLE DNS absent with guard held for $(($(seconds) - denied)) seconds after refusal"
/etc/init.d/dnsmasq start
"""

REPLACED = r"""
ownership() {
 until_time=$(($(seconds) + 100))
 while :; do
  guarded
  test "$(seconds)" -lt "$until_time"
  if ubus call minos status >/tmp/status 2>/dev/null; then
   reason=$(jsonfilter -i /tmp/status -e '@.result.blocker' 2>/dev/null || :)
   case "$reason" in
    ownership) break ;;
    resolver|'') ;;
    *) exit 1 ;;
   esac
  fi
  sleep 3
 done
 test "$(jsonfilter -i /tmp/status -e '@.result.revision')" = 0
 test -z "$(jsonfilter -i /tmp/status -e '@.result.runtime.client_vpn' 2>/dev/null || :)"
}
ownership
logread >/tmp/terminal
attempts=$(grep -c 'minos: retrying runtime admission' /tmp/terminal)
test "$attempts" -gt 0
# Give even the longest scheduled retry a chance to fire after DNS returns.
through=$(($(seconds) + 65))
while test "$(seconds)" -lt "$through"; do
 guarded
 sleep 4
done
ownership
pidof dnsmasq >/dev/null
sha256sum -c /tmp/original
logread >/tmp/final
test "$(grep -c 'minos: retrying runtime admission' /tmp/final)" = "$attempts"
if grep -Eq 'minos: runtime (first activation|recovery)' /tmp/final; then exit 1; fi
echo 'TEST=> replacement refused'
"""

ADMIT = r"""
# Allow 15/30/60 second backoff and slow virtual CPU checks. Wait for
# the journal transition before asking the service for live status.
until_time=$(($(seconds) + 210))
while :; do
 test "$(controller)" = "$identity"
 logread >/tmp/after-dns
 if grep -Eq 'minos: runtime (first activation|recovery)' /tmp/after-dns; then break; fi
 test "$(seconds)" -lt "$until_time"
 sleep 3
done
""" + VERIFY + r"""
test "$(controller)" = "$identity"
pidof dnsmasq >/dev/null
sha256sum -c /tmp/original
logread >/tmp/after-dns
awk -v mode="$mode" '
 /minos: runtime admission deferred Resolver / {deferred=1}
 /minos: retrying runtime admission/ && deferred {retried=1}
 /minos: runtime first activation/ {activated++; if (!retried || mode=="recovery") bad=1}
 /minos: runtime recovery/ {activated++; if (!retried || mode!="recovery") bad=1}
 END {exit (bad || activated!=1)}
' /tmp/after-dns
test -s /tmp/run/minos/network-v1
test "$(jsonfilter -i /tmp/status -e '@.result.revision')" = 0
echo "SAMPLE same minosd $identity admitted after late DNS"
echo 'TEST=> late DNS recovered'
"""


def main(kernel, image, feed, key, mode=None):
    if mode not in (None, "--recovery", "--replace-grant"):
        raise SystemExit("unknown mode")
    check = "set -e\nmode=" + (mode or "--fresh")[2:] + "\n" + REFUSAL
    if mode == "--replace-grant":
        final = (check + REPLACED, b"TEST=> replacement refused")
    else:
        final = (check + ADMIT, b"TEST=> late DNS recovered")
    files = inputs(feed, key)
    if mode == "--recovery":
        guest(kernel, image, PREPARE, b"TEST=> prepared", files,
              recovery=(COMMISSION, b"TEST=> DNS deferred"), subsequent=[final])
    else:
        guest(kernel, image, PREPARE + DELAY, b"TEST=> DNS deferred", files, recovery=final)


if __name__ == "__main__":
    main(*sys.argv[1:])
