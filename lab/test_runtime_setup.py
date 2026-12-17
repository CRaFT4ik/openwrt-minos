"""Verify the read-only setup RPC on a disposable ARM OpenWrt installation."""
import sys

from arm_guest import guest
from test_runtime_apk import inputs
from test_runtime_boot import STATIC_STANDBY


CHECK = r"""set -e
ubus wait_for network.interface.lan minos
for i in $(seq 1 30); do
 ubus call network.interface.lan status >/tmp/lan-status
 grep -q '2001:db8:1::1' /tmp/lan-status && break
 sleep 1
done
grep -q '2001:db8:1::1' /tmp/lan-status || { ip -6 addr show; exit 1; }
for i in $(seq 1 30); do
 ubus call minos status >/tmp/status && grep -q not_commissioned /tmp/status && break
 sleep 1
done
test "$(jsonfilter -i /tmp/status -e '@.result.blocker')" = not_commissioned
test "$(jsonfilter -i /tmp/status -e '@.result.revision')" = 0
snapshot() {
 for item in /etc/minos/runtime.json /tmp/minos-rescue /tmp/run/minos /etc/rc.d/S13minos-rescue; do
  test ! -e "$item" && test ! -L "$item" || return 1
 done
 ls -a /etc/minos
 sha256sum /etc/config/network /etc/config/minos /etc/config/minos_rescue /etc/config/firewall /etc/config/dhcp /etc/minos/*
 nft list tables
 ip -4 rule show
 ip -6 rule show
}
snapshot >/tmp/before
for i in $(seq 1 20); do
 ubus call minos setup >/tmp/setup
 sed 's/^/SAMPLE /' /tmp/setup
 result=$(jsonfilter -i /tmp/setup -e '@.result.setup')
 test "$result" = checking || break
 sleep 1
done
echo "SAMPLE setup $result"
test "$result" = eligible
snapshot >/tmp/after
test "$(sha256sum </tmp/before)" = "$(sha256sum </tmp/after)"
test "$(uci get minos_rescue.main.enabled)" = 0
test "$(uci get network.wan.auto)" = 0
ubus call minos status >/tmp/status
test "$(jsonfilter -i /tmp/status -e '@.result.blocker')" = not_commissioned
test "$(jsonfilter -i /tmp/status -e '@.result.revision')" = 0
echo 'TEST=> checked standby'
"""


def main(kernel, image, feed, key):
    prepare = STATIC_STANDBY + "sync\necho 'TEST=> static standby'\n"
    guest(kernel, image, prepare, b"TEST=> static standby", inputs(feed, key),
          recovery=(CHECK, b"TEST=> checked standby"))


if __name__ == "__main__":
    main(*sys.argv[1:])
