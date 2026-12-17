"""Install signed product APKs on a disposable offline ARM OpenWrt disk."""
from pathlib import Path
import sys
from test_adoption import guest


INSTALL = r"""set -e
ubus wait_for network
test ! -e /etc/minos
test ! -e /etc/config/passwall2
test ! -e /tmp/shape.uci
test ! -e /etc/config/minos_rescue
sha256sum /etc/config/network /etc/config/firewall /etc/config/dhcp >/tmp/network.before
mkdir /tmp/trust
cp /tmp/runtime.pem /tmp/trust/
apk --no-network --keys-dir /tmp/trust --repositories-file /dev/null add /tmp/*.apk
test -s /etc/minos/runtime-new
test ! -e /etc/minos/runtime.json
test ! -e /etc/rc.d/S13minos-rescue
test -L /etc/rc.d/S95minos
sha256sum -c /tmp/network.before
test "$(uci -q get minos_rescue.main.enabled)" = 0
test "$(sha256sum /usr/bin/xray | cut -d' ' -f1)" = "$(cat /usr/share/minos/xray.sha256)"
test -s /www/luci-static/resources/view/minos/overview.js
/etc/init.d/rpcd restart
ubus wait_for minos
for i in $(seq 1 30);do
 ubus call minos status >/tmp/status && grep -q not_commissioned /tmp/status && break
 sleep 1
done
sed 's/^/SAMPLE /' /tmp/status
test "$(jsonfilter -i /tmp/status -e '@.result.blocker')" = not_commissioned
test ! -e /tmp/minos-rescue
if nft list table inet minos_rescue 2>/dev/null;then exit 1;fi
if /usr/sbin/minosd --initialize; then exit 1; fi
echo 'TEST=> installed standby'
"""


def inputs(feed, key):
    files = sorted(Path(feed).glob("*.apk"))
    if len(files) != 3:
        raise ValueError("need exactly three signed packages")
    return [(key, "runtime.pem"), *((f, f.name) for f in files)]


if __name__ == "__main__":
    kernel, disk, feed, key = sys.argv[1:]
    guest(kernel, disk, INSTALL, b"TEST=> installed standby", inputs(feed, key), fixture=None)
