"""Exercise the signed controller on a disposable static dual-stack ARM guest.

Arguments: kernel, raw image, signed package directory, public key, optional --reboot.
For images without curl set CURL_REPO to a signed native index and curl APK.
All network and owner settings below are synthetic guest prerequisites.
"""
import sys

from arm_guest import guest
from test_runtime_apk import INSTALL, PREREQUISITES, inputs


# Let the fixture finish its own DNS writes before taking the pre-install
# hashes. No DNS helper runs concurrently with the package immutability test.
SYSTEM_DNS = r"""set -e
ubus wait_for network
if test -x /etc/init.d/https-dns-proxy; then
 uci set https-dns-proxy.config.notrack_dns=0
 uci set https-dns-proxy.config.force_dns=0
 uci set https-dns-proxy.config.dnsmasq_config_update='-'
 uci commit https-dns-proxy
 /etc/init.d/https-dns-proxy stop
 /etc/init.d/https-dns-proxy disable
 apk --no-network --repositories-file /dev/null del https-dns-proxy
fi
if test -f /etc/config/https-dns-proxy; then
 mv /etc/config/https-dns-proxy /tmp/proxy-fixture
fi
test ! -e /usr/share/nftables.d/ruleset-post/20-https-dns-proxy-notrack.nft
uci -q delete dhcp.@dnsmasq[0].server || :
uci -q delete dhcp.@dnsmasq[0].noresolv || :
uci set dhcp.@dnsmasq[0].resolvfile='/tmp/resolv.conf.d/resolv.conf.auto'
uci commit dhcp
"""

STATIC_STANDBY = PREREQUISITES + SYSTEM_DNS + INSTALL + r"""
test -d /usr/share/xray
cat >/etc/config/network <<'CONFIG'
config interface 'loopback'
 option device 'lo'
 option proto 'static'
 option ipaddr '127.0.0.1/8'
config device
 option name 'br-lan'
 option type 'bridge'
 list ports 'eth0'
config interface 'lan'
 option device 'br-lan'
 option proto 'static'
 option ipaddr '192.168.1.1/24'
 option ip6addr '2001:db8:1::1/64'
config interface 'wan'
 option device 'eth1'
 option proto 'static'
 option auto '0'
 option ipaddr '198.51.100.1'
 option netmask '255.255.255.0'
 option ip6addr '2001:db8:4::1/64'
 list dns '198.51.100.2'
CONFIG
"""

PREPARE = STATIC_STANDBY + r"""
umask 077
printf '{"profile":"static-bridge-v1","exclusive":true,"xray_sha256":"%s"}\n' "$(cat /usr/share/minos/xray.sha256)" >/etc/minos/runtime.json
uci set minos_rescue.main.enabled=1
uci commit minos_rescue
chmod 600 /etc/config/minos_rescue
/etc/init.d/minos-rescue enable
test -L /etc/rc.d/S13minos-rescue
sync
echo 'TEST=> prepared'

"""

VERIFY = r"""set -e
why=unavailable
observed=0
for i in $(seq 1 90); do
 if ubus call minos status >/tmp/status 2>/dev/null; then
  why=$(jsonfilter -i /tmp/status -e '@.result.blocker' 2>/dev/null || :)
  case "$why" in
   no_observation) ;;
   '') if test -n "$(jsonfilter -i /tmp/status -e '@.result.runtime.client_vpn' 2>/dev/null)"; then
        observed=1
        break
       fi ;;
   *) break ;;
  esac
 fi
 sleep 2
done
{
 cat /proc/uptime
 cat /tmp/status
 logread | grep -E 'minos|Minos' | tail -24
 ip -4 rule
 ip -6 rule
 nft list tables
 netstat -lnpt | grep 1080 || :
} | sed 's/^/SAMPLE /'
test "$observed" = 1
test -z "$why"
dmesg >/tmp/boot-messages
if grep -q 'TX timeout' /tmp/boot-messages; then exit 1; fi
test "$(jsonfilter -i /tmp/status -e '@.result.runtime.client_vpn')" = blocked
test "$(jsonfilter -i /tmp/status -e '@.result.runtime.kill_switch')" = active
test "$(jsonfilter -i /tmp/status -e '@.result.runtime.router_vpn')" = direct
test ! -e /etc/minos/runtime-new
test -s /etc/minos/group-high-v1
test -s /etc/minos/group-high-v1.witness
nft list table inet minos >/tmp/minos-table
grep -q 'hook prerouting' /tmp/minos-table
for family in -4 -6; do
 ip "$family" rule show >/tmp/minos-rules
 grep -q 'lookup 21001 proto 242' /tmp/minos-rules
 grep -q 'lookup 21002 suppress_prefixlength 0 proto 242' /tmp/minos-rules
done
echo 'TEST=> running'
"""


BOOT_EVIDENCE = r"""
boot=$(cat /proc/sys/kernel/random/boot_id)
uuid='^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$'
test "${#boot}" = 36
echo "$boot" | grep -Eq "$uuid"
logread >/tmp/boot-log
"""


def main(kernel, image, feed, key, mode=None):
    if mode not in (None, "--reboot"):
        raise SystemExit("unknown mode")
    first = VERIFY + BOOT_EVIDENCE + """
grep -q 'minos: runtime first activation' /tmp/boot-log
if grep -q 'minos: runtime recovery' /tmp/boot-log; then exit 1; fi
echo "$boot" >/root/first-boot
sync
echo 'TEST=> activated'
"""
    again = VERIFY + BOOT_EVIDENCE + """
previous=$(cat /root/first-boot)
test "${#previous}" = 36
echo "$previous" | grep -Eq "$uuid"
test "$previous" != "$boot"
grep -q 'minos: runtime recovery' /tmp/boot-log
if grep -q 'minos: runtime first activation' /tmp/boot-log; then exit 1; fi
echo 'TEST=> recovered'
"""
    guest(kernel, image, PREPARE, b"TEST=> prepared", inputs(feed, key),
          recovery=(first, b"TEST=> activated"),
          subsequent=[(again, b"TEST=> recovered")] if mode else [])


if __name__ == "__main__":
    main(*sys.argv[1:])
