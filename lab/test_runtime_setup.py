"""Verify first-install review, staging and activation on a disposable ARM OpenWrt installation."""
import json
import secrets
import shlex
import sys

from arm_guest import guest
from test_runtime_apk import inputs
from test_runtime_boot import STATIC_STANDBY, VERIFY


def review_checks(stage=False, wan=False, local_doh=None):
    tab, other, operation = (secrets.token_hex(16) for _ in range(3))

    def call(method, scope=tab, **params):
        body = json.dumps(dict(operation=operation, **params))
        env = json.dumps(dict(tab=scope, payload=body, ubus_rpc_session='SESSION'))
        return "ubus call minos setup_" + method + " " + shlex.quote(env).replace(
            'SESSION', """'"$session"'""") + (
                " >/tmp/proposal\n"
                "error=$(jsonfilter -i /tmp/proposal -e '@.error' || :)\n"
                f'if test -n "$error"; then echo "SAMPLE setup_{method} $error"; fi\n'
                'if test "$error" = unsupported_dns; then logread |grep -E "minos:.*DNS" |tail -8 |sed "s/^/SAMPLE /"; fi'
            )

    dns = {} if local_doh is None else dict(local_doh=local_doh)
    reviewed = f"""
session=$(ubus call session create '{{"timeout":120}}' | jsonfilter -e '@.ubus_rpc_session')
test "${{#session}}" = 32
{call("review", url="https://209.0.0.4:9443/health", exclusive=True, **dns)}
test "$(jsonfilter -i /tmp/proposal -e '@.result.operation')" = "{operation}"
{call("poll", other)}
test "$(jsonfilter -i /tmp/proposal -e '@.error')" = expired_edit
owner=$session
session=$(ubus call session create '{{"timeout":120}}' | jsonfilter -e '@.ubus_rpc_session')
test "${{#session}}" = 32
test "$session" != "$owner"
{call("poll")}
test "$(jsonfilter -i /tmp/proposal -e '@.error')" = expired_edit
{call("cancel")}
test "$(jsonfilter -i /tmp/proposal -e '@.error')" = expired_edit
session=$owner
for i in $(seq 1 30); do
 {call("poll")}
 test "$(jsonfilter -i /tmp/proposal -e '@.result.operation')" = "{operation}"
 review=$(jsonfilter -i /tmp/proposal -e '@.result.review' || :)
 test "${{#review}}" = 32 && break
 sleep 1
done
test "${{#review}}" = 32
test "$review" != "{operation}"
test "$(jsonfilter -i /tmp/proposal -e '@.result.wan_change')" = {str(wan).lower()}
if grep -q '209.0.0.4' /tmp/proposal; then exit 1; fi
"""
    if stage:
        return reviewed + f"""
{call("confirm",review="REVIEW",exclusive=True,wan_change=wan)}
test "$(jsonfilter -i /tmp/proposal -e '@.result.staged')" = false
{call("finish",other,review="REVIEW")}
test "$(jsonfilter -i /tmp/proposal -e '@.error')" = expired_edit
for i in $(seq 1 32); do
 {call("finish",review="REVIEW")}
 if grep -q '"error"' /tmp/proposal; then
  jsonfilter -i /tmp/proposal -e '@.error' | sed 's/^/SAMPLE finish /'
  exit 1
 fi
 test "$(jsonfilter -i /tmp/proposal -e '@.result.operation')" = "{operation}"
 staged=$(jsonfilter -i /tmp/proposal -e '@.result.staged')
 test "$staged" = true && break
 sleep 1
done
test "$staged" = true
test -s /etc/minos/first-install
test ! -e /etc/minos/runtime.json
test ! -e /tmp/minos-rescue
test -L /etc/rc.d/S13minos-rescue
test -L /etc/rc.d/K89minos-rescue
/etc/init.d/minos-rescue enabled
sha256sum /etc/minos/first-install >/tmp/receipt
{call("finish",review="REVIEW")}
test "$(jsonfilter -i /tmp/proposal -e '@.result.staged')" = true
for i in $(seq 1 15); do
 ubus call minos setup >/tmp/setup
 result=$(jsonfilter -i /tmp/setup -e '@.result.setup')
 test "$result" = checking || break
 sleep 1
done
test "$result" = staged
sha256sum -c /tmp/receipt
sha256sum -c /tmp/original
test "$(uci get minos_rescue.main.enabled)" = 0
echo 'SAMPLE staged with unchanged live UCI'
sync
echo 'TEST=> staged'
""".replace("REVIEW", """'"$review"'""")
    return reviewed + f"""
{call("cancel")}
grep -q 'result' /tmp/proposal
{call("poll")}
test "$(jsonfilter -i /tmp/proposal -e '@.error')" = expired_edit
echo 'SAMPLE setup review isolated to one session and tab, then revoked'
"""


INITIAL = r"""set -e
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
case "$result" in eligible|wan_change|staged) ;; *)
 # Read-only snapshots from the refused boot. The site report is asynchronous
 # and describes a running site, so an idle standby WAN can be unsupported.
 ubus call minos site |sed 's/^/SAMPLE site-before /'
 for family in -4 -6; do
  ip "$family" route show table all |sed "s/^/SAMPLE route$family /"
  ip "$family" rule show |sed "s/^/SAMPLE rule$family /"
 done
 ubus call network.interface dump |sed 's/^/SAMPLE net /'
 for device in br-lan eth0 eth1; do
  ubus call network.device status "{\"name\":\"$device\"}" |
   grep -E '"(present|up|carrier|type|link-advertising|ifindex|macaddr|bridge-members|mtu|eth0|eth1)"' |
   sed "s/^/SAMPLE device $device /"
 done
 ip -j addr show |sed 's/^/SAMPLE addr /'
 uci export network |sed 's/^/SAMPLE uci /'
 nft list tables |sed 's/^/SAMPLE nft /'
 nft list table inet fw4 |
  grep -Ei 'hook |policy |(iifname|oifname) |flowtable|flow offload|flow add|tproxy|redirect|dnat|mark |dport (53|853)|minos|https-dns-proxy' |
  sed 's/^/SAMPLE fw4 /'
 logread |grep -i minos |tail -24 |sed 's/^/SAMPLE log /'
 ubus call minos site |sed 's/^/SAMPLE site-after /'
 ;; esac
"""
CHECK = INITIAL + 'test "$result" = eligible\n' + review_checks() + r"""
snapshot >/tmp/after
test "$(sha256sum </tmp/before)" = "$(sha256sum </tmp/after)"
test "$(uci get minos_rescue.main.enabled)" = 0
test "$(uci get network.wan.auto)" = 0
for i in $(seq 1 30); do
 ubus call minos status >/tmp/status && grep -q '"blocker"' /tmp/status && break
 sleep 1
done
sed 's/^/SAMPLE /' /tmp/status
test "$(jsonfilter -i /tmp/status -e '@.result.blocker')" = not_commissioned
test "$(jsonfilter -i /tmp/status -e '@.result.revision')" = 0
echo 'TEST=> checked standby'
"""


def stage_checks(wan=False, local_doh=None):
    expected = "wan_change" if wan else "eligible"
    return INITIAL + f'test "$result" = {expected}\n' + (
        "sha256sum /etc/config/network /etc/config/minos_rescue /etc/config/firewall "
        "/etc/config/dhcp /etc/minos/state /etc/minos/runtime-new >/tmp/original\n"
    ) + review_checks(True, wan, local_doh)


def main(kernel, image, feed, key, mode=None):
    if mode not in (None, "--stage", "--stage-wan", "--drift"):
        raise SystemExit("unknown mode")
    wan = mode == "--stage-wan"
    prepare = STATIC_STANDBY + "sync\necho 'TEST=> static standby'\n"
    if wan:
        prepare = prepare.replace("option auto '0'", "option auto '1'")
    check, checkpoint, after = CHECK, b"TEST=> checked standby", []
    if mode:
        check = stage_checks(wan)
        checkpoint = b"TEST=> staged"
        verify = VERIFY + """
test ! -e /etc/minos/first-install
test -s /etc/minos/runtime.json
test "$(uci get network.wan.auto)" = 0
test "$(uci get minos_rescue.main.enabled)" = 1
echo 'TEST=> commissioned'
"""
        if mode == "--drift":
            check = check.replace("echo 'TEST=> staged'", """echo '# later administrator edit' >> /etc/config/network
sha256sum /etc/config/network /etc/config/minos_rescue /etc/minos/first-install >/root/checksums
sync
echo 'TEST=> staged'""")
            verify = """set -e
ubus wait_for network.interface.lan minos
sha256sum -c /root/checksums
test ! -e /etc/minos/runtime.json
test "$(uci get minos_rescue.main.enabled)" = 0
test "$(uci get network.wan.auto)" = 0
for i in $(seq 1 30); do
 ubus call minos status >/tmp/status && grep -q '"blocker"' /tmp/status && break
 sleep 1
done
sed 's/^/SAMPLE /' /tmp/status
test "$(jsonfilter -i /tmp/status -e '@.result.blocker')" = not_commissioned
echo 'SAMPLE changed network rejected, plan and UCI preserved'
echo 'TEST=> refused'
"""
            after.append((verify, b"TEST=> refused"))
        else:
            after.append((verify, b"TEST=> commissioned"))
    guest(kernel, image, prepare, b"TEST=> static standby", inputs(feed, key),
          recovery=(check, checkpoint), subsequent=after)


if __name__ == "__main__":
    main(*sys.argv[1:])
