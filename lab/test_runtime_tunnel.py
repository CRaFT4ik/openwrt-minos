"""Exercise signed Minos and two separate userspace endpoints on offline TAPs.

Arguments: kernel, raw image, Minos feed, public key, signed OpenWrt packages
directory containing packages.adb and the matching curl APK. The base image
must include libcurl. Set MINOS_TOOLS to the lab Xray directory.
"""
from functools import partial
import json
from pathlib import Path
import secrets
import shlex
import sys
import subprocess
import tempfile
import time

from arm_guest import guest, until
from arm_network import Segment, ports
from test_runtime_apk import inputs
from test_runtime_boot import PREPARE, VERIFY


def proposals(peer):
    link = ("vless://{uuid}@{host}:{port}?security=reality&type=tcp&encryption=none"
            "&flow=xtls-rprx-vision&sni={server_name}&fp=chrome&pbk={public_key}"
            "&sid={short_id}").format(**peer)
    node = dict(section="node_details", op="insert", id="exit", index=0,
                value=dict(id="exit", kind="vless"))
    profile = dict(id="main", strategy="ip_if_non_match", sniffing="route_only",
                   geoview_ip=False, fake_dns=False, matcher="hybrid", bindings=[],
                   fallback=dict(node="exit"))
    route = dict(section="route_profiles", op="replace", id="main", value=profile)
    return (dict(version=1, base_revision="0", patch=dict(row=node), private=dict(link=link)),
            dict(version=1, base_revision="1", patch=dict(row=route)))


REVIEW_CHECK = r"""
import { readfile } from 'fs';
function same(a, b) {
    if (type(a) != type(b)) return false;
    if (type(a) == 'object') {
        if (length(keys(a)) != length(keys(b))) return false;
        for (let k in a) if (!(k in b) || !same(a[k], b[k])) return false;
        return true;
    }
    if (type(a) == 'array') {
        if (length(a) != length(b)) return false;
        for (let i = 0; i < length(a); i++) if (!same(a[i], b[i])) return false;
        return true;
    }
    return a === b;
}
let reply = json(readfile(ARGV[0]));
let expected = json(ARGV[1]);
if (!same(reply, {result: {...expected, edit_id: reply.result.edit_id}})) exit(1);
if (type(reply.result.edit_id) != 'string' || !match(reply.result.edit_id, /^[0-9a-f]{32}$/)) exit(1);
print(reply.result.edit_id);
"""


def edit(payload, tab, target):
    base = int(payload['base_revision'])

    def envelope(item):
        raw = json.dumps(dict(tab=tab, payload=json.dumps(item), ubus_rpc_session='SESSION'))
        return shlex.quote(raw).replace('SESSION', "'\"$session\"'").replace('EDITID', "'\"$edit\"'")

    disarm = payload['patch'] == {'kill_switch': False}
    warning = 'disarm_kill_switch' if disarm else 'access_change'
    protection = 'off' if disarm else 'active'
    approve = dict(version=1, base_revision=str(base), edit_id="EDITID")
    approve['acknowledge_disarm' if disarm else 'acknowledge_access'] = True
    expected = dict(version=1, base_revision=str(base), changes=payload["patch"], warnings=[warning])
    validate = 'ucode -e ' + shlex.quote(REVIEW_CHECK) + ' /tmp/review ' + shlex.quote(json.dumps(expected))
    return r"""
for i in 1 2 3 4; do
 ubus call minos review """ + envelope(payload) + r""" >/tmp/review || :
 if grep -q edit_id /tmp/review; then break; fi
 jsonfilter -i /tmp/review -e '@.error'|sed 's/^/SAMPLE review /'
 sleep 2
done
edit=$(""" + validate + """)
test "${#edit}" = 32
ubus call minos submit """ + envelope(approve) + r""" >/tmp/submit || :
error=$(jsonfilter -i /tmp/submit -e '@.error' 2>/dev/null || :)
case "$error" in
 ''|uncertain|unavailable) ;;
 *) echo "SAMPLE submission rejected $error"; exit 1 ;;
esac
observed=0
for i in $(seq 1 55); do
 if ubus call minos status >/tmp/status; then
  rev=$(jsonfilter -i /tmp/status -e '@.result.revision' || :)
  via=$(jsonfilter -i /tmp/status -e '@.result.runtime.client_vpn' || :)
  if test "$rev" = """ + str(base+1) + """ && test "$via" = """ + target + """; then observed=1; break; fi
  if test -n "$rev" && test "$rev" != """ + str(base) + """ && test "$rev" != """ + str(base+1) + """; then exit 1; fi
 fi
 sleep 2
done
logread |grep 'minos:' |tail -18 |sed 's/^/SAMPLE /'
sed 's/^/SAMPLE /' /tmp/status
test "$observed" = 1
test -z "$(jsonfilter -i /tmp/status -e '@.result.blocker' 2>/dev/null || :)"
test "$rev" = """ + str(base+1) + """
test "$via" = """ + target + """
test "$(jsonfilter -i /tmp/status -e '@.result.runtime.kill_switch')" = """ + protection + """
"""


RETAINED = r"""
pair() {
 netstat -lnpt >/tmp/minos-listeners || return 1
 parent=$(pidof minosd) || return 1
 case "$parent" in ''|*[!0-9]*) return 1 ;; esac
 previous=
 for port in 17991 10800; do
  pid=$(awk -v port="$port" '$4 ~ (":" port "$") {split($7,a,"/");print a[1]}' /tmp/minos-listeners | sort -u)
  case "$pid" in ''|*[!0-9]*) return 1 ;; esac
  test "$pid" != "$previous" || return 1
  previous=$pid
  test "$(readlink "/proc/$pid/exe")" = /usr/bin/xray || return 1
  awk -v owner="$parent" '$4 == owner && $22 > 0 { print $1, $22; ok=1 } END { exit !ok }' "/proc/$pid/stat" || return 1
 done
}
generation() {
 tail -c +41 /tmp/run/minos/network-v1 >/tmp/minos-record || return 1
 jsonfilter -i /tmp/minos-record -e '@.state.incumbent.id'
}
barriers() {
 for family in -4 -6; do
  ip "$family" rule show >/tmp/minos-rules || return 1
  awk -v expected="$1" '$1=="15:" { total++; if ($0 ~ /from all prohibit proto 242$/) match_count++ }
       END {exit total+0 != expected || match_count+0 != expected}' /tmp/minos-rules || return 1
 done
}
before_pair=$(pair)
before_generation=$(generation)
test "$before_generation" -gt 0
barriers 1
"""

CONFIRMED = r"""
after_pair=$(pair)
after_generation=$(generation)
test "$before_pair" = "$after_pair"
test "$after_generation" -gt "$before_generation"
barriers 0
logread >/tmp/minos-disarm-log
grep -q 'minos: handoff retained-disarm ' /tmp/minos-disarm-log
echo 'SAMPLE disarmed with unchanged engines and a fresh routing generation'
"""


def connected(peer, disarm=False):
    session = """
session=$(ubus call session create '{"timeout":900}' | jsonfilter -e '@.ubus_rpc_session')
test "${#session}" = 32
"""
    tab = secrets.token_hex(16)
    node, route = proposals(peer)
    boot = VERIFY + session + edit(node, tab, 'blocked') + edit(route, tab, 'vpn')
    if disarm:
        boot += RETAINED
        boot += edit(dict(version=1, base_revision="2", patch=dict(kill_switch=False)), tab, 'vpn')
        boot += CONFIRMED
    return boot + """
test "$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' http://198.51.100.2:18090/)" = 204
test "$(curl -g -sS --max-time 5 -o /dev/null -w '%{http_code}' 'http://[2001:db8:4::2]:18090/')" = 204
/tmp/minos-guest-control
echo 'TEST=> vpn'
"""


STOP_TRANSIT = r"""
set -e
netstat -lnpt >/tmp/listeners || exit 1
pid=$(awk '$4 ~ /:17991$/ {split($7,a,"/");print a[1]}' /tmp/listeners | sort -u)
case "$pid" in ''|*[!0-9]*) exit 1 ;; esac
test "$pid" -gt 1 || exit 1
owner=$(pidof minosd) || exit 1
test "$(awk '/^PPid:/ {print $2}' /proc/$pid/status)" = "$owner" || exit 1
expected=$(cat /usr/share/minos/xray.sha256) || exit 1
test "${#expected}" = 64 || exit 1
actual=$(sha256sum /proc/$pid/exe) || exit 1
test "${actual%% *}" = "$expected" || exit 1
kill -KILL "$pid"
"""


def stop_transit(proc):
    # Keep console input short. BusyBox ash truncates long interactive lines.
    token = secrets.token_hex(16)
    line = "sh /tmp/stop-transit && echo STOPPED || echo FAILED; echo " + token
    proc.stdin.write((line + "\n").encode())
    proc.stdin.flush()
    lines = until(proc, b"\n" + token.encode(), 30)
    if lines.count(b"STOPPED") != 1 or b"FAILED" in lines:
        raise RuntimeError("guest transit Xray was not stopped")


BASELINE = dict(direct=1, direct6=1, direct_udp=1, direct_udp6=1)


def blocked(lan, wan):
    for action in BASELINE:
        if lan.request(action) or wan.request("hits") != BASELINE:
            raise RuntimeError("client reached WAN directly via " + action)
    time.sleep(1)
    if wan.request("hits") != BASELINE:
        raise RuntimeError("delayed client bypass")


def main(kernel, image, feed, key, repo, mode=None):
    if mode not in (None, "--disarm"):
        raise SystemExit("unknown mode")
    packages = inputs(feed, key, repo)
    with tempfile.TemporaryDirectory() as d, Segment('lan', d) as lan, Segment('wan', d) as wan:
        root = Path(d)
        peer = json.loads((root / 'client.json').read_text())
        packages.append((root / 'ca.pem', 'ca.pem'))
        control = root / "minos-guest-control"
        subprocess.run(["rustc", "--edition", "2021", "--target", "aarch64-unknown-linux-musl",
                        "-C", "linker=rust-lld", "-C", "opt-level=s", "-C", "strip=symbols",
                        str(Path(__file__).with_name("udp_control.rs")), "-o", str(control)],
                       check=True, timeout=60)
        packages.append((control, control.name))
        stop = root / 'stop-transit'
        stop.write_text(STOP_TRANSIT)
        packages.append((stop, 'stop-transit'))
        if peer['health'] != 'https://209.0.0.4:9443/health':
            raise ValueError('unexpected probe URL')
        prepare = PREPARE.replace('test -d /usr/share/xray', '''test -d /usr/share/xray
cat /tmp/ca.pem >> /etc/ssl/certs/ca-certificates.crt''').replace(
            '"exclusive":true,', '"exclusive":true,"probe":{"url":"' + peer['health'] + '"},')
        # Permit only the synthetic WAN endpoint on this private copy.
        prepare = prepare.replace('uci set minos_rescue.main.enabled=1', '''uci set firewall.lab=rule
uci set firewall.lab.src=wan
uci set firewall.lab.src_ip=198.51.100.2
uci set firewall.lab.proto=tcp
uci set firewall.lab.dest_port=22
uci set firewall.lab.target=ACCEPT
uci commit firewall
uci set minos_rescue.main.enabled=1''')

        def traffic(proc):
            for action, expected in (("echo", 6000), ("echo6", 6000), ("udp", 1100), ("udp6", 1100)):
                print("SAMPLE checking", action, flush=True)
                if lan.request(action) != expected:
                    raise RuntimeError("VPN data missing for " + action)
                print("SAMPLE", action, expected, "bytes via guest tunnel", flush=True)
            if wan.request("hits") != BASELINE or not wan.request("ssh"):
                raise RuntimeError("missing WAN control or SSH greeting")
            blocked(lan, wan)
            stop_transit(proc)
            if not wan.request("ssh"):
                raise RuntimeError("WAN SSH unavailable immediately after transit loss")
            if mode == "--disarm":
                deadline = time.monotonic() + 120
                while not lan.request("direct"):
                    if time.monotonic() >= deadline:
                        raise RuntimeError("confirmed disarm did not permit client forwarding")
                    time.sleep(1)
                for action in BASELINE:
                    if not lan.request(action) or wan.request("hits")[action] < 2:
                        raise RuntimeError("no direct forwarding for " + action)
                print("SAMPLE direct TCP/UDP IPv4/IPv6 with confirmed opt-out", flush=True)
            else:
                for _ in range(3):
                    blocked(lan, wan)
                print("SAMPLE no client bypass on three rounds of TCP/UDP IPv4/IPv6", flush=True)
            if not wan.request("ssh"):
                raise RuntimeError("WAN SSH unavailable during transit loss")
            print("SAMPLE WAN SSH greeting after Xray exit", flush=True)

        guest(kernel, image, prepare, b'TEST=> prepared', packages,
              recovery=(connected(peer, mode == '--disarm'), b'TEST=> vpn'),
              port_factory=partial(ports, lan, wan), after=traffic)


if __name__ == '__main__':
    main(*sys.argv[1:])
