"""Offline static-bridge ARM rehearsal with three real https-dns-proxy listeners.

Run with KERNEL IMAGE --fixture for just OpenWrt, --loopback to exercise
the early resolver handover on a disposable disk, or KERNEL IMAGE FEED KEY
[CURL_REPO] for signed Minos activation. Both require the isolated arm_network
dependencies, MINOS_TOOLS and the Rust aarch64-unknown-linux-musl target.
"""
from contextlib import contextmanager
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from arm_guest import guest
from arm_network import LAN_DNS, Segment, ports
from test_runtime_apk import INSTALL, PREREQUISITES, inputs
from test_runtime_boot import PREPARE, STATIC_STANDBY, SYSTEM_DNS, VERIFY
from test_runtime_setup import stage_checks


def configure():
    # Keep the existing package and disable its own UCI rewrite/redirect.
    # Only the disposable guest's cloned disk sees these synthetic settings.
    script = r"""set -e
ubus wait_for network
test -x /usr/sbin/https-dns-proxy
/etc/init.d/https-dns-proxy stop
cp /tmp/ca.pem /etc/minos-ca.pem
chmod 644 /etc/minos-ca.pem
cat >/etc/config/https-dns-proxy <<'PROXY'
config main 'config'
 option dnsmasq_config_update '-'
 option heartbeat_domain '-'
 option force_dns '0'
 option notrack_dns '0'
 option force_http1 '1'
 option ca_certs_file '/etc/minos-ca.pem'
 option user 'nobody'
 option group 'nogroup'
 option listen_addr '127.0.0.1'
"""
    for i in range(3):
        script += f"""config https-dns-proxy
 option listen_port '{5053+i}'
 option resolver_url 'https://198.51.100.2:{18443+i}/dns-query'
 option bootstrap_dns '198.51.100.2'
"""
    return script + r"""PROXY
/etc/init.d/https-dns-proxy enable
uci -q delete dhcp.@dnsmasq[0].server || :
uci -q delete dhcp.@dnsmasq[0].resolvfile || :
uci set dhcp.@dnsmasq[0].noresolv='1'
for port in 5053 5054 5055; do
 uci add_list dhcp.@dnsmasq[0].server="127.0.0.1#$port"
done
uci add_list dhcp.@dnsmasq[0].server='/private.minos.test/'
uci commit dhcp
printf '\n192.0.2.21 private.minos.test\n' >>/etc/hosts
sha256sum /etc/config/dhcp /etc/config/https-dns-proxy /etc/hosts /etc/minos-ca.pem >/root/dns.before
"""


PROBE = r"""set -e
resolver_sample() {
 # Follow the host and jail chains independently. A guest-absolute symlink
 # under /proc/PID/root would otherwise resolve relative to the caller.
 for pid in host $(pidof ntpd || :); do
  prefix=
  if test "$pid" != host; then prefix=/proc/$pid/root; fi
  file=/etc/resolv.conf
  for step in 1 2 3 4 5; do
   target=$(readlink "$prefix$file" 2>/dev/null || :)
   inode=$(ls -id "$prefix$file" 2>/dev/null | awk '{print $1}')
   echo "SAMPLE resolver pid=$pid path=$file inode=$inode link=$target"
   case "$target" in
    '') awk '$1=="nameserver"{ print "SAMPLE nameserver " $2 }' "$prefix$file" 2>/dev/null || :; break;;
    /*) file=$target;;
    ../dev/*) file=/dev/${target#../dev/};;
    *) file=${file%/*}/$target;;
   esac
  done
 done
}
probe() {
 sha256sum -c /root/dns.before
 resolver_sample
 for i in $(seq 1 24); do
  if /tmp/minos-doh-control; then resolver_sample; return 0; fi
  if test "$i" = 4; then
   logread | grep -E 'dnsmasq.*(nameserver|rebind|private|upstream)' |tail -12 |sed 's/^/SAMPLE /'
  fi
  sleep 2
 done
 netstat -lnup | grep -E 'dnsmasq|https-dns-proxy' | sed 's/^/SAMPLE /'
 return 1
}
probe
"""


LOOPBACK = r"""
# Only the standalone fixture has a route to the synthetic time server.
uci set network.clock=route
uci set network.clock.interface='wan'
uci set network.clock.target='209.0.0.6/32'
uci set network.clock.gateway='198.51.100.2'
uci commit network
uci set dhcp.@dnsmasq[0].localuse=0
uci commit dhcp
sha256sum /etc/config/dhcp /etc/config/https-dns-proxy /etc/hosts /etc/minos-ca.pem >/root/dns.before
cat >/etc/init.d/loopback-fixture <<'EARLY'
#!/bin/sh /etc/rc.common
START=13
start() {
 dir=/tmp/resolv.conf.d
 ls -ldn "$dir" "$dir"/resolv.conf* >/tmp/early.before
 test "$(readlink "$dir/resolv.conf")" = resolv.conf.auto || return 1
 test "$(uci get dhcp.@dnsmasq[0].localuse)" = 0 || return 1
 test "$(uci get dhcp.@dnsmasq[0].domain)" = lan || return 1
 printf 'search lan\nnameserver 127.0.0.1\nnameserver ::1\n' >"$dir/fixture.next" || return 1
 chmod 644 "$dir/fixture.next" || return 1
 mv -f "$dir/fixture.next" "$dir/resolv.conf" || return 1
 ls -id "$dir/resolv.conf" >/tmp/early.resolver
}
EARLY
chmod 755 /etc/init.d/loopback-fixture
/etc/init.d/loopback-fixture enable
test -L /etc/rc.d/S13loopback-fixture
"""

STABLE = r"""
sed 's/^/SAMPLE before /' /tmp/early.before
ls -ldn /tmp/resolv.conf.d /tmp/resolv.conf.d/resolv.conf* | sed 's/^/SAMPLE after /'
test "$(ls -id /tmp/resolv.conf.d/resolv.conf)" = "$(cat /tmp/early.resolver)"
test "$(cat /etc/resolv.conf)" = "$(printf 'search lan\nnameserver 127.0.0.1\nnameserver ::1\n')"
grep -q '^nameserver 198\.51\.100\.2$' /tmp/resolv.conf.d/resolv.conf.auto
pidof ntpd >/dev/null
"""


ORIGINAL_DHCP = r"""
sed "/^$(printf '\t')option localuse '0'$/d" /etc/config/dhcp >/tmp/dhcp.compared
test "$(sha256sum </tmp/dhcp.compared)" = "$(sha256sum </root/dhcp.original)"
"""


PROXY_CYCLE = r"""
# Native restart is a procd reload with an unchanged instance definition.
# Check the daemon identities, then exercise actual loss in a separate cycle.
generation() {
 ids=$(/usr/bin/ucode -e "
  import { connect } from 'ubus';
  let name='https-dns-proxy', bus=connect();
  let instances=bus.call('service','list',{name:name})[name].instances;
  if (length(keys(instances)) != 3) exit(1);
  for (let k in keys(instances)) {
   let item=instances[k];
   if (!item.running || !(item.pid > 1)) exit(1);
   printf('%d\\n', item.pid);
  }
 ") || return 1
 test "$(printf '%s\n' "$ids" | sort -u)" = "$(pidof https-dns-proxy | tr ' ' '\n' | sort -u)" || return 1
 set -- $ids
 test "$#" -eq 3 && test "$1" != "$2" && test "$2" != "$3" && test "$1" != "$3" || return 1
 for pid in $(printf '%s\n' "$ids" | sort); do
  test "$(readlink /proc/$pid/exe)" = /usr/sbin/https-dns-proxy || return 1
  ticks=$(awk '{print $22}' "/proc/$pid/stat") || return 1
  test "$ticks" -gt 0 || return 1
  printf '%s-%s ' "$pid" "$ticks"
 done
}
before=$(generation)
echo "SAMPLE DNS before restart $before"
/etc/init.d/https-dns-proxy restart
/etc/init.d/dnsmasq restart
after_proxy_change
reloaded=$(generation)
echo "SAMPLE DNS native reload $reloaded"
test "$reloaded" = "$before"

/etc/init.d/https-dns-proxy stop
for i in $(seq 1 20); do
 if ! pidof https-dns-proxy >/dev/null; then break; fi
 sleep 1
done
if pidof https-dns-proxy >/dev/null; then exit 1; fi
echo 'SAMPLE DNS local proxy stopped'
/etc/init.d/https-dns-proxy start
after=
for i in $(seq 1 20); do
 if after=$(generation); then break; fi
 after=
 sleep 1
done
test -n "$after"
for identity in $after; do
 case " $before " in *" $identity "*) exit 1;; esac
done
echo "SAMPLE DNS replacement $after"
after_proxy_change
test "$(generation)" = "$after"
"""


def scripts(fixture, loopback=False):
    # Reuse the exact runtime network without the usual DoH package removal.
    _, network = STATIC_STANDBY.split(PREREQUISITES + SYSTEM_DNS + INSTALL +
                                       "\ntest -d /usr/share/xray\n")
    if fixture:
        setup = configure() + network.replace("option auto '0'", "option auto '1'")
        if loopback:
            setup += LOOPBACK
        setup += "sync\necho 'TEST=> prepared'\n"
        check = PROBE + "after_proxy_change() { probe; }\n" + PROXY_CYCLE
        if loopback:
            check += STABLE
    else:
        setup = configure() + PREREQUISITES + INSTALL + network
        setup += r"""
cp /etc/config/dhcp /root/dhcp.original
sed -i '1d' /root/dns.before
"""
        setup += "sync\necho 'TEST=> prepared'\n"
        # netifd starts the proxy on an interface event. Allow the same
        # bounded retry for transient admission as on a late dnsmasq boot.
        active = VERIFY.replace("no_observation)", "no_observation|resolver|topology)") + r"""
test "$(uci get dhcp.@dnsmasq[0].localuse)" = 0
test "$(cat /etc/resolv.conf)" = "$(printf 'search lan\nnameserver 127.0.0.1\nnameserver ::1\n')"
grep -q '^nameserver 198\.51\.100\.2$' /tmp/resolv.conf.d/resolv.conf.auto
""" + ORIGINAL_DHCP
        # A working DNS forwarder alone cannot prove Minos recovered. Read
        # current policy and kernel evidence after each fresh set of answers.
        check = "set -e\nverify_active() {\n" + active + r"""
owner=$(pidof minosd)
case "$owner" in ''|*[!0-9]*) exit 1 ;; esac
test "$(readlink /proc/$owner/exe)" = /usr/sbin/minosd
epoch=$(awk '{print $22}' "/proc/$owner/stat")
test "$epoch" -gt 0
echo "SAMPLE active Minos controller $owner-$epoch"
}
verify_active
""" + PROBE + r"""
after_proxy_change() {
 probe
 verify_active
}
""" + PROXY_CYCLE
    return setup, check + "sha256sum -c /root/dns.before\necho 'TEST=> doh'\n"


def check_dns(counts, rounds):
    direct = counts['direct']
    # Three individual proxies and both transports on both primary loopbacks.
    if (len(direct) != 3 or min(direct) < rounds or sum(direct) < rounds * 7
            or counts['tunnel'] != [0, 0, 0]
            or any(counts[k] for k in ('wrong', 'leaks', 'local', 'udp53', 'tcp53'))):
        raise RuntimeError("unexpected isolated WAN DNS activity", counts)


def main(kernel, image, *args, browser_action=None, lease_action=None):
    loopback = args == ('--loopback',)
    fixture = args == ('--fixture',) or loopback
    if not fixture and len(args) not in (2, 3):
        raise SystemExit("expected KERNEL IMAGE --fixture, --loopback or FEED KEY [CURL_REPO]")
    setup, check = scripts(fixture, loopback)
    if lease_action and not browser_action:
        raise ValueError("the lease scenario needs LuCI commissioning")
    files = [] if fixture else inputs(*args)
    with tempfile.TemporaryDirectory() as d, Segment('lan', d) as lan, Segment('wan', d) as wan:
        from test_arm_wire import control as wire_control
        print("SAMPLE passive WAN positive control", wire_control(wan), flush=True)
        control = Path(d) / 'minos-doh-control'
        subprocess.run(["rustc", "--edition", "2021", "--target", "aarch64-unknown-linux-musl",
                        "-C", "linker=rust-lld", "-C", "opt-level=s", "-C", "strip=symbols",
                        str(Path(__file__).with_name("doh_control.rs")), "-o", str(control)],
                       check=True, timeout=60)
        files.extend([(control, control.name), (Path(d) / 'ca.pem', 'ca.pem')])

        baseline = ntp = wire_base = None
        boot = -1

        @contextmanager
        def links():
            nonlocal baseline, ntp, wire_base, boot
            boot += 1
            protected = boot >= (1 if fixture else 2)
            # A new context starts while this disposable guest is powered off.
            # Exclude first-boot DNS before synthetic settings were installed.
            baseline = wan.request('dns')
            if protected and wire_base is None:
                wire_base = wan.request('wire')
            if loopback:
                ntp = wan.request('ntp')
            try:
                with ports(lan,wan) as link:
                    yield link
            finally:
                # The guest has exited or been killed before its port context
                # closes. Include the shutdown tail and every later cold boot.
                if protected:
                    verify_wire()

        def witness(_):
            if loopback:
                deadline = time.monotonic() + 90
                while True:
                    sample = wan.request('ntp')
                    if (sum(sample['doh']) > sum(ntp['doh']) and sample['requests'] > ntp['requests']
                            and sample['replies'] > ntp['replies'] and sample['bad'] == ntp['bad']):
                        print("SAMPLE NTP via DoH", sample, flush=True)
                        break
                    if time.monotonic() >= deadline:
                        raise RuntimeError("no NTP round trip after local DNS start", sample)
                    time.sleep(2)
            verify_wan()
            if not fixture:
                for action in LAN_DNS:
                    before = wan.request('dns')['direct']
                    public, local = lan.request(action)
                    print("SAMPLE LAN", action, public, local, flush=True)
                    index = ('209.0.0.11', '209.0.0.12', '209.0.0.13').index(public)
                    if local != '192.0.2.21' or wan.request('dns')['direct'][index] <= before[index]:
                        raise RuntimeError("no matching direct DoH evidence", action)
                verify_wan()

        def verify_wire():
            if wire_base is None:
                raise RuntimeError("protected WAN measurement was not started")
            wire = {key: value-wire_base[key] for key, value in wan.request('wire').items()}
            print("SAMPLE passive WAN", wire, flush=True)
            if wire['frames'] <= 0 or any(wire[key] for key in (
                    'udp4', 'tcp4', 'udp6', 'tcp6', 'fragment', 'malformed', 'dropped')):
                raise RuntimeError("plain DNS or incomplete passive WAN evidence", wire)

        def verify_wan():
            verify_wire()
            current = wan.request('dns')
            counts = {key: [a-b for a,b in zip(value,baseline[key])]
                      if isinstance(value,list) else value-baseline[key]
                      for key,value in current.items()}
            print("SAMPLE WAN DNS", counts, flush=True)
            if counts["udp53"] or counts["tcp53"]:
                print("SAMPLE plain DNS",wan.request("dns_plain_questions"),flush=True)
            check_dns(counts, 1 if lease_action and boot >= 3 else 3)

        checkpoint_action = None
        subsequent = [] if fixture else [(check, b'TEST=> doh')]
        if browser_action is None:
            review = (stage_checks(local_doh=[f"127.0.0.1:{port}" for port in (5053,5054,5055)]), b'TEST=> staged')
        else:
            if fixture:
                raise ValueError("browser setup requires the installed Minos guest")
            from test_runtime_setup import INITIAL
            review = (INITIAL + 'test "$result" = eligible\necho "TEST=> browser"\n', b'TEST=> browser')
            if lease_action:
                # The original byte comparison is for first activation only.
                # After the LuCI edit retain the actual committed DHCP file.
                first, restart, cold = lease_action.scripts(check)
                subsequent = [(first, b'TEST=> doh'), (cold, b'TEST=> doh')]
                script = Path(d) / 'lease-restart'
                script.write_text(restart)
                files.append((script, script.name))

            def checkpoint_action(index, proc):
                if index == 1:
                    browser_action(lan, proc)
                elif index == 2 and lease_action:
                    witness(proc)
                    before = wan.request('dns')['direct']
                    lease_action.apply(lan, proc)
                    # Check fresh upstream activity without resetting either
                    # leak baseline at the DHCP edit or controller restart.
                    after = wan.request('dns')['direct']
                    direct = [a-b for a, b in zip(after, before)]
                    if min(direct) < 1 or sum(direct) < 7:
                        raise RuntimeError("missing DoH activity after lease and restart", direct)
                    witness(proc)
        guest(kernel, image, setup, b'TEST=> prepared', files,
              recovery=(check, b'TEST=> doh') if fixture else review,
              subsequent=subsequent,
              port_factory=links, checkpoint_action=checkpoint_action, after=witness)


if __name__ == '__main__':
    main(*sys.argv[1:])
