"""Offline static-bridge ARM rehearsal with three real https-dns-proxy listeners.

Run with KERNEL IMAGE --fixture for just OpenWrt, or KERNEL IMAGE FEED KEY
[CURL_REPO] for signed Minos activation. Both require the isolated arm_network
dependencies, MINOS_TOOLS and the Rust aarch64-unknown-linux-musl target.
"""
from contextlib import contextmanager
from pathlib import Path
import subprocess
import sys
import tempfile

from arm_guest import guest
from arm_network import Segment, ports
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
probe() {
 sha256sum -c /root/dns.before
 for i in $(seq 1 24); do
  if /tmp/minos-doh-control; then return 0; fi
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


def scripts(fixture):
    # Reuse the exact runtime network without the usual DoH package removal.
    _, network = STATIC_STANDBY.split(PREREQUISITES + SYSTEM_DNS + INSTALL +
                                       "\ntest -d /usr/share/xray\n")
    if fixture:
        setup = configure() + network.replace("option auto '0'", "option auto '1'")
        setup += "sync\necho 'TEST=> prepared'\n"
        check = PROBE + r"""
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
probe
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
probe
test "$(generation)" = "$after"
"""
    else:
        setup = configure() + PREREQUISITES + INSTALL + network
        setup += "sync\necho 'TEST=> prepared'\n"
        # netifd starts the proxy on an interface event. Allow the same
        # bounded retry for transient admission as on a late dnsmasq boot.
        check = VERIFY.replace("no_observation)", "no_observation|resolver|topology)") + PROBE
    return setup, check + "sha256sum -c /root/dns.before\necho 'TEST=> doh'\n"


def check_dns(counts, rounds):
    direct = counts['direct']
    if (len(direct) != 3 or min(direct) < rounds or sum(direct) < rounds * 5
            or counts['tunnel'] != [0, 0, 0]
            or any(counts[k] for k in ('wrong', 'leaks', 'local', 'udp53', 'tcp53'))):
        raise RuntimeError("unexpected isolated WAN DNS activity", counts)


def main(kernel, image, *args):
    fixture = args == ('--fixture',)
    if not fixture and len(args) not in (2, 3):
        raise SystemExit("expected KERNEL IMAGE --fixture or KERNEL IMAGE FEED KEY [CURL_REPO]")
    setup, check = scripts(fixture)
    files = [] if fixture else inputs(*args)
    with tempfile.TemporaryDirectory() as d, Segment('lan', d) as lan, Segment('wan', d) as wan:
        control = Path(d) / 'minos-doh-control'
        subprocess.run(["rustc", "--edition", "2021", "--target", "aarch64-unknown-linux-musl",
                        "-C", "linker=rust-lld", "-C", "opt-level=s", "-C", "strip=symbols",
                        str(Path(__file__).with_name("doh_control.rs")), "-o", str(control)],
                       check=True, timeout=60)
        files.extend([(control, control.name), (Path(d) / 'ca.pem', 'ca.pem')])

        baseline = None

        @contextmanager
        def links():
            nonlocal baseline
            # A new context starts while this disposable guest is powered off.
            # Exclude first-boot DNS before synthetic settings were installed.
            baseline = wan.request('dns')
            with ports(lan,wan) as link:
                yield link

        def witness(_):
            current = wan.request('dns')
            counts = {key: [a-b for a,b in zip(value,baseline[key])]
                      if isinstance(value,list) else value-baseline[key]
                      for key,value in current.items()}
            print("SAMPLE WAN DNS", counts, flush=True)
            if counts["udp53"] or counts["tcp53"]:
                print("SAMPLE plain DNS",wan.request("dns_plain_questions"),flush=True)
            check_dns(counts, 3 if fixture else 1)

        review = (stage_checks(local_doh=[f"127.0.0.1:{port}" for port in (5053,5054,5055)]), b'TEST=> staged')
        guest(kernel, image, setup, b'TEST=> prepared', files,
              recovery=(check, b'TEST=> doh') if fixture else review,
              subsequent=[] if fixture else [(check, b'TEST=> doh')],
              port_factory=links, after=witness)


if __name__ == '__main__':
    main(*sys.argv[1:])
