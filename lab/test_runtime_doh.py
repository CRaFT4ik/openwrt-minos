"""Offline static-bridge ARM rehearsal with three real https-dns-proxy listeners.

Run with KERNEL IMAGE --fixture for just OpenWrt, or KERNEL IMAGE FEED KEY
[CURL_REPO] for signed Minos activation. Both require the isolated arm_network
dependencies, MINOS_TOOLS and the Rust aarch64-unknown-linux-musl target.
"""
from functools import partial
from pathlib import Path
import subprocess
import sys
import tempfile

from arm_guest import guest
from arm_network import Segment, ports
from test_runtime_apk import INSTALL, PREREQUISITES, inputs
from test_runtime_boot import PREPARE, STATIC_STANDBY, SYSTEM_DNS, VERIFY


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
before=$(pidof https-dns-proxy)
/etc/init.d/https-dns-proxy restart
/etc/init.d/dnsmasq restart
probe
test "$(pidof https-dns-proxy)" != "$before"
"""
    else:
        _, activate = PREPARE.split(STATIC_STANDBY)
        prefix, suffix = activate.split('"exclusive":true,')
        setup = (configure() + PREREQUISITES + INSTALL + network + prefix +
                 '"exclusive":true,"local_doh":["127.0.0.1:5053","127.0.0.1:5054","127.0.0.1:5055"],'
                 + suffix)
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

        def witness(_):
            counts = wan.request('dns')
            print("SAMPLE WAN DNS", counts, flush=True)
            check_dns(counts, 2 if fixture else 1)

        guest(kernel, image, setup, b'TEST=> prepared', files, recovery=(check, b'TEST=> doh'),
              port_factory=partial(ports, lan, wan), after=witness)


if __name__ == '__main__':
    main(*sys.argv[1:])
