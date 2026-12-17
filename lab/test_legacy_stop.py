"""Characterize the packaged PassWall2 lifecycle in a disposable ARM VM only."""
import sys
from test_adoption import SETUP, guest

PROBE = r"""
mkdir -p /etc/crontabs
printf '%s\n' '# unrelated fixture' '# keep /etc/init.d/passwall2_server status' >> /etc/crontabs/root
sleep 906s &
foreign=$!
sleep 900 &
control=$!
snapshot() {
 phase=$1
 for key in passwall2 dhcp firewall network; do
   uci export "$key" >"/tmp/$phase.$key"
 done
 cp /etc/crontabs/root "/tmp/$phase.cron"
 ip -4 rule >"/tmp/$phase.v4"
 ip -6 rule >"/tmp/$phase.v6"
 echo "SAMPLE $phase xray=$(pidof xray | wc -w) proxies=$(netstat -lnpt |grep -cE ':1080[012] +.*LISTEN.*xray') dnsmasq=$(pidof dnsmasq)"
 echo "SAMPLE $phase rules4=$(grep -c 50005732 /tmp/$phase.v4) rules6=$(grep -c 50005732 /tmp/$phase.v6) nft=$(nft list tables |grep -c 'inet passwall2$')"
 echo "SAMPLE $phase cron_neighbor=$(grep -c passwall2_server /etc/crontabs/root) cron_control=$(grep -c 'unrelated fixture' /etc/crontabs/root)"
 if kill -0 "$foreign" 2>/dev/null; then echo "SAMPLE $phase unrelated=alive"; else echo "SAMPLE $phase unrelated=gone"; fi
 kill -0 "$control"
 grep -q 'unrelated fixture' /etc/crontabs/root
 test "$(docker inspect -f '{{.State.Running}}' test)" = true
 if test "$phase" != before; then
   for key in passwall2 dhcp firewall network cron v4 v6; do
     if ! cmp -s "/tmp/before.$key" "/tmp/$phase.$key"; then echo "SAMPLE $phase differs=$key"; fi
   done
 fi
}
snapshot before
kill -0 "$foreign"
pidof xray
/etc/init.d/passwall2 stop
sleep 3
snapshot stopped
if pidof xray; then exit 1; fi
/etc/init.d/passwall2 start
sleep 5
snapshot restarted
pidof xray
for port in 10800 10801 10802; do
 netstat -lnpt |grep -E ":$port +.*LISTEN.*xray"
done
echo 'TEST=> legacy observed'
"""

if __name__ == "__main__":
    guest(*sys.argv[1:], SETUP + PROBE, b"TEST=> legacy observed", [])
