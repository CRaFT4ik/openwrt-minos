"""Rehearse private proposal creation in a disposable ARM guest with no uplink.

Run as an ordinary Linux user. Arguments are the kernel, raw ext4 disk and
the aarch64-musl adoption integration-test executable. See docs/rehearsal.md.
"""
from pathlib import Path
import sys
import arm_guest


FIXTURE = Path(__file__).parent / "fixtures/shape/shape.uci"
SETUP = """set -e
ubus wait_for network
uci -q delete network.lan.ip6assign || :
uci set network.lan.ip6addr='2001:db8:1::1/64'
uci set network.wan.proto='static'
uci set network.wan.ipaddr='198.51.100.1'
uci set network.wan.netmask='255.255.255.0'
uci set network.wan.ip6addr='2001:db8:4::1/64'
uci -q delete network.wan6 || :
uci commit network
ubus call network reload
sleep 5
ip -6 addr flush dev br-lan scope global deprecated
ubus wait_for network
for i in $(seq 1 36); do
 if test -S /var/run/docker.sock && docker version >/tmp/ver 2>/tmp/err; then break; fi
 sleep 2
done
if ! grep -q Server /tmp/ver; then
 logread |grep -E 'dockerd|containerd' |tail -8 | sed 's/^/TEST=> /'
 exit 1
fi
grep Version /tmp/ver |sed 's/^/TEST=> /'
tar -cf /tmp/base.tar -C / bin/busybox lib/libgcc_s.so.1 lib/ld-musl-aarch64.so.1 lib/libc.so
docker import /tmp/base.tar minos-lab:local
docker network create -d bridge --subnet=172.18.0.0/16 -o com.docker.network.bridge.name=br-dkr-lan lab
docker network create -d bridge --subnet=172.19.0.0/16 -o com.docker.network.bridge.name=br-dkr-gw lab-protected
docker network create -d bridge --subnet=172.20.0.0/16 -o com.docker.network.bridge.name=br-dkr-gw-dir lab-direct
docker run -d --name test --network lab --ip=172.18.0.3 -p 18443:9443 -p 18120:18120/udp minos-lab:local /bin/busybox sleep 360
docker network connect lab-protected test
docker network connect lab-direct test
sleep 3

cp /tmp/shape.uci /etc/config/passwall2
/etc/init.d/passwall2 restart
sleep 4
netstat -lnpt |grep 1080
"""
GUEST = SETUP + """chmod 700 /tmp/check-arm
ip rule >/tmp/before.rules
nft list tables >/tmp/before.tables
pidof xray >/tmp/before.pids
/tmp/check-arm --ignored --nocapture > /tmp/confirm.log 2>&1 &
w=$!
for i in $(seq 1 85); do
 grep -q ADOPTION_READY /tmp/confirm.log && break
 kill -0 "$w" || { cat /tmp/confirm.log;exit 1; }
 sleep 1
done
grep ADOPTION_READY /tmp/confirm.log
sed -i 's/private-id/changed-id/' /etc/config/passwall2
touch /tmp/shape-changed
wait "$w" || { cat /tmp/confirm.log;exit 1; }
cat /tmp/confirm.log
grep -q '1 passed' /tmp/confirm.log
ip rule >/tmp/after.rules
nft list tables >/tmp/after.tables
pidof xray >/tmp/after.pids
for item in rules tables pids; do
 cmp "/tmp/before.$item" "/tmp/after.$item"
done
echo 'TEST=> adoption OK'
"""


def guest(kernel, image, script, checkpoint, files, *, recovery=None):
    arm_guest.guest(kernel, image, script, checkpoint, [(FIXTURE, "shape.uci"), *files],
                    recovery=recovery)


def main(kernel, image, test):
    guest(kernel, image, GUEST, b"TEST=> adoption OK", [(test, "check-arm")])
    print("PassWall2 proposal, consent and stale source checks passed")


if __name__ == "__main__":
    main(*sys.argv[1:])
