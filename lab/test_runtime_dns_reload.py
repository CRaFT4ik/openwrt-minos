"""Verify Minos after a no-op OpenWrt dnsmasq reload on a private ARM disk.

Arguments and CURL_REPO are the same as for test_runtime_boot.py.
"""
import sys

from arm_guest import guest
from test_runtime_boot import PREPARE, VERIFY, inputs


RELOAD = r"""
daemon() {
 for p in $(pidof dnsmasq); do
  if test "$(readlink /proc/$p/exe)" = /usr/sbin/dnsmasq; then
   awk '{print $1, $22}' "/proc/$p/stat"
  fi
 done
}
set -- /var/etc/dnsmasq.conf.*
test "$#" = 1
conf=$1
identity=$(daemon)
set -- $identity
test "$#" = 2
test "$1" -gt 1
test "$2" -gt 0
jail=/proc/$1/root$conf
inode() {
 # This OpenWrt image has BusyBox ls without a stat applet.
 expected=$2
 row=$(ls -lid "$1") || return 1
 set -- $row
 test "$#" -ge 7 || return 1
 case "$1" in ''|*[!0-9]*) return 1 ;; esac
 test "$1" -gt 0 && test "$3" = "$expected" || return 1
 echo "$1"
}
old=$(inode "$conf" 1)
if mounted=$(inode "$jail" 1); then
 test "$mounted" = "$old"
 echo 'SAMPLE initial generated file linked'
else
 mounted=$(inode "$jail" 0)
 test "$mounted" != "$old"
 echo 'SAMPLE initial generated file already detached'
fi
before=$(sha256sum <"$conf")
test "$(sha256sum <"$jail")" = "$before"
/etc/init.d/dnsmasq reload
# Wait out the five-second observation cache before requesting live evidence.
sleep 7
detached() {
 test "$(daemon)" = "$identity"
 current=$(inode "$conf" 1)
 test "$current" != "$old"
 test "$current" != "$mounted"
 test "$(inode "$jail" 0)" = "$mounted"
 test "$(sha256sum <"$conf")" = "$before"
 test "$(sha256sum <"$jail")" = "$before"
}
detached
echo 'SAMPLE same dnsmasq process, detached identical generated file'
"""


def main(kernel, image, feed, key):
    check = VERIFY + RELOAD + VERIFY + "\ndetached\necho 'TEST=> reload verified'\n"
    guest(kernel, image, PREPARE, b"TEST=> prepared", inputs(feed, key),
          recovery=(check, b"TEST=> reload verified"))


if __name__ == "__main__":
    main(*sys.argv[1:])
