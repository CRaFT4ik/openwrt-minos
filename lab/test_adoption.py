"""Rehearse private proposal creation in a disposable ARM guest with no uplink.

Run as an ordinary Linux user. Arguments are the kernel, raw ext4 disk and
the aarch64-musl adoption integration-test executable. See docs/rehearsal.md.
"""
import os
from pathlib import Path
import secrets
import select
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time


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


def until(proc, marker, seconds):
    deadline = time.monotonic() + seconds
    data = b""
    while time.monotonic() < deadline:
        if not select.select([proc.stdout], [], [], 0.5)[0]:
            continue
        chunk = os.read(proc.stdout.fileno(), 65536)
        if not chunk:
            break
        data = (data + chunk)[-65536:]
        if marker in data:
            return data.splitlines()
    raise RuntimeError("guest did not reach checkpoint", marker, data[-1024:])


def exercise(proc, checkpoint=b"TEST=> adoption OK", *, interrupt=False):
    until(proc, b"entered forwarding state", 240)
    proc.stdin.write(b"\n")
    proc.stdin.flush()
    until(proc, b"root@OpenWrt:", 45)
    # The marker must appear as output on a separate line, never as
    # part of a command echoed by the serial console.
    marker = secrets.token_hex(16)
    command = ("tar -xf /dev/vdb -C /tmp && sh /tmp/verify && echo VERIFY_OK || echo VERIFY_FAILED\n"
               f"echo {marker}\n")
    proc.stdin.write(command.encode())
    proc.stdin.flush()
    log = until(proc, b"\n" + marker.encode(), 540)
    for line in log:
        if line.startswith(b"SAMPLE "):
            print(line.decode("ascii", "replace"), flush=True)
    if b"VERIFY_OK" not in log or checkpoint not in log:
        raise RuntimeError("guest verification failed", log[-18:])
    if interrupt:
        # Abrupt loss of the whole guest, including its controller and RAM.
        proc.kill()
        proc.wait()
        return
    proc.stdin.write(b"poweroff\n")
    proc.stdin.flush()
    if proc.wait(timeout=90):
        raise RuntimeError("unclean guest exit")


def guest(kernel, image, script, checkpoint, files, *, recovery=None, fixture=FIXTURE):
    if os.geteuid() == 0:
        raise SystemExit("Run QEMU unprivileged")
    with tempfile.TemporaryDirectory() as work:
        disk = Path(work) / "test.tar"
        if "," in image or "," in str(disk):
            raise ValueError("commas in QEMU disk paths are unsupported")
        boots = [(script, checkpoint)]
        drive = f"file={image},format=raw,if=virtio,snapshot=on"
        if recovery is not None:
            # Only a new, private copy may be mounted writable across boots.
            clone = Path(work) / "disposable.img"
            shutil.copyfile(image, clone)
            drive = f"file={clone},format=raw,if=virtio"
            boots.append(recovery)
        # Two independent virtual hubs with no other ports or host backend.
        network = []
        for i in range(2):
            network.extend(["-netdev", f"hubport,id=dev{i},hubid={i}",
                            "-device", f"virtio-net-pci,netdev=dev{i},romfile="])
        cmd = [os.environ.get("QEMU_ARM64", "qemu-system-aarch64"), "-M", "virt",
               "-cpu", "cortex-a53", "-smp", "2", "-m", "1024", "-accel", "tcg",
               "-nographic", "-vga", "none", "-no-reboot", *network, "-kernel", kernel,
               "-append", "console=ttyAMA0 root=/dev/vda rootwait rw",
               "-drive", drive,
               "-drive", f"file={disk},format=raw,if=virtio,readonly=on"]
        if os.environ.get("QEMU_DATADIR"):
            cmd.extend(["-L", os.environ["QEMU_DATADIR"]])
        for index, (body, marker) in enumerate(boots):
            stage = Path(work) / "verify"
            stage.write_text(body)
            with tarfile.open(disk, "w", format=tarfile.USTAR_FORMAT) as pack:
                inputs = [(fixture, "shape.uci")] if fixture is not None else []
                for path, dest in [*inputs, *files, (stage, "verify")]:
                    if not Path(path).is_file() or Path(path).is_symlink():
                        raise ValueError("expected regular file", path)
                    pack.add(path, arcname=dest)
            with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT) as proc:
                try:
                    exercise(proc, marker, interrupt=index + 1 < len(boots))
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()


def main(kernel, image, test):
    guest(kernel, image, GUEST, b"TEST=> adoption OK", [(test, "check-arm")])
    print("PassWall2 proposal, consent and stale source checks passed")


if __name__ == "__main__":
    main(*sys.argv[1:])
