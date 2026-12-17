"""Disposable ARM OpenWrt guests with two disconnected network segments."""
from contextlib import ExitStack, contextmanager
from functools import partial
import os
import socket
from threading import Thread
from pathlib import Path
import secrets
import select
import shutil
import subprocess
import tarfile
import tempfile
import time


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


def exercise(proc, checkpoint, *, interrupt=False, after=None):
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
    if (log.count(b"VERIFY_OK") != 1 or b"VERIFY_FAILED" in log
            or log.count(checkpoint) != 1 or log.index(checkpoint) >= log.index(b"VERIFY_OK")):
        raise RuntimeError("guest verification failed", log[-18:])
    if after is not None:
        after(proc)
    if interrupt:
        # Abrupt loss of the whole guest, including its controller and RAM.
        proc.kill()
        proc.wait()
        return
    proc.stdin.write(b"poweroff\n")
    proc.stdin.flush()
    if proc.wait(timeout=90):
        raise RuntimeError("unclean guest exit")


def discard_frames(peer):
    try:
        while peer.recv(65536):
            pass
    except ConnectionResetError:
        pass


@contextmanager
def isolated_ports():
    # Empty hubs stall virtio TX. Each NIC gets a separate anonymous Unix
    # socket with a receive-only sink. No bridge, IP socket or host interface.
    with ExitStack() as stack:
        args, fds = [], []
        for i in range(2):
            nic, peer = socket.socketpair()
            stack.callback(peer.close)
            worker = Thread(target=discard_frames, args=(peer,), daemon=True)
            worker.start()
            stack.callback(worker.join, 2)
            stack.callback(nic.close)
            fds.append(nic.fileno())
            args.extend(["-netdev", f"socket,id=dev{i},fd={nic.fileno()}",
                         "-device", f"virtio-net-pci,netdev=dev{i},romfile="])
        yield args, fds


def guest(kernel, image, script, checkpoint, files, *, recovery=None, subsequent=(),
          port_factory=isolated_ports, after=None, checkpoint_action=None):
    if os.geteuid() == 0:
        raise SystemExit("Run QEMU unprivileged")
    with tempfile.TemporaryDirectory() as work:
        disk = Path(work) / "test.tar"
        if "," in image or "," in str(disk):
            raise ValueError("commas in QEMU disk paths are unsupported")
        boots = [(script, checkpoint)]
        if subsequent and recovery is None:
            raise ValueError("additional boots require a disposable persistent disk")
        drive = f"file={image},format=raw,if=virtio,snapshot=on"
        if recovery is not None:
            # Only a new, private copy may be mounted writable across boots.
            clone = Path(work) / "disposable.img"
            shutil.copyfile(image, clone)
            drive = f"file={clone},format=raw,if=virtio"
            boots.append(recovery)
            boots.extend(subsequent)
        cmd = [os.environ.get("QEMU_ARM64", "qemu-system-aarch64"), "-M", "virt",
               "-cpu", "cortex-a53", "-smp", "2", "-m", "1024", "-accel", "tcg",
               "-nographic", "-vga", "none", "-no-reboot", "-kernel", kernel,
               "-append", "console=ttyAMA0 root=/dev/vda rootwait rw",
               "-drive", drive,
               "-drive", f"file={disk},format=raw,if=virtio,readonly=on"]
        if os.environ.get("QEMU_DATADIR"):
            cmd.extend(["-L", os.environ["QEMU_DATADIR"]])
        for index, (body, marker) in enumerate(boots):
            stage = Path(work) / "verify"
            stage.write_text(body)
            with tarfile.open(disk, "w", format=tarfile.USTAR_FORMAT) as pack:
                for path, dest in [*files, (stage, "verify")]:
                    if not Path(path).is_file() or Path(path).is_symlink():
                        raise ValueError("expected regular file", path)
                    pack.add(path, arcname=dest)
            with port_factory() as (network, fds), subprocess.Popen(
                    [*cmd, *network], pass_fds=fds, stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
                try:
                    interrupt = index + 1 < len(boots)
                    callback = None if interrupt else after
                    if interrupt and checkpoint_action is not None:
                        callback = partial(checkpoint_action, index)
                    exercise(proc, marker, interrupt=interrupt, after=callback)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
