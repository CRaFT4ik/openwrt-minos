"""Build signed Minos packages with a passive controller and rescue disabled."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess as sp
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TARGET = "aarch64-unknown-linux-musl"
ARCH = "aarch64_generic"
APK = os.environ.get("APK", "apk")
ASSETS = ("access.js", "adoption.js", "overview.css", "overview.js", "profiles.js", "routes.js", "sources.js", "setup.js", "trial.js")


def run(*args):
    return sp.check_output(args, cwd=ROOT, stdin=sp.DEVNULL, text=True)


def compile_release():
    args = ["cargo", "build", "--release", "--locked", "--offline", "--target", TARGET,
            "-p", "minos-cli", "--no-default-features", "--bins", "--message-format=json"]
    products = {}
    version = None
    for line in run(*args).splitlines():
        event = json.loads(line)
        if event["reason"] != "compiler-artifact":
            continue
        if "isolated-rescue" in event["features"]:
            raise ValueError("isolated feature in package build")
        if event["executable"]:
            name = event["target"]["name"]
            path = Path(event["executable"])
            with path.open("rb") as f:
                header = f.read(20)
            if (header[:6] != b"\x7fELF\x02\x01" or header[18:20] != b"\xb7\x00"
                    or path.is_symlink() or path.name != name):
                raise ValueError("unexpected binary architecture or path")
            products[name] = path
            version = event["package_id"].rsplit("#", 1)[-1].rsplit("@", 1)[-1]
    if set(products) != {"minos-cli", "minosd", "minos-rpcd", "minos-rescue"}:
        raise ValueError("unexpected binary set")
    if not version or not all(n.isdigit() for n in version.split(".")):
        raise ValueError("unknown CLI version")
    return products, version


def manifest(bins, version):
    files = ROOT / "openwrt"
    ui = ROOT / "luci-app-minos"
    acl = "usr/share/rpcd/acl.d/minos.json"
    menu = "usr/share/luci/menu.d/luci-app-minos.json"
    core = [
        (bins["minosd"], "usr/sbin/minosd", 0o755),
        (bins["minos-rescue"], "usr/sbin/minos-rescue", 0o755),
        (bins["minos-rpcd"], "usr/libexec/rpcd/minos", 0o755),
        (files / "etc/init.d/minos", "etc/init.d/minos", 0o755),
        (files / "etc/config/minos", "etc/config/minos", 0o600),
        (files / "etc/init.d/minos-rescue", "etc/init.d/minos-rescue", 0o755),
        (files / "etc/config/minos_rescue", "etc/config/minos_rescue", 0o600),
        (files / "lib/upgrade/keep.d/minos", "lib/upgrade/keep.d/minos", 0o644),
        (files / acl, acl, 0o644),
    ]
    content = [(ui / "root" / menu, menu, 0o644)]
    for name in [*("minos/" + f for f in ASSETS), "view/minos/overview.js"]:
        path = "luci-static/resources/" + name
        content.append((ui / "htdocs" / path, "www/" + path, 0o644))
    dep = f"minos-core={version}"
    return [
        ("minos-core", ARCH, "libc libgcc1 rpcd firewall4 ip-full kmod-nft-socket kmod-nft-tproxy ca-bundle curl ucode-mod-uci ucode-mod-ubus", core),
        ("minos-cli", ARCH, "libc libgcc1 " + dep, [(bins["minos-cli"], "usr/bin/minos-cli", 0o755)]),
        ("luci-app-minos", "noarch", "luci-base " + dep, content),
    ]


def engine_digest(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("expected trusted Xray executable")
    with path.open("rb") as binary:
        header = binary.read(64)
        if (len(header) != 64 or header[:6] != b"\x7fELF\x02\x01"
                or header[16:18] not in (b"\x02\0", b"\x03\0") or header[18:20] != b"\xb7\0"):
            raise ValueError("expected ARM64 Xray")
        binary.seek(0)
        digest = hashlib.sha256()
        for chunk in iter(lambda: binary.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build(opt):
    dest = opt.out.absolute()
    if dest.exists() or dest.is_symlink() or opt.revision < 1:
        raise ValueError("use a new destination and a positive revision")
    if not opt.sign_key.is_file() or opt.sign_key.stat().st_mode & 0o077:
        raise ValueError("private signing key must be owner-only")
    approved = engine_digest(opt.xray)
    bins, release = compile_release()
    version = f"{release}-r{opt.revision}"
    signing = ["--sign-key", opt.sign_key.resolve()]
    trust = ["--keys-dir", opt.keys_dir.resolve()]
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        feed = Path(tmp) / "feed"
        feed.mkdir()
        packages = []
        for name, arch, depends, files in manifest(bins, version):
            stage = Path(tmp) / name
            scripts = []
            if name == "minos-core":
                pin = Path(tmp) / "xray.sha256"
                pin.write_text(approved + "\n", encoding="ascii")
                files.append((pin, "usr/share/minos/xray.sha256", 0o644))
                (stage / "usr/share/xray").mkdir(parents=True)
                scripts = ["--script", f"post-install:{ROOT / 'openwrt/post-install'}"]
            for source, rel, mode in files:
                if not stat.S_ISREG(source.lstat().st_mode):
                    raise ValueError(f"invalid package input {rel}")
                target = stage / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
                target.chmod(mode)
            for path in stage.rglob("*"):
                if path.is_dir():
                    path.chmod(0o755)
            package = feed / f"{name}-{version}.apk"
            run("unshare", "--user", "--map-root-user", "--", APK, "mkpkg", *signing, "-I", "name:" + name, "-I", "version:" + version,
                "-I", "arch:" + arch, "-I", "depends:" + depends,
                "-I", "description:Minos for OpenWrt", *scripts, "--files", stage, "-o", package)
            metadata = run(APK, *trust, "adbdump", package)
            owners = [line.split(": ")[1] for line in metadata.splitlines()
                      if line.strip().startswith(("user:", "group:"))]
            if set(owners) != {"root"}:
                raise ValueError(f"invalid archive ownership in {name}")
            packages.append(package)
        run(APK, *trust, "verify", *packages)
        index = feed / "packages.adb"
        run(APK, *trust, "mkndx", *signing, "-o", index, *packages)
        run(APK, *trust, "verify", index)
        feed.rename(dest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--sign-key", required=True, type=Path)
    parser.add_argument("--xray", required=True, type=Path, help="trusted Xray executable for the target image")
    parser.add_argument("--keys-dir", required=True, type=Path)
    parser.add_argument("--revision", required=True, type=int)
    build(parser.parse_args())
