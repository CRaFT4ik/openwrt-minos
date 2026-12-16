"""Offline integration with OpenWrt apk-tools. No root, external repos or persistent keys."""
import os
from pathlib import Path
import subprocess as sp
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
APK = os.environ.get("APK")
ARCH = "aarch64_generic"


def run(*args, fail=False):
    p = sp.run(args, cwd=ROOT, stdin=sp.DEVNULL, capture_output=True, text=True, timeout=420)
    if (p.returncode == 0) == fail:
        raise AssertionError(f"{args[0]} rc={p.returncode}: {p.stdout[-500:]} {p.stderr[-900:]}")
    return p.stdout


class UpgradeFiles(unittest.TestCase):
    def test_native_keep_list_is_packaged_without_admin_config(self):
        import runpy
        manifest = runpy.run_path(str(ROOT / "openwrt/build.py"))["manifest"]
        bins = dict.fromkeys(["minosd", "minos-cli", "minos-rpcd"], Path("unused"))
        packages = manifest(bins, "0.1.0-r1")
        for name, _, _, files in packages:
            paths = {dest: (path, mode) for path, dest, mode in files}
            self.assertNotIn("etc/sysupgrade.conf", paths)
            keep = "lib/upgrade/keep.d/minos"
            if name == "minos-core":
                self.assertIn(keep, paths)
                source, mode = paths[keep]
                self.assertEqual(mode, 0o644)
                self.assertEqual(source.read_bytes(), b"/etc/config/minos\n/etc/minos/\n")
            else:
                self.assertNotIn(keep, paths)


@unittest.skipUnless(APK, "set APK to the OpenWrt ImageBuilder apk executable and configure musl cross compilation")
class Feed(unittest.TestCase):
    def test_signed_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            root, keys = home / "root", home / "keys"
            root.mkdir()
            keys.mkdir()
            key = home / "private.pem"
            run("openssl", "genrsa", "-out", key, "2048")
            run("openssl", "pkey", "-in", key, "-pubout", "-out", keys / "test.pem")
            apk = [APK, "--no-network", "--keys-dir", keys, "--arch", ARCH]
            build = ["python3", "openwrt/build.py", "--sign-key", key, "--keys-dir", keys]
            run(*build, "--revision", "0", "--out", home / "denied", fail=True)
            self.assertFalse((home / "denied").exists())
            run(*build, "--revision", "1", "--out", home / "one")
            run(*build, "--revision", "2", "--out", home / "two")
            pkg = home / "one/minos-core-0.1.0-r1.apk"
            for package in (home / "one").glob("*.apk"):
                dump = run(APK, "--keys-dir", keys, "adbdump", package)
                owners = [line.split(": ")[1] for line in dump.splitlines()
                          if line.strip().startswith(("user:", "group:"))]
                self.assertEqual(set(owners), {"root"})
                self.assertNotIn("isolated", dump)
                self.assertNotIn("live-guest", dump)
            corrupted = home / "bad.apk"
            data = bytearray(pkg.read_bytes())
            data[-17] ^= 16
            corrupted.write_bytes(data)
            run(*apk, "verify", corrupted, fail=True)
            db = [*apk, "--usermode", "--root-tmpfs=no", "--root", root, "--repositories-file", "/dev/null", "--no-scripts"]
            run(*db, "--initdb", "add", *sorted((home / "one").glob("*.apk")), fail=True)
            # Only dependency providers are simulated. The Minos packages and
            # package database, signatures and upgrade operations are real.
            empty = home / "empty"
            empty.mkdir()
            providers = home / "platform-1-r1.apk"
            run(APK, "mkpkg", "--sign-key", key, "--files", empty,
                "-I", "name:platform", "-I", "version:1-r1", "-I", "arch:" + ARCH,
                "-I", "provides:libc libgcc1 rpcd luci-base firewall4 ip-full kmod-nft-socket kmod-nft-tproxy ca-bundle ucode-mod-uci",
                "-o", providers)
            run(*db, "--initdb", "--repository", home / "one/packages.adb",
                "add", providers, "minos-cli", "luci-app-minos")
            cfg = root / "etc/config/minos"
            keep = root / "lib/upgrade/keep.d/minos"
            self.assertEqual(keep.read_text().splitlines(), ["/etc/config/minos", "/etc/minos/"])
            self.assertEqual(cfg.stat().st_mode & 0o777, 0o600)
            self.assertIn("enabled '0'", cfg.read_text())
            self.assertFalse((root / "etc/rc.d/S95minos").exists())
            self.assertFalse((root / "usr/sbin/minos-live-guest").exists())
            for f in ("usr/sbin/minosd", "usr/bin/minos-cli", "usr/libexec/rpcd/minos", "etc/init.d/minos"):
                self.assertEqual((root / f).stat().st_mode & 0o777, 0o755)
            for source in (ROOT / "luci-app-minos/htdocs").rglob("*"):
                if source.is_file():
                    self.assertEqual(source.read_bytes(), (root / "www" / source.relative_to(ROOT / "luci-app-minos/htdocs")).read_bytes())
            cfg.write_text("config service 'main'\n\toption enabled '1'\n")
            state = root / "etc/minos/selection"
            state.parent.mkdir(exist_ok=True)
            state.write_bytes(b"persist")
            run(*db, "add", home / "two/minos-core-0.1.0-r2.apk", fail=True)
            run(*db, "add", *sorted((home / "two").glob("*.apk")))
            self.assertIn("enabled '1'", cfg.read_text())
            self.assertEqual(state.read_bytes(), b"persist")
            self.assertEqual(keep.read_bytes(), (ROOT / "openwrt/lib/upgrade/keep.d/minos").read_bytes())
            self.assertIn("minos-core-0.1.0-r2", run(*apk, "--root", root, "list", "--installed"))


if __name__ == "__main__":
    unittest.main()
