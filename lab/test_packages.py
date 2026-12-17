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
    def test_pending_journal_runs_before_disabled_uci_and_never_starts_after_error(self):
        source = (ROOT / "openwrt/etc/init.d/minos-rescue").read_text()
        with tempfile.TemporaryDirectory() as tmp:
            script = source.replace("/etc/minos/", "./").replace("/usr/sbin/minos-rescue", "invoke")
            script += """
config_load() { return 0; }
config_get() { enabled=$ENABLED; }
invoke() { echo "$1"; return "$CODE"; }
start() { echo watch; }
boot
"""
            for marker, enabled, code, expected, rc in [
                (None, 0, 0, [], 0),
                (None, 1, 0, ["early","watch"], 0),
                ("first-install", 0, 0, ["early","watch"], 0),
                ("first-install", 0, 1, ["early"], 1),
                (".first-install.writing", 0, 0, ["discard"], 0),
            ]:
                path = Path(tmp) / marker if marker else None
                if path:
                    path.touch()
                result = sp.run(["sh", "-c", script], cwd=tmp, capture_output=True,
                                env={"CODE":str(code),"ENABLED":str(enabled)},text=True,timeout=3)
                if path:
                    path.unlink()
                self.assertEqual((result.returncode,result.stdout.splitlines()),(rc,expected),result.stderr)

    def test_controller_bootstrap_is_one_shot_and_cannot_enable_rescue(self):
        source = (ROOT / "openwrt/post-install").read_text()
        # All paths and service actions are confined to the synthetic tree.
        self.assertNotIn("/etc/init.d/minos-rescue", source)
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            script = source.replace("/etc/minos", "./state").replace(
                "/usr/sbin/minosd", "init_state").replace("/etc/init.d/minos", "controller")
            script = script.replace("/etc/init.d/rpcd", "refresh")
            commands = """
uci() {
 case "$1 $2" in
  '-q changes') echo "$pending"; return 0;;
  'set minos.main.enabled=1') echo configure; return 0;;
  'commit minos') echo commit; return 0;;
 esac
 case "$3" in
  minos_rescue.main.enabled) echo "$rescue";;
  minos.main.enabled) echo "$enabled";;
  *) exit 1;;
 esac
 [ "$bad" != "$3" ]
}
init_state() {
 [ "$1" = --initialize ] || exit 1
 echo init
 [ "$fail" = 0 ] || exit 1
 mkdir state
}
controller() { echo "$1"; }
refresh() { [ "$1" = reload ] && echo refresh; }
"""
            def invoke(enabled="0", rescue="0", image="", fail="0", bad="", pending="", ok=True):
                result = sp.run(["sh", "-c", commands + script], cwd=base,
                                env=dict(PATH="/usr/bin:/bin", IPKG_INSTROOT=image,
                                         rescue=rescue, enabled=enabled, fail=fail, bad=bad, pending=pending),
                                capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode == 0, ok, result.stderr)
                return result.stdout.splitlines()

            self.assertEqual(invoke(image="/build"), [])
            self.assertEqual(invoke(rescue="1", ok=False), [])
            self.assertEqual(invoke(enabled="1", ok=False), [])
            self.assertEqual(invoke(bad="minos.main.enabled", ok=False), [])
            self.assertEqual(invoke(bad="minos_rescue.main.enabled", ok=False), [])
            self.assertEqual(invoke(pending="unsaved", ok=False), [])
            self.assertEqual(invoke(fail="1", ok=False), ["init"])
            state = base / "state"
            state.symlink_to(base)
            self.assertEqual(invoke(ok=False), [])
            state.unlink()
            self.assertEqual(invoke(), ["init", "configure", "commit", "enable", "start", "refresh"])
            self.assertEqual(invoke(), [])

    def test_invalid_engine_never_yields_a_pin(self):
        import runpy
        digest = runpy.run_path(str(ROOT / "openwrt/build.py"))["engine_digest"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "xray"
            for content in [b"", b"not ELF", b"\x7fELF\x02\x01" + bytes(58)]:
                path.write_bytes(content)
                with self.assertRaises(ValueError):
                    digest(path)
            link = path.with_suffix(".link")
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                digest(link)

    def test_native_keep_list_is_packaged_without_admin_config(self):
        import runpy
        manifest = runpy.run_path(str(ROOT / "openwrt/build.py"))["manifest"]
        bins = dict.fromkeys(["minosd", "minos-cli", "minos-rpcd", "minos-rescue"], Path("unused"))
        packages = manifest(bins, "0.1.0-r1")
        for name, _, _, files in packages:
            paths = {dest: (path, mode) for path, dest, mode in files}
            self.assertNotIn("etc/sysupgrade.conf", paths)
            keep = "lib/upgrade/keep.d/minos"
            if name == "minos-core":
                self.assertIn(keep, paths)
                source, mode = paths[keep]
                self.assertEqual(mode, 0o644)
                self.assertEqual(source.read_bytes(), b"/etc/config/minos\n/etc/config/minos_rescue\n/etc/minos/\n")
                self.assertFalse(any(p.startswith("etc/minos/") for p in paths))
                self.assertEqual(paths["usr/sbin/minos-rescue"][1], 0o755)
                self.assertEqual(paths["etc/init.d/minos-rescue"][1], 0o755)
                rescue, mode = paths["etc/config/minos_rescue"]
                self.assertEqual(mode, 0o600)
                self.assertIn("enabled '0'", rescue.read_text())
                self.assertNotIn("isolated", rescue.read_text())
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
            engine = Path(os.environ["MINOS_TEST_XRAY"])
            build = ["python3", "openwrt/build.py", "--sign-key", key, "--keys-dir", keys, "--xray", engine]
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
                "-I", "provides:libc libgcc1 rpcd luci-base firewall4 ip-full kmod-nft-socket kmod-nft-tproxy ca-bundle ucode-mod-uci ucode-mod-ubus",
                "-o", providers)
            install = [*db, "--initdb", "--repository", home / "one/packages.adb",
                       "add", providers, "minos-cli", "luci-app-minos"]
            # The health probe executes curl. libcurl alone cannot satisfy it.
            run(*install, fail=True)
            curl = home / "curl-1-r1.apk"
            run(APK, "mkpkg", "--sign-key", key, "--files", empty,
                "-I", "name:curl", "-I", "version:1-r1", "-I", "arch:" + ARCH,
                "-o", curl)
            run(*install, curl)
            cfg = root / "etc/config/minos"
            keep = root / "lib/upgrade/keep.d/minos"
            self.assertEqual(keep.read_text().splitlines(), ["/etc/config/minos", "/etc/config/minos_rescue", "/etc/minos/"])
            self.assertEqual(cfg.stat().st_mode & 0o777, 0o600)
            self.assertIn("enabled '0'", cfg.read_text())
            self.assertTrue((root / "usr/share/xray").is_dir())
            import hashlib
            self.assertEqual((root / "usr/share/minos/xray.sha256").read_text(),
                             hashlib.sha256(engine.read_bytes()).hexdigest() + "\n")
            rescue = root / "etc/config/minos_rescue"
            self.assertIn("enabled '0'", rescue.read_text())
            self.assertFalse((root / "etc/minos/runtime.json").exists())
            self.assertFalse((root / "etc/rc.d/S95minos").exists())
            self.assertFalse((root / "usr/sbin/minos-live-guest").exists())
            for f in ("usr/sbin/minosd", "usr/bin/minos-cli", "usr/libexec/rpcd/minos", "etc/init.d/minos"):
                self.assertEqual((root / f).stat().st_mode & 0o777, 0o755)
            for source in (ROOT / "luci-app-minos/htdocs").rglob("*"):
                if source.is_file():
                    self.assertEqual(source.read_bytes(), (root / "www" / source.relative_to(ROOT / "luci-app-minos/htdocs")).read_bytes())
            cfg.write_text("config service 'main'\n\toption enabled '1'\n")
            rescue.write_text("config rescue 'main'\n\toption enabled '1'\n")
            state = root / "etc/minos/selection"
            state.parent.mkdir(exist_ok=True)
            state.write_bytes(b"persist")
            run(*db, "add", home / "two/minos-core-0.1.0-r2.apk", fail=True)
            run(*db, "add", *sorted((home / "two").glob("*.apk")))
            self.assertIn("enabled '1'", cfg.read_text())
            self.assertIn("enabled '1'", rescue.read_text())
            self.assertEqual(state.read_bytes(), b"persist")
            self.assertEqual(keep.read_bytes(), (ROOT / "openwrt/lib/upgrade/keep.d/minos").read_bytes())
            self.assertIn("minos-core-0.1.0-r2", run(*apk, "--root", root, "list", "--installed"))

            # APK may replace an unedited old default even when it preserves
            # administrator edits. Install that default from its own package.
            previous = home / "previous"
            previous_cfg = previous / "etc/config/minos"
            previous_cfg.parent.mkdir(parents=True)
            previous_cfg.write_bytes(b"config service 'main'\n\toption enabled '0'\n")
            previous_cfg.chmod(0o600)
            old_core = home / "minos-core-0.1.0-r1.apk"
            run(APK, "mkpkg", "--sign-key", key, "--files", previous,
                "-I", "name:minos-core", "-I", "version:0.1.0-r1", "-I", "arch:" + ARCH,
                "-o", old_core)
            old_root = home / "old-root"
            old_root.mkdir()
            old_db = [old_root if arg == root else arg for arg in db]
            run(*old_db, "--initdb", "add", providers, old_core)
            installed = old_root / "etc/config/minos"
            self.assertEqual(installed.read_bytes(), previous_cfg.read_bytes())
            run(*old_db, "add", home / "two/minos-core-0.1.0-r2.apk", fail=True)
            self.assertEqual(installed.read_bytes(), previous_cfg.read_bytes())
            run(*old_db, "add", curl, home / "two/minos-core-0.1.0-r2.apk")
            self.assertEqual(installed.read_bytes(), previous_cfg.read_bytes())
            self.assertFalse((old_root / "etc/minos/runtime-new").exists())


if __name__ == "__main__":
    unittest.main()
