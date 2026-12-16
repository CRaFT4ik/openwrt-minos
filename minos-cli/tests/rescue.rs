#![cfg(target_os = "linux")]
use std::process::Command;

#[test]
fn no_boot_no_grant_and_no_unguarded_watch() {
    let source = include_str!("../../openwrt/etc/init.d/minos-rescue");
    assert!(source.contains("START=13\n"));
    let cfg = include_str!("../../openwrt/etc/config/minos_rescue");
    assert!(cfg.contains("option enabled '0'"));
    // Substitute the fixed executable with a shell recorder, never a host
    // service. The real init script exposes no command override.
    let script = source.replace("/usr/sbin/minos-rescue", "record");
    let shim = r#"
config_load(){ test "$1" = minos_rescue; }
config_get(){ enabled=$mode; }
start(){ start_service; }
record(){ echo "$1"; return "$status"; }
procd_open_instance(){ echo "open $*"; }
procd_set_param(){ echo "$*"; }
procd_close_instance(){ echo close; }
"#;
    for (mode, action, status, ok, expected) in [
        ("0", "boot", "0", true, ""),
        ("1", "boot", "1", false, "early\n"),
        (
            "1",
            "boot",
            "0",
            true,
            "early\nopen guard\ncommand record watch\nrespawn 3600 5 5\nterm_timeout 10\nstderr 1\nclose\n",
        ),
        (
            "1",
            "start_service",
            "0",
            true,
            "open guard\ncommand record watch\nrespawn 3600 5 5\nterm_timeout 10\nstderr 1\nclose\n",
        ),
    ] {
        let body = format!("{shim}\n{script}\n{action}");
        let result = Command::new("/bin/sh")
            .env_clear()
            .env("mode", mode)
            .env("status", status)
            .args(["-c", &body])
            .output()
            .unwrap();
        assert_eq!(result.status.success(), ok);
        assert!(result.stderr.is_empty());
        assert_eq!(result.stdout, expected.as_bytes());
    }
}
