#![cfg(target_os = "linux")]
use serde_json::{json, Value};
use std::{
    io::Write,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

fn invoke(args: &[&str], input: &[u8], success: bool) -> Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_minos-rpcd"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !input.is_empty() {
        let _ = child.stdin.take().unwrap().write_all(input);
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.stderr.is_empty());
    assert_eq!(out.status.success(), success);
    if !success {
        assert!(out.stdout.is_empty());
        return Value::Null;
    }
    assert!(out.stdout.len() < 2048);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains("private") && !text.contains("ab12cd34"));
    serde_json::from_str(&text).unwrap()
}

#[test]
fn rpcd_methods_are_fixed_and_acl_is_separate() {
    let write = json!({"tab":"String","payload":"String"});
    let list = invoke(&["list"], b"", true);
    assert_eq!(
        list,
        json!({"status":{},"setup":{},"setup_review":write,"setup_poll":write,"setup_cancel":write,"setup_confirm":write,"setup_finish":write,"events":{},"site":{},"resolver":{},"recovery":{},"migration":{},"jobs":{"payload":"String"},"catalog":{"payload":"String"},"review":write,"submit":write,"reconnect":write,"cancel":write,"propose":write,"proposal":write,"approve":write,"discard":write,"trial_ready":write,"trial_start":write,"trial_poll":write,"trial_finish":write,"trial_cancel":write})
    );
    let acl: Value = serde_json::from_str(include_str!(
        "../../openwrt/usr/share/rpcd/acl.d/minos.json"
    ))
    .unwrap();
    assert_eq!(acl.as_object().unwrap().len(), 4);
    for (group, section, methods) in [
        (
            "minos-read",
            "read",
            vec![
                "status",
                "setup",
                "events",
                "site",
                "resolver",
                "recovery",
                "migration",
                "jobs",
                "catalog",
            ],
        ),
        (
            "minos-owner",
            "write",
            vec![
                "setup_review",
                "setup_poll",
                "setup_cancel",
                "setup_confirm",
                "setup_finish",
            ],
        ),
        (
            "minos-edit",
            "write",
            vec!["review", "cancel", "propose", "proposal", "discard"],
        ),
        (
            "minos-apply",
            "write",
            vec![
                "submit",
                "reconnect",
                "approve",
                "trial_ready",
                "trial_start",
                "trial_poll",
                "trial_finish",
                "trial_cancel",
            ],
        ),
    ] {
        assert_eq!(acl[group].as_object().unwrap().len(), 2);
        assert!(acl[group]["description"].is_string());
        assert_eq!(acl[group][section], json!({"ubus":{"minos":methods}}));
    }
    for args in [
        vec![],
        vec!["list", "status"],
        vec!["call"],
        vec!["call", "shell"],
        vec!["call", "review", "private"],
        vec!["call", "prepare"],
        vec!["call", "setup_write"],
    ] {
        invoke(&args, b"", false);
    }
}
#[test]
fn rpcd_rejects_spoofing_and_malformed_boundaries() {
    let editor = "ab12cd34".repeat(4);
    let valid = json!({"tab":editor,"ubus_rpc_session":editor,"payload":"{}"});
    for (method, p) in [
        ("events", r#"{"payload":"{}"}"#),
        ("events", r#"{"tab":"private"}"#),
        ("events", r#"{"code":"private"}"#),
        ("setup", r#"{"payload":"{}"}"#),
        ("setup", r#"{"approve":true}"#),
        ("setup", r#"{"tab":"private"}"#),
        ("site", r#"{"payload":"{}"}"#),
        ("site", r#"{"command":"private"}"#),
        ("site", r#"{"tab":"private"}"#),
        ("resolver", r#"{"tab":"private"}"#),
        ("resolver", r#"{"payload":"{}"}"#),
        ("resolver", r#"{"domain":"private.invalid"}"#),
        ("recovery", r#"{"payload":"{}"}"#),
        ("recovery", r#"{"tab":"private"}"#),
        (
            "reconnect",
            r#"{"editor":"private","payload":"{}","tab":"private"}"#,
        ),
        ("migration", r#"{"payload":"{}"}"#),
        ("migration", r#"{"tab":"private"}"#),
        ("migration", r#"{"path":"private"}"#),
        ("jobs", "{}"),
        ("jobs", r#"{"tab":"private","payload":"{}"}"#),
        ("catalog", "{}"),
        ("catalog", r#"{"tab":"private","payload":"{}"}"#),
        ("catalog", r#"{"payload":null}"#),
        ("status", "[]"),
        ("status", r#"{"editor":"private"}"#),
        (
            "review",
            r#"{"tab":"private","tab":"private","payload":"{}"}"#,
        ),
        (
            "submit",
            r#"{"editor":"private","payload":"{}","tab":"private"}"#,
        ),
        ("cancel", r#"{"payload":{"private":0}}"#),
        ("status", r#"{} {}"#),
        (
            "review",
            r#"{"ubus_rpc_session":null,"tab":"private","payload":"{}"}"#,
        ),
    ] {
        assert_eq!(
            invoke(&["call", method], p.as_bytes(), true),
            json!({"error":"malformed"})
        );
    }
    assert_eq!(
        invoke(&["call", "review"], &[b'x'; 9000], true),
        json!({"error":"malformed"})
    );
    for m in [
        "setup_review",
        "setup_poll",
        "setup_cancel",
        "setup_confirm",
        "setup_finish",
        "review",
        "submit",
        "cancel",
        "reconnect",
        "propose",
        "proposal",
        "approve",
        "discard",
        "trial_ready",
        "trial_start",
        "trial_poll",
        "trial_finish",
        "trial_cancel",
    ] {
        for missing in ["ubus_rpc_session", "tab"] {
            let mut v = valid.clone();
            v.as_object_mut().unwrap().remove(missing);
            assert_eq!(
                invoke(&["call", m], v.to_string().as_bytes(), true),
                json!({"error":"denied"})
            );
        }
    }
}
#[test]
fn slow_input_times_out_and_no_argv_overrides() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_minos-rpcd"))
        .args(["call", "submit"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"{").unwrap();
    let at = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if at.elapsed() > Duration::from_secs(3) {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("stalled input")
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let result = child.wait_with_output().unwrap();
    assert!(result.stderr.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stdout).unwrap(),
        json!({"error":"unavailable"})
    );
    let out = Command::new(env!("CARGO_BIN_EXE_minosd"))
        .arg("--lab")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty() && out.stderr.is_empty());
}

#[test]
fn init_only_registers_fixed_instance_after_explicit_commissioning() {
    let config = include_str!("../../openwrt/etc/config/minos");
    assert_eq!(
        config.split_whitespace().collect::<Vec<_>>(),
        ["config", "service", "'main'", "option", "enabled", "'0'"]
    );
    let shim = r#"
 set -eu
 config_load(){ test "$1" = minos; }
 config_get(){ test "$1" = enabled && test "$2" = main && test "$3" = enabled && test "$4" = 0; enabled=$setting; }
 procd_open_instance(){ printf 'open %s\n' "$*"; }
 procd_set_param(){ printf 'param %s\n' "$*"; }
 procd_close_instance(){ echo close; }
 . ../openwrt/etc/init.d/minos
 start_service
 "#;
    for mode in ["0", "yes", "1"] {
        let out = Command::new("/bin/sh")
            .env_clear()
            .env("setting", mode)
            .args(["-c", shim])
            .output()
            .unwrap();
        assert!(out.status.success() && out.stderr.is_empty());
        let expected = if mode == "1" {
            "open controller\nparam command /usr/sbin/minosd\nparam respawn 3600 5 5\nparam term_timeout 120\nparam stderr 1\nclose\n"
        } else {
            ""
        };
        assert_eq!(out.stdout, expected.as_bytes());
    }
}
