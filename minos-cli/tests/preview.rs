use minos_core::model::Document;
use serde_json::Value;
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

const SAMPLE: &str = include_str!("preview.json");
const PREVIEW: &str = "import passwall2 --preview";

fn run(args: &str, input: &str, success: bool) -> String {
    let temp = std::env::temp_dir().join(format!(
        "minos-cli-{}-{}",
        std::process::id(),
        std::thread::current().name().unwrap()
    ));
    fs::create_dir(&temp).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_minos-cli"))
        .current_dir(&temp)
        .args(args.split_whitespace())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    fs::remove_dir(temp).expect("working directory must remain empty");
    assert!(out.stderr.is_empty());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains("private") && !text.contains("resolver.invalid"));
    assert_eq!(out.status.success(), success, "{text}");
    text
}

#[test]
fn test_good_preview() {
    let data: Value =
        serde_json::from_str(&run("import passwall2 --preview --json", SAMPLE, true)).unwrap();
    assert_eq!(data["policy"]["kill_switch"], true);
    assert!(data["preview"]["differences"]
        .as_array()
        .unwrap()
        .contains(&Value::from("dns_path")));
    let text = run(PREVIEW, SAMPLE, true);
    assert!(text.contains("dns_path") && text.contains("kill_switch=true"));
}
#[test]
fn blocked_preview() {
    let bad = SAMPLE.replace("\"fallback\": \"s\"", "\"fallback\": \"_direct\"");
    let data: Value =
        serde_json::from_str(&run("import passwall2 --preview --json", &bad, false)).unwrap();
    assert_eq!(
        data["preview"]["unsupported"][0]["reason"],
        "runtime_default_or_order"
    );
    assert!(data["policy"].is_null());
    assert!(run(PREVIEW, &bad, false).contains("runtime_default_or_order"));
}

#[test]
fn check_requires_unique_host_names_within_each_dns_profile() {
    let mut doc = serde_json::to_value(Document::default()).unwrap();
    doc["dns"][0]["hosts"] = serde_json::json!([
        {"domain": "one.invalid", "addresses": ["192.0.2.1", "2001:db8::1"]}
    ]);
    let mut other = doc["dns"][0].clone();
    other["id"] = "other".into();
    other["hosts"] = serde_json::json!([
        {"domain": "ONE.invalid", "addresses": ["192.0.2.99"]}
    ]);
    doc["dns"].as_array_mut().unwrap().push(other);
    run("check --json", &doc.to_string(), true);

    let duplicate = doc["dns"][0]["hosts"][0].clone();
    doc["dns"][1]["hosts"]
        .as_array_mut()
        .unwrap()
        .push(duplicate);
    let data: Value = serde_json::from_str(&run("check --json", &doc.to_string(), false)).unwrap();
    assert!(data["policy"].is_null());
    assert_eq!(data["issues"][0]["field"], "dns.hosts");
    assert_eq!(data["issues"][0]["index"], 1);
    assert_eq!(data["issues"][0]["code"], "duplicate");
}

#[test]
fn test_invalid_exit() {
    let mut doc = Document {
        kill_switch: false,
        ..Document::default()
    };
    let valid = serde_json::to_string(&doc).unwrap();
    assert!(run("check", &valid, true).contains("kill_switch=false"));
    let duplicate = valid.replacen('{', "{\"kill_switch\":true,", 1);
    assert!(run("check", &duplicate, false).contains("malformed"));
    doc.version = 2;
    let invalid = serde_json::to_string(&doc).unwrap();
    assert!(run("check", &invalid, false).contains("unsupported"));
    let data: Value = serde_json::from_str(&run("check --json", &invalid, false)).unwrap();
    assert_eq!(data["issues"][0]["code"], "unsupported");
    assert!(run("import passwall2 --apply", "", false).contains("usage"));
}

#[test]
fn test_oversize_stdin() {
    let valid = serde_json::to_string(&Document::default()).unwrap();
    let padded = valid.clone() + &" ".repeat(4 * 1024 * 1024 - valid.len());
    run("check", &padded, true);
    assert!(run("check", &(padded + " "), false).contains("limit"));
}
#[test]
fn test_secret_absent_from_stderr() {
    for args in ["check", "import passwall2 --preview --json"] {
        for input in ["{\"private-pw\":1}", &format!("{SAMPLE} private-pw")] {
            assert!(run(args, input, false).contains("malformed"));
        }
    }
}
