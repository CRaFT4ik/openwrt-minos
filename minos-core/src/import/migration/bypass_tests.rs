use super::*;
use serde_json::{json, Value};

fn saved(ports: &str) -> String {
    format!("{}\nconfig acl_rule 'one'\n option enabled '1'\n option interface 'br-secret'\n option dns_hosts_mode 'disable'\n option tcp_no_redir_ports '{ports}'\n option udp_no_redir_ports '{ports}'\n",tests::INPUT)
}
fn compare(text: &str, table: impl FnOnce() -> Option<Vec<u8>>) -> Report {
    let (raw, export) = tests::capture(text);
    let rows = source::sections(raw, &serde_json::to_vec(&export).unwrap()).unwrap();
    let r = Report::survey(
        7,
        rows,
        |_, _, _| (Routing::Missing, Sockets::Unavailable),
        table,
    );
    assert!(r.valid());
    r
}
#[test]
fn no_raw_data_and_no_runtime_execution_for_disabled_or_invalid_input() {
    let text = saved("53");
    let r = compare(&text, || None);
    assert_eq!(
        (r.enabled, r.expected_full, r.bypass),
        (1, 0, Bypass::Unavailable)
    );
    assert!(!serde_json::to_string(&r).unwrap().contains("secret"));
    for disabled in [
        text.replace("option acl_enable '1'", "option acl_enable '0'"),
        text.replace(
            "option enabled '1'\n option interface",
            "option enabled '0'\n option interface",
        ),
    ] {
        let r = compare(&disabled, || panic!());
        assert_eq!((r.enabled, r.bypass), (0, Bypass::None));
    }
    let r = compare(&saved("443"), || panic!());
    assert_eq!(r.bypass, Bypass::Unchecked);
    let mut r = compare(&saved("1:65535"), || Some(b"{}".to_vec()));
    assert_eq!((r.expected_full, r.bypass), (1, Bypass::Unsupported));
    r.bypass = Bypass::Matched;
    assert!(!r.valid());
    r.full = 1;
    assert!(r.valid());
    r.dns = 1;
    assert!(!r.valid());
    r.full = 0;
    assert!(!r.valid());
    r.bypass = Bypass::Different;
    assert!(r.valid());
    r.expected_full = 2;
    assert!(!r.valid());
}

fn fixture() -> Vec<Value> {
    // Reduced synthetic OpenWrt 26.12.1 capture, volatile entries removed.
    crate::firewall::decode(include_bytes!("tproxy.json")).unwrap()
}
fn run(text: &str, rows: Vec<Value>) -> Report {
    compare(text, || serde_json::to_vec(&json!({"nftables":rows})).ok())
}
fn ix(rows: &[Value], handle: u64) -> usize {
    rows.iter()
        .position(|v| v["rule"]["handle"] == handle)
        .unwrap()
}
#[test]
fn dns_prefix_followed_by_unconditional_returns_is_a_real_difference() {
    let full = run(&saved("1:65535"), fixture());
    assert_eq!(full.bypass, Bypass::Matched);
    let r = run(&saved("53"), fixture());
    assert_eq!(
        (r.enabled, r.expected_full, r.full, r.dns, r.bypass),
        (1, 0, 1, 0, Bypass::Different)
    );
    let mut dns = fixture();
    dns.remove(ix(&dns, 50));
    dns.remove(ix(&dns, 52));
    let r = run(&saved("53"), dns);
    assert_eq!((r.full, r.dns, r.bypass), (0, 1, Bypass::Matched));
    let mut partial = fixture();
    partial.remove(ix(&partial, 52));
    let r = run(&saved("1:65535"), partial);
    assert_eq!((r.full, r.dns, r.bypass), (0, 0, Bypass::Different));
}
#[test]
fn malformed_hooks_conflicting_order_and_partial_selectors_cannot_certify_returns() {
    for i in 0..18 {
        let mut nft = fixture();
        let full = ix(&nft, 50);
        let dns = ix(&nft, 49);
        let jump = ix(&nft, 32);
        match i {
            0 => nft[3]["chain"]["prio"] = json!(-150),
            1 => nft[3]["chain"]["hook"] = json!("output"),
            2 => nft[jump]["rule"]["expr"][2] = json!({"drop":null}),
            3 => nft[1]["table"]["flags"] = json!(["dormant"]),
            4 => nft[2]["chain"]["family"] = json!("ip6"),
            5 => nft[4]["chain"]["hook"] = json!("prerouting"),
            6 => nft[jump]["rule"]["expr"][1]["match"]["right"] = json!(17),
            7 => nft[full]["rule"]["expr"][1]["match"]["op"] = json!("!="),
            8 => nft[full]["rule"]["expr"][1]["match"]["right"] = json!("br-*"),
            9 => nft[full]["rule"]["expr"][1]["match"]["left"]["meta"]["key"] = json!("oifname"),
            10 => nft[full]["rule"]["expr"][3]["return"] = json!(true),
            11 => nft[full]["rule"]["expr"][2]["drop"] = Value::Null,
            12 => {
                nft[full]["rule"]["expr"][0]["match"]["left"]["payload"]["protocol"] = json!("ip6")
            }
            13 => nft.swap(dns, dns + 1),
            14 => {
                nft.remove(dns);
            }
            15 => nft[full]["rule"]["expr"]
                .as_array_mut()
                .unwrap()
                .insert(0, json!({"jump":{"target":"PSW2_RULE"}})),
            16 => {
                let mut rule = nft[full].clone();
                rule["rule"]["handle"] = json!(511);
                rule["rule"]["expr"][3] = json!({"jump":{"target":"PSW2_RULE"}});
                nft.insert(full, rule);
            }
            _ => nft[full]["rule"]["expr"][1]["match"]["right"] = json!("br-different"),
        }
        let report = run(&saved("1:65535"), nft);
        assert_eq!(report.full, 0, "case {i}");
        assert_ne!(report.bypass, Bypass::Matched);
    }
}
#[test]
#[ignore = "explicit offline synthetic nft JSON fixture"]
fn offline() {
    let dir = std::path::PathBuf::from(std::env::var_os("MINOS_TEST_BYPASS").unwrap());
    let text = format!(
        "{}{}",
        saved("53").replace("br-secret", "br-dkr-lan"),
        saved("1:65535")[tests::INPUT.len()..]
            .replace("br-secret", "br-dkr-gw-dir")
            .replace("'one'", "'two'")
    );
    let wrong = compare(&text, || std::fs::read(dir.join("nft2.json")).ok());
    assert_eq!(
        (wrong.full, wrong.dns, wrong.bypass),
        (0, 0, Bypass::Unsupported)
    );
    let r = compare(&text, || std::fs::read(dir.join("nft3.json")).ok());
    assert_eq!(
        (r.enabled, r.expected_full, r.full, r.dns, r.bypass),
        (2, 1, 2, 0, Bypass::Different)
    );
}

#[test]
fn same_counts_on_the_wrong_bridges_are_still_different() {
    let mut rows = fixture();
    for handle in [48, 49, 44, 46] {
        let mut row = rows[ix(&rows, handle)].clone();
        let index = ix(&rows, handle);
        row["rule"]["handle"] = json!(handle + 100);
        let text = serde_json::to_string(&row)
            .unwrap()
            .replace("br-secret", "br-other");
        rows.insert(index, serde_json::from_str(&text).unwrap());
    }
    let text = format!(
        "{}{}",
        saved("53"),
        saved("1:65535")[tests::INPUT.len()..]
            .replace("br-secret", "br-other")
            .replace("'one'", "'two'")
    );
    let r = run(&text, rows);
    assert_eq!(
        (r.enabled, r.expected_full, r.full, r.dns, r.bypass),
        (2, 1, 1, 1, Bypass::Different)
    );
}

#[test]
fn reject_extra_metadata_object_or_ambiguous_named_return() {
    let mut rows = fixture();
    rows[0]["chain"] = json!({"hook":"prerouting"});
    assert_eq!(run(&saved("1:65535"), rows).bypass, Bypass::Unsupported);
    let mut rows = fixture();
    for handle in [50, 52] {
        let i = ix(&rows, handle);
        rows[i]["rule"]["expr"][1]["match"]["right"] = json!({"set":["br-secret"]});
    }
    assert_eq!(run(&saved("53"), rows).bypass, Bypass::Unsupported);
}

#[test]
fn dns_only_requires_known_default_processing_after_both_returns() {
    for case in 0..5 {
        let mut rows = fixture();
        for h in [50, 52] {
            let i = ix(&rows, h);
            if case == 0 {
                rows[i]["rule"]["expr"].as_array_mut().unwrap().remove(1);
            } else {
                rows.remove(i);
            }
        }
        let i = ix(&rows, 68);
        match case {
            1 => rows.truncate(ix(&rows, 60)),
            2 => rows[i]["rule"]["expr"][3]["tproxy"]["port"] = json!(8888),
            3 => {
                let pos = rows
                    .iter()
                    .position(|row| row["rule"]["chain"] == "PSW2_RULE")
                    .unwrap();
                rows.remove(pos);
            }
            4 => rows[i]["rule"]["expr"][3] = json!({"return":null}),
            _ => (),
        }
        let r = run(&saved("53"), rows);
        assert_eq!(
            (r.bypass, r.full, r.dns),
            (Bypass::Unsupported, 0, 0),
            "case {case}"
        );
    }
}
