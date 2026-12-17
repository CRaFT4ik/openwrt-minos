use super::*;
use serde_json::{json, Value};
pub(super) const INPUT: &str = include_str!("../../../tests/support/passwall2.uci");
pub(super) fn capture(text: &str) -> (Vec<source::Raw>, Value) {
    let raw = source::parse(text.as_bytes()).unwrap();
    let mut exported = vec![];
    for (n, item) in raw.iter().enumerate() {
        let mut options = vec![];
        for (k, v) in item.options.iter().rev() {
            let value = match v {
                uci::Value::Scalar(s) => json!(s),
                uci::Value::List(l) => json!(l),
            };
            options.push(json!([k, value]));
        }
        let id = item.id.clone().unwrap_or_else(|| format!("cfg{n:06x}"));
        exported.push(json!([item.id.is_none(),{"kind":item.kind,"id":id,"options":options}]));
    }
    (raw, json!(exported))
}
fn assess(text: &str) -> Report {
    let (raw, export) = capture(text);
    let sections = source::sections(raw, &serde_json::to_vec(&export).unwrap()).unwrap();
    Report::inspect(u64::MAX, sections)
}
#[test]
fn compare_real_rows_without_supplying_runtime() {
    let (raw, export) = capture(INPUT);
    let mut s = source::sections(raw, &serde_json::to_vec(&export).unwrap()).unwrap();
    assert_eq!(s[0].id, "cfg000000");
    assert_eq!(s[5].get("remarks").unwrap(), "Private's test");
    assert_eq!(
        s[5].list("domain_list"),
        ["full:one.invalid", "domain:two.invalid"]
    );
    assert_eq!(s[5].list("ip_list"), ["192.0.2.3", "192.0.2.4"]);
    let r = assess(INPUT);
    assert_eq!((r.state, r.reason), (State::Observed, Reason::None));
    assert_eq!(
        (r.sections, r.mapped, r.profiles, r.nodes, r.rules),
        (7, 7, 1, 1, 1)
    );
    assert!(r.valid());
    let bytes = serde_json::to_string(&r).unwrap();
    for secret in [
        "Private",
        "cfg00",
        ".invalid",
        "192.0.",
        "peer",
        "url",
        "test_rule",
        "runtime",
    ] {
        assert!(!bytes.contains(secret));
    }
}
#[test]
fn unknown_options_and_sections_never_look_mapped() {
    let r = assess(&format!(
        "{INPUT}\n option unknown 'private'\nconfig another\n"
    ));
    assert_eq!(
        (r.state, r.reason, r.unknown, r.mapped),
        (State::Unsupported, Reason::Unknown, 2, 6)
    );
    let r = assess(&INPUT.replace("'socks'", "'vmess'"));
    assert_eq!(r.state, State::Unsupported);
    assert_eq!(r.nodes, 1);
    let r = assess("config nodes 'hidden'\n");
    assert_eq!(r.state, State::Invalid);
}
#[test]
fn reject_erased_duplicate_and_ambiguous_raw_data() {
    for (extra, err) in [
        ("option tls '1'", Duplicate),
        ("list tls '0'", Duplicate),
        ("option more 'open", Malformed),
        ("option foo 'x' extra", Malformed),
        ("option abc 'a'\0", Malformed),
    ] {
        assert_eq!(
            source::parse(format!("{INPUT}\n{extra}").as_bytes()).err(),
            Some(err)
        );
    }
    assert!(source::parse(b"").is_err());
    assert!(source::parse(b"option foo 'bar'").is_err());
}
#[test]
fn cursor_must_match_anonymous_order_and_values() {
    for n in 0..4 {
        let (raw, mut export) = capture(INPUT);
        match n {
            0 => export[0][0] = json!(false),
            1 => export.as_array_mut().unwrap().reverse(),
            2 => export[6][1]["options"][0][1] = json!("changed"),
            _ => export[5][1]["id"] = json!("different"),
        }
        assert!(source::sections(raw, &serde_json::to_vec(&export).unwrap()).is_err());
    }
}
mod snapshot {
    include!("../../../tests/support/snapshot.rs");
}

#[test]
fn full_import_counts_do_not_require_runtime() {
    let rows: Vec<uci::Row> =
        serde_json::from_value(snapshot::fixture()["sections"].take()).unwrap();
    let r = Report::inspect(7, uci::Snapshot::sections(rows).unwrap());
    assert_eq!(r.state, State::Observed, "{r:?}");
    assert_eq!(
        (
            r.nodes,
            r.profiles,
            r.rules,
            r.acls,
            r.listeners,
            r.subscriptions
        ),
        (8, 2, 11, 5, 1, 1)
    );
    assert!(r.valid());
    let sample = Sample {
        at: Duration::from_secs(2),
        report: r,
    };
    assert!(sample.fresh(7, Duration::from_secs(10)));
    assert!(!sample.fresh(7, Duration::from_secs(11)));
    assert!(!sample.fresh(8, Duration::from_secs(3)));
}
#[test]
fn reject_duplicate_cursor_key_and_impossible_wire_counts() {
    let (raw, mut export) = capture(INPUT);
    let opts = export[0][1]["options"].as_array_mut().unwrap();
    opts.push(opts[0].clone());
    assert_eq!(
        source::sections(raw, &serde_json::to_vec(&export).unwrap()).err(),
        Some(Duplicate)
    );
    let mut r = assess(INPUT);
    r.unknown = 1;
    assert!(!r.valid());
    r.unknown = 0;
    r.nodes = usize::MAX;
    assert!(!r.valid());
}
