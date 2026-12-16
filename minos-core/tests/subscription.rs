use minos_core::{
    model::{Route, Schedule, Subscription, Weekday},
    subscription::{parse, Error},
};

fn sub(mode: u8) -> Subscription {
    Subscription {
        id: "test".into(),
        url: "https://private.invalid/feed".into(),
        hwid: None,
        user_agent: None,
        schedule: Schedule {
            check: false,
            automatic: false,
            weekday: Weekday::Daily,
            hour: 0,
            minute: 0,
            route: Route::Direct,
        },
        filter_mode: mode,
        include: vec!["|Allow|🇳🇱||".into()],
        exclude: vec!["Ban|.*".into()],
    }
}
const LINK:&str="vless://12345678-1234-1234-1234-123456789abc@host.invalid:443?security=reality&type=tcp&encryption=none&flow=xtls-rprx-vision&sni=front.invalid&fp=chrome&pbk=hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo&sid=01af&spx=%2Fpath%3Fa%3D1%26b%3D2";
const BASE64:&str="dmxlc3M6Ly8xMjM0NTY3OC0xMjM0LTEyMzQtMTIzNC0xMjM0NTY3ODlhYmNAaG9zdC5pbnZhbGlkOjQ0Mz9zZWN1cml0eT1yZWFsaXR5JnR5cGU9dGNwJmVuY3J5cHRpb249bm9uZSZmbG93PXh0bHMtcnByeC12aXNpb24mc25pPWZyb250LmludmFsaWQmZnA9Y2hyb21lJnBiaz1oU0R3Q1lrd3AxUjBpMzNjdEQ3M1dnMl9PZzBtT0JyMDY2U3BqcXFiVG1vJnNpZD0wMWFmJnNweD0lMkZwYXRoJTNGYSUzRDElMjZiJTNEMiN48J+nqg==";

#[test]
fn raw_ipv6_and_escaped_values() {
    let v6 = LINK
        .replace("host.invalid", "[2001:db8::1]")
        .replace("type=tcp", "type=raw")
        .replace("fp=chrome", "fp=firefox&headerType=none&allowInsecure=0");
    let list = format!("{LINK}#name%20one\r\n{v6}#%F0%9F%87%B3%F0%9F%87%B1\r\n");
    let f = parse(&sub(0), list.as_bytes()).unwrap();
    assert_eq!(f.len(), 2);
    for marker in ["host", "name", "db8", "12345678", "hSDwCY", "443"] {
        assert!(!format!("{f:?}").contains(marker));
    }
    assert_eq!(parse(&sub(2), list.as_bytes()).unwrap().len(), 1);
}

#[test]
fn strict_base64() {
    for s in [BASE64.to_string(), BASE64.replace('+', "-")] {
        for b in [&s[..], s.trim_end_matches('=')] {
            assert_eq!(parse(&sub(0), b.as_bytes()).unwrap().len(), 1);
        }
    }
    for bad in [
        BASE64.replace("qg==", "qh=="),
        BASE64.replace("==", "="),
        BASE64.replace("==", "==="),
        BASE64.replace("qg==", "q"),
        BASE64.replace("qg==", "_g=="),
        BASE64.replace("qg==", "==qg"),
        BASE64.replace("MTI", "M T"),
    ] {
        assert!(parse(&sub(0), bad.as_bytes()).is_err());
    }
}

#[test]
fn reject_partial_unknown_and_ambiguous_feeds() {
    let s = sub(1);
    for body in [
        "",
        "\r\n",
        "vless://",
        "not-a-feed",
        "vmess://hidden",
        "vless://secret%00",
    ] {
        assert_eq!(parse(&s, body.as_bytes()).unwrap_err(), Error::Invalid);
    }
    for (from, to) in [
        ("type=tcp", "type=ws"),
        ("type=tcp", "type=tcp&type=raw"),
        ("fp=chrome", "fingerprint=chrome&fp=chrome"),
        ("security=reality", "security=tls"),
        ("encryption=none", "encryption=auto"),
        ("xtls-rprx-vision", "xtls-rprx-vision-udp443"),
        ("&fp=chrome", ""),
        ("&sni=front.invalid", ""),
        ("fp=chrome", "fp=unknown"),
        ("sid=01af", "sid=000"),
        ("sid=01af", "sid=01af&allowInsecure=1"),
        ("sid=01af", "sid=01af&unknown=1"),
        ("sid=01af", "sid=01af&%73id=00"),
        ("host.invalid", "2001:db8::1"),
        ("host.invalid", "[::ffff:192.0.2.1]"),
        ("host.invalid", "[::1%25lo]"),
        ("host.invalid", "host.invalid@other.invalid"),
        ("host.invalid", "001.2.3.4"),
        ("host.invalid", "bad..host"),
        (":443", ":0"),
        (":443", ":65536"),
        (":443", ":+443"),
        ("12345678", "1234567z"),
        ("Tmo&", "Tmp&"),
        ("2_Og", "2/Og"),
        ("spx=%2F", "spx=bad"),
        ("spx=%2F", "spx=%0A"),
        ("spx=%2F", "spx=%"),
        ("spx=%2F", "spx=%FF"),
        ("spx=%2F", "spx=%00"),
        ("spx=%2F", "spx=%QZ"),
    ] {
        let bad = format!(
            "{}#Ban\n{}",
            LINK.replace(from, to),
            LINK.replace(":443", ":8443")
        );
        assert!(parse(&s, bad.as_bytes()).is_err(), "mutation {from}");
    }
    for tail in [
        "#NULL",
        "#%",
        " #%00",
        "#%FF",
        "#%0d",
        "#%00",
        "#x#y",
        "\n\n",
        "\r",
        "\nvless://",
        "\ninvalid",
    ] {
        assert!(parse(&s, format!("{LINK}{tail}").as_bytes()).is_err());
    }
    let zero = LINK.replace(
        "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo",
        &"A".repeat(43),
    );
    assert!(parse(&s, zero.as_bytes()).is_err());
    for (a, b) in [
        ("host.invalid", "HOST.INVALID"),
        ("[2001:db8::1]", "[2001:DB8:0::1]"),
    ] {
        let list = format!(
            "{}#Ban\n{}#ok",
            LINK.replace("host.invalid", a),
            LINK.replace("host.invalid", b)
                .replace("front.invalid", "other.invalid")
        );
        assert!(parse(&s, list.as_bytes()).is_err());
    }
}
#[test]
fn bounded_input_and_record_count() {
    let s = sub(0);
    for b in [
        vec![b'a'; 2 * 1024 * 1024 + 1],
        format!("{LINK}#{}", "x".repeat(9000)).into_bytes(),
        (0..1025)
            .map(|p| LINK.replace(":443", &format!(":{}", p + 1)))
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes(),
    ] {
        assert!(parse(&s, &b).is_err());
    }
}
#[test]
fn literal_keyword_precedence() {
    for (mode, expected) in [
        (0, [true, true, true, true]),
        (1, [true, false, true, false]),
        (2, [false, false, true, true]),
        (3, [true, false, true, true]),
        (4, [false, false, true, false]),
        (5, [false; 4]),
    ] {
        for (remark, allow) in ["allow", "Ban", "%41llow", "AllowBan"]
            .into_iter()
            .zip(expected)
        {
            assert_eq!(
                parse(&sub(mode), format!("{LINK}#{remark}").as_bytes()).is_ok(),
                allow,
                "mode {mode}"
            );
        }
    }
    assert!(parse(&sub(1), format!("{LINK}#A.*B").as_bytes()).is_err());
    assert!(parse(&sub(2), LINK.as_bytes()).is_err());
    let mut s = sub(2);
    s.include = vec![" Allow ".into()];
    assert!(parse(&s, format!("{LINK}#Allow").as_bytes()).is_err());
    assert!(parse(&s, format!("{LINK}#%20Allow%20").as_bytes()).is_ok());
}

#[path = "support/snapshot.rs"]
mod snapshot;
use minos_core::import::{preview, Snapshot};
use serde_json::{json, Value};

fn imported(local: Value, global: Option<Value>) -> Option<Subscription> {
    let mut v = snapshot::fixture();
    let rows = v["sections"].as_array_mut().unwrap();
    let s = rows
        .iter_mut()
        .find(|r| r["kind"] == "subscribe_list")
        .unwrap();
    let options = s["options"].as_array_mut().unwrap();
    options.retain(|pair| pair[0] != "filter_keyword_mode");
    for (key, value) in local.as_object().unwrap() {
        options.push(json!([key, value]));
    }
    if let Some(g) = global {
        rows.push(snapshot::section("global_subscribe", "defaults", g));
    }
    let report = preview(Snapshot::decode(&serde_json::to_vec(&v).unwrap()).unwrap()).ok()?;
    assert!(!format!("{report:?}").contains("SecretWord"));
    let d = report.into_candidate()?;
    assert!(!serde_json::to_string(&d.public())
        .unwrap()
        .contains("SecretWord"));
    d.subscriptions.into_iter().next()
}
#[test]
fn explicit_filter_inheritance_and_no_legacy_guess() {
    let global = json!({"filter_keyword_mode":"4","filter_discard_list":["No"],"filter_keep_list":["|SecretWord|Other"]});
    for local in [
        json!({}),
        json!({"filter_keyword_mode":"5","filter_keep_list":["Stale"]}),
    ] {
        let s = imported(local, Some(global.clone())).unwrap();
        assert_eq!(s.filter_mode, 4);
        for (remark, allow) in [
            ("SecretWord", true),
            ("SecretWordNo", false),
            ("Stale", false),
        ] {
            assert_eq!(
                parse(&s, format!("{LINK}#{remark}").as_bytes()).is_ok(),
                allow
            );
        }
    }
    let s = imported(
        json!({"filter_keyword_mode":"2","filter_keep_list":["Local"]}),
        Some(global),
    )
    .unwrap();
    assert!(parse(&s, format!("{LINK}#Local").as_bytes()).is_ok());
    assert!(parse(&s, format!("{LINK}#SecretWord").as_bytes()).is_err());
    let s = imported(json!({"filter_keyword_mode":"5"}), None).unwrap();
    assert_eq!(s.filter_mode, 5);
    assert!(parse(&s, LINK.as_bytes()).is_err());
    assert_eq!(imported(json!({}), Some(json!({}))).unwrap().filter_mode, 0);
}
#[test]
fn unrepresentable_filters_block_import() {
    for global in [
        json!({"filter_keyword_mode":"5"}),
        json!({"filter_keyword_mode":"00"}),
        json!({"filter_keyword_mode":"6"}),
        json!({"filter_keyword_mode":"1","filter_discard_list":["x\ry"]}),
        json!({"filter_keyword_mode":"1","filter_discard_list":"x\ny"}),
        json!({"filter_keyword_mode":"2","filter_keep_list":["x".repeat(257)]}),
    ] {
        assert!(imported(json!({"filter_keyword_mode":"5"}), Some(global)).is_none());
    }
    for mode in ["+1", "01", "6", "-1"] {
        assert!(imported(json!({"filter_keyword_mode":mode}), None).is_none());
    }
}
#[test]
fn literal_whitespace_and_empty_pieces() {
    let mut s = sub(2);
    s.include = vec!["".into(), "|||".into(), " ".into()];
    assert!(parse(&s, format!("{LINK}#x%20y").as_bytes()).is_ok());
    assert!(parse(&s, format!("{LINK}#xy").as_bytes()).is_err());
    s.include = vec!["x\ny".into()];
    assert!(parse(&s, LINK.as_bytes()).is_err());
}

#[test]
fn fallback_remark_preserves_spelling_and_decodes_plus_once() {
    for (host, remark) in [
        ("Host.INVALID", "Host.INVALID:443"),
        ("[2001:DB8::0001]", "2001:DB8::0001:443"),
    ] {
        let mut s = sub(2);
        s.include = vec![remark.into()];
        let body = LINK.replace("host.invalid", host);
        assert!(parse(&s, body.as_bytes()).is_ok());
        assert!(parse(&s, format!("{body}#").as_bytes()).is_ok());
        assert!(parse(&s, format!("{body}#label").as_bytes()).is_err());
    }
    let mut s = sub(2);
    s.include = vec!["A B+C".into()];
    assert!(parse(&s, format!("{LINK}#A+B%2BC").as_bytes()).is_ok());
    assert!(parse(&s, format!("{LINK}#A%2BB+C").as_bytes()).is_err());
}

#[test]
fn legacy_large_lists_remain_readable_without_unbounded_refresh() {
    let mut doc = minos_core::model::Document::default();
    let mut s = sub(1);
    s.exclude = vec!["x|".repeat(128).into(); 9];
    doc.subscriptions.push(s.clone());
    doc.validate().unwrap();
    assert!(parse(&s, LINK.as_bytes()).is_err());
}

fn inherited_snapshot(count: usize, word: &str) -> Result<(), minos_core::import::ImportError> {
    let mut v = snapshot::fixture();
    let rows = v["sections"].as_array_mut().unwrap();
    let template = rows
        .iter()
        .find(|r| r["kind"] == "subscribe_list")
        .unwrap()
        .clone();
    for index in 1..count {
        let mut row = template.clone();
        row["id"] = json!(format!("sub{index}"));
        let group = row["options"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|pair| pair[0] == "remark")
            .unwrap();
        group[1] = json!(format!("group{index}"));
        rows.push(row);
    }
    let list = vec![word; 256];
    rows.push(snapshot::section(
        "global_subscribe",
        "defaults",
        json!({
            "filter_keyword_mode":"3","filter_keep_list":list,"filter_discard_list":list,
        }),
    ));
    let report = preview(Snapshot::decode(&serde_json::to_vec(&v).unwrap())?)?;
    assert_eq!(report.into_candidate().unwrap().subscriptions.len(), count);
    Ok(())
}

#[test]
fn budget_private_expansion_before_replicating_global_lists() {
    use minos_core::import::ImportError::Limit;
    let escaped = "\\\"".repeat(128);
    inherited_snapshot(8, &escaped).unwrap();
    inherited_snapshot(32, &"x".repeat(256)).unwrap();
    assert_eq!(inherited_snapshot(32, &escaped), Err(Limit));
    assert_eq!(inherited_snapshot(64, &"x".repeat(256)), Err(Limit));
    assert_eq!(inherited_snapshot(129, "x"), Err(Limit));
}
#[test]
fn shared_keyword_prefixes_suffixes_and_empty_lists() {
    let mut s = sub(4);
    s.include = vec!["💬|💬ok|💬ok".into(), "aa|aaa|aaaa".into()];
    s.exclude = vec!["no💬|not💬|baaa".into()];
    for (name, allowed) in [
        ("💬ok", true),
        ("not💬ok", false),
        ("aaa", true),
        ("baaaa", false),
        ("miss", false),
    ] {
        assert_eq!(
            parse(&s, format!("{LINK}#{name}").as_bytes()).is_ok(),
            allowed
        );
    }
    s.exclude.clear();
    s.include.clear();
    for (mode, allow) in [(0, true), (1, true), (2, false), (3, true), (4, false)] {
        s.filter_mode = mode;
        assert_eq!(parse(&s, LINK.as_bytes()).is_ok(), allow);
    }
}
