use super::tests::{capture, INPUT};
use super::*;
use serde_json::{json, Value};

const MAIN: &str = r#"{
"inbounds":[{"tag":"tcp_redir","protocol":"tunnel"}],
"outbounds":[
{"tag":"blackhole","protocol":"blackhole"},
{"tag":"direct","protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]},"streamSettings":{"sockopt":{"mark":255,"domainStrategy":"UseIP"}}},
{"tag":"bt:peer","protocol":"socks","settings":{"address":"peer.invalid","port":1080,"level":0},
 "streamSettings":{"method":"raw","sockopt":{"mark":255,"domainStrategy":"UseIP"}},"mux":{"enabled":false}}
],
"routing":{"domainStrategy":"AsIs","domainMatcher":"hybrid","rules":[
 {"network":"tcp,udp","outboundTag":"direct","ruleTag":"Private's test Domains","domains":["full:one.invalid","domain:two.invalid"]},
 {"network":"tcp,udp","outboundTag":"direct","ruleTag":"Private's test IP","ip":["192.0.2.3","192.0.2.4"]},
 {"network":"tcp,udp","outboundTag":"bt:peer","ruleTag":"Torrent","protocol":["bittorrent"]},
 {"network":"tcp,udp","outboundTag":"blackhole","ruleTag":"default"}
]}}"#;
fn config() -> String {
    INPUT.replace("option test_rule","option bt 'peer'\n option test_rule")+"\nconfig shunt_rules 'bt'\n option protocol 'bittorrent'\n option network 'tcp,udp'\n option remarks 'Torrent'\n"
}
fn inspect(text: &str, generated: &[u8]) -> Report {
    let (raw, export) = capture(text);
    let rows = source::sections(raw, &serde_json::to_vec(&export).unwrap()).unwrap();
    Report::assess(5, rows, |doc, tags, fragment| {
        (
            parity::compare(doc, tags, fragment, generated),
            Sockets::Unavailable,
        )
    })
}
fn compare(v: &Value) -> Routing {
    let r = inspect(&config(), &serde_json::to_vec(v).unwrap());
    assert_eq!(r.state, State::Observed);
    assert!(r.valid());
    assert_eq!(r.mapped, 8);
    assert!(!serde_json::to_string(&r).unwrap().contains("peer"));
    r.routing
}
#[test]
fn ordered_alternatives_and_resolved_peer() {
    let cfg: Value = serde_json::from_str(MAIN).unwrap();
    assert_eq!(compare(&cfg), Routing::Matched);
    for i in 0..14 {
        let mut x = cfg.clone();
        let rules = x["routing"]["rules"].as_array_mut().unwrap();
        match i {
            0 => rules.swap(0, 1),
            1 => {
                rules.remove(1);
            }
            2 => {
                rules.insert(0, json!({"network":"tcp,udp","outboundTag":"direct"}));
            }
            3 => rules[2]["protocol"] = json!(["tcp"]),
            4 => rules[2]["port"] = json!("53"),
            5 => rules[2]["outboundTag"] = json!("direct"),
            6 => rules[3]["network"] = json!("tcp"),
            7 => x["outbounds"][2]["settings"]["address"] = json!("other.invalid"),
            8 => x["outbounds"][2]["protocol"] = json!("freedom"),
            9 => x["outbounds"][2]["streamSettings"]["sockopt"]["dialerProxy"] = json!("direct"),
            10 => x["outbounds"][2]["tag"] = json!("direct"),
            11 => x["outbounds"].as_array_mut().unwrap().swap(0, 1),
            12 => x["routing"]["domainStrategy"] = json!("IPOnDemand"),
            _ => x["routing"]["balancers"] = json!([]),
        }
        assert_ne!(compare(&x), Routing::Matched, "mutation {i}");
    }
}
#[test]
fn malformed_or_ambiguous_never_discard_inventory() {
    for data in [
        MAIN.replace(
            "\"protocol\":\"socks\"",
            "\"protocol\":\"freedom\",\"protocol\":\"socks\"",
        ),
        "{".into(),
    ] {
        let r = inspect(&config(), data.as_bytes());
        assert_eq!(r.routing, Routing::Unsupported);
        assert_eq!(r.state, State::Observed);
    }
    let dup=config()+"\nconfig nodes 'extra'\n option type 'Xray'\n option protocol 'socks'\n option transport 'raw'\n option tls '0'\n option address 'peer.invalid'\n option port '1080'\n";
    assert_eq!(inspect(&dup, MAIN.as_bytes()).routing, Routing::Unsupported);
    for (first, alias) in [
        ("2001:db8::1", "2001:0db8:0:0:0:0:0:1"),
        ("192.0.2.1", "::ffff:192.0.2.1"),
    ] {
        let rows = dup
            .replacen("peer.invalid", first, 1)
            .replace("peer.invalid", alias);
        let generated = MAIN.replace("peer.invalid", first);
        let report = inspect(&rows, generated.as_bytes());
        assert_eq!(report.state, State::Observed);
        assert_eq!(report.routing, Routing::Unsupported);
    }
    let bad = config() + "\noption unknown 'hidden'\n";
    assert_eq!(inspect(&bad, MAIN.as_bytes()).routing, Routing::Unchecked);
}

#[test]
fn dns_prefix_cannot_capture_transit() {
    let mut x: Value = serde_json::from_str(MAIN).unwrap();
    x["dns"] = json!({"servers":[{"tag":"dns-in-default","address":"192.0.2.1"}]});
    x["routing"]["rules"].as_array_mut().unwrap().insert(
        0,
        json!({"inboundTag":["dns-in-default"],"outboundTag":"direct"}),
    );
    assert_eq!(compare(&x), Routing::Matched);
    let mut bad = x.clone();
    bad["inbounds"][0]["Tag"] = json!("dns-in-default");
    assert_ne!(compare(&bad), Routing::Matched);
    bad = x.clone();
    bad["routing"]["rules"][0]["inboundTag"] = json!(["tcp_redir"]);
    assert_ne!(compare(&bad), Routing::Matched);
    bad = x.clone();
    bad["inbounds"][0]["tag"] = json!("dns-in-default");
    assert_ne!(compare(&bad), Routing::Matched);
    x["inbounds"].as_array_mut().unwrap().push(json!({"tag":"dns-in","listen":"127.0.0.1","protocol":"tunnel","port":1053,"settings":{"allowedNetwork":"tcp,udp"}}));
    x["outbounds"]
        .as_array_mut()
        .unwrap()
        .push(json!({"tag":"dns-out","protocol":"dns","settings":{"rewriteNetwork":"udp"}}));
    assert_ne!(compare(&x), Routing::Matched);
    x["routing"]["rules"]
        .as_array_mut()
        .unwrap()
        .insert(1, json!({"inboundTag":["dns-in"],"outboundTag":"dns-out"}));
    assert_eq!(compare(&x), Routing::Matched);
    x["inbounds"][1]["listen"] = json!("0.0.0.0");
    assert_ne!(compare(&x), Routing::Matched);
}
#[test]
fn default_resolution_and_reality_identity() {
    let cfg=config().replace("option fragment '0'","option fragment '1'\n option fragment_packets 'tlshello'\n option fragment_lengths '100-200'\n option fragment_maxSplit '100-200'\n option fragment_delays '10-20'").replace("option bt 'peer'","option bt '_default'").replace("'_blackhole'","'peer'").replace("'AsIs'","'IPIfNonMatch'").replace("option protocol 'socks'","option protocol 'vless'").replace("option tls '0'",r#"option tls '1'
 option reality '1'
 option flow 'xtls-rprx-vision'
 option encryption 'none'
 option utls '1'
 option fingerprint 'chrome'
 option tls_allowInsecure '0'
 option timeout '10'
 option tls_serverName 'sni.invalid'
 option uuid '88000000-8888-4888-8888-000000000003'
 option reality_shortId 'abcd'
 option reality_publicKey 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'"#);
    let mut x: Value = serde_json::from_str(MAIN).unwrap();
    x["routing"]["domainStrategy"] = json!("IPIfNonMatch");
    x["routing"]["rules"][3] =
        json!({"port":"1-65535","outboundTag":"bt:peer","ruleTag":"default"});
    x["outbounds"].as_array_mut().unwrap().swap(0, 2);
    x["outbounds"][0] = json!({"tag":"bt:peer","protocol":"vless","mux":{"enabled":false},
 "settings":{"address":"peer.invalid","port":1080,"level":0,"id":"88000000-8888-4888-8888-000000000003","encryption":"none","flow":"xtls-rprx-vision"},
 "streamSettings":{"method":"raw","security":"reality","sockopt":{"mark":255,"domainStrategy":"UseIP"},
 "realitySettings":{"serverName":"sni.invalid","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"abcd","spiderX":"/","fingerprint":"chrome"},
 "finalmask":{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":["100-200"],"maxSplit":"100-200","delays":["10-20"]}}]}}});
    let assess = |x: &Value| inspect(&cfg, &serde_json::to_vec(x).unwrap());
    let report = assess(&x);
    assert_eq!(report.routing, Routing::Matched, "{report:?}");
    for key in [
        "fingerprint",
        "serverName",
        "publicKey",
        "shortId",
        "spiderX",
    ] {
        let mut bad = x.clone();
        bad["outbounds"][0]["streamSettings"]["realitySettings"][key] = json!("changed");
        assert_eq!(assess(&bad).routing, Routing::Different);
    }
    x["outbounds"][0]["settings"]["id"] = json!("00000000-8888-4888-8888-000000000003");
    assert_eq!(assess(&x).routing, Routing::Different);
}

#[test]
fn packaged_tproxy_profile_compares_routes_separately_from_bridge_exceptions() {
    let source = include_str!("../../../../lab/fixtures/passwall2-tproxy.uci");
    let file = include_bytes!("../../../../lab/fixtures/passwall2-tproxy.json");
    let r = inspect(source, file);
    assert_eq!(r.state, State::Observed, "{r:?}");
    assert_eq!((r.mapped, r.sections), (10, 10));
    assert_eq!(r.routing, Routing::Matched);
    assert_eq!((r.enabled, r.expected_full), (2, 1));
    assert_eq!(r.bypass, Bypass::Unavailable);
    assert!(r.valid());
}
