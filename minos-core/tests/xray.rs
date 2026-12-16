use minos_core::{
    model::*,
    transit::{Inventory, Policy},
    xray::*,
};
use serde_json::{json, Value};
use std::process::{Command, Stdio};

fn fixture() -> Document {
    let nodes = serde_json::from_value(json!([
        {"id":"direct","settings":{"vless_reality_vision":{
            "host":"edge.test","port":443,"sni":"front.test",
            "uuid":"17ee8067-cdfe-4457-a6f1-bdc80e0d85da",
            "public_key":"CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "short_id":"abcd","spider_x":"/web",
            "timeout_secs":12,"fingerprint":"randomized","allow_insecure":false,"noise":false,
            "fragment":{
                "packets":"tlshello","length":{"start":100,"end":200},
                "max_split":{"start":20,"end":30},"delay_ms":{"start":1,"end":2}
            }
        }}},
        {"id":"block","settings":{"socks":{
            "host":"127.0.0.1","port":21001,"auth":{"username":"lab","password":"fixture"}
        }}}
    ]))
    .unwrap();
    Document {
        nodes,
        ..Document::default()
    }
}
fn vision(d: &mut Document) -> &mut Vision {
    let NodeSettings::VlessRealityVision(v) = &mut d.nodes[0].settings else {
        unreachable!()
    };
    v
}
fn build(d: &Document) -> Result<PrivateConfig, Error> {
    compile_outbounds(
        d,
        &Policy::default(),
        &Inventory::default(),
        |name| (name == "edge.test").then(|| "2001:db8::1".parse().unwrap()),
        &[],
    )
}
fn decode(c: &PrivateConfig) -> Value {
    let mut bytes = Vec::new();
    c.write_private(&mut bytes).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}
#[test]
fn pinned_marked_and_distinct() {
    let mut d = fixture();
    let c = build(&d).unwrap();
    let v = decode(&c);
    assert_eq!(v["log"]["access"], "none");
    assert_eq!(v["log"]["error"], "none");
    let a = v["outbounds"].as_array().unwrap();
    assert_eq!(a[0]["protocol"], "blackhole");
    assert_eq!(a[1]["protocol"], "freedom");
    assert_eq!(a.len(), 4);
    for (i, o) in a.iter().enumerate() {
        assert!(a[..i].iter().all(|other| other["tag"] != o["tag"]));
        if i > 0 {
            assert_eq!(
                o["streamSettings"]["sockopt"]["mark"],
                Policy::default().socket
            );
        }
    }
    assert_eq!(a[2]["tag"], c.node_tag("direct").unwrap());
    assert_eq!(a[2]["settings"]["address"], "2001:db8::1");
    assert_eq!(a[2]["settings"]["flow"], "xtls-rprx-vision");
    let s = &a[2]["streamSettings"];
    assert_eq!(s["realitySettings"]["serverName"], "front.test");
    assert_eq!(s["realitySettings"]["fingerprint"], "randomized");
    assert_eq!(
        s["finalmask"]["tcp"][0],
        json!({"type":"fragment","settings":{"packets":"tlshello","maxSplit":"20-30","delays":["1-2"],"lengths":["100-200"]}})
    );
    assert_eq!(a[3]["tag"], c.node_tag("block").unwrap());
    assert!(a[3]["settings"]["servers"][0]["users"][0]["pass"] == "fixture");
    vision(&mut d).fingerprint_override = Some(Fingerprint::Chrome);
    assert_eq!(
        decode(&build(&d).unwrap())["outbounds"][2]["streamSettings"]["realitySettings"]
            ["fingerprint"],
        "chrome"
    );
}
#[test]
fn rejects_missing_facts_and_unsupported_options() {
    let mut d = fixture();
    let inv = Inventory::default();
    assert!(compile_outbounds(&d, &Policy::default(), &inv, |_| None, &[]).is_err());
    for socket in [0, 3, 1 << 24, 1 << 31] {
        assert!(compile_outbounds(
            &d,
            &Policy {
                socket,
                ..Policy::default()
            },
            &inv,
            |_| Some("::1".parse().unwrap()),
            &[]
        )
        .is_err());
    }
    vision(&mut d).noise = true;
    assert!(build(&d).is_err());
    vision(&mut d).noise = false;
    vision(&mut d).allow_insecure = true;
    assert!(build(&d).is_err());
    let c = compile_outbounds(
        &d,
        &Policy::default(),
        &inv,
        |_| Some("::1".parse().unwrap()),
        &["direct"],
    )
    .unwrap();
    assert!(c.insecure_accepted("direct"));
    assert_eq!(c.timeout_secs("direct"), Some(12));
}

#[test]
#[ignore = "requires isolated loopback namespace, CAP_NET_RAW and MINOS_TOOLS"]
fn real_xray_transports() {
    let mut d = fixture();
    for packets in [Packets::Tlshello, Packets::All] {
        vision(&mut d).fragment.as_mut().unwrap().packets = packets;
        let c = build(&d).unwrap();
        let mut child = Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../lab/xray_transport.py"
            ))
            .arg(c.node_tag("block").unwrap())
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        c.write_private(child.stdin.take().unwrap()).unwrap();
        assert!(
            child.wait().unwrap().success(),
            "transport check failed for {packets:?}"
        );
    }
}
