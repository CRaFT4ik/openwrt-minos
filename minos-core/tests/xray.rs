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

fn inputs() -> Inputs {
    Inputs {
        resolver: "127.0.0.1:21553".parse().unwrap(),
        transparent: vec![],
        fake: None,
        peer_fake: None,
    }
}
fn policy(d: &Document, i: &Inputs) -> Result<PrivateConfig, Error> {
    compile(
        d,
        &Policy::default(),
        &Inventory::default(),
        |_| None,
        &[],
        i,
    )
}
fn ordered() -> Document {
    let mut d = Document::default();
    d.nodes.push(Node {
        id: "alias".into(),
        subscription: None,
        settings: NodeSettings::Shunt {
            profile: "nested".into(),
        },
    });
    let mut nested = d.profiles[0].clone();
    nested.id = "nested".into();
    nested.fallback = Route::Direct;
    d.profiles.push(nested);
    let branch = Alternative {
        selector: Selector {
            sources: vec![Source::Ip("127.0.0.1".into())],
            bridge: None,
            ports: vec![Range { start: 80, end: 90 }],
            transport: Transport::Tcp,
        },
        domains: vec![Domain::Suffix("test".into())],
        exclude_domains: vec![],
        ips: vec![],
        protocols: vec![Protocol::Http],
    };
    let mut ip = branch.clone();
    ip.domains.clear();
    ip.ips.push(Destination::Geoip("private".into()));
    for (name, enabled, route) in [
        ("inactive", false, Route::Direct),
        ("first", true, Route::Default),
        ("second", true, Route::Block),
    ] {
        d.rules.push(Rule {
            id: name.into(),
            alternatives: vec![branch.clone(), ip.clone()],
        });
        d.profiles[0].bindings.push(Binding {
            rule: name.into(),
            enabled,
            route,
            fake_dns: false,
        });
    }
    d.profiles[0].fallback = Route::Node("alias".into());
    d
}
#[test]
fn ordered_alternatives_and_default() {
    let d = ordered();
    let v = decode(&policy(&d, &inputs()).unwrap());
    assert_eq!(v["routing"]["domainStrategy"], "IPIfNonMatch");
    let tag = &v["inbounds"][0]["tag"];
    let rules: Vec<_> = v["routing"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["inboundTag"] == json!([tag]))
        .collect();
    assert_eq!(rules.len(), 5);
    assert_eq!(rules[0]["domain"], json!(["domain:test"]));
    assert!(rules[0]["ip"].is_null());
    assert_eq!(rules[1]["ip"], json!(["geoip:private"]));
    assert_eq!(rules[0]["source"], json!(["127.0.0.1"]));
    assert_eq!(rules[0]["protocol"], json!(["http"]));
    assert_eq!(rules[0]["network"], "tcp");
    assert_eq!(rules[0]["port"], "80-90");
    assert_eq!(rules[2]["outboundTag"], "deny");
    assert_eq!(rules[0]["outboundTag"], rules[4]["outboundTag"]);
    assert_eq!(rules[4]["ip"], json!(["0.0.0.0/0", "::/0"]));
    assert_eq!(v["outbounds"][1]["settings"]["domainStrategy"], "ForceIP");
}
#[test]
fn reject_unsafe_inputs() {
    let mut d = ordered();
    let mut i = inputs();
    i.resolver = "192.0.2.1:53".parse().unwrap();
    assert!(policy(&d, &i).is_err());
    d.profiles[0].fallback = Route::Node("missing".into());
    assert!(policy(&d, &inputs()).is_err());
    d.profiles[0].fallback = Route::Direct;
    d.rules[1].alternatives[0].selector.bridge = Some("br0".into());
    assert!(policy(&d, &inputs()).is_err());
}
#[test]
fn explicit_transparent_inputs() {
    let mut d = Document {
        client_vpn: false,
        ..Document::default()
    };
    let mut i = inputs();
    i.transparent.push(Transparent {
        port: 31001,
        origin: Origin::Client,
    });
    assert!(policy(&d, &i).is_err());
    d.client_vpn = true;
    d.router_vpn = true;
    d.acls.push(Acl {
        id: "other".into(),
        enabled: true,
        selector: Selector {
            sources: vec![],
            bridge: Some("br0".into()),
            ports: vec![],
            transport: Transport::Both,
        },
        action: Access::Protect {
            profile: "main".into(),
            dns: "local".into(),
        },
    });
    i.transparent.push(Transparent {
        port: 31002,
        origin: Origin::Router,
    });
    i.transparent.push(Transparent {
        port: 31003,
        origin: Origin::Acl("other".into()),
    });
    let v = decode(&policy(&d, &i).unwrap());
    for (j, p) in [31001, 31002, 31003].into_iter().enumerate() {
        let b = &v["inbounds"][1 + j];
        assert_eq!(b["port"], p);
        assert_eq!(b["settings"]["followRedirect"], true);
        assert_eq!(b["streamSettings"]["sockopt"]["tproxy"], "tproxy");
        assert_eq!(
            b["streamSettings"]["sockopt"]["mark"],
            Policy::default().socket
        );
    }
    i.transparent[0].port = 10800;
    assert!(policy(&d, &i).is_err());
}

#[path = "support/snapshot.rs"]
mod snapshot;

fn imported() -> Document {
    use minos_core::import::*;
    let data = serde_json::to_vec(&snapshot::fixture()).unwrap();
    preview(Snapshot::decode(&data).unwrap())
        .unwrap()
        .into_candidate()
        .unwrap()
}
fn tcp_variant() -> Document {
    let mut d = imported();
    for l in &mut d.listeners {
        if l.kind == ListenerKind::MixedUdp {
            l.kind = ListenerKind::Mixed;
        }
    }
    // Substitute observable loopback SOCKS nodes for the opaque transports.
    for node in &mut d.nodes {
        if !matches!(node.settings, NodeSettings::Shunt { .. }) {
            node.settings = NodeSettings::Socks {
                host: "127.0.0.1".into(),
                port: match node.id.as_str() {
                    "n1" => 21011,
                    "n2" => 21012,
                    _ => 21013,
                },
                auth: None,
            };
        }
    }
    d
}
fn probe(d: &Document, i: &Inputs, mode: &str) {
    let config = policy(d, i).unwrap();
    let mut child = Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../lab/test_xray_policy.py"
        ))
        .arg(mode)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    config.write_private(child.stdin.take().unwrap()).unwrap();
    assert!(child.wait().unwrap().success(), "failed {mode}");
}
#[test]
#[ignore = "isolated loopback namespace, CAP_NET_RAW and MINOS_TOOLS"]
fn real_xray_policy() {
    let mut direct = Document::default();
    direct.listeners[0].route = Route::Direct;
    direct.listeners[0].kind = ListenerKind::MixedUdp;
    direct.listeners[0].port = 10801;
    probe(&direct, &inputs(), "direct_udp");
    let mut d = tcp_variant();
    let mut i = inputs();
    assert!(policy(&d, &i).is_err());
    i.fake = Some(FakePool {
        network: "198.18.0.0/16".parse().unwrap(),
        size: 4096,
    });
    probe(&d, &i, "imported");
    for l in &mut d.listeners {
        l.auth = Some(Auth {
            username: "lab".into(),
            password: "fixture".into(),
        });
    }
    probe(&d, &i, "authenticated");
    let mut d = ordered();
    d.profiles[0].fallback = Route::Block;
    d.profiles[0].bindings[1].route = Route::Node("alias".into());
    d.rules[1].alternatives.truncate(1);
    let branch = &mut d.rules[1].alternatives[0];
    branch
        .exclude_domains
        .push(Domain::Full("excluded.test".into()));
    branch.selector.ports = vec![Range {
        start: 21999,
        end: 21999,
    }];
    let mut child = branch.clone();
    child.exclude_domains.clear();
    child.protocols.clear();
    branch.selector.sources.clear();
    d.profiles[1].fallback = Route::Block;
    d.profiles[1].bindings.push(Binding {
        enabled: true,
        route: Route::Direct,
        rule: "inactive".into(),
        fake_dns: false,
    });
    d.rules[0].alternatives = vec![child];
    d.profiles[0].bindings.truncate(2);
    let mut i = inputs();
    i.transparent.push(Transparent {
        port: 31001,
        origin: Origin::Client,
    });
    probe(&d, &i, "chain");
}

#[test]
fn unsafe_udp_and_fake_answers_are_not_enabled() {
    let mut d = tcp_variant();
    let mut i = inputs();
    i.fake = Some(FakePool {
        network: "198.18.0.0/16".parse().unwrap(),
        size: 4096,
    });
    assert!(policy(&d, &i).is_ok());
    d.listeners[0].kind = ListenerKind::MixedUdp;
    d.listeners[0].auth = Some(Auth {
        username: "test".into(),
        password: "fixture".into(),
    });
    assert!(matches!(policy(&d, &i), Err(Error::UdpIsolationRequired)));
    let mut direct = Document::default();
    direct.listeners[0].kind = ListenerKind::MixedUdp;
    direct.listeners[0].route = Route::Direct;
    direct.listeners[0].auth = d.listeners[0].auth.take();
    assert!(matches!(
        policy(&direct, &inputs()),
        Err(Error::Unsupported)
    ));
    d.listeners[0].kind = ListenerKind::Mixed;
    let active = d.profiles[0]
        .bindings
        .iter_mut()
        .find(|b| b.enabled)
        .unwrap();
    active.fake_dns = true;
    assert!(matches!(policy(&d, &i), Err(Error::Dns)));
}

#[test]
fn conflicts_and_nonrepresentable_chains() {
    let mut d = ordered();
    let mut i = inputs();
    let mut inv = Inventory::default();
    inv.v6.reserved_bits = Policy::default().socket;
    assert!(matches!(
        compile(&d, &Policy::default(), &inv, |_| None, &[], &i),
        Err(Error::Transit)
    ));
    d.profiles[1].strategy = Strategy::AsIs;
    assert!(matches!(policy(&d, &i), Err(Error::Unsupported)));
    d.profiles[1].strategy = Strategy::IpIfNonMatch;
    d.rules[1].alternatives[1]
        .selector
        .sources
        .push(Source::Mac("00:01:02:03:04:05".into()));
    assert!(matches!(policy(&d, &i), Err(Error::Unsupported)));
    i.transparent.push(Transparent {
        origin: Origin::Client,
        port: i.resolver.port(),
    });
    assert!(matches!(
        policy(&Document::default(), &i),
        Err(Error::Listener)
    ));
    i.transparent.clear();
    let p = Policy {
        transparent_port: Some(31001),
        ..Policy::default()
    };
    assert!(matches!(
        compile(
            &Document::default(),
            &p,
            &Inventory::default(),
            |_| None,
            &[],
            &i
        ),
        Err(Error::Listener)
    ));
}

#[test]
fn isolated_pool_cannot_overlap_transit() {
    let d = tcp_variant();
    let mut i = inputs();
    i.fake = Some(FakePool {
        network: "198.18.0.0/16".parse().unwrap(),
        size: 4096,
    });
    let p = Policy {
        internal: vec![minos_core::transit::Link {
            dev: "br0".into(),
            network: "198.18.0.0".parse().unwrap(),
            prefix: 24,
        }],
        ..Policy::default()
    };
    assert!(matches!(
        compile(&d, &p, &Inventory::default(), |_| None, &[], &i),
        Err(Error::Dns)
    ));
    let v = decode(&policy(&d, &i).unwrap());
    assert_eq!(v["routing"]["rules"][0]["ip"], json!(["198.18.0.0/16"]));
    assert_eq!(v["routing"]["rules"][0]["outboundTag"], "deny");
}

#[test]
fn no_protocol_match_after_loopback_dispatch() {
    let mut d = ordered();
    d.profiles[1].bindings.push(Binding {
        enabled: true,
        route: Route::Direct,
        rule: "inactive".into(),
        fake_dns: false,
    });
    assert!(matches!(policy(&d, &inputs()), Err(Error::Unsupported)));
    d.profiles[1].bindings.clear();
    d.rules[1].alternatives[0]
        .exclude_domains
        .push(Domain::Full("excluded.test".into()));
    assert!(matches!(policy(&d, &inputs()), Err(Error::Unsupported)));
}

#[test]
fn association_cannot_bypass_destination_policy() {
    let mut d = ordered();
    d.listeners[0].kind = ListenerKind::MixedUdp;
    assert!(matches!(
        policy(&d, &inputs()),
        Err(Error::UdpIsolationRequired)
    ));
    let bindings = std::mem::take(&mut d.profiles[0].bindings);
    d.profiles[1].bindings = bindings;
    assert!(matches!(
        policy(&d, &inputs()),
        Err(Error::UdpIsolationRequired)
    ));
    d.profiles[1].bindings.clear();
    assert!(policy(&d, &inputs()).is_ok());
    let mut i = inputs();
    i.fake = Some(FakePool {
        network: "198.18.0.0/16".parse().unwrap(),
        size: 4096,
    });
    let mut variant = tcp_variant();
    variant.listeners[1].kind = ListenerKind::MixedUdp;
    assert!(matches!(
        policy(&variant, &i),
        Err(Error::UdpIsolationRequired)
    ));
    let original = imported();
    let result = compile(
        &original,
        &Policy::default(),
        &Inventory::default(),
        |_| Some("127.0.0.1".parse().unwrap()),
        &["n1", "n2", "n3", "n4", "n5", "n6", "n7"],
        &i,
    );
    assert!(matches!(result, Err(Error::UdpIsolationRequired)));
    assert_eq!(original.listeners[0].kind, ListenerKind::MixedUdp);
}

#[test]
fn shared_pool_cannot_change_other_profiles_or_reach_node_dials() {
    let mut i = inputs();
    i.fake = Some(FakePool {
        network: "198.18.0.0/16".parse().unwrap(),
        size: 4096,
    });
    i.peer_fake = Some("198.19.0.0/16".parse().unwrap());
    let mut d = fixture();
    d.profiles[0].fake_dns = true;
    let build_with = |d: &Document, ip: &str| {
        compile(
            d,
            &Policy::default(),
            &Inventory::default(),
            |_| Some(ip.parse().unwrap()),
            &[],
            &i,
        )
    };
    assert!(matches!(
        build_with(&d, "::ffff:198.18.2.1"),
        Err(Error::Dns)
    ));
    assert!(matches!(
        build_with(&d, "::ffff:198.19.2.1"),
        Err(Error::Dns)
    ));
    assert!(build_with(&d, "127.0.0.1").is_ok());
    if let NodeSettings::Socks { host, .. } = &mut d.nodes[1].settings {
        *host = "198.18.0.1".into();
    }
    assert!(matches!(build_with(&d, "127.0.0.1"), Err(Error::Dns)));
    d.nodes.clear();
    let mut other = d.profiles[0].clone();
    other.id = "other".into();
    other.fake_dns = false;
    d.profiles.push(other);
    let mut l = d.listeners[0].clone();
    l.id = "other".into();
    l.port = 11002;
    l.route = Route::Profile("other".into());
    d.listeners.push(l);
    for _ in 0..2 {
        assert!(matches!(policy(&d, &i), Err(Error::Dns)));
        d.listeners.reverse();
    }
}

#[test]
fn peer_pool_is_denied_without_installing_peer_fakedns() {
    let mut i = inputs();
    i.peer_fake = Some("198.19.0.0/16".parse().unwrap());
    let mut d = Document::default();
    d.listeners[0].route = Route::Direct;
    d.listeners[0].kind = ListenerKind::Http;
    let v = decode(&policy(&d, &i).unwrap());
    assert!(v.get("fakedns").is_none());
    assert_eq!(v["routing"]["rules"][0]["ip"], json!(["198.19.0.0/16"]));
    assert_eq!(v["routing"]["rules"][0]["outboundTag"], "deny");
    d.listeners[0].kind = ListenerKind::MixedUdp;
    assert!(matches!(policy(&d, &i), Err(Error::UdpIsolationRequired)));
    i.fake = Some(FakePool {
        network: "198.18.0.0/16".parse().unwrap(),
        size: 4096,
    });
    let v = decode(&policy(&tcp_variant(), &i).unwrap());
    assert_eq!(
        v["routing"]["rules"][0]["ip"],
        json!(["198.18.0.0/16", "198.19.0.0/16"])
    );
    assert_eq!(v["fakedns"].as_array().unwrap().len(), 1);
    i.peer_fake = Some("198.18.0.0/17".parse().unwrap());
    assert!(matches!(policy(&tcp_variant(), &i), Err(Error::Dns)));
}
