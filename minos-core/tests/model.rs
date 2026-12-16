use minos_core::model::*;
use serde_json::{json, to_value};

#[test]
fn test_false_switch_persists() {
    let mut d = Document::default();
    assert!(d.kill_switch);
    for client in [false, true] {
        for router in [false, true] {
            d.client_vpn = client;
            d.router_vpn = router;
            d.kill_switch = false;
            let mut value = to_value(&d).unwrap();
            let copy: Document = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(
                (copy.client_vpn, copy.router_vpn, copy.kill_switch),
                (client, router, false)
            );
            assert!(!copy.public().kill_switch);
            value.as_object_mut().unwrap().remove("kill_switch");
            assert!(
                serde_json::from_value::<Document>(value)
                    .unwrap()
                    .kill_switch
            );
        }
    }
}

#[test]
fn test_dangling_reference() {
    let mut d = Document::default();
    d.profiles[0].fallback = Route::Node("lost".into());
    assert!(d.validate().is_err());
}
#[test]
fn test_profile_cycle() {
    let mut d = Document::default();
    let mut second = d.profiles[0].clone();
    second.id = "second".into();
    second.fallback = Route::Profile(d.profiles[0].id.clone());
    d.profiles.push(second);
    d.validate().unwrap();
    d.profiles[0].fallback = Route::Profile("second".into());
    assert!(d.validate().is_err());
}
#[test]
fn test_listener_collisions() {
    let mut d = Document::default();
    assert_eq!(d.listeners.len(), 1);
    let mut alias = d.listeners[0].clone();
    assert!(alias.bind.is_loopback());
    assert_eq!(alias.kind, ListenerKind::Mixed);
    assert_eq!(alias.port, 10800);
    alias.id = "ddns".into();
    alias.kind = ListenerKind::Http;
    alias.port = 10802;
    alias.route = Route::Direct;
    d.listeners.push(alias);
    d.validate().unwrap();
    d.listeners[1].port = 10800;
    for addr in ["127.0.0.1", "0.0.0.0", "::", "::ffff:127.0.0.1"] {
        d.listeners[1].bind = addr.parse().unwrap();
        assert!(d.validate().is_err());
    }
    d.listeners[1].bind = "127.0.0.2".parse().unwrap();
    d.validate().unwrap();
    assert!(!Transport::Tcp.overlaps(Transport::Udp));
    assert!(Transport::Both.overlaps(Transport::Udp));
}
#[test]
fn test_public_redaction() {
    let mut d = Document::default();
    let canary = "synthetic-marker";
    d.nodes.push(Node {
        id: "out".into(),
        subscription: None,
        settings: NodeSettings::Socks {
            host: canary.into(),
            port: 1080,
            auth: Some(Auth {
                username: canary.into(),
                password: canary.into(),
            }),
        },
    });
    d.validate().unwrap();
    d.listeners[0].auth = Some(Auth {
        username: canary.into(),
        password: "".into(),
    });
    let errors = d.validate().unwrap_err();
    let public = d.public();
    assert_eq!(to_value(&public).unwrap()["nodes"][0]["id"], json!("out"));
    for output in [
        format!("{d:?}{public:?}{errors:?}"),
        serde_json::to_string(&public).unwrap(),
        serde_json::to_string(&errors).unwrap(),
        serde_json::to_string(&d).unwrap(),
    ] {
        assert!(!output.contains(canary));
    }
}
#[test]
fn malformed_selectors_and_duplicate_ids() {
    let mut d = Document::default();
    d.acls.push(Acl {
        id: "lan".into(),
        enabled: true,
        selector: Selector {
            sources: vec![
                Source::Ip("192.0.2.0/24".into()),
                Source::Mac("00:11:22:33:44:55".into()),
            ],
            bridge: Some("br-lan".into()),
            ports: vec![Range {
                start: 1,
                end: 65535,
            }],
            transport: Transport::Both,
        },
        action: Access::Bypass,
    });
    d.validate().unwrap();
    for bad in [
        "::/129",
        "192.0.2.3/24",
        "2001:db8::/64/1",
        "192.0.2.1 tail",
    ] {
        d.acls[0].selector.sources[0] = Source::Ip(bad.into());
        assert!(d.validate().is_err());
    }
    d.acls[0].selector.sources.clear();
    d.acls[0].selector.ports[0].end = 0;
    assert!(d.validate().is_err());
    d.acls[0].selector.ports.clear();
    d.acls.push(d.acls[0].clone());
    assert!(d.validate().is_err());
}

#[test]
fn shunt_cycle_and_invalid_matches() {
    let mut d = Document::default();
    d.nodes.push(Node {
        id: "shunt".into(),
        subscription: None,
        settings: NodeSettings::Shunt {
            profile: "main".into(),
        },
    });
    d.profiles[0].fallback = Route::Node("shunt".into());
    assert!(d.validate().is_err());
    d.profiles[0].fallback = Route::Block;
    let alt = Alternative {
        selector: Selector {
            sources: vec![],
            bridge: None,
            ports: vec![],
            transport: Transport::Both,
        },
        domains: vec![Domain::Suffix("example.org".into())],
        exclude_domains: vec![],
        ips: vec![],
        protocols: vec![],
    };
    d.rules.push(Rule {
        id: "sites".into(),
        alternatives: vec![alt],
    });
    d.profiles[0].bindings.push(Binding {
        rule: "sites".into(),
        route: Route::Default,
        enabled: true,
        fake_dns: false,
    });
    d.validate().unwrap();
    for bad in [
        Domain::Regexp("(".into()),
        Domain::Full("invalid..org".into()),
        Domain::Geosite("../test".into()),
    ] {
        d.rules[0].alternatives[0].domains[0] = bad;
        assert!(d.validate().is_err());
    }
}
#[test]
fn invalid_schema_and_limits() {
    let mut d = Document {
        version: 2,
        ..Document::default()
    };
    assert!(d.validate().is_err());
    d.version = 1;
    d.listeners[0].port = 0;
    assert!(d.validate().is_err());
    d.listeners[0].port = 1;
    d.listeners[0].id.clear();
    assert!(d.validate().is_err());
    d.listeners = (1..=1025)
        .map(|port| Listener {
            id: format!("p{port}"),
            port,
            ..d.listeners[0].clone()
        })
        .collect();
    assert!(d.validate().is_err());
}
#[test]
fn dns_transport_and_redaction() {
    let mut d = Document::default();
    let mut v = to_value(&d).unwrap();
    v["dns"][0]["resolver"] = json!({"tunnel_tcp":{"upstream":"192.0.2.1:53","node":"out"}});
    d = serde_json::from_value(v).unwrap();
    assert!(d.validate().is_err());
    d.nodes.push(Node {
        id: "out".into(),
        subscription: None,
        settings: NodeSettings::Socks {
            host: "example.org".into(),
            port: 1080,
            auth: None,
        },
    });
    d.validate().unwrap();
    d.dns[0].resolver = Resolver::Dnsmasq { local_doh: vec![] };
    assert!(d.validate().is_err());
    d.dns[0].resolver = Resolver::Doh {
        endpoint: "https://example.org/private-canary".into(),
        route: Route::Direct,
    };
    d.validate().unwrap();
    assert!(!serde_json::to_string(&d.public())
        .unwrap()
        .contains("private-canary"));
}

#[test]
fn subscription_and_vision() {
    let mut d = Document::default();
    d.subscriptions.push(Subscription {
        hwid: None,
        user_agent: None,
        id: "sub".into(),
        url: "https://example.org/private-canary".into(),
        schedule: Schedule {
            check: true,
            automatic: true,
            weekday: Weekday::Friday,
            hour: 4,
            minute: 0,
            route: Route::Direct,
        },
        filter_mode: 5,
        include: vec![],
        exclude: vec![],
    });
    d.nodes.push(Node {
        id: "v".into(),
        subscription: Some("sub".into()),
        settings: NodeSettings::VlessRealityVision(Vision {
            host: "private-canary.example.org".into(),
            port: 443,
            uuid: "01234567-89ab-cdef-0123-456789abcdef".into(),
            sni: "example.org".into(),
            public_key: "A".repeat(43).into(),
            short_id: "00ff".into(),
            spider_x: None,
            fingerprint: Fingerprint::Chrome,
            fingerprint_override: Some(Fingerprint::Firefox),
            timeout_secs: 60,
            allow_insecure: true,
            fragment: Some(Fragment {
                packets: Packets::Tlshello,
                length: Range {
                    start: 100,
                    end: 200,
                },
                max_split: Range {
                    start: 100,
                    end: 200,
                },
                delay_ms: Range { start: 10, end: 20 },
            }),
            noise: false,
        }),
    });
    d.validate().unwrap();
    let p = d.public();
    assert!(p.nodes[0].insecure);
    assert_eq!(p.nodes[0].fingerprint, Some(Fingerprint::Firefox));
    assert!(!serde_json::to_string(&p)
        .unwrap()
        .contains("private-canary"));
    d.subscriptions[0].schedule.minute = 60;
    assert!(d.validate().is_err());
}
#[test]
fn active_bypass_requires_source_or_bridge() {
    let mut d = Document::default();
    d.acls.push(Acl {
        id: "scope".into(),
        enabled: true,
        action: Access::Bypass,
        selector: Selector {
            sources: vec![],
            bridge: None,
            ports: vec![],
            transport: Transport::Both,
        },
    });
    assert!(d.validate().is_err());
    d.acls[0].selector.transport = Transport::Tcp;
    assert!(d.validate().is_err());
    d.acls[0].selector.ports.push(Range { start: 53, end: 53 });
    assert!(d.validate().is_err());
    d.acls[0].enabled = false;
    d.validate().unwrap();
    d.acls[0].enabled = true;
    d.acls[0].selector.ports.clear();
    d.acls[0].selector.transport = Transport::Both;
    d.acls[0].selector.bridge = Some("br-dkr-lan".into());
    d.validate().unwrap();
    d.acls[0].selector.bridge = None;
    d.acls[0]
        .selector
        .sources
        .push(Source::Ip("192.0.2.1".into()));
    d.validate().unwrap();
}

#[test]
fn mapped_dns_destinations() {
    let mut d = Document::default();
    d.nodes.push(Node {
        id: "out".into(),
        subscription: None,
        settings: NodeSettings::Socks {
            host: "example.org".into(),
            port: 1080,
            auth: None,
        },
    });
    d.dns[0].hosts.push(Mapping {
        domain: "sink.example".into(),
        addresses: vec!["0.0.0.0".parse().unwrap()],
    });
    for (addr, valid) in [
        ("2001:db8::1", true),
        ("::ffff:192.0.2.1", true),
        ("::ffff:0.0.0.0", false),
        ("::ffff:224.0.0.1", false),
        ("ff02::1", false),
        ("::", false),
    ] {
        let ip = addr.parse().unwrap();
        d.dns[0].resolver = Resolver::TunnelTcp {
            upstream: std::net::SocketAddr::new(ip, 53),
            node: "out".into(),
        };
        assert_eq!(d.validate().is_ok(), valid);
        d.dns[0].resolver = Resolver::System;
        d.dns[0].bootstrap = vec![ip];
        assert_eq!(d.validate().is_ok(), valid);
        d.dns[0].bootstrap.clear();
    }
}
#[test]
fn bracketed_ipv6_doh() {
    let mut d = Document::default();
    for (authority, valid) in [
        ("[2001:db8::1]", true),
        ("[2001:db8::1]:443", true),
        ("[::1]:0", false),
        ("[::1]:65536", false),
        ("[::1]:", false),
        ("[::1]junk", false),
        ("[::1", false),
        ("::1", false),
        ("user@[::1]", false),
        ("[::1]@host", false),
        ("[192.0.2.1]", false),
    ] {
        d.dns[0].resolver = Resolver::Doh {
            endpoint: format!("https://{authority}/dns-query").into(),
            route: Route::Direct,
        };
        assert_eq!(d.validate().is_ok(), valid);
    }
}

#[test]
fn regex_repetition_bounds() {
    let mut d = Document::default();
    d.rules.push(Rule {
        id: "sites".into(),
        alternatives: vec![Alternative {
            selector: Selector {
                sources: vec![],
                bridge: None,
                ports: vec![],
                transport: Transport::Both,
            },
            domains: vec![],
            exclude_domains: vec![],
            ips: vec![],
            protocols: vec![],
        }],
    });
    for (pattern, valid) in [
        ("a{1000}", true),
        ("a{1001}", false),
        ("a{1001,}", false),
        ("a{1,1001}", false),
        ("(a{50}|b){20}", true),
        ("x(ab{51}|c){20}", false),
        (r"a\{1001\}", true),
    ] {
        d.rules[0].alternatives[0].domains = vec![Domain::Regexp(pattern.into())];
        d.rules[0].alternatives[0].exclude_domains.clear();
        assert_eq!(d.validate().is_ok(), valid);
        d.rules[0].alternatives[0].domains = vec![Domain::Full("example.org".into())];
        d.rules[0].alternatives[0].exclude_domains = vec![Domain::Regexp(pattern.into())];
        assert_eq!(d.validate().is_ok(), valid);
    }
}
