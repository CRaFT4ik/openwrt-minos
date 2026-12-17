#![cfg(target_os = "linux")]
use minos_core::{
    dispatch::{Prepared, Settings},
    model::*,
    transit::{Inventory, Link, Policy},
    xray::{Error, FakePool, Origin, Transparent},
};
#[path = "support/snapshot.rs"]
mod snapshot;

fn link(dev: &str, network: &str) -> Link {
    Link {
        dev: dev.into(),
        network: network.parse().unwrap(),
        prefix: 24,
    }
}
fn binding(origin: Origin, port: u16) -> Transparent {
    Transparent { origin, port }
}
fn settings() -> Settings<'static> {
    Settings {
        loopback_isolated: true,
        transparent: vec![binding(Origin::Client, 17991)],
        resolver: "127.0.0.1:21553".parse().unwrap(),
        transit_fake: None,
        local_fake: None,
        first_private: 23000,
        probe_ip: "127.0.0.1".parse().unwrap(),
        transit_probe: 24000,
        local_probe: 25000,
        dual_stack: &[10800, 10801, 10802],
    }
}
fn prepare(doc: &Document) -> Result<Prepared<'_>, Error> {
    let policy = Policy {
        internal: vec![link("br-test0", "192.0.2.0"), link("br-test1", "192.0.3.0")],
        ..Policy::default()
    };
    Prepared::new(doc, policy, Inventory::default(), vec![], true)
}
fn compile(doc: &Document, s: Settings) -> Result<minos_core::dispatch::Bound, Error> {
    prepare(doc)?.bind(
        s,
        |_| Some("127.0.0.1".parse().unwrap()),
        &["n1", "n2", "n3", "n4", "n5", "n6", "n7"],
    )
}
fn imported() -> Document {
    use minos_core::import::{preview, Snapshot};
    let mut d =
        preview(Snapshot::decode(&serde_json::to_vec(&snapshot::fixture()).unwrap()).unwrap())
            .unwrap()
            .into_candidate()
            .unwrap();
    // Import does not authorize a health URL. Supply the controller's explicit probe.
    d.health=serde_json::from_str(r#"{"enabled":true,"timeout_secs":3,"interval_secs":60,"probe":"https://test.invalid/check"}"#).unwrap();
    d
}
fn imported_settings() -> Settings<'static> {
    let mut s = settings();
    s.transparent.push(binding(Origin::Router, 17992));
    s.transit_fake = Some(FakePool {
        network: "198.19.0.0/16".parse().unwrap(),
        size: 4096,
    });
    s.local_fake = Some(FakePool {
        network: "198.18.0.0/16".parse().unwrap(),
        size: 4096,
    });
    s
}
#[test]
fn missing_loopback_attestation_blocks_activation() {
    let mut s = imported_settings();
    s.loopback_isolated = false;
    assert!(matches!(compile(&imported(), s), Err(Error::Transit)));
}

#[test]
fn import_preserves_both_bridges_dns_and_all_engines() {
    let mut d = imported();
    let guard = prepare(&d).unwrap();
    let batch = &guard.guarded().nft_batch;
    for name in ["br-test0", "br-test1"] {
        assert!(batch.contains(&format!("acl iifname \"{name}\"")));
    }
    assert!(batch.contains("redirect") && !batch.contains("tproxy"));
    let live = compile(&d, imported_settings()).unwrap();
    assert!(live.transit().is_some() && live.local().is_some());
    for port in ["17991", "17992"] {
        for target in ["ip to 127.0.0.1:", "ip6 to [::1]:"] {
            assert!(live
                .plan()
                .nft_batch
                .contains(&format!("tproxy {target}{port}")));
        }
    }
    d.listeners.clear();
    let mut s = imported_settings();
    s.local_fake = None;
    assert!(compile(&d, s).unwrap().local().is_none());
}
#[test]
fn reject_cross_engine_collisions_and_missing_source_evidence() {
    let mut d = imported();
    for port in [
        53, 5053, 10800, 10801, 10802, 21553, 23000, 23001, 24000, 25000,
    ] {
        let mut s = imported_settings();
        s.transparent[1].port = port;
        assert!(compile(&d, s).is_err(), "{port}");
    }
    for port in [10800, 23000, 23001, 25000] {
        let mut s = imported_settings();
        s.transit_probe = port;
        assert!(compile(&d, s).is_err(), "{port}");
    }
    let mut s = imported_settings();
    s.local_fake.as_mut().unwrap().network = s.transit_fake.as_ref().unwrap().network;
    assert!(compile(&d, s).is_err());
    d.acls[0]
        .selector
        .sources
        .push(Source::Mac("02:00:00:00:00:01".into()));
    assert!(prepare(&d).is_err());
}
#[test]
fn document_controls_independent_flags_and_requires_exact_origins() {
    for client in [true, false] {
        for router in [true, false] {
            for kill in [true, false] {
                let d = Document {
                    client_vpn: client,
                    router_vpn: router,
                    kill_switch: kill,
                    ..Document::default()
                };
                let mut s = settings();
                if !client {
                    s.transparent.clear();
                }
                if router {
                    s.transparent.push(binding(Origin::Router, 17992));
                }
                let live = compile(&d, s).unwrap();
                assert_eq!(live.transit().is_some(), client || router);
                assert!(live.local().is_some());
                assert_eq!(live.plan().nft_batch.contains("17991"), client);
                assert_eq!(live.plan().nft_batch.contains("17992"), router);
                assert_eq!(
                    live.plan().nft_batch.contains("chain inet minos guard"),
                    kill
                );
                assert_eq!(compile(&d, settings()).is_ok(), client && !router);
            }
        }
    }
}
fn synthetic() -> Document {
    let mut d = Document {
        router_vpn: true,
        ..Document::default()
    };
    let mut p = d.profiles[0].clone();
    p.id = "allow".into();
    p.fallback = Route::Direct;
    d.profiles.push(p);
    for (dev, action) in [
        (
            "lan",
            Access::Protect {
                profile: "allow".into(),
                dns: "local".into(),
            },
        ),
        ("docker", Access::Bypass),
    ] {
        d.acls.push(Acl {
            id: dev.into(),
            enabled: true,
            selector: Selector {
                bridge: Some(dev.into()),
                sources: vec![],
                ports: vec![],
                transport: Transport::Both,
            },
            action,
        });
    }
    d
}
fn synthetic_settings() -> Settings<'static> {
    let mut s = settings();
    s.transparent.extend([
        binding(Origin::Router, 17992),
        binding(Origin::Acl("lan".into()), 17993),
    ]);
    s
}
#[test]
fn each_origin_consumes_four_runtime_sockets() {
    for count in [128, 129] {
        let mut d = synthetic();
        let mut s = synthetic_settings();
        for index in 3..count {
            let mut acl = d.acls[0].clone();
            acl.id = format!("origin-{index}");
            s.transparent
                .push(binding(Origin::Acl(acl.id.clone()), 18000 + index));
            d.acls.push(acl);
        }
        let policy = Policy {
            internal: vec![link("lan", "192.0.2.0"), link("docker", "192.0.3.0")],
            ..Policy::default()
        };
        let bound = Prepared::new(&d, policy, Inventory::default(), vec![], false)
            .unwrap()
            .bind(s, |_| None, &[]);
        if count == 128 {
            bound.unwrap();
        } else {
            assert!(matches!(bound, Err(Error::Listener)));
        }
    }
}

#[test]
fn no_partial_binding_or_dns_substitution() {
    let mut d = synthetic();
    let policy = || Policy {
        internal: vec![link("lan", "192.0.2.0"), link("docker", "192.0.3.0")],
        ..Policy::default()
    };
    let prepare = |d: &Document, s| {
        Prepared::new(d, policy(), Inventory::default(), vec![], false)?.bind(s, |_| None, &[])
    };
    let active = prepare(&d, synthetic_settings()).unwrap();
    assert!(!active.plan().nft_batch.contains("redirect"));
    let mut s = synthetic_settings();
    s.transparent.pop();
    assert!(prepare(&d, s).is_err());
    let mut dns = d.dns[0].clone();
    dns.id = "other".into();
    d.dns.push(dns);
    d.acls[0].action = Access::Protect {
        profile: "allow".into(),
        dns: "other".into(),
    };
    assert!(prepare(&d, synthetic_settings()).is_err());
    d.acls[0].action = Access::Protect {
        profile: "unknown".into(),
        dns: "local".into(),
    };
    assert!(prepare(&d, synthetic_settings()).is_err());
}

#[test]
#[ignore = "run via lab/test_dispatch.py in router namespace"]
fn engines() {
    use minos_core::xray::runtime::Supervisor;
    use std::{
        env,
        io::{stdin, BufRead},
        path::PathBuf,
    };
    let root = PathBuf::from(env::var("MINOS_TOOLS").unwrap()).join("xray-dist");
    let supervisor = || Supervisor::new(root.join("xray"), root.clone(), None).unwrap();
    let mut lines = stdin().lock().lines();
    let mut doc = synthetic();
    if env::var_os("NO_LOCAL").is_some() {
        doc.listeners.clear();
    }
    let mut pair = None;
    for stage in ["guard", "live", "stop"] {
        let request = lines.next().unwrap().unwrap();
        let (p, i): (Policy, Inventory) = serde_json::from_str(&request).unwrap();
        let prep = Prepared::new(&doc, p, i, vec![], true).unwrap();
        if stage == "live" {
            let bound = prep.bind(synthetic_settings(), |_| None, &[]).unwrap();
            assert_eq!(
                bound.transparent_ports().collect::<Vec<_>>(),
                [17991, 17992, 17993]
            );
            if !doc.listeners.is_empty() {
                let busy = std::net::TcpListener::bind("127.0.0.1:10800").unwrap();
                let (p, i): (Policy, Inventory) = serde_json::from_str(&request).unwrap();
                let failed = Prepared::new(&doc, p, i, vec![], true)
                    .unwrap()
                    .bind(synthetic_settings(), |_| None, &[])
                    .unwrap();
                assert!(failed
                    .launch(
                        supervisor().qualify_transparent_udp().unwrap(),
                        supervisor(),
                        || true,
                        || true
                    )
                    .is_err());
                drop(busy);
            }
            let (plan, mut transit, mut local) = bound
                .launch(
                    supervisor().qualify_transparent_udp().unwrap(),
                    supervisor(),
                    || true,
                    || true,
                )
                .unwrap();
            let pid = transit.ready(true).unwrap();
            if !doc.listeners.is_empty() {
                assert_ne!(pid, local.ready(true).unwrap());
            }
            pair = Some((transit, local));
            println!("PLAN {}", serde_json::to_string(&plan).unwrap());
        } else {
            let bound = prep.bind(synthetic_settings(), |_| None, &[]).unwrap();
            println!(
                "PLAN {}",
                serde_json::to_string(bound.preparation()).unwrap()
            );
        }
    }
    assert_eq!(lines.next().unwrap().unwrap(), "done");
    drop(pair);
}

#[test]
#[ignore = "run via lab/test_dispatch.py in router namespace"]
fn imported_configs() {
    use minos_core::xray::runtime::Supervisor;
    use std::{env, path::PathBuf};
    let root = PathBuf::from(env::var("MINOS_TOOLS").unwrap()).join("xray-dist");
    let assets = PathBuf::from(env::var("DISPATCH_ASSETS").unwrap());
    let sup = Supervisor::new(root.join("xray"), assets, None)
        .unwrap()
        .qualify_transparent_udp()
        .unwrap();
    let bound = compile(&imported(), imported_settings()).unwrap();
    sup.preflight(bound.transit().unwrap()).unwrap();
    sup.preflight(bound.local().unwrap()).unwrap();
}

#[test]
fn unsupported_default_dns_must_not_fall_back_to_shared_resolver() {
    let mut doc = imported();
    doc.default_dns = "legacy".into();
    assert!(compile(&doc, imported_settings()).is_err());
}

#[test]
fn shared_fake_answers_require_a_dedicated_resolver_path() {
    for mut d in [Document::default(), imported()] {
        let active = d.default_dns.clone();
        let mut unused = d.dns.iter().find(|p| p.id == active).unwrap().clone();
        unused.id = "unused".into();
        unused.fake_dns = true;
        d.dns.push(unused);
        prepare(&d).unwrap();
        d.dns.iter_mut().find(|p| p.id == active).unwrap().fake_dns = true;
        assert!(matches!(prepare(&d), Err(Error::Dns)));
    }
}

#[test]
fn mapped_wildcard_requires_native_dual_stack_approval() {
    let mut d = Document::default();
    d.listeners[0].bind = "::ffff:0.0.0.0".parse().unwrap();
    let mut s = settings();
    s.dual_stack = &[];
    assert!(matches!(compile(&d, s), Err(Error::Listener)));
    compile(&d, settings()).unwrap();
}

#[test]
fn mapped_wildcard_requires_relay_dual_stack_approval() {
    let mut d = imported();
    d.listeners
        .iter_mut()
        .find(|l| l.port == 10800)
        .unwrap()
        .bind = "::ffff:0.0.0.0".parse().unwrap();
    let mut s = imported_settings();
    s.dual_stack = &[10801, 10802];
    assert!(matches!(compile(&d, s), Err(Error::Listener)));
    compile(&d, imported_settings()).unwrap();
}

#[test]
fn all_approved_wildcards_conflict_with_specific_ipv6() {
    let mut d = Document::default();
    let mut other = d.listeners[0].clone();
    other.id = "other".into();
    other.bind = "::1".parse().unwrap();
    d.listeners.push(other);
    for addr in ["::ffff:0.0.0.0", "0.0.0.0", "::"] {
        d.listeners[0].bind = addr.parse().unwrap();
        assert!(d.validate().is_err(), "{addr}");
        assert!(compile(&d, settings()).is_err());
    }
    d.listeners[0].bind = "::ffff:127.0.0.1".parse().unwrap();
    compile(&d, settings()).unwrap();
    d.listeners[1].bind = "127.0.0.1".parse().unwrap();
    assert!(d.validate().is_err());
}

#[test]
fn previous_private_ports_must_not_overlap_candidate_services() {
    let doc = imported();
    let bind = |old: &[u16]| {
        prepare(&doc).unwrap().bind_transition(
            imported_settings(),
            old,
            |_| Some("127.0.0.1".parse().unwrap()),
            &["n1", "n2", "n3", "n4", "n5", "n6", "n7"],
        )
    };
    for service in [10800, 21553, 24000, 25000, 5053, 23000] {
        assert!(bind(&[service]).is_err());
    }
    let bound = bind(&[17990, 17992]).unwrap();
    assert!(bound
        .preparation()
        .nft_batch
        .contains("17990, 17991, 17992"));
    assert!(!bound.plan().nft_batch.contains("17990"));
}

#[test]
fn active_probe_interval_must_cover_the_controller_window() {
    let mut d = imported();
    d.health.timeout_secs = 1;
    for interval in [2, 4, 9] {
        d.health.interval_secs = interval;
        assert!(matches!(
            compile(&d, imported_settings()),
            Err(Error::Unsupported)
        ));
    }
    d.health.interval_secs = 10;
    compile(&d, imported_settings()).unwrap();
}
