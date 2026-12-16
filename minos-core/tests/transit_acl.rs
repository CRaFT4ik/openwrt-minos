use minos_core::{
    model::{Access, Acl, Range, Selector, Source, Transport},
    transit::{acl::Ordered, compile, compile_with_acl, Inventory, Link, Policy},
};

fn policy() -> Policy {
    Policy {
        wan: vec!["wan".into()],
        internal: vec![Link {
            dev: "lan".into(),
            network: "192.0.2.0".parse().unwrap(),
            prefix: 24,
        }],
        ..Policy::default()
    }
}

fn acl() -> Ordered {
    Ordered {
        l2: vec![],
        rules: vec![Acl {
            enabled: true,
            id: "client".into(),
            action: Access::Bypass,
            selector: Selector {
                bridge: Some("lan".into()),
                sources: vec![],
                ports: vec![],
                transport: Transport::Both,
            },
        }],
    }
}

fn valid(p: &Policy, a: &Ordered) -> bool {
    compile_with_acl(p, &Inventory::default(), None, a).is_ok()
}

#[test]
fn rejects_partial_source_resolution_and_malformed_networks() {
    let mut a = acl();
    for bad in [
        "192.0.2.2/24",
        "192.0.2.0/023",
        "192.0.2.0/23",
        "192.0.2.0/33",
        "192.0.3.2",
        "192.0.2.1\" drop",
        "",
    ] {
        a.rules[0].selector.sources = vec![Source::Ip("192.0.2.1".into()), Source::Ip(bad.into())];
        assert!(!valid(&policy(), &a), "{bad}");
    }
    a.rules[0].selector.sources.clear();
    for bridge in ["wan", "unknown", "lo", "lan\"", ""] {
        a.rules[0].selector.bridge = Some(bridge.into());
        assert!(!valid(&policy(), &a));
    }
    a.rules[0].selector.bridge = None;
    assert!(!valid(&policy(), &a));
}

#[test]
fn verifies_l2_before_using_mac() {
    let mut a = acl();
    a.rules[0].selector.sources = vec![Source::Mac("02:00:00:00:00:01".into())];
    assert!(!valid(&policy(), &a));
    a.l2.push("lan".into());
    assert!(valid(&policy(), &a));
    a.rules[0].selector.sources = vec![Source::Mac("02:00:00:00:00:zz".into())];
    assert!(!valid(&policy(), &a));
}

#[test]
fn incomplete_l2_cannot_skip_a_protect_on_other_ingress() {
    let mut p = policy();
    p.internal.push(Link {
        dev: "docker".into(),
        network: "192.0.3.0".parse().unwrap(),
        prefix: 24,
    });
    let mut a = acl();
    a.l2.push("lan".into());
    a.rules[0].selector.bridge = None;
    a.rules[0].selector.sources = vec![Source::Mac("02:00:00:00:00:01".into())];
    a.rules[0].action = Access::Protect {
        profile: "p".into(),
        dns: "shared".into(),
    };
    let mut allow = acl().rules.remove(0);
    allow.selector.bridge = Some("docker".into());
    a.rules.push(allow);
    assert!(!valid(&p, &a));
    a.l2.push("docker".into());
    assert!(valid(&p, &a));
    p.transparent_port = Some(17000);
    assert!(!valid(&p, &a));
}

#[test]
fn limits_expansion_and_invalid_ranges() {
    let mut a = acl();
    for (start, end) in [(0, 1), (3, 2)] {
        a.rules[0].selector.ports = vec![Range { start, end }];
        assert!(!valid(&policy(), &a));
    }
    a.rules[0].selector.ports = vec![Range { start: 1, end: 1 }; 257];
    assert!(!valid(&policy(), &a));
    a.rules[0].selector.ports.clear();
    a.rules[0].selector.sources = vec![Source::Ip("192.0.2.2".into()); 1025];
    assert!(!valid(&policy(), &a));
    a.rules[0].selector.sources.pop();
    a.rules = vec![a.rules[0].clone(); 128];
    assert!(!valid(&policy(), &a));
}

#[test]
fn transport_exceptions_never_create_rpdb_trust_or_merge_legacy_exceptions() {
    let mut p = policy();
    let mut a = acl();
    let inv = Inventory::default();
    let plain = compile(&p, &inv).unwrap();
    assert_eq!(
        compile_with_acl(&p, &inv, None, &a).unwrap().rpdb,
        plain.rpdb
    );
    a.rules[0].enabled = false;
    a.rules[0].selector.bridge = Some("inactive".into());
    assert_eq!(
        compile_with_acl(&p, &inv, None, &a).unwrap().nft_batch,
        plain.nft_batch
    );
    p.bypass.push("lan".into());
    assert!(!valid(&p, &a));
    p.bypass.clear();
    p.sources.push(minos_core::transit::Source {
        dev: "lan".into(),
        address: "192.0.2.2".parse().unwrap(),
    });
    assert!(!valid(&p, &a));
}

#[test]
fn predicate_budget_is_independent_of_alternative_count() {
    let mut a = acl();
    let selector = &mut a.rules[0].selector;
    selector.ports = (10000..10512)
        .step_by(2)
        .map(|start| Range { start, end: start })
        .collect();
    selector.sources = vec![Source::Ip("192.0.2.2".into()); 256];
    assert!(valid(&policy(), &a));
    a.rules[0]
        .selector
        .sources
        .resize(384, Source::Ip("192.0.2.2".into()));
    assert!(!valid(&policy(), &a));
}

#[test]
fn requires_exact_origin_coverage_and_unique_ports() {
    use minos_core::{
        transit::compile_with_dispatch,
        xray::{Origin::*, Transparent},
    };
    let mut a = acl();
    a.rules[0].action = Access::Protect {
        profile: "p".into(),
        dns: "shared".into(),
    };
    let mut p = policy();
    p.router_vpn = true;
    let valid = |p: &Policy, a: &Ordered, clients, pairs: Vec<_>| {
        let bindings: Vec<_> = pairs
            .into_iter()
            .map(|(origin, port)| Transparent { origin, port })
            .collect();
        compile_with_dispatch(p, &Inventory::default(), None, a, clients, &bindings, true).is_ok()
    };
    let full = || vec![(Client, 1), (Router, 2), (Acl("client".into()), 3)];
    assert!(valid(&p, &a, true, full()));
    assert!(valid(&p, &a, false, vec![(Router, 2)]));
    assert!(!valid(&p, &a, false, full()));
    for index in 0..3 {
        let mut missing = full();
        missing.remove(index);
        assert!(!valid(&p, &a, true, missing));
    }
    for bad in [
        (Client, 4),
        (Router, 4),
        (Acl("client".into()), 4),
        (Acl("unknown".into()), 4),
    ] {
        let mut extra = full();
        extra.push(bad);
        assert!(!valid(&p, &a, true, extra));
    }
    for port in [0, 1, 2, 53] {
        let mut duplicate = full();
        duplicate[2].1 = port;
        assert!(!valid(&p, &a, true, duplicate));
    }
    p.transparent_port = Some(7);
    assert!(!valid(&p, &a, true, full()));
    p.transparent_port = None;
    a.rules.push(a.rules[0].clone());
    assert!(!valid(&p, &a, true, full()));
    a.rules.pop();
    a.rules[0].enabled = false;
    assert!(!valid(&p, &a, true, full()));
    a.rules[0].enabled = true;
    a.rules[0].action = Access::Bypass;
    assert!(!valid(&p, &a, true, full()));
}

#[test]
fn preparation_reserves_union_without_diversion() {
    use minos_core::transit::{compile_reserved, Reservation};
    let guard = |previous, candidate| {
        compile_reserved(
            &policy(),
            &Inventory::default(),
            None,
            &acl(),
            &Reservation {
                previous,
                candidate,
                services: vec![10800],
            },
        )
    };
    let batch = guard(vec![17991, 17992], vec![17992, 17993])
        .unwrap()
        .nft_batch;
    assert!(batch.contains("th dport { 17991, 17992, 17993 } drop"));
    assert!(!batch.contains("tproxy"));
    for bad in [
        vec![0],
        vec![53],
        vec![10800],
        vec![7, 7],
        (1000..2027).collect(),
    ] {
        assert!(guard(bad.clone(), vec![]).is_err());
        assert!(guard(vec![], bad).is_err());
    }
}
