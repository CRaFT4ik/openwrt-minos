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
