#![cfg(target_os = "linux")]
use minos_core::{
    firewall::{publications::*, Controller, Error, Receipt, Scope},
    model::{Document, Listener, ListenerKind, Route},
    topology::{groups, policy::*, Inventory, Watch},
    transit::{self, Publication, Transport::*},
};
use std::process::Command;

fn sample() -> Manifest {
    Manifest {
        wan: "eth1".into(),
        services: vec![Service {
            producer: Producer::Fw4,
            publication: Publication {
                wan: "eth1".into(),
                external: "198.51.100.1".parse().unwrap(),
                port: 18443,
                transport: Tcp,
                zone: 0,
                dev: "br-lan".into(),
                server: "192.168.1.2".parse().unwrap(),
                server_port: 9443,
            },
        }],
        resolver_ports: vec![5053, 5054],
        ..Manifest::default()
    }
}

#[test]
fn unique_approved_services_and_reserved_ports() {
    let mut m = sample();
    let mut d = Document::default();
    assert!(m.validate(&d).is_ok());
    for port in [0, 53, 5053, 5054] {
        let mut bad = sample();
        bad.services[0].publication.port = port;
        assert!(bad.validate(&d).is_err());
    }
    m.services.push(sample().services.remove(0));
    assert!(m.validate(&d).is_err());
    m.services[1].producer = Producer::Docker;
    assert!(m.validate(&d).is_err());
    d.listeners.push(Listener {
        id: "proxy".into(),
        enabled: true,
        bind: "127.0.0.1".parse().unwrap(),
        port: 18443,
        kind: ListenerKind::Http,
        auth: None,
        route: Route::Direct,
    });
    assert!(sample().validate(&d).is_err());
}
#[test]
fn reject_zones_mapped_and_ambiguous_destinations() {
    let d = Document::default();
    for change in 0..5 {
        let mut m = sample();
        let p = &mut m.services[0].publication;
        match change {
            0 => p.zone = 1,
            1 => p.external = "::ffff:198.51.100.1".parse().unwrap(),
            2 => p.server = "::ffff:192.168.1.2".parse().unwrap(),
            3 => p.server = "127.0.0.1".parse().unwrap(),
            _ => p.wan = "unknown".into(),
        }
        assert!(m.validate(&d).is_err());
    }
}

include!("pinned_lab.inc");

fn verified() -> Checks {
    Checks {
        writer_exclusion: true,
        native_firewall: true,
        origins_and_history: true,
        listener_ownership: true,
        proxy_listeners: vec![],
        wildcard_scope: true,
    }
}
fn fixture(producer: Producer, guest: bool, engine: bool) -> Manifest {
    let (wan, dev, v4, v6, net, net6) = if engine {
        (
            "eth1",
            "br-dkr-lan",
            "172.18.0.3",
            "172.18.0.3",
            "172.18.0.0/16",
            "",
        )
    } else if guest {
        (
            "eth1",
            "br-lan",
            "192.168.1.2",
            "2001:db8:1::2",
            "192.168.1.0/24",
            "2001:db8:1::/64",
        )
    } else {
        (
            "wan",
            "containers",
            "192.0.2.6",
            "2001:db8:2::2",
            "192.0.2.4/30",
            "2001:db8:2::/64",
        )
    };
    let mut m = Manifest {
        wan: wan.into(),
        wan_masquerade: guest,
        ..Manifest::default()
    };
    if guest {
        m.resolver_ports = vec![5053, 5054];
        m.dns_redirect = Some("br-lan".into());
    }
    if producer == Producer::Docker {
        m.docker_masquerade.push((dev.into(), net.parse().unwrap()));
        if engine {
            m.docker_masquerade
                .push(("docker0".into(), "172.17.0.0/16".parse().unwrap()));
        } else {
            m.docker_masquerade
                .push((dev.into(), net6.parse().unwrap()));
        }
    }
    for (external, server) in [("198.51.100.1", v4), ("2001:db8:4::1", v6)] {
        for (port, server_port, transport) in [(18443, 9443, Tcp), (18120, 18120, Udp)] {
            m.services.push(Service {
                producer: if engine && external.contains(':') {
                    Producer::HostProxy
                } else {
                    producer
                },
                publication: Publication {
                    wan: wan.into(),
                    external: external.parse().unwrap(),
                    port,
                    transport,
                    zone: 0,
                    dev: dev.into(),
                    server: server.parse().unwrap(),
                    server_port,
                },
            });
        }
    }
    m
}
#[test]
#[ignore = "isolated OpenWrt Docker VM only"]
fn openwrt_docker() {
    let m = fixture(Producer::Docker, true, true);
    let doc = Document::default();
    let policy = transit::Policy::default();
    let mut c = verified();

    assert!(m.check_kernel(&doc, &policy, None, &c).is_err());
    c.proxy_listeners = proxies();
    m.check_kernel(&doc, &policy, None, &c).unwrap();
}
#[test]
#[ignore = "isolated OpenWrt fw4 VM only"]
fn openwrt_fw4() {
    exercise(Producer::Fw4, true, false)
}
#[test]
#[ignore = "isolated OpenWrt xt VM only"]
fn openwrt_xt() {
    let mut e = Watch::subscribe().unwrap().acquire().unwrap();
    let mut i = intent(
        e.inventory(),
        &[
            ("eth0", Role::Port),
            ("eth1", Role::Wan),
            ("br-lan", Role::Client { mac_visible: false }),
        ],
    );
    i.verified.native_nat = false;
    let m = fixture(Producer::Docker, true, false);
    let doc = Document::default();
    m.check_kernel(&doc, &i.policy, None, &verified()).unwrap();
    assert!(m.attest(&mut e, &doc, i, None, &verified()).is_err());
}
#[test]
#[ignore = "isolated OpenWrt xt VM with veth bridge only"]
fn openwrt_xt_veth() {
    exercise(Producer::Docker, true, false)
}
#[test]
#[ignore = "lab/test_publications.py only"]
fn kernel() {
    let p = if std::env::var("PRODUCER").unwrap() == "xt" {
        Producer::Docker
    } else {
        Producer::Fw4
    };
    exercise(p, false, std::env::var("STAGE").unwrap() == "deny");
}
fn exercise(producer: Producer, guest: bool, deny: bool) {
    let mut e = Watch::subscribe().unwrap().acquire().unwrap();
    let client = Role::Client { mac_visible: false };
    let roles = if guest && producer == Producer::Docker {
        vec![
            ("xtport", Role::Port),
            ("eth1", Role::Wan),
            ("br-lan", Role::Docker),
        ]
    } else if guest {
        vec![
            ("eth0", Role::Port),
            ("eth1", Role::Wan),
            ("br-lan", client),
        ]
    } else {
        vec![
            ("clients", client),
            ("lan", Role::Port),
            ("containers", Role::Docker),
            ("docker", Role::Port),
            ("bypass", client),
            ("wan", Role::Wan),
            ("tunnel", client),
        ]
    };
    let d = Document::default();
    let mut m = fixture(producer, guest, false);
    if !guest && std::env::var("STAGE").unwrap() == "masquerade" {
        m.services.clear();
        check_bridge_roles(&mut e, &roles, &m);
        return;
    }
    let attest = |e: &mut minos_core::topology::Evidence, m: &Manifest, c: &Checks| {
        let mut i = intent(e.inventory(), &roles);
        i.verified.native_nat = false;
        m.attest(e, &d, i, None, c)
    };
    if deny {
        assert!(attest(&mut e, &m, &verified()).is_err());
        return;
    }
    if !guest && producer == Producer::Docker {
        check_bridge_roles(&mut e, &roles, &m);
    }
    if !guest {
        let mut c = verified();
        c.origins_and_history = false;
        assert!(attest(&mut e, &m, &c).is_err());
        for mutation in 0..4 {
            let mut bad = fixture(producer, false, false);
            let p = &mut bad.services[0].publication;
            match mutation {
                0 => p.server_port += 1,
                1 => p.external = "198.51.100.2".parse().unwrap(),
                2 => p.dev = "clients".into(),
                _ => {
                    bad.services.pop();
                }
            }
            assert!(attest(&mut e, &bad, &verified()).is_err());
        }
    }
    let i = attest(&mut e, &m, &verified()).unwrap();
    let targets: Vec<_> = i
        .assignments
        .iter()
        .filter(|a| !matches!(a.role, Role::Port))
        .map(|a| (a.index, a.name.as_str()))
        .collect();
    let mut pool = groups::Pool::new(123456780, 123456799).unwrap();
    let base = transit::Policy::default();
    let pending = pool
        .reserve(
            &mut e,
            &targets,
            groups::Checks {
                policy: &base,
                active: None,
                exclusive: true,
                opaque_users_excluded: true,
                durable_range: true,
            },
        )
        .unwrap();
    let (mut e, admission) = pending
        .assign(e, |writes| {
            for w in writes {
                assert!(Command::new("ip")
                    .args([
                        "link",
                        "set",
                        "dev",
                        w.name(),
                        "group",
                        &w.group().to_string()
                    ])
                    .status()
                    .unwrap()
                    .success());
            }
            Ok(())
        })
        .unwrap();
    let i = attest(&mut e, &m, &verified()).unwrap();
    assert_eq!(i.policy.published.len(), 4);
    let prepared = e
        .prepare(&admission, &d, i, transit::Inventory::default(), true)
        .unwrap();
    let plan = prepared.guarded();
    Receipt::check_pinned(plan, SCOPE, &mut Lab, &mut e, None).unwrap();
    let (receipt, _) = Receipt::install_pinned(plan, SCOPE, &mut Lab, &mut e, None).unwrap();
    if !guest {
        assert!(m.check_kernel(&d, &base, None, &verified()).is_err());
        let mut i = intent(e.inventory(), &roles);
        i.verified.native_nat = false;
        let active = Some((&receipt, SCOPE));
        let mut changed = Watch::subscribe().unwrap().acquire().unwrap();
        assert!(m
            .attest(&mut changed, &d, i.clone(), active, &verified())
            .is_err());
        let next = Scope {
            boot: [1; 16],
            generation: 2,
        };
        assert!(m
            .attest(&mut e, &d, i.clone(), Some((&receipt, next)), &verified())
            .is_err());
        let renewed = m.attest(&mut e, &d, i, active, &verified()).unwrap();
        assert_eq!(renewed.policy.published.len(), 4);
    }
}

#[test]
fn rejects_broad_names_and_overlapping_masquerades() {
    let doc = Document::default();
    for change in 0..5 {
        let mut m = fixture(Producer::Docker, false, false);
        match change {
            0 => m.services[0].publication.dev = "br*".into(),
            1 => m
                .docker_masquerade
                .push(("other".into(), "192.0.2.0/24".parse().unwrap())),
            2 => m.dns_redirect = Some("wan".into()),
            3 => m.docker_masquerade[0].0 = "other".into(),
            _ => m.services[0].publication.server = "192.0.2.7".parse().unwrap(),
        }
        assert!(m.validate(&doc).is_err(), "change {change}");
    }
}

#[test]
fn runtime_resolver_must_not_collide_with_publication() {
    use minos_core::{
        dispatch::{Prepared, Settings},
        xray::{Origin, Transparent},
    };
    let doc = Document::default();
    let policy = transit::Policy {
        internal: vec![transit::Link {
            dev: "br-lan".into(),
            network: "192.168.1.0".parse().unwrap(),
            prefix: 24,
        }],
        wan: vec!["eth1".into()],
        published: vec![sample().services.remove(0).publication],
        ..Default::default()
    };
    let bind = |resolver| {
        let s = Settings {
            loopback_isolated: true,
            transparent: vec![Transparent {
                origin: Origin::Client,
                port: 17991,
            }],
            resolver,
            transit_fake: None,
            local_fake: None,
            first_private: 23000,
            probe_ip: "127.0.0.1".parse().unwrap(),
            transit_probe: 24000,
            local_probe: 25000,
            dual_stack: &[10800, 10801, 10802],
        };
        Prepared::new(&doc, policy.clone(), Default::default(), vec![], true)
            .unwrap()
            .bind(s, |_| None, &[])
    };
    assert!(bind("127.0.0.1:21553".parse().unwrap()).is_ok());
    assert!(bind("127.0.0.1:18443".parse().unwrap()).is_err());
}

fn proxies() -> Vec<Proxy> {
    let mut listeners = vec![];
    for (transport, port, dest) in [(Tcp, 18443, 9443), (Udp, 18120, 18120)] {
        for host in ["0.0.0.0", "[::]"] {
            listeners.push(Proxy {
                transport,
                bind: format!("{host}:{port}").parse().unwrap(),
                backend: format!("172.18.0.3:{dest}").parse().unwrap(),
            });
        }
    }
    listeners
}
#[test]
fn independent_proxy_listeners_must_agree_in_both_directions() {
    let m = fixture(Producer::Docker, true, true);
    let mut c = verified();
    c.proxy_listeners = proxies();
    assert!(m.check_listeners(&c).is_ok());
    c.proxy_listeners[3].backend.set_port(18130);
    assert!(m.check_listeners(&c).is_err());
    c.proxy_listeners.pop();
    assert!(m.check_listeners(&c).is_err());
    c.proxy_listeners = proxies();
    c.proxy_listeners.push(c.proxy_listeners[0]);
    assert!(m.check_listeners(&c).is_err());
}

fn check_bridge_roles(
    e: &mut minos_core::topology::Evidence,
    roles: &[(&str, Role)],
    m: &Manifest,
) {
    use minos_core::model::{Access, Acl, Selector, Source, Transport};
    let mut valid = intent(e.inventory(), roles);
    valid.verified.native_nat = false;
    let mut stale = valid.clone();
    stale
        .assignments
        .iter_mut()
        .find(|a| a.name == "containers")
        .unwrap()
        .role = Role::Client { mac_visible: true };
    let mut d = Document::default();
    m.attest(e, &d, valid.clone(), None, &verified()).unwrap();
    let stale_admitted = m.attest(e, &d, stale.clone(), None, &verified()).is_ok();
    d.acls.push(Acl {
        id: "test".into(),
        enabled: true,
        selector: Selector {
            bridge: Some("containers".into()),
            sources: vec![Source::Ip("192.0.2.6".into())],
            transport: Transport::Both,
            ports: vec![],
        },
        action: Access::Bypass,
    });
    let stale_bypass = m.attest(e, &d, stale, None, &verified()).is_ok();
    assert_eq!((stale_admitted, stale_bypass), (false, false));
    assert!(m.attest(e, &d, valid.clone(), None, &verified()).is_err());
    d.acls[0].selector.sources = vec![Source::Ip("192.0.2.4/30".into())];
    m.attest(e, &d, valid, None, &verified()).unwrap();
}
