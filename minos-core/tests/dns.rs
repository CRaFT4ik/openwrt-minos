use minos_core::{dns::*, model::Resolver};
use std::net::SocketAddr;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn fixture() -> (Resolver, Approval, Inventory, Evidence) {
    let servers: Vec<_> = (5053..=5055)
        .map(|p| SocketAddr::from(([127, 0, 0, 1], p)))
        .collect();
    let mut domains: Vec<_> = (0..4)
        .map(|i| Exception {
            domain: format!("_acme-challenge.site{}.test", i / 2),
            target: Some(SocketAddr::from(([192, 0, 2, 1 + i % 2], 53))),
        })
        .collect();
    domains.extend((0..11).map(|i| Exception {
        domain: format!("zone{i}.lan"),
        target: None,
    }));
    let persisted = Config {
        no_resolv: true,
        servers: servers.clone(),
        domains: domains[..9].to_vec(),
    };
    let active = Config {
        domains: domains.clone(),
        ..persisted.clone()
    };
    let included = domains[9..].to_vec();
    let primary = addr("127.0.0.1:53");
    let all = servers.iter().copied().chain([primary]).collect::<Vec<_>>();
    (
        Resolver::Dnsmasq {
            local_doh: servers.clone(),
        },
        Approval {
            domains,
            system_confirmed: false,
            guarded: false,
        },
        Inventory {
            generation: 10,
            primary,
            persisted,
            active,
            included,
            complete: true,
            other_owner: false,
            automatic: false,
            backup_present: false,
            force_dns: false,
            proxy: Some(Proxy {
                running: true,
                listeners: servers,
            }),
            resolv_servers: vec![],
        },
        Evidence {
            generation: 10,
            udp: all.clone(),
            tcp: all,
        },
    )
}

#[test]
fn explicit_requires_every_listener_and_transport() {
    let (r, a, i, e) = fixture();
    let plan = preflight(&r, &a, &i).unwrap();
    assert!(plan.changes.is_empty());
    assert_eq!(plan.direct_exceptions, 4);
    assert!(plan.ready(&e));
    for n in 0..4 {
        let mut missing = e.clone();
        missing.tcp.remove(n);
        assert!(!plan.ready(&missing));
        let mut missing = e.clone();
        missing.udp.remove(n);
        assert!(!plan.ready(&missing));
    }
}
#[test]
fn automatic_handover_snapshots_domains_before_stale_restore() {
    let (r, mut a, mut i, e) = fixture();
    i.automatic = true;
    i.backup_present = true;
    i.force_dns = true;
    assert_eq!(preflight(&r, &a, &i).err(), Some(Error::GuardRequired));
    a.guarded = true;
    let plan = preflight(&r, &a, &i).unwrap();
    assert_eq!(
        plan.changes,
        vec![
            Change::Snapshot,
            Change::StopAutomatic,
            Change::DisableAutomatic,
            Change::DisableForceDns,
            Change::Pin(i.persisted.clone()),
            Change::RestartProxy,
            Change::ReloadPrimary
        ]
    );
    assert!(!plan.ready(&e));
    let check = Check::new("probe.example", Answer::A([192, 0, 2, 1])).unwrap();
    assert_eq!(
        plan.probe(&check, std::time::Duration::ZERO).err(),
        Some(ProbeError::Pending)
    );
    i.automatic = false;
    assert_eq!(preflight(&r, &a, &i).err(), Some(Error::AmbiguousOwner));
}
#[test]
fn force_dns_alone_and_foreign_control_block() {
    let (r, mut a, mut i, e) = fixture();
    i.force_dns = true;
    assert_eq!(preflight(&r, &a, &i).err(), Some(Error::GuardRequired));
    a.guarded = true;
    let p = preflight(&r, &a, &i).unwrap();
    assert_eq!(
        p.changes,
        vec![Change::DisableForceDns, Change::RestartProxy]
    );
    assert!(!p.ready(&e));
    i.other_owner = true;
    assert_eq!(preflight(&r, &a, &i).err(), Some(Error::AmbiguousOwner));
}
#[test]
fn drift_requires_guard_and_reinspection() {
    let (r, mut a, i, e) = fixture();
    for n in 0..4 {
        let mut drift = i.clone();
        match n {
            0 => drift.persisted.no_resolv = false,
            1 => drift.active.no_resolv = false,
            2 => drift.persisted.servers.clear(),
            _ => drift.active.servers.push(addr("192.0.2.1:53")),
        }
        a.guarded = false;
        assert_eq!(preflight(&r, &a, &drift).err(), Some(Error::GuardRequired));
        a.guarded = true;
        let p = preflight(&r, &a, &drift).unwrap();
        assert!(!p.ready(&e));
        assert_eq!(p.changes.last(), Some(&Change::ReloadPrimary));
        assert_eq!(
            p.changes.contains(&Change::Pin(i.persisted.clone())),
            n == 0 || n == 2
        );
    }
}
#[test]
fn reject_unknown_includes_foreign_domains_and_wildcards() {
    let (r, a, i, _) = fixture();
    for n in 0..5 {
        let mut bad = i.clone();
        match n {
            0 => bad.complete = false,
            1 => bad.included.clear(),
            2 => bad.active.domains.clear(),
            3 => bad.persisted.domains[0].target = None,
            _ => bad.active.domains[0].target = Some(addr("192.0.2.2:53")),
        }
        assert!(preflight(&r, &a, &bad).is_err());
    }
    for name in [
        "",
        "#",
        "*",
        "/x/",
        "*.test",
        "foo\nsecret",
        ".",
        "a..b",
        "a#b",
    ] {
        let (mut a, mut i) = (a.clone(), i.clone());
        for d in [
            &mut a.domains,
            &mut i.persisted.domains,
            &mut i.active.domains,
        ] {
            d[0].domain = name.into();
        }
        assert_eq!(preflight(&r, &a, &i).err(), Some(Error::InvalidException));
    }
}
#[test]
fn no_proxy_fallback_or_stale_socket() {
    let (r, a, mut i, _) = fixture();
    i.proxy.as_mut().unwrap().running = false;
    assert_eq!(preflight(&r, &a, &i).err(), Some(Error::ProxyStopped));
    i.proxy.as_mut().unwrap().running = true;
    i.proxy.as_mut().unwrap().listeners.pop();
    assert_eq!(preflight(&r, &a, &i).err(), Some(Error::ListenerMismatch));
    i.proxy = None;
    assert_eq!(preflight(&r, &a, &i).err(), Some(Error::ProxyMissing));
}
#[test]
fn reject_loops_and_unsupported_paths() {
    let (_, a, i, _) = fixture();
    for list in [
        vec![],
        vec![i.primary],
        vec![addr("[::1]:53")],
        vec![addr("127.0.0.1:0")],
        vec![addr("192.0.2.1:5053")],
        vec![addr("[::1]:5053"); 2],
    ] {
        let mut i = i.clone();
        i.proxy.as_mut().unwrap().listeners = list.clone();
        assert_eq!(
            preflight(&Resolver::Dnsmasq { local_doh: list }, &a, &i).err(),
            Some(Error::InvalidListener)
        );
    }
    assert_eq!(
        preflight(
            &Resolver::TunnelTcp {
                node: "id".into(),
                upstream: i.primary
            },
            &a,
            &i
        )
        .err(),
        Some(Error::Unsupported)
    );
    let mut a = a;
    let mut i = i;
    for d in [
        &mut a.domains,
        &mut i.persisted.domains,
        &mut i.active.domains,
    ] {
        d[0].target = Some(addr("[::ffff:127.0.0.1]:53"));
    }
    assert_eq!(
        preflight(&Resolver::System, &a, &i).err(),
        Some(Error::InvalidException)
    );
}
#[test]
fn system_is_explicit_and_needs_observed_upstreams() {
    let (_, mut a, mut i, _) = fixture();
    i.proxy = None;
    i.persisted.servers.clear();
    i.active.servers.clear();
    i.persisted.no_resolv = false;
    i.active.no_resolv = false;
    i.resolv_servers.push(addr("192.0.2.1:53"));
    assert_eq!(
        preflight(&Resolver::System, &a, &i).err(),
        Some(Error::ConfirmSystem)
    );
    a.system_confirmed = true;
    let plan = preflight(&Resolver::System, &a, &i).unwrap();
    assert!(plan.changes.is_empty());
    assert!(plan.ready(&Evidence {
        generation: 10,
        udp: vec![i.primary],
        tcp: vec![i.primary]
    }));
    i.resolv_servers.clear();
    assert!(preflight(&Resolver::System, &a, &i).is_err());
    i.resolv_servers.push(i.primary);
    assert!(preflight(&Resolver::System, &a, &i).is_err());
    i.active.servers.push(addr("192.0.2.2:53"));
    i.persisted.servers.clone_from(&i.active.servers);
    i.resolv_servers.insert(0, addr("192.0.2.1:53"));
    assert_eq!(
        preflight(&Resolver::System, &a, &i).err(),
        Some(Error::UnsafeSystem)
    );
    i.active.no_resolv = true;
    i.persisted.no_resolv = true;
    assert!(preflight(&Resolver::System, &a, &i).is_ok());
}
#[test]
fn reject_duplicate_acme_target() {
    let (r, mut a, mut i, _) = fixture();
    for d in [
        &mut a.domains,
        &mut i.persisted.domains,
        &mut i.active.domains,
    ] {
        d[1] = d[0].clone();
    }
    assert_eq!(preflight(&r, &a, &i).err(), Some(Error::InvalidException));
}
#[test]
fn reject_mixed_local_and_remote_zone() {
    let (r, mut a, mut i, _) = fixture();
    for d in [
        &mut a.domains,
        &mut i.persisted.domains,
        &mut i.active.domains,
    ] {
        d[1].target = None;
    }
    assert_eq!(preflight(&r, &a, &i).err(), Some(Error::InvalidException));
}
#[test]
fn reject_scoped_alias_of_same_proxy() {
    let (_, a, mut i, _) = fixture();
    let local_doh = vec![addr("[::1]:5053"), addr("[::1%1]:5053")];
    i.proxy.as_mut().unwrap().listeners = local_doh.clone();
    assert_eq!(
        preflight(&Resolver::Dnsmasq { local_doh }, &a, &i).err(),
        Some(Error::InvalidListener)
    );
}
#[test]
fn generation_must_match_even_after_system_upstream_change() {
    let (_, mut a, mut i, _) = fixture();
    a.system_confirmed = true;
    i.proxy = None;
    i.persisted.servers = vec![addr("192.0.2.1:53")];
    i.active.servers = i.persisted.servers.clone();
    let e = Evidence {
        generation: 10,
        tcp: vec![i.primary],
        udp: vec![i.primary],
    };
    let p = preflight(&Resolver::System, &a, &i).unwrap();
    assert_eq!(p.required(), &[i.primary]);
    assert!(p.ready(&e));
    i.generation += 1;
    i.persisted.servers = vec![addr("192.0.2.2:53")];
    i.active.servers = i.persisted.servers.clone();
    assert!(!preflight(&Resolver::System, &a, &i).unwrap().ready(&e));
}
#[test]
fn reject_oversized_exception_inventory() {
    let (r, mut a, mut i, _) = fixture();
    a.domains.clear();
    for n in 0..4097 {
        a.domains.push(Exception {
            domain: format!("d{n}.lan"),
            target: None,
        });
    }
    i.persisted.domains = a.domains.clone();
    i.included.clear();
    i.active.domains = a.domains.clone();
    assert!(preflight(&r, &a, &i).is_err());
}
