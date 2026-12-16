#![cfg(target_os = "linux")]
use minos_core::rpdb::observe;
#[test]
#[ignore = "only inside lab/test_rpdb.py"]
fn mixed_inventory() {
    let out = observe().unwrap();
    assert_eq!(out, observe().unwrap());
    for f in [2, 10] {
        let rule = |p| {
            out.rules
                .iter()
                .find(|r| r.family == f && r.priority == p)
                .unwrap()
        };
        assert_eq!(rule(0).table, 255);
        for p in [0, 10, 11, 100] {
            assert!(!rule(p).unsupported, "{p}");
        }
        assert_eq!(rule(10).table, 21001);
        assert_eq!(rule(10).mark, Some(0x1000000));
        assert_eq!(rule(10).mask, Some(0x1000000));
        assert_eq!(rule(10).protocol, 242);
        assert_eq!(rule(11).iif.as_deref(), Some("lan"));
        assert_eq!(rule(11).src.unwrap().1, if f == 2 { 32 } else { 128 });
        assert_eq!(rule(11).goto, Some(100));
        assert_eq!(rule(100).action, 3);
        assert_eq!(rule(12).suppress, Some(0));
        assert_ne!(rule(13).flags & 2, 0);
        let route = out
            .routes
            .iter()
            .find(|r| r.family == f && r.table == 21001)
            .unwrap();
        assert!(!route.unsupported);
        assert_eq!(route.kind, 2);
        assert_eq!(route.scope, if f == 2 { 254 } else { 0 });
        assert_eq!(route.protocol, 242);
        assert_eq!(out.links[&route.oif.unwrap()], "lo");
        assert_eq!(route.metric, if f == 2 { None } else { Some(1024) });
    }
}

use minos_core::{
    rpdb::{Error, Inventory, Journal, Route, Rule},
    transit::Policy,
};

fn cold() -> Inventory {
    let mut inv = Inventory {
        links: [(1, "lo".into()), (4, "lan".into())].into(),
        ..Default::default()
    };
    for family in [2, 10] {
        inv.rules.push(Rule {
            family,
            action: 1,
            table: 255,
            protocol: if family == 2 { 2 } else { 0 },
            ..Default::default()
        });
    }
    inv
}
fn installed() -> Inventory {
    let mut inv = cold();
    for family in [2, 10] {
        for (priority, action, table) in [
            (10, 1, 21001),
            (11, 8, 0),
            (12, 2, 0),
            (13, 2, 0),
            (14, 1, 21002),
            (15, 8, 0),
            (100, 3, 0),
        ] {
            let mark = match priority {
                10 | 11 => Some(1 << 24),
                13 => Some(1 << 25),
                _ => None,
            };
            inv.rules.push(Rule {
                family,
                priority,
                action,
                table,
                protocol: 242,
                mark,
                mask: mark,
                goto: (action == 2).then_some(100),
                iif: (priority == 12).then(|| "lo".into()),
                suppress: (priority == 14).then_some(0),
                ..Default::default()
            });
        }
        inv.routes.push(Route {
            family,
            table: 21001,
            protocol: 242,
            kind: 2,
            scope: if family == 2 { 254 } else { 0 },
            oif: Some(1),
            metric: (family == 10).then_some(1024),
            pref: (family == 10).then_some(0),
            ..Default::default()
        });
    }
    inv
}
#[test]
fn journal_and_loss() {
    let p = Policy::default();
    let mut inv = installed();
    let journal = Journal::full(&p, &inv.links).unwrap();
    assert_eq!(journal.inspect(&inv).unwrap().matched(), 16);
    assert!(Journal::cold(&p).unwrap().inspect(&inv).is_err());
    inv.rules.retain(|r| r.family != 10 || r.priority != 15);
    assert_eq!(journal.inspect(&inv).unwrap().missing(), &[5]);
    let partial = Journal::partial(&p, &inv.links, &[0, 1, 2, 3, 4]).unwrap();
    assert!(partial.inspect(&inv).is_err());
    inv.rules.truncate(2);
    inv.routes.clear();
    assert_eq!(partial.inspect(&inv).unwrap().missing(), &[0, 1, 2, 3, 4]);
    assert!(Journal::partial(&p, &inv.links, &[0, 0]).is_err());
    assert!(Journal::partial(&p, &inv.links, &[16]).is_err());
    assert!(Journal::cold(&Policy {
        socket: 0,
        ..Default::default()
    })
    .is_err());
}
#[test]
fn exact_records() {
    let j = Journal::full(&Policy::default(), &cold().links).unwrap();
    for family in [2, 10] {
        for (priority, change) in [
            (0, (|r: &mut Rule| r.tos = 1) as fn(&mut Rule)),
            (0, |r| r.mask = Some(0)),
            (10, |r| r.mask = None),
            (11, |r| r.protocol = 0),
            (12, |r| r.goto = Some(101)),
            (13, |r| r.flags = 2),
            (14, |r| r.suppress = None),
            (15, |r| r.action = 7),
            (100, |r| r.unsupported = true),
            (12, |r| r.iif = None),
            (10, |r| r.priority = 99),
        ] {
            let mut inv = installed();
            change(
                inv.rules
                    .iter_mut()
                    .find(|r| r.priority == priority && r.family == family)
                    .unwrap(),
            );
            assert_eq!(j.inspect(&inv).unwrap_err(), Error::Conflict);
        }
        for change in [
            (|r: &mut Route| r.metric = Some(22)) as fn(&mut Route),
            |r| r.scope = 42,
            |r| r.oif = Some(4),
            |r| r.unsupported = true,
            |r| r.protocol = 0,
            |r| r.flags = 1,
            |r| r.dst = Some(("192.0.2.0".parse().unwrap(), 24)),
        ] {
            let mut inv = installed();
            change(inv.routes.iter_mut().find(|r| r.family == family).unwrap());
            assert!(j.inspect(&inv).is_err());
        }
    }
    let mut inv = installed();
    inv.links.insert(1, "other".into());
    inv.links.insert(2, "lo".into());
    assert!(j.inspect(&inv).is_err());
    let mut inv = installed();
    inv.routes.push(installed().routes.remove(0));
    assert!(j.inspect(&inv).is_err());
}
#[test]
fn priority_zero_cannot_forward_before_the_barrier() {
    let j = Journal::cold(&Policy::default()).unwrap();
    for (family, network, len) in [(2, "198.51.100.0", 24), (10, "2001:db8:4::", 64)] {
        for dst in [None, Some((network.parse().unwrap(), len))] {
            let mut inv = cold();
            inv.routes.push(Route {
                family,
                table: 255,
                protocol: 2,
                kind: 1,
                oif: Some(4),
                dst,
                ..Default::default()
            });
            assert_eq!(j.inspect(&inv).unwrap_err(), Error::Conflict);
            inv.routes[0].table = 254;
            assert_eq!(j.inspect(&inv).unwrap().matched(), 0);
        }
    }
}

#[test]
fn priority_zero_allows_only_known_nonforwarding_routes() {
    let j = Journal::cold(&Policy::default()).unwrap();
    for (family, kind, addr, len, scope) in [
        (2, 2, "127.0.0.0", 8, 254),
        (2, 3, "127.255.255.255", 32, 253),
        (10, 2, "::1", 128, 0),
        (10, 4, "fe80::", 128, 0),
        (10, 5, "ff00::", 8, 0),
        (10, 7, "fd00::", 48, 0),
    ] {
        let mut inv = cold();
        inv.routes.push(Route {
            family,
            table: 255,
            protocol: if kind == 7 { 4 } else { 2 },
            kind,
            scope,
            dst: Some((addr.parse().unwrap(), len)),
            metric: (kind == 4).then_some(0),
            oif: Some(1),
            ..Default::default()
        });
        assert_eq!(j.inspect(&inv).unwrap().matched(), 0);
        for change in [
            (|r: &mut Route| r.unsupported = true) as fn(&mut Route),
            |r| r.flags = 0x80000000,
            |r| r.kind = 99,
            |r| {
                r.kind = 4;
                r.metric = Some(1024);
            },
            |r| {
                r.kind = 5;
                r.dst = Some(("2001:db8::".parse().unwrap(), 64));
            },
        ] {
            let mut changed = inv.clone();
            change(&mut changed.routes[0]);
            assert_eq!(j.inspect(&changed).unwrap_err(), Error::Conflict);
        }
    }
}

#[test]
fn foreign_rules() {
    let j = Journal::cold(&Policy::default()).unwrap();
    let mut inv = cold();
    inv.routes.push(Route {
        family: 10,
        table: 254,
        unsupported: true,
        ..Default::default()
    });
    inv.rules.push(Rule {
        family: 10,
        priority: 108,
        action: 1,
        table: 119,
        mark: Some(2),
        mask: Some(255),
        ..Default::default()
    });
    assert_eq!(j.inspect(&inv).unwrap().matched(), 0);
    for change in [
        (|r: &mut Rule| r.table = 21001) as fn(&mut Rule),
        |r| r.mask = None,
        |r| {
            r.mark = None;
            r.mask = Some(1 << 24)
        },
        |r| r.mask = Some(0),
        |r| r.unsupported = true,
        |r| {
            r.flags = 2;
            r.priority = 1
        },
        |r| {
            r.action = 2;
            r.table = 0;
            r.goto = Some(100)
        },
    ] {
        let mut changed = inv.clone();
        change(changed.rules.last_mut().unwrap());
        assert!(j.inspect(&changed).is_err());
    }
    inv.rules.push(cold().rules.remove(1));
    assert!(j.inspect(&inv).is_err());
    inv.rules.truncate(1);
    assert!(j.inspect(&inv).is_err());
}

#[test]
#[ignore = "only inside lab/test_rpdb.py"]
fn live_comparison() {
    use minos_core::{
        rpdb::Evidence,
        transit::{compile, Nft},
    };
    let inv = observe().unwrap();
    let p:Policy=serde_json::from_str(r#"{"internal":[{"dev":"lan","network":"192.0.2.0","prefix":30},{"dev":"lan","network":"2001:db8:1::","prefix":64}]}"#).unwrap();
    let evidence = |nft| Evidence {
        nft,
        reserved_bits: 2,
        lifetime_verified: true,
    };
    let stage = std::env::var("RPDB_STAGE").unwrap();
    let cold = Journal::cold(&p).unwrap();
    if stage == "cold" {
        let inventory = cold.reinspect_under_lock(evidence(Nft::Absent)).unwrap();
        assert_eq!(compile(&p, &inventory).unwrap().rpdb.len(), 18);
        return;
    }
    assert!(cold.inspect(&inv).is_err());
    let j = Journal::full(&p, &inv.links).unwrap();
    if stage == "conflict" {
        assert_eq!(
            j.reinspect_under_lock(evidence(Nft::OwnedGuarded))
                .unwrap_err(),
            Error::Conflict
        );
        return;
    }
    let missing = usize::from(stage == "lost");
    assert_eq!(j.inspect(&inv).unwrap().matched(), 18 - missing);
    for e in [
        evidence(Nft::Foreign),
        Evidence {
            reserved_bits: 1 << 26,
            ..evidence(Nft::OwnedGuarded)
        },
        Evidence {
            lifetime_verified: false,
            ..evidence(Nft::OwnedGuarded)
        },
    ] {
        assert_eq!(j.reinspect_under_lock(e).unwrap_err(), Error::Conflict);
    }
    if missing != 0 {
        assert_eq!(
            j.reinspect_under_lock(evidence(Nft::Owned)).unwrap_err(),
            Error::Guard
        );
    }
    let inventory = j.reinspect_under_lock(evidence(Nft::OwnedGuarded)).unwrap();
    assert!(inventory
        .v4
        .rules
        .iter()
        .any(|r| r.priority == 108 && r.mask == 255));
    let repair = compile(&p, &inventory).unwrap();
    assert_eq!(repair.rpdb.len(), missing);
    if missing != 0 {
        assert_eq!(
            repair.rpdb[0].join(" "),
            "ip -6 rule add priority 15 prohibit protocol 242"
        );
    }
}

#[test]
fn partial_loopback_and_anchor() {
    let mut inv = installed();
    let j = Journal::partial(&Policy::default(), &inv.links, &[0, 1]).unwrap();
    inv.rules
        .retain(|r| r.priority == 0 || (r.family == 2 && matches!(r.priority, 12 | 100)));
    inv.routes.clear();
    assert_eq!(j.inspect(&inv).unwrap().matched(), 2);
    inv.rules.retain(|r| r.priority != 100);
    assert_eq!(j.inspect(&inv).unwrap().missing(), &[0]);
    inv.links.insert(1, "retired".into());
    inv.links.insert(6, "lo".into());
    assert!(j.inspect(&inv).is_err());
}

#[test]
fn coordinated_router_uses_base_routing_journal() {
    use minos_core::{
        transit::{self, acl::Ordered, compile, compile_with_dispatch},
        xray::{Origin, Transparent},
    };
    let mut p = Policy {
        router_vpn: true,
        ..Default::default()
    };
    let acl = Ordered {
        rules: vec![],
        l2: vec![],
    };
    let observed = transit::Inventory::default();
    let router = [Transparent {
        origin: Origin::Router,
        port: 23456,
    }];
    let plan = compile_with_dispatch(&p, &observed, None, &acl, false, &router, true).unwrap();
    let base = Policy::default();
    assert_eq!(plan.rpdb, compile(&base, &observed).unwrap().rpdb);
    assert!(matches!(
        compile(&p, &observed),
        Err(transit::Error::Listener)
    ));
    assert!(matches!(
        compile_with_dispatch(&p, &observed, None, &acl, false, &[], true),
        Err(transit::Error::Listener)
    ));
    let active = installed();
    for policy in [&p, &base] {
        assert_eq!(
            Journal::cold(policy)
                .unwrap()
                .inspect(&cold())
                .unwrap()
                .matched(),
            0
        );
        let full = Journal::full(policy, &active.links).unwrap();
        assert_eq!(full.inspect(&active).unwrap().matched(), plan.rpdb.len());
        assert_eq!(
            full.inspect(&cold()).unwrap().missing(),
            (0..16).collect::<Vec<_>>()
        );
    }
    p.transparent_port = Some(0);
    assert!(Journal::cold(&p).is_err());
    p.transparent_port = None;
    p.wan.push("lo".into());
    assert!(Journal::full(&p, &active.links).is_err());
}
