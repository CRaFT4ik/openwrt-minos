#![cfg(target_os = "linux")]
use minos_core::{
    topology::{groups::*, Evidence, Watch},
    transit::Policy,
};
use std::process::Command;

#[test]
fn positive_nonwrapping_ranges() {
    for (a, b) in [(0, 1), (3, 2), (1, u32::MAX)] {
        assert!(Pool::new(a, b).is_err());
    }
    assert!(Pool::new(1, 1).is_ok());
}

fn run(name: &str, args: &[&str]) {
    assert!(Command::new(name).args(args).status().unwrap().success());
}
fn sample() -> Evidence {
    Watch::subscribe().unwrap().acquire().unwrap()
}
fn id(e: &Evidence, name: &str) -> u32 {
    *e.inventory()
        .links
        .iter()
        .find(|(_, l)| l.name == name)
        .unwrap()
        .0
}

fn checks(policy: &Policy) -> Checks<'_> {
    Checks {
        policy,
        active: None,
        exclusive: true,
        opaque_users_excluded: true,
        durable_range: true,
    }
}

fn assign(name: &str) {
    let policy = Policy::default();
    let mut e = sample();
    let target = [(id(&e, name), name)];
    let mut pool = Pool::new(123456789, 123456789).unwrap();
    let r = pool.reserve(&mut e, &target, checks(&policy)).unwrap();
    assert!(pool.reserve(&mut e, &target, checks(&policy)).is_err());
    let (mut current, admitted) = r
        .assign(e, |writes| {
            assert_eq!(writes.len(), 1);
            assert_eq!(writes[0].index(), target[0].0);
            assert_eq!(writes[0].name(), name);
            assert_eq!(writes[0].group(), 123456789);
            run("ip", &["link", "set", "dev", name, "group", "123456789"]);
            Ok(())
        })
        .unwrap();
    admitted.verify(&mut current).unwrap();
    assert!(admitted.verify(&mut sample()).is_err());
    assert!(Pool::new(7, 7)
        .unwrap()
        .reserve(&mut current, &target, checks(&policy))
        .is_err());
}

#[test]
#[ignore = "disposable OpenWrt VM with netifd paused"]
fn openwrt() {
    assert_eq!(std::env::var("MINOS_GROUP_LAB").as_deref(), Ok("isolated"));
    assign("eth1");
}

#[test]
#[ignore = "lab/test_groups.py"]
fn kernel() {
    assert_eq!(std::env::var("MINOS_GROUP_LAB").as_deref(), Ok("isolated"));
    for dev in ["a0", "b0"] {
        run("ip", &["link", "add", dev, "type", "bridge"]);
    }
    let policy = Policy::default();
    let mut e = sample();
    let a = (id(&e, "a0"), "a0");
    let b = (id(&e, "b0"), "b0");
    let lo = (id(&e, "lo"), "lo");
    for bad in [vec![], vec![lo], vec![a, a], vec![(a.0, b.1)]] {
        assert!(Pool::new(1, 2)
            .unwrap()
            .reserve(&mut e, &bad, checks(&policy))
            .is_err());
    }
    let mut missing = checks(&policy);
    missing.opaque_users_excluded = false;
    assert!(Pool::new(1, 2)
        .unwrap()
        .reserve(&mut e, &[a], missing)
        .is_err());
    let mut pool = Pool::new(10, 15).unwrap();
    let pending = pool.reserve(&mut e, &[a, b], checks(&policy)).unwrap();
    assert!(pending.assign(sample(), |_| panic!()).is_err());
    let pending = pool.reserve(&mut e, &[a, b], checks(&policy)).unwrap();
    assert!(pending
        .assign(e, |writes| {
            assert_eq!((writes[0].group(), writes[1].group()), (12, 13));
            run("ip", &["link", "set", "dev", "a0", "group", "12"]);
            Ok(())
        })
        .is_err());
    let reject = || {
        assert!(Pool::new(14, 15)
            .unwrap()
            .reserve(&mut sample(), &[b], checks(&policy))
            .is_err())
    };
    let mut e = sample();
    let pending = pool.reserve(&mut e, &[b], checks(&policy)).unwrap();
    run("ip", &["link", "set", "dev", "a0", "group", "15"]);
    assert!(pending.assign(e, |_| panic!()).is_err());
    reject();
    run("ip", &["link", "set", "dev", "a0", "group", "0"]);
    for family in ["-4", "-6"] {
        for group in ["0", "14"] {
            run(
                "ip",
                &[
                    family,
                    "rule",
                    "add",
                    "priority",
                    "120",
                    "lookup",
                    "main",
                    "suppress_ifgroup",
                    group,
                ],
            );
            reject();
            run("ip", &[family, "rule", "del", "priority", "120"]);
        }
    }
    for key in ["iifgroup", "oifgroup"] {
        run("nft", &["add", "table", "inet", "other"]);
        run("nft", &["add", "chain", "inet", "other", "c"]);
        Pool::new(14, 15)
            .unwrap()
            .reserve(&mut sample(), &[b], checks(&policy))
            .unwrap();
        run(
            "nft",
            &[
                "add", "rule", "inet", "other", "c", "meta", key, "!=", "0", "counter",
            ],
        );
        reject();
        run("nft", &["delete", "table", "inet", "other"]);
    }
    // Neither preflight nor postflight can rely on link notifications
    // for changes to independent rule consumers.
    let mut pool = Pool::new(20, 21).unwrap();
    let mut e = sample();
    let pending = pool.reserve(&mut e, &[b], checks(&policy)).unwrap();
    let conflict = || {
        run(
            "ip",
            &[
                "-6",
                "rule",
                "add",
                "priority",
                "121",
                "lookup",
                "main",
                "suppress_ifgroup",
                "0",
            ],
        )
    };
    conflict();
    assert!(pending.assign(e, |_| panic!()).is_err());
    run("ip", &["-6", "rule", "del", "priority", "121"]);
    let mut e = sample();
    let pending = pool.reserve(&mut e, &[b], checks(&policy)).unwrap();
    assert!(pending
        .assign(e, |_| {
            run("ip", &["link", "set", "dev", "b0", "group", "21"]);
            conflict();
            Ok(())
        })
        .is_err());
    run("ip", &["-6", "rule", "del", "priority", "121"]);
    run("ip", &["link", "set", "dev", "b0", "group", "0"]);
    let mut e = sample();
    let mut pool = Pool::new(22, 23).unwrap();
    let pending = pool.reserve(&mut e, &[b], checks(&policy)).unwrap();
    assert!(pending
        .assign(e, |_| {
            run("ip", &["link", "add", "temp0", "type", "bridge"]);
            run("ip", &["link", "del", "temp0"]);
            run("ip", &["link", "set", "dev", "b0", "group", "22"]);
            Ok(())
        })
        .is_err());
    run("ip", &["link", "set", "dev", "b0", "group", "0"]);
    run("ip", &["link", "set", "dev", "b0", "up"]);
    // MTU is intentionally outside inventory equality. These extra
    // NEWLINK events match the new group but are not the approved write.
    let mut e = sample();
    let pending = pool.reserve(&mut e, &[b], checks(&policy)).unwrap();
    assert!(pending
        .assign(e, |_| {
            run("ip", &["link", "set", "dev", "b0", "group", "23"]);
            run("ip", &["link", "set", "dev", "b0", "mtu", "1399"]);
            run("ip", &["link", "set", "dev", "b0", "mtu", "1500"]);
            Ok(())
        })
        .is_err());
    run("ip", &["link", "set", "dev", "b0", "group", "0"]);
    let mut e = sample();
    let pending = Pool::new(30, 31)
        .unwrap()
        .reserve(&mut e, &[a, b], checks(&policy))
        .unwrap();
    let (mut current, admitted) = pending
        .assign(e, |_| {
            run("ip", &["link", "set", "dev", "b0", "group", "31"]);
            run("ip", &["link", "set", "dev", "a0", "group", "30"]);
            Ok(())
        })
        .unwrap();
    current.reobserve().unwrap();
    admitted.verify(&mut current).unwrap();
    assert_eq!(current.inventory().links[&a.0].group, 30);
    assert_eq!(current.inventory().links[&b.0].group, 31);
    for dev in ["a0", "b0"] {
        run("ip", &["link", "set", "dev", dev, "group", "0"]);
    }
    assign("b0");
    let mut e = sample();
    let pending = Pool::new(24, 24)
        .unwrap()
        .reserve(&mut e, &[a], checks(&policy))
        .unwrap();
    pending
        .assign(e, |_| {
            run("ip", &["link", "set", "dev", "a0", "group", "24"]);
            Ok(())
        })
        .unwrap();
}
