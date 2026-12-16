#![cfg(target_os = "linux")]
use minos_core::{rpdb::Error, topology::observe};

#[test]
#[ignore = "isolated lab only"]
fn kernel() {
    let stage = std::env::var("STAGE").unwrap();
    let result = observe();
    if stage == "conflict" {
        assert_eq!(result.err(), Some(Error::Conflict));
        return;
    }
    let snapshot = result.unwrap();
    if stage == "cold" {
        cold_isolated(&snapshot).unwrap();
        return;
    }
    if matches!(
        stage.as_str(),
        "switches" | "approved" | "denied" | "replaced"
    ) {
        return policy_test(&snapshot, &stage);
    }
    let id = |name: &str| {
        *snapshot
            .links
            .iter()
            .find(|(_, l)| l.name == name)
            .unwrap()
            .0
    };
    let docker = &snapshot.links[&id("docker")];
    assert_eq!(docker.kind.as_deref(), Some("veth"));
    assert!(docker.peer.is_some());
    assert!(snapshot.controls["all"].forwarding6);
    assert!(snapshot
        .addresses
        .iter()
        .any(|a| a.index == id("lan") && a.local.to_string() == "2001:db8:1::1" && a.prefix == 64));
    match stage.as_str() {
        "mq" => {
            assert_eq!(snapshot.links[&id("lan")].qdisc, "mq");
            assert!(snapshot
                .qdiscs
                .iter()
                .any(|q| q.index == id("lan") && q.kind == "fq_codel" && q.parent == 0x10001));
        }
        "bridge" => {
            assert_eq!(docker.master, Some(id("br0")));
            assert_eq!(snapshot.links[&id("br0")].vlan_filtering, Some(true))
        }
        "initial" | "changed" => {
            let changed = stage == "changed";
            assert_eq!(docker.flags & 1 == 0, changed);
            assert_eq!(snapshot.controls["default"].route_localnet, changed);
            assert_ne!(snapshot.controls["lan"].forwarding4, changed);
            assert_eq!(
                snapshot.addresses.iter().any(|a| a.index == id("wan")
                    && a.local.to_string() == "198.51.100.77"
                    && a.prefix == 28
                    && a.flags & 32 != 0
                    && a.dynamic),
                changed
            );
        }
        _ => panic!(),
    }
}

#[path = "support/snapshot.rs"]
mod snapshot;
use minos_core::{
    model::*,
    topology::{policy::*, Inventory},
    transit,
};

fn document() -> Document {
    use minos_core::import::{preview, Snapshot};
    let mut d =
        preview(Snapshot::decode(&serde_json::to_vec(&snapshot::fixture()).unwrap()).unwrap())
            .unwrap()
            .into_candidate()
            .unwrap();
    d.health=serde_json::from_str(r#"{"enabled":true,"timeout_secs":3,"interval_secs":60,"probe":"https://test.invalid/check"}"#).unwrap();
    d.acls.clear();
    d.listeners.truncate(1);
    d.listeners[0].enabled = true;
    d.listeners[0].bind = "127.0.0.1".parse().unwrap();
    d
}

fn intent(inv: &Inventory, roles: &[(&str, Role)]) -> Intent {
    Intent {
        assignments: roles
            .iter()
            .map(|(name, role)| Assignment {
                name: name.to_string(),
                role: *role,
                master: inv
                    .links
                    .values()
                    .find(|l| l.name == *name)
                    .and_then(|l| l.master),
                index: inv
                    .links
                    .iter()
                    .find(|(_, l)| l.name == *name)
                    .map_or(0, |(i, _)| *i),
            })
            .collect(),
        policy: transit::Policy::default(),
        verified: Verified {
            fw4_dual_stack: vec![],
            continuous_identity: true,
            privileged_services: true,
            exclusive_marks: true,
            offload_disabled: true,
            native_nat: true,
            loopback_isolated: true,
            listeners: true,
            connected_routes: true,
            docker_ownership: true,
            source_validation: true,
        },
    }
}

#[test]
#[ignore = "isolated OpenWrt VM with addressed eth1"]
fn openwrt() {
    let inv = observe().unwrap();
    let d = document();
    let requested = intent(
        &inv,
        &[
            ("eth0", Role::Port),
            ("eth1", Role::Wan),
            ("br-lan", Role::Client { mac_visible: true }),
        ],
    );
    let a = resolve(&inv, &d, requested).unwrap();
    assert!(a
        .policy()
        .internal
        .iter()
        .any(|l| l.dev == "br-lan" && l.network.is_ipv4()));
    a.prepare(&observe().unwrap(), transit::Inventory::default(), true)
        .unwrap();
}

fn policy_test(inv: &Inventory, stage: &str) {
    let request = || {
        let mut i = intent(
            inv,
            &[
                ("clients", Role::Client { mac_visible: true }),
                ("lan", Role::Port),
                ("containers", Role::Docker),
                ("docker", Role::Port),
                ("bypass", Role::Client { mac_visible: false }),
                ("wan", Role::Wan),
                ("tunnel", Role::Wan),
            ],
        );
        if let Some((&index, _)) = inv.links.iter().find(|(_, l)| l.name == "empty") {
            i.assignments.push(Assignment {
                index,
                name: "empty".into(),
                role: Role::Dormant,
                master: None,
            })
        }
        i.policy.published.push(transit::Publication {
            wan: "wan".into(),
            external: "198.51.100.1".parse().unwrap(),
            port: 443,
            transport: transit::Transport::Tcp,
            zone: 0,
            dev: "containers".into(),
            server: "192.0.2.6".parse().unwrap(),
            server_port: 80,
        });
        i
    };
    let mut d = document();
    d.acls.push(Acl {
        id: "test".into(),
        enabled: true,
        selector: Selector {
            bridge: Some("clients".into()),
            sources: vec![Source::Mac("02:00:00:00:00:01".into())],
            transport: Transport::Both,
            ports: vec![],
        },
        action: Access::Bypass,
    });
    if stage == "denied" {
        d.listeners.clear();
        assert!(resolve(inv, &d, request()).is_err());
        return;
    }
    if stage == "replaced" {
        assert!(resolve(inv, &d, request()).is_err());
        let mut r = request();
        r.policy.published[0].external = "198.51.100.2".parse().unwrap();
        resolve(inv, &d, r).unwrap();
        return;
    }
    if stage == "switches" {
        return switches(inv, request);
    }
    assert!(cold_isolated(inv).is_err());
    let a = resolve(inv, &d, request()).unwrap();
    assert_eq!(a.policy().internal.len(), 6);
    assert_eq!(a.policy().wan, ["wan", "tunnel"]);
    assert!(a.policy().bypass.is_empty());
    assert_eq!(
        a.prepare(&Inventory::default(), transit::Inventory::default(), true)
            .err(),
        Some(Error::Changed)
    );
    let p = resolve(inv, &d, request())
        .unwrap()
        .prepare(&observe().unwrap(), transit::Inventory::default(), true)
        .unwrap();
    assert!(p.guarded().nft_batch.contains("ether saddr"));
    for field in 0..10 {
        let mut r = request();
        let v = &mut r.verified;
        *[
            &mut v.continuous_identity,
            &mut v.privileged_services,
            &mut v.exclusive_marks,
            &mut v.offload_disabled,
            &mut v.native_nat,
            &mut v.loopback_isolated,
            &mut v.listeners,
            &mut v.connected_routes,
            &mut v.docker_ownership,
            &mut v.source_validation,
        ][field] = false;
        assert!(resolve(inv, &d, r).is_err());
    }
    let mut r = request();
    let stale = std::env::var("STALE_INDEX")
        .map(|s| s.parse().unwrap())
        .unwrap_or(r.assignments[2].index + 1);
    assert_ne!(r.assignments[2].index, stale);
    r.assignments[2].index = stale;
    assert!(resolve(inv, &d, r).is_err());
    let mut r = request();
    r.policy.published[0].wan = "tunnel".into();
    assert!(resolve(inv, &d, r).is_err());
    let mut r = request();
    r.policy.published[0].server = "192.0.2.7".parse().unwrap();
    assert!(resolve(inv, &d, r).is_err());
    let mut r = request();
    r.assignments[1].master = Some(r.assignments[2].index);
    assert!(resolve(inv, &d, r).is_err());
    d.acls[0].selector.sources = vec![Source::Ip("192.0.2.1".into())];
    assert!(resolve(inv, &d, request()).is_err());
    d.acls[0].selector.sources = vec![Source::Ip("192.0.2.2".into())];
    resolve(inv, &d, request()).unwrap();
    d.acls[0].selector.sources = vec![Source::Mac("02:00:00:00:00:01".into())];
    d.acls[0].selector.bridge = Some("bypass".into());
    assert!(resolve(inv, &d, request())
        .unwrap()
        .prepare(inv, transit::Inventory::default(), true)
        .is_err());
    d.acls[0].selector.bridge = Some("containers".into());
    d.acls[0].selector.sources.clear();
    resolve(inv, &d, request())
        .unwrap()
        .prepare(inv, transit::Inventory::default(), true)
        .unwrap();
    for bridge in [Some("containers".into()), None] {
        d.acls[0].selector.bridge = bridge;
        d.acls[0].selector.sources = vec![Source::Ip("192.0.2.4/30".into())];
        resolve(inv, &d, request())
            .unwrap()
            .prepare(inv, transit::Inventory::default(), true)
            .unwrap();
        for target in [
            "192.0.2.6",
            "192.0.2.6/32",
            "192.0.2.6/31",
            "2001:db8:2::2",
            "2001:db8:2::2/128",
            "2001:db8:2::/80",
        ] {
            d.acls[0].selector.sources = vec![Source::Ip(target.into())];
            assert!(resolve(inv, &d, request()).is_err());
        }
    }
    d.acls[0].action = Access::Protect {
        profile: d.default_profile.clone(),
        dns: d.default_dns.clone(),
    };
    d.acls[0].selector.sources = vec![Source::Ip("192.0.2.6".into())];
    resolve(inv, &d, request())
        .unwrap()
        .prepare(inv, transit::Inventory::default(), true)
        .unwrap();
    d.acls.clear();
    for bind in ["0.0.0.0", "::", "198.51.100.1", "192.0.2.2"] {
        d.listeners[0].bind = bind.parse().unwrap();
        assert!(resolve(inv, &d, request()).is_err());
    }
    d.listeners[0].bind = "::".parse().unwrap();
    let mut r = request();
    r.verified.fw4_dual_stack.push(d.listeners[0].port);
    resolve(inv, &d, r)
        .unwrap()
        .prepare(inv, transit::Inventory::default(), true)
        .unwrap();
    d.listeners[0].bind = "192.0.2.1".parse().unwrap();
    resolve(inv, &d, request()).unwrap();
}

fn switches(inv: &Inventory, request: impl Fn() -> Intent) {
    use minos_core::{
        dispatch::Settings,
        xray::{Origin, Transparent},
    };
    for flags in 0..8 {
        let client = flags & 1 != 0;
        let router = flags & 2 != 0;
        let kill = flags & 4 != 0;
        let mut d = Document {
            client_vpn: client,
            router_vpn: router,
            kill_switch: kill,
            ..Document::default()
        };
        d.listeners.clear();
        d.dns
            .iter_mut()
            .find(|dns| dns.id == d.default_dns)
            .unwrap()
            .intercept_53 = true;
        let mut r = request();
        r.policy.kill_switch = !kill;
        let a = resolve(inv, &d, r).unwrap();
        assert_eq!(a.policy().kill_switch, kill);
        let mut transparent = vec![];
        if client {
            transparent.push(Transparent {
                origin: Origin::Client,
                port: 17991,
            });
        }
        if router {
            transparent.push(Transparent {
                origin: Origin::Router,
                port: 17992,
            });
        }
        let settings = Settings {
            loopback_isolated: true,
            transparent,
            resolver: "127.0.0.1:21553".parse().unwrap(),
            transit_fake: None,
            local_fake: None,
            first_private: 23000,
            probe_ip: "127.0.0.1".parse().unwrap(),
            transit_probe: 24000,
            local_probe: 25000,
            dual_stack: &[],
        };
        let ready = client != router;
        let live = a
            .prepare(inv, transit::Inventory::default(), ready)
            .unwrap()
            .bind(settings, |_| None, &[])
            .unwrap();
        let nft = &live.plan().nft_batch;
        assert_eq!(nft.contains("chain inet minos guard"), kill);
        assert_eq!(nft.contains("redirect"), ready);
        for family in ["ip to 127.0.0.1:", "ip6 to [::1]:"] {
            assert_eq!(nft.contains(&format!("tproxy {family}17991")), client);
            assert_eq!(nft.contains(&format!("tproxy {family}17992")), router);
        }
    }
}
