#![cfg(target_os = "linux")]
use minos_core::{
    dispatch::Settings,
    firewall::{Controller, Error, Receipt, Scope},
    model::*,
    rpdb,
    topology::{groups, policy::*, Inventory, Watch},
    transit,
    xray::{Origin, Transparent},
};
use std::process::Command;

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

fn nft(args: &[&str], input: &str) -> Vec<u8> {
    use std::{io::Write, process::Stdio};
    let mut child = Command::new("nft")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{input}");
    out.stdout
}
struct Lab;
impl Controller for Lab {
    fn check(&mut self, b: &str) -> Result<(), Error> {
        nft(&["-cnj", "-f", "-"], b);
        Ok(())
    }
    fn commit(&mut self, b: &str) -> Result<Vec<u8>, Error> {
        Ok(nft(&["-nje", "-f", "-"], b))
    }
    fn readback(&mut self) -> Result<Vec<u8>, Error> {
        Ok(nft(&["-nj", "list", "table", "inet", "minos"], ""))
    }
}
const SCOPE: Scope = Scope {
    boot: [1; 16],
    generation: 1,
};

#[test]
#[ignore = "disposable OpenWrt VM with addressed eth1 and no inet minos"]
fn openwrt() {
    run(
        &[
            ("eth0", Role::Port),
            ("eth1", Role::Wan),
            ("br-lan", Role::Client { mac_visible: true }),
        ],
        "guard",
    )
}
#[test]
#[ignore = "lab/test_pinned.py only"]
fn kernel() {
    run(
        &[
            ("clients", Role::Client { mac_visible: true }),
            ("lan", Role::Port),
            ("containers", Role::Docker),
            ("docker", Role::Port),
            ("bypass", Role::Client { mac_visible: false }),
            ("wan", Role::Wan),
            ("tunnel", Role::Wan),
        ],
        &std::env::var("PIN_STAGE").unwrap(),
    );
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

fn run(roles: &[(&str, Role)], stage: &str) {
    let acquire = || Watch::subscribe().unwrap().acquire().unwrap();
    let mut e = acquire();
    let targets: Vec<_> = intent(e.inventory(), roles)
        .assignments
        .into_iter()
        .filter(|a| !matches!(a.role, Role::Port | Role::Dormant))
        .map(|a| (a.index, a.name))
        .collect();
    let mut targets: Vec<_> = targets.iter().map(|(i, n)| (*i, n.as_str())).collect();
    if stage == "incomplete" {
        targets.retain(|(_, n)| *n != "tunnel");
    }
    let policy = transit::Policy::default();
    let mut pool = groups::Pool::new(123456780, 123456799).unwrap();
    let pending = pool
        .reserve(
            &mut e,
            &targets,
            groups::Checks {
                policy: &policy,
                active: None,
                exclusive: true,
                opaque_users_excluded: true,
                durable_range: true,
            },
        )
        .unwrap();
    let (mut e, admission) = pending
        .assign(e, |writes| {
            for write in writes.iter().rev() {
                assert!(Command::new("ip")
                    .args([
                        "link",
                        "set",
                        "dev",
                        write.name(),
                        "group",
                        &write.group().to_string()
                    ])
                    .status()
                    .unwrap()
                    .success());
            }
            Ok(())
        })
        .unwrap();
    let mut i = intent(e.inventory(), roles);
    let mut doc = Document::default();
    if stage != "guard" {
        doc = synthetic();
        doc.dns[0].intercept_53 = true;
        doc.acls[0].selector.bridge = Some("containers".into());
        doc.acls[0].selector.ports = vec![Range {
            start: 444,
            end: 444,
        }];
        doc.acls[1].selector.bridge = Some("containers".into());
        doc.acls[1].selector.ports = vec![Range {
            start: 443,
            end: 444,
        }];
        for (external, server) in [
            ("198.51.100.1", "192.0.2.6"),
            ("2001:db8:4::1", "2001:db8:2::2"),
        ] {
            i.policy.published.push(transit::Publication {
                wan: "wan".into(),
                external: external.parse().unwrap(),
                port: 8443,
                transport: transit::Transport::Udp,
                zone: 0,
                dev: "containers".into(),
                server: server.parse().unwrap(),
                server_port: 8000,
            });
        }
    }
    assert!(acquire()
        .prepare(
            &admission,
            &doc,
            intent(e.inventory(), roles),
            transit::Inventory::default(),
            true
        )
        .is_err());
    if stage == "incomplete" {
        assert!(e
            .prepare(&admission, &doc, i, transit::Inventory::default(), true)
            .is_err());
        return;
    }
    let prepared = e
        .prepare(&admission, &doc, i, transit::Inventory::default(), true)
        .unwrap();
    let bound;
    let plan = if stage == "guard" {
        prepared.guarded()
    } else {
        bound = prepared.bind(synthetic_settings(), |_| None, &[]).unwrap();
        if stage == "live" {
            bound.plan()
        } else {
            bound.preparation()
        }
    };
    let offline =
        transit::compile(&transit::Policy::default(), &transit::Inventory::default()).unwrap();
    assert!(Receipt::check_pinned(&offline, SCOPE, &mut Lab, &mut e, None).is_err());
    assert!(Receipt::check_pinned(plan, SCOPE, &mut Lab, &mut acquire(), None).is_err());
    Receipt::check_pinned(plan, SCOPE, &mut Lab, &mut e, None).unwrap();
    if matches!(stage, "live" | "rpdb" | "stale" | "replace") {
        apply_rpdb(plan);
    }
    assert!(Receipt::install_with_retirement(plan, SCOPE, &mut Lab).is_err());
    assert!(Receipt::install_pinned(plan, SCOPE, &mut Lab, &mut acquire(), None).is_err());
    if stage == "conflict" {
        nft(&["-f","-"], "add table inet foreign\nadd chain inet foreign c\nadd rule inet foreign c meta iifgroup 0 counter\n");
        assert!(matches!(
            Receipt::install_pinned(plan, SCOPE, &mut Lab, &mut e, None),
            Err(Error::Conflict)
        ));
        nft(&["delete", "table", "inet", "foreign"], "");
        assert!(Command::new("ip")
            .args([
                "-6",
                "rule",
                "add",
                "priority",
                "126",
                "lookup",
                "main",
                "suppress_ifgroup",
                "0"
            ])
            .status()
            .unwrap()
            .success());
        assert!(matches!(
            Receipt::check_pinned(plan, SCOPE, &mut Lab, &mut e, None),
            Err(Error::Conflict)
        ));
        assert!(Command::new("ip")
            .args(["-6", "rule", "del", "priority", "126"])
            .status()
            .unwrap()
            .success());
    }
    let (receipt, proof) = Receipt::install_pinned(plan, SCOPE, &mut Lab, &mut e, None).unwrap();
    let list = Lab.readback().unwrap();
    assert!(Receipt::reopen(&receipt.bytes(), SCOPE, &list).is_err());
    assert!(receipt.reopen_pinned(SCOPE, &list, &mut acquire()).is_err());
    assert!(matches!(
        receipt.reopen_pinned(SCOPE, &list, &mut e),
        Ok(transit::Nft::OwnedGuarded)
    ));

    if stage == "stale" {
        assert!(Command::new("ip")
            .args(["link", "del", "containers"])
            .status()
            .unwrap()
            .success());
        assert!(receipt.reopen_pinned(SCOPE, &list, &mut e).is_err());
        assert!(receipt
            .reopen_pinned(SCOPE, &Lab.readback().unwrap(), &mut e)
            .is_err());
        Receipt::verify_retirement(&proof, &receipt.bytes(), SCOPE, &mut Lab).unwrap();
    }
    if stage == "replace" {
        checkpoint("guarded");
        let next = Scope {
            generation: 2,
            ..SCOPE
        };
        let approved = resolve(e.inventory(), &doc, intent(e.inventory(), roles)).unwrap();
        let journal =
            rpdb::Journal::full(approved.policy(), &rpdb::observe().unwrap().links).unwrap();
        let inv = journal
            .reinspect_under_lock(rpdb::Evidence {
                nft: receipt
                    .reopen_pinned(SCOPE, &Lab.readback().unwrap(), &mut e)
                    .unwrap(),
                lifetime_verified: true,
                reserved_bits: 0,
            })
            .unwrap();
        assert_eq!(inv.owned, plan.rpdb);
        doc.kill_switch = false;
        let wrong = transit::Inventory {
            nft: transit::Nft::Owned,
            ..Default::default()
        };
        let wrong = e
            .prepare(&admission, &doc, intent(e.inventory(), roles), wrong, true)
            .unwrap();
        assert!(Receipt::install_pinned(
            wrong.guarded(),
            next,
            &mut Lab,
            &mut e,
            Some((&receipt, SCOPE))
        )
        .is_err());
        let prep = e
            .prepare(&admission, &doc, intent(e.inventory(), roles), inv, true)
            .unwrap();
        assert!(Receipt::install_pinned(prep.guarded(), next, &mut Lab, &mut e, None).is_err());
        Receipt::check_pinned(
            prep.guarded(),
            next,
            &mut Lab,
            &mut e,
            Some((&receipt, SCOPE)),
        )
        .unwrap();
        let removals: Vec<_> = prep
            .guarded()
            .rpdb
            .iter()
            .map(|args| args.join(" "))
            .collect();
        assert_eq!(
            removals,
            [
                "ip -4 rule del priority 15 prohibit protocol 242",
                "ip -6 rule del priority 15 prohibit protocol 242"
            ]
        );
        apply_rpdb(prep.guarded());
        checkpoint("nft-only");
        let (second, _) = Receipt::install_pinned(
            prep.guarded(),
            next,
            &mut Lab,
            &mut e,
            Some((&receipt, SCOPE)),
        )
        .unwrap();
        checkpoint("opted-out");
        let current = Lab.readback().unwrap();
        assert!(receipt.reopen_pinned(SCOPE, &current, &mut e).is_err());
        assert!(matches!(
            second.reopen_pinned(next, &current, &mut e),
            Ok(transit::Nft::Owned)
        ));
    }
}

impl minos_core::firewall::RetirementController for Lab {
    fn verify_independent_barrier(&mut self) -> Result<(), Error> {
        for family in ["-4", "-6"] {
            let out = Command::new("ip")
                .args([family, "rule", "show", "priority", "15"])
                .output()
                .unwrap();
            assert!(
                out.status.success() && String::from_utf8_lossy(&out.stdout).contains("prohibit")
            );
        }
        Ok(())
    }
}

fn checkpoint(phase: &str) {
    eprintln!("{phase}");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
    assert_eq!(line, "continue\n");
}

fn apply_rpdb(plan: &transit::Plan) {
    for argv in &plan.rpdb {
        assert_eq!(argv[0], "ip");
        assert!(Command::new("ip")
            .args(&argv[1..])
            .status()
            .unwrap()
            .success());
    }
}
