use super::*;
use crate::topology::{policy::*, Inventory};
use crate::transaction::lock::Writer;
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

#[path = "switching.rs"]
mod client;

#[test]
#[ignore = "disconnected OpenWrt guest or lab/test_transaction.py only"]
fn switching() {
    client::run()
}

#[path = "recovery.rs"]
mod restart;

#[test]
#[ignore = "disconnected OpenWrt guest or lab/test_transaction.py only"]
fn recovery() {
    restart::run()
}

struct Lab {
    pause: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handoff: Option<std::path::PathBuf>,
    restart: Option<String>,
    outage: std::sync::Arc<std::sync::atomic::AtomicBool>,
    stale: std::cell::Cell<bool>,
    delayed: std::cell::Cell<bool>,
    pids: std::sync::Arc<[std::sync::atomic::AtomicU32; 2]>,
    guest: bool,
    safe: bool,
    stopped: bool,
    dns: bool,
    fail_route: bool,
    fail_launch: bool,
    unavailable: bool,
    fail_install: bool,
    fail_disarm: bool,
    fail_retirement: bool,
    lose_barrier: std::cell::Cell<u8>,
}
fn isolated(guest: bool) -> Lab {
    Lab {
        pause: Default::default(),
        handoff: None,
        restart: None,
        outage: Default::default(),
        stale: Default::default(),
        delayed: Default::default(),
        pids: Default::default(),
        guest,
        safe: true,
        stopped: true,
        dns: true,
        fail_route: false,
        fail_launch: false,
        unavailable: false,
        fail_install: false,
        fail_disarm: false,
        fail_retirement: false,
        lose_barrier: std::cell::Cell::new(0),
    }
}
impl Lab {
    fn handoff_path(&mut self, root: &std::path::Path) {
        if std::env::var("MINOS_HANDOFF").as_deref() == Ok("1") {
            let path = root.join("rescue");
            if !self.guest && !path.exists() {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&path)
                    .unwrap();
            }
            self.handoff = Some(path);
        }
    }
}
impl Safety for Lab {
    fn handoff(&self) -> Result<Option<crate::rescue::Held>> {
        let Some(path) = &self.handoff else {
            return Ok(None);
        };
        let guard = if self.guest {
            crate::rescue::startup::commissioned()?
        } else {
            crate::rescue::Guard::new(Writer::try_lab(path)?)?
        };
        struct Isolated;
        impl crate::rescue::Exclusion for Isolated {
            fn check(&self) -> Result<()> {
                Ok(())
            }
        }
        let held = guard.hold(Isolated)?;
        if self.restart.is_none() && self.pause.swap(false, std::sync::atomic::Ordering::AcqRel) {
            checkpoint(true, "fenced-again");
        }
        Ok(Some(held))
    }
    fn rescue(&self, state: &State) -> Result<()> {
        if (self.restart.as_deref() == Some("factory-prepare")
            || (self.restart.as_deref() == Some("rearm-prepare")
                && state.candidate.as_ref().is_some_and(|g| g.revision == 2)))
            && matches!(state.pending, Some((Candidate, Effect::Install)))
            && state.incumbent.is_some()
        {
            restart::cut("prepare");
        }
        if self.restart.as_deref() == Some("reconcile-cut")
            && matches!(state.pending, Some((_, Effect::Route { add: false, .. })))
        {
            restart::cut("reconcile");
        }
        if self.fail_route
            && matches!(
                state.pending,
                Some((
                    _,
                    Effect::Route {
                        index: 3,
                        add: true
                    }
                ))
            )
        {
            assert!(std::process::Command::new("ip")
                .args(["address", "add", "203.0.113.99/32", "dev", "wan"])
                .status()
                .unwrap()
                .success());
        }
        require(
            self.safe
                && !(self.fail_retirement
                    && matches!(
                        state.pending,
                        Some((Candidate, Effect::Route { add: false, .. }))
                    ))
                && !(self.fail_disarm
                    && matches!(
                        state.pending,
                        Some((
                            Incumbent,
                            Effect::Route {
                                index: 5,
                                add: false
                            }
                        ))
                    ))
                && !(self.fail_install && matches!(state.pending, Some((_, Effect::Install)))),
        )
    }
    fn quiesce(&self) -> Result<()> {
        require(self.stopped)
    }
    fn services(&self, _: &Document, running: bool) -> Result<()> {
        // Simulate netifd dropping a barrier during a slow final service probe.
        if self
            .lose_barrier
            .replace(self.lose_barrier.get().saturating_sub(1))
            == 1
        {
            assert!(std::process::Command::new("ip")
                .args(["-4", "rule", "del", "priority", "15"])
                .status()
                .unwrap()
                .success());
        }
        require(self.dns && !(running && self.fail_launch))
    }
    fn intent(
        &self,
        evidence: &mut Evidence,
        _: &Document,
        _: Option<(&Receipt, Scope)>,
    ) -> Result<Intent> {
        let roles: &[(&str, Role)] = if self.guest {
            &[
                ("eth0", Role::Port),
                ("eth1", Role::Wan),
                ("br-lan", Role::Client { mac_visible: true }),
            ]
        } else {
            &[
                ("clients", Role::Client { mac_visible: true }),
                ("lan", Role::Port),
                ("containers", Role::Docker),
                ("docker", Role::Port),
                ("bypass", Role::Client { mac_visible: false }),
                ("wan", Role::Wan),
                ("tunnel", Role::Wan),
            ]
        };
        Ok(intent(evidence.inventory(), roles))
    }
    fn lifetime(&self, _: &Generation) -> Result<()> {
        require(self.restart.as_deref() != Some("lost-lifetime"))
    }
    fn synced(&self) -> bool {
        true
    }
    fn resolve(&self, _: &str) -> Option<std::net::IpAddr> {
        None
    }
    fn accepted_insecure(&self) -> &[&str] {
        &[]
    }
    fn settings(&self, doc: &Document) -> Result<dispatch::Settings<'_>> {
        let mut transparent = vec![crate::xray::Transparent {
            origin: crate::xray::Origin::Client,
            port: 17991,
        }];
        if doc.router_vpn {
            transparent.push(crate::xray::Transparent {
                origin: crate::xray::Origin::Router,
                port: 17992,
            });
        }
        Ok(dispatch::Settings {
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
        })
    }
    fn engines(&self) -> Result<(Supervisor, Supervisor)> {
        require(!self.unavailable)?;
        let root =
            std::path::PathBuf::from(std::env::var("MINOS_TOOLS").unwrap()).join("xray-dist");
        let engine = || Supervisor::new(root.join("xray"), root.clone(), None).unwrap();
        Ok((engine().qualify_transparent_udp().unwrap(), engine()))
    }
}
fn checkpoint(guest: bool, name: &str) {
    if guest {
        eprintln!("\n{name}");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        assert_eq!(line, "continue\n");
    }
}
#[test]
#[ignore = "disconnected OpenWrt guest or lab/test_transaction.py only"]
fn kernel() {
    use std::{fs, os::unix::fs::DirBuilderExt, path::Path};
    let guest = match std::env::var("MINOS_TRANSACTION_LAB").as_deref() {
        Ok("guest") => true,
        Ok("isolated") => false,
        _ => panic!(),
    };
    let path = std::env::temp_dir().join(format!("minos-apply-{}", std::process::id()));
    let mut store = if guest {
        Store::open(Path::new("/etc/minos")).unwrap()
    } else {
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Store::open_for_test(&path).unwrap()
    };
    let open = |factory| {
        Log::open(
            if guest {
                Writer::acquire().unwrap()
            } else {
                Writer::lab(&path)
            },
            factory,
        )
        .unwrap()
    };
    let mut m = Machine::new(open(true)).unwrap();
    let mut lab = isolated(guest);
    if let (false, Ok(phase)) = (guest, std::env::var("MINOS_GROUP_RENAME")) {
        renamed_group(m, &lab, &phase, open);
        fs::remove_dir_all(path).unwrap();
        return;
    }
    if !guest && std::env::var_os("MINOS_ENGINES").is_some() {
        lab.fail_launch = true;
        assert!(m.apply(&store, &lab, true).is_err());
        assert!(m.running.is_none());
        assert!(std::net::TcpListener::bind("127.0.0.1:10800").is_ok());
        m.retire(&lab).unwrap();
        lab.fail_launch = false;
        m.apply(&store, &lab, true).unwrap();
        assert!(m.running.is_some());
        m.apply(&store, &lab, false).unwrap();
        assert!(m.running.is_none());
        m.retire(&lab).unwrap();
        fs::remove_dir_all(path).unwrap();
        return;
    }
    m.apply(&store, &lab, false).unwrap();
    let generation = |m: &Machine| m.log.state().incumbent.as_ref().unwrap().id;
    let first = generation(&m);
    if !guest && std::env::var_os("MINOS_FAULTS").is_some() {
        lab.lose_barrier.set(3);
        assert!(m.apply(&store, &lab, false).is_err());
        assert!(m.log.state().degraded);
        m.retire(&lab).unwrap();
        lab.dns = false;
        assert!(m.apply(&store, &lab, false).is_err());
        lab.dns = true;
        m.retire(&lab).unwrap();
        m.apply(&store, &lab, false).unwrap();
        lab.fail_install = true;
        assert!(m.apply(&store, &lab, false).is_err());
        assert!(matches!(m.log.state().pending, Some((_, Effect::Install))));
        lab.fail_install = false;
        drop(m.log);
        m = Machine::new(open(false)).unwrap();
        assert!(std::process::Command::new("nft")
            .args(["flush", "ruleset"])
            .status()
            .unwrap()
            .success());
        m.retire(&lab).unwrap();
        m.apply(&store, &lab, false).unwrap();
        let mut doc = store.load().unwrap();
        doc.kill_switch = false;
        let rev = store.stage(doc, 0).unwrap();
        store.confirm(rev).unwrap();
        lab.fail_disarm = true;
        assert!(m.apply(&store, &lab, false).is_err());
        assert_eq!(m.log.state().get(Incumbent).unwrap().owned, [5]);
        lab.fail_disarm = false;
        lab.fail_retirement = true;
        assert!(m.retire(&lab).is_err());
        assert!(matches!(
            m.log.state().pending,
            Some((Candidate, Effect::Route { add: false, .. }))
        ));
        lab.fail_retirement = false;
        m.retire(&lab).unwrap();
        fs::remove_dir_all(path).unwrap();
        return;
    }
    checkpoint(guest, "guarded");
    let mut doc = store.load().unwrap();
    doc.kill_switch = false;
    let revision = store.stage(doc, 0).unwrap();
    assert!(m.apply(&store, &lab, false).is_err());
    assert_eq!(generation(&m), first);
    store.confirm(revision).unwrap();
    m.apply(&store, &lab, false).unwrap();
    assert!(!m.log.state().incumbent.as_ref().unwrap().policy.kill_switch);
    checkpoint(guest, "opted-out");
    let mut doc = store.load().unwrap();
    doc.kill_switch = true;
    let revision = store.stage(doc, revision).unwrap();
    store.confirm(revision).unwrap();
    m.apply(&store, &lab, false).unwrap();
    let old = m.log.state().incumbent.as_ref().unwrap().groups.clone();
    checkpoint(guest, "rearmed");
    if !guest {
        for family in ["-4", "-6"] {
            assert!(std::process::Command::new("ip")
                .args([family, "rule", "del", "priority", "15"])
                .status()
                .unwrap()
                .success());
        }
    }
    drop(m.log);
    let mut m = Machine::new(open(false)).unwrap();
    lab.safe = false;
    assert!(m.retire(&lab).is_err());
    lab.safe = true;
    lab.stopped = false;
    assert!(m.retire(&lab).is_err());
    lab.stopped = true;
    m.retire(&lab).unwrap();
    checkpoint(guest, "cleared");
    m.apply(&store, &lab, false).unwrap();
    assert_ne!(old, m.log.state().incumbent.as_ref().unwrap().groups);
    checkpoint(guest, "recovered");
    if guest && std::env::var_os("MINOS_TOOLS").is_some() {
        m.apply(&store, &lab, true).unwrap();
        assert!(m.running.is_some());
        checkpoint(guest, "launched");
        m.apply(&store, &lab, false).unwrap();
        assert!(m.running.is_none());
        checkpoint(guest, "stopped");
    }
    if !guest {
        lab.unavailable = true;
        let before = generation(&m);
        assert!(m.apply(&store, &lab, true).is_err());
        assert_eq!(generation(&m), before + 1);
        assert!(m.log.state().degraded);
        lab.unavailable = false;
        m.retire(&lab).unwrap();
        lab.fail_route = true;
        assert!(m.apply(&store, &lab, false).is_err());
        assert_eq!(m.log.state().candidate.as_ref().unwrap().owned, [0, 1, 2]);
        lab.fail_route = false;
        assert!(std::process::Command::new("ip")
            .args(["address", "del", "203.0.113.99/32", "dev", "wan"])
            .status()
            .unwrap()
            .success());
        m.retire(&lab).unwrap();
    }
    m.retire(&lab).unwrap();
    assert!(m.log.state().incumbent.is_none());
    checkpoint(guest, "retired");
    if !guest {
        fs::remove_dir_all(path).unwrap();
    }
}

fn renamed_group(mut m: Machine, lab: &Lab, phase: &str, open: impl Fn(bool) -> Log) {
    let link = |args: &[&str]| {
        assert!(std::process::Command::new("ip")
            .args(["link", "set", "dev"])
            .args(args)
            .status()
            .unwrap()
            .success())
    };
    let mut e = Watch::subscribe().unwrap().acquire().unwrap();
    let id = |name: &str| {
        *e.inventory()
            .links
            .iter()
            .find(|(_, l)| l.name == name)
            .unwrap()
            .0
    };
    let (index, other) = (id("tunnel"), id("wan"));
    let p = transit::Policy::default();
    let reservation = m
        .pool
        .reserve(
            &mut e,
            &[(index, "tunnel")],
            groups::Checks {
                policy: &p,
                active: None,
                exclusive: true,
                opaque_users_excluded: true,
                durable_range: true,
            },
        )
        .unwrap();
    m.log
        .change(Change::Begin {
            policy: p.clone(),
            revision: 0,
            links: rpdb::observe().unwrap().links,
            store: None,
        })
        .unwrap();
    let mut group = 0;
    reservation
        .assign(e, |writes| {
            group = writes[0].group();
            m.log
                .change(Change::Intent(
                    Candidate,
                    Effect::Group {
                        index,
                        group,
                        add: true,
                    },
                    None,
                ))
                .unwrap();
            m.log.writer.assign(&writes[0])?;
            if phase == "recorded" {
                m.log.change(Change::Observed(Outcome::Applied)).unwrap();
            }
            Ok(())
        })
        .unwrap();
    drop(m.log);
    link(&["wan", "group", "55555"]);
    link(&["tunnel", "down"]);
    link(&["tunnel", "name", "renamed"]);
    let mut m = Machine::new(open(false)).unwrap();
    let ambiguous = |m: &mut Machine| {
        let before = topology::observe().unwrap();
        assert!(m.retire(lab).is_err());
        assert!(m.log.state().degraded);
        assert!(topology::observe().unwrap() == before);
        if phase == "pending" {
            assert!(matches!(
                m.log.state().pending,
                Some((Candidate, Effect::Group { add: true, .. }))
            ));
        } else {
            assert_eq!(m.log.state().get(Candidate).unwrap().groups[&index], group);
        }
    };
    ambiguous(&mut m);
    link(&["renamed", "name", "tunnel"]);
    link(&["wan", "group", &group.to_string()]);
    ambiguous(&mut m);
    link(&["tunnel", "group", "0"]);
    ambiguous(&mut m);
    link(&["wan", "group", "55555"]);
    link(&["tunnel", "group", &group.to_string()]);
    m.retire(lab).unwrap();
    let links = topology::observe().unwrap().links;
    assert_eq!(links[&index].group, 0);
    assert_eq!(links[&other].group, 55555);
    assert!(m.log.state().candidate.is_none());
}
