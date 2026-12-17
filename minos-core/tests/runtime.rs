#![cfg(target_os = "linux")]
use minos_core::{
    model::*,
    transit::{Inventory, Policy},
    xray::{runtime::*, *},
};
use std::{
    fs,
    net::{TcpListener, UdpSocket},
    path::PathBuf,
    process::Command,
    time::{Duration, Instant},
};

fn policy(port: u16) -> PrivateConfig {
    let mut d = Document::default();
    for (i, p) in [22100, port].into_iter().enumerate() {
        let id = format!("peer{i}");
        d.nodes.push(Node {
            id: id.clone(),
            subscription: None,
            settings: NodeSettings::Socks {
                host: Secret::from("127.0.0.1"),
                port: p,
                auth: None,
            },
        });
        let mut l = d.listeners[0].clone();
        l.port = 10803 + i as u16;
        l.id = id.clone();
        l.route = Route::Node(id);
        d.listeners.push(l);
    }
    let mut spare = d.nodes[0].clone();
    spare.id = "idle".into();
    if let NodeSettings::Socks { port, .. } = &mut spare.settings {
        *port = 22999;
    }
    d.nodes.push(spare);
    d.listeners[0].route = Route::Block;
    if port == 22103 {
        d.listeners[0].route = Route::Profile("main".into());
        d.rules.push(Rule {
            id: "absent".into(),
            alternatives: vec![Alternative {
                selector: Selector {
                    sources: vec![],
                    bridge: None,
                    ports: vec![],
                    transport: Transport::Both,
                },
                domains: vec![Domain::Geosite("missingfixture".into())],
                exclude_domains: vec![],
                ips: vec![],
                protocols: vec![],
            }],
        });
        d.profiles[0].bindings.push(Binding {
            rule: "absent".into(),
            enabled: true,
            route: Route::Direct,
            fake_dns: false,
        });
    }
    let mut direct = d.listeners[0].clone();
    direct.id = "plain".into();
    direct.bind = "0.0.0.0".parse().unwrap();
    direct.port = 10802;
    direct.route = Route::Direct;
    direct.kind = ListenerKind::MixedUdp;
    d.listeners.push(direct);
    compile(
        &d,
        &Policy::default(),
        &Inventory::default(),
        |_| None,
        &[],
        &Inputs {
            resolver: "127.0.0.1:21553".parse().unwrap(),
            transparent: vec![Transparent {
                origin: Origin::Client,
                port: 22599,
            }],
            fake: None,
            peer_fake: None,
        },
    )
    .unwrap()
}
fn candidate(port: u16, path: &str) -> Result<Candidate, Fault> {
    Candidate::new(
        policy(port),
        &Health {
            enabled: true,
            timeout_secs: 1,
            interval_secs: 2,
            probe: Some(Secret::from(format!("https://origin.test:22443/{path}"))),
        },
        "127.0.0.1".parse().unwrap(),
        22500,
        &[10802],
    )
}
#[test]
fn rejects_config_injection_and_overlapping_ports() {
    for path in ["a\"", "a\nlocation", "a\\", "x#f"] {
        assert!(candidate(22101, path).is_err());
    }
    let mut d = Document::default();
    d.listeners[0].route = Route::Direct;
    assert!(Candidate::new(
        policy(22101),
        &d.health,
        "127.0.0.1".parse().unwrap(),
        10802,
        &[]
    )
    .is_err());
}
#[test]
fn transparent_requires_certified_binary_even_before_preflight() {
    let mut s = Supervisor::new("/usr/bin/true".into(), "/tmp".into(), None).unwrap();
    assert_eq!(
        s.replace(candidate(22101, "ok").unwrap(), || true, || true),
        Err(Fault::Uncertified)
    );
}

#[test]
fn rejects_wrong_digest() {
    let s = Supervisor::new("/usr/bin/true".into(), "/tmp".into(), None).unwrap();
    assert!(matches!(
        s.with_transparent_udp([0; 32]),
        Err(Fault::Uncertified)
    ));
}

#[test]
#[ignore = "lab/test_engine_sandbox.py with runtime test binary"]
fn automatic() {
    let path = PathBuf::from(std::env::var_os("MINOS_TOOLS").unwrap()).join("xray-dist/xray");
    let assets = PathBuf::from(std::env::var_os("LAB_TMP").unwrap());
    let installed = assets.join("xray");
    fs::copy(path, &installed).unwrap();
    let fresh = || Supervisor::new(installed.clone(), assets.clone(), None).unwrap();
    let mut verified = fresh().qualify_transparent_udp().unwrap();
    let apply = |s: &mut Supervisor| s.replace(candidate(22103, "ok").unwrap(), || true, || true);
    // Missing synthetic GeoSite entry makes Xray preflight fail after the gate.
    assert_eq!(apply(&mut verified), Err(Fault::Engine));
    assert_eq!(apply(&mut fresh()), Err(Fault::Uncertified));
    let other = assets.join("replacement");
    fs::copy("/bin/true", &other).unwrap();
    fs::rename(other, &installed).unwrap();
    assert_eq!(apply(&mut verified), Err(Fault::Changed));
    assert!(matches!(
        fresh().qualify_transparent_udp(),
        Err(Fault::Uncertified)
    ));
}

#[test]
fn classification() {
    for kill in [true, false] {
        assert_eq!(
            select(Class::ClientNode(HealthState::Unknown), kill),
            Decision::Block
        );
        assert_eq!(select(Class::Block, kill), Decision::Block);
        assert_eq!(select(Class::Direct, kill), Decision::Direct);
        assert_eq!(
            select(Class::ClientNode(HealthState::Healthy), kill),
            Decision::Tunnel
        );
        assert_eq!(
            select(Class::ClientNode(HealthState::Failed), kill),
            if kill {
                Decision::Block
            } else {
                Decision::NativeEligible
            }
        );
        assert_eq!(
            select(Class::RouterNode(HealthState::Failed), kill),
            Decision::Block
        );
    }
}
fn control(port: u16) -> bool {
    Command::new("/usr/bin/curl")
        .env_clear()
        .args([
            "-q",
            "-fsS",
            "--max-time",
            "2",
            "-x",
            &format!("http://127.0.0.1:{port}"),
            "http://127.0.0.1:22080/",
        ])
        .output()
        .is_ok_and(|o| o.status.success() && o.stdout == b"origin")
}
#[test]
#[ignore = "lab/test_xray_runtime.py only"]
fn supervised() {
    let path = PathBuf::from(std::env::var_os("MINOS_TOOLS").unwrap()).join("xray-dist/xray");
    let ca = PathBuf::from(std::env::var_os("LAB_CA").unwrap());
    let assets = ca.parent().unwrap().to_owned();
    let digest: [u8; 32] = fs::read(assets.join("certified.sha256"))
        .unwrap()
        .try_into()
        .unwrap();
    let installed = assets.join("xray");
    fs::copy(&path, &installed).unwrap();
    let fresh = || Supervisor::new(installed.clone(), assets.clone(), Some(ca.clone())).unwrap();
    let mut s = fresh();
    let apply = |s: &mut Supervisor, port, path: &str| {
        s.replace(candidate(port, path).unwrap(), || true, || true)
    };
    assert_eq!(
        s.replace(candidate(22101, "ok").unwrap(), || false, || true),
        Err(Fault::Guard)
    );
    assert_eq!(
        s.replace(candidate(22101, "ok").unwrap(), || true, || false),
        Err(Fault::Clock)
    );
    assert_eq!(apply(&mut s, 22101, "ok"), Err(Fault::Uncertified));
    assert!(s.ready(true).is_err());
    let mut wrong = digest;
    wrong[31] ^= 1;
    assert!(matches!(
        fresh().with_transparent_udp(wrong),
        Err(Fault::Uncertified)
    ));

    // Atomic package replacement between opening the executable and certifying it.
    let swap = || {
        let other = assets.join("replacement");
        fs::copy("/usr/bin/true", &other).unwrap();
        fs::rename(other, &installed).unwrap();
    };
    let pinned = fresh();
    swap();
    assert!(matches!(
        pinned.qualify_transparent_udp(),
        Err(Fault::Changed)
    ));
    assert!(matches!(
        s.with_transparent_udp(digest),
        Err(Fault::Changed)
    ));
    assert!(matches!(
        fresh().with_transparent_udp(digest),
        Err(Fault::Uncertified)
    ));
    fs::copy(&path, &installed).unwrap();
    let mut s = fresh().with_transparent_udp(digest).unwrap();
    let mut preflight_done = false;
    let update = s.replace(
        candidate(22101, "ok").unwrap(),
        || {
            if preflight_done {
                swap();
            }
            preflight_done = true;
            true
        },
        || true,
    );
    assert_eq!(update, Err(Fault::Changed));
    assert!(s.ready(true).is_err());
    fs::copy(&path, &installed).unwrap();
    let mut s = fresh().with_transparent_udp(digest).unwrap();
    apply(&mut s, 22101, "ok").unwrap();
    let mut checks = 0;
    let update = s.replace(
        candidate(22101, "ok").unwrap(),
        || {
            checks += 1;
            if checks == 3 {
                // New process started. Lose guard and change package before rollback.
                swap();
                return false;
            }
            true
        },
        || true,
    );
    assert_eq!(update, Err(Fault::Rollback));
    assert!(s.ready(true).is_err());
    assert_eq!(apply(&mut s, 22101, "ok"), Err(Fault::Changed));
    fs::copy(&path, &installed).unwrap();
    let mut s = fresh().with_transparent_udp(digest).unwrap();
    let mut untrusted = Supervisor::new(installed.clone(), assets.clone(), None)
        .unwrap()
        .with_transparent_udp(digest)
        .unwrap();
    let busy = TcpListener::bind("127.0.0.1:10800").unwrap();
    assert!(apply(&mut s, 22101, "ok").is_err());
    drop(busy);
    assert_eq!(apply(&mut untrusted, 22101, "ok"), Err(Fault::Helper));
    let udp = UdpSocket::bind("127.0.0.1:10802").unwrap();
    assert!(apply(&mut s, 22101, "ok").is_err());
    udp.connect("127.0.0.1:24999").unwrap();
    assert!(apply(&mut s, 22101, "ok").is_err());
    drop(udp);
    let udp = UdpSocket::bind("127.0.0.1:22599").unwrap();
    assert!(apply(&mut s, 22101, "ok").is_err());
    drop(udp);
    apply(&mut s, 22101, "ok").unwrap();
    s.ready(true).unwrap();
    let renew =
        |s: &mut Supervisor| s.renew_peers(Instant::now() + Duration::from_secs(2), || true);
    assert_eq!(s.state("idle", true), Err(Fault::Config));
    renew(&mut s).unwrap();
    let failure = std::env::var_os("LAB_FAIL").unwrap();
    fs::write(&failure, []).unwrap();
    assert_eq!(renew(&mut s), Err(Fault::Payload));
    assert_eq!(s.state("peer0", true), Ok(HealthState::Healthy));
    assert_eq!(s.state("peer1", true), Ok(HealthState::Failed));
    assert!(s.ready(true).is_err());
    fs::remove_file(failure).unwrap();
    assert_eq!(renew(&mut s), Err(Fault::Payload));
    apply(&mut s, 22101, "ok").unwrap();
    let before = s.ready(true).unwrap();
    let launch = std::fs::read(format!("/proc/{before}/environ")).unwrap();
    let mut vars = launch.split(|b| *b == 0).filter(|v| !v.is_empty());
    assert!(vars.clone().any(|v| v == b"XRAY_CONE_DISABLED=true"));
    assert!(vars.all(|v| v.starts_with(b"XRAY_LOCATION_ASSET=") || v == b"XRAY_CONE_DISABLED=true"));
    assert!(apply(&mut s, 22103, "ok").is_err());
    assert_eq!(s.ready(true).unwrap(), before);
    assert!(control(10802));
    assert!(!control(10800));
    for (p, path) in [(22102, "ok"), (22101, "redirect"), (22101, "hang")] {
        let start = Instant::now();
        let expected = if path == "redirect" {
            Fault::Payload
        } else {
            Fault::Helper
        };
        assert_eq!(apply(&mut s, p, path), Err(expected));
        assert!(start.elapsed() < Duration::from_secs(6));
        assert!(s.ready(true).is_ok());
        assert!(control(10802));
        assert!(!control(10800));
    }
    let pid = s.ready(true).unwrap();
    assert_eq!(
        s.replace(candidate(22101, "ok").unwrap(), || true, || false),
        Err(Fault::Clock)
    );
    assert_eq!(s.state("peer0", true), Ok(HealthState::Unknown));
    s.check("peer0", || true).unwrap();
    std::thread::sleep(Duration::from_millis(2100));
    assert!(s.ready(true).is_err());
    std::fs::write(std::env::var_os("LAB_FAIL").unwrap(), []).unwrap();
    assert_eq!(s.check("peer1", || true), Err(Fault::Payload));
    assert_eq!(s.check("peer1", || true), Err(Fault::Backoff));
    s.check("peer0", || true).unwrap();
    assert_eq!(s.state("peer0", true), Ok(HealthState::Healthy));
    assert_eq!(s.state("peer1", true), Ok(HealthState::Failed));
    std::thread::sleep(Duration::from_millis(2100));
    assert_eq!(s.state("peer1", true), Ok(HealthState::Unknown));
    let mut clock = [true, false].into_iter();
    assert_eq!(
        s.check("peer0", || clock.next().unwrap()),
        Err(Fault::Clock)
    );
    assert_eq!(s.state("peer0", true), Ok(HealthState::Unknown));
    assert!(control(10802));
    assert!(!control(10800));
    assert_eq!(s.state("peer0", false), Err(Fault::Clock));
    assert_ne!(s.state("peer0", true), Ok(HealthState::Healthy));
    assert!(Command::new("/usr/bin/kill")
        .arg("-9")
        .arg(pid.to_string())
        .status()
        .unwrap()
        .success());
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(s.ready(true), Err(Fault::Engine));
    std::fs::write(assets.join("geoip.dat"), b"changed").unwrap();
    assert_eq!(apply(&mut s, 22101, "ok"), Err(Fault::Changed));
}
