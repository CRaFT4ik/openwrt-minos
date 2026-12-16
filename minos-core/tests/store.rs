#![cfg(all(target_os = "linux", debug_assertions))]
use minos_core::{
    model::*,
    store::{Store, StoreError},
};
use std::{
    fs,
    os::unix::fs::{symlink, DirBuilderExt, PermissionsExt},
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static ID: AtomicUsize = AtomicUsize::new(0);
        let root = PathBuf::from(format!(
            "/tmp/minos-store-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self(root)
    }
    fn open(&self) -> Store {
        Store::open_for_test(&self.0).unwrap()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn candidate() -> Document {
    let mut d = Document {
        kill_switch: false,
        ..Document::default()
    };
    d.listeners[0].auth = Some(Auth {
        username: "synthetic".into(),
        password: "marker-one".into(),
    });
    d.nodes.push(Node {
        id: "s".into(),
        subscription: None,
        settings: NodeSettings::Socks {
            host: "s.example.test".into(),
            port: 80,
            auth: Some(Auth {
                username: "socks-user".into(),
                password: "marker-socks".into(),
            }),
        },
    });
    d.nodes.push(Node {
        id: "v".into(),
        subscription: None,
        settings: NodeSettings::VlessRealityVision(Vision {
            host: "v.example.test".into(),
            port: 443,
            uuid: "00000000-0000-0000-0000-000000000001".into(),
            sni: "example.test".into(),
            public_key: "a".repeat(43).into(),
            short_id: "01".into(),
            spider_x: Some("/marker".into()),
            fingerprint: Fingerprint::Chrome,
            fingerprint_override: None,
            timeout_secs: 5,
            allow_insecure: false,
            fragment: None,
            noise: false,
        }),
    });
    d.health.probe = Some("https://example.test/probe".into());
    d.dns[0].resolver = Resolver::Doh {
        endpoint: "https://example.test/dns".into(),
        route: Route::Direct,
    };
    d.dns.push(DnsProfile {
        id: "legacy".into(),
        resolver: Resolver::Doh {
            endpoint: "https://legacy.test/marker".into(),
            route: Route::Direct,
        },
        ..d.dns[0].clone()
    });
    d.subscriptions.push(Subscription {
        id: "feed".into(),
        url: "https://example.test/sub".into(),
        hwid: Some("marker-two".into()),
        user_agent: Some("test-agent".into()),
        schedule: Schedule {
            check: false,
            automatic: false,
            weekday: Weekday::Daily,
            hour: 3,
            minute: 2,
            route: Route::Direct,
        },
        filter_mode: 0,
        include: vec!["one".into()],
        exclude: vec!["two".into()],
    });
    d
}

#[test]
fn test_concurrent_writer() {
    let tmp = Temp::new();
    let mut s = tmp.open();
    let r = s.stage(candidate(), 0).unwrap();
    assert!(matches!(
        Store::open_for_test(&tmp.0),
        Err(StoreError::Busy)
    ));
    assert!(
        Command::new("flock")
            .args(["-n", "-E", "73"])
            .arg(&tmp.0)
            .arg("true")
            .status()
            .unwrap()
            .code()
            == Some(73)
    );
    assert!(s.stage(Document::default(), r).is_err());
    assert_eq!(s.load().unwrap().revision, r);
    s.confirm(r).unwrap();
    assert!(matches!(
        s.stage(Document::default(), 0),
        Err(StoreError::Conflict)
    ));
}

#[test]
fn recovery_and_rollback_retire_revisions() {
    let tmp = Temp::new();
    let mut s = tmp.open();
    let r = s.stage(candidate(), 0).unwrap();
    s.confirm(r).unwrap();
    let interrupted = s.stage(Document::default(), r).unwrap();
    drop(s);
    let mut s = tmp.open();
    assert!(!s.load().unwrap().kill_switch);
    let next = s.stage(Document::default(), r).unwrap();
    assert!(next > interrupted);
    assert!(s.confirm(interrupted).is_err());
    s.rollback(next).unwrap();
    let again = s.stage(Document::default(), r).unwrap();
    assert!(again > next);
    assert!(s.confirm(next).is_err());
    s.rollback(again).unwrap();
    assert!(!s.load().unwrap().kill_switch);
}

#[test]
fn test_mode_0600_and_private_round_trip() {
    let tmp = Temp::new();
    let root = tmp.0.join("new");
    let mut s = Store::open_for_test(&root).unwrap();
    assert_eq!(
        fs::metadata(&root).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    let mut d = candidate();
    for _ in 0..8 {
        let rev = d.revision;
        let r = s.stage(d, rev).unwrap();
        s.confirm(r).unwrap();
        drop(s);
        s = Store::open_for_test(&root).unwrap();
        d = s.load().unwrap();
        assert!(!serde_json::to_string(&d).unwrap().contains("marker"));
    }
    let mut found = false;
    let mut count = 0;
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        count += 1;
        assert_eq!(
            entry.metadata().unwrap().permissions().mode() & 0o7777,
            0o600
        );
        let v: serde_json::Value =
            serde_json::from_slice(&fs::read(entry.path()).unwrap()).unwrap();
        if v["revision"] == 8 {
            found = true;
            let socks = &v["nodes"][0]["settings"]["socks"];
            assert!(socks["host"] == "s.example.test");
            assert!(socks["auth"]["username"] == "socks-user");
            assert!(socks["auth"]["password"] == "marker-socks");
            let vision = &v["nodes"][1]["settings"]["vless_reality_vision"];
            assert!(vision["host"] == "v.example.test");
            assert!(vision["uuid"] == "00000000-0000-0000-0000-000000000001");
            assert!(vision["sni"] == "example.test");
            assert!(vision["public_key"] == "a".repeat(43));
            assert!(vision["short_id"] == "01");
            assert!(v["listeners"][0]["auth"]["username"] == "synthetic");
            assert!(v["subscriptions"][0]["url"] == "https://example.test/sub");
            assert!(v["dns"][1]["resolver"]["doh"]["endpoint"] == "https://legacy.test/marker");
            assert!(v["nodes"][1]["settings"]["vless_reality_vision"]["spider_x"] == "/marker");
            assert!(v["subscriptions"][0]["include"][0] == "one");
            assert!(v["subscriptions"][0]["exclude"][0] == "two");
            assert!(v["subscriptions"][0]["user_agent"] == "test-agent");
            assert!(v["listeners"][0]["auth"]["password"] == "marker-one");
            assert!(v["subscriptions"][0]["hwid"] == "marker-two");
            assert!(v["health"]["probe"] == "https://example.test/probe");
            assert!(v["dns"][0]["resolver"]["doh"]["endpoint"] == "https://example.test/dns");
        }
    }
    assert!(found && count <= 3);
}

#[test]
fn test_symlink() {
    let tmp = Temp::new();
    assert!(Store::open(&tmp.0).is_err());
    let link = tmp.0.join("link");
    symlink(&tmp.0, &link).unwrap();
    assert!(Store::open_for_test(&link).is_err());
    assert!(Store::open_for_test(&link.join("")).is_err());
    assert!(Store::open_for_test(&link.join("child")).is_err());
    symlink("victim", tmp.0.join("state")).unwrap();
    assert!(Store::open_for_test(&tmp.0).is_err());
    assert!(!tmp.0.join("victim").exists());
}

#[test]
fn reject_future_schema_and_insecure_files() {
    let tmp = Temp::new();
    let mut s = tmp.open();
    let bad = Document {
        version: 2,
        ..Document::default()
    };
    assert!(s.stage(bad, 0).is_err());
    let r = s.stage(candidate(), 0).unwrap();
    s.confirm(r).unwrap();
    drop(s);
    let state = tmp.0.join("state");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Store::open_for_test(&tmp.0).is_err());
    fs::set_permissions(&state, fs::Permissions::from_mode(0o600)).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(state)
        .unwrap()
        .set_len(64 * 1024 * 1024)
        .unwrap();
    assert!(Store::open_for_test(&tmp.0).is_err());
}

#[test]
fn cleanup_failure_preserves_durable_selection() {
    for confirm in [true, false] {
        let tmp = Temp::new();
        let mut s = tmp.open();
        let previous = s.stage(candidate(), 0).unwrap();
        s.confirm(previous).unwrap();
        let pending = s.stage(Document::default(), previous).unwrap();
        let obsolete = tmp.0.join(if confirm {
            "generation-b"
        } else {
            "generation-a"
        });
        fs::set_permissions(&obsolete, fs::Permissions::from_mode(0o640)).unwrap();
        let result = if confirm {
            s.confirm(pending)
        } else {
            s.rollback(pending)
        };
        assert_eq!(result, Err(StoreError::CleanupAfterCommit));
        let expected = if confirm { pending } else { previous };
        assert_eq!(s.load().unwrap().revision, expected);
        assert_eq!(s.confirm(pending), Err(StoreError::Conflict));
        drop(s);
        fs::set_permissions(&obsolete, fs::Permissions::from_mode(0o600)).unwrap();
        let s = tmp.open();
        assert_eq!(s.load().unwrap().revision, expected);
        assert_eq!(s.load().unwrap().kill_switch, confirm);
        assert!(!obsolete.exists());
    }
}
