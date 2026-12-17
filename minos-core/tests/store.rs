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

mod factory_dns {
    use super::*;
    use std::{io::Write, os::unix::fs::OpenOptionsExt};

    fn replace(root: &Temp, selection: &str) {
        let next = root.0.join("next-grant");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&next)
            .unwrap();
        write!(
            file,
            r#"{{"profile":"static-bridge-v1","xray_sha256":"{}","exclusive":true,"local_doh":{selection}}}"#,
            "ab".repeat(32)
        )
        .unwrap();
        fs::rename(next, root.0.join("runtime.json")).unwrap();
    }

    fn check(store: &Store, revision: u64, port: u16) {
        let doc = store.load().unwrap();
        assert_eq!(doc.revision, revision);
        let Resolver::Dnsmasq { local_doh } = &doc.dns[0].resolver else {
            panic!("expected the selected loopback resolver")
        };
        assert_eq!(
            local_doh,
            &[std::net::SocketAddr::from(([127, 0, 0, 1], port))]
        );
    }

    #[test]
    fn invalid_selection_cannot_load_or_stage_system_defaults() {
        for invalid in ["null", "[]", "[", r#"["127.0.0.1:5053","invalid"]"#] {
            let root = Temp::new();
            replace(&root, invalid);
            let mut store = root.open();
            assert!(matches!(store.load(), Err(StoreError::Invalid)));
            assert!(matches!(
                store.stage(Document::default(), 0),
                Err(StoreError::Invalid)
            ));
        }
    }

    #[test]
    fn missing_or_identically_replaced_grant_invalidates_only_its_open_root() {
        let first = Temp::new();
        let second = Temp::new();
        let selection = r#"["127.0.0.1:5053"]"#;
        replace(&first, selection);
        replace(&second, r#"["127.0.0.1:5054"]"#);
        let mut a = first.open();
        let mut b = second.open();
        check(&a, 0, 5053);
        check(&b, 0, 5054);
        let mut edit = a.load().unwrap();
        edit.router_vpn = true;
        replace(&first, selection);
        assert!(matches!(a.load(), Err(StoreError::Unsafe)));
        assert!(matches!(a.stage(edit, 0), Err(StoreError::Unsafe)));
        check(&b, 0, 5054);
        drop(a);
        let reopened = first.open();
        check(&reopened, 0, 5053);
        let mut edit = b.load().unwrap();
        edit.router_vpn = true;
        fs::remove_file(second.0.join("runtime.json")).unwrap();
        assert!(matches!(b.load(), Err(StoreError::Unsafe)));
        assert!(matches!(b.stage(edit, 0), Err(StoreError::Unsafe)));
        check(&reopened, 0, 5053);
    }

    #[test]
    fn confirmed_slot_keeps_its_own_selection_even_if_grant_becomes_malformed() {
        let root = Temp::new();
        replace(&root, r#"["127.0.0.1:5053"]"#);
        let mut store = root.open();
        let mut doc = store.load().unwrap();
        doc.dns[0].resolver = Resolver::Dnsmasq {
            local_doh: vec!["127.0.0.1:5055".parse().unwrap()],
        };
        let revision = store.stage(doc, 0).unwrap();
        store.confirm(revision).unwrap();
        replace(&root, "[");
        check(&store, revision, 5055);
        drop(store);
        check(&root.open(), revision, 5055);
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

#[test]
fn verified_slots_and_pending_fallback_cover_private_bytes() {
    for pending in [false, true] {
        let t = Temp::new();
        let mut s = t.open();
        s.stage(candidate(), 0).unwrap();
        s.confirm(1).unwrap();
        if pending {
            s.stage(Document::default(), 1).unwrap();
        }
        let p = t.0.join("generation-b");
        let original = fs::read_to_string(&p).unwrap();
        let state = fs::read(t.0.join("state")).unwrap();
        let changed = original.replace("marker-one", "marker-two");
        assert!(changed != original);
        fs::write(&p, &changed).unwrap();
        if pending {
            assert!(s.rollback(2).is_err())
        } else {
            assert!(s.load().is_err())
        }
        drop(s);
        assert!(Store::open_for_test(&t.0).is_err());
        assert_eq!(fs::read(t.0.join("state")).unwrap(), state);
        assert_eq!(t.0.join("generation-a").exists(), pending);
        fs::write(&p, original).unwrap();
        assert_eq!(t.open().load().unwrap().revision, 1);
    }
}

#[test]
fn legacy_upgrade_pins_once_and_never_admits_partial_current_records() {
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    for pending in [false, true] {
        let t = Temp::new();
        let mut s = t.open();
        s.stage(candidate(), 0).unwrap();
        s.confirm(1).unwrap();
        if pending {
            s.stage(Document::default(), 1).unwrap();
        }
        drop(s);
        let p = t.0.join("state");
        let legacy =
            json!({"confirmed":1,"slot":true,"high":if pending{2}else{1},"pending":pending});
        fs::write(&p, legacy.to_string()).unwrap();
        let original = fs::read(t.0.join("generation-b")).unwrap();
        let s = t.open();
        assert_eq!(s.load().unwrap().revision, 1);
        drop(s);
        let bytes = fs::read(&p).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("marker"));
        let record: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(record["format"], "sha256");
        assert_eq!(record["sha256"], json!(Sha256::digest(original).to_vec()));
        assert_eq!(record["high"], legacy["high"]);
        assert_eq!(record["pending"], false);
        for key in ["format", "sha256"] {
            let mut bad = record.clone();
            bad.as_object_mut().unwrap().remove(key);
            fs::write(&p, bad.to_string()).unwrap();
            assert!(Store::open_for_test(&t.0).is_err());
            bad[key] = Value::Null;
            fs::write(&p, bad.to_string()).unwrap();
            assert!(Store::open_for_test(&t.0).is_err());
        }
        fs::write(&p, bytes).unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(t.0.join("generation-b"))
            .and_then(|mut f| std::io::Write::write_all(&mut f, b" "))
            .unwrap();
        assert!(Store::open_for_test(&t.0).is_err());
    }
}

#[test]
fn grant_dns_follows_factory_only_until_the_first_confirmed_slot() {
    use minos_core::model::Resolver;
    use std::{
        fs,
        io::Write,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    };
    let root = std::env::temp_dir().join(format!("minos-dns-origin-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let grant = |list: &str| {
        let bytes = format!(
            r#"{{"profile":"static-bridge-v1","xray_sha256":"{}","exclusive":true{list}}}"#,
            "ab".repeat(32)
        );
        let path = root.join("grant-next");
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .unwrap()
            .write_all(bytes.as_bytes())
            .unwrap();
        fs::rename(path, root.join("runtime.json")).unwrap();
    };
    let open = || minos_core::store::Store::open_for_test(&root).unwrap();
    let pinned = |doc: &minos_core::model::Document| {
        let Resolver::Dnsmasq { local_doh } = &doc.dns[0].resolver else {
            panic!("lost selected DoH path")
        };
        assert_eq!(
            local_doh
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["127.0.0.1:5053", "127.0.0.1:5054", "127.0.0.1:5055"]
        );
    };
    grant("");
    assert!(matches!(
        open().load().unwrap().dns[0].resolver,
        Resolver::System
    ));
    let local = r#","local_doh":["127.0.0.1:5053","127.0.0.1:5054","127.0.0.1:5055"]"#;
    grant(local);
    let mut store = open();
    let mut doc = store.load().unwrap();
    pinned(&doc);
    doc.router_vpn = true;
    let r = store.stage(doc.clone(), 0).unwrap();
    store.rollback(r).unwrap();
    pinned(&store.load().unwrap());
    store.stage(doc.clone(), 0).unwrap();
    drop(store);
    let mut store = open();
    pinned(&store.load().unwrap());
    let r = store.stage(doc, 0).unwrap();
    store.confirm(r).unwrap();
    drop(store);
    grant("");
    let doc = open().load().unwrap();
    assert_eq!(doc.revision, r);
    pinned(&doc);
    fs::remove_dir_all(root).unwrap();
}
