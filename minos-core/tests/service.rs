#![cfg(all(target_os = "linux", debug_assertions))]
use minos_core::{
    model::{Auth, Document},
    service::*,
    store::Store,
};
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static ID: AtomicUsize = AtomicUsize::new(0);
        let root = PathBuf::from(format!(
            "/tmp/minos-service-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        Self(root)
    }
    fn store(&self) -> Store {
        Store::open_for_test(&self.0.join("data")).unwrap()
    }
    fn start(&self, runtime: impl Runtime) -> Guard {
        let server = Server::bind(&self.0, self.store(), runtime).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        Guard(
            stop,
            Some(thread::spawn(move || server.run(&flag).unwrap())),
        )
    }
    fn invoke(&self, m: Method, ed: &str, tab: &str, p: Value) -> Result<Value, Error> {
        call(&self.0, m, Some(ed), Some(tab), &p.to_string())
            .map(|r| serde_json::to_value(r).unwrap())
    }
    fn events(&self) -> Value {
        let reply = call(&self.0, Method::Events, None, None, "{}").unwrap();
        let body = serde_json::to_value(reply).unwrap();
        assert_eq!(body.as_object().unwrap().len(), 1);
        let entries = body["events"].as_array().unwrap();
        for entry in entries {
            assert_eq!(entry.as_object().unwrap().len(), 2);
            assert!(entry["at"].is_u64());
        }
        Value::Array(entries.iter().map(|e| e["code"].clone()).collect())
    }
    fn status(&self) -> Result<Value, Error> {
        call(&self.0, Method::Status, None, None, "{}").map(|r| serde_json::to_value(r).unwrap())
    }
    fn review(&self, tab: &str) -> Value {
        self.invoke(
            Method::Review,
            A,
            tab,
            json!({"version":1,"base_revision":"0","patch":{"kill_switch":false}}),
        )
        .unwrap()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
struct Guard(Arc<AtomicBool>, Option<thread::JoinHandle<()>>);
impl Drop for Guard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
        self.1.take().unwrap().join().unwrap();
    }
}
const A: &str = "aaaaaaabaaaaaaabaaaaaaabaaaaaaab";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
fn submit(r: &Value) -> Value {
    json!({"version":1,"base_revision":r["base_revision"],"edit_id":r["edit_id"],"acknowledge_disarm":true})
}
struct Lab(Prepared);
impl Runtime for Lab {
    fn ready(&mut self, _: &Document) -> bool {
        true
    }
    fn observe(&mut self, d: &Document) -> Option<Observation> {
        Observation::now(d.revision, Some(Route::Blocked), None, None).ok()
    }
    fn prepare(&mut self, phase: Preparation<'_>) -> Prepared {
        assert!(phase.staged().revision > phase.confirmed().revision);
        self.0
    }
    fn complete(&mut self, _: Completion<'_>) -> Outcome {
        Outcome::Verified
    }
}

#[test]
fn scoped_consumable_disarm_revision_and_restart() {
    let t = Temp::new();
    let g = t.start(Lab(Prepared::Guarded));
    assert_eq!(t.events(), json!(["started"]));
    let s = t.status().unwrap();
    assert_eq!(s["runtime"]["client_vpn"], "blocked");
    assert_eq!(s["runtime"]["kill_switch"], Value::Null);
    let edit = t.review(A);
    assert_eq!(edit["warnings"], json!(["disarm_kill_switch"]));
    assert_eq!(
        t.invoke(Method::Submit, B, A, submit(&edit)),
        Err(Error::ExpiredEdit)
    );
    let mut no = submit(&edit);
    no.as_object_mut().unwrap().remove("acknowledge_disarm");
    assert_eq!(
        t.invoke(Method::Submit, A, A, no),
        Err(Error::DisarmRequired)
    );
    assert_eq!(
        t.invoke(Method::Submit, A, A, submit(&edit)),
        Err(Error::ExpiredEdit)
    );
    let other = t.review(B);
    let last = t.review(A);
    assert_eq!(
        t.invoke(Method::Cancel, A, A, json!({"edit_id":edit["edit_id"]})),
        Err(Error::ExpiredEdit)
    );
    assert_eq!(
        t.invoke(Method::Cancel, A, B, json!({"edit_id":other["edit_id"]})),
        Ok(json!({}))
    );
    assert_eq!(
        t.invoke(Method::Submit, A, B, submit(&other)),
        Err(Error::ExpiredEdit)
    );
    assert_eq!(t.events(), json!(["client_blocked", "started"]));
    drop(g);
    let g = t.start(Lab(Prepared::Guarded));
    assert_eq!(t.events(), json!(["started"]));
    assert_eq!(
        t.invoke(Method::Submit, A, A, submit(&last)),
        Err(Error::ExpiredEdit)
    );
    let r = t.review(A);
    let stale = t.review(B);
    assert_eq!(
        t.invoke(Method::Submit, A, A, submit(&r)),
        Ok(json!({"revision":"1"}))
    );
    assert_eq!(
        t.invoke(Method::Submit, A, B, submit(&stale)),
        Err(Error::Conflict)
    );
    assert_eq!(t.events(), json!(["applied", "started"]));
    assert_eq!(t.status().unwrap()["policy"]["kill_switch"], false);
    assert_eq!(t.events(), json!(["client_blocked", "applied", "started"]));
    drop(g);
    assert!(!t.store().load().unwrap().kill_switch);
}
#[test]
fn denied_pending_uncertain_and_rejected() {
    let t = Temp::new();
    let mut store = t.store();
    store.stage(Document::default(), 0).unwrap();
    assert!(matches!(
        Server::bind(&t.0, store, Unavailable),
        Err(Error::Pending)
    ));
    let g = t.start(Unavailable);
    let status = t.status().unwrap();
    assert_eq!(status["revision"], "0");
    assert_eq!(status["runtime"], Value::Null);
    assert_eq!(
        t.invoke(Method::Submit, A, A, submit(&t.review(A))),
        Err(Error::Unavailable)
    );
    drop(g);
    let g = t.start(Lab(Prepared::Rejected));
    assert_eq!(
        t.invoke(Method::Submit, A, A, submit(&t.review(A))),
        Err(Error::Rejected)
    );
    assert_eq!(t.events(), json!(["rejected", "started"]));
    assert_eq!(t.status().unwrap()["revision"], "0");
    drop(g);
    let g = t.start(Lab(Prepared::Uncertain));
    assert_eq!(
        t.invoke(Method::Submit, A, A, submit(&t.review(A))),
        Err(Error::Uncertain)
    );
    assert_eq!(t.status(), Err(Error::Uncertain));
    assert_eq!(t.events(), json!(["uncertain", "started"]));
    assert_eq!(
        t.invoke(Method::Review, A, A, json!({})),
        Err(Error::Uncertain)
    );
    drop(g);
    let _g = t.start(Unavailable);
    assert_eq!(t.status().unwrap()["revision"], "0");
    assert_eq!(
        t.invoke(Method::Submit, A, A, submit(&t.review(A))),
        Err(Error::Unavailable)
    );
}
#[test]
fn strict_payload_redaction_precision_and_endpoint() {
    let t = Temp::new();
    let mut store = t.store();
    let mut d = Document::default();
    d.listeners[0].auth = Some(Auth {
        username: "private".into(),
        password: "marker".into(),
    });
    store.stage(d, 0).unwrap();
    store.confirm(1).unwrap();
    drop(store);
    for (file, key) in [("generation-b", "revision"), ("state", "confirmed")] {
        let p = t.0.join("data").join(file);
        let mut v: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        let rev = json!(9007199254740993_u64);
        v[key] = rev.clone();
        if file == "state" {
            use sha2::{Digest, Sha256};
            v["high"] = rev;
            v["sha256"] =
                json!(Sha256::digest(fs::read(t.0.join("data/generation-b")).unwrap()).to_vec());
        }
        fs::write(p, v.to_string()).unwrap();
    }
    let _g = t.start(Lab(Prepared::Guarded));
    let s = t.status().unwrap();
    assert_eq!(s["revision"], "9007199254740993");
    assert!(!s.to_string().contains("marker"));
    assert_eq!(s.as_object().unwrap().len(), 3);
    for p in [
        r#"{"version":1,"version":1,"base_revision":"9007199254740993","patch":{"kill_switch":false}}"#,
        r#"{"version":1,"base_revision":"9007199254740993","patch":{"kill_switch":false,"kill_switch":true}}"#,
        r#"{"version":1,"base_revision":"9007199254740993","patch":{"kill_switch":false},"editor":""}"#,
        &"x".repeat(1025),
    ] {
        assert!(matches!(
            call(&t.0, Method::Review, Some(A), Some(A), p),
            Err(Error::Malformed)
        ));
    }
    assert!(matches!(
        call(&t.0, Method::Review, None, Some(A), "{}"),
        Err(Error::Denied)
    ));
    let r = t
        .invoke(
            Method::Review,
            A,
            A,
            json!({"version":1,"base_revision":"9007199254740993","patch":{"kill_switch":false}}),
        )
        .unwrap();
    assert_eq!(
        t.invoke(Method::Submit, A, A, submit(&r)),
        Ok(json!({"revision":"9007199254740994"}))
    );
    fs::set_permissions(t.0.join("control"), fs::Permissions::from_mode(0o666)).unwrap();
    assert!(t.status().is_err());
}

#[test]
fn no_old_observations_and_no_queue_behind_apply() {
    struct Slow {
        old: Option<Observation>,
        entered: Arc<AtomicBool>,
        release: Arc<AtomicBool>,
    }
    impl Runtime for Slow {
        fn ready(&mut self, _: &Document) -> bool {
            true
        }
        fn observe(&mut self, d: &Document) -> Option<Observation> {
            if self.old.is_none() {
                self.old = Observation::now(d.revision, Some(Route::Vpn), None, None).ok();
            }
            self.old
        }
        fn prepare(&mut self, _: Preparation<'_>) -> Prepared {
            self.entered.store(true, Ordering::Release);
            while !self.release.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(5))
            }
            Prepared::Rejected
        }
    }
    let t = Temp::new();
    let entered = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let _g = t.start(Slow {
        old: None,
        entered: entered.clone(),
        release: release.clone(),
    });
    assert_eq!(t.status().unwrap()["runtime"]["client_vpn"], "vpn");
    let r = t.review(A);
    thread::scope(|s| {
        let job = s.spawn(|| t.invoke(Method::Submit, A, A, submit(&r)));
        for _ in 0..100 {
            if entered.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        let during = t.status();
        release.store(true, Ordering::Release);
        assert_eq!(during, Err(Error::Busy));
        assert_eq!(job.join().unwrap(), Err(Error::Rejected));
    });
    assert_eq!(t.status().unwrap()["runtime"], Value::Null);
    assert_eq!(
        t.events(),
        json!(["unavailable", "rejected", "client_vpn", "started"])
    );
}
#[test]
fn events_are_inert_and_only_report_changed_observations() {
    struct Measurements(Arc<AtomicUsize>);
    impl Runtime for Measurements {
        fn ready(&mut self, _: &Document) -> bool {
            true
        }
        fn observe(&mut self, d: &Document) -> Option<Observation> {
            use Route::*;
            let facts = match self.0.fetch_add(1, Ordering::Relaxed) {
                0 | 1 => (Some(Vpn), Some(Direct), Some(Protection::Active)),
                2 => (Some(Direct), Some(Direct), Some(Protection::Active)),
                3 => (Some(Direct), None, Some(Protection::Off)),
                4 => (Some(Error), Some(Error), Some(Protection::Error)),
                5 => return Observation::now(d.revision + 1, Some(Vpn), Some(Vpn), None).ok(),
                6 => return None,
                n => (
                    Some(Blocked),
                    Some(if n % 2 == 0 { Vpn } else { Blocked }),
                    None,
                ),
            };
            Observation::now(d.revision, facts.0, facts.1, facts.2).ok()
        }
        fn prepare(&mut self, _: Preparation<'_>) -> Prepared {
            panic!()
        }
    }
    let t = Temp::new();
    let probes = Arc::new(AtomicUsize::new(0));
    let _g = t.start(Measurements(probes.clone()));
    for (editor, tab, body) in [
        (Some(A), None, "{}"),
        (None, Some(B), "{}"),
        (None, None, "[]"),
        (None, None, r#"{"query":"private"}"#),
    ] {
        assert!(matches!(
            call(&t.0, Method::Events, editor, tab, body),
            Err(Error::Malformed)
        ));
    }
    for _ in 0..4 {
        assert_eq!(t.events(), json!(["started"]));
    }
    assert_eq!(probes.load(Ordering::Relaxed), 0);
    t.status().unwrap();
    t.status().unwrap();
    assert_eq!(
        t.events(),
        json!([
            "protection_active",
            "router_direct",
            "client_vpn",
            "started"
        ])
    );
    for _ in 0..5 {
        t.status().unwrap();
    }
    assert_eq!(
        t.events(),
        json!([
            "unavailable",
            "protection_error",
            "router_error",
            "client_error",
            "unavailable",
            "protection_off",
            "client_direct",
            "protection_active",
            "router_direct",
            "client_vpn",
            "started"
        ])
    );
    for _ in 0..30 {
        t.status().unwrap();
    }
    let expected: Vec<_> = (0..24)
        .map(|i| {
            if i % 2 == 0 {
                "router_vpn"
            } else {
                "router_blocked"
            }
        })
        .collect();
    assert_eq!(t.events(), json!(expected));
    assert_eq!(probes.load(Ordering::Relaxed), 37);
}

#[test]
fn stalled_oversized_disconnected_clients_and_shutdown() {
    use socket2::{Domain, SockAddr, Socket, Type};
    let t = Temp::new();
    let g = t.start(Lab(Prepared::Guarded));
    let connect = || {
        let s = Socket::new(Domain::UNIX, Type::SEQPACKET, None).unwrap();
        s.connect(&SockAddr::unix(t.0.join("control")).unwrap())
            .unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s
    };
    let idle = connect();
    drop(connect());
    let huge = connect();
    huge.send(&[1; 8192]).unwrap();
    assert_eq!(t.status().unwrap()["revision"], "0");
    let mut buf = [std::mem::MaybeUninit::uninit(); 256];
    assert_eq!(idle.recv(&mut buf).unwrap(), 0);
    drop(g);
    assert!(!t.0.join("control").exists());
}

#[test]
fn switched_pending_content_never_confirms() {
    struct Swap(PathBuf);
    impl Runtime for Swap {
        fn ready(&mut self, _: &Document) -> bool {
            true
        }
        fn prepare(&mut self, _: Preparation<'_>) -> Prepared {
            let path = self.0.join("data/generation-b");
            let mut d: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            d["kill_switch"] = json!(true);
            fs::write(path, d.to_string()).unwrap();
            Prepared::Guarded
        }
    }
    let t = Temp::new();
    let g = t.start(Swap(t.0.clone()));
    assert_eq!(
        t.invoke(Method::Submit, A, A, submit(&t.review(A))),
        Err(Error::Uncertain)
    );
    assert_eq!(t.status(), Err(Error::Uncertain));
    drop(g);
    assert_eq!(t.store().load().unwrap().revision, 0);
}

#[test]
fn bad_endpoint_and_synthetic_response() {
    use socket2::{Domain, SockAddr, Socket, Type};
    let t = Temp::new();
    let path = t.0.join("control");
    let fake = Socket::new(Domain::UNIX, Type::SEQPACKET, None).unwrap();
    fake.bind(&SockAddr::unix(&path).unwrap()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    fake.listen(2).unwrap();
    thread::scope(|s| {
        s.spawn(|| {
            let (stream, _) = fake.accept().unwrap();
            let mut buf = [std::mem::MaybeUninit::uninit(); 256];
            stream.recv(&mut buf).unwrap();
            stream.send(br#"{"Ok":{"revision":"private"}}"#).unwrap();
        });
        assert_eq!(t.status(), Err(Error::Unavailable));
    });
    fs::remove_file(&path).unwrap();
    fs::write(&path, "marker").unwrap();
    assert!(Server::bind(&t.0, t.store(), Unavailable).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"marker");
}

#[test]
fn bounded_edits_and_editor_metadata() {
    let t = Temp::new();
    let _g = t.start(Unavailable);
    for ed in [
        "",
        "00000000000000000000000000000000",
        "invalid",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaG",
    ] {
        assert_eq!(
            t.invoke(Method::Review, ed, A, json!({})),
            Err(Error::Denied)
        );
    }
    for id in 1..=32 {
        t.review(&format!("{id:032x}"));
    }
    assert_eq!(
        t.invoke(
            Method::Review,
            A,
            A,
            json!({"version":1,"base_revision":"0","patch":{"kill_switch":false}})
        ),
        Err(Error::Busy)
    );
    let first = t.review(&format!("{:032x}", 1));
    let next = t.review(&format!("{:032x}", 1));
    assert_ne!(first, next);
    assert_eq!(
        t.invoke(Method::Submit, A, &format!("{:032x}", 1), submit(&first)),
        Err(Error::ExpiredEdit)
    );
    assert_eq!(
        t.invoke(
            Method::Cancel,
            A,
            &format!("{:032x}", 1),
            json!({"edit_id":next["edit_id"]})
        ),
        Ok(json!({}))
    );
    t.review(A);
}

#[test]
fn crash_before_permission_tightening_only_recovers_private_stale_socket() {
    use socket2::{Domain, SockAddr, Socket, Type};
    let t = Temp::new();
    let path = t.0.join("control");
    let stale = Socket::new(Domain::UNIX, Type::SEQPACKET, None).unwrap();
    stale.bind(&SockAddr::unix(&path).unwrap()).unwrap();
    drop(stale);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(t.status().is_err());
    fs::hard_link(&path, t.0.join("extra")).unwrap();
    assert!(Server::bind(&t.0, t.store(), Unavailable).is_err());
    fs::remove_file(t.0.join("extra")).unwrap();
    let _g = t.start(Unavailable);
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    assert_eq!(t.status().unwrap()["revision"], "0");
}

#[test]
fn uncertain_durable_selector_during_runtime_latches_writes() {
    struct Disturb(PathBuf);
    impl Runtime for Disturb {
        fn ready(&mut self, _: &Document) -> bool {
            true
        }
        fn prepare(&mut self, _: Preparation<'_>) -> Prepared {
            fs::remove_file(self.0.join("data/state")).unwrap();
            Prepared::Guarded
        }
    }
    let t = Temp::new();
    let _g = t.start(Disturb(t.0.clone()));
    assert_eq!(
        t.invoke(Method::Submit, A, A, submit(&t.review(A))),
        Err(Error::Uncertain)
    );
    assert_eq!(t.status(), Err(Error::Uncertain));
}

#[test]
fn interrupted_client_cannot_replay_completed_apply() {
    use sha2::{Digest, Sha256};
    use socket2::{Domain, SockAddr, Socket, Type};
    let t = Temp::new();
    let _g = t.start(Lab(Prepared::Guarded));
    let r = t.review(A);
    let packet = submit(&r).to_string();
    let socket = Socket::new(Domain::UNIX, Type::SEQPACKET, None).unwrap();
    socket
        .connect(&SockAddr::unix(t.0.join("control")).unwrap())
        .unwrap();
    let mut bytes = vec![3];
    bytes.extend_from_slice(&Sha256::new().chain_update(A).chain_update(A).finalize());
    bytes.extend_from_slice(packet.as_bytes());
    socket.send(&bytes).unwrap();
    drop(socket);
    for _ in 0..100 {
        if t.status().is_ok_and(|s| s["revision"] == "1") {
            break;
        }
        thread::sleep(Duration::from_millis(5))
    }
    assert_eq!(t.status().unwrap()["revision"], "1");
    assert_eq!(
        t.invoke(Method::Submit, A, A, submit(&r)),
        Err(Error::ExpiredEdit)
    );
}

#[test]
fn ready_cannot_authorize_substituted_source() {
    struct Disturb(PathBuf);
    impl Runtime for Disturb {
        fn ready(&mut self, _: &Document) -> bool {
            let path = self.0.join("data/generation-b");
            let mut d: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            d["router_vpn"] = json!(true);
            fs::write(path, d.to_string()).unwrap();
            true
        }
        fn prepare(&mut self, _: Preparation<'_>) -> Prepared {
            Prepared::Guarded
        }
    }
    let t = Temp::new();
    let mut store = t.store();
    store.stage(Document::default(), 0).unwrap();
    store.confirm(1).unwrap();
    drop(store);
    let _g = t.start(Disturb(t.0.clone()));
    let r = t
        .invoke(
            Method::Review,
            A,
            A,
            json!({"version":1,"base_revision":"1","patch":{"kill_switch":false}}),
        )
        .unwrap();
    assert_eq!(
        t.invoke(Method::Submit, A, A, submit(&r)),
        Err(Error::Uncertain)
    );
    assert_eq!(t.status(), Err(Error::Uncertain));
}

#[test]
fn rejected_change_checks_original_private_bytes_across_restart() {
    struct Reject(PathBuf, u8);
    impl Runtime for Reject {
        fn ready(&mut self, _: &Document) -> bool {
            true
        }
        fn prepare(&mut self, _: Preparation<'_>) -> Prepared {
            if self.1 != 0 {
                let p = self.0.join("data/generation-b");
                let text = fs::read_to_string(&p).unwrap();
                let new = match self.1 {
                    1 => text.replace("private-before", "private-after"),
                    2 => text.replace("\"router_vpn\":false", "\"router_vpn\":true"),
                    _ => format!("{text}\n"),
                };
                assert!(new != text);
                let doc: Document = serde_json::from_str(&new).unwrap();
                doc.validate().unwrap();
                fs::write(p, new).unwrap();
            }
            Prepared::Rejected
        }
    }
    for mode in 0..4 {
        let t = Temp::new();
        let mut store = t.store();
        let mut d = Document::default();
        d.listeners[0].auth = Some(Auth {
            username: "user".into(),
            password: "private-before".into(),
        });
        store.stage(d, 0).unwrap();
        store.confirm(1).unwrap();
        drop(store);
        let g = t.start(Reject(t.0.clone(), mode));
        let r = t
            .invoke(
                Method::Review,
                A,
                A,
                json!({"version":1,"base_revision":"1","patch":{"kill_switch":false}}),
            )
            .unwrap();
        let result = t.invoke(Method::Submit, A, A, submit(&r));
        if mode == 0 {
            assert_eq!(result, Err(Error::Rejected));
            assert_eq!(t.status().unwrap()["revision"], "1");
            drop(g);
            assert_eq!(t.store().load().unwrap().revision, 1);
        } else {
            assert_eq!(result, Err(Error::Uncertain));
            assert_eq!(t.status(), Err(Error::Uncertain));
            drop(g);
            let root = t.0.join("data");
            assert!(Store::open_for_test(&root).is_err());
            assert!(root.join("generation-a").is_file());
        }
    }
}

#[test]
fn guarded_trial_only_activates_after_durable_commit_or_rollback() {
    struct Gate {
        root: PathBuf,
        prepare: Prepared,
        verified: bool,
        finished: Arc<AtomicBool>,
    }
    impl Gate {
        fn state(&self) -> Value {
            serde_json::from_slice(&fs::read(self.root.join("state")).unwrap()).unwrap()
        }
    }
    impl Runtime for Gate {
        fn ready(&mut self, _: &Document) -> bool {
            true
        }
        fn prepare(&mut self, phase: Preparation<'_>) -> Prepared {
            phase.check().unwrap();
            assert!(phase.remaining().unwrap() > Duration::ZERO);
            assert!(Store::open_for_test(&self.root).is_err());
            assert_eq!(self.state()["pending"], true);
            assert_eq!(self.state()["confirmed"], 0);
            assert_eq!(phase.confirmed().revision, 0);
            assert_eq!(phase.staged().revision, 1);
            assert!(phase.guarded().kill_switch);
            assert!(!phase.staged().kill_switch);
            self.prepare
        }
        fn complete(&mut self, phase: Completion<'_>) -> Outcome {
            phase.check().unwrap();
            assert!(phase.remaining().unwrap() > Duration::ZERO);
            let committed = matches!(self.prepare, Prepared::Guarded);
            assert_eq!(phase.committed(), committed);
            assert_eq!(self.state()["pending"], false);
            assert_eq!(self.state()["confirmed"], u64::from(committed));
            assert_eq!(phase.selected().kill_switch, !committed);
            self.finished.store(true, Ordering::Release);
            if self.verified {
                Outcome::Verified
            } else {
                Outcome::Uncertain
            }
        }
    }
    for prepare in [
        Prepared::Guarded,
        Prepared::Rejected,
        Prepared::Restore,
        Prepared::Uncertain,
    ] {
        for verified in [true, false] {
            let t = Temp::new();
            let finished = Arc::new(AtomicBool::new(false));
            let g = t.start(Gate {
                root: t.0.join("data"),
                prepare,
                verified,
                finished: finished.clone(),
            });
            let failed = matches!(prepare, Prepared::Uncertain)
                || (!verified && !matches!(prepare, Prepared::Rejected));
            let stale = t.review(B);
            let result = t.invoke(Method::Submit, A, A, submit(&t.review(A)));
            assert_eq!(
                finished.load(Ordering::Acquire),
                matches!(prepare, Prepared::Guarded | Prepared::Restore)
            );
            if failed {
                assert_eq!(result, Err(Error::Uncertain));
                assert_eq!(t.status(), Err(Error::Uncertain));
                assert_eq!(
                    t.invoke(Method::Submit, A, B, submit(&stale)),
                    Err(Error::Uncertain)
                );
            } else if matches!(prepare, Prepared::Guarded) {
                assert_eq!(result, Ok(json!({"revision":"1"})));
            } else {
                assert_eq!(result, Err(Error::Rejected));
            }
            drop(g);
            let _g = t.start(Unavailable);
            let status = t.status().unwrap();
            assert_eq!(
                status["revision"],
                if matches!(prepare, Prepared::Guarded) {
                    "1"
                } else {
                    "0"
                }
            );
            assert_eq!(status["runtime"], Value::Null);
        }
    }
}

#[test]
fn completion_rechecks_private_bytes_and_discards_observations() {
    struct Gate(PathBuf);
    impl Runtime for Gate {
        fn ready(&mut self, _: &Document) -> bool {
            true
        }
        fn prepare(&mut self, _: Preparation<'_>) -> Prepared {
            Prepared::Guarded
        }
        fn complete(&mut self, phase: Completion<'_>) -> Outcome {
            phase.check().unwrap();
            let p = self.0.join("data/generation-b");
            let mut bytes = fs::read(&p).unwrap();
            bytes.push(b' ');
            fs::write(p, bytes).unwrap();
            assert!(phase.check().is_err());
            Outcome::Verified
        }
    }
    let t = Temp::new();
    let _g = t.start(Gate(t.0.clone()));
    assert_eq!(
        t.invoke(Method::Submit, A, A, submit(&t.review(A))),
        Err(Error::Uncertain)
    );
    assert_eq!(t.status(), Err(Error::Uncertain));
}

#[test]
fn restored_opt_out_invalidates_approvals_and_phase_observations() {
    struct Rollback(Option<Observation>);
    impl Runtime for Rollback {
        fn ready(&mut self, _: &Document) -> bool {
            true
        }
        fn observe(&mut self, _: &Document) -> Option<Observation> {
            self.0
        }
        fn prepare(&mut self, p: Preparation<'_>) -> Prepared {
            assert!(!p.confirmed().kill_switch && !p.staged().kill_switch);
            assert!(p.guarded().kill_switch);
            assert!(p.guarded().router_vpn);
            Prepared::Restore
        }
        fn complete(&mut self, c: Completion<'_>) -> Outcome {
            c.check().unwrap();
            assert!(!c.committed());
            assert!(!c.selected().kill_switch && !c.selected().router_vpn);
            self.0 =
                Observation::now(c.selected().revision, None, None, Some(Protection::Off)).ok();
            Outcome::Verified
        }
    }
    let t = Temp::new();
    let mut store = t.store();
    store
        .stage(
            Document {
                kill_switch: false,
                ..Document::default()
            },
            0,
        )
        .unwrap();
    store.confirm(1).unwrap();
    drop(store);
    let _g = t.start(Rollback(None));
    let review = |tab| {
        t.invoke(
            Method::Review,
            A,
            tab,
            json!({"version":1,"base_revision":"1","patch":{"router_vpn":true}}),
        )
        .unwrap()
    };
    let approve = |tab, id: Value| {
        t.invoke(
            Method::Submit,
            A,
            tab,
            json!({"version":1,"base_revision":"1","edit_id":id["edit_id"]}),
        )
    };
    let other = review(B);
    assert_eq!(approve(A, review(A)), Err(Error::Rejected));
    let status = t.status().unwrap();
    assert_eq!(status["runtime"], Value::Null);
    assert_eq!(status["policy"]["kill_switch"], false);
    assert_eq!(approve(B, other), Err(Error::ExpiredEdit));
}

#[test]
fn status_rechecks_the_durable_authority_after_observation() {
    struct Lost(PathBuf);
    impl Runtime for Lost {
        fn ready(&mut self, _: &Document) -> bool {
            true
        }
        fn observe(&mut self, d: &Document) -> Option<Observation> {
            fs::remove_file(self.0.join("data/state")).unwrap();
            Observation::now(d.revision, None, None, Some(Protection::Active)).ok()
        }
        fn prepare(&mut self, _: Preparation<'_>) -> Prepared {
            Prepared::Rejected
        }
    }
    let t = Temp::new();
    let _g = t.start(Lost(t.0.clone()));
    assert_eq!(t.status(), Err(Error::Uncertain));
    assert_eq!(t.events(), json!(["uncertain", "started"]));
    assert_eq!(
        t.invoke(Method::Review, A, A, json!({})),
        Err(Error::Uncertain)
    );
}

fn page(t: &Temp, section: &str, offset: usize) -> Result<Value, Error> {
    let body = json!({"section":section,"offset":offset});
    call(&t.0, Method::Catalog, None, None, &body.to_string())
        .map(|r| serde_json::to_value(r).unwrap())
}
#[test]
fn catalog_and_approved_listener_edits_preserve_private_identity() {
    let t = Temp::new();
    let mut d = Document::default();
    d.listeners[0].auth = Some(Auth {
        username: "secret-user".into(),
        password: "secret-password".into(),
    });
    for i in 0..25 {
        d.nodes.push(minos_core::model::Node {
            id: format!("n{i}"),
            subscription: None,
            settings: minos_core::model::NodeSettings::Socks {
                host: "hidden.example".into(),
                port: 443,
                auth: None,
            },
        });
    }
    let mut store = t.store();
    store.stage(d, 0).unwrap();
    store.confirm(1).unwrap();
    drop(store);
    let server = t.start(Lab(Prepared::Guarded));
    assert_eq!(
        page(&t, "profiles", 0).unwrap()["items"],
        json!([{"id":"main"}])
    );
    assert_eq!(
        page(&t, "dns", 0).unwrap()["items"],
        json!([{"id":"local"}])
    );
    assert_eq!(
        page(&t, "nodes", 0).unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        24
    );
    assert_eq!(
        page(&t, "nodes", 24).unwrap(),
        json!({"section":"nodes","offset":24,"revision":"1","total":25,"items":[{"id":"n24"}]})
    );
    assert!(page(&t, "nodes", 26).is_err());
    assert!(page(&t, "subscriptions", 0).is_err());
    let mut item = json!({"id":"proxy","enabled":true,"bind":"127.0.0.1","port":10800,"kind":"mixed","route":{"profile":"main"},"authenticated":true});
    assert_eq!(page(&t, "listeners", 0).unwrap()["items"], json!([item]));
    let review = |item: &Value| {
        t.invoke(Method::Review,A,A,json!({"version":1,"base_revision":"1","patch":{"row":{"section":"listeners","id":"proxy","op":"replace","value":item}}}))
    };
    assert_eq!(review(&item), Err(Error::NoChanges));
    item["bind"] = json!("::");
    item["authenticated"] = json!(false);
    assert_eq!(review(&item), Err(Error::Malformed));
    item["authenticated"] = json!(true);
    item["auth"] = Value::Null;
    assert_eq!(review(&item), Err(Error::Malformed));
    item.as_object_mut().unwrap().remove("auth");
    let ack = |r: Value| json!({"version":1,"base_revision":"1","edit_id":r["edit_id"],"acknowledge_access":true});
    let mut missing = ack(review(&item).unwrap());
    missing
        .as_object_mut()
        .unwrap()
        .remove("acknowledge_access");
    assert_eq!(
        t.invoke(Method::Submit, A, A, missing),
        Err(Error::AccessRequired)
    );
    let mut extra = ack(review(&item).unwrap());
    extra["acknowledge_disarm"] = json!(true);
    assert_eq!(t.invoke(Method::Submit, A, A, extra), Err(Error::Malformed));
    let r = review(&item).unwrap();
    assert!(!r.to_string().contains("secret-"));
    assert_eq!(r["warnings"], json!(["access_change"]));
    assert_eq!(
        t.invoke(Method::Submit, A, B, ack(r.clone())),
        Err(Error::ExpiredEdit)
    );
    assert_eq!(
        t.invoke(Method::Submit, A, A, ack(r)).unwrap()["revision"],
        "2"
    );
    assert_eq!(page(&t, "listeners", 0).unwrap()["items"], json!([item]));
    assert_eq!(review(&item), Err(Error::Conflict));
    drop(server);
    let bytes = fs::read_to_string(t.0.join("data/generation-a")).unwrap();
    assert!(bytes.contains("secret-user") && bytes.contains("secret-password"));
}

#[test]
fn acl_payload_and_page_byte_caps() {
    let t = Temp::new();
    let _g = t.start(Lab(Prepared::Guarded));
    let mut items = Vec::new();
    for i in 0..6 {
        let id = format!("acl{i}");
        let sources = (0..88)
            .map(|k| json!({"ip":format!("198.51.100.{k}")}))
            .collect::<Vec<_>>();
        let item = json!({"id":id,"enabled":true,"selector":{"sources":sources,"bridge":null,"ports":[],"transport":"tcp"},"action":"bypass"});
        let row = json!({"section":"acls","op":"insert","id":id,"index":i,"value":item});
        let review = t
            .invoke(
                Method::Review,
                A,
                A,
                json!({"version":1,"base_revision":i.to_string(),"patch":{"row":row}}),
            )
            .unwrap();
        assert_eq!(review["changes"]["row"], row);
        t.invoke(Method::Submit,A,A,json!({"version":1,"base_revision":i.to_string(),"edit_id":review["edit_id"],"acknowledge_access":true})).unwrap();
        items.push(item);
    }
    let p = page(&t, "acls", 0).unwrap();
    let n = p["items"].as_array().unwrap().len();
    assert!((1..6).contains(&n));
    assert_eq!(p["items"], json!(items[..n]));
    assert_eq!(page(&t, "acls", n).unwrap()["items"][0], items[n]);
}

#[test]
fn routes_catalog_and_stale_approval_use_the_selected_graph() {
    use minos_core::model::{Node, NodeSettings};
    let t = Temp::new();
    let mut d = Document::default();
    let mut bindings = Vec::new();
    let mut ids = Vec::new();
    for i in 0..7 {
        let id = format!("r{i}");
        let node = format!("n{i}");
        d.nodes.push(Node {
            id: node.clone(),
            subscription: None,
            settings: NodeSettings::Socks {
                host: "hidden.example".into(),
                port: 443,
                auth: None,
            },
        });
        d.rules.push(serde_json::from_value(json!({"id":id,"alternatives":[{"selector":{"sources":[],"bridge":null,"ports":[],"transport":"both"},"domains":[{"suffix":format!("s{i}.example")}],"exclude_domains":[],"ips":[],"protocols":[]}]})).unwrap());
        bindings.push(json!({"rule":id,"route":{"node":node},"enabled":true,"fake_dns":false}));
        ids.push(json!({"id":id}));
    }
    let rules = json!(d.rules);
    let mut store = t.store();
    store.stage(d, 0).unwrap();
    store.confirm(1).unwrap();
    drop(store);
    let server = t.start(Lab(Prepared::Guarded));
    assert_eq!(page(&t, "rules", 0).unwrap()["items"], rules);
    assert_eq!(page(&t, "rule_ids", 0).unwrap()["items"], json!(ids));
    assert_eq!(
        page(&t, "profiles", 0).unwrap()["items"],
        json!([{"id":"main"}])
    );
    let mut profile = page(&t, "route_profiles", 0).unwrap()["items"][0].clone();
    profile["bindings"] = json!(bindings);
    profile["fallback"] = json!({"node":"n6"});
    let row = json!({"section":"route_profiles","op":"replace","id":"main","value":profile});
    let review = |tab| {
        t.invoke(
            Method::Review,
            A,
            tab,
            json!({"version":1,"base_revision":"1","patch":{"row":row}}),
        )
        .unwrap()
    };
    let ack = |r: Value| json!({"version":1,"base_revision":"1","edit_id":r["edit_id"],"acknowledge_access":true});
    let stale = ack(review(B));
    let r = review(A);
    assert!(!r.to_string().contains("hidden.example"));
    assert_eq!(r["warnings"], json!(["access_change"]));
    assert_eq!(
        t.invoke(Method::Submit, A, A, ack(r)).unwrap()["revision"],
        "2"
    );
    assert!(matches!(
        t.invoke(Method::Submit, A, B, stale),
        Err(Error::Conflict | Error::ExpiredEdit)
    ));
    assert_eq!(
        page(&t, "route_profiles", 0).unwrap()["items"],
        json!([profile])
    );
    drop(server);
    let _g = t.start(Lab(Prepared::Guarded));
    assert_eq!(
        page(&t, "route_profiles", 0).unwrap()["items"],
        json!([profile])
    );
}
#[test]
fn oversized_rule_is_never_a_partial_catalog_entry() {
    let t = Temp::new();
    let mut d = Document::default();
    let domains = (0..500)
        .map(|i| json!({"suffix":format!("host{i}.example")}))
        .collect::<Vec<_>>();
    d.rules.push(serde_json::from_value(json!({"id":"large","alternatives":[{"selector":{"sources":[],"bridge":null,"ports":[],"transport":"both"},"domains":domains,"exclude_domains":[],"ips":[],"protocols":[]}]})).unwrap());
    let mut store = t.store();
    store.stage(d, 0).unwrap();
    store.confirm(1).unwrap();
    drop(store);
    let _g = t.start(Lab(Prepared::Guarded));
    assert_eq!(page(&t, "rules", 0), Err(Error::Unavailable));
    assert_eq!(
        page(&t, "rule_ids", 0).unwrap()["items"],
        json!([{"id":"large"}])
    );
}

#[test]
fn private_resolvers_and_subscription_sources_survive_same_identity_only() {
    use minos_core::model::{Node, NodeSettings, Resolver, Subscription};
    let t = Temp::new();
    let mut d = Document::default();
    let mut dns = d.dns[0].clone();
    dns.id = "secure".into();
    dns.resolver = Resolver::Doh {
        endpoint: "https://hidden.example/dns-marker".into(),
        route: minos_core::model::Route::Direct,
    };
    d.dns.push(dns);
    d.nodes.push(Node {
        id: "exit".into(),
        subscription: None,
        settings: NodeSettings::Socks {
            host: "hidden.example".into(),
            port: 443,
            auth: None,
        },
    });
    let mut schedule = json!({"check":false,"automatic":false,"weekday":"sunday","hour":3,"minute":45,"route":"block"});
    d.subscriptions.push(Subscription {
        id: "feed".into(),
        url: "https://hidden.example/feed-marker".into(),
        user_agent: Some("agent-marker".into()),
        hwid: Some("device-marker".into()),
        schedule: serde_json::from_value(schedule.clone()).unwrap(),
        filter_mode: 3,
        include: vec!["include-marker".into()],
        exclude: vec!["exclude-marker".into()],
    });
    let mut store = t.store();
    store.stage(d, 0).unwrap();
    store.confirm(1).unwrap();
    drop(store);
    let server = t.start(Lab(Prepared::Guarded));
    let catalog = page(&t, "dns_profiles", 0).unwrap();
    let mut dns = catalog["items"][1].clone();
    assert!(!catalog.to_string().contains("hidden"));
    assert_eq!(dns["resolver"], json!({"doh":{"route":"direct"}}));
    let subs = page(&t, "subscription_schedules", 0).unwrap();
    assert_eq!(subs["items"], json!([{"id":"feed","schedule":schedule}]));
    let review = |base: &str, row: Value| {
        t.invoke(
            Method::Review,
            A,
            A,
            json!({"version":1,"base_revision":base,"patch":{"row":row}}),
        )
    };
    let apply = |r: Value| {
        assert_eq!(r["warnings"], json!(["access_change"]));
        assert!(!r.to_string().contains("marker"));
        t.invoke(Method::Submit,A,A,json!({"version":1,"base_revision":r["base_revision"],"edit_id":r["edit_id"],"acknowledge_access":true})).unwrap()["revision"].clone()
    };
    let replace =
        |v: &Value| json!({"section":"dns_profiles","op":"replace","id":"secure","value":v});
    let mut copy = dns.clone();
    copy["id"] = json!("copy");
    for row in [
        json!({"section":"dns_profiles","op":"remove","id":"secure"}),
        json!({"section":"dns_profiles","op":"insert","id":"copy","index":1,"value":copy}),
        json!({"section":"subscription_schedules","op":"remove","id":"feed"}),
        json!({"section":"subscription_schedules","op":"insert","id":"other","index":0,"value":{"id":"other","schedule":schedule}}),
    ] {
        assert_eq!(review("1", row), Err(Error::Malformed));
    }
    dns["resolver"] = json!("system");
    assert_eq!(review("1", replace(&dns)), Err(Error::Malformed));
    dns["resolver"] =
        json!({"doh":{"route":{"node":"exit"},"endpoint":"https://hidden.example/foreign"}});
    assert_eq!(review("1", replace(&dns)), Err(Error::Malformed));
    dns["resolver"] = json!({"doh":{"route":{"node":"exit"}}});
    assert_eq!(apply(review("1", replace(&dns)).unwrap()), "2");
    schedule["weekday"] = json!("friday");
    schedule["check"] = json!(true);
    schedule["automatic"] = json!(true);
    let job = |s: &Value| json!({"section":"subscription_schedules","op":"replace","id":"feed","value":{"id":"feed","schedule":s}});
    assert_eq!(review("2", job(&schedule)), Err(Error::Malformed));
    schedule["route"] = json!({"node":"exit"});
    let mut forged = job(&schedule);
    forged["value"]["url"] = json!("https://hidden.example/foreign");
    assert_eq!(review("2", forged), Err(Error::Malformed));
    assert_eq!(apply(review("2", job(&schedule)).unwrap()), "3");
    assert_eq!(page(&t, "dns_profiles", 0).unwrap()["items"][1], dns);
    assert_eq!(
        page(&t, "subscription_schedules", 0).unwrap()["items"][0]["schedule"],
        schedule
    );
    drop(server);
    let bytes = fs::read_to_string(t.0.join("data/generation-b")).unwrap();
    for key in ["agent", "device", "include", "exclude", "dns", "feed"] {
        assert!(bytes.contains(&format!("{key}-marker")));
    }
    assert_eq!(t.store().load().unwrap().subscriptions[0].filter_mode, 3);
}

#[test]
fn scoped_private_sources_are_consumed_and_never_reflected() {
    let t = Temp::new();
    let server = t.start(Lab(Prepared::Guarded));
    let row = json!({"section":"node_details","op":"insert","id":"exit","index":0,"value":{"id":"exit","kind":"socks"}});
    let review = |tab, host: &str| {
        let body = json!({"version":1,"base_revision":"0","patch":{"row":row},"private":{"host":host,"port":1080}});
        let reply = call(&t.0, Method::Review, Some(A), Some(tab), &body.to_string())?;
        assert!(!format!("{reply:?}").contains("marker"));
        let r = json!(reply);
        assert!(r["changes"] == json!({"row":row}));
        assert!(!r.to_string().contains("marker"));
        Ok::<Value, Error>(
            json!({"version":1,"base_revision":"0","edit_id":r["edit_id"],"acknowledge_access":true}),
        )
    };
    let first = review(A, "first-marker.example").unwrap();
    assert!(matches!(review(A, "bad marker"), Err(Error::Malformed)));
    assert!(matches!(
        t.invoke(Method::Submit, A, A, first),
        Err(Error::ExpiredEdit)
    ));
    let cancel = review(A, "cancel-marker.example").unwrap();
    t.invoke(Method::Cancel, A, A, json!({"edit_id":cancel["edit_id"]}))
        .unwrap();
    assert!(matches!(
        t.invoke(Method::Submit, A, A, cancel),
        Err(Error::ExpiredEdit)
    ));
    let mut injected = review(A, "submit-marker.example").unwrap();
    injected["private"] = json!({"url":"https://hidden.example/foreign-marker"});
    assert!(matches!(
        t.invoke(Method::Submit, A, A, injected),
        Err(Error::Malformed)
    ));
    let old = review(A, "old-marker.example").unwrap();
    let current = review(A, "selected-marker.example").unwrap();
    let other = review(B, "other-marker.example").unwrap();
    assert!(matches!(
        t.invoke(Method::Submit, A, A, old),
        Err(Error::ExpiredEdit)
    ));
    assert!(matches!(
        t.invoke(Method::Submit, A, B, current.clone()),
        Err(Error::ExpiredEdit)
    ));
    assert!(!t.status().unwrap().to_string().contains("marker"));
    assert!(!t.events().to_string().contains("marker"));
    assert!(page(&t, "node_details", 0).unwrap()["items"] == json!([]));
    t.invoke(Method::Submit, A, A, current).unwrap();
    assert!(matches!(
        t.invoke(Method::Submit, A, B, other),
        Err(Error::ExpiredEdit)
    ));
    assert!(
        page(&t, "node_details", 0).unwrap()["items"]
            == json!([{"id":"exit","subscription":null,"kind":"socks","profile":null,"insecure":false,"fingerprint":null}])
    );
    assert!(page(&t, "nodes", 0).unwrap()["items"] == json!([{"id":"exit"}]));
    drop(server);
    let bytes = fs::read_to_string(t.0.join("data/generation-b")).unwrap();
    assert!(bytes.contains("selected-marker.example"));
    assert_eq!(bytes.matches("marker").count(), 1);
}
#[test]
fn feed_url_replacement_preserves_every_other_setting() {
    use minos_core::model::Subscription;
    let t = Temp::new();
    let mut d = Document::default();
    let schedule = json!({"check":true,"automatic":true,"weekday":"monday","hour":3,"minute":45,"route":"direct"});
    d.subscriptions.push(Subscription {
        id: "feed".into(),
        url: "https://hidden.example/feed-marker".into(),
        user_agent: Some("agent-marker".into()),
        hwid: Some("device-marker".into()),
        schedule: serde_json::from_value(schedule).unwrap(),
        filter_mode: 3,
        include: vec!["include-marker".into()],
        exclude: vec!["exclude-marker".into()],
    });
    let mut store = t.store();
    store.stage(d, 0).unwrap();
    store.confirm(1).unwrap();
    drop(store);
    let server = t.start(Lab(Prepared::Guarded));
    let jobs = |body: &str| {
        call(&t.0, Method::Jobs, None, None, body).map(|r| serde_json::to_value(r).unwrap())
    };
    assert_eq!(
        jobs(r#"{"offset":0}"#).unwrap(),
        json!({"revision":"1","more":false,"jobs":[
        {"index":0,"id":"feed","enabled":true,"state":"blocked","last_attempt":null,"next":null}]})
    );
    for malformed in [
        r#"{}"#,
        r#"{"offset":0,"url":"secret"}"#,
        r#"{"offset":129}"#,
    ] {
        assert_eq!(jobs(malformed), Err(Error::Malformed));
    }
    assert!(page(&t, "feeds", 0).unwrap()["items"] == json!([{"id":"feed"}]));
    let row =
        json!({"section":"feeds","op":"replace","id":"feed","value":{"id":"feed","kind":"feed"}});
    let edit = json!({"version":1,"base_revision":"1","patch":{"row":row},"private":{"url":"https://hidden.example/new-marker"}});
    let r = t.invoke(Method::Review, A, A, edit).unwrap();
    assert!(!r.to_string().contains("marker"));
    t.invoke(
        Method::Submit,
        A,
        A,
        json!({"version":1,"base_revision":"1","edit_id":r["edit_id"],"acknowledge_access":true}),
    )
    .unwrap();
    drop(server);
    let bytes = fs::read_to_string(t.0.join("data/generation-a")).unwrap();
    assert!(!bytes.contains("feed-marker"));
    for marker in ["agent", "device", "include", "exclude", "new"] {
        assert!(bytes.contains(&format!("{marker}-marker")));
    }
    let sub = &t.store().load().unwrap().subscriptions[0];
    assert!(sub.filter_mode == 3 && sub.schedule.automatic);
}

#[test]
fn unsupported_policy_is_rejected_before_any_store_or_runtime_transition() {
    struct Restricted;
    impl Runtime for Restricted {
        fn ready(&mut self, _: &Document) -> bool {
            true
        }
        fn supports(&self, _: &Document, candidate: &Document) -> bool {
            candidate.client_vpn
        }
        fn prepare(&mut self, _: Preparation<'_>) -> Prepared {
            panic!("unsupported transition reached writer")
        }
    }
    let t = Temp::new();
    let g = t.start(Restricted);
    let edit = t
        .invoke(
            Method::Review,
            A,
            A,
            json!({"version":1,"base_revision":"0","patch":{"client_vpn":false}}),
        )
        .unwrap();
    assert_eq!(
        t.invoke(
            Method::Submit,
            A,
            A,
            json!({"version":1,"base_revision":"0","edit_id":edit["edit_id"]})
        ),
        Err(Error::Rejected)
    );
    assert_eq!(t.status().unwrap()["revision"], "0");
    drop(g);
    let mut store = t.store();
    assert_eq!(store.stage(Document::default(), 0).unwrap(), 1);
}

struct Outage {
    lost: bool,
    restored: Arc<AtomicBool>,
}
impl Runtime for Outage {
    fn ready(&mut self, _: &Document) -> bool {
        !self.lost
    }
    fn observe(&mut self, d: &Document) -> Option<Observation> {
        if !self.restored.load(Ordering::Acquire) {
            self.lost = true;
            return None;
        }
        Observation::now(d.revision, Some(Route::Blocked), None, None).ok()
    }
    fn recovery_pending(&self) -> bool {
        self.lost
    }
    fn maintain(&mut self, _: Recovery<'_>) {
        self.lost = false;
        self.restored.store(true, Ordering::Release);
    }
    fn prepare(&mut self, _: Preparation<'_>) -> Prepared {
        panic!("no replay")
    }
}
#[test]
fn resolver_is_read_only_without_caller_arguments() {
    let t = Temp::new();
    let _handle = t.start(Unavailable);
    assert_eq!(
        call(
            &t.0,
            Method::Resolver,
            None,
            None,
            r#"{"domain":"private.invalid"}"#
        )
        .unwrap_err(),
        Error::Malformed
    );
    assert_eq!(
        call(&t.0, Method::Resolver, Some(A), Some(B), "{}").unwrap_err(),
        Error::Malformed
    );
    assert_eq!(t.status().unwrap()["revision"], "0");
}

#[test]
fn site_is_read_only_without_caller_arguments() {
    let t = Temp::new();
    let _handle = t.start(Unavailable);
    assert_eq!(
        call(&t.0, Method::Site, None, None, r#"{"command":"private"}"#).unwrap_err(),
        Error::Malformed
    );
    assert_eq!(
        call(&t.0, Method::Site, Some(A), Some(B), "{}").unwrap_err(),
        Error::Malformed
    );
    assert_eq!(t.status().unwrap()["revision"], "0");
}
#[test]
fn idle_recovery_invalidates_previews_and_stop_cancels_wait() {
    for recover in [false, true] {
        let t = Temp::new();
        let restored = Arc::new(AtomicBool::new(false));
        let handle = t.start(Outage {
            lost: false,
            restored: restored.clone(),
        });
        let edit = t.review(A);
        assert!(t.status().unwrap()["runtime"].is_null());
        assert_eq!(
            t.invoke(
                Method::Review,
                A,
                B,
                json!({"version":1,"base_revision":"0","patch":{"kill_switch":false}})
            ),
            Err(Error::Unavailable)
        );
        if recover {
            let until = std::time::Instant::now() + Duration::from_secs(8);
            while !restored.load(Ordering::Acquire) {
                assert!(std::time::Instant::now() < until);
                thread::sleep(Duration::from_millis(50));
            }
            assert_eq!(
                t.invoke(Method::Submit, A, A, submit(&edit)),
                Err(Error::ExpiredEdit)
            );
            assert_eq!(t.status().unwrap()["runtime"]["client_vpn"], "blocked");
        }
        drop(handle);
        assert_eq!(recover, restored.load(Ordering::Acquire));
        assert_eq!(t.store().load().unwrap().revision, 0);
    }
}

#[test]
fn missing_authority_cancels_recovery_without_client_status() {
    let t = Temp::new();
    let mut store = t.store();
    let rev = store.stage(Document::default(), 0).unwrap();
    store.confirm(rev).unwrap();
    drop(store);
    let restored = Arc::new(AtomicBool::new(false));
    let _handle = t.start(Outage {
        lost: true,
        restored: restored.clone(),
    });
    fs::remove_file(t.0.join("data/state")).unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(8);
    loop {
        assert!(!restored.load(Ordering::Acquire));
        if let Ok(reply) = call(&t.0, Method::Events, None, None, "{}") {
            if serde_json::to_value(reply).unwrap()["events"][0]["code"] == "uncertain" {
                break;
            }
        }
        assert!(std::time::Instant::now() < until);
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(t.status(), Err(Error::Uncertain));
}

struct Exhausted(Arc<AtomicBool>);
impl Runtime for Exhausted {
    fn prepare(&mut self, _: Preparation<'_>) -> Prepared {
        panic!("no edits during recovery")
    }
    fn recovery_pending(&self) -> bool {
        true
    }
    fn recovery(&mut self, d: &Document) -> RecoveryStatus {
        let queued = self.0.load(Ordering::Acquire);
        serde_json::from_value(json!({"revision":d.revision.to_string(),"state":if queued{"queued"}else{"exhausted"},"attempt":5,
        "direct":false,"cause":"peer","seconds":0,"ticket":(!queued).then_some(A)})).unwrap()
    }
    fn request_retry(&mut self, _: &Document, ticket: &str, _: Duration) -> Result<(), Error> {
        assert_eq!(ticket, A);
        assert!(!self.0.swap(true, Ordering::AcqRel));
        Ok(())
    }
}
#[test]
fn retry_rpc_has_one_winner_and_does_not_change_selection() {
    let t = Temp::new();
    let queued = Arc::new(AtomicBool::new(false));
    let g = t.start(Exhausted(queued.clone()));
    let read =
        || serde_json::to_value(call(&t.0, Method::Recovery, None, None, "{}").unwrap()).unwrap();
    let original = read();
    assert_eq!(original["ticket"], A);
    assert_eq!(read(), original);
    let send = |ticket: &str| json!({"revision":"0","ticket":ticket});
    assert_eq!(
        call(&t.0, Method::Reconnect, None, None, "{}").unwrap_err(),
        Error::Denied
    );
    assert_eq!(
        t.invoke(Method::Reconnect, A, B, json!({"revision":0,"ticket":A})),
        Err(Error::Malformed)
    );
    assert_eq!(
        t.invoke(
            Method::Reconnect,
            A,
            B,
            json!({"revision":"0","ticket":A,"payload":"private"})
        ),
        Err(Error::Malformed)
    );
    assert_eq!(
        t.invoke(Method::Reconnect, A, B, json!({"revision":"1","ticket":A})),
        Err(Error::Conflict)
    );
    assert_eq!(
        t.invoke(Method::Reconnect, A, B, send(B)),
        Err(Error::ExpiredEdit)
    );
    assert!(!queued.load(Ordering::Acquire));
    let results = thread::scope(|s| {
        let first = s.spawn(|| t.invoke(Method::Reconnect, A, A, send(A)));
        let second = t.invoke(Method::Reconnect, B, B, send(A));
        [first.join().unwrap(), second]
    });
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == Ok(json!({"queued":true})))
            .count(),
        1
    );
    assert!(t.invoke(Method::Reconnect, A, A, send(A)).is_err());
    let latest = read();
    assert_eq!(latest["state"], "queued");
    assert_eq!(latest["ticket"], Value::Null);
    assert_eq!(
        t.invoke(Method::Review, A, B, json!({})),
        Err(Error::Unavailable)
    );
    drop(g);
    assert_eq!(t.store().load().unwrap().revision, 0);
    let _g = t.start(Unavailable);
    assert_eq!(read()["state"], "unavailable");
    assert!(t.invoke(Method::Reconnect, A, A, send(A)).is_err());
}

#[test]
fn retry_consent_cannot_outlive_authority() {
    let t = Temp::new();
    let mut store = t.store();
    let rev = store.stage(Document::default(), 0).unwrap();
    store.confirm(rev).unwrap();
    drop(store);
    let queued = Arc::new(AtomicBool::new(false));
    let _g = t.start(Exhausted(queued.clone()));
    let response = call(&t.0, Method::Recovery, None, None, "{}").unwrap();
    let state = serde_json::to_value(response).unwrap();
    assert_eq!(state["ticket"], A);
    fs::remove_file(t.0.join("data/state")).unwrap();
    assert_eq!(
        t.invoke(
            Method::Reconnect,
            A,
            B,
            json!({"revision":rev.to_string(),"ticket":A})
        ),
        Err(Error::Uncertain)
    );
    assert!(!queued.load(Ordering::Acquire));
}
#[test]
fn migration_cannot_select_source_or_supply_credentials() {
    let t = Temp::new();
    let _handle = t.start(Unavailable);
    assert_eq!(
        call(
            &t.0,
            Method::Migration,
            None,
            None,
            r#"{"source":"/alternate"}"#
        )
        .unwrap_err(),
        Error::Malformed
    );
    assert_eq!(
        call(&t.0, Method::Migration, Some(A), Some(B), "{}").unwrap_err(),
        Error::Malformed
    );
    assert_eq!(t.status().unwrap()["revision"], "0");
}

#[test]
fn adoption_methods_require_owner_and_tab_and_never_consume_target_revisions() {
    let t = Temp::new();
    let g = t.start(Unavailable);
    let status = t.status().unwrap();
    let request = json!({"id":A,"base_revision":"0"});
    let proposal = json!({"id":A,"base_revision":"0","dns":"original","bridges":"saved","health":{"probe":"https://private.invalid/check","interval_secs":60,"timeout_secs":5}});
    for m in [
        Method::Propose,
        Method::Proposal,
        Method::Approve,
        Method::Discard,
    ] {
        assert_eq!(
            call(&t.0, m, None, Some(B), "{}").unwrap_err(),
            Error::Denied
        );
        assert_eq!(
            call(&t.0, m, Some(A), None, "{}").unwrap_err(),
            Error::Denied
        );
        assert_eq!(
            t.invoke(m, A, B, json!({"candidate":"private"})),
            Err(Error::Malformed)
        );
    }
    for (field, invalid) in [
        ("id", json!("0".repeat(32))),
        ("id", json!(A.to_ascii_uppercase())),
        ("base_revision", json!(0)),
        ("base_revision", json!("00")),
        ("health", json!(["private", 60, 5])),
        (
            "health",
            json!({"probe":"private","interval_secs":1,"timeout_secs":2,"extra":false}),
        ),
        ("bridges", json!("all")),
        ("dns", json!("any")),
        ("dns", json!({"original":null})),
        ("bridges", json!({"saved":null})),
        ("nft", json!([])),
    ] {
        let mut p = proposal.clone();
        p[field] = invalid;
        assert_eq!(
            t.invoke(Method::Propose, A, B, p),
            Err(Error::Malformed),
            "{field}"
        );
    }
    let mut missing = proposal.clone();
    missing.as_object_mut().unwrap().remove("health");
    let duplicate = proposal
        .to_string()
        .replace("\"probe\":", "\"probe\":\"private\",\"probe\":");
    for bad in [missing.to_string(), duplicate] {
        assert_eq!(
            call(&t.0, Method::Propose, Some(A), Some(B), &bad).unwrap_err(),
            Error::Malformed
        );
    }
    assert_eq!(
        t.invoke(Method::Propose, A, B, proposal.clone()),
        Ok(json!({"id":A,"base_revision":"0","state":"checking"}))
    );
    for (editor, tab) in [(B, B), (A, A)] {
        for m in [Method::Proposal, Method::Discard] {
            assert_eq!(
                t.invoke(m, editor, tab, request.clone()),
                Err(Error::ExpiredEdit)
            );
        }
    }
    assert_eq!(
        t.invoke(Method::Discard, A, B, request.clone()),
        Ok(json!({"id":A,"base_revision":"0","state":"discarded"}))
    );
    assert_eq!(
        t.invoke(Method::Proposal, A, B, request.clone()),
        Err(Error::ExpiredEdit)
    );
    assert_eq!(status, t.status().unwrap());
    drop(g);
    let _g = t.start(Lab(Prepared::Rejected));
    assert_eq!(
        t.invoke(Method::Proposal, A, B, request),
        Err(Error::ExpiredEdit)
    );
    let edit = t.review(B);
    assert_eq!(
        t.invoke(Method::Submit, A, B, submit(&edit)),
        Err(Error::Rejected)
    );
    assert_eq!(
        t.invoke(Method::Propose, A, B, proposal),
        Ok(json!({"id":A,"base_revision":"0","state":"checking"}))
    );
}

#[test]
fn external_runtime_cannot_grant_a_trial_or_accept_source_material() {
    let t = Temp::new();
    let _g = t.start(Lab(Prepared::Guarded));
    let before = t.status().unwrap();
    let id = A;
    let key = json!({"id":id,"base_revision":"0","ticket":B});
    for m in [
        Method::TrialReady,
        Method::TrialStart,
        Method::TrialPoll,
        Method::TrialFinish,
        Method::TrialCancel,
    ] {
        assert_eq!(call(&t.0, m, None, None, "{}").unwrap_err(), Error::Denied);
        assert_eq!(
            t.invoke(m, A, B, json!({"candidate":"secret"})),
            Err(Error::Malformed)
        );
    }
    assert_eq!(
        t.invoke(Method::TrialReady, A, B, json!({})),
        Ok(json!({"enabled":false}))
    );
    assert_eq!(
        t.invoke(Method::TrialStart, A, B, key.clone()),
        Err(Error::Unavailable)
    );
    let mut wrong = key;
    wrong["ticket"] = json!("0".repeat(32));
    assert_eq!(
        t.invoke(Method::TrialStart, A, B, wrong),
        Err(Error::Malformed)
    );
    for m in [Method::TrialCancel, Method::TrialPoll] {
        assert_eq!(t.invoke(m, A, B, json!({"id":id})), Err(Error::ExpiredEdit));
    }
    assert_eq!(
        t.invoke(Method::TrialFinish, A, B, json!({"id":id,"confirmation":B})),
        Err(Error::ExpiredEdit)
    );
    assert_eq!(before, t.status().unwrap());
}

#[test]
fn edit_diagnostics_precede_approval_and_recheck_before_reserving_a_revision() {
    struct Gate(Arc<AtomicBool>);
    impl Runtime for Gate {
        fn ready(&mut self, _: &Document) -> bool {
            true
        }
        fn check_edit(&self, _: &Document, next: &Document) -> Result<(), Error> {
            if !next.client_vpn || next.listeners[0].port == 17991 {
                return Err(Error::UnsupportedPolicy);
            }
            assert_eq!(next.listeners[0].port, 11800);
            if self.0.load(Ordering::Acquire) {
                return Err(Error::PortBusy);
            }
            Ok(())
        }
        fn prepare(&mut self, _: Preparation<'_>) -> Prepared {
            panic!("incompatible edit reached the writer")
        }
    }
    let t = Temp::new();
    let occupied = Arc::new(AtomicBool::new(false));
    let g = t.start(Gate(occupied.clone()));
    let review = |port| {
        t.invoke(
            Method::Review,
            A,
            A,
            json!({
                "version":1,"base_revision":"0","patch":{"row":{
                    "section":"listeners","op":"replace","id":"proxy",
                    "value":{"id":"proxy","enabled":true,"bind":"127.0.0.1","port":port,
                      "kind":"mixed","authenticated":false,"route":{"profile":"main"}}
                }}
            }),
        )
    };
    let approve =
        |edit: &Value| {
            t.invoke(Method::Submit, A, A, json!({
        "version":1,"base_revision":"0","edit_id":edit["edit_id"],"acknowledge_access":true
    }))
        };
    let old = review(11800).unwrap();
    assert_eq!(review(17991), Err(Error::UnsupportedListeners));
    assert_eq!(approve(&old), Err(Error::ExpiredEdit));
    assert_eq!(
        t.invoke(
            Method::Review,
            A,
            A,
            json!({
                "version":1,"base_revision":"0","patch":{"client_vpn":false}
            })
        ),
        Err(Error::UnsupportedClientVpn)
    );
    let approved = review(11800).unwrap();
    occupied.store(true, Ordering::Release);
    assert_eq!(approve(&approved), Err(Error::PortBusy));
    assert_eq!(approve(&approved), Err(Error::ExpiredEdit));
    assert_eq!(review(11800), Err(Error::PortBusy));
    assert_eq!(t.status().unwrap()["revision"], "0");
    drop(g);
    assert_eq!(t.store().stage(Document::default(), 0).unwrap(), 1);
}
