//! Disposable OpenWrt ARM guest only. A test provider witnesses ownership
//! transitions. The packaged PassWall2 instance stays in control of packets.
use crate::service::{call, Error, Method};
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    sync::atomic::AtomicBool,
    thread,
    time::{Duration, Instant},
};

const ROOT: &str = "/tmp/minos-trial";

#[test]
#[ignore = "lab/test_trial_loop.py inside disposable ARM guest"]
fn controller() {
    assert_eq!(std::env::var("MINOS_TRIAL_LAB").as_deref(), Ok("guest"));
    super::tests::guest(Path::new(ROOT), &AtomicBool::new(false)).unwrap();
}

fn request(method: Method, body: Value) -> Result<Value, Error> {
    let reply = call(
        &Path::new(ROOT).join("control"),
        method,
        Some(&"a".repeat(32)),
        Some(&"b".repeat(32)),
        &body.to_string(),
    )?;
    Ok(serde_json::to_value(reply).unwrap())
}

fn poll(method: Method, body: Value, wanted: &str, waiting: &[&str]) -> Value {
    let end = Instant::now() + Duration::from_secs(85);
    loop {
        assert!(Instant::now() < end, "no transition to {wanted}");
        match request(method, body.clone()) {
            Ok(r) if r["state"] == wanted => return r,
            Ok(r) => {
                let state = r["state"].as_str().unwrap();
                assert!(waiting.contains(&state), "unexpected state {state}");
            }
            Err(Error::Busy) => {}
            Err(e) => panic!("poll failed: {e:?}"),
        }
        thread::sleep(Duration::from_millis(500));
    }
}

fn owner() -> String {
    fs::read_to_string(Path::new(ROOT).join("owner")).unwrap()
}

fn begin(id: String) {
    assert_eq!(std::env::var("MINOS_TRIAL_LAB").as_deref(), Ok("guest"));
    assert_eq!(
        request(Method::TrialReady, json!({})).unwrap()["enabled"],
        true
    );
    let key = json!({"id":id,"base_revision":"0"});
    let start = request(
        Method::Propose,
        json!({
            "id":id,"base_revision":"0","dns":"original","bridges":"effective",
            "health":{"probe":"https://health.invalid/check","interval_secs":60,"timeout_secs":5}
        }),
    )
    .unwrap();
    assert_eq!(start["state"], "checking");
    let review = poll(Method::Proposal, key.clone(), "review", &["checking"]);
    assert_eq!(review["summary"]["sections"], 38);
    assert_eq!(review["summary"]["widened"], 1);
    let approval = request(
        Method::Approve,
        json!({
            "id":id,"base_revision":"0","review_id":review["review_id"],
            "reviewed":true,"exposure":true,"wider":true
        }),
    )
    .unwrap();
    assert_eq!(approval["state"], "confirming");
    let prepared = poll(Method::Proposal, key, "prepared", &["confirming"]);
    let started = request(
        Method::TrialStart,
        json!({
            "id":id,"base_revision":"0","ticket":prepared["ticket"]
        }),
    )
    .unwrap();
    assert_eq!(started["state"], "starting");
    let live = poll(
        Method::TrialPoll,
        json!({"id":id}),
        "testing",
        &["starting"],
    );
    assert!((1..=120).contains(&live["remaining"].as_u64().unwrap()));
    assert_eq!(owner(), "testing");
}

#[test]
#[ignore = "lab/test_trial_loop.py inside disposable ARM guest"]
fn lose_browser() {
    let id = "1".repeat(32);
    begin(id.clone());
    // Observe only the external fixture. No calls, status reads or heartbeats
    // are allowed to drive the watchdog during the missing browser interval.
    let last = Instant::now();
    while owner() != "restored" {
        assert!(last.elapsed() < Duration::from_secs(35));
        thread::sleep(Duration::from_millis(200));
    }
    assert!(last.elapsed() >= Duration::from_secs(17));
    poll(
        Method::TrialPoll,
        json!({"id":id}),
        "restored",
        &["restoring"],
    );
}

#[test]
#[ignore = "lab/test_trial_loop.py inside disposable ARM guest"]
fn leave_pending() {
    begin("2".repeat(32));
}

#[test]
#[ignore = "lab/test_trial_loop.py inside disposable ARM guest"]
fn after_reboot() {
    assert_eq!(std::env::var("MINOS_TRIAL_LAB").as_deref(), Ok("guest"));
    assert_eq!(owner(), "restored");
    let old = request(Method::TrialPoll, json!({"id":"2".repeat(32)}));
    assert_eq!(old, Err(Error::ExpiredEdit));
    assert_eq!(
        request(Method::TrialReady, json!({})).unwrap()["enabled"],
        true
    );
    let status = call(
        &Path::new(ROOT).join("control"),
        Method::Status,
        None,
        None,
        "{}",
    )
    .unwrap();
    assert_eq!(serde_json::to_value(status).unwrap()["revision"], "0");
}
