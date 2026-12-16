use super::adapter::{Adapter, Environment, Plan};
use super::*;
use crate::service::{self, Error as CallError, Method, Reply, Server};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

impl Environment for Lab {
    fn custody(&self, _: &State, _: &Document) -> Result<()> {
        require(self.restart.as_deref() != Some("lost-custody"))
    }
    fn plan(&self, doc: &Document) -> Result<Plan> {
        Ok(Plan {
            epoch: if self.stale.get() { 2 } else { 1 },
            launch: doc.router_vpn,
        })
    }
    fn measure(
        &self,
        doc: &Document,
        pids: [Option<u32>; 2],
    ) -> Result<[Option<service::Route>; 2]> {
        // Change the epoch or drop one replacement barrier during the
        // final release measurement after the rescue rules have gone.
        if !self.guest
            && matches!(
                self.restart.as_deref(),
                Some("factory-stale" | "factory-weakened")
            )
            && !verified(rpdb::observe())?
                .rules
                .iter()
                .any(|r| r.priority == 1)
        {
            if self.restart.as_deref() == Some("factory-stale") {
                self.stale.set(true);
            } else {
                assert!(std::process::Command::new("ip")
                    .args(["-4", "rule", "del", "priority", "15"])
                    .status()
                    .unwrap()
                    .success());
            }
            eprintln!("\nchanged-before-release");
        }
        // Reject after a real, otherwise successful kernel change.
        require(doc.client_vpn)?;
        if !self.guest && self.restart.is_none() && !doc.kill_switch && !self.delayed.replace(true)
        {
            std::thread::sleep(Duration::from_millis(3100));
        }
        if doc.router_vpn {
            require(pids.iter().all(Option::is_some))?;
        }
        for (out, pid) in self.pids.iter().zip(pids) {
            out.store(pid.unwrap_or(0), Ordering::Release);
        }
        if self.outage.swap(false, Ordering::AcqRel) {
            // Inside the single writer after Supervisor::ready. The child
            // cannot have been reaped or its PID recycled by a competing poll.
            let pid = pids[0].unwrap() as i32;
            assert!(pid > 1);
            assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
            // The final supervisor check must catch this mid-probe loss.
        }
        // External dual-stack packet captures independently check forwarding.
        // No real provider and no asserted route success in this fixture.
        Ok([None, None])
    }
}
struct Timed(Adapter<Lab>);
impl service::Runtime for Timed {
    fn activation_budget(&self) -> service::ActivationBudget {
        self.0.activation_budget()
    }
    fn periodic_observation(&self) -> bool {
        self.0.periodic_observation()
    }
    fn ready(&mut self, doc: &Document) -> bool {
        self.0.ready(doc)
    }
    fn observe(&mut self, doc: &Document) -> Option<service::Observation> {
        self.0.observe(doc)
    }
    fn quarantine(&mut self) {
        self.0.quarantine()
    }
    fn prepare(&mut self, phase: Preparation<'_>) -> service::Prepared {
        let start = Instant::now();
        let decision = self.0.prepare(phase);
        eprintln!("prepare {decision:?} {:?}", start.elapsed());
        decision
    }
    fn complete(&mut self, phase: Completion<'_>) -> service::Outcome {
        let start = Instant::now();
        let decision = self.0.complete(phase);
        eprintln!("complete {decision:?} {:?}", start.elapsed());
        decision
    }
}
pub(super) fn run() {
    use std::{fs, os::unix::fs::DirBuilderExt, path::Path};
    let guest = match std::env::var("MINOS_TRANSACTION_LAB").as_deref() {
        Ok("guest") => true,
        Ok("isolated") => false,
        _ => panic!(),
    };
    let path = std::env::temp_dir().join(format!("minos-switch-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let control = path.join("control");
    fs::DirBuilder::new().mode(0o700).create(&control).unwrap();
    let store = if guest {
        Store::open(Path::new("/etc/minos")).unwrap()
    } else {
        Store::open_for_test(&path).unwrap()
    };
    let open = |factory| {
        Machine::new(
            Log::open(
                if guest {
                    Writer::acquire().unwrap()
                } else {
                    Writer::lab(&path)
                },
                factory,
            )
            .unwrap(),
        )
        .unwrap()
    };
    let mut lab = isolated(guest);
    lab.handoff_path(&path);
    let pause = lab.pause.clone();
    let pids = lab.pids.clone();
    let outage = lab.outage.clone();
    let cold = Instant::now();
    let adapter = Adapter::start(&store, open(true), lab).unwrap();
    eprintln!("cold activation {:?}", cold.elapsed());
    let server = Server::bind(&control, store, Timed(adapter)).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = stop.clone();
    let worker = std::thread::spawn(move || server.run(&stopping).unwrap());
    let status = |revision: u64, protection: Option<&str>| {
        let until = Instant::now() + Duration::from_secs(82);
        loop {
            assert!(Instant::now() < until);
            let start = Instant::now();
            match service::call(&control, Method::Status, None, None, "{}") {
                Ok(reply) => {
                    eprintln!("status revision {revision} {:?}", start.elapsed());
                    let r = serde_json::to_value(reply).unwrap();
                    assert_eq!(r["revision"], revision.to_string());
                    assert_eq!(r["runtime"]["kill_switch"], json!(protection));
                    assert_eq!(r["policy"]["kill_switch"], revision != 1);
                    assert_eq!(r["policy"]["client_vpn"], true);
                    assert_eq!(r["policy"]["router_vpn"], revision == 4);
                    assert_eq!(r["runtime"].is_null(), protection.is_none());
                    break;
                }
                Err(CallError::Busy | CallError::Unavailable) => {
                    std::thread::sleep(Duration::from_millis(100))
                }
                other => panic!("status failed {other:?}"),
            }
        }
    };
    let change = |base: u64, patch: Value, next: u64| {
        let edit = |m, body: Value| {
            service::call(
                &control,
                m,
                Some("11111111111111111111111111111111"),
                Some("22222222222222222222222222222222"),
                &body.to_string(),
            )
        };
        let deadline = Instant::now() + Duration::from_secs(8);
        let review = loop {
            let request = json!({"version":1,"base_revision":base.to_string(),"patch":patch});
            match edit(Method::Review, request) {
                Err(CallError::Busy) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(100))
                }
                other => break serde_json::to_value(other.unwrap()).unwrap(),
            }
        };
        let mut submit =
            json!({"version":1,"base_revision":base.to_string(),"edit_id":review["edit_id"]});
        if next == 1 {
            submit["acknowledge_disarm"] = json!(true);
        }
        let start = Instant::now();
        match edit(Method::Submit, submit) {
            Ok(Reply::Submitted { revision }) => {
                assert_ne!(base, next);
                assert_eq!(revision, next.to_string());
            }
            Err(CallError::Rejected) => assert_eq!(base, next),
            Err(CallError::Unavailable) => eprintln!("submit timed out, checking status"),
            _ => panic!("unexpected submission result"),
        }
        status(next, Some(if next == 1 { "off" } else { "active" }));
        eprintln!("submission through reconciliation {:?}", start.elapsed());
    };
    status(0, Some("active"));
    if !guest {
        // Longer than the topology lease. Silent checks cannot renew it.
        std::thread::sleep(Duration::from_secs(11));
        status(0, Some("active"));
        // Unrelated editor traffic must not starve the same renewal.
        let end = Instant::now() + Duration::from_secs(11);
        while Instant::now() < end {
            assert!(matches!(
                service::call(
                    &control,
                    Method::Review,
                    Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                    Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                    "{}"
                ),
                Err(CallError::Malformed | CallError::Busy)
            ));
            std::thread::sleep(Duration::from_millis(100));
        }
        status(0, Some("active"));
    }
    checkpoint(true, "guarded");
    change(0, json!({"kill_switch":false}), 1);
    checkpoint(true, "opted-out");
    pause.store(true, Ordering::Release);
    change(1, json!({"kill_switch":true}), 2);
    checkpoint(true, "rearmed");
    change(2, json!({"client_vpn":false}), 2);
    checkpoint(true, "rejected");
    change(2, json!({"router_vpn":true}), 4);
    checkpoint(true, "launched");
    let ids = pids.each_ref().map(|p| p.load(Ordering::Acquire) as i32);
    assert!(ids.iter().all(|&pid| pid > 1));
    outage.store(true, Ordering::Release);
    status(4, None);
    for pid in ids {
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert_eq!(Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
    }
    if !guest {
        // A fresh approval still cannot revive a failed runtime.
        let edit = |method, body: Value| {
            service::call(
                &control,
                method,
                Some("33333333333333333333333333333333"),
                Some("44444444444444444444444444444444"),
                &body.to_string(),
            )
        };
        let review = serde_json::to_value(
            edit(
                Method::Review,
                json!({"version":1,"base_revision":"4","patch":{"router_vpn":false}}),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            edit(
                Method::Submit,
                json!({"version":1,"base_revision":"4","edit_id":review["edit_id"]})
            ),
            Err(CallError::Unavailable)
        ));
        status(4, None);
    }
    checkpoint(true, "outage");
    stop.store(true, Ordering::Release);
    worker.join().unwrap();
    let mut safety = isolated(guest);
    safety.handoff_path(&path);
    open(false).retire(&safety).unwrap();
    checkpoint(true, "retired");
    fs::remove_dir_all(path).unwrap();
}

#[test]
fn engine_deadline_is_explicit_and_bounded() {
    use crate::service::Runtime;
    assert_eq!(
        service::Unavailable.activation_budget().duration(),
        Duration::from_secs(30)
    );
    let init = include_str!("../../../../openwrt/etc/init.d/minos");
    let grace = init
        .lines()
        .find_map(|line| line.trim().strip_prefix("procd_set_param term_timeout "))
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert!(Duration::from_secs(grace) > service::ActivationBudget::ENGINE.duration());
    assert_eq!(
        service::ActivationBudget::ENGINE.duration(),
        Duration::from_secs(75)
    );
}
