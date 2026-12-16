use super::adapter::Adapter;
use super::*;
use crate::service::{self, Method, Outcome as Decision, Prepared, Runtime, Server};
use serde_json::json;
use std::{
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

pub(super) fn cut(phase: &str) -> ! {
    eprintln!("\ncut-{phase}");
    // SIGKILL the test process including its active writer thread. Never
    // unwind the controller or run destructors at a simulated crash.
    unsafe {
        libc::raise(libc::SIGKILL);
    }
    panic!("failed to interrupt at the requested boundary")
}

struct Interrupted {
    adapter: Adapter<Lab>,
    mode: String,
}
impl Runtime for Interrupted {
    fn activation_budget(&self) -> service::ActivationBudget {
        self.adapter.activation_budget()
    }
    fn periodic_observation(&self) -> bool {
        self.adapter.periodic_observation()
    }
    fn ready(&mut self, doc: &Document) -> bool {
        self.adapter.ready(doc)
    }
    fn observe(&mut self, doc: &Document) -> Option<service::Observation> {
        self.adapter.observe(doc)
    }
    fn quarantine(&mut self) {
        self.adapter.quarantine()
    }
    fn prepare(&mut self, phase: Preparation<'_>) -> Prepared {
        let prepared = self.adapter.prepare(phase);
        assert!(matches!(prepared, Prepared::Guarded));
        if self.mode == "factory-before" {
            cut("before");
        }
        prepared
    }
    fn complete(&mut self, phase: Completion<'_>) -> Decision {
        assert!(phase.committed() && !phase.selected().kill_switch);
        phase.check().unwrap();
        if self.mode == "factory-uncertain" {
            return Decision::Uncertain;
        }
        if self.mode == "factory-after" {
            cut("after");
        }
        self.adapter.complete(phase)
    }
}

fn status(dir: &Path, off: bool) {
    let end = Instant::now() + Duration::from_secs(82);
    loop {
        assert!(Instant::now() < end);
        match service::call(dir, Method::Status, None, None, "{}") {
            Err(service::Error::Busy | service::Error::Unavailable) => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Ok(reply) => {
                let r = serde_json::to_value(reply).unwrap();
                assert_eq!(r["revision"], if off { "1" } else { "0" });
                assert_eq!(r["policy"]["kill_switch"], !off);
                assert_eq!(
                    r["runtime"]["kill_switch"],
                    if off { "off" } else { "active" }
                );
                return;
            }
            Err(_) => panic!("missing post-recovery facts"),
        }
    }
}

pub(super) fn run() {
    let guest = match std::env::var("MINOS_TRANSACTION_LAB").as_deref() {
        Ok("guest") => true,
        Ok("isolated") => false,
        _ => panic!(),
    };
    let mode = std::env::var("MINOS_RECOVERY").unwrap();
    let factory = matches!(
        mode.as_str(),
        "factory-stale"
            | "factory-weakened"
            | "factory-uncertain"
            | "factory-partial"
            | "factory-prepare"
            | "factory-before"
            | "factory-after"
            | "factory-release"
    );
    let (mut store, writer, dir) = if guest {
        (
            Store::open(Path::new("/etc/minos")).unwrap(),
            Writer::acquire().unwrap(),
            PathBuf::from("/tmp/minos-recovery"),
        )
    } else {
        let root = PathBuf::from(std::env::var("MINOS_RECOVERY_PATH").unwrap());
        (
            Store::open_for_test(&root).unwrap(),
            Writer::lab(&root),
            root.join("control"),
        )
    };
    if mode == "store-conflict" {
        // Simulate inconsistent durable media. An otherwise valid new
        // selector cannot attest an older surviving opt-out.
        assert!(!guest);
        let mut doc = store.load().unwrap();
        assert!(!doc.kill_switch);
        doc.kill_switch = true;
        let rev = store.stage(doc, 1).unwrap();
        store.confirm(rev).unwrap();
    }
    let log = Log::open(writer, factory).unwrap();
    let mut lab = isolated(guest);
    lab.handoff_path(dir.parent().unwrap());
    lab.restart = Some(mode.clone());
    let started = Instant::now();
    let result = if factory {
        Adapter::start(&store, Machine::new(log).unwrap(), lab)
    } else {
        Adapter::recover(&store, log, lab)
    };
    eprintln!(
        "handoff finished ok {} elapsed-ms {}",
        result.is_ok(),
        started.elapsed().as_millis()
    );
    if matches!(
        mode.as_str(),
        "factory-stale"
            | "factory-weakened"
            | "expire-retired"
            | "recover-denied"
            | "lost-lifetime"
            | "lost-custody"
            | "store-conflict"
    ) {
        let Err(error) = result else {
            panic!("recovery should have failed")
        };
        if mode == "recover-denied" && guest {
            assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
        }
        eprintln!("\nrecovery-denied");
        return;
    }
    let adapter = result.unwrap();
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .unwrap();
    let server = Server::bind(
        &dir,
        store,
        Interrupted {
            adapter,
            mode: mode.clone(),
        },
    )
    .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = stop.clone();
    let worker = std::thread::spawn(move || server.run(&stopping).unwrap());
    let rearm = !guest && mode == "rearm-prepare";
    if factory || rearm {
        status(&dir, rearm);
        let base = if rearm { "1" } else { "0" };
        let edit = |m, body: serde_json::Value| {
            service::call(
                &dir,
                m,
                Some("55555555555555555555555555555555"),
                Some("66666666666666666666666666666666"),
                &body.to_string(),
            )
        };
        let reply = edit(
            Method::Review,
            json!({"version":1,"base_revision":base,"patch":{"kill_switch":rearm}}),
        )
        .unwrap();
        let review = serde_json::to_value(reply).unwrap();
        let mut submit = json!({"version":1,"base_revision":base,"edit_id":review["edit_id"]});
        if !rearm {
            submit["acknowledge_disarm"] = json!(true);
        }
        let result = edit(Method::Submit, submit);
        if mode == "factory-uncertain" {
            assert!(matches!(
                result,
                Err(service::Error::Uncertain | service::Error::Unavailable)
            ));
            let latched = || {
                let end = Instant::now() + Duration::from_secs(30);
                loop {
                    match service::call(&dir, Method::Status, None, None, "{}") {
                        Err(service::Error::Uncertain) => break,
                        Err(service::Error::Busy | service::Error::Unavailable)
                            if Instant::now() < end =>
                        {
                            std::thread::sleep(Duration::from_millis(100))
                        }
                        _ => panic!("expected a live quarantined controller"),
                    }
                }
            };
            latched();
            checkpoint(true, "quarantined");
            latched();
            stop.store(true, Ordering::Release);
            worker.join().unwrap();
            return;
        }
        assert!(matches!(
            result,
            Ok(service::Reply::Submitted { .. }) | Err(service::Error::Unavailable)
        ));
        status(&dir, true);
        assert_eq!(mode, "factory-release");
        cut("release");
    }
    assert!(matches!(mode.as_str(), "recover-on" | "recover-off"));
    status(&dir, mode == "recover-off");
    stop.store(true, Ordering::Release);
    worker.join().unwrap();
    eprintln!(
        "\nfresh-{}",
        if mode == "recover-off" { "off" } else { "on" }
    );
}
