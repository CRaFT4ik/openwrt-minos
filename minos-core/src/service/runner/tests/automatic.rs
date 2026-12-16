use super::*;
use crate::service::{
    Completion, Controller, Method, Observation, Outcome as Applied, Preparation, Prepared,
    Protection, Route, Runtime,
};
use crate::subscription::{compare, Report};
use std::sync::atomic::AtomicI64;
const LINK:&str="vless://12345678-1234-1234-1234-123456789abc@198.51.100.2:8443?security=reality&type=tcp&encryption=none&flow=xtls-rprx-vision&sni=lab.invalid&fp=chrome&pbk=hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo&sid=01af";

fn config() -> Document {
    let mut doc = Document::default();
    doc.subscriptions.push(Subscription {
        id: "test".into(),
        url: "https://209.0.0.4:9443/feed".into(),
        hwid: None,
        user_agent: None,
        filter_mode: 0,
        include: vec![],
        exclude: vec![],
        schedule: crate::model::Schedule {
            check: true,
            automatic: true,
            weekday: crate::model::Weekday::Daily,
            hour: 8,
            minute: 0,
            route: crate::model::Route::Direct,
        },
    });
    doc
}
#[test]
fn dangerous_changes_never_leave_the_worker_as_automatic() {
    let doc = config();
    let offer = compare(&doc, 0, LINK.as_bytes(), Some(7)).offer.unwrap();
    let mut changed = doc.clone();
    changed.subscriptions[0].url = "https://other.invalid/private".into();
    assert!(offer.bind(&changed, 0).is_err());
    let updated = crate::subscription::preview(&doc, "test", LINK.as_bytes())
        .unwrap()
        .candidate()
        .clone();
    for body in [
        LINK.replace("sid=01af", "sid=01ae"),
        LINK.replace("8443", "8444"),
        LINK.replace("fp=chrome", "fp=randomized"),
    ] {
        let report = compare(&updated, 0, body.as_bytes(), Some(3));
        assert!(report.offer.is_none());
        assert_eq!(report.result, Outcome::ReviewRequired);
    }
}
#[derive(Clone)]
struct Lab {
    wall: Arc<AtomicI64>,
    count: Arc<AtomicUsize>,
    stop: usize,
}
impl Provider for Lab {
    fn sample(&self) -> Option<(Calendar, Tick)> {
        Feed {
            time: self.wall.load(Ordering::SeqCst),
            allowed: true,
            starts: self.count.clone(),
            result: None,
        }
        .sample()
    }
    fn eligible(&self, _: &Subscription) -> bool {
        true
    }
    fn run(
        self: Box<Self>,
        doc: Document,
        index: usize,
        next: Option<u64>,
        _: Receiver<()>,
    ) -> Option<Report> {
        self.count.fetch_add(1, Ordering::SeqCst);
        Some(compare(&doc, index, LINK.as_bytes(), next))
    }
}
impl Runtime for Lab {
    fn ready(&mut self, _: &Document) -> bool {
        true
    }
    fn observe(&mut self, doc: &Document) -> Option<Observation> {
        Observation::now(
            doc.revision,
            Some(Route::Blocked),
            Some(Route::Direct),
            Some(Protection::Active),
        )
        .ok()
    }
    fn feed_checks(&self) -> Option<Checks> {
        Some(Checks(Box::new(self.clone())))
    }
    fn prepare(&mut self, phase: Preparation<'_>) -> Prepared {
        phase.check().unwrap();
        assert_eq!(phase.staged().nodes.len(), 1);
        assert!(matches!(
            phase.staged().profiles[0].fallback,
            crate::model::Route::Block
        ));
        match self.stop {
            1 => Prepared::Uncertain,
            3 => Prepared::Restore,
            4 => {
                self.wall.fetch_add(301, Ordering::SeqCst);
                Prepared::Guarded
            }
            _ => Prepared::Guarded,
        }
    }
    fn complete(&mut self, phase: Completion<'_>) -> Applied {
        phase.check().unwrap();
        if self.stop == 2 {
            Applied::Uncertain
        } else {
            Applied::Verified
        }
    }
}
fn observe(controller: &mut Controller) {
    let _ = controller.handle(
        Method::Status,
        None,
        b"{}",
        now().unwrap() + Duration::from_secs(3),
    );
}
#[test]
fn activation_recovers_only_a_verified_exact_snapshot_without_replay() {
    for stop in 0..=5 {
        let dir = std::env::temp_dir().join(format!("minos-rotate-{}-{stop}", std::process::id()));
        let mut store = Store::open_for_test(&dir).unwrap();
        let rev = store.stage(config(), 0).unwrap();
        store.confirm(rev).unwrap();
        let lab = Lab {
            wall: Arc::new(AtomicI64::new(DUE - 1)),
            count: Arc::new(AtomicUsize::new(0)),
            stop,
        };
        let mut c = Controller::new(store, lab.clone()).unwrap();
        observe(&mut c);
        lab.wall.store(DUE, Ordering::SeqCst);
        observe(&mut c);
        let deadline = Instant::now() + Duration::from_secs(3);
        while c.runner.active.is_some() {
            assert!(Instant::now() < deadline);
            observe(&mut c);
        }
        assert_eq!(lab.count.load(Ordering::SeqCst), 1);
        assert_eq!(c.uncertain, matches!(stop, 1 | 2 | 4));
        drop(c);
        let mut store = Store::open_for_test(&dir).unwrap();
        if stop == 5 {
            // A later unrelated revision with the same enabled schedule and
            // node set must not settle this attempt, even after restart.
            let mut other = store.load().unwrap();
            other.router_vpn = !other.router_vpn;
            let newer = store.stage(other, 2).unwrap();
            store.confirm(newer).unwrap();
            let mut c = Controller::new(store, lab.clone()).unwrap();
            observe(&mut c);
            assert!(c.store.schedule().unwrap().pending().unwrap().activating);
            assert!(c.runner.stopped);
            assert_eq!(lab.count.load(Ordering::SeqCst), 1);
            drop(c);
            std::fs::remove_dir_all(dir).unwrap();
            continue;
        }
        let doc = store.load().unwrap();
        let committed = matches!(stop, 0 | 2);
        assert_eq!(doc.revision, if committed { 2 } else { 1 });
        assert_eq!(doc.nodes.len(), usize::from(committed));
        let mut c = Controller::new(store, lab.clone()).unwrap();
        // An interrupted authorization denies edits until live status is known.
        assert!(c.store.schedule().unwrap().pending().unwrap().activating);
        assert!(matches!(
            c.handle(
                Method::Submit,
                Some([3; 32]),
                b"{}",
                now().unwrap() + Duration::from_secs(3)
            ),
            Err(Error::Busy)
        ));
        observe(&mut c);
        let page = c.runner.page(&doc, br#"{"offset":0}"#).unwrap();
        assert_eq!(
            page.jobs[0].state,
            if committed {
                State::Activated
            } else {
                State::Abandoned
            }
        );
        assert_eq!(lab.count.load(Ordering::SeqCst), 1);
        assert!(c.store.schedule().unwrap().pending().is_none());
        drop(c);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
