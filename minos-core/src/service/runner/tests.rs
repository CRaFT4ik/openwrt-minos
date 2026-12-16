use super::*;
use crate::model::Subscription;
use crate::schedule::Clock;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::Instant;

struct Feed {
    time: i64,
    allowed: bool,
    starts: Arc<AtomicUsize>,
    result: Option<Outcome>,
}
impl Provider for Feed {
    fn sample(&self) -> Option<(Calendar, Tick)> {
        let monotonic = self.time as u64;
        Some((
            Calendar::new(1, crate::schedule::Zone::Posix("UTC0")).ok()?,
            Tick {
                epoch: 1,
                clock: Clock {
                    unix: self.time,
                    monotonic,
                    synced_at: Some(monotonic),
                    zone_at: Some(monotonic),
                    zone_generation: 1,
                },
            },
        ))
    }
    fn eligible(&self, _: &Subscription) -> bool {
        self.allowed
    }
    fn run(
        self: Box<Self>,
        _doc: Document,
        _index: usize,
        _next: Option<u64>,
        cancel: Receiver<()>,
    ) -> Option<Report> {
        self.starts.fetch_add(1, Ordering::Relaxed);
        if self.result.is_none() {
            let _ = cancel.blocking_recv();
        }
        self.result.map(Report::from)
    }
}
const DUE: i64 = 1_800_000_000;
#[test]
fn simultaneous_feeds_report_the_queued_slot() {
    let dir = std::env::temp_dir().join(format!("minos-queued-{}", std::process::id()));
    let mut store = Store::open_for_test(&dir).unwrap();
    let mut doc = Document::default();
    doc.subscriptions.push(Subscription {
        id: "feed".into(),
        url: "https://site.invalid/private".into(),
        hwid: None,
        user_agent: None,
        filter_mode: 0,
        include: vec![],
        exclude: vec![],
        schedule: crate::model::Schedule {
            check: true,
            automatic: false,
            weekday: crate::model::Weekday::Daily,
            hour: 8,
            minute: 0,
            route: crate::model::Route::Direct,
        },
    });
    let mut second = doc.subscriptions[0].clone();
    second.id = "second".into();
    second.url = "https://other.invalid/private".into();
    doc.subscriptions.push(second);
    let rev = store.stage(doc, 0).unwrap();
    store.confirm(rev).unwrap();
    let doc = store.load().unwrap();
    let mut runner = Runner::default();
    for time in [DUE - 1, DUE, DUE + 1] {
        let checks = Checks(Box::new(Feed {
            time,
            allowed: true,
            starts: Arc::new(AtomicUsize::new(0)),
            result: None,
        }));
        runner.update(&mut store, &doc, checks).unwrap();
    }
    let page = runner.page(&doc, br#"{"offset":0}"#).unwrap();
    assert_eq!(page.jobs.len(), 2);
    let queued = page.jobs.iter().find(|r| r.state == State::Idle).unwrap();
    assert_eq!(queued.next, Some(DUE));
    assert!(page.jobs.iter().any(|r| r.state == State::Checking));
    drop(runner);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
fn issued_once_and_only_settled_against_the_current_job() {
    let dir = std::env::temp_dir().join(format!("minos-run-{}", std::process::id()));
    let mut store = Store::open_for_test(&dir).unwrap();
    let mut doc = Document::default();
    doc.subscriptions.push(Subscription {
        id: "feed".into(),
        url: "https://site.invalid/private".into(),
        hwid: None,
        user_agent: None,
        filter_mode: 0,
        include: vec![],
        exclude: vec![],
        schedule: crate::model::Schedule {
            check: true,
            automatic: false,
            weekday: crate::model::Weekday::Daily,
            hour: 8,
            minute: 0,
            route: crate::model::Route::Direct,
        },
    });
    let rev = store.stage(doc, 0).unwrap();
    store.confirm(rev).unwrap();
    let mut doc = store.load().unwrap();
    let mut runner = Runner::default();
    let starts = Arc::new(AtomicUsize::new(0));
    let feed = |time, allowed, result| {
        Checks(Box::new(Feed {
            time,
            allowed,
            starts: starts.clone(),
            result,
        }))
    };
    let row = |runner: &Runner, doc: &Document| {
        runner.page(doc, br#"{"offset":0}"#).unwrap().jobs.remove(0)
    };
    runner
        .update(&mut store, &doc, feed(DUE - 1, true, None))
        .unwrap();
    assert_eq!(row(&runner, &doc).next, Some(DUE));
    runner
        .update(&mut store, &doc, feed(DUE, false, None))
        .unwrap();
    assert_eq!(row(&runner, &doc).state, State::Blocked);
    assert_eq!(starts.load(Ordering::Relaxed), 0);
    runner
        .update(&mut store, &doc, feed(DUE, true, Some(Outcome::Changes)))
        .unwrap();
    assert_eq!(row(&runner, &doc).state, State::Checking);
    let deadline = Instant::now() + Duration::from_secs(3);
    while row(&runner, &doc).state == State::Checking {
        assert!(Instant::now() < deadline);
        runner
            .update(
                &mut store,
                &doc,
                feed(DUE + 1, true, Some(Outcome::Changes)),
            )
            .unwrap();
    }
    assert_eq!(row(&runner, &doc).state, State::Changed);
    drop(runner);
    let mut runner = Runner::default();
    runner
        .update(&mut store, &doc, feed(DUE + 3, true, None))
        .unwrap();
    assert_eq!(starts.load(Ordering::Relaxed), 1);
    assert_eq!(row(&runner, &doc).last_attempt, Some(DUE));
    assert_eq!(row(&runner, &doc).state, State::Changed);
    runner
        .update(
            &mut store,
            &doc,
            feed(DUE + 86400, true, Some(Outcome::NoChange)),
        )
        .unwrap();
    doc.subscriptions[0].url = "https://new.invalid/other".into();
    let rev = store.stage(doc, rev).unwrap();
    store.confirm(rev).unwrap();
    let doc = store.load().unwrap();
    runner
        .update(&mut store, &doc, feed(DUE + 86402, true, None))
        .unwrap();
    assert_eq!(row(&runner, &doc).state, State::Idle);
    assert!(store.schedule().unwrap().pending().is_none());
    runner
        .update(&mut store, &doc, feed(DUE + 172800, true, None))
        .unwrap();
    assert!(store.schedule().unwrap().pending().is_some());
    let start = Instant::now();
    drop(runner);
    assert!(start.elapsed() < Duration::from_secs(2));
    let mut runner = Runner::default();
    runner
        .update(&mut store, &doc, feed(DUE + 172801, true, None))
        .unwrap();
    assert_eq!(row(&runner, &doc).state, State::Abandoned);
    assert_eq!(store.load().unwrap().revision, rev);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn page_size_at_maximum_roster_and_timestamps() {
    let jobs = (96..128)
        .map(|index| Row {
            index,
            id: "n".repeat(64),
            enabled: true,
            state: State::Unchanged,
            last_attempt: Some(i64::MIN),
            next: Some(i64::MAX),
        })
        .collect();
    let page = Page {
        revision: u64::MAX.to_string(),
        jobs,
        more: false,
    };
    assert!(page.valid());
    assert!(serde_json::to_vec(&page).unwrap().len() < crate::draft::MAX_REPLY - 32);
}

#[cfg(feature = "isolated-rescue")]
#[test]
fn complete_parse_and_private_proposal_distinguish_results() {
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
            automatic: false,
            weekday: crate::model::Weekday::Daily,
            hour: 8,
            minute: 0,
            route: crate::model::Route::Direct,
        },
    });
    let wire=b"vless://12345678-1234-1234-1234-123456789abc@198.51.100.2:8443?security=reality&type=tcp&encryption=none&flow=xtls-rprx-vision&sni=lab.invalid&fp=chrome&pbk=hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo&sid=01af";
    let check = |doc: &Document, body: &[u8]| {
        crate::subscription::compare(doc, 0, body, Some(doc.revision + 1)).result
    };
    assert_eq!(check(&doc, wire), Outcome::Changes);
    assert_eq!(
        check(&doc, &[wire.as_slice(), b"\nmalformed"].concat()),
        Outcome::Permanent
    );
    let mut updated = crate::subscription::preview(&doc, "test", wire)
        .unwrap()
        .candidate()
        .clone();
    assert_eq!(check(&updated, wire), Outcome::NoChange);
    updated.nodes[0].id = "manual".into();
    updated.nodes[0].subscription = None;
    assert_eq!(check(&updated, wire), Outcome::Conflict);
    let mut request =
        crate::download::Request::subscription(&doc, "test", Default::default()).unwrap();
    request.no_redirects = true;
    assert_eq!(
        request.check_redirects(&["/unexpected"]),
        Err(crate::download::Error::Redirect)
    );
}

#[cfg(feature = "isolated-rescue")]
mod automatic;
