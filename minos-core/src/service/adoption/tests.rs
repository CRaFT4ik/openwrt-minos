use super::*;
use crate::import::migration::adoption::service_fixture;
use serde_json::{json, Value};
use std::sync::mpsc;

const ID: &str = "0123456789abcdef0123456789abcdef";
const OTHER: &str = "abcdef0123456789abcdef0123456789";
const SCOPE: Scope = [5; 32];

fn key() -> Value {
    json!({"id":ID,"base_revision":"0"})
}
fn jobs(phase: Phase) -> Jobs {
    let expires = now().unwrap() + REVIEW;
    Jobs {
        active: Some(Job {
            next: 1,
            scope: SCOPE,
            id: ID.into(),
            expires,
            phase,
        }),
        used: HashMap::from([(ID.into(), expires)]),
        worker: None,
    }
}
fn call(j: &mut Jobs, m: Method, p: Value) -> Result<Value, Error> {
    let reply = j.request(m, SCOPE, p.to_string().as_bytes(), now()? + REVIEW, 1)?;
    let wire = serde_json::to_string(&reply).unwrap();
    if let Some(ticket) = json!(reply)["ticket"].as_str() {
        assert!(!format!("{reply:?}").contains(ticket));
    }
    for secret in ["private-token", "probe.invalid", "sample-", "br-dkr"] {
        assert!(!wire.contains(secret));
    }
    let decoded: Reply = serde_json::from_str(&wire).unwrap();
    assert_eq!(serde_json::to_string(&decoded).unwrap(), wire);
    Ok(json!(decoded))
}
fn collect(j: &mut Jobs) {
    let start = std::time::Instant::now();
    while j.worker.is_some() {
        assert!(start.elapsed() < Duration::from_secs(5));
        j.prune(now().unwrap());
        std::thread::yield_now();
    }
}

#[test]
fn approval_requires_exact_nonce_and_consents_once_then_reports_an_async_failure() {
    for mode in [Bridges::Saved, Bridges::Effective] {
        let (p, _) = service_fixture(mode);
        let mut j = jobs(review(p).unwrap());
        let reply = call(&mut j, Method::Proposal, key()).unwrap();
        assert_eq!(reply["state"], "review");
        let mut injected = reply.clone();
        injected["summary"]["warnings"] = json!(["private"]);
        assert!(serde_json::from_value::<Reply>(injected).is_err());
        let a = json!({"id":ID,"base_revision":"0","review_id":reply["review_id"],"reviewed":true,"exposure":true,"wider":mode==Bridges::Effective});
        for field in ["reviewed", "exposure", "wider"] {
            let mut bad = a.clone();
            bad[field] = json!(!a[field].as_bool().unwrap());
            assert_eq!(call(&mut j, Method::Approve, bad), Err(AccessRequired));
        }
        let mut stale = a.clone();
        stale["review_id"] = json!(OTHER);
        assert_eq!(call(&mut j, Method::Approve, stale), Err(ExpiredEdit));
        assert_eq!(
            call(&mut j, Method::Approve, a.clone()).unwrap(),
            json!({"state":"confirming","id":ID,"base_revision":"0"})
        );
        assert_eq!(call(&mut j, Method::Approve, a), Err(ExpiredEdit));
        collect(&mut j);
        assert_eq!(
            call(&mut j, Method::Proposal, key()).unwrap(),
            json!({"state":"failed","id":ID,"base_revision":"0","reason":"expired"})
        );
    }
}

#[test]
fn cancelled_or_expired_reader_cannot_repopulate_the_slot_or_spawn_another_worker() {
    let next =
        json!({"id":OTHER,"base_revision":"0","dns":"system","bridges":"effective","health":null});
    for how in 0..3 {
        let (_, c) = service_fixture(Bridges::Effective);
        let mut j = jobs(Phase::Confirming);
        let (sender, receiver) = mpsc::channel();
        j.worker = Some(std::thread::spawn(move || {
            receiver.recv().unwrap();
            Ok(Phase::Prepared {
                confirmed: Box::new(c),
                ticket: OTHER.into(),
            })
        }));
        let expires = j.wake(now().unwrap()).unwrap();
        assert_eq!(
            call(&mut j, Method::Proposal, key()).unwrap()["state"],
            "confirming"
        );
        match how {
            0 => {
                call(&mut j, Method::Discard, key()).unwrap();
            }
            1 => j.prune(expires),
            _ => (),
        }
        assert_eq!(call(&mut j, Method::Propose, next.clone()), Err(Busy));
        sender.send(()).unwrap();
        collect(&mut j);
        if how == 2 {
            let r = call(&mut j, Method::Proposal, key()).unwrap();
            assert_eq!(r["state"], "prepared");
            assert!(token(r["ticket"].as_str()).is_ok());
            assert_ne!(r["ticket"], ID);
            assert!(r.get("review_id").is_none());
            assert_eq!(r["summary"]["sections"], 38);
            j.prune(expires);
        }
        assert_eq!(call(&mut j, Method::Proposal, key()), Err(ExpiredEdit));
    }
}

#[test]
fn response_must_match_warning_impacts_and_method() {
    let (p, _) = service_fixture(Bridges::Effective);
    let mut j = jobs(review(p).unwrap());
    let reply = call(&mut j, Method::Proposal, key()).unwrap();
    let mut state: Progress = serde_json::from_value(reply).unwrap();
    assert!(!state.valid(Method::Approve));
    for warning in ["bridge_override", "wildcard6"] {
        let mut changed = state.summary.clone().unwrap();
        changed.warnings.retain(|w| *w != warning);
        let original = state.summary.replace(changed);
        assert!(!state.valid(Method::Proposal));
        state.summary = original;
    }
}

#[test]
fn prepared_ticket_is_bound_to_owner_generation_and_time_and_consumed_once() {
    use crate::service::trial::Start;
    let prepared = || {
        let (_, c) = service_fixture(Bridges::Effective);
        jobs(Phase::Prepared {
            confirmed: Box::new(c),
            ticket: OTHER.into(),
        })
    };
    let start = || Start {
        id: ID.into(),
        base_revision: "0".into(),
        ticket: OTHER.into(),
    };
    let end = now().unwrap() + Duration::from_secs(5);
    let mut j = prepared();
    assert!(j.consume([4; 32], &start(), 1, end).is_err());
    assert!(j
        .consume(
            SCOPE,
            &Start {
                id: OTHER.into(),
                ..start()
            },
            1,
            end
        )
        .is_err());
    assert!(j
        .consume(
            SCOPE,
            &Start {
                base_revision: "1".into(),
                ..start()
            },
            1,
            end
        )
        .is_err());
    assert!(j
        .consume(
            SCOPE,
            &Start {
                ticket: ID.into(),
                ..start()
            },
            1,
            end
        )
        .is_err());
    assert!(j.consume(SCOPE, &start(), 1, Duration::ZERO).is_err());
    let (_, deadline) = j.consume(SCOPE, &start(), 1, end).unwrap();
    assert_eq!(deadline, end);
    assert!(j.consume(SCOPE, &start(), 1, end).is_err());
    let mut j = prepared();
    assert!(j.consume(SCOPE, &start(), 2, end).is_err());
    assert!(j.consume(SCOPE, &start(), 1, end).is_err());
    let mut j = prepared();
    call(&mut j, Method::Discard, key()).unwrap();
    assert!(j.consume(SCOPE, &start(), 1, end).is_err());
    let mut j = prepared();
    j.prune(end + REVIEW);
    assert!(j.consume(SCOPE, &start(), 1, end).is_err());
}
