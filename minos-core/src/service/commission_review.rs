//! One protected-install review in the serialized controller. The first
//! read and the independent candidate check run on a single bounded worker.
//! The caller owns current ACL, standby and factory-selector admission.
use super::{
    commission::{Review, Slot, Source},
    decode, now,
    transport::token,
    Error::{self, *},
    Method, Reply, Scope, OBSERVATION, REVIEW,
};
use crate::{
    draft::{decode_limit, MAX_EDIT},
    rescue::{eligibility, Eligibility},
};
use serde::Deserialize;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{Builder, JoinHandle},
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    operation: String,
    url: String,
    ip: Option<IpAddr>,
    exclusive: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    operation: String,
}

struct Prepared<S> {
    // Keep the exact private input, digest and scope together to allow
    // revocation until expiry. No spend method exists on this interface.
    slot: Slot<S>,
    review: Review,
    finished: Duration,
}
struct Job<S> {
    operation: String,
    scope: Scope,
    expires: Duration,
    cancelled: Arc<AtomicBool>,
    result: Option<Result<Prepared<S>, Error>>,
}
impl<S> Job<S> {
    fn reply(&self) -> Result<Reply, Error> {
        let (review, wan_change) = match &self.result {
            None => (None, None),
            Some(Ok(p)) => (Some(p.review.id.clone()), Some(p.review.wan_change)),
            Some(Err(e)) => return Err(*e),
        };
        Ok(Reply::SetupReview {
            operation: self.operation.clone(),
            review,
            wan_change,
        })
    }
}
pub(super) struct Reviews<S = Eligibility> {
    active: Option<Job<S>>,
    worker: Option<JoinHandle<Result<Prepared<S>, Error>>>,
    used: HashMap<String, Duration>,
}
impl<S> Default for Reviews<S> {
    fn default() -> Self {
        Self {
            active: None,
            worker: None,
            used: HashMap::new(),
        }
    }
}
impl<S> Drop for Reviews<S> {
    fn drop(&mut self) {
        if let Some(job) = self.active.take() {
            job.cancelled.store(true, Ordering::Release);
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
impl Reviews {
    pub(super) fn request(
        &mut self,
        method: Method,
        scope: Scope,
        payload: &[u8],
        end: Duration,
    ) -> Result<Reply, Error> {
        self.request_with(method, scope, payload, end, || {
            eligibility().map_err(|_| Conflict)
        })
    }
}
impl<S: Source + Send + Sync + 'static> Reviews<S> {
    pub(super) fn clear(&mut self) {
        if let Some(mut job) = self.active.take() {
            job.cancelled.store(true, Ordering::Release);
            if let Some(Ok(prepared)) = &mut job.result {
                prepared.slot.revoke(job.scope);
            }
        }
    }

    pub(super) fn prune(&mut self, at: Duration) {
        self.used.retain(|_, until| at < *until);
        if self.active.as_ref().is_some_and(|job| at >= job.expires) {
            self.clear();
        }
        // A cancelled reader holds the only permit until it has exited.
        if self.worker.as_ref().is_some_and(JoinHandle::is_finished) {
            let done = self
                .worker
                .take()
                .unwrap()
                .join()
                .unwrap_or(Err(Unavailable));
            if let Some(job) = self.active.as_mut() {
                job.result = Some(done.and_then(|prepared| {
                    let sampled = now()?;
                    if sampled >= job.expires
                        || sampled
                            .checked_sub(prepared.finished)
                            .is_none_or(|delay| delay >= OBSERVATION)
                    {
                        return Err(ExpiredEdit);
                    }
                    Ok(prepared)
                }));
            }
        }
    }

    fn request_with(
        &mut self,
        method: Method,
        scope: Scope,
        payload: &[u8],
        end: Duration,
        read: impl FnOnce() -> Result<S, Error> + Send + 'static,
    ) -> Result<Reply, Error> {
        if scope == [0; 32] {
            return Err(Denied);
        }
        self.prune(now()?);
        if now()? >= end {
            return Err(Unavailable);
        }
        match method {
            Method::SetupReview => {
                let r: Start = decode_limit(payload, MAX_EDIT)?;
                token(Some(&r.operation)).map_err(|_| Malformed)?;
                if !r.exclusive {
                    return Err(Denied);
                }
                if crate::download::probe_target(&r.url, r.ip).is_none() {
                    return Err(Malformed);
                }
                if self.used.contains_key(&r.operation) {
                    return Err(ExpiredEdit);
                }
                if self.worker.is_some()
                    || self.used.len() >= 64
                    || self.active.as_ref().is_some_and(|j| j.scope != scope)
                {
                    return Err(Busy);
                }
                let at = now()?;
                if at >= end {
                    return Err(Unavailable);
                }
                let expires = at.checked_add(REVIEW).ok_or(Unavailable)?;
                let cancelled = Arc::new(AtomicBool::new(false));
                let job = Job {
                    scope,
                    operation: r.operation.clone(),
                    expires,
                    cancelled: cancelled.clone(),
                    result: None,
                };
                let reply = job.reply()?;
                self.clear();
                self.worker = Some(Builder::new().spawn(move || {
                    let check = || {
                        if cancelled.load(Ordering::Acquire) || now()? >= expires {
                            return Err(ExpiredEdit);
                        }
                        Ok(())
                    };
                    check()?;
                    let expected = read()?;
                    check()?;
                    let mut slot = Slot::default();
                    let work = slot.begin(scope, expected, r.url, r.ip, r.exclusive)?;
                    let observed = work.observe();
                    check()?;
                    let review = slot.review(scope, observed)?;
                    if review.id == r.operation {
                        return Err(Unavailable);
                    }
                    let finished = now()?;
                    Ok(Prepared {
                        slot,
                        review,
                        finished,
                    })
                })?);
                self.used.insert(job.operation.clone(), expires);
                self.active = Some(job);
                if !now().is_ok_and(|at| at < end && at < expires) {
                    self.clear();
                    return Err(Unavailable);
                }
                Ok(reply)
            }
            Method::SetupPoll | Method::SetupCancel => {
                let key: Key = decode(payload)?;
                token(Some(&key.operation)).map_err(|_| Malformed)?;
                let job = self
                    .active
                    .as_ref()
                    .filter(|j| j.scope == scope && j.operation == key.operation)
                    .ok_or(ExpiredEdit)?;
                let at = now()?;
                if at >= end {
                    return Err(Unavailable);
                }
                if at >= job.expires {
                    return Err(ExpiredEdit);
                }
                if method == Method::SetupCancel {
                    self.clear();
                    Ok(Reply::Cancelled {})
                } else {
                    job.reply()
                }
            }
            _ => Err(Denied),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{sync::mpsc, time::Instant};

    const OWNER: Scope = [1; 32];
    const OTHER: Scope = [2; 32];
    const OP: &str = "0123456789abcdef0123456789abcdef";
    const NEXT: &str = "123456789abcdef0123456789abcdef0";
    const URL: &str = "https://health.invalid:9443/test?value=private";
    #[derive(Clone, Copy)]
    struct Evidence(bool);
    impl Source for Evidence {
        type Candidate = [u8; 32];
        fn change(self) -> bool {
            self.0
        }
        fn check(
            self,
            url: &str,
            ip: Option<IpAddr>,
            exclusive: bool,
        ) -> Result<Self::Candidate, Error> {
            assert_eq!(url, URL);
            assert_eq!(ip, Some("209.0.0.4".parse().unwrap()));
            assert!(exclusive);
            Ok([7; 32])
        }
        fn digest(c: &Self::Candidate) -> [u8; 32] {
            *c
        }
    }
    fn end() -> Duration {
        now().unwrap() + Duration::from_secs(3)
    }
    fn input(id: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({"operation":id,"url":URL,"ip":"209.0.0.4","exclusive":true}))
            .unwrap()
    }
    fn start(s: &mut Reviews<Evidence>, scope: Scope, id: &str) -> Result<Reply, Error> {
        s.request_with(Method::SetupReview, scope, &input(id), end(), || {
            Ok(Evidence(true))
        })
    }
    fn request(
        s: &mut Reviews<Evidence>,
        scope: Scope,
        m: Method,
        id: &str,
    ) -> Result<Reply, Error> {
        let data = serde_json::to_vec(&json!({"operation":id})).unwrap();
        s.request_with(m, scope, &data, end(), || panic!("poll started a reader"))
    }
    fn join(s: &mut Reviews<Evidence>) {
        let end = Instant::now() + Duration::from_secs(2);
        while s.worker.is_some() {
            s.prune(now().unwrap());
            assert!(Instant::now() < end);
            std::thread::yield_now();
        }
    }

    #[test]
    fn one_worker_exact_scope_and_stable_poll() {
        let mut s = Reviews::default();
        let (send, recv) = mpsc::channel();
        let pending = s
            .request_with(Method::SetupReview, OWNER, &input(OP), end(), move || {
                recv.recv_timeout(Duration::from_secs(2))
                    .map_err(|_| Unavailable)?;
                Ok(Evidence(false))
            })
            .unwrap();
        assert!(matches!(
            pending,
            Reply::SetupReview {
                review: None,
                wan_change: None,
                ..
            }
        ));
        assert!(matches!(
            request(&mut s, OWNER, Method::SetupPoll, OP),
            Ok(Reply::SetupReview {
                review: None,
                wan_change: None,
                ..
            })
        ));
        assert!(start(&mut s, OTHER, NEXT).is_err());
        assert!(start(&mut s, OWNER, NEXT).is_err());
        for method in [Method::SetupPoll, Method::SetupCancel] {
            assert!(request(&mut s, OTHER, method, OP).is_err());
            assert!(request(&mut s, OWNER, method, NEXT).is_err());
        }
        send.send(()).unwrap();
        join(&mut s);
        let poll = |s: &mut Reviews<Evidence>| {
            let r = request(s, OWNER, Method::SetupPoll, OP).unwrap();
            assert!(!serde_json::to_string(&r).unwrap().contains("private"));
            let Reply::SetupReview {
                operation,
                review: Some(id),
                wan_change: Some(false),
            } = r
            else {
                panic!()
            };
            assert_eq!(operation, OP);
            assert_ne!(id, OP);
            token(Some(&id)).unwrap();
            id
        };
        let id = poll(&mut s);
        assert!(start(&mut s, OWNER, OP).is_err());
        assert!(start(&mut s, OTHER, NEXT).is_err());
        assert_eq!(id, poll(&mut s));
        assert!(matches!(
            request(&mut s, OWNER, Method::SetupCancel, OP),
            Ok(Reply::Cancelled {})
        ));
        assert!(request(&mut s, OWNER, Method::SetupPoll, OP).is_err());
        assert!(start(&mut s, OWNER, OP).is_err());
    }
    #[test]
    fn cancellation_and_expiry_cannot_resurrect_a_late_result() {
        for cancel in [true, false] {
            let mut s = Reviews::default();
            let (signal, started) = mpsc::channel();
            let (send, recv) = mpsc::channel();
            s.request_with(Method::SetupReview, OWNER, &input(OP), end(), move || {
                signal.send(()).unwrap();
                recv.recv_timeout(Duration::from_secs(2))
                    .map_err(|_| Unavailable)?;
                Ok(Evidence(true))
            })
            .unwrap();
            started.recv_timeout(Duration::from_secs(2)).unwrap();
            if cancel {
                request(&mut s, OWNER, Method::SetupCancel, OP).unwrap();
            } else {
                s.prune(now().unwrap() + REVIEW);
            }
            assert!(start(&mut s, OTHER, NEXT).is_err());
            send.send(()).unwrap();
            join(&mut s);
            assert!(request(&mut s, OWNER, Method::SetupPoll, OP).is_err());
            start(&mut s, OTHER, NEXT).unwrap();
            join(&mut s);
            assert!(matches!(
                request(&mut s, OTHER, Method::SetupPoll, NEXT),
                Ok(Reply::SetupReview {
                    review: Some(_),
                    wan_change: Some(true),
                    ..
                })
            ));
            s.clear();
            assert!(request(&mut s, OTHER, Method::SetupPoll, NEXT).is_err());
        }
    }
    #[test]
    fn timed_out_poll_and_cancel_never_consume_or_renew_a_review() {
        let mut s = Reviews::default();
        start(&mut s, OWNER, OP).unwrap();
        join(&mut s);
        let expiry = s.active.as_ref().unwrap().expires;
        let key = serde_json::to_vec(&json!({"operation":OP})).unwrap();
        for method in [Method::SetupPoll, Method::SetupCancel] {
            assert!(matches!(
                s.request_with(method, OWNER, &key, Duration::ZERO, || panic!()),
                Err(Unavailable)
            ));
        }
        let Reply::SetupReview {
            review: Some(_), ..
        } = request(&mut s, OWNER, Method::SetupPoll, OP).unwrap()
        else {
            panic!()
        };
        assert_eq!(expiry, s.active.as_ref().unwrap().expires);
        s.prune(expiry);
        assert!(request(&mut s, OWNER, Method::SetupPoll, OP).is_err());
    }

    #[test]
    fn strict_inputs_and_terminal_errors() {
        let mut s = Reviews::<Evidence>::default();
        let original = serde_json::from_slice::<serde_json::Value>(&input(OP)).unwrap();
        for (field, bad) in [
            ("operation", json!("0".repeat(32))),
            ("operation", json!("BAD")),
            ("ip", json!("127.0.0.1")),
            ("ip", json!(false)),
            ("url", json!("http://invalid")),
            ("exclusive", json!(false)),
            ("extra", json!(true)),
        ] {
            let mut request = original.clone();
            request[field] = bad;
            assert!(s
                .request_with(
                    Method::SetupReview,
                    OWNER,
                    request.to_string().as_bytes(),
                    end(),
                    || panic!()
                )
                .is_err());
        }
        for method in [Method::SetupPoll, Method::SetupCancel] {
            assert!(s
                .request_with(method, OWNER, &input(OP), end(), || panic!())
                .is_err());
        }
        assert!(s
            .request_with(
                Method::SetupReview,
                OWNER,
                &input(OP),
                Duration::ZERO,
                || panic!()
            )
            .is_err());
        assert!(start(&mut s, [0; 32], OP).is_err());
        s.request_with(Method::SetupReview, OWNER, &input(OP), end(), || {
            Err(Conflict)
        })
        .unwrap();
        join(&mut s);
        for _ in 0..2 {
            assert!(matches!(
                request(&mut s, OWNER, Method::SetupPoll, OP),
                Err(Conflict)
            ));
        }
        start(&mut s, OWNER, NEXT).unwrap();
        assert!(request(&mut s, OWNER, Method::SetupPoll, OP).is_err());
    }
}
