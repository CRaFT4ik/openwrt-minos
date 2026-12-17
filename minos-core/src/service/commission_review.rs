//! One protected-install review in the serialized controller. The first
//! read and the independent candidate check run on a single bounded worker.
//! The caller owns current ACL, standby and factory-selector admission.
use super::{
    commission::{Observed, Review, Slot, Source},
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
    net::{IpAddr, SocketAddr},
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
    #[serde(default, deserialize_with = "crate::rescue::authority::listeners")]
    local_doh: Option<Vec<SocketAddr>>,
    exclusive: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    operation: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
    operation: String,
    review: String,
    exclusive: bool,
    wan_change: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Finish {
    operation: String,
    review: String,
}

struct Prepared<S> {
    slot: Slot<S>,
    review: Review,
    finished: Duration,
}
struct Job<S> {
    operation: String,
    scope: Scope,
    expires: Duration,
    cancelled: Arc<AtomicBool>,
    done: Option<Result<(), Error>>,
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
pub(super) struct Reviews<S: Source = Eligibility> {
    active: Option<Job<S>>,
    worker: Option<JoinHandle<Result<Prepared<S>, Error>>>,
    check: Option<JoinHandle<Result<Observed<S>, Error>>>,
    used: HashMap<String, Duration>,
}
impl<S: Source> Default for Reviews<S> {
    fn default() -> Self {
        Self {
            active: None,
            worker: None,
            check: None,
            used: HashMap::new(),
        }
    }
}
impl<S: Source> Drop for Reviews<S> {
    fn drop(&mut self) {
        if let Some(job) = self.active.take() {
            job.cancelled.store(true, Ordering::Release);
        }
        if let Some(worker) = self.check.take() {
            let _ = worker.join();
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
        if self.active.is_none() && self.check.as_ref().is_some_and(JoinHandle::is_finished) {
            let _ = self.check.take().unwrap().join();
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

    // The second worker can only observe. A fresh authorized Finish on
    // this same serialized controller is the sole consumer of its result.
    pub(super) fn confirm_request(
        &mut self,
        method: Method,
        scope: Scope,
        payload: &[u8],
        end: Duration,
        stage: impl FnOnce(S, S::Candidate, Duration) -> Result<(), Error>,
    ) -> Result<Reply, Error>
    where
        S::Candidate: Send + 'static,
    {
        if scope == [0; 32] {
            return Err(Denied);
        }
        let (operation, review, ack) = match method {
            Method::SetupConfirm => {
                let r: Confirm = decode(payload)?;
                (r.operation, r.review, Some((r.exclusive, r.wan_change)))
            }
            Method::SetupFinish => {
                let r: Finish = decode(payload)?;
                (r.operation, r.review, None)
            }
            _ => return Err(Denied),
        };
        token(Some(&operation)).map_err(|_| Malformed)?;
        token(Some(&review)).map_err(|_| Malformed)?;
        self.prune(now()?);
        if now()? >= end {
            return Err(Unavailable);
        }
        let job = self
            .active
            .as_mut()
            .filter(|j| j.scope == scope && j.operation == operation)
            .ok_or(ExpiredEdit)?;
        let p = job
            .result
            .as_mut()
            .and_then(|v| v.as_mut().ok())
            .filter(|p| p.review.id == review)
            .ok_or(ExpiredEdit)?;
        let expires = job.expires;
        if now()? >= expires {
            return Err(ExpiredEdit);
        }
        let reply = |staged| Reply::SetupConfirm { operation, staged };
        if let Some((exclusive, wan_change)) = ack {
            if self.check.is_some() || job.done.is_some() {
                return Err(ExpiredEdit);
            }
            let work = match p.slot.confirm(scope, &review, exclusive, wan_change) {
                Ok(work) => work,
                Err(e) => {
                    self.clear();
                    return Err(e);
                }
            };
            let cancelled = job.cancelled.clone();
            let spawn = Builder::new().spawn(move || {
                if cancelled.load(Ordering::Acquire) || now()? >= expires {
                    return Err(ExpiredEdit);
                }
                let result = work.observe();
                if cancelled.load(Ordering::Acquire) || now()? >= expires {
                    return Err(ExpiredEdit);
                }
                Ok(result)
            });
            match spawn {
                Ok(worker) => self.check = Some(worker),
                Err(e) => {
                    self.clear();
                    return Err(e.into());
                }
            }
            return Ok(reply(false));
        }
        if let Some(result) = job.done {
            return result.map(|()| reply(true));
        }
        if !self.check.as_ref().ok_or(ExpiredEdit)?.is_finished() {
            return Ok(reply(false));
        }
        let worker = self.check.take().ok_or(ExpiredEdit)?;
        let result = (|| {
            let observed = worker.join().map_err(|_| Unavailable)??;
            let commit = p.slot.finish(scope, observed)?;
            let (expected, candidate, until) = p.slot.take(scope, commit)?.into_parts()?;
            let deadline = end.min(expires).min(until);
            if now()? >= deadline {
                return Err(ExpiredEdit);
            }
            Ok((expected, candidate, deadline))
        })();
        let result = match result {
            // A known failed read cannot leave a durable receipt. The old
            // operation stays spent but the owner may review a fresh choice.
            Err(UnsupportedDns) => {
                self.clear();
                return Err(UnsupportedDns);
            }
            Err(error) => Err(error),
            Ok((expected, candidate, deadline)) => {
                match stage(expected, candidate, deadline) {
                    // This code is reserved for refusal before the writer.
                    Err(UnsupportedDns) => Err(Uncertain),
                    other => other,
                }
            }
        };
        p.slot.clear();
        // Keep only an expiring receipt. No second call to the writer,
        // including after ambiguous failures or a dropped response.
        job.done = Some(result);
        result.map(|()| reply(true))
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
                    || self.check.is_some()
                    || self.active.as_ref().is_some_and(|j| j.done.is_some())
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
                    done: None,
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
                    let work =
                        slot.begin(scope, expected, r.url, r.ip, r.local_doh, r.exclusive)?;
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
                if job.done.is_some() {
                    return Err(ExpiredEdit);
                }
                if method == Method::SetupCancel {
                    self.clear();
                    Ok(Reply::Cancelled {})
                } else {
                    if self.check.is_some() {
                        return Err(ExpiredEdit);
                    }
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
            local_doh: Option<&[SocketAddr]>,
            exclusive: bool,
        ) -> Result<Self::Candidate, Error> {
            assert_eq!(url, URL);
            assert_eq!(ip, Some("209.0.0.4".parse().unwrap()));
            assert!(exclusive);
            if let Some(servers) = local_doh {
                assert_eq!(
                    servers,
                    &["127.0.0.1:5055", "127.0.0.1:5053"].map(|s| s.parse::<SocketAddr>().unwrap())
                );
                Ok([8; 32])
            } else {
                Ok([7; 32])
            }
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

    fn ready() -> (Reviews<Evidence>, String) {
        let mut s = Reviews::default();
        start(&mut s, OWNER, OP).unwrap();
        join(&mut s);
        let Reply::SetupReview {
            review: Some(review),
            ..
        } = request(&mut s, OWNER, Method::SetupPoll, OP).unwrap()
        else {
            panic!()
        };
        (s, review)
    }

    fn key(review: &str) -> Vec<u8> {
        json!({"operation":OP,"review":review})
            .to_string()
            .into_bytes()
    }
    fn consent(review: &str, wan: bool) -> Vec<u8> {
        json!({"operation":OP,"review":review,"exclusive":true,"wan_change":wan})
            .to_string()
            .into_bytes()
    }
    fn confirm(s: &mut Reviews<Evidence>, review: &str) {
        assert!(
            matches!(s.confirm_request(Method::SetupConfirm,OWNER,&consent(review,true),end(),|_,_,_|panic!()),Ok(Reply::SetupConfirm{operation,staged:false}) if operation==OP)
        );
    }
    fn wait(s: &Reviews<Evidence>) {
        let by = Instant::now() + Duration::from_secs(2);
        while !s.check.as_ref().unwrap().is_finished() {
            assert!(Instant::now() < by);
            std::thread::yield_now();
        }
    }

    #[test]
    fn only_explicit_valid_listeners_go_into_both_private_checks() {
        let mut s = Reviews::<Evidence>::default();
        let mut data: serde_json::Value = serde_json::from_slice(&input(OP)).unwrap();
        for bad in [
            json!(null),
            json!([]),
            json!("127.0.0.1:5053"),
            json!(["127.0.0.1:53"]),
            json!(["192.0.2.1:5053"]),
            json!(["127.0.0.1:5053", "127.0.0.1:5053"]),
            json!((1..=17)
                .map(|p| format!("127.0.0.1:{p}"))
                .collect::<Vec<_>>()),
        ] {
            data["local_doh"] = bad;
            assert!(matches!(
                s.request_with(
                    Method::SetupReview,
                    OWNER,
                    data.to_string().as_bytes(),
                    end(),
                    || panic!()
                ),
                Err(Malformed)
            ));
        }
        data["local_doh"] = json!(["127.0.0.1:5055", "127.0.0.1:5053"]);
        let receipt = s
            .request_with(
                Method::SetupReview,
                OWNER,
                data.to_string().as_bytes(),
                end(),
                || Ok(Evidence(true)),
            )
            .unwrap();
        join(&mut s);
        let poll = request(&mut s, OWNER, Method::SetupPoll, OP).unwrap();
        for reply in [&receipt, &poll] {
            let wire = serde_json::to_string(reply).unwrap();
            assert!(!wire.contains("private") && !wire.contains("127.0.0.1"));
        }
        let Reply::SetupReview {
            review: Some(id), ..
        } = poll
        else {
            panic!()
        };
        confirm(&mut s, &id);
        wait(&s);
        s.confirm_request(
            Method::SetupFinish,
            OWNER,
            &key(&id),
            end(),
            |_, candidate, _| {
                assert_eq!(candidate, [8; 32]);
                Ok(())
            },
        )
        .unwrap();
    }

    #[test]
    fn dns_refusal_before_staging_ends_review_without_a_write_receipt() {
        let (mut s, id) = ready();
        confirm(&mut s, &id);
        s.check.take().unwrap().join().unwrap().unwrap();
        s.check = Some(std::thread::spawn(|| Err(UnsupportedDns)));
        wait(&s);
        assert!(matches!(
            s.confirm_request(
                Method::SetupFinish,
                OWNER,
                &key(&id),
                end(),
                |_, _, _| panic!()
            ),
            Err(UnsupportedDns)
        ));
        assert!(matches!(start(&mut s, OWNER, OP), Err(ExpiredEdit)));
        start(&mut s, OWNER, NEXT).unwrap();
        join(&mut s);
    }

    #[test]
    fn only_fresh_finish_may_stage_and_repeats_recover_the_same_outcome() {
        for outcome in [Ok(()), Err(Uncertain), Err(UnsupportedDns)] {
            let (mut s, id) = ready();
            for (m, scope, data) in [
                (Method::SetupFinish, OWNER, key(&id)),
                (Method::SetupConfirm, OTHER, consent(&id, true)),
                (Method::SetupConfirm, OWNER, consent(NEXT, true)),
                (Method::SetupConfirm, OWNER, key(&id)),
            ] {
                assert!(s
                    .confirm_request(m, scope, &data, end(), |_, _, _| panic!())
                    .is_err());
            }
            confirm(&mut s, &id);
            wait(&s);
            s.prune(now().unwrap());
            assert!(s
                .confirm_request(
                    Method::SetupConfirm,
                    OWNER,
                    &consent(&id, true),
                    end(),
                    |_, _, _| panic!()
                )
                .is_err());
            let mut called = false;
            for duplicate in [false, true] {
                for (scope, data, deadline) in [
                    (OTHER, key(&id), end()),
                    (OWNER, key(NEXT), end()),
                    (OWNER, consent(&id, true), end()),
                    (OWNER, key(&id), Duration::ZERO),
                    (
                        OWNER,
                        json!({"operation":NEXT,"review":id})
                            .to_string()
                            .into_bytes(),
                        end(),
                    ),
                ] {
                    assert!(s
                        .confirm_request(
                            Method::SetupFinish,
                            scope,
                            &data,
                            deadline,
                            |_, _, _| panic!()
                        )
                        .is_err());
                }
                let deadline = end();
                let result = s.confirm_request(
                    Method::SetupFinish,
                    OWNER,
                    &key(&id),
                    deadline,
                    |e, c, t| {
                        assert!(!duplicate && !called);
                        assert!(e.0);
                        assert_eq!(c, [7; 32]);
                        assert_eq!(t, deadline);
                        called = true;
                        outcome
                    },
                );
                assert!(called);
                if outcome.is_ok() {
                    assert!(
                        matches!(result,Ok(Reply::SetupConfirm{operation,staged:true}) if operation==OP)
                    );
                } else {
                    assert!(matches!(result, Err(Uncertain)));
                }
                assert!(request(&mut s, OWNER, Method::SetupCancel, OP).is_err());
                assert!(start(&mut s, OWNER, NEXT).is_err());
            }
        }
    }
    #[test]
    fn confirming_is_revocable_and_a_late_result_grants_nothing() {
        for mode in 0..4 {
            let (mut s, id) = ready();
            if mode == 0 {
                assert!(matches!(
                    s.confirm_request(
                        Method::SetupConfirm,
                        OWNER,
                        &consent(&id, false),
                        end(),
                        |_, _, _| panic!()
                    ),
                    Err(Denied)
                ));
                assert!(s
                    .confirm_request(
                        Method::SetupConfirm,
                        OWNER,
                        &consent(&id, true),
                        end(),
                        |_, _, _| panic!()
                    )
                    .is_err());
            } else {
                confirm(&mut s, &id);
                wait(&s);
                match mode {
                    1 => {
                        request(&mut s, OWNER, Method::SetupCancel, OP).unwrap();
                    }
                    2 => s.prune(now().unwrap() + REVIEW),
                    _ => s.clear(),
                }
            }
            assert!(s
                .confirm_request(
                    Method::SetupFinish,
                    OWNER,
                    &key(&id),
                    end(),
                    |_, _, _| panic!()
                )
                .is_err());
        }
    }

    #[test]
    fn pending_finish_does_not_wait_or_consume_and_late_cancel_wins() {
        let (mut s, id) = ready();
        confirm(&mut s, &id);
        let reader = s.check.take().unwrap();
        let (send, recv) = mpsc::channel();
        s.check = Some(std::thread::spawn(move || {
            recv.recv_timeout(Duration::from_secs(2))
                .map_err(|_| Unavailable)?;
            reader.join().unwrap()
        }));
        let poll = s.confirm_request(
            Method::SetupFinish,
            OWNER,
            &key(&id),
            end(),
            |_, _, _| panic!(),
        );
        assert!(matches!(
            poll,
            Ok(Reply::SetupConfirm { staged: false, .. })
        ));
        assert!(request(&mut s, OWNER, Method::SetupPoll, OP).is_err());
        assert!(request(&mut s, OTHER, Method::SetupCancel, OP).is_err());
        request(&mut s, OWNER, Method::SetupCancel, OP).unwrap();
        assert!(start(&mut s, OWNER, NEXT).is_err());
        send.send(()).unwrap();
        wait(&s);
        assert!(s
            .confirm_request(
                Method::SetupFinish,
                OWNER,
                &key(&id),
                end(),
                |_, _, _| panic!()
            )
            .is_err());
        start(&mut s, OWNER, NEXT).unwrap();
    }
    #[test]
    fn earlier_review_and_observation_expiry_cap_writer_and_receipt() {
        for short in [false, true] {
            let (mut s, id) = ready();
            if short {
                s.active.as_mut().unwrap().expires = end();
            }
            let expiry = s.active.as_ref().unwrap().expires;
            confirm(&mut s, &id);
            wait(&s);
            let ceiling = now().unwrap() + OBSERVATION;
            let response = s
                .confirm_request(
                    Method::SetupFinish,
                    OWNER,
                    &key(&id),
                    now().unwrap() + REVIEW,
                    |_, _, limit| {
                        assert!(limit <= ceiling && limit <= expiry);
                        if short {
                            assert_eq!(limit, expiry);
                        }
                        Ok(())
                    },
                )
                .unwrap();
            assert!(matches!(response, Reply::SetupConfirm { staged: true, .. }));
            s.prune(expiry);
            assert!(s
                .confirm_request(
                    Method::SetupFinish,
                    OWNER,
                    &key(&id),
                    end(),
                    |_, _, _| panic!()
                )
                .is_err());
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
