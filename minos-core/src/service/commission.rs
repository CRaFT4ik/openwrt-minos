//! Controller-private first-install consent. Scope is the authenticated
//! editor/tab digest. The owner must independently check the live permission
//! and factory store on every entry, and revoke on lost evidence. Only Work
//! leaves the serialized controller for blocking, read-only observation.
//! No nonce or timing decision made by a worker authorizes a write.
use super::{adoption::fresh_nonce, now, transport::token, Error, Scope, REVIEW};
use crate::rescue::{
    startup::candidate::{CommissionError, RuntimeCandidate},
    Eligibility,
};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

// The future writer takes only Authorized<Eligibility>. A fixture source
// exercises the same one-shot state machine without a root installation.
pub(super) trait Source: Copy {
    type Candidate;
    fn change(self) -> bool;
    fn check(
        self,
        url: &str,
        ip: Option<IpAddr>,
        local_doh: Option<&[SocketAddr]>,
        exclusive: bool,
    ) -> Result<Self::Candidate, Error>;
    fn digest(candidate: &Self::Candidate) -> [u8; 32];
}
impl Source for Eligibility {
    type Candidate = RuntimeCandidate;
    fn change(self) -> bool {
        self.wan_change
    }
    fn check(
        self,
        url: &str,
        ip: Option<IpAddr>,
        local_doh: Option<&[SocketAddr]>,
        exclusive: bool,
    ) -> Result<Self::Candidate, Error> {
        self.candidate(url, ip, local_doh, exclusive)
            .map_err(|why| match why {
                CommissionError::NotRoot | CommissionError::Exclusive => Error::Denied,
                CommissionError::Probe => Error::Malformed,
                CommissionError::Dns => Error::UnsupportedDns,
                CommissionError::Changed | CommissionError::Ineligible(_) => Error::Conflict,
            })
    }
    fn digest(candidate: &Self::Candidate) -> [u8; 32] {
        candidate.consent_digest()
    }
}

struct Request<S> {
    scope: Scope,
    expected: S,
    url: String,
    ip: Option<IpAddr>,
    local_doh: Option<Vec<SocketAddr>>,
    exclusive: bool,
    end: Duration,
}
pub(super) struct Work<S = Eligibility>(Arc<Request<S>>);
pub(super) struct Observed<S: Source = Eligibility> {
    request: Arc<Request<S>>,
    result: Result<S::Candidate, Error>,
    until: Duration,
}
impl<S: Source> Work<S> {
    pub(super) fn observe(self) -> Observed<S> {
        let r = self.0;
        let result = now().and_then(|at| {
            if at >= r.end {
                return Err(Error::ExpiredEdit);
            }
            r.expected
                .check(&r.url, r.ip, r.local_doh.as_deref(), r.exclusive)
        });
        let until = now()
            .ok()
            .and_then(|at| at.checked_add(super::OBSERVATION))
            .unwrap_or_default()
            .min(r.end);
        Observed {
            request: r,
            result,
            until,
        }
    }
}
pub(super) struct Review {
    pub(super) id: String,
    pub(super) wan_change: bool,
}
pub(super) struct Commit<S: Source = Eligibility> {
    request: Arc<Request<S>>,
    candidate: S::Candidate,
    until: Duration,
}
pub(super) struct Authorized<S: Source = Eligibility> {
    expected: S,
    candidate: S::Candidate,
    expires: Duration,
}
impl<S: Source> Authorized<S> {
    pub(super) fn into_parts(self) -> Result<(S, S::Candidate, Duration), Error> {
        if now()? >= self.expires {
            return Err(Error::ExpiredEdit);
        }
        Ok((self.expected, self.candidate, self.expires))
    }
}
enum Phase {
    Checking,
    Review { id: String, digest: [u8; 32] },
    Confirming([u8; 32]),
    Validated,
}
struct Active<S> {
    request: Arc<Request<S>>,
    phase: Phase,
}
pub(super) struct Slot<S = Eligibility> {
    active: Option<Active<S>>,
}
impl<S> Default for Slot<S> {
    fn default() -> Self {
        Self { active: None }
    }
}
impl<S: Source> Slot<S> {
    pub(super) fn clear(&mut self) {
        self.active = None;
    }
    pub(super) fn revoke(&mut self, scope: Scope) {
        if self
            .active
            .as_ref()
            .is_some_and(|a| a.request.scope == scope)
        {
            self.clear();
        }
    }
    pub(super) fn prune(&mut self, at: Duration) {
        if self.active.as_ref().is_some_and(|a| at >= a.request.end) {
            self.clear();
        }
    }
    fn current(&mut self, scope: Scope) -> Result<&mut Active<S>, Error> {
        self.prune(now()?);
        self.active
            .as_mut()
            .filter(|a| a.request.scope == scope)
            .ok_or(Error::ExpiredEdit)
    }
    pub(super) fn begin(
        &mut self,
        scope: Scope,
        expected: S,
        url: String,
        ip: Option<IpAddr>,
        local_doh: Option<Vec<SocketAddr>>,
        exclusive: bool,
    ) -> Result<Work<S>, Error> {
        if scope == [0; 32] || !exclusive {
            return Err(Error::Denied);
        }
        if url.is_empty() || url.len() > 4096 {
            return Err(Error::Malformed);
        }
        let at = now()?;
        self.prune(at);
        if self.active.as_ref().is_some_and(|a| {
            a.request.scope != scope || matches!(a.phase, Phase::Confirming(_) | Phase::Validated)
        }) {
            return Err(Error::Busy);
        }
        let request = Arc::new(Request {
            scope,
            expected,
            url,
            ip,
            local_doh,
            exclusive,
            end: at.checked_add(REVIEW).ok_or(Error::Unavailable)?,
        });
        self.active = Some(Active {
            request: request.clone(),
            phase: Phase::Checking,
        });
        Ok(Work(request))
    }
    // A previous worker may return after cancellation or a replacement,
    // even with byte-identical inputs and the same scope. Identity is unique
    // while any worker, result or commit holds its own strong reference.
    fn consume(
        &mut self,
        scope: Scope,
        r: &Arc<Request<S>>,
        phase: fn(&Phase) -> bool,
    ) -> Result<Phase, Error> {
        let active = self.current(scope)?;
        if !Arc::ptr_eq(&active.request, r) || !phase(&active.phase) {
            return Err(Error::ExpiredEdit);
        }
        Ok(self.active.take().ok_or(Error::ExpiredEdit)?.phase)
    }
    pub(super) fn review(&mut self, scope: Scope, observed: Observed<S>) -> Result<Review, Error> {
        let request = observed.request;
        self.consume(scope, &request, |p| matches!(p, Phase::Checking))?;
        let digest = S::digest(&observed.result?);
        let id = fresh_nonce().map_err(|_| Error::Unavailable)?;
        if now()? >= observed.until {
            return Err(Error::ExpiredEdit);
        }
        let wan_change = request.expected.change();
        self.active = Some(Active {
            request,
            phase: Phase::Review {
                id: id.clone(),
                digest,
            },
        });
        Ok(Review { id, wan_change })
    }
    pub(super) fn confirm(
        &mut self,
        scope: Scope,
        id: &str,
        exclusive: bool,
        wan_change: bool,
    ) -> Result<Work<S>, Error> {
        token(Some(id))?;
        let active = self.current(scope)?;
        let Phase::Review {
            id: expected,
            digest,
        } = &active.phase
        else {
            return Err(Error::ExpiredEdit);
        };
        if expected != id {
            return Err(Error::ExpiredEdit);
        }
        // Spend a matching nonce before checking acknowledgement or
        // starting another potentially slow observation. Never replay.
        if !exclusive || wan_change != active.request.expected.change() {
            self.clear();
            return Err(Error::Denied);
        }
        active.phase = Phase::Confirming(*digest);
        Ok(Work(active.request.clone()))
    }
    pub(super) fn finish(
        &mut self,
        scope: Scope,
        observed: Observed<S>,
    ) -> Result<Commit<S>, Error> {
        let request = observed.request;
        let Phase::Confirming(digest) =
            self.consume(scope, &request, |p| matches!(p, Phase::Confirming(_)))?
        else {
            unreachable!()
        };
        let candidate = observed.result?;
        if digest != S::digest(&candidate) {
            return Err(Error::Conflict);
        }
        if now()? >= observed.until {
            return Err(Error::ExpiredEdit);
        }
        self.active = Some(Active {
            request: request.clone(),
            phase: Phase::Validated,
        });
        Ok(Commit {
            request,
            candidate,
            until: observed.until,
        })
    }
    pub(super) fn take(&mut self, scope: Scope, commit: Commit<S>) -> Result<Authorized<S>, Error> {
        self.consume(scope, &commit.request, |p| matches!(p, Phase::Validated))?;
        if now()? >= commit.until {
            return Err(Error::ExpiredEdit);
        }
        Ok(Authorized {
            expected: commit.request.expected,
            candidate: commit.candidate,
            expires: commit.until,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    thread_local! {
        static RESULT:Cell<Result<u8,Error>>=const{ Cell::new(Ok(7)) };
    }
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
            assert!(local_doh.is_none());
            assert_eq!(url, URL);
            assert_eq!(ip, Some(IP.parse().unwrap()));
            assert!(exclusive);
            RESULT.get().map(|b| [b; 32])
        }
        fn digest(c: &Self::Candidate) -> [u8; 32] {
            *c
        }
    }
    const URL: &str = "https://check.invalid:9443/test?value=private";
    const IP: &str = "209.0.0.4";
    const OWNER: Scope = [1; 32];
    const OTHER: Scope = [2; 32];

    fn start(s: &mut Slot<Evidence>, change: bool) -> Work<Evidence> {
        s.begin(
            OWNER,
            Evidence(change),
            URL.into(),
            Some(IP.parse().unwrap()),
            None,
            true,
        )
        .unwrap()
    }
    fn ready(s: &mut Slot<Evidence>, change: bool) -> Review {
        RESULT.set(Ok(7));
        let work = start(s, change);
        s.review(OWNER, work.observe()).unwrap()
    }
    #[test]
    fn exact_scope_one_use_and_wan_direction() {
        let mut s = Slot::default();
        for change in [true, false] {
            let review = ready(&mut s, change);
            assert_eq!(review.wan_change, change);
            assert!(token(Some(&review.id)).is_ok());
            assert!(s.confirm(OTHER, &review.id, true, change).is_err());
            assert!(s.confirm(OWNER, &"a".repeat(32), true, change).is_err());
            assert!(s
                .begin(OTHER, Evidence(change), URL.into(), None, None, true)
                .is_err());
            let work = s.confirm(OWNER, &review.id, true, change).unwrap();
            assert!(s.confirm(OWNER, &review.id, true, change).is_err());
            let commit = s.finish(OWNER, work.observe()).unwrap();
            assert_eq!(
                s.take(OWNER, commit).unwrap().into_parts().unwrap().1,
                [7; 32]
            );
            assert!(s.confirm(OWNER, &review.id, true, change).is_err());
            for (exclusive, ack) in [(false, change), (true, !change)] {
                let review = ready(&mut s, change);
                assert!(s.confirm(OWNER, &review.id, exclusive, ack).is_err());
                assert!(s.confirm(OWNER, &review.id, true, change).is_err());
            }
        }
        assert!(s
            .begin(OWNER, Evidence(true), URL.into(), None, None, false)
            .is_err());
        assert!(s
            .begin([0; 32], Evidence(true), URL.into(), None, None, true)
            .is_err());
    }
    #[test]
    fn concurrent_replacement_and_revocation_cannot_repopulate_the_slot() {
        let mut s = Slot::default();
        let stale = start(&mut s, true);
        let fresh = start(&mut s, true);
        assert!(s.review(OWNER, stale.observe()).is_err());
        let review = s.review(OWNER, fresh.observe()).unwrap();
        let work = s.confirm(OWNER, &review.id, true, true).unwrap();
        assert!(s
            .begin(OWNER, Evidence(true), URL.into(), None, None, true)
            .is_err());
        s.revoke(OWNER);
        let next = ready(&mut s, true);
        assert_ne!(review.id, next.id);
        assert!(s.finish(OWNER, work.observe()).is_err());
        s.revoke(OTHER);
        let observed = s.confirm(OWNER, &next.id, true, true).unwrap().observe();
        let commit = s.finish(OWNER, observed).unwrap();
        s.clear();
        assert!(s.take(OWNER, commit).is_err());
    }
    #[test]
    fn stale_completed_workers_and_queued_commit_fail_closed() {
        let mut s = Slot::default();
        let mut result = start(&mut s, true).observe();
        result.until = Duration::ZERO;
        assert!(s.review(OWNER, result).is_err());
        let review = ready(&mut s, true);
        let mut result = s.confirm(OWNER, &review.id, true, true).unwrap().observe();
        result.until = Duration::ZERO;
        assert!(s.finish(OWNER, result).is_err());
        let review = ready(&mut s, true);
        let result = s.confirm(OWNER, &review.id, true, true).unwrap().observe();
        let mut commit = s.finish(OWNER, result).unwrap();
        commit.until = Duration::ZERO;
        assert!(s.take(OWNER, commit).is_err());
    }
    #[test]
    fn late_or_changed_evidence_is_never_spendable() {
        let mut s = Slot::default();
        let stale = start(&mut s, true).observe();
        s.prune(now().unwrap() + REVIEW);
        assert!(s.review(OWNER, stale).is_err());
        for result in [Ok(8), Err(Error::Conflict)] {
            let review = ready(&mut s, true);
            let work = s.confirm(OWNER, &review.id, true, true).unwrap();
            RESULT.set(result);
            assert!(s.finish(OWNER, work.observe()).is_err());
            assert!(s.confirm(OWNER, &review.id, true, true).is_err());
        }
        let review = ready(&mut s, true);
        let observed = s.confirm(OWNER, &review.id, true, true).unwrap().observe();
        s.prune(now().unwrap() + REVIEW);
        assert!(s.finish(OWNER, observed).is_err());
        let review = ready(&mut s, false);
        let work = s.confirm(OWNER, &review.id, true, false).unwrap();
        let commit = s.finish(OWNER, work.observe()).unwrap();
        assert!(s.take(OTHER, commit).is_err());
    }
}
