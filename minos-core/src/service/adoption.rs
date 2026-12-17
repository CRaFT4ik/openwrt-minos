//! One short-lived private adoption slot. The worker has no Store or runtime
//! handle. Even prepared imports require new source and activation checks
//! under a future migration guard. There is no apply path here.
#[cfg(test)]
mod tests;

use super::{
    decode, now,
    transport::token,
    Error::{self, *},
    Method, Reply, Scope, REVIEW,
};
use crate::{
    draft::{decode_limit, MAX_EDIT},
    import::migration::adoption::{
        Bridges, Choices, Confirmed, Consent, Dns, Error as Fault, Proposal, Summary,
    },
    model::Health,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io::Read,
    thread::{Builder, JoinHandle},
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    id: String,
    base_revision: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    id: String,
    base_revision: String,
    review_id: String,
    reviewed: bool,
    wider: bool,
    exposure: bool,
}
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Probe {
    None(()),
    Active {
        probe: String,
        interval_secs: u16,
        timeout_secs: u16,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    id: String,
    base_revision: String,
    #[serde(deserialize_with = "choice")]
    dns: Dns,
    #[serde(deserialize_with = "choice")]
    bridges: Bridges,
    health: Probe,
}
// Serde also accepts singleton maps for unit enum variants. The public
// payload admits only a string from the declared choice set.
fn choice<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    use serde::de::IntoDeserializer;
    T::deserialize(String::deserialize(d)?.into_deserializer())
}
impl Request {
    fn choices(self) -> Choices {
        Choices {
            dns: self.dns,
            bridges: self.bridges,
            health: match self.health {
                Probe::None(()) => None,
                Probe::Active {
                    probe,
                    interval_secs,
                    timeout_secs,
                } => Some(Health {
                    enabled: true,
                    probe: Some(probe.into()),
                    interval_secs,
                    timeout_secs,
                }),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Checking,
    Review,
    Confirming,
    Prepared,
    Failed,
    Discarded,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Progress {
    id: String,
    base_revision: String,
    state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    summary: Option<Summary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<Fault>,
    #[serde(skip_serializing_if = "Option::is_none")]
    review_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ticket: Option<String>,
}
impl std::fmt::Debug for Progress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Progress")
            .field("state", &self.state)
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}
impl Progress {
    pub(super) fn valid(&self, m: Method) -> bool {
        let state = match m {
            Method::Propose => self.state == State::Checking,
            Method::Approve => self.state == State::Confirming,
            Method::Discard => self.state == State::Discarded,
            Method::Proposal => self.state != State::Discarded,
            _ => false,
        };
        state
            && token(Some(&self.id)).is_ok()
            && self.base_revision == "0"
            && (self.state == State::Review) == self.review_id.is_some()
            && self
                .review_id
                .as_deref()
                .is_none_or(|v| token(Some(v)).is_ok())
            && (self.state == State::Prepared) == self.ticket.is_some()
            && self
                .ticket
                .as_deref()
                .is_none_or(|v| token(Some(v)).is_ok() && v != self.id)
            && (self.state == State::Failed) == self.reason.is_some()
            && matches!(self.state, State::Review | State::Prepared) == self.summary.is_some()
            && self.summary.as_ref().is_none_or(|s| {
                s.sections <= 4096
                    && s.nodes <= 1024
                    && (1..=128).contains(&s.profiles)
                    && s.rules <= 1024
                    && s.acls <= 1024
                    && s.subscriptions <= 128
                    && s.nodes + s.profiles + s.rules + s.acls + s.subscriptions <= s.sections
                    && s.listeners <= 128
                    && s.exposed <= s.listeners
                    && (!s.wildcard6 || s.exposed > 0)
                    && s.saved_full <= s.effective_full
                    && s.effective_full <= s.acls
                    && s.widened
                        == if s.bridges == Bridges::Effective {
                            s.effective_full - s.saved_full
                        } else {
                            0
                        }
                    && s.local_doh <= 16
                    && (s.dns == Dns::Local) == (s.local_doh > 0)
                    && s.warnings.contains(&"wildcard6") == s.wildcard6
                    && s.warnings.contains(&"bridge_override") == (s.widened > 0)
                    && s.warnings.contains(&"bridge_narrowed")
                        == (s.bridges == Bridges::Saved && s.saved_full < s.effective_full)
                    && s.warnings.contains(&"local_doh_ownership") == (s.dns == Dns::Local)
                    && s.warnings.contains(&"system_resolver") == (s.dns == Dns::System)
            })
    }
}

enum Phase {
    Checking,
    Review(Box<Proposal>, String),
    Confirming,
    Prepared {
        confirmed: Box<Confirmed>,
        ticket: String,
    },
    Failed(Fault),
}
struct Job {
    next: u64,
    scope: Scope,
    id: String,
    expires: Duration,
    phase: Phase,
}

impl Job {
    fn reply(&self, method: Method) -> Result<Reply, Error> {
        let mut r = Progress {
            id: self.id.clone(),
            base_revision: "0".into(),
            state: State::Discarded,
            summary: None,
            reason: None,
            review_id: None,
            ticket: None,
        };
        if method != Method::Discard {
            r.state = match &self.phase {
                Phase::Checking => State::Checking,
                Phase::Review(p, nonce) => {
                    r.summary = Some(p.summary().clone());
                    r.review_id = Some(nonce.clone());
                    State::Review
                }
                Phase::Confirming => State::Confirming,
                Phase::Prepared { confirmed, ticket } => {
                    r.summary = Some(confirmed.summary().clone());
                    r.ticket = Some(ticket.clone());
                    State::Prepared
                }
                Phase::Failed(e) => {
                    r.reason = Some(*e);
                    State::Failed
                }
            };
        }
        if !r.valid(method) {
            return Err(Unavailable);
        }
        Ok(Reply::Proposal(Box::new(r)))
    }
}

fn capture(c: Choices) -> Result<Phase, Fault> {
    review(Proposal::capture(c)?)
}

fn review(p: Proposal) -> Result<Phase, Fault> {
    // A client-chosen id cannot authorize approval of a new proposal after
    // restart, even if a stale browser submits the same operation twice.
    Ok(Phase::Review(Box::new(p), fresh_nonce()?))
}

pub(super) fn fresh_nonce() -> Result<String, Fault> {
    let mut random = [0; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .map_err(|_| Fault::Source)?;
    if random == [0; 16] {
        return Err(Fault::Source);
    }
    Ok(format!("{:032x}", u128::from_be_bytes(random)))
}

type Worker = JoinHandle<Result<Phase, Fault>>;
#[derive(Default)]
pub(super) struct Jobs {
    active: Option<Job>,
    worker: Option<Worker>,
    used: HashMap<String, Duration>,
}
impl Drop for Jobs {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
impl Jobs {
    #[cfg(test)]
    pub(super) fn fixture(&mut self, scope: Scope, id: String, ticket: String, next: u64) {
        let (_, c) = crate::import::migration::adoption::service_fixture(Bridges::Effective);
        self.active = Some(Job {
            scope,
            id,
            next,
            expires: now().unwrap() + REVIEW,
            phase: Phase::Prepared {
                confirmed: Box::new(c),
                ticket,
            },
        });
    }
    pub(super) fn clear(&mut self) {
        self.active = None;
    }
    pub(super) fn wake(&self, at: Duration) -> Option<Duration> {
        self.active
            .as_ref()
            .map(|j| j.expires)
            .or_else(|| self.worker.as_ref().map(|_| at + Duration::from_secs(1)))
    }
    pub(super) fn prune(&mut self, at: Duration) {
        self.used.retain(|_, until| at < *until);
        if self.active.as_ref().is_some_and(|j| at >= j.expires) {
            self.clear()
        }
        // A cancelled reader retains the only worker permit. Until joined
        // there can be no replacement to inherit a late private result.
        if self.worker.as_ref().is_some_and(Worker::is_finished) {
            let done = self.worker.take().unwrap().join();
            if let Some(job) = self.active.as_mut() {
                job.phase = done
                    .unwrap_or(Err(Fault::Source))
                    .unwrap_or_else(Phase::Failed);
            }
        }
    }
    fn check(id: &str, rev: &str) -> Result<(), Error> {
        token(Some(id)).map_err(|_| Malformed)?;
        let value = rev.parse::<u64>().map_err(|_| Malformed)?;
        if value.to_string() != rev {
            return Err(Malformed);
        }
        if value != 0 {
            return Err(Conflict);
        }
        Ok(())
    }
    fn current(&mut self, scope: Scope, id: &str, rev: &str) -> Result<&mut Job, Error> {
        Self::check(id, rev)?;
        self.active
            .as_mut()
            .filter(|j| j.scope == scope && j.id == id)
            .ok_or(ExpiredEdit)
    }
    fn refresh(&mut self, at: Duration, next: u64) {
        if self.active.as_ref().is_some_and(|job| job.next != next) {
            self.clear()
        }
        self.prune(at);
    }

    pub(super) fn consume(
        &mut self,
        scope: Scope,
        start: &super::trial::Start,
        next: u64,
        end: Duration,
    ) -> Result<(Box<Confirmed>, Duration), Error> {
        let at = now()?;
        self.refresh(at, next);
        let job = self.current(scope, &start.id, &start.base_revision)?;
        let Phase::Prepared { ticket, .. } = &job.phase else {
            return Err(ExpiredEdit);
        };
        if ticket != &start.ticket || at >= end {
            return Err(ExpiredEdit);
        }
        let job = self.active.take().ok_or(ExpiredEdit)?;
        let Phase::Prepared { confirmed, .. } = job.phase else {
            unreachable!()
        };
        Ok((confirmed, job.expires.min(end)))
    }
    pub(super) fn request(
        &mut self,
        method: Method,
        scope: Scope,
        payload: &[u8],
        end: Duration,
        next: u64,
    ) -> Result<Reply, Error> {
        let at = now()?;
        self.refresh(at, next);
        if at >= end {
            return Err(Unavailable);
        }
        match method {
            Method::Propose => {
                let r: Request = decode_limit(payload, MAX_EDIT)?;
                Self::check(&r.id, &r.base_revision)?;
                if self.used.contains_key(&r.id) {
                    return Err(ExpiredEdit);
                }
                if self.worker.is_some()
                    || self.used.len() >= 64
                    || self.active.as_ref().is_some_and(|j| j.scope != scope)
                {
                    return Err(Busy);
                }
                let job = Job {
                    next,
                    scope,
                    id: r.id.clone(),
                    expires: at + REVIEW,
                    phase: Phase::Checking,
                };
                let reply = job.reply(method)?;
                self.clear();
                self.worker = Some(Builder::new().spawn(move || capture(r.choices()))?);
                self.used.insert(job.id.clone(), job.expires);
                self.active = Some(job);
                Ok(reply)
            }
            Method::Proposal | Method::Discard => {
                let k: Key = decode(payload)?;
                let reply = self
                    .current(scope, &k.id, &k.base_revision)?
                    .reply(method)?;
                if method == Method::Discard {
                    self.clear()
                }
                Ok(reply)
            }
            Method::Approve => {
                let a: Approval = decode(payload)?;
                token(Some(&a.review_id)).map_err(|_| Malformed)?;
                let job = self.current(scope, &a.id, &a.base_revision)?;
                let Phase::Review(p, nonce) = &job.phase else {
                    return Err(ExpiredEdit);
                };
                if a.review_id != *nonce {
                    return Err(ExpiredEdit);
                }
                let summary = p.summary();
                if !a.reviewed
                    || a.exposure != (summary.exposed != 0)
                    || a.wider != (summary.widened != 0)
                {
                    return Err(AccessRequired);
                }
                let consent = Consent {
                    reviewed: a.reviewed,
                    exposure: a.exposure,
                    wider: a.wider,
                };
                let Phase::Review(p, _) = std::mem::replace(&mut job.phase, Phase::Confirming)
                else {
                    unreachable!()
                };
                let reply = job.reply(method)?;
                let worker = Builder::new().spawn(move || {
                    let confirmed = p.confirm(consent)?;
                    let ticket = fresh_nonce()?;
                    if ticket == a.id || ticket == a.review_id {
                        return Err(Fault::Source);
                    }
                    Ok(Phase::Prepared {
                        confirmed: Box::new(confirmed),
                        ticket,
                    })
                });
                match worker {
                    Ok(worker) => self.worker = Some(worker),
                    Err(_) => {
                        self.clear();
                        return Err(Unavailable);
                    }
                }
                Ok(reply)
            }
            _ => Err(Malformed),
        }
    }
}
