//! One active first-adoption operation under the controller's single writer.
//! Browser requests only queue decisions. The writer drives each transition.
use super::{
    adoption::fresh_nonce,
    decode, now,
    transport::token,
    Controller, Empty,
    Error::{self, *},
    Method, Reply, Scope, Store, StoreError,
};
use crate::{
    import::migration::adoption::Confirmed,
    store::trial::{Outcome, Trial},
};
use serde::{Deserialize, Serialize};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

mod provider;
pub(super) use provider::Provider;
#[cfg(test)]
mod guest;
#[cfg(test)]
mod tests;

const EVIDENCE: Duration = Duration::from_secs(10);
const SETUP: Duration = Duration::from_secs(75);
const TESTING: Duration = Duration::from_secs(120);
const HEARTBEAT: Duration = Duration::from_secs(20);
const CHECK: Duration = Duration::from_secs(4);
const RETAIN: Duration = Duration::from_secs(120);

pub(crate) struct Reconciled(Trial, Duration);
impl Reconciled {
    pub(crate) fn checked(&self) -> &Trial {
        &self.0
    }
    pub(crate) fn fresh(&self) -> bool {
        now().is_ok_and(|at| at < self.1)
    }
    #[cfg(test)]
    pub(crate) fn synthetic(due: &Trial, bytes: &[u8]) -> Result<Self, StoreError> {
        if !due.matches(bytes) {
            return Err(StoreError::Conflict);
        }
        Ok(Self(due.clone(), Duration::MAX))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    pub(super) id: String,
    pub(super) base_revision: String,
    pub(super) ticket: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Finish {
    id: String,
    confirmation: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Starting,
    Testing,
    Committing,
    Restoring,
    Restored,
    Committed,
    Refused,
    Uncertain,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Progress {
    id: String,
    state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    remaining: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    confirmation: Option<String>,
}
impl std::fmt::Debug for Progress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Trial")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}
impl Progress {
    pub(super) fn valid(&self, m: Method) -> bool {
        let correct = match m {
            Method::TrialReady => false,
            Method::TrialStart => self.state == State::Starting,
            Method::TrialFinish => self.state == State::Committing,
            Method::TrialCancel => self.state == State::Restoring,
            Method::TrialPoll => true,
            _ => false,
        };
        correct
            && token(Some(&self.id)).is_ok()
            && match (&self.confirmation, self.remaining) {
                (Some(c), Some(1..=120)) => {
                    self.state == State::Testing && token(Some(c)).is_ok() && *c != self.id
                }
                (None, None) => self.state != State::Testing,
                _ => false,
            }
    }
}
fn reply(id: &str, state: State) -> Reply {
    Reply::Trial(Progress {
        id: id.into(),
        state,
        remaining: None,
        confirmation: None,
    })
}

struct Setup {
    next: u64,
    confirmed: Box<Confirmed>,
    end: Duration,
    confirmation: String,
}
struct Test {
    live: Trial,
    confirmation: String,
    end: Duration,
    beat: Duration,
    observe: Duration,
}
impl Test {
    fn deadline(&self) -> Duration {
        self.end
            .min(self.beat)
            .min(self.observe.saturating_sub(CHECK) + EVIDENCE)
    }
}
enum Work {
    Starting(Setup),
    Testing(Test),
    Committing(Test),
    Restoring(Trial),
}
struct Job<T> {
    scope: Scope,
    id: String,
    work: T,
}
struct Done {
    state: State,
    expires: Duration,
}

#[derive(Default)]
pub(super) struct Trials {
    provider: Option<Box<dyn Provider>>,
    active: Option<Job<Work>>,
    done: Vec<Job<Done>>,
}

impl Trials {
    pub(super) fn recover(
        store: &mut Store,
        mut provider: Option<Box<dyn Provider>>,
    ) -> Result<Self, Error> {
        if let Some(p) = provider.as_deref_mut() {
            provider::recover(p, store)?;
        }
        Ok(Self {
            provider,
            ..Default::default()
        })
    }
    pub(super) fn prune(&mut self, at: Duration) {
        self.done.retain(|d| at < d.work.expires)
    }
    pub(super) fn busy(&self) -> bool {
        self.active.is_some()
    }
    pub(super) fn wake(&self, at: Duration) -> Option<Duration> {
        self.active.as_ref().map(|j| match &j.work {
            Work::Testing(t) => t.deadline().min(t.observe),
            _ => at,
        })
    }

    fn request(
        &mut self,
        m: Method,
        scope: Scope,
        payload: &[u8],
        at: Duration,
    ) -> Result<Reply, Error> {
        let (id, finish) = if m == Method::TrialFinish {
            let f: Finish = decode(payload)?;
            token(Some(&f.confirmation)).map_err(|_| Malformed)?;
            (f.id, Some(f.confirmation))
        } else {
            (decode::<Key>(payload)?.id, None)
        };
        token(Some(&id)).map_err(|_| Malformed)?;
        let at = at.max(now()?);
        if m == Method::TrialPoll {
            if let Some(d) = self.done.iter().find(|j| j.scope == scope && j.id == id) {
                return Ok(reply(&id, d.work.state));
            }
        }
        let job = self
            .active
            .as_mut()
            .filter(|j| j.scope == scope && j.id == id)
            .ok_or(ExpiredEdit)?;
        if let Work::Testing(t) = &job.work {
            if at >= t.deadline() {
                if m == Method::TrialPoll {
                    return Ok(reply(&id, State::Restoring));
                }
                return Err(ExpiredEdit);
            }
        }
        match m {
            Method::TrialPoll => {
                let state = match &mut job.work {
                    Work::Starting(_) => State::Starting,
                    Work::Committing(_) => State::Committing,
                    Work::Restoring(_) => State::Restoring,
                    Work::Testing(t) => {
                        t.beat = at + HEARTBEAT;
                        return Ok(Reply::Trial(Progress {
                            id,
                            state: State::Testing,
                            remaining: Some((t.end - at).as_secs_f64().ceil() as u16),
                            confirmation: Some(t.confirmation.clone()),
                        }));
                    }
                };
                Ok(reply(&id, state))
            }
            Method::TrialFinish | Method::TrialCancel => {
                let Work::Testing(t) = &job.work else {
                    return Err(ExpiredEdit);
                };
                if finish.as_ref().is_some_and(|c| *c != t.confirmation) {
                    return Err(ExpiredEdit);
                }
                let mut job = self.active.take().ok_or(ExpiredEdit)?;
                let Work::Testing(t) = job.work else {
                    unreachable!()
                };
                let decision = if finish.is_some() {
                    job.work = Work::Committing(t);
                    State::Committing
                } else {
                    job.work = Work::Restoring(t.live);
                    State::Restoring
                };
                self.active = Some(job);
                Ok(reply(&id, decision))
            }
            _ => Err(Malformed),
        }
    }
}

impl Controller {
    fn capable(&self) -> bool {
        !self.uncertain
            && !self.trials.busy()
            && self.trials.done.len() < 64
            && self.trials.provider.as_ref().is_some_and(|p| p.available())
            && !self.runtime.recovery_pending()
            && self.store.first_revision().is_ok()
    }
    pub(super) fn trial_request(
        &mut self,
        m: Method,
        scope: Scope,
        payload: &[u8],
        end: Duration,
    ) -> Result<Reply, Error> {
        let at = now()?;
        if at >= end {
            return Err(Unavailable);
        }
        self.trials.prune(at);
        match m {
            Method::TrialReady => {
                let _: Empty = decode(payload)?;
                Ok(Reply::TrialReady {
                    enabled: self.capable(),
                })
            }
            Method::TrialStart => {
                let start: Start = decode(payload)?;
                token(Some(&start.id)).map_err(|_| Malformed)?;
                token(Some(&start.ticket)).map_err(|_| Malformed)?;
                if start.base_revision != "0" || start.id == start.ticket {
                    return Err(Malformed);
                }
                if self.trials.busy() {
                    return Err(Busy);
                }
                if !self.capable() {
                    return Err(Unavailable);
                }
                if self
                    .trials
                    .done
                    .iter()
                    .any(|j| j.scope == scope && j.id == start.id)
                {
                    return Err(ExpiredEdit);
                }
                let next = self.store.first_revision().map_err(|_| Conflict)?;
                let confirmation = fresh_nonce().map_err(|_| Unavailable)?;
                if confirmation == start.id || confirmation == start.ticket || now()? >= end {
                    return Err(Unavailable);
                }
                let (confirmed, deadline) =
                    self.proposals.consume(scope, &start, next, at + SETUP)?;
                self.edits.clear();
                self.runner.pause();
                self.trials.active = Some(Job {
                    scope,
                    id: start.id.clone(),
                    work: Work::Starting(Setup {
                        next,
                        confirmed,
                        end: deadline,
                        confirmation,
                    }),
                });
                Ok(reply(&start.id, State::Starting))
            }
            _ => self.trials.request(m, scope, payload, at),
        }
    }

    pub(super) fn drive_trial(&mut self, shutdown: &AtomicBool) {
        let Some(Job { scope, id, work }) = self.trials.active.take() else {
            return;
        };
        let result = self
            .trials
            .provider
            .as_deref_mut()
            .ok_or(Uncertain)
            .and_then(|p| provider::advance(p, &mut self.store, work, shutdown));
        let state = match result {
            Ok(provider::Next::Testing(test)) => {
                self.trials.active = Some(Job {
                    scope,
                    id,
                    work: Work::Testing(*test),
                });
                return;
            }
            Ok(provider::Next::Done(state)) => state,
            Err(_) => {
                self.uncertain = true;
                self.history.record(super::Code::Uncertain);
                State::Uncertain
            }
        };
        self.since = now().unwrap_or(Duration::MAX - RETAIN);
        self.trials.done.push(Job {
            scope,
            id,
            work: Done {
                state,
                expires: self.since + RETAIN,
            },
        });
    }
}
