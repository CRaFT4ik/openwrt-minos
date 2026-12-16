//! One page contains only public feed IDs and bounded scheduling evidence.
use super::{decode, now, Document, Error};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    revision: String,
    jobs: Vec<Row>,
    more: bool,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Row {
    index: usize,
    id: String,
    enabled: bool,
    state: State,
    last_attempt: Option<i64>,
    next: Option<i64>,
}
#[derive(Clone, Copy, Debug, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Idle,
    Blocked,
    Checking,
    Changed,
    Activated,
    ReviewRequired,
    Unchanged,
    Failed,
    Backoff,
    Abandoned,
    Conflict,
}
const PAGE: usize = 32;
impl Page {
    pub(super) fn valid(&self) -> bool {
        self.revision
            .parse::<u64>()
            .is_ok_and(|v| v.to_string() == self.revision)
            && self.jobs.len() <= PAGE
            && (!self.more || self.jobs.len() == PAGE)
            && self.jobs.iter().all(|r| {
                r.index < 128
                    && !r.id.is_empty()
                    && r.id.len() <= 64
                    && r.id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
            })
            && self
                .jobs
                .windows(2)
                .all(|pair| pair[0].index + 1 == pair[1].index)
    }
}
#[derive(Default)]
pub(super) struct Runner {
    sample: Option<(u64, Duration, Vec<Row>)>,
    durable: Option<Durable>,
    active: Option<Active>,
    stopped: bool,
}
impl Runner {
    pub(super) fn page(&self, doc: &Document, payload: &[u8]) -> Result<Page, Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Query {
            offset: usize,
        }
        let Query { offset } = decode(payload)?;
        if offset > doc.subscriptions.len() {
            return Err(Error::Malformed);
        }
        let at = now()?;
        let rows = self.sample.as_ref().filter(|(rev, stamp, _)| {
            *rev == doc.revision && at.saturating_sub(*stamp) < Duration::from_secs(10)
        });
        let jobs = doc
            .subscriptions
            .iter()
            .enumerate()
            .skip(offset)
            .take(PAGE)
            .map(|(index, s)| {
                rows.and_then(|(_, _, rows)| rows.get(index))
                    .filter(|r| r.id == s.id)
                    .cloned()
                    .unwrap_or_else(|| Row {
                        index,
                        id: s.id.clone(),
                        enabled: s.schedule.check,
                        state: if s.schedule.check {
                            State::Blocked
                        } else {
                            State::Idle
                        },
                        last_attempt: None,
                        next: None,
                    })
            })
            .collect();
        Ok(Page {
            revision: doc.revision.to_string(),
            jobs,
            more: offset + PAGE < doc.subscriptions.len(),
        })
    }
}

#[cfg(test)]
mod tests;

use crate::{
    model::Subscription,
    schedule::{
        Calendar, Durable, Error as Failure, Jobs, Outcome, Permit, Phase, Recovery, Target, Tick,
    },
    store::Store,
    subscription::{Offer, Report},
};
use std::thread::{Builder, JoinHandle};
use tokio::sync::oneshot::{self, Receiver, Sender};

/// An opaque, short-lived check grant from the verified runtime. The provider
/// must recheck its inventory, routing and trusted time during every exchange.
/// It cannot access the writer, configuration store, or any activation token.
pub struct Checks(pub(crate) Box<dyn Provider>);
pub(crate) trait Provider: Send + 'static {
    fn sample(&self) -> Option<(Calendar, Tick)>;
    fn eligible(&self, feed: &Subscription) -> bool;
    fn run(
        self: Box<Self>,
        doc: Document,
        index: usize,
        next: Option<u64>,
        cancel: Receiver<()>,
    ) -> Option<Report>;
}

pub(super) struct Promotion {
    active: Active,
    offer: Box<Offer>,
    provider: Box<dyn Provider>,
}

struct Active {
    permit: Permit,
    worker: Option<JoinHandle<Option<Report>>>,
    cancel: Option<Sender<()>>,
}
impl Active {
    fn join(&mut self) -> Option<Report> {
        self.worker.take()?.join().ok().flatten()
    }
}
impl Drop for Active {
    fn drop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            let _ = cancel.send(());
        }
        self.join();
    }
}

impl Runner {
    pub(super) fn tracking(&self) -> bool {
        self.durable.is_some()
    }
    pub(super) fn pause(&mut self) {
        self.sample = None;
        self.active = None;
    }
    pub(super) fn observe(
        &mut self,
        store: &mut Store,
        doc: &Document,
        checks: Option<Checks>,
    ) -> Option<Promotion> {
        let Some(checks) = checks.filter(|_| !self.stopped) else {
            self.pause();
            return None;
        };
        match self.update(store, doc, checks) {
            Ok(promotion) => promotion,
            Err(failure) => {
                self.pause();
                // Do not reopen an ambiguous journal and repeat a grant.
                self.stopped = !matches!(failure, Failure::Clock | Failure::Zone);
                None
            }
        }
    }
    fn update(
        &mut self,
        store: &mut Store,
        doc: &Document,
        Checks(provider): Checks,
    ) -> Result<Option<Promotion>, Failure> {
        let (calendar, tick) = provider.sample().ok_or(Failure::Clock)?;
        if self.durable.is_none() {
            self.durable = Some(store.schedule()?);
        }
        let durable = self.durable.as_mut().ok_or(Failure::Storage)?;
        let mut jobs = Jobs::new(doc)?;
        jobs.restrict_feeds(|i| provider.eligible(&doc.subscriptions[i]));
        if let Some(active) = self.active.as_mut() {
            let valid = matches!(active.permit.target_in(&jobs),Ok(Target::Subscription(i)) if provider.eligible(&doc.subscriptions[i]))
                && durable
                    .authorize(store, &jobs, &calendar, tick, &active.permit)
                    .is_ok();
            if !valid {
                self.active = None;
            } else if active.worker.as_ref().is_some_and(|h| h.is_finished()) {
                if let Some(report) = active.join() {
                    if let Some(offer) = report.offer {
                        if !active.permit.automatic() {
                            return Err(Failure::Denied);
                        }
                        let active = self.active.take().ok_or(Failure::Stale)?;
                        self.sample = None;
                        return Ok(Some(Promotion {
                            active,
                            provider,
                            offer,
                        }));
                    }
                    durable.complete(
                        store,
                        &jobs,
                        &calendar,
                        tick,
                        &active.permit,
                        report.result,
                    )?;
                }
                self.active = None;
            }
        }
        if self.active.is_none() {
            if let Some(pending) = durable.pending() {
                if pending.activating {
                    durable.settle(store, &jobs, &calendar, tick)?;
                } else {
                    durable.recover(
                        store,
                        &jobs,
                        &calendar,
                        tick,
                        pending.generation,
                        Recovery::AbandonCheck,
                    )?;
                }
            }
        }
        let permit = durable.poll(store, &jobs, &calendar, tick)?;
        let mut rows = Vec::new();
        for status in durable.status(store, &jobs, &calendar, tick)? {
            let Target::Subscription(index) = status.target else {
                continue;
            };
            let state = if status.blocked && status.enabled {
                State::Blocked
            } else {
                match status.phase {
                    Phase::Idle => State::Idle,
                    Phase::Checking => State::Checking,
                    Phase::Backoff => State::Backoff,
                    Phase::Changes => State::Changed,
                    Phase::Activated => State::Activated,
                    Phase::ReviewRequired => State::ReviewRequired,
                    Phase::NoChange => State::Unchanged,
                    Phase::Conflict => State::Conflict,
                    Phase::Abandoned => State::Abandoned,
                    Phase::Failed | Phase::Exhausted => State::Failed,
                    Phase::Succeeded | Phase::Activating => State::Blocked,
                }
            };
            let next = if state == State::Blocked {
                None
            } else if status.due {
                status.retry_at.or(status.latest.map(|o| o.unix))
            } else {
                status.retry_at.or(status.next.map(|o| o.unix))
            };
            rows.push(Row {
                index,
                id: doc.subscriptions[index].id.clone(),
                enabled: status.enabled,
                state,
                last_attempt: status.last_attempt,
                next,
            });
        }
        rows.sort_by_key(|r| r.index);
        if let Some(permit) = permit {
            let Target::Subscription(index) = permit.target_in(&jobs)? else {
                return Err(Failure::Denied);
            };
            let next = store.refresh_next(doc).map_err(|_| Failure::Storage)?;
            durable.authorize(store, &jobs, &calendar, tick, &permit)?;
            let (cancel, rx) = oneshot::channel();
            let source = doc.clone();
            let worker = Builder::new()
                .spawn(move || provider.run(source, index, next, rx))
                .map_err(|_| Failure::Storage)?;
            self.active = Some(Active {
                permit,
                worker: Some(worker),
                cancel: Some(cancel),
            });
        }
        self.sample = Some((doc.revision, now().map_err(|_| Failure::Clock)?, rows));
        Ok(None)
    }
}

impl super::Controller {
    /// Consume a paired, authenticated worker result on the single writer.
    /// No public editor or transport can submit this internal proposal.
    pub(super) fn promote(&mut self, doc: &Document, promotion: Promotion) -> Result<(), Error> {
        use crate::subscription::{Approval, Error as RefreshError};
        let Promotion {
            active,
            provider,
            offer,
        } = promotion;
        let permit = &active.permit;
        let jobs = Jobs::new(doc).map_err(|_| Error::Uncertain)?;
        let Target::Subscription(index) =
            permit.target_in(&jobs).map_err(|_| Error::Unavailable)?
        else {
            return Err(Error::Unavailable);
        };
        let feed = &doc.subscriptions[index];
        let refresh = offer.bind(doc, index).map_err(|_| Error::Unavailable)?;
        if !doc.kill_switch || !provider.eligible(feed) || !self.runtime.ready(doc) {
            return Err(Error::Unavailable);
        }
        let supported = self.runtime.supports(doc, refresh.candidate());
        let durable = self.runner.durable.as_mut().ok_or(Error::Uncertain)?;
        let (calendar, tick) = provider.sample().ok_or(Error::Unavailable)?;
        durable
            .authorize(&self.store, &jobs, &calendar, tick, permit)
            .map_err(|_| Error::Unavailable)?;
        if !supported {
            durable
                .complete(
                    &mut self.store,
                    &jobs,
                    &calendar,
                    tick,
                    permit,
                    Outcome::ReviewRequired,
                )
                .map_err(|_| Error::Uncertain)?;
            return Ok(());
        }
        let prior = super::source(doc)?;
        let digest = super::source(refresh.candidate())?;
        let target = Jobs::new(refresh.candidate()).map_err(|_| Error::Unavailable)?;
        let end = now()? + super::OBSERVATION;
        durable
            .promote(&mut self.store, &jobs, &calendar, tick, permit, &target)
            .map_err(|_| Error::Uncertain)?;
        durable
            .authorize(&self.store, &jobs, &calendar, tick, permit)
            .map_err(|_| Error::Uncertain)?;
        let revision = refresh
            .stage_checked(
                &mut self.store,
                Approval::Automatic {
                    source_verified: true,
                    accepted_insecure: &[],
                },
                |candidate| self.runtime.supports(doc, candidate),
                || {
                    now().is_ok_and(|at| at < end)
                        && provider.sample().is_some_and(|(cal, new)| {
                            durable.recheck_clock(&jobs, &cal, new, permit).is_ok()
                        })
                },
            )
            .map_err(|e| match e {
                RefreshError::Storage => Error::Uncertain,
                _ => Error::Unavailable,
            })?
            .ok_or(Error::Uncertain)?;
        self.edits.clear();
        let decision = self.activate(doc, prior, revision, digest, end, |controller| {
            let (calendar, tick) = provider.sample().ok_or(Error::Uncertain)?;
            controller
                .runner
                .durable
                .as_ref()
                .ok_or(Error::Uncertain)?
                .recheck(&controller.store, &jobs, &calendar, tick, permit)
                .map_err(|_| Error::Uncertain)
        });
        // The persisted intent is settled only by the next fresh, fully
        // verified observation. This covers either side of a power loss.
        match decision {
            Ok(()) => self.history.record(super::Code::Applied),
            Err(Error::Rejected) => self.history.record(super::Code::Rejected),
            Err(_) => return Err(Error::Uncertain),
        }
        Ok(())
    }
}
