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
    ) -> Option<Outcome>;
}

struct Active {
    permit: Permit,
    worker: Option<JoinHandle<Option<Outcome>>>,
    cancel: Option<Sender<()>>,
}
impl Active {
    fn join(&mut self) -> Option<Outcome> {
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
    pub(super) fn observe(&mut self, store: &mut Store, doc: &Document, checks: Option<Checks>) {
        let Some(checks) = checks.filter(|_| !self.stopped) else {
            self.pause();
            return;
        };
        if let Err(failure) = self.update(store, doc, checks) {
            self.pause();
            // Do not reopen an ambiguous journal and repeat a grant.
            self.stopped = !matches!(failure, Failure::Clock | Failure::Zone);
        }
    }
    fn update(
        &mut self,
        store: &mut Store,
        doc: &Document,
        Checks(provider): Checks,
    ) -> Result<(), Failure> {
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
                if let Some(outcome) = active.join() {
                    durable.complete(store, &jobs, &calendar, tick, &active.permit, outcome)?;
                }
                self.active = None;
            }
        }
        if self.active.is_none() {
            if let Some(pending) = durable.pending() {
                // No activation permission in this controller. An interruption
                // consumes the check but cannot resolve an activation record.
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
        Ok(())
    }
}
