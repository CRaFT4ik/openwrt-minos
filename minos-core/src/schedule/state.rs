#[path = "storage.rs"]
mod storage;
pub use storage::{Durable, Permit};

use super::{jobs::Key, Calendar, Clock, Error, Jobs, Occurrence, Target};
use crate::model::Component;
use std::{collections::BTreeMap, sync::Arc};

/// Trusted controller epoch, nonzero and changed on every boot, loss of
/// synchronization or clock step. Clock observations use this same boot.
#[derive(Clone, Copy)]
pub struct Tick {
    pub clock: Clock,
    pub epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Changes,
    NoChange,
    Conflict,
    ReviewRequired,
    Transient,
    Permanent,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovery {
    AbandonCheck,
    Applied,
    NotApplied,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Idle,
    Checking,
    Activating,
    Succeeded,
    Changes,
    NoChange,
    Conflict,
    Activated,
    ReviewRequired,
    Backoff,
    Exhausted,
    Failed,
    Abandoned,
}

#[derive(Debug, serde::Serialize)]
pub struct Status {
    pub target: Target,
    pub enabled: bool,
    pub automatic: bool,
    pub blocked: bool,
    pub ready: bool,
    /// Due in this window even while another job holds the sole permit.
    pub due: bool,
    /// Calendar bounds independent of dispatch or prior completion.
    pub latest: Option<Occurrence>,
    pub next: Option<Occurrence>,
    pub attempts: u8,
    pub last_attempt: Option<i64>,
    pub retry_at: Option<i64>,
    pub phase: Phase,
}

#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    /// Generation of the checking or activation decision. Subsequent
    /// configuration observations can advance Scheduler::generation
    /// without changing this evidence.
    pub generation: u64,
    pub revision: u64,
    pub activating: bool,
}

/// Non-transferable between scheduler instances, even with identical
/// configuration. An index is for the original revision only. Revalidate
/// before use and obtain a separate begin_activation decision for effects.
pub struct Claim {
    token: Arc<()>,
    snapshot: Key,
    revision: u64,
    target: Target,
    occurrence: Occurrence,
    attempt: u8,
    automatic: bool,
}
impl Claim {
    pub fn revision(&self) -> u64 {
        self.revision
    }
    /// Lookup binds the original position to the exact private graph.
    /// It does not replace live authorization.
    pub fn target_in(&self, jobs: &Jobs<'_>) -> Result<Target, Error> {
        if self.snapshot != jobs.snapshot {
            return Err(Error::Stale);
        }
        Ok(self.target)
    }
    pub fn occurrence(&self) -> Occurrence {
        self.occurrence
    }
    pub fn attempt(&self) -> u8 {
        self.attempt
    }
    pub fn automatic(&self) -> bool {
        self.automatic
    }
}
impl std::fmt::Debug for Claim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Claim")
            .field("revision", &self.revision)
            .field("occurrence", &self.occurrence)
            .field("attempt", &self.attempt)
            .finish()
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    config: Key,
    since: i64,
    through: Option<i32>,
    slot: Option<Occurrence>,
    phase: Phase,
    attempts: u8,
    last_attempt: Option<i64>,
    retry_at: Option<i64>,
}
impl Row {
    fn ready(&self, latest: Occurrence, now: i64) -> bool {
        latest.unix >= self.since
            && (self.through.is_none_or(|day| latest.day > day)
                || (self.slot == Some(latest) && self.retry_at.is_some_and(|at| at <= now)))
    }
    fn claim(&mut self, latest: Occurrence, now: i64) {
        self.attempts = if self.slot == Some(latest) {
            self.attempts + 1
        } else {
            1
        };
        self.last_attempt = Some(now);
        self.through = Some(latest.day);
        self.slot = Some(latest);
        self.phase = Phase::Checking;
        self.retry_at = None;
    }
}
#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Retired {
    since: i64,
    through: Option<i32>,
}

#[derive(Default, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Book {
    revision: u64,
    snapshot: Key,
    #[serde(with = "storage::map")]
    rows: BTreeMap<Key, Row>,
    #[serde(with = "storage::map")]
    retired: BTreeMap<Key, Retired>,
    retired_floor: Option<Retired>,
}
impl Book {
    fn project(&self, jobs: &Jobs<'_>, now: i64) -> Self {
        let mut next = self.clone();
        next.snapshot = jobs.snapshot;
        next.revision = jobs.revision;
        next.rows.retain(|key, row| {
            if jobs.rows.contains_key(key) {
                return true;
            }
            next.retired.insert(
                *key,
                Retired {
                    since: row.since,
                    through: row.through,
                },
            );
            false
        });
        for (key, job) in &jobs.rows {
            let (through, since) = if let Some(row) = next.rows.get(key) {
                if row.config == job.config {
                    continue;
                }
                (row.through, row.since.max(now))
            } else {
                match next.retired.remove(key).or(next.retired_floor) {
                    Some(old) => (old.through, old.since.max(now)),
                    None => (None, now),
                }
            };
            next.rows.insert(
                *key,
                Row {
                    config: job.config,
                    since,
                    through,
                    slot: None,
                    phase: Phase::Idle,
                    attempts: 0,
                    last_attempt: None,
                    retry_at: None,
                },
            );
        }
        // Beyond one retired roster, unknown jobs inherit both maxima.
        // This may defer a genuinely new job, but prevents rollback
        // from replaying a day or predating an evicted job's eligibility.
        while next.retired.len() > 133 {
            let Some((&key, &old)) = next
                .retired
                .iter()
                .min_by_key(|(_, r)| (r.through, r.since))
            else {
                break;
            };
            next.retired.remove(&key);
            let floor = next.retired_floor.get_or_insert(old);
            floor.since = floor.since.max(old.since);
            floor.through = floor.through.max(old.through);
        }
        next
    }
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Active {
    pending: Pending,
    /// Present only on the controller's authenticated subscription path.
    /// The original exact revision and snapshot remain in Book until settled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    promotion: Option<(u64, Key)>,
    key: Key,
    #[serde(skip)]
    epoch: u64,
    #[serde(skip)]
    zone: u64,
    #[serde(skip)]
    monotonic: u64,
}

/// Pure single-writer decision model. The controller supplies only
/// authoritative snapshots. Persist each changed generation before
/// releasing work. An interrupted attempt needs explicit reconciliation.
#[derive(Default)]
pub struct Scheduler {
    generation: u64,
    book: Book,
    cursor: Option<Key>,
    active: Option<Active>,
    // Never restored on restart. A pending attempt is not a new grant.
    token: Option<Arc<()>>,
}

impl Scheduler {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    fn promoting(&self) -> bool {
        self.active.as_ref().is_some_and(|a| a.promotion.is_some())
    }
    pub fn pending(&self) -> Option<Pending> {
        Some(self.active.as_ref()?.pending)
    }
    fn validate(&self, jobs: &Jobs<'_>, calendar: &Calendar, tick: Tick) -> Result<(), Error> {
        calendar.validate(tick.clock)?;
        if tick.epoch == 0 {
            return Err(Error::Clock);
        }
        if self.generation != 0
            && (jobs.revision < self.book.revision
                || (jobs.revision == self.book.revision && jobs.snapshot != self.book.snapshot))
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    fn advance(&mut self) -> Result<(), Error> {
        self.generation = self.generation.checked_add(1).ok_or(Error::Range)?;
        Ok(())
    }
    fn projection(&self, jobs: &Jobs<'_>, now: i64) -> Option<Book> {
        (self.generation == 0 || self.book.snapshot != jobs.snapshot)
            .then(|| self.book.project(jobs, now))
    }

    /// Register changes and claim at most one due occurrence. Rotate
    /// through stable identities, so retries and reordering cannot starve
    /// other jobs. A pending attempt blocks every new grant.
    pub fn poll(
        &mut self,
        jobs: &Jobs<'_>,
        calendar: &Calendar,
        tick: Tick,
    ) -> Result<Option<Claim>, Error> {
        self.validate(jobs, calendar, tick)?;
        let now = tick.clock.unix;
        let projected = self.projection(jobs, now);
        if self.promoting() {
            return Err(Error::Denied);
        }
        if self.active.is_some() {
            // An intermediate disable or removal must survive a later
            // restoration of the original job while work is pending.
            if let Some(next) = projected {
                self.advance()?;
                self.book = next;
                self.token = None;
            }
            return Ok(None);
        }
        let book = projected.as_ref().unwrap_or(&self.book);
        // Start after the last grant, wrapping once. A large ready
        // roster requires only one calendar conversion per claim.
        use std::ops::Bound::{Excluded, Unbounded};
        let cursor = self.cursor.unwrap_or_default();
        let order = jobs
            .rows
            .range((Excluded(cursor), Unbounded))
            .chain(jobs.rows.range(..=cursor));
        let mut selected = None;
        for (&key, job) in order {
            if !job.schedule.check || job.blocked {
                continue;
            }
            let latest = calendar.window(job.schedule, tick.clock)?.latest;
            if !book.rows[&key].ready(latest, now) {
                continue;
            }
            selected = Some((key, job, latest));
            break;
        }
        if selected.is_none() && projected.is_none() {
            return Ok(None);
        }
        self.advance()?;
        if let Some(next) = projected {
            self.book = next;
        }
        let Some((key, job, latest)) = selected else {
            return Ok(None);
        };
        let row = self.book.rows.get_mut(&key).expect("projected current job");
        row.claim(latest, now);
        self.cursor = Some(key);
        self.active = Some(Active {
            promotion: None,
            pending: Pending {
                generation: self.generation,
                revision: jobs.revision,
                activating: false,
            },
            key,
            epoch: tick.epoch,
            zone: tick.clock.zone_generation,
            monotonic: tick.clock.monotonic,
        });
        let token = Arc::new(());
        self.token = Some(token.clone());
        Ok(Some(Claim {
            token,
            revision: jobs.revision,
            snapshot: jobs.snapshot,
            target: job.target,
            occurrence: latest,
            attempt: row.attempts,
            automatic: job.schedule.automatic,
        }))
    }

    pub fn authorize(
        &self,
        jobs: &Jobs<'_>,
        calendar: &Calendar,
        tick: Tick,
        claim: &Claim,
    ) -> Result<(), Error> {
        self.validate(jobs, calendar, tick)?;
        let active = self.active.as_ref().ok_or(Error::Stale)?;
        if !self
            .token
            .as_ref()
            .is_some_and(|token| Arc::ptr_eq(token, &claim.token))
            || claim.snapshot != jobs.snapshot
            || jobs.snapshot != self.book.snapshot
            || tick.epoch != active.epoch
            || tick.clock.zone_generation != active.zone
        {
            return Err(Error::Stale);
        }
        let job = jobs.rows.get(&active.key).ok_or(Error::Stale)?;
        let row = &self.book.rows[&active.key];
        let elapsed = tick
            .clock
            .monotonic
            .checked_sub(active.monotonic)
            .ok_or(Error::Stale)?;
        let wall = tick.clock.unix - row.last_attempt.ok_or(Error::Stale)?;
        if elapsed > 300
            || !(0..=300).contains(&wall)
            || elapsed.abs_diff(wall as u64) > 1
            || calendar.window(job.schedule, tick.clock)?.latest != claim.occurrence
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    /// Marks the ambiguous side-effect boundary. A single Geo file
    /// cannot authorize a pair installation. That is a separate workflow.
    pub fn begin_activation(
        &mut self,
        jobs: &Jobs<'_>,
        calendar: &Calendar,
        tick: Tick,
        claim: &Claim,
    ) -> Result<(), Error> {
        self.authorize(jobs, calendar, tick, claim)?;
        let key = self.active.as_ref().ok_or(Error::Stale)?.key;
        if !claim.automatic
            || matches!(
                claim.target,
                Target::Update(Component::Geoip | Component::Geosite)
            )
            || self.book.rows[&key].phase != Phase::Checking
        {
            return Err(Error::Denied);
        }
        self.advance()?;
        let active = self.active.as_mut().expect("authorized claim");
        active.pending.generation = self.generation;
        active.pending.activating = true;
        self.book.rows.get_mut(&key).expect("active job").phase = Phase::Activating;
        Ok(())
    }

    pub fn complete(
        &mut self,
        jobs: &Jobs<'_>,
        calendar: &Calendar,
        tick: Tick,
        claim: &Claim,
        outcome: Outcome,
    ) -> Result<(), Error> {
        self.authorize(jobs, calendar, tick, claim)?;
        let key = self.active.as_ref().ok_or(Error::Stale)?.key;
        if self.promoting()
            || outcome == Outcome::ReviewRequired
                && !(claim.automatic && matches!(claim.target, Target::Subscription(_)))
        {
            return Err(Error::Denied);
        }
        let row = &self.book.rows[&key];
        if row.phase == Phase::Activating && outcome != Outcome::Success {
            return Err(Error::Denied);
        }
        let (phase, retry_at) = match outcome {
            Outcome::Success => (Phase::Succeeded, None),
            Outcome::Changes => (Phase::Changes, None),
            Outcome::ReviewRequired => (Phase::ReviewRequired, None),
            Outcome::NoChange => (Phase::NoChange, None),
            Outcome::Conflict => (Phase::Conflict, None),
            Outcome::Permanent => (Phase::Failed, None),
            Outcome::Transient if row.attempts >= 3 => (Phase::Exhausted, None),
            Outcome::Transient => (
                Phase::Backoff,
                Some(tick.clock.unix + if row.attempts == 1 { 60 } else { 300 }),
            ),
        };
        self.finish(key, phase, retry_at)
    }
    fn finish(&mut self, key: Key, phase: Phase, retry_at: Option<i64>) -> Result<(), Error> {
        self.advance()?;
        // A removed or replaced job has no matching attempt to finish.
        if let Some(row) = self.book.rows.get_mut(&key) {
            if matches!(row.phase, Phase::Checking | Phase::Activating) {
                row.phase = phase;
                row.retry_at = retry_at;
            }
        }
        self.active = None;
        self.token = None;
        Ok(())
    }

    /// Before effects, the controller must durably bind a separate
    /// activation record to the pending generation, original revision
    /// and exact job. Reconcile only against that independent evidence.
    /// A pending record alone never demonstrates application. An
    /// abandoned check consumes its slot without reporting success.
    /// No automatic retry of any possibly applied operation.
    pub fn recover(
        &mut self,
        jobs: &Jobs<'_>,
        calendar: &Calendar,
        tick: Tick,
        expected_generation: u64,
        outcome: Recovery,
    ) -> Result<(), Error> {
        self.validate(jobs, calendar, tick)?;
        let active = self.active.as_ref().ok_or(Error::Stale)?;
        if self.promoting() {
            return Err(Error::Denied);
        }
        if expected_generation != active.pending.generation {
            return Err(Error::Stale);
        }
        let key = active.key;
        let phase = match (active.pending.activating, outcome) {
            (false, Recovery::AbandonCheck) => Phase::Abandoned,
            (true, Recovery::Applied) => Phase::Succeeded,
            (true, Recovery::NotApplied) => Phase::Abandoned,
            _ => return Err(Error::Denied),
        };
        self.finish(key, phase, None)?;
        if self.book.snapshot != jobs.snapshot {
            self.book = self.book.project(jobs, tick.clock.unix);
        }
        Ok(())
    }
    pub fn status(
        &self,
        jobs: &Jobs<'_>,
        calendar: &Calendar,
        tick: Tick,
    ) -> Result<Vec<Status>, Error> {
        self.validate(jobs, calendar, tick)?;
        if self.pending().is_some_and(|p| p.revision != jobs.revision) {
            return Err(Error::Stale);
        }
        let projected = self.projection(jobs, tick.clock.unix);
        let book = projected.as_ref().unwrap_or(&self.book);
        jobs.rows
            .iter()
            .map(|(key, job)| {
                let row = &book.rows[key];
                let window = job
                    .schedule
                    .check
                    .then(|| calendar.window(job.schedule, tick.clock))
                    .transpose()?;
                let due = !job.blocked
                    && self.active.as_ref().is_none_or(|active| active.key != *key)
                    && window.is_some_and(|w| row.ready(w.latest, tick.clock.unix));
                Ok(Status {
                    target: job.target,
                    enabled: job.schedule.check,
                    automatic: job.schedule.automatic,
                    blocked: job.blocked,
                    ready: self.active.is_none() && due,
                    due,
                    latest: window.map(|w| w.latest),
                    next: window.map(|w| w.next),
                    attempts: row.attempts,
                    last_attempt: row.last_attempt,
                    retry_at: row.retry_at,
                    phase: row.phase,
                })
            })
            .collect()
    }
}
