//! Private scheduler checkpoint. Only Store owns the write path.
use super::*;
use crate::{
    schedule::jobs::raw_snapshot,
    store::{ScheduleFile, Store, StoreError},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const LIMIT: u64 = 128 * 1024;
const VERSION: &[u8] = b"minos-schedule-1\n";
const MARKER: &[u8] = b"minos-schedule-initialized-1\n";

type Result<T> = std::result::Result<T, Error>;

fn storage(_: StoreError) -> Error {
    Error::Storage
}

// Keep serialization private. Authority and boot-local observations are
// intentionally absent even when the checkpoint contains pending work.
#[derive(Serialize, Deserialize)]
#[serde(remote = "Scheduler", deny_unknown_fields)]
struct Disk {
    generation: u64,
    book: Book,
    cursor: Option<Key>,
    active: Option<Active>,
    #[serde(skip)]
    token: Option<Arc<()>>,
}

pub(super) mod map {
    use super::*;
    pub(crate) fn serialize<V: Serialize, S: serde::Serializer>(
        m: &BTreeMap<Key, V>,
        s: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        s.collect_seq(m)
    }
    pub(crate) fn deserialize<'de, V: Deserialize<'de>, D: serde::Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<BTreeMap<Key, V>, D::Error> {
        let entries = Vec::<(Key, V)>::deserialize(d)?;
        if entries.len() > 133 || entries.windows(2).any(|w| w[0].0 >= w[1].0) {
            return Err(serde::de::Error::custom("invalid roster"));
        }
        Ok(entries.into_iter().collect())
    }
}

fn valid_time(t: i64) -> bool {
    jiff::Timestamp::from_second(t).is_ok()
}
fn valid_day(d: i32) -> bool {
    valid_time(i64::from(d) * 86400)
}

impl Row {
    fn valid(&self) -> bool {
        if !valid_time(self.since) || !self.through.is_none_or(valid_day) {
            return false;
        }
        if self.phase == Phase::Idle {
            return self.attempts == 0
                && self.slot.is_none()
                && self.last_attempt.is_none()
                && self.retry_at.is_none();
        }
        let (Some(slot), Some(last)) = (self.slot, self.last_attempt) else {
            return false;
        };
        let nominal = i64::from(slot.day) * 86400;
        let minimum_delay = match self.attempts {
            1 => 0,
            2 => 60,
            3 => 60 + 300,
            _ => return false,
        };
        if self.through != Some(slot.day)
            || !valid_time(slot.unix)
            || !valid_time(last)
            || self.since > slot.unix
            || slot.unix + minimum_delay > last
            || !(nominal - 93600..nominal + 86400 + 93600).contains(&slot.unix)
        {
            return false;
        }
        if self.phase == Phase::Backoff {
            // Delay starts at completion, up to 300s after the grant.
            let delay = if self.attempts == 1 { 60 } else { 300 };
            return self.attempts < 3
                && self.retry_at.is_some_and(|at| {
                    (last + delay..=last + 300 + delay).contains(&at) && valid_time(at)
                });
        }
        self.retry_at.is_none() && (self.phase != Phase::Exhausted || self.attempts == 3)
    }
}

impl Scheduler {
    fn fork(&self) -> Self {
        Self {
            generation: self.generation,
            book: self.book.clone(),
            cursor: self.cursor,
            active: self.active.clone(),
            token: self.token.clone(),
        }
    }

    fn valid(&self) -> bool {
        let b = &self.book;
        if self.generation == 0
            || b.rows.len() > 133
            || b.retired.len() > 133
            || b.retired.keys().any(|key| b.rows.contains_key(key))
            || b.retired
                .values()
                .chain(&b.retired_floor)
                .any(|r| !valid_time(r.since) || !r.through.is_none_or(valid_day))
        {
            return false;
        }
        // Every grant advances both cursor and attempted-day history.
        // Deleted or evicted cursor identities retain that history too.
        let floor = b.retired_floor.and_then(|r| r.through);
        match self.cursor {
            None if floor.is_some()
                || b.rows.values().any(|r| r.through.is_some())
                || b.retired.values().any(|r| r.through.is_some()) =>
            {
                return false
            }
            Some(key) => {
                let day = if let Some(row) = b.rows.get(&key) {
                    row.through
                } else if let Some(old) = b.retired.get(&key) {
                    old.through
                } else {
                    floor
                };
                if day.is_none() {
                    return false;
                }
            }
            _ => {}
        }
        // Each visible settled attempt required a grant and a result.
        // Deleted or edited rows can erase history, so this is a minimum.
        let mut minimum = 0u64;
        for (key, row) in &b.rows {
            if !row.valid() {
                return false;
            }
            minimum += 2 * u64::from(row.attempts) + u64::from(row.phase == Phase::Activated);
            if matches!(row.phase, Phase::Checking | Phase::Activating) {
                if !self.active.as_ref().is_some_and(|a| {
                    a.key == *key && a.pending.activating == (row.phase == Phase::Activating)
                }) {
                    return false;
                }
                // Count this open attempt once below, even if its row
                // has been removed or replaced since admission.
                minimum -= 2;
            }
        }
        if let Some(active) = &self.active {
            let p = active.pending;
            // All settled attempts necessarily predate the pending one.
            minimum += if p.activating { 2 } else { 1 };
            if active.promotion.is_some_and(|(revision, hash)| {
                !p.activating
                    || p.revision != b.revision
                    || revision <= b.revision
                    || hash == b.snapshot
            }) {
                return false;
            }
            if self.cursor != Some(active.key)
                || p.generation < minimum
                || p.generation > self.generation
                || p.revision > b.revision
                || (p.revision == b.revision) != (p.generation == self.generation)
            {
                return false;
            }
            if p.revision == b.revision
                && !b
                    .rows
                    .get(&active.key)
                    .is_some_and(|r| matches!(r.phase, Phase::Checking | Phase::Activating))
            {
                return false;
            }
        }
        self.generation >= minimum
    }

    fn matches_jobs(&self, jobs: &Jobs<'_>) -> Result<()> {
        if self.generation == 0 {
            return Ok(());
        }
        if self.book.revision > jobs.revision
            || (self.book.revision == jobs.revision && self.book.snapshot != jobs.snapshot)
        {
            return Err(Error::Stale);
        }
        if self.book.revision == jobs.revision
            && (self.book.rows.len() != jobs.rows.len()
                || self.book.rows.iter().any(|(key, r)| {
                    jobs.rows.get(key).is_none_or(|job| {
                        r.config != job.config
                            || (r.phase != Phase::Idle && (!job.schedule.check || job.blocked))
                            || (matches!(r.phase, Phase::Activated | Phase::ReviewRequired)
                                && !(job.schedule.automatic
                                    && matches!(job.target, Target::Subscription(_))))
                            || (r.phase == Phase::Activating
                                && (!job.schedule.automatic
                                    || matches!(
                                        job.target,
                                        Target::Update(Component::Geoip | Component::Geosite)
                                    )))
                    })
                }))
        {
            return Err(Error::Storage);
        }
        Ok(())
    }

    fn encode(&self) -> Result<Vec<u8>> {
        if !self.valid() {
            return Err(Error::Storage);
        }
        let mut bytes = VERSION.to_vec();
        Disk::serialize(self, &mut serde_json::Serializer::new(&mut bytes))
            .map_err(|_| Error::Storage)?;
        let checksum = Sha256::digest(&bytes);
        bytes.extend_from_slice(&checksum);
        if bytes.len() as u64 > LIMIT {
            return Err(Error::Storage);
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let (payload, sum) = bytes.split_at(bytes.len().checked_sub(32).ok_or(Error::Storage)?);
        if &Sha256::digest(payload)[..] != sum {
            return Err(Error::Storage);
        }
        let json = payload.strip_prefix(VERSION).ok_or(Error::Storage)?;
        let mut de = serde_json::Deserializer::from_slice(json);
        let s = Disk::deserialize(&mut de).map_err(|_| Error::Storage)?;
        if s.encode()? != bytes {
            return Err(Error::Storage);
        }
        Ok(s)
    }
}

/// A live admission issued only after a successful durable transition.
/// Recheck with Durable::authorize before using the exact original graph.
#[derive(Debug)]
pub struct Permit(Claim);
impl Permit {
    pub fn target_in(&self, jobs: &Jobs<'_>) -> Result<Target> {
        self.0.target_in(jobs)
    }
    pub fn revision(&self) -> u64 {
        self.0.revision()
    }
    pub fn occurrence(&self) -> Occurrence {
        self.0.occurrence()
    }
    pub fn attempt(&self) -> u8 {
        self.0.attempt()
    }
    pub fn automatic(&self) -> bool {
        self.0.automatic()
    }
}

/// Bound to one Store acquisition and one checkpoint lineage. A controller
/// must poll every confirmed configuration before permitting another edit,
/// including during pending work, and recheck time after blocking I/O.
pub struct Durable {
    state: Scheduler,
    lock: Arc<()>,
    checksum: Option<Key>,
    initialized: bool,
}

fn checkpoint(store: &Store) -> Result<(Option<Vec<u8>>, bool)> {
    let marker = store
        .schedule_read(ScheduleFile::Marker, MARKER.len() as u64)
        .map_err(storage)?;
    let bytes = store
        .schedule_read(ScheduleFile::Checkpoint, LIMIT)
        .map_err(storage)?;
    if marker
        .as_deref()
        .is_some_and(|m| m != MARKER || bytes.is_none())
    {
        return Err(Error::Storage);
    }
    Ok((bytes, marker.is_some()))
}

fn fingerprint(bytes: &[u8]) -> Key {
    Sha256::digest(bytes).into()
}

impl Store {
    /// Read only. An absent pair is an uninitialized legacy store. A
    /// checkpoint without a marker can only be an interrupted first write.
    pub fn schedule(&self) -> Result<Durable> {
        self.schedule_source().map_err(storage)?;
        let (bytes, initialized) = checkpoint(self)?;
        let state = if let Some(raw) = &bytes {
            Scheduler::decode(raw)?
        } else {
            Scheduler::default()
        };
        if !initialized && state.generation > 1 {
            return Err(Error::Storage);
        }
        state.matches_jobs(&Jobs::new(&self.load().map_err(storage)?)?)?;
        Ok(Durable {
            state,
            lock: self.schedule_lock().clone(),
            checksum: bytes.as_deref().map(fingerprint),
            initialized,
        })
    }
}

impl Durable {
    pub fn generation(&self) -> u64 {
        self.state.generation()
    }
    pub fn pending(&self) -> Option<Pending> {
        self.state.pending()
    }

    fn check(&self, store: &Store, jobs: &Jobs<'_>) -> Result<()> {
        if !Arc::ptr_eq(&self.lock, store.schedule_lock()) {
            return Err(Error::Stale);
        }
        let (revision, source) = store.schedule_source().map_err(storage)?;
        if jobs.revision != revision {
            return Err(Error::Stale);
        }
        // Current Store encoding is canonical. Legacy encodings may omit
        // defaults, so compare those through the private model instead.
        if source
            .as_deref()
            .is_none_or(|raw| raw_snapshot(raw) != jobs.snapshot)
            && Jobs::new(&store.load().map_err(storage)?)?.snapshot != jobs.snapshot
        {
            return Err(Error::Stale);
        }
        self.checkpoint(store)
    }
    fn checkpoint(&self, store: &Store) -> Result<()> {
        if !Arc::ptr_eq(&self.lock, store.schedule_lock()) {
            return Err(Error::Stale);
        }
        let (bytes, initialized) = checkpoint(store)?;
        if bytes.as_deref().map(fingerprint) != self.checksum || self.initialized != initialized {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn change<T>(
        &mut self,
        store: &mut Store,
        jobs: &Jobs<'_>,
        action: impl FnOnce(&mut Scheduler) -> Result<T>,
    ) -> Result<T> {
        self.check(store, jobs)?;
        let mut next = self.state.fork();
        let decision = action(&mut next)?;
        let changed = next.generation != self.state.generation;
        if !changed && self.initialized {
            return Ok(decision);
        }
        // Settle an interrupted initialization before publishing gen 2.
        if !self.initialized && self.checksum.is_some() {
            store
                .schedule_write(ScheduleFile::Marker, MARKER)
                .map_err(storage)?;
            self.initialized = true;
        }
        if changed {
            let bytes = next.encode()?;
            store
                .schedule_write(ScheduleFile::Checkpoint, &bytes)
                .map_err(storage)?;
            self.checksum = Some(fingerprint(&bytes));
        }
        if !self.initialized {
            store
                .schedule_write(ScheduleFile::Marker, MARKER)
                .map_err(storage)?;
            self.initialized = true;
        }
        self.state = next;
        Ok(decision)
    }
    pub fn poll(
        &mut self,
        store: &mut Store,
        jobs: &Jobs<'_>,
        calendar: &Calendar,
        tick: Tick,
    ) -> Result<Option<Permit>> {
        self.change(store, jobs, |s| {
            s.poll(jobs, calendar, tick).map(|p| p.map(Permit))
        })
    }
    pub fn authorize(
        &self,
        store: &Store,
        jobs: &Jobs<'_>,
        calendar: &Calendar,
        tick: Tick,
        permit: &Permit,
    ) -> Result<()> {
        self.check(store, jobs)?;
        self.state.authorize(jobs, calendar, tick, &permit.0)
    }
    /// Persist the ambiguous phase before external activation. The
    /// controller must bind independent evidence to pending() and the
    /// original job, then revalidate before releasing any side effect.
    pub(crate) fn promote(
        &mut self,
        store: &mut Store,
        jobs: &Jobs<'_>,
        calendar: &Calendar,
        tick: Tick,
        permit: &Permit,
        candidate: &Jobs<'_>,
    ) -> Result<()> {
        self.change(store, jobs, |s| {
            let Target::Subscription(_) = permit.target_in(jobs)? else {
                return Err(Error::Denied);
            };
            s.begin_activation(jobs, calendar, tick, &permit.0)?;
            let active = s.active.as_mut().ok_or(Error::Stale)?;
            let job = jobs.rows.get(&active.key).ok_or(Error::Stale)?;
            if job.blocked
                || candidate.revision <= jobs.revision
                || candidate
                    .rows
                    .get(&active.key)
                    .is_none_or(|j| j.config != job.config)
            {
                return Err(Error::Denied);
            }
            active.promotion = Some((candidate.revision, candidate.snapshot));
            Ok(())
        })
    }

    /// During Store staging the selected slot is pending. The controller
    /// checks that slot separately through its activation authority.
    pub(crate) fn recheck(
        &self,
        store: &Store,
        jobs: &Jobs<'_>,
        calendar: &Calendar,
        tick: Tick,
        permit: &Permit,
    ) -> Result<()> {
        self.checkpoint(store)?;
        self.recheck_clock(jobs, calendar, tick, permit)
    }

    pub(crate) fn recheck_clock(
        &self,
        jobs: &Jobs<'_>,
        calendar: &Calendar,
        tick: Tick,
        permit: &Permit,
    ) -> Result<()> {
        if !self.state.promoting() {
            return Err(Error::Stale);
        }
        self.state.authorize(jobs, calendar, tick, &permit.0)
    }

    /// Only after runtime verification of the currently confirmed document.
    /// Never treat an unrelated later edit or an old activation as success.
    pub(crate) fn settle(
        &mut self,
        store: &mut Store,
        jobs: &Jobs<'_>,
        calendar: &Calendar,
        tick: Tick,
    ) -> Result<()> {
        self.change(store, jobs, |s| {
            s.validate(jobs, calendar, tick)?;
            let active = s.active.as_ref().ok_or(Error::Stale)?;
            let expected = active.promotion.ok_or(Error::Denied)?;
            let job = jobs.rows.get(&active.key).ok_or(Error::Stale)?;
            if job.blocked
                || !job.schedule.automatic
                || !matches!(job.target, Target::Subscription(_))
                || s.book
                    .rows
                    .get(&active.key)
                    .is_none_or(|r| r.config != job.config || r.phase != Phase::Activating)
            {
                return Err(Error::Denied);
            }
            let actual = (jobs.revision, jobs.snapshot);
            let phase = if actual == expected {
                Phase::Activated
            } else if actual == (s.book.revision, s.book.snapshot) {
                Phase::Abandoned
            } else {
                return Err(Error::Stale);
            };
            s.finish(active.key, phase, None)?;
            s.book = s.book.project(jobs, tick.clock.unix);
            Ok(())
        })
    }
    pub fn begin_activation(
        &mut self,
        store: &mut Store,
        jobs: &Jobs<'_>,
        calendar: &Calendar,
        tick: Tick,
        permit: &Permit,
    ) -> Result<()> {
        self.change(store, jobs, |s| {
            s.begin_activation(jobs, calendar, tick, &permit.0)
        })
    }
    pub fn complete(
        &mut self,
        store: &mut Store,
        jobs: &Jobs<'_>,
        calendar: &Calendar,
        tick: Tick,
        permit: &Permit,
        outcome: Outcome,
    ) -> Result<()> {
        self.change(store, jobs, |s| {
            s.complete(jobs, calendar, tick, &permit.0, outcome)
        })
    }
    /// Use pending().generation, which survives subsequent document edits.
    /// The caller independently verifies the external activation outcome.
    pub fn recover(
        &mut self,
        store: &mut Store,
        jobs: &Jobs<'_>,
        calendar: &Calendar,
        tick: Tick,
        generation: u64,
        outcome: Recovery,
    ) -> Result<()> {
        self.change(store, jobs, |s| {
            s.recover(jobs, calendar, tick, generation, outcome)
        })
    }
    pub fn status(
        &self,
        store: &Store,
        jobs: &Jobs<'_>,
        calendar: &Calendar,
        tick: Tick,
    ) -> Result<Vec<Status>> {
        self.check(store, jobs)?;
        self.state.status(jobs, calendar, tick)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn full_checkpoint_fits_even_with_wide_keys_and_timestamps() {
        let mut s = Scheduler {
            generation: u64::MAX,
            ..Scheduler::default()
        };
        s.book.revision = u64::MAX;
        s.book.snapshot = [255; 32];
        let day = -3_000_000;
        let unix = i64::from(day) * 86400;
        let retired = Retired {
            since: unix,
            through: Some(day),
        };
        s.book.retired_floor = Some(retired);
        for i in 100..233 {
            let mut key = [255; 32];
            key[0] = i;
            s.book.rows.insert(
                key,
                Row {
                    config: [255; 32],
                    since: unix,
                    through: Some(day),
                    slot: Some(Occurrence { day, unix }),
                    attempts: 2,
                    last_attempt: Some(unix + 60),
                    phase: Phase::Backoff,
                    retry_at: Some(unix + 600),
                },
            );
            key[1] = 254;
            s.book.retired.insert(key, retired);
        }
        let (&key, row) = s.book.rows.first_key_value().unwrap();
        assert_eq!(row.phase, Phase::Backoff);
        let row = s.book.rows.get_mut(&key).unwrap();
        row.phase = Phase::Activating;
        row.retry_at = None;
        s.cursor = Some(key);
        s.active = Some(Active {
            promotion: None,
            pending: Pending {
                generation: s.generation,
                revision: s.book.revision,
                activating: true,
            },
            key,
            zone: 1,
            monotonic: 1,
            epoch: 1,
        });
        let bytes = s.encode().unwrap();
        eprintln!("maximum roster checkpoint {} bytes", bytes.len());
        let restored = Scheduler::decode(&bytes).unwrap();
        assert!(restored.pending().unwrap().activating);
        assert!(restored.token.is_none());
        assert_eq!(restored.book.rows.len(), 133);
        assert_eq!(restored.book.retired.len(), 133);
    }
}
