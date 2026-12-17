//! Exclusive, single-controller store. Each immutable slot contains an entire
//! private Document. One atomic state record selects both current and fallback.
//!
//! The first open of an old four-field selector pins its validated confirmed
//! bytes. There is no earlier integrity evidence for that first migration.
//! Previous binaries reject the upgraded selector. A digest detects a changed
//! slot but cannot authenticate a replacement or replay of the entire store.
pub(crate) mod trial;
use crate::{model::Document, private::MAX_DOCUMENT};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
};

#[derive(Debug, PartialEq, Eq)]
pub enum StoreError {
    Conflict,
    Busy,
    /// Confirmation or rollback is durable, but obsolete files may remain.
    /// Keep the published runtime selection and reread it before retrying.
    CleanupAfterCommit,
    Unsafe,
    Invalid,
    TooLarge,
    Io,
}
type Result<T> = std::result::Result<T, StoreError>;
impl From<io::Error> for StoreError {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

const STATE: &str = "state";
const TEMP: &str = "writing";
const SLOTS: [&str; 2] = ["generation-a", "generation-b"];

// Revision zero is the implicit factory configuration. The high water mark
// survives rollback and is reserved durably before any new slot is written.
#[derive(Default, Serialize, Deserialize, Clone, Copy, PartialEq)]
#[serde(deny_unknown_fields)]
struct State {
    format: Format,
    sha256: [u8; 32],
    confirmed: u64,
    slot: bool,
    high: u64,
    pending: bool,
}
#[derive(Default, Serialize, Deserialize, Clone, Copy, PartialEq)]
enum Format {
    #[default]
    #[serde(rename = "sha256")]
    Sha256,
    #[serde(rename = "trial_v1")]
    TrialV1(trial::Anchor),
}

// Keep the old grammar separate. A missing, malformed or null digest in
// a marked record must never be treated as a migration request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Legacy {
    confirmed: u64,
    slot: bool,
    high: u64,
    pending: bool,
}

fn digest(bytes: Option<&[u8]>) -> [u8; 32] {
    // Revision zero has no file.
    bytes.map_or([0; 32], |b| Sha256::digest(b).into())
}

/// Exact bytes written by the first controller open. A rolled-back edit
/// still consumes a revision and can never qualify as a clean installation.
pub(crate) fn factory_state(bytes: &[u8]) -> bool {
    serde_json::to_vec(&State::default()).is_ok_and(|initial| initial == bytes)
}

impl State {
    fn current(self) -> u64 {
        if self.pending {
            self.high
        } else {
            self.confirmed
        }
    }
    fn active_slot(self) -> bool {
        self.slot ^ self.pending
    }
}

pub struct Store {
    origin: Result<Option<(crate::rescue::authority::Grant, crate::model::Resolver)>>,
    root: PathBuf,
    directory: File,
    uid: u32,
    state: State,
    poisoned: bool,
    schedule_lock: std::sync::Arc<()>,
    pub(crate) geo_pending: Option<u64>,
}

impl Drop for Store {
    fn drop(&mut self) {
        // A concurrent fork may briefly retain the descriptor until exec.
        let _ = self.directory.unlock();
    }
}

pub(crate) enum ScheduleFile {
    Checkpoint,
    Marker,
}
impl ScheduleFile {
    fn name(self) -> &'static str {
        match self {
            Self::Checkpoint => "schedule",
            Self::Marker => "schedule-init",
        }
    }
}

impl Store {
    pub(crate) fn schedule_lock(&self) -> &std::sync::Arc<()> {
        &self.schedule_lock
    }
    pub(crate) fn schedule_read(&self, file: ScheduleFile, limit: u64) -> Result<Option<Vec<u8>>> {
        let name = file.name();
        if self.exists(name)? {
            self.read(name, limit).map(Some)
        } else {
            Ok(None)
        }
    }
    pub(crate) fn schedule_write(&mut self, file: ScheduleFile, bytes: &[u8]) -> Result<()> {
        if self.poisoned {
            return Err(StoreError::Io);
        }
        self.check_confirmed()?;
        self.replace(file.name(), bytes)
    }

    /// Check the locked directory and confirmed selection on disk as well
    /// as the controller's in-memory view. Never schedule a staged graph.
    pub(crate) fn check_confirmed(&self) -> Result<()> {
        self.check_selection()?;
        if self.state.pending {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    /// Revalidate the locked selection before a service crosses the
    /// runtime boundary. A pending generation is not a confirmation.
    pub(crate) fn check_selection(&self) -> Result<()> {
        self.check_locked()?;
        self.ordinary()
    }
    fn ordinary(&self) -> Result<()> {
        if self.state.format != Format::Sha256 {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }
    fn check_locked(&self) -> Result<()> {
        if self.poisoned {
            return Err(StoreError::Io);
        }
        let m = fs::symlink_metadata(&self.root)?;
        let locked = self.directory.metadata()?;
        if !m.is_dir()
            || m.uid() != self.uid
            || m.mode() & 0o7777 != 0o700
            || m.ino() != locked.ino()
            || m.dev() != locked.dev()
        {
            return Err(StoreError::Unsafe);
        }
        let raw = self.read(STATE, 1024)?;
        let state: State = serde_json::from_slice(&raw).map_err(|_| StoreError::Invalid)?;
        state.check_anchor(&raw)?;
        if state != self.state {
            return Err(StoreError::Conflict);
        }
        // While a trial is live, load() returns the staged document. Pin
        // the old source independently on both sides of runtime activation.
        if state.pending {
            self.confirmed_bytes()?;
        }
        Ok(())
    }
    // The standalone guest has exactly one commissioned selection. Do not
    // migrate a DNS operation to a pending document or another revision.
    #[cfg(feature = "isolated-rescue")]
    pub(crate) fn dns_record(&self) -> Result<Option<Vec<u8>>> {
        self.check_confirmed()?;
        if self.state.confirmed != 0 {
            return Err(StoreError::Conflict);
        }
        if self.exists("dns-transfer-v1")? {
            self.read("dns-transfer-v1", 1024 * 1024).map(Some)
        } else {
            Ok(None)
        }
    }
    #[cfg(feature = "isolated-rescue")]
    pub(crate) fn dns_publish(&mut self, bytes: &[u8]) -> Result<()> {
        self.check_confirmed()?;
        if self.state.confirmed != 0 || bytes.len() > 1024 * 1024 {
            return Err(StoreError::Conflict);
        }
        self.replace("dns-transfer-v1", bytes)
    }
    pub(crate) fn geo_root(&self) -> Result<(&Path, &File, u32)> {
        self.check_confirmed()?;
        Ok((&self.root, &self.directory, self.uid))
    }
    pub(crate) fn geo_record(&self) -> Result<Option<Vec<u8>>> {
        self.check_confirmed()?;
        if self.exists("geo-state")? {
            self.read("geo-state", 8192).map(Some)
        } else {
            Ok(None)
        }
    }
    pub(crate) fn geo_publish(&mut self, bytes: &[u8]) -> Result<()> {
        self.check_confirmed()?;
        self.replace("geo-state", bytes)
    }
    pub(crate) fn schedule_source(&self) -> Result<(u64, Option<Vec<u8>>)> {
        self.check_confirmed()?;
        Ok((self.state.confirmed, self.confirmed_bytes()?))
    }

    /// Acquire until drop. Only a new controller can recover an interrupted apply.
    pub fn open(root: &Path) -> Result<Self> {
        if root.as_os_str() != "/etc/minos" {
            return Err(StoreError::Unsafe);
        }
        Self::acquire(root, 0)
    }

    /// Native Linux scratch directories for the integration harness.
    #[cfg(any(test, debug_assertions))]
    pub fn open_for_test(root: &Path) -> Result<Self> {
        if !root.starts_with("/tmp") || root == Path::new("/tmp") {
            return Err(StoreError::Unsafe);
        }
        Self::acquire(root, fs::metadata("/proc/self")?.uid())
    }

    fn acquire(root: &Path, uid: u32) -> Result<Self> {
        if root.components().collect::<PathBuf>().as_os_str() != root.as_os_str()
            || root.file_name().is_none()
        {
            return Err(StoreError::Unsafe);
        }
        let parent = root.parent().ok_or(StoreError::Unsafe)?;
        let mut path = PathBuf::new();
        for part in parent.components() {
            if !matches!(part, Component::RootDir | Component::Normal(_)) {
                return Err(StoreError::Unsafe);
            }
            path.push(part);
            let m = fs::symlink_metadata(&path)?;
            if !m.is_dir()
                || (m.uid() != uid && m.uid() != 0)
                || (m.mode() & 0o022 != 0 && !(path == Path::new("/tmp") && m.mode() & 0o1000 != 0))
            {
                return Err(StoreError::Unsafe);
            }
        }
        match fs::DirBuilder::new().mode(0o700).create(root) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        let m = fs::symlink_metadata(root)?;
        if !m.is_dir() || m.uid() != uid || m.mode() & 0o7777 != 0o700 {
            return Err(StoreError::Unsafe);
        }
        // Trusted, non-writable ancestors and owner-only directory prevent
        // unprivileged replacement between metadata checks and opens.
        let directory = File::open(root)?;
        directory.try_lock().map_err(|e| match e {
            fs::TryLockError::WouldBlock => StoreError::Busy,
            fs::TryLockError::Error(_) => StoreError::Io,
        })?;
        // Ensure Drop unlocks even if the first durability barrier fails.
        let mut s = Self {
            origin: crate::rescue::authority::Grant::factory(root, uid)
                .map_err(|_| StoreError::Invalid),
            root: root.into(),
            directory,
            uid,
            state: State::default(),
            poisoned: false,
            schedule_lock: std::sync::Arc::new(()),
            geo_pending: None,
        };
        #[cfg(test)]
        if CUT.get() > 0 {
            INHERITED.set(Some(s.directory.try_clone().unwrap()));
        }
        sync(&File::open(parent)?)?;
        // Settle a previous process's rename before deleting any old generation.
        sync(&s.directory)?;
        let mut initialize = false;
        if s.exists(STATE)? {
            let bytes = s.read(STATE, 1024)?;
            if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
                return Err(StoreError::Invalid);
            }
            let mut state = match serde_json::from_slice::<State>(&bytes) {
                Ok(state) => state,
                Err(_) => {
                    let old: Legacy =
                        serde_json::from_slice(&bytes).map_err(|_| StoreError::Invalid)?;
                    initialize = true;
                    State {
                        confirmed: old.confirmed,
                        slot: old.slot,
                        high: old.high,
                        pending: old.pending,
                        ..State::default()
                    }
                }
            };
            if state.confirmed > state.high || (state.pending && state.confirmed == state.high) {
                return Err(StoreError::Invalid);
            }
            state.check_anchor(&bytes)?;
            let slot = s.slot_bytes(state.confirmed, state.slot)?;
            let hash = digest(slot.as_deref());
            if !initialize && hash != state.sha256 {
                return Err(StoreError::Invalid);
            }
            document(state.confirmed, slot.as_deref())?;
            state.sha256 = hash;
            s.state = state;
        } else {
            if s.exists(SLOTS[0])? || s.exists(SLOTS[1])? {
                return Err(StoreError::Invalid);
            }
            initialize = true;
        }
        if s.state.format != Format::Sha256 {
            let trial = s.trial()?.ok_or(StoreError::Invalid)?;
            s.remove(TEMP)?;
            if s.state.pending {
                // A restart never commits a trial. Keep the candidate and
                // manifest binding until external recovery is verified.
                s.select_trial(&trial, false, || true)?;
            }
            return Ok(s);
        }
        s.remove(TEMP)?;
        // A pending legacy record is upgraded by rollback in one publication.
        if initialize && !s.state.pending {
            s.publish(s.state)?;
        }
        if s.state.pending {
            s.rollback(s.state.high)?;
        } else {
            s.cleanup()?;
        }
        Ok(s)
    }

    fn exists(&self, name: &str) -> Result<bool> {
        match fs::symlink_metadata(self.root.join(name)) {
            Ok(m)
                if m.is_file()
                    && m.uid() == self.uid
                    && m.nlink() == 1
                    && m.mode() & 0o7777 == 0o600 =>
            {
                Ok(true)
            }
            Ok(_) => Err(StoreError::Unsafe),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn read(&self, name: &str, max: u64) -> Result<Vec<u8>> {
        if !self.exists(name)? {
            return Err(StoreError::Invalid);
        }
        let mut bytes = Vec::new();
        File::open(self.root.join(name))?
            .take(max + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > max {
            return Err(StoreError::TooLarge);
        }
        Ok(bytes)
    }

    fn remove(&self, name: &str) -> Result<()> {
        if self.exists(name)? {
            fs::remove_file(self.root.join(name))?;
            sync(&self.directory)?;
        }
        Ok(())
    }

    fn cleanup(&self) -> Result<()> {
        self.remove(SLOTS[usize::from(!self.state.slot)])?;
        if self.state.confirmed == 0 {
            self.remove(SLOTS[self.state.slot as usize])?;
        }
        Ok(())
    }

    fn replace(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        // If a write or barrier fails its outcome may be unknown. Require recovery
        // under a fresh lock before permitting another operation.
        self.poisoned = true;
        self.exists(name)?;
        let temp = self.root.join(TEMP);
        let mut out = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temp)?;
        self.exists(TEMP)?;
        out.write_all(bytes)?;
        sync(&out)?;
        fs::rename(temp, self.root.join(name))?;
        checkpoint();
        sync(&self.directory)?;
        self.poisoned = false;
        Ok(())
    }

    fn publish(&mut self, state: State) -> Result<()> {
        let bytes = serde_json::to_vec(&state).map_err(|_| StoreError::Invalid)?;
        self.replace(STATE, &bytes)?;
        self.state = state;
        Ok(())
    }

    fn slot_bytes(&self, revision: u64, slot: bool) -> Result<Option<Vec<u8>>> {
        if revision == 0 {
            return Ok(None);
        }
        self.read(SLOTS[slot as usize], MAX_DOCUMENT).map(Some)
    }

    fn confirmed_bytes(&self) -> Result<Option<Vec<u8>>> {
        let bytes = self.slot_bytes(self.state.confirmed, self.state.slot)?;
        if digest(bytes.as_deref()) != self.state.sha256 {
            return Err(StoreError::Invalid);
        }
        Ok(bytes)
    }

    /// Verify the same locked selector and exact file bytes while runtime
    /// code borrows it. A staged source also requires the pinned fallback.
    pub(crate) fn check_activation(&self, pending: Option<[u8; 32]>) -> Result<()> {
        if self.state.pending != pending.is_some() {
            return Err(StoreError::Conflict);
        }
        self.check_selection()?;
        if let Some(expected) = pending {
            let bytes = self.slot_bytes(self.state.high, self.state.active_slot())?;
            if digest(bytes.as_deref()) != expected {
                return Err(StoreError::Invalid);
            }
        } else {
            self.confirmed_bytes()?;
        }
        Ok(())
    }

    pub(crate) fn confirmed_disarm(&self, revision: u64) -> bool {
        self.check_confirmed().is_ok()
            && revision != 0
            && self.state.confirmed == revision
            && self
                .load()
                .is_ok_and(|d| d.revision == revision && !d.kill_switch)
    }
    pub(crate) fn origin_fault(&self) -> Option<crate::service::ActivationBlocker> {
        use crate::service::ActivationBlocker::{Configuration, Ownership};
        if self.state.current() != 0 {
            return None;
        }
        let pinned = match self.origin.as_ref() {
            Ok(pinned) => pinned,
            Err(_) => return Some(Configuration),
        };
        let observed = match crate::rescue::authority::Grant::factory(&self.root, self.uid) {
            Ok(observed) => observed,
            Err(_) => return Some(Ownership),
        };
        match (pinned, observed) {
            (None, None) => None,
            (Some((before, _)), Some((after, _))) if *before == after => None,
            _ => Some(Ownership),
        }
    }

    pub(crate) fn owns_grant(&self, grant: crate::rescue::authority::Grant) -> bool {
        matches!(&self.origin, Ok(Some((pinned,_))) if *pinned == grant)
    }

    pub(crate) fn had_grant(&self) -> bool {
        matches!(&self.origin, Ok(Some(_)))
    }

    // Only the implicit revision uses the owner-approved factory resolver.
    // Once confirmed, a normal slot authenticates its own DNS selection.
    fn selected(&self, revision: u64, bytes: Option<&[u8]>) -> Result<Document> {
        let mut doc = document(revision, bytes)?;
        if revision == 0 {
            let initial = self.origin.as_ref().map_err(|_| StoreError::Invalid)?;
            let current = crate::rescue::authority::Grant::factory(&self.root, self.uid)
                .map_err(|_| StoreError::Unsafe)?;
            if initial.is_none() && current.is_some() {
                return Err(StoreError::Unsafe);
            }
            if let Some((pinned, resolver)) = initial {
                if !matches!(current,Some((grant,_)) if grant == *pinned) {
                    return Err(StoreError::Unsafe);
                }
                doc.dns[0].resolver = resolver.clone();
                doc.validate().map_err(|_| StoreError::Invalid)?;
            }
        }
        Ok(doc)
    }

    pub fn load(&self) -> Result<Document> {
        if self.poisoned {
            return Err(StoreError::Io);
        }
        if self.state.format != Format::Sha256 {
            return self.trial_document();
        }
        let bytes = if self.state.pending {
            self.slot_bytes(self.state.high, self.state.active_slot())?
        } else {
            self.confirmed_bytes()?
        };
        self.selected(self.state.current(), bytes.as_deref())
    }

    /// Refresh admission must reject any pending operation and compare the
    /// entire private source, including keys masked by ordinary serialization.
    pub(crate) fn refresh_next(&self, source: &Document) -> Result<Option<u64>> {
        self.ordinary()?;
        if self.state.pending || self.state.confirmed != source.revision {
            return Err(StoreError::Conflict);
        }
        source.validate().map_err(|_| StoreError::Invalid)?;
        let current = self.load()?;
        if encode(&current)? != encode(source)? {
            return Err(StoreError::Conflict);
        }
        Ok(self.state.high.checked_add(1))
    }

    pub fn stage(&mut self, candidate: Document, expected_revision: u64) -> Result<u64> {
        self.stage_candidate(candidate, expected_revision, trial::Mode::Edit, || true)
    }

    pub(crate) fn stage_reviewed(
        &mut self,
        candidate: Document,
        expected_revision: u64,
        admit: impl FnOnce() -> bool,
    ) -> Result<u64> {
        self.stage_candidate(candidate, expected_revision, trial::Mode::Edit, admit)
    }

    pub(crate) fn stage_refresh(
        &mut self,
        candidate: Document,
        expected_revision: u64,
        admit: impl FnOnce() -> bool,
    ) -> Result<u64> {
        self.stage_candidate(candidate, expected_revision, trial::Mode::Refresh, admit)
    }

    fn stage_candidate(
        &mut self,
        mut candidate: Document,
        expected_revision: u64,
        mode: trial::Mode,
        admit: impl FnOnce() -> bool,
    ) -> Result<u64> {
        if self.poisoned {
            return Err(StoreError::Io);
        }
        self.ordinary()?;
        if self.state.current() != expected_revision {
            return Err(StoreError::Conflict);
        }
        if self.state.pending {
            return Err(StoreError::Busy);
        }
        let current = self.load()?;
        let high = self.state.high.checked_add(1).ok_or(StoreError::Invalid)?;
        candidate.revision = high;
        candidate.validate().map_err(|_| StoreError::Invalid)?;
        if !crate::subscription::valid_node_ids(
            &current,
            &candidate,
            matches!(mode, trial::Mode::Refresh),
        ) {
            return Err(StoreError::Invalid);
        }
        let bytes = encode(&candidate)?;
        let pending = State {
            high,
            pending: true,
            ..self.state
        }
        .for_mode(mode, &bytes)?;
        // Last lease/deadline check before the first durable mutation.
        // Once started, finish the existing crash-safe write sequence.
        if !admit() {
            return Err(StoreError::Conflict);
        }
        self.publish(State { high, ..self.state })?;
        self.replace(SLOTS[usize::from(!self.state.slot)], &bytes)?;
        self.publish(pending)?;
        Ok(high)
    }

    /// Persist the pending selection. On [StoreError::CleanupAfterCommit]
    /// keep the confirmed policy active. For uncertain I/O failures reopen
    /// and inspect the active revision before retrying. Keep protection
    /// active if recovery fails.
    pub fn confirm(&mut self, revision: u64) -> Result<()> {
        self.finish(revision, true)
    }

    /// Restore the previous confirmation. On [StoreError::CleanupAfterCommit]
    /// keep the restored policy active. Reconcile uncertain I/O failures
    /// as for [Self::confirm].
    pub fn rollback(&mut self, revision: u64) -> Result<()> {
        self.finish(revision, false)
    }

    fn finish(&mut self, revision: u64, confirm: bool) -> Result<()> {
        self.ordinary()?;
        if self.poisoned {
            return Err(StoreError::Io);
        }
        let mut state = self.state;
        if !state.pending || revision != state.high {
            return Err(StoreError::Conflict);
        }
        if confirm {
            state.slot = !state.slot;
            state.confirmed = revision;
        }
        state.pending = false;
        let bytes = if confirm {
            let bytes = self.slot_bytes(state.confirmed, state.slot)?;
            state.sha256 = digest(bytes.as_deref());
            bytes
        } else {
            self.confirmed_bytes()?
        };
        document(state.confirmed, bytes.as_deref())?;
        self.publish(state)?;
        self.cleanup().map_err(|_| StoreError::CleanupAfterCommit)
    }
}

fn document(revision: u64, bytes: Option<&[u8]>) -> Result<Document> {
    if revision == 0 {
        return Ok(Document::default());
    }
    let doc: Document = serde_json::from_slice(bytes.ok_or(StoreError::Invalid)?)
        .map_err(|_| StoreError::Invalid)?;
    if doc.revision != revision {
        return Err(StoreError::Invalid);
    }
    doc.validate().map_err(|_| StoreError::Invalid)?;
    Ok(doc)
}

pub(crate) fn sync(file: &File) -> Result<()> {
    file.sync_all()?;
    checkpoint();
    Ok(())
}

#[cfg(test)]
thread_local! {
    pub(crate) static CUT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static INHERITED: std::cell::Cell<Option<File>> = const { std::cell::Cell::new(None) };
}
fn checkpoint() {
    #[cfg(test)]
    if CUT.get() > 0 {
        CUT.set(CUT.get() - 1);
        assert_ne!(CUT.get(), 0, "interrupted");
    }
}

fn encode(doc: &Document) -> Result<Vec<u8>> {
    let bytes = crate::private::encode(doc).map_err(|_| StoreError::Invalid)?;
    if bytes.len() as u64 > MAX_DOCUMENT {
        return Err(StoreError::TooLarge);
    }
    Ok(bytes)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    #[test]
    fn rejects_wrong_owner() {
        let tmp = PathBuf::from(format!("/tmp/minos-owner-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&tmp).unwrap();
        let wrong = fs::metadata(&tmp).unwrap().uid() ^ 1;
        assert!(Store::acquire(&tmp, wrong).is_err());
        fs::remove_dir(&tmp).unwrap();
    }

    #[test]
    fn schedule_source_refuses_even_a_reformatted_confirmed_slot() {
        let path = PathBuf::from(format!("/tmp/minos-schedule-source-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let mut store = Store::open_for_test(&path).unwrap();
        assert_eq!(store.schedule_source().unwrap(), (0, None));
        store.stage(Document::default(), 0).unwrap();
        store.confirm(1).unwrap();
        let (revision, slot) = store.schedule_source().unwrap();
        assert_eq!(revision, 1);
        let mut bytes = slot.unwrap();
        bytes.push(b' ');
        fs::write(path.join(SLOTS[1]), bytes).unwrap();
        assert_eq!(store.schedule_source(), Err(StoreError::Invalid));
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn schedule_crash_boundaries() {
        use crate::{
            model::{Component, Route, Schedule, Update, UpdateSource, Weekday},
            schedule::{Calendar, Clock, Jobs, Outcome, Recovery, Tick, Zone},
        };
        let calendar = Calendar::new(1, Zone::Posix("UTC0")).unwrap();
        let now = Tick {
            epoch: 1,
            clock: Clock {
                unix: 0,
                monotonic: 2,
                synced_at: Some(1),
                zone_at: Some(1),
                zone_generation: 1,
            },
        };
        let mut d = Document::default();
        d.updates.push(Update {
            component: Component::Minos,
            schedule: Schedule {
                weekday: Weekday::Daily,
                check: true,
                automatic: true,
                hour: 0,
                minute: 0,
                route: Route::Direct,
            },
            source: UpdateSource::SignedPackage,
        });
        for action in 0..4 {
            // File sync, atomic rename, directory sync, plus the same
            // sequence for the initialization marker on first publish.
            for cut in 1..=if action == 0 { 6 } else { 3 } {
                let root = PathBuf::from(format!(
                    "/tmp/minos-schedule-cut-{}-{action}-{cut}",
                    std::process::id()
                ));
                fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
                let mut store = Store::open_for_test(&root).unwrap();
                store.stage(d.clone(), 0).unwrap();
                store.confirm(1).unwrap();
                let doc = store.load().unwrap();
                let j = Jobs::new(&doc).unwrap();
                let mut r = store.schedule().unwrap();
                let permit =
                    (action > 0).then(|| r.poll(&mut store, &j, &calendar, now).unwrap().unwrap());
                if action == 3 {
                    r.begin_activation(&mut store, &j, &calendar, now, permit.as_ref().unwrap())
                        .unwrap();
                }
                CUT.set(cut);
                let result = catch_unwind(AssertUnwindSafe(|| match action {
                    0 => {
                        r.poll(&mut store, &j, &calendar, now).unwrap();
                    }
                    1 => r
                        .begin_activation(&mut store, &j, &calendar, now, permit.as_ref().unwrap())
                        .unwrap(),
                    2 => r
                        .complete(
                            &mut store,
                            &j,
                            &calendar,
                            now,
                            permit.as_ref().unwrap(),
                            Outcome::Success,
                        )
                        .unwrap(),
                    _ => r
                        .recover(
                            &mut store,
                            &j,
                            &calendar,
                            now,
                            r.pending().unwrap().generation,
                            Recovery::Applied,
                        )
                        .unwrap(),
                }));
                assert!(result.is_err());
                assert_eq!(CUT.get(), 0);
                assert!(store.schedule().is_err());
                assert!(r.poll(&mut store, &j, &calendar, now).is_err());
                drop(store);
                let mut store = Store::open_for_test(&root).unwrap();
                let mut r = store.schedule().unwrap();
                if action == 0 && cut == 1 {
                    assert_eq!(r.generation(), 0);
                    assert!(r.poll(&mut store, &j, &calendar, now).unwrap().is_some());
                } else {
                    assert!(r.poll(&mut store, &j, &calendar, now).unwrap().is_none());
                    if action >= 2 && cut >= 2 {
                        assert!(r.pending().is_none());
                    } else {
                        let p = r.pending().unwrap();
                        assert_eq!(p.activating, (action == 1 && cut >= 2) || action == 3);
                        r.recover(
                            &mut store,
                            &j,
                            &calendar,
                            now,
                            p.generation,
                            if p.activating {
                                Recovery::NotApplied
                            } else {
                                Recovery::AbandonCheck
                            },
                        )
                        .unwrap();
                    }
                }
                drop(store);
                let mut store = Store::open_for_test(&root).unwrap();
                assert!(store
                    .schedule()
                    .unwrap()
                    .poll(&mut store, &j, &calendar, now)
                    .unwrap()
                    .is_none());
                drop(store);
                fs::remove_dir_all(&root).unwrap();
            }
        }
    }

    #[test]
    fn fresh_start_interruption() {
        for cut in 1..16 {
            let parent = PathBuf::from(format!("/tmp/minos-init-{}-{cut}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
            let root = parent.join("store");
            CUT.set(cut);
            let completed = catch_unwind(|| Store::open_for_test(&root).unwrap()).is_ok();
            assert_eq!(completed, CUT.get() != 0);
            CUT.set(0);
            // Model a forked child retaining the locked descriptor across recovery.
            let _inherited = INHERITED.take().unwrap();
            let s = Store::open_for_test(&root).unwrap();
            assert_eq!(s.load().unwrap().revision, 0);
            drop(s);
            fs::remove_dir_all(&parent).unwrap();
            if completed {
                return;
            }
        }
        panic!("initialization did not complete");
    }

    #[test]
    fn interrupted_refresh_keeps_the_private_confirmed_graph() {
        use crate::{
            model::{Route, Schedule, Subscription, Weekday},
            subscription::Approval,
        };
        let body=b"vless://12345678-1234-1234-1234-123456789abc@host.invalid:443?security=reality&type=tcp&encryption=none&flow=xtls-rprx-vision&sni=front.invalid&fp=chrome&pbk=hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo&sid=01af";
        for cut in 1..16 {
            let path = PathBuf::from(format!(
                "/tmp/minos-refresh-cut-{}-{cut}",
                std::process::id()
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            let mut store = Store::open_for_test(&path).unwrap();
            let mut doc = Document::default();
            doc.subscriptions.push(Subscription {
                id: "target".into(),
                url: "https://private.invalid/feed".into(),
                user_agent: None,
                hwid: None,
                filter_mode: 0,
                include: vec![],
                exclude: vec![],
                schedule: Schedule {
                    weekday: Weekday::Daily,
                    hour: 0,
                    minute: 0,
                    check: true,
                    automatic: true,
                    route: Route::Direct,
                },
            });
            let r = store.stage(doc, 0).unwrap();
            store.confirm(r).unwrap();
            let source = store.load().unwrap();
            let pending = store.preview_refresh(&source, "target", body).unwrap();
            CUT.set(cut);
            let completed = catch_unwind(AssertUnwindSafe(|| {
                pending
                    .stage(
                        &mut store,
                        Approval::Automatic {
                            source_verified: true,
                            accepted_insecure: &[],
                        },
                        |_| true,
                    )
                    .unwrap()
                    .unwrap();
            }))
            .is_ok();
            assert_eq!(completed, CUT.get() != 0);
            CUT.set(0);
            drop(store);
            let reopened = Store::open_for_test(&path).unwrap();
            assert!(encode(&reopened.load().unwrap()).unwrap() == encode(&source).unwrap());
            drop(reopened);
            fs::remove_dir_all(path).unwrap();
            if completed {
                return;
            }
        }
        panic!("refresh did not complete");
    }

    #[test]
    fn interruption_at_every_sync_and_rename() {
        for action in ["confirm", "rollback", "recover"] {
            for cut in 1..50 {
                let root = PathBuf::from(format!(
                    "/tmp/minos-cut-{}-{action}-{cut}",
                    std::process::id()
                ));
                fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
                let mut s = Store::open_for_test(&root).unwrap();
                let mut d = Document {
                    kill_switch: false,
                    ..Document::default()
                };
                d.health.probe = Some("https://old.test".into());
                let old = s.stage(d.clone(), 0).unwrap();
                s.confirm(old).unwrap();
                d.kill_switch = true;
                d.health.probe = Some("https://new.test".into());
                let mut issued = None;
                CUT.set(cut);
                let completed = catch_unwind(AssertUnwindSafe(|| {
                    let new = s.stage(d, old).unwrap();
                    issued = Some(new);
                    match action {
                        "confirm" => s.confirm(new).unwrap(),
                        "rollback" => s.rollback(new).unwrap(),
                        _ => {
                            drop(s);
                            Store::open_for_test(&root).unwrap();
                        }
                    }
                }))
                .is_ok();
                assert_eq!(completed, CUT.get() != 0);
                CUT.set(0);
                let mut s = Store::open_for_test(&root).unwrap();
                let d = s.load().unwrap();
                if d.revision == old {
                    assert!(!d.kill_switch && d.health.probe.unwrap().0 == "https://old.test");
                } else {
                    assert_eq!(action, "confirm");
                    assert!(d.kill_switch && d.health.probe.unwrap().0 == "https://new.test");
                }
                let next = s.stage(Document::default(), d.revision).unwrap();
                if let Some(stale) = issued {
                    assert!(next > stale);
                    assert!(s.confirm(stale).is_err());
                }
                drop(s);
                fs::remove_dir_all(&root).unwrap();
                if completed {
                    break;
                }
                assert!(cut < 49);
            }
        }
    }
}
