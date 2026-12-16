//! Exclusive, single-controller store. Each immutable slot contains an entire
//! private Document. One atomic state record selects both current and fallback.
use crate::model::{Auth, Document, NodeSettings, Resolver};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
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

const MAX_DOCUMENT: u64 = 8 * 1024 * 1024;
const STATE: &str = "state";
const TEMP: &str = "writing";
const SLOTS: [&str; 2] = ["generation-a", "generation-b"];

// Revision zero is the implicit factory configuration. The high water mark
// survives rollback and is reserved durably before any new slot is written.
#[derive(Default, Serialize, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
struct State {
    confirmed: u64,
    slot: bool,
    high: u64,
    pending: bool,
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
    root: PathBuf,
    directory: File,
    uid: u32,
    state: State,
    poisoned: bool,
}

impl Drop for Store {
    fn drop(&mut self) {
        // A concurrent fork may briefly retain the descriptor until exec.
        let _ = self.directory.unlock();
    }
}

impl Store {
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
            root: root.into(),
            directory,
            uid,
            state: State::default(),
            poisoned: false,
        };
        #[cfg(test)]
        if CUT.get() > 0 {
            INHERITED.set(Some(s.directory.try_clone().unwrap()));
        }
        sync(&File::open(parent)?)?;
        // Settle a previous process's rename before deleting any old generation.
        sync(&s.directory)?;
        s.remove(TEMP)?;
        if s.exists(STATE)? {
            let state: State =
                serde_json::from_slice(&s.read(STATE, 1024)?).map_err(|_| StoreError::Invalid)?;
            if state.confirmed > state.high || (state.pending && state.confirmed == state.high) {
                return Err(StoreError::Invalid);
            }
            s.state = state;
        } else {
            if s.exists(SLOTS[0])? || s.exists(SLOTS[1])? {
                return Err(StoreError::Invalid);
            }
            s.publish(State::default())?;
        }
        s.document(s.state.confirmed, s.state.slot)?;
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

    fn document(&self, revision: u64, slot: bool) -> Result<Document> {
        if revision == 0 {
            return Ok(Document::default());
        }
        let bytes = self.read(SLOTS[slot as usize], MAX_DOCUMENT)?;
        let doc: Document = serde_json::from_slice(&bytes).map_err(|_| StoreError::Invalid)?;
        if doc.revision != revision {
            return Err(StoreError::Invalid);
        }
        doc.validate().map_err(|_| StoreError::Invalid)?;
        Ok(doc)
    }

    pub(crate) fn confirmed_disarm(&self, revision: u64) -> bool {
        !self.state.pending
            && revision != 0
            && self.state.confirmed == revision
            && self
                .load()
                .is_ok_and(|d| d.revision == revision && !d.kill_switch)
    }
    pub fn load(&self) -> Result<Document> {
        if self.poisoned {
            return Err(StoreError::Io);
        }
        self.document(self.state.current(), self.state.active_slot())
    }

    pub fn stage(&mut self, mut candidate: Document, expected_revision: u64) -> Result<u64> {
        if self.poisoned {
            return Err(StoreError::Io);
        }
        if self.state.current() != expected_revision {
            return Err(StoreError::Conflict);
        }
        if self.state.pending {
            return Err(StoreError::Busy);
        }
        self.load()?;
        let high = self.state.high.checked_add(1).ok_or(StoreError::Invalid)?;
        candidate.revision = high;
        candidate.validate().map_err(|_| StoreError::Invalid)?;
        let bytes = encode(&candidate)?;
        self.publish(State { high, ..self.state })?;
        self.replace(SLOTS[usize::from(!self.state.slot)], &bytes)?;
        self.publish(State {
            pending: true,
            ..self.state
        })?;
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
        self.document(state.confirmed, state.slot)?;
        self.publish(state)?;
        self.cleanup().map_err(|_| StoreError::CleanupAfterCommit)
    }
}

fn sync(file: &File) -> Result<()> {
    file.sync_all()?;
    checkpoint();
    Ok(())
}

#[cfg(test)]
thread_local! {
    static CUT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static INHERITED: std::cell::Cell<Option<File>> = const { std::cell::Cell::new(None) };
}
fn checkpoint() {
    #[cfg(test)]
    if CUT.get() > 0 {
        CUT.set(CUT.get() - 1);
        assert_ne!(CUT.get(), 0, "interrupted");
    }
}

// Keep the ordinary Serialize/Debug implementations masked. Only this
// private writer can restore the raw fields in the on-disk representation.
fn encode(doc: &Document) -> Result<Vec<u8>> {
    fn auth(value: &mut Value, a: &Option<Auth>) {
        if let Some(a) = a {
            value["auth"] = json!({"username":a.username.0,"password":a.password.0});
        }
    }
    let mut value = serde_json::to_value(doc).map_err(|_| StoreError::Invalid)?;
    for (i, node) in doc.nodes.iter().enumerate() {
        let settings = &mut value["nodes"][i]["settings"];
        match &node.settings {
            NodeSettings::Shunt { .. } => {}
            NodeSettings::Socks { host, auth: a, .. } => {
                settings["socks"]["host"] = json!(host.0);
                auth(&mut settings["socks"], a);
            }
            NodeSettings::VlessRealityVision(v) => {
                let fields = &mut settings["vless_reality_vision"];
                fields["host"] = json!(v.host.0);
                fields["uuid"] = json!(v.uuid.0);
                fields["sni"] = json!(v.sni.0);
                fields["public_key"] = json!(v.public_key.0);
                fields["short_id"] = json!(v.short_id.0);
                fields["spider_x"] = json!(v.spider_x.as_ref().map(|s| &s.0));
            }
        }
    }
    for (i, l) in doc.listeners.iter().enumerate() {
        auth(&mut value["listeners"][i], &l.auth);
    }
    for (i, d) in doc.dns.iter().enumerate() {
        if let Resolver::Doh { endpoint, .. } = &d.resolver {
            value["dns"][i]["resolver"]["doh"]["endpoint"] = json!(endpoint.0);
        }
    }
    for (i, s) in doc.subscriptions.iter().enumerate() {
        let row = &mut value["subscriptions"][i];
        row["url"] = json!(s.url.0);
        row["hwid"] = json!(s.hwid.as_ref().map(|s| &s.0));
        row["user_agent"] = json!(s.user_agent.as_ref().map(|s| &s.0));
        row["include"] = s.include.iter().map(|s| json!(s.0)).collect();
        row["exclude"] = s.exclude.iter().map(|s| json!(s.0)).collect();
    }
    value["health"]["probe"] = json!(doc.health.probe.as_ref().map(|s| &s.0));
    let bytes = serde_json::to_vec(&value).map_err(|_| StoreError::Invalid)?;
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
