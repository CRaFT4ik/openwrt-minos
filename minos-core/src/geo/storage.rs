//! Selection is a single checksummed record. A trial is durable but
//! never the boot target. Its live authority dies with the Store lock.
use super::{release, tools, validate, Error, Release, Result, Summary, Tools, Verified};
use crate::{
    download::Controller,
    model::Document,
    store::{sync, Store, StoreError},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
type Disk<T> = std::result::Result<T, StoreError>;
impl From<StoreError> for Error {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Conflict => Error::Conflict,
            StoreError::Busy => Error::Busy,
            _ => Error::Storage,
        }
    }
}
const VERSION: &[u8] = b"minos-geo-1\n";
const IP: &str = "geoip.dat";
const SITE: &str = "geosite.dat";
const MAX_DIRS: usize = 3;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    generation: u64,
    directory: u64,
    #[serde(with = "release::Stored")]
    release: Release,
}
impl Record {
    fn path(&self, root: &Path) -> PathBuf {
        root.join(format!("geo-{:016x}", self.directory))
    }
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    high: u64,
    confirmed: Option<Record>,
    previous: Option<Record>,
    trial: Option<Record>,
    // After operator rollback, retain the rejected release's identity
    // even once its files are reclaimed. Never auto-reinstall it.
    rejected: Option<Record>,
}
impl State {
    fn current(&self) -> u64 {
        self.confirmed.as_ref().map_or(0, |r| r.generation)
    }
    fn next(&mut self) -> Result<u64> {
        self.high = self.high.checked_add(1).ok_or(Error::Limit)?;
        Ok(self.high)
    }
    fn check(&self) -> Result<()> {
        for r in [&self.confirmed, &self.previous, &self.trial, &self.rejected]
            .into_iter()
            .flatten()
        {
            if r.directory == 0
                || r.generation < r.directory
                || r.generation > self.high
                || !r.release.valid()
            {
                return Err(Error::Storage);
            }
        }
        // A fresh selection number on an existing directory is only
        // possible after explicit restoration with a rejection floor.
        if self
            .confirmed
            .as_ref()
            .is_some_and(|r| r.directory != r.generation)
            != self.rejected.is_some()
        {
            return Err(Error::Storage);
        }
        if let Some(old) = &self.previous {
            let current = self.confirmed.as_ref().ok_or(Error::Storage)?;
            if self.rejected.is_some()
                || old.generation >= current.directory
                || !current.release.newer_than(Some(&old.release))?
            {
                return Err(Error::Storage);
            }
        }
        if let Some(bad) = &self.rejected {
            let current = self.confirmed.as_ref().ok_or(Error::Storage)?;
            if bad.directory != bad.generation
                || current.directory >= bad.directory
                || bad.generation >= current.generation
                || !bad.release.newer_than(Some(&current.release))?
            {
                return Err(Error::Storage);
            }
        }
        if let Some(trial) = &self.trial {
            if trial.generation != self.high
                || trial.directory != self.high
                || self.high <= self.current()
                || !self.upgrade(&trial.release)?
            {
                return Err(Error::Storage);
            }
        }
        Ok(())
    }
    fn upgrade(&self, release: &Release) -> Result<bool> {
        if !release.newer_than(self.confirmed.as_ref().map(|r| &r.release))? {
            return Ok(false);
        }
        if !release.newer_than(self.rejected.as_ref().map(|r| &r.release))? {
            return Err(Error::Conflict);
        }
        Ok(true)
    }
    fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut bytes = VERSION.to_vec();
        serde_json::to_writer(&mut bytes, self).map_err(|_| Error::Storage)?;
        let digest = Sha256::digest(&bytes);
        bytes.extend_from_slice(&digest);
        if bytes.len() > 8192 {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }
    fn load(store: &Store) -> Result<Self> {
        let Some(raw) = store.geo_record()? else {
            if !directories(store, 0)?.is_empty() {
                return Err(Error::Storage);
            }
            return Ok(Self::default());
        };
        let (body, digest) = raw.split_at(raw.len().checked_sub(32).ok_or(Error::Storage)?);
        if &Sha256::digest(body)[..] != digest {
            return Err(Error::Storage);
        }
        let state: Self = serde_json::from_slice(body.strip_prefix(VERSION).ok_or(Error::Storage)?)
            .map_err(|_| Error::Storage)?;
        if state.high == 0 || state.encode()? != raw {
            return Err(Error::Storage);
        }
        directories(store, state.high)?;
        Ok(state)
    }
    fn publish(&self, store: &mut Store) -> Result<()> {
        store.geo_publish(&self.encode()?)?;
        Ok(())
    }
}

fn directories(store: &Store, high: u64) -> Disk<Vec<u64>> {
    let (root, _, _) = store.geo_root()?;
    let mut ids = Vec::new();
    for child in fs::read_dir(root)? {
        let name = child?.file_name();
        let bytes = name.as_encoded_bytes();
        if bytes == b"geo-state" || !bytes.starts_with(b"geo-") {
            continue;
        }
        let hex = std::str::from_utf8(&bytes[4..]).map_err(|_| StoreError::Unsafe)?;
        let id = u64::from_str_radix(hex, 16).map_err(|_| StoreError::Unsafe)?;
        if id == 0 || id > high || format!("{id:016x}") != hex || ids.len() >= MAX_DIRS {
            return Err(StoreError::Unsafe);
        }
        ids.push(id);
    }
    Ok(ids)
}
fn dir(path: &Path, uid: u32) -> Disk<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(path)?;
    let m = file.metadata()?;
    if m.uid() != uid || m.mode() & 0o7777 != 0o700 {
        return Err(StoreError::Unsafe);
    }
    Ok(file)
}
fn inventory(path: &Path, uid: u32) -> Disk<Vec<PathBuf>> {
    let mut files = Vec::new();
    for child in fs::read_dir(path)? {
        let child = child?;
        if !matches!(child.file_name().to_str(), Some(IP | SITE)) {
            return Err(StoreError::Unsafe);
        }
        let m = fs::symlink_metadata(child.path())?;
        if !m.is_file()
            || m.nlink() != 1
            || m.uid() != uid
            || m.mode() & 0o7777 != 0o600
            || m.len() > 32 << 20
        {
            return Err(StoreError::Unsafe);
        }
        files.push(child.path());
    }
    Ok(files)
}

// Only reclaim an unselected generation with an exclusive directory
// lock. Never mutate the files beneath another reader or Xray worker.
fn collect(store: &Store, state: &State) -> Disk<()> {
    let (root, parent, uid) = store.geo_root()?;
    let mut keep = 0;
    for id in directories(store, state.high)? {
        let path = root.join(format!("geo-{id:016x}"));
        let directory = dir(&path, uid)?;
        if [&state.confirmed, &state.previous]
            .into_iter()
            .flatten()
            .any(|r| r.directory == id)
        {
            keep += 1;
            continue;
        }
        match directory.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                keep += 1;
                continue;
            }
            Err(_) => return Err(StoreError::Io),
        }
        for file in inventory(&path, uid)? {
            fs::remove_file(file)?;
        }
        sync(&directory)?;
        fs::remove_dir(&path)?;
        sync(parent)?;
    }
    if keep >= MAX_DIRS {
        return Err(StoreError::Busy);
    }
    Ok(())
}

fn room(parent: &File, bytes: usize) -> Result<()> {
    // SAFETY: parent is an open directory; fstatvfs fills the structure.
    let info = unsafe {
        let mut info = std::mem::zeroed();
        if libc::fstatvfs(parent.as_raw_fd(), &mut info) != 0 {
            return Err(Error::Storage);
        }
        info
    };
    let available = u128::from(info.f_bavail) * u128::from(info.f_frsize);
    if available < (bytes as u128) + (1 << 20) || (info.f_files != 0 && info.f_favail < 5) {
        return Err(Error::Space);
    }
    Ok(())
}
fn write_pair(store: &Store, r: &Record, ip: &[u8], site: &[u8]) -> Disk<()> {
    let (root, parent, uid) = store.geo_root()?;
    let path = r.path(root);
    fs::DirBuilder::new().mode(0o700).create(&path)?;
    let directory = dir(&path, uid)?;
    for (name, data) in [(IP, ip), (SITE, site)] {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path.join(name))?;
        file.write_all(data)?;
        sync(&file)?;
    }
    sync(&directory)?;
    sync(parent)
}
fn read_files(path: &Path, uid: u32, release: &Release) -> Disk<(Vec<u8>, Vec<u8>)> {
    if inventory(path, uid)?.len() != 2 {
        return Err(StoreError::Invalid);
    }
    let read = |name: &str, asset: &release::Asset| -> Disk<Vec<u8>> {
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path.join(name))?;
        if file.metadata()?.len() != asset.size() as u64 {
            return Err(StoreError::Invalid);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(asset.size())
            .map_err(|_| StoreError::TooLarge)?;
        bytes.resize(asset.size(), 0);
        file.read_exact(&mut bytes)?;
        asset.verify(&bytes).map_err(|_| StoreError::Invalid)?;
        Ok(bytes)
    };
    Ok((read(IP, &release.ip)?, read(SITE, &release.site)?))
}
fn read_pair(store: &Store, r: &Record) -> Disk<(Vec<u8>, Vec<u8>)> {
    let (root, _, uid) = store.geo_root()?;
    let path = r.path(root);
    let _directory = dir(&path, uid)?;
    read_files(&path, uid, &r.release)
}

/// Retain this handle until every user of the directory, including
/// the Xray supervisor, has stopped. A path alone is not a reader pin.
pub struct Selection {
    record: Record,
    path: PathBuf,
    uid: u32,
    directory: File,
    summary: Summary,
    trial: Option<(Arc<()>, Arc<()>)>,
}
impl std::fmt::Debug for Selection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Selection")
            .field("generation", &self.generation())
            .field("release", self.release())
            .field("summary", &self.summary)
            .finish()
    }
}
impl Selection {
    pub fn generation(&self) -> u64 {
        self.record.generation
    }
    pub fn release(&self) -> &Release {
        &self.record.release
    }
    pub fn directory(&self) -> &Path {
        &self.path
    }
    pub fn summary(&self) -> Summary {
        self.summary
    }
    /// Verify this pin and both original files. A retained reader can
    /// remain valid even after the controller selects another version.
    pub fn recheck(&self) -> Result<()> {
        let file = dir(&self.path, self.uid)?;
        let metadata = |f: &File| -> Disk<(u64, u64)> {
            let m = f.metadata()?;
            Ok((m.dev(), m.ino()))
        };
        if metadata(&file)? != metadata(&self.directory)? {
            return Err(Error::Conflict);
        }
        read_files(&self.path, self.uid, self.release())?;
        Ok(())
    }
    fn pending(&self, store: &Store) -> Result<State> {
        let Some((owner, _)) = &self.trial else {
            return Err(Error::Conflict);
        };
        let state = State::load(store)?;
        if state.trial.as_ref() != Some(&self.record)
            || !Arc::ptr_eq(owner, store.schedule_lock())
            || store.geo_pending != Some(self.generation())
        {
            return Err(Error::Conflict);
        }
        Ok(state)
    }
}

fn select(
    store: &Store,
    record: Record,
    inspect: impl FnOnce(&Document, &[u8], &[u8]) -> Result<Summary>,
) -> Result<Selection> {
    let before = store.geo_record()?;
    let (root, _, uid) = store.geo_root()?;
    let path = record.path(root);
    let directory = dir(&path, uid)?;
    directory.try_lock_shared().map_err(|_| Error::Busy)?;
    let (ip, site) = read_files(&path, uid, &record.release)?;
    let doc = store.load()?;
    let summary = inspect(&doc, &ip, &site)?;
    drop((ip, site));
    let selection = Selection {
        record,
        path,
        uid,
        directory,
        summary,
        trial: None,
    };
    selection.recheck()?;
    if store.geo_record()? != before {
        return Err(Error::Conflict);
    }
    store.refresh_next(&doc)?;
    Ok(selection)
}

// Constructed only from an authenticated, functionally checked pair in
// production. Keeping the adapter private also permits deterministic cuts.
struct Proposal<'a> {
    source: &'a Document,
    ip: &'a [u8],
    site: &'a [u8],
    release: &'a Release,
    token: &'a Arc<()>,
    check: &'a dyn Fn() -> Result<()>,
}
impl Proposal<'_> {
    fn admit(&self, store: &Store) -> Result<()> {
        store.refresh_next(self.source)?;
        (self.check)()
    }
}
fn stage(store: &mut Store, p: &Proposal<'_>, expected: u64) -> Result<Option<Selection>> {
    if store.geo_pending.is_some() {
        return Err(Error::Busy);
    }
    let mut state = State::load(store)?;
    if state.current() != expected {
        return Err(Error::Conflict);
    }
    p.admit(store)?;
    if let Some(selected) = &state.confirmed {
        read_pair(store, selected)?;
    }
    if !state.upgrade(p.release)? {
        p.admit(store)?;
        return Ok(None);
    }
    collect(store, &state)?;
    room(store.geo_root()?.1, p.ip.len() + p.site.len())?;
    let generation = state.next()?;
    let record = Record {
        generation,
        directory: generation,
        release: p.release.clone(),
    };
    state.trial = Some(record.clone());
    p.admit(store)?;
    // Reserve the generation before creating a path. Even an interrupted
    // write can never reuse an identifier visible to a retained reader.
    state.publish(store)?;
    write_pair(store, &record, p.ip, p.site)?;
    let mut trial = select(store, record, validate)?;
    p.admit(store)?;
    trial.trial = Some((store.schedule_lock().clone(), p.token.clone()));
    store.geo_pending = Some(generation);
    Ok(Some(trial))
}
fn confirm(store: &mut Store, trial: &Selection, p: &Proposal<'_>) -> Result<()> {
    let mut state = trial.pending(store)?;
    if !trial
        .trial
        .as_ref()
        .is_some_and(|(_, token)| Arc::ptr_eq(token, p.token))
        || trial.release() != p.release
    {
        return Err(Error::Conflict);
    }
    trial.recheck()?;
    if let Some(current) = &state.confirmed {
        read_pair(store, current)?;
    }
    state.previous = state.confirmed.take();
    state.confirmed = state.trial.take();
    state.rejected = None;
    p.admit(store)?;
    state.publish(store)?;
    store.geo_pending = None;
    Ok(())
}

fn restore(
    store: &mut Store,
    expected: u64,
    inspect: impl FnOnce(&Document, &[u8], &[u8]) -> Result<Summary>,
    check: impl FnOnce() -> Result<()>,
) -> Result<Selection> {
    if store.geo_pending.is_some() {
        return Err(Error::Busy);
    }
    let mut state = State::load(store)?;
    if expected != state.current() {
        return Err(Error::Conflict);
    }
    let mut previous = state.previous.take().ok_or(Error::Missing)?;
    previous.generation = state.next()?;
    let selection = select(store, previous.clone(), inspect)?;
    state.rejected = state.confirmed.take();
    state.confirmed = Some(previous);
    state.trial = None;
    check()?;
    state.publish(store)?;
    Ok(selection)
}

impl Store {
    /// Only confirmed pairs are boot candidates. Reserved trials never
    /// become live by reopening the Store.
    pub fn geo_current(&self, tools: &Tools, timeout: Duration) -> Result<Option<Selection>> {
        let end = tools::deadline(timeout)?;
        let Some(record) = State::load(self)?.confirmed else {
            return Ok(None);
        };
        let result = select(self, record, |doc, ip, site| {
            tools.inspect(doc, ip, site, tools::remaining(end)?)
        })?;
        tools.check()?;
        tools::remaining(end)?;
        Ok(Some(result))
    }

    /// Require the controller's actual confirmed generation, zero for
    /// initial installation. A no-op returns None without writing.
    pub fn geo_stage<I: Controller, S: Controller>(
        &mut self,
        verified: &Verified<'_, '_, '_, I, S>,
        expected: u64,
    ) -> Result<Option<Selection>> {
        verified.with_proposal(|p| stage(self, p, expected))
    }
    /// Confirm only after the external runtime gate succeeds. On
    /// uncertain I/O, reopen and inspect the durable selection.
    pub fn geo_confirm<I: Controller, S: Controller>(
        &mut self,
        trial: &Selection,
        verified: &Verified<'_, '_, '_, I, S>,
    ) -> Result<()> {
        verified.with_proposal(|p| confirm(self, trial, p))
    }
    pub fn geo_rollback(&mut self, trial: &Selection) -> Result<()> {
        let mut state = trial.pending(self)?;
        state.trial = None;
        state.publish(self)?;
        self.geo_pending = None;
        Ok(())
    }
    /// Explicit operator rollback of a confirmed release. The restored
    /// directory keeps its identity but receives a fresh selection number.
    pub fn geo_restore(
        &mut self,
        expected: u64,
        tools: &Tools,
        timeout: Duration,
    ) -> Result<Selection> {
        let end = tools::deadline(timeout)?;
        restore(
            self,
            expected,
            |doc, ip, site| tools.inspect(doc, ip, site, tools::remaining(end)?),
            || {
                tools.check()?;
                tools::remaining(end).map(drop)
            },
        )
    }
}
impl<I: Controller, S: Controller> Verified<'_, '_, '_, I, S> {
    fn with_proposal<T>(&self, f: impl FnOnce(&Proposal<'_>) -> Result<T>) -> Result<T> {
        let (source, ip, site, _) = self.pair.originals();
        f(&Proposal {
            source,
            ip,
            site,
            release: self.release(),
            token: &self.token,
            check: &|| self.recheck(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::CUT;
    use serde_json::json;
    use std::{
        panic::{catch_unwind, AssertUnwindSafe},
        sync::atomic::{AtomicUsize, Ordering},
    };

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static NUM: AtomicUsize = AtomicUsize::new(0);
            let dir = PathBuf::from(format!(
                "/tmp/geo-store-{}-{}",
                std::process::id(),
                NUM.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            Self(dir)
        }
        fn open(&self) -> Store {
            Store::open_for_test(&self.0).unwrap()
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    struct Sample {
        doc: Document,
        ip: Vec<u8>,
        site: Vec<u8>,
        release: Release,
        token: Arc<()>,
    }
    impl Sample {
        fn new(i: u64) -> Self {
            let mut ip = b"\x0a\x11\x0a\x05MINOS\x12\x08\x0a\x04\xc0\x00\x02\x00\x10\x20".to_vec();
            ip[14] = i as u8;
            let mut site = b"\x0a\x1a\x0a\x05MINOS\x12\x11\x08\x02\x12\x0dprobe.invalid".to_vec();
            site[15] = b'a' + i as u8;
            let tag = format!("2026121609{i:02}");
            let api = "https://api.github.com/repos/runetfreedom/russia-v2ray-rules-dat/releases";
            let asset = |id, name, bytes: &[u8]| {
                json!({
                    "name":name,"id":id,"digest":format!("sha256:{:x}",Sha256::digest(bytes)),
                    "size":bytes.len(),"state":"uploaded","url":format!("{api}/assets/{id}"),
                    "browser_download_url":format!("https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/download/{tag}/{name}"),
                })
            };
            let release=release::parse(json!({"id":i,"url":format!("{api}/{i}"),"tag_name":tag,"draft":false,"prerelease":false,
                "assets":[asset(i*2,"geoip.dat",&ip),asset(i*2+1,"geosite.dat",&site)]}).to_string().as_bytes()).unwrap();
            Self {
                doc: Document::default(),
                ip,
                site,
                release,
                token: Arc::new(()),
            }
        }
        fn proposal(&self) -> Proposal<'_> {
            Proposal {
                source: &self.doc,
                ip: &self.ip,
                site: &self.site,
                release: &self.release,
                token: &self.token,
                check: &|| Ok(()),
            }
        }
        fn install(&self, store: &mut Store, expected: u64) -> Selection {
            let trial = stage(store, &self.proposal(), expected).unwrap().unwrap();
            confirm(store, &trial, &self.proposal()).unwrap();
            trial
        }
    }

    #[test]
    fn recover_trial_and_restore_with_reader_pins_and_release_floor() {
        let root = Temp::new();
        let mut store = root.open();
        let [a, b, c, d] = [1, 2, 3, 4].map(Sample::new);
        let first = a.install(&mut store, 0);
        let lost = stage(&mut store, &b.proposal(), 1).unwrap().unwrap();
        drop(store);
        let mut store = root.open();
        assert_eq!(State::load(&store).unwrap().current(), 1);
        assert!(confirm(&mut store, &lost, &b.proposal()).is_err());
        assert!(store.geo_rollback(&lost).is_err());
        let next = b.install(&mut store, 1);
        assert_eq!(next.generation(), 3);
        assert!(stage(&mut store, &c.proposal(), 3).is_err());
        lost.recheck().unwrap();
        drop(lost);
        let trial = stage(&mut store, &c.proposal(), 3).unwrap().unwrap();
        assert!(confirm(&mut store, &trial, &Sample::new(3).proposal()).is_err());
        store.geo_rollback(&trial).unwrap();
        drop(trial);
        assert_eq!(State::load(&store).unwrap().current(), 3);
        let restored = restore(&mut store, 3, validate, || Ok(())).unwrap();
        assert_eq!(restored.directory(), first.directory());
        assert_eq!(restored.generation(), 5);
        assert!(stage(&mut store, &c.proposal(), 1).is_err());
        assert!(stage(&mut store, &b.proposal(), 5).is_err());
        let newer = c.install(&mut store, 5);
        assert_eq!(newer.generation(), 6);
        assert!(stage(&mut store, &d.proposal(), 6).is_err());
        next.recheck().unwrap();
        drop(next);
        d.install(&mut store, 6);
        first.recheck().unwrap();
    }

    #[test]
    fn stale_confirmation_damaged_trials_and_lost_selection_fail_closed() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        for fault in 0..7 {
            let root = Temp::new();
            let mut store = root.open();
            let [old, new] = [1, 2].map(Sample::new);
            let live = old.install(&mut store, 0);
            let trial = stage(&mut store, &new.proposal(), 1).unwrap().unwrap();
            let path = trial.directory().join(IP);
            match fault {
                0 => fs::write(&path, &old.ip).unwrap(),
                1 => fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap(),
                2 => fs::hard_link(&path, root.0.join("hard")).unwrap(),
                3 => {
                    fs::remove_file(&path).unwrap();
                    symlink(live.directory().join(IP), &path).unwrap();
                }
                4 => fs::write(trial.directory().join("extra"), b"extra").unwrap(),
                5 => {
                    store.stage(Document::default(), 0).unwrap();
                    store.confirm(1).unwrap();
                }
                _ => fs::create_dir(root.0.join("geo-0000000000000003")).unwrap(),
            }
            assert!(
                confirm(&mut store, &trial, &new.proposal()).is_err(),
                "fault {fault}"
            );
            live.recheck().unwrap();
            fs::remove_file(root.0.join("geo-state")).unwrap();
            assert!(State::load(&store).is_err());
            assert!(stage(&mut store, &new.proposal(), 0).is_err());
        }
    }

    #[test]
    fn denied_lease_and_restore_do_not_change_the_selection() {
        let root = Temp::new();
        let mut store = root.open();
        let [a, b] = [1, 2].map(Sample::new);
        let first = a.install(&mut store, 0);
        let before = fs::read(root.0.join("geo-state")).unwrap();
        let denied = Proposal {
            check: &|| Err(Error::Denied),
            ..b.proposal()
        };
        assert!(stage(&mut store, &denied, 1).is_err());
        assert_eq!(fs::read(root.0.join("geo-state")).unwrap(), before);
        let trial = stage(&mut store, &b.proposal(), 1).unwrap().unwrap();
        assert!(confirm(&mut store, &trial, &denied).is_err());
        confirm(&mut store, &trial, &b.proposal()).unwrap();
        assert!(restore(&mut store, 1, validate, || Ok(())).is_err());
        assert!(restore(&mut store, 2, |_, _, _| Err(Error::Tool), || Ok(())).is_err());
        fs::write(first.directory().join(SITE), &b.site).unwrap();
        assert!(restore(&mut store, 2, validate, || Ok(())).is_err());
        assert_eq!(State::load(&store).unwrap().current(), 2);
    }

    #[test]
    fn impossible_restore_generation_and_insufficient_space() {
        let root = Temp::new();
        let mut store = root.open();
        let parent = store.geo_root().unwrap().1;
        assert_eq!(room(parent, usize::MAX), Err(Error::Space));
        Sample::new(1).install(&mut store, 0);
        let mut state = State::load(&store).unwrap();
        state.high += 1;
        state.confirmed.as_mut().unwrap().generation = state.high;
        assert!(state.check().is_err());
    }

    #[test]
    fn crash_at_each_publication_boundary_never_selects_a_partial_pair() {
        for cut in 1..=11 {
            let root = Temp::new();
            let mut store = root.open();
            let old = Sample::new(1);
            let new = Sample::new(2);
            old.install(&mut store, 0);
            CUT.set(cut);
            let result = catch_unwind(AssertUnwindSafe(|| new.install(&mut store, 1)));
            let interrupted = CUT.get() == 0;
            CUT.set(0);
            assert_eq!(interrupted, cut <= 10);
            assert_eq!(result.is_err(), interrupted);
            drop(result);
            drop(store);
            let mut store = root.open();
            let state = State::load(&store).unwrap();
            let selected = state.confirmed.unwrap();
            let bytes = read_pair(&store, &selected).unwrap();
            let actual = if selected.release == old.release {
                &old
            } else {
                &new
            };
            assert_eq!(bytes, (actual.ip.clone(), actual.site.clone()));
            if selected.release == old.release {
                new.install(&mut store, 1);
            }
        }
    }
}
