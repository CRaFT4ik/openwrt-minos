//! Private single-writer snapshots. Neither a digest nor a saved claim
//! establishes live kernel ownership. The directory and writer are trusted.
//! Restoring a backup of the allocator is unsupported.
use super::{
    lock::{Writer, RUNTIME},
    recover::{Change, Effect, Outcome, State, Target},
};
use crate::topology::groups::Pool;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Result, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
pub(super) fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or_else(invalid)
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Identity {
    boot: [u8; 16],
    dev: u64,
    ino: u64,
}
pub(crate) fn identity() -> Result<Identity> {
    let ns = fs::metadata("/proc/thread-self/ns/net")?;
    let mut bytes = [0; 37];
    File::open("/proc/sys/kernel/random/boot_id")?.read_exact(&mut bytes)?;
    require(bytes[36] == b'\n' && [8, 13, 18, 23].iter().all(|&i| bytes[i] == b'-'))?;
    let mut boot = [0; 16];
    let mut digits = bytes[..36].iter().filter(|&&b| b != b'-');
    for b in &mut boot {
        let mut digit = || {
            digits
                .next()
                .and_then(|b| (*b as char).to_digit(16))
                .ok_or_else(invalid)
        };
        *b = (digit()? * 16 + digit()?) as u8;
    }
    require(boot != [0; 16])?;
    Ok(Identity {
        boot,
        dev: ns.dev(),
        ino: ns.ino(),
    })
}

// The primary is authoritative. The witness may lag by ONE publication
// during a crash. Never fall back to a witness on a corrupt primary.
pub(crate) struct Pair {
    dir: PathBuf,
    name: &'static str,
    uid: u32,
    sequence: u64,
    max: usize,
}
impl Pair {
    pub(crate) fn new(dir: &Path, name: &'static str, uid: u32, max: usize) -> Result<Self> {
        let m = fs::symlink_metadata(dir)?;
        require(m.is_dir() && m.uid() == uid && m.mode() & 0o7777 == 0o700)?;
        File::open(dir.parent().ok_or_else(invalid)?)?.sync_all()?;
        File::open(dir)?.sync_all()?;
        Ok(Self {
            dir: dir.into(),
            name,
            uid,
            max,
            sequence: 0,
        })
    }
    fn path(&self, suffix: &str) -> PathBuf {
        self.dir.join(format!("{}{suffix}", self.name))
    }
    fn exists(&self, path: &Path) -> Result<bool> {
        match fs::symlink_metadata(path) {
            Ok(m) => {
                require(
                    m.is_file()
                        && m.nlink() == 1
                        && m.uid() == self.uid
                        && m.mode() & 0o7777 == 0o600,
                )?;
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
    fn read(&self, suffix: &str) -> Result<Option<(u64, Vec<u8>)>> {
        let path = self.path(suffix);
        if !self.exists(&path)? {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        File::open(path)?
            .take(self.max as u64 + 1)
            .read_to_end(&mut bytes)?;
        require(bytes.len() > 40 && bytes.len() <= self.max)?;
        let digest = Sha256::digest(&bytes[32..]);
        require(bytes[..32] == digest[..])?;
        let seq = u64::from_be_bytes(bytes[32..40].try_into().unwrap());
        require(seq > 0)?;
        Ok(Some((seq, bytes)))
    }
    fn replace(&self, suffix: &str, data: &[u8]) -> Result<()> {
        let temp = self.path(".tmp");
        if self.exists(&temp)? {
            fs::remove_file(&temp)?;
        }
        let path = self.path(suffix);
        self.exists(&path)?;
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temp)?;
        require(self.exists(&temp)?)?;
        f.write_all(data)?;
        cut();
        f.sync_all()?;
        cut();
        fs::rename(temp, path)?;
        cut();
        File::open(&self.dir)?.sync_all()?;
        cut();
        Ok(())
    }
    pub(crate) fn load<T: DeserializeOwned + Serialize>(&mut self) -> Result<Option<T>> {
        self.load_inner(true)
    }
    pub(crate) fn load_inner<T: DeserializeOwned + Serialize>(
        &mut self,
        repair: bool,
    ) -> Result<Option<T>> {
        let witness = self.read(".witness")?;
        let Some((seq, data)) = self.read("")? else {
            require(witness.is_none())?;
            return Ok(None);
        };
        let value: T = serde_json::from_slice(&data[40..]).map_err(|_| invalid())?;
        require(serde_json::to_vec(&value)? == data[40..])?;
        match witness {
            Some((n, other)) if n == seq => require(data == other)?,
            prior => {
                require(repair && prior.map_or(0, |(n, _)| n) == seq - 1)?;
                self.replace(".witness", &data)?;
            }
        }
        self.sequence = seq;
        Ok(Some(value))
    }
    #[cfg(any(test, feature = "isolated-rescue"))]
    pub(crate) fn sequence(&self) -> u64 {
        self.sequence
    }
    // A live writer must never repair missing or divergent journal bytes.
    pub(crate) fn verify<T: Serialize>(&self, value: &T) -> Result<()> {
        let expected = serde_json::to_vec(value)?;
        for suffix in ["", ".witness"] {
            let (seq, bytes) = self.read(suffix)?.ok_or_else(invalid)?;
            require(seq == self.sequence && bytes[40..] == expected)?;
        }
        Ok(())
    }
    pub(crate) fn save<T: Serialize>(&mut self, value: &T) -> Result<()> {
        let seq = self.sequence.checked_add(1).ok_or_else(invalid)?;
        let mut bytes = vec![0; 32];
        bytes.extend(seq.to_be_bytes());
        serde_json::to_writer(&mut bytes, value)?;
        require(bytes.len() <= self.max)?;
        let digest = Sha256::digest(&bytes[32..]);
        bytes[..32].copy_from_slice(&digest);
        self.replace("", &bytes)?;
        self.replace(".witness", &bytes)?;
        self.sequence = seq;
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Allocation {
    high: u32,
    boot: [u8; 16],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    identity: Identity,
    state: State,
}

const BLOCK: u32 = 1024;
pub(super) struct Log {
    pub(super) writer: Writer,
    runtime: Pair,
    durable: Pair,
    record: Record,
    high: u32,
    poisoned: bool,
    floor: u32,
    allocation_boot: [u8; 16],
    live_candidate: bool,
    live_incumbent: bool,
}
impl Log {
    // Factory permission requires independent proof of a new installation,
    // never inferred from missing files. An empty runtime still requires a
    // clean live preflight, even after reboot.
    pub(super) fn open(writer: Writer, factory: bool) -> Result<Self> {
        writer.check()?;
        let dir = writer.directory();
        let (durable_dir, uid) = if dir == Path::new(RUNTIME) {
            let m = fs::symlink_metadata("/etc")?;
            require(m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)?;
            (Path::new("/etc/minos"), 0)
        } else {
            #[cfg(test)]
            {
                (dir, fs::metadata(dir)?.uid())
            }
            #[cfg(not(test))]
            {
                return Err(invalid());
            }
        };
        let mut durable = Pair::new(durable_dir, "group-high-v1", uid, 512)?;
        let mut runtime = Pair::new(dir, "network-v1", uid, 1024 * 1024)?;
        let id = identity()?;
        let allocation = durable.load::<Allocation>()?;
        let previous = runtime.load::<Record>()?;
        let allocation_boot = allocation.as_ref().map_or([0; 16], |a| a.boot);
        let high = match allocation {
            None => {
                require(factory && previous.is_none())?;
                durable.save(&Allocation {
                    high: 0,
                    boot: [0; 16],
                })?;
                0
            }
            Some(a) => {
                require(a.high <= i32::MAX as u32 && a.high % BLOCK == 0)?;
                // The initial zero watermark is publication one. Every
                // subsequent allocator publication burns exactly one block.
                require(
                    durable.sequence == 1 + u64::from(a.high / BLOCK)
                        && (a.high == 0) == (a.boot == [0; 16]),
                )?;
                if a.boot == id.boot {
                    require(previous.is_some())?;
                }
                a.high
            }
        };
        let record = match previous {
            Some(r) => {
                require(r.identity == id)?;
                // Before the first reservation in a new boot only the
                // initial empty runtime publication can have survived.
                require(allocation_boot == id.boot || runtime.sequence == 1)?;
                if runtime.sequence == 1 {
                    require(
                        serde_json::to_vec(&r.state)? == serde_json::to_vec(&State::default())?,
                    )?;
                }
                r.state.validate(high)?;
                r
            }
            None => {
                let r = Record {
                    identity: id,
                    state: State::default(),
                };
                runtime.save(&r)?;
                r
            }
        };
        Ok(Self {
            writer,
            runtime,
            durable,
            record,
            high,
            poisoned: false,
            floor: high,
            allocation_boot,
            live_candidate: false,
            live_incumbent: false,
        })
    }
    fn check(&self) -> Result<()> {
        self.writer.check()?;
        require(!self.poisoned && identity()? == self.record.identity)
    }
    /// Keep a single Pool for this controller lifetime. Burn another block
    /// on exhaustion or collision. Never reconstruct from observed IDs.
    pub(super) fn burn(&mut self) -> Result<Pool> {
        self.verify_snapshots()?;
        let high = self.high.checked_add(BLOCK).ok_or_else(invalid)?;
        let pool = Pool::new(self.high + 1, high).map_err(|_| invalid())?;
        self.poisoned = true;
        self.durable.save(&Allocation {
            high,
            boot: self.record.identity.boot,
        })?;
        self.high = high;
        self.allocation_boot = self.boot();
        self.poisoned = false;
        Ok(pool)
    }
}

fn cut() {
    #[cfg(test)]
    tests::cut();
}
impl Log {
    fn verify_writer(&self) -> Result<()> {
        require(self.allocation_boot == self.boot())?;
        self.verify_snapshots()
    }
    fn verify_snapshots(&self) -> Result<()> {
        self.check()?;
        self.durable.verify(&Allocation {
            high: self.high,
            boot: self.allocation_boot,
        })?;
        self.runtime.verify(&self.record)
    }
    pub(super) fn verify_live(&self) -> Result<()> {
        self.verify_writer()?;
        let state = self.state();
        require(
            self.live_incumbent
                && !self.live_candidate
                && state.incumbent.is_some()
                && state.candidate.is_none()
                && state.pending.is_none()
                && !state.degraded,
        )
    }
    pub(super) fn state(&self) -> &State {
        &self.record.state
    }
    pub(super) fn boot(&self) -> [u8; 16] {
        self.record.identity.boot
    }
    pub(super) fn change(&mut self, change: Change<'_>) -> Result<()> {
        self.verify_writer()?;
        let incumbent = match change {
            Change::Activate(_) => true,
            Change::Discard(Target::Incumbent) | Change::Degrade | Change::TableAbsent => false,
            _ => self.live_incumbent,
        };
        let live = match &change {
            Change::Observed(Outcome::Unchanged)
                if matches!(self.state().pending, Some((_, Effect::Install))) =>
            {
                false
            }
            Change::Transfer(_) => {
                require(self.live_incumbent && self.live_candidate)?;
                true
            }
            Change::Begin { .. } => true,
            Change::Intent(_, Effect::Group { add: true, .. }, _)
            | Change::Intent(_, Effect::Install, _)
            | Change::Observed(Outcome::Installed(_))
            | Change::Activate(_) => {
                require(self.live_candidate)?;
                !matches!(change, Change::Activate(_))
            }
            Change::Intent(Target::Candidate, Effect::Retire, _)
            | Change::Discard(Target::Candidate)
            | Change::Degrade
            | Change::TableAbsent => false,
            _ => self.live_candidate,
        };
        // Work on an isolated copy. A rejected transition must leave all claims intact.
        let mut next: Record = serde_json::from_slice(&serde_json::to_vec(&self.record)?)?;
        next.state.transition(change, self.floor)?;
        next.state.validate(self.high)?;
        self.poisoned = true;
        self.runtime.save(&next)?;
        self.record = next;
        self.live_candidate = live;
        self.live_incumbent = incumbent;
        self.poisoned = false;
        Ok(())
    }
}
#[cfg(test)]
mod tests;
