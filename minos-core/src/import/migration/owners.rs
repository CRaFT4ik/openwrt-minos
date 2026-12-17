//! Passive point-in-time TCP ownership of enabled imported listeners only.
//! SOCKS UDP ASSOCIATE uses ephemeral ports unrelated to the TCP listener.
//! A command line is evidence of selected arguments, not loaded file bytes.
use super::{proxy::Generated, Document, ListenerKind, Sockets};
use crate::dns::observe::{bounded, descriptors, tcp_listeners, Socket};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, Metadata},
    net::IpAddr,
    os::unix::fs::MetadataExt,
    path::Path,
};
use Sockets::{Different, Unavailable};
type Check<T> = Result<T, Sockets>;
const XRAY: &str = "/usr/bin/xray";
const LINK: &str = "/tmp/etc/passwall2/bin/xray";

struct Expected {
    bind: IpAddr,
    group: u16,
}
pub(super) struct Plan {
    expected: BTreeMap<u16, Expected>,
    paths: BTreeMap<String, u16>,
}
impl Plan {
    pub(super) fn new(doc: &Document) -> Check<Self> {
        let mut expected = BTreeMap::new();
        let mut paths = BTreeMap::new();
        // The importer emits the primary first, then a mixed listener and
        // optionally the HTTP listener from the same socks section.
        let mut listeners = doc.listeners.iter().filter(|l| l.enabled).peekable();
        while let Some(l) = listeners.next() {
            if l.kind != ListenerKind::MixedUdp {
                return Err(Unavailable);
            }
            let http = listeners.next_if(|h| h.kind == ListenerKind::Http);
            let path = if l.id == "primary" {
                if http.is_some() {
                    return Err(Unavailable);
                }
                Generated::primary().path().to_owned()
            } else {
                Generated::side(&l.id, http.is_some())
                    .ok_or(Unavailable)?
                    .path()
                    .to_owned()
            };
            if paths.insert(path, l.port).is_some() {
                return Err(Unavailable);
            }
            for (port, bind) in
                std::iter::once((l.port, l.bind)).chain(http.map(|h| (h.port, h.bind)))
            {
                if expected
                    .insert(
                        port,
                        Expected {
                            bind,
                            group: l.port,
                        },
                    )
                    .is_some()
                {
                    return Err(Unavailable);
                }
            }
        }
        if paths.is_empty() {
            return Err(Sockets::Disabled);
        }
        Ok(Self { expected, paths })
    }
    pub(super) fn profile(&self, cmd: &str) -> Check<u16> {
        let mut args = cmd.split('\0');
        if !matches!(args.next(), Some(XRAY | LINK))
            || args.next() != Some("run")
            || args.next() != Some("-c")
        {
            return Err(Different);
        }
        let group = self
            .paths
            .get(args.next().ok_or(Different)?)
            .ok_or(Different)?;
        if args.next() != Some("") || args.next().is_some() {
            return Err(Different);
        }
        Ok(*group)
    }
    pub(super) fn classify(&self, s: &Sample) -> Sockets {
        let mut seen = BTreeSet::new();
        let mut groups = BTreeMap::new();
        let mut result = Sockets::Observed;
        for row in &s.rows {
            if row.udp {
                continue;
            }
            let key = row.addr.port();
            let Some(want) = self.expected.get(&key) else {
                return Different;
            };
            if !row.listening || !seen.insert(key) {
                return Different;
            }
            if row.addr.ip() != want.bind {
                if want.bind.is_ipv4()
                    && want.bind.is_unspecified()
                    && row.addr.ip().is_ipv6()
                    && row.addr.ip().is_unspecified()
                {
                    result = Sockets::Wildcard6;
                } else {
                    return Different;
                }
            }
            let Some(&(pid, start, group)) = s.owners.get(&row.inode) else {
                return Unavailable;
            };
            if group != want.group
                || groups
                    .insert(group, (pid, start))
                    .is_some_and(|p| p != (pid, start))
            {
                return Different;
            }
        }
        if seen.len() != self.expected.len() {
            Sockets::Missing
        } else {
            result
        }
    }
    pub(super) fn stable(&self, a: Check<Sample>, b: Check<Sample>) -> Sockets {
        if a != b {
            return Unavailable;
        }
        match a {
            Ok(s) => self.classify(&s),
            Err(e) => e,
        }
    }
}
#[derive(Default, PartialEq, Eq)]
pub(super) struct Sample {
    pub(super) rows: Vec<Socket>,
    pub(super) owners: BTreeMap<u64, (u32, u64, u16)>,
    net: (u64, u64),
    binary: (u64, u64, i64, i64),
}
impl Sample {
    pub(super) fn claim(&mut self, inode: u64, pid: u32, start: u64, group: u16) -> Check<()> {
        if self.owners.insert(inode, (pid, start, group)).is_some() {
            return Err(Different);
        }
        Ok(())
    }
}
fn identity(m: &Metadata) -> (u64, u64) {
    (m.dev(), m.ino())
}
fn binary(m: &Metadata) -> (u64, u64, i64, i64) {
    (m.dev(), m.ino(), m.ctime(), m.ctime_nsec())
}
fn io<T, E>(v: Result<T, E>) -> Check<T> {
    v.map_err(|_| Unavailable)
}
pub(super) fn trusted(uid: u32, mode: u32, file: bool) -> bool {
    let kind = if file { libc::S_IFREG } else { libc::S_IFDIR };
    uid == 0 && mode & libc::S_IFMT == kind && mode & 0o7022 == 0 && mode & 0o111 != 0
}
pub(super) fn sample(p: &Plan) -> Check<Sample> {
    let proc = Path::new("/proc");
    let mut s = Sample {
        net: identity(&io(fs::metadata("/proc/self/ns/net"))?),
        ..Sample::default()
    };
    let mut inodes = BTreeSet::new();
    for row in io(tcp_listeners(proc))? {
        if p.expected.contains_key(&row.addr.port()) {
            if row.inode == 0 {
                return Err(Unavailable);
            }
            if !inodes.insert(row.inode) {
                return Err(Different);
            }
            s.rows.push(row);
        }
    }
    if inodes.is_empty() {
        return Ok(s);
    }
    s.rows.sort_unstable();
    for dir in ["/usr", "/usr/bin"] {
        let m = io(fs::symlink_metadata(dir))?;
        if !trusted(m.uid(), m.mode(), false) {
            return Err(Unavailable);
        }
    }
    let exe = io(fs::symlink_metadata(XRAY))?;
    if !trusted(exe.uid(), exe.mode(), true) {
        return Err(Unavailable);
    }
    s.binary = binary(&exe);
    let root = identity(&io(fs::metadata("/"))?);
    let mut budget = 65536;
    // Include foreign processes: a forked or inherited fd means the
    // listener is no longer exclusive even if the original Xray is alive.
    for (i, entry) in io(fs::read_dir(proc))?.enumerate() {
        if i >= 8192 {
            return Err(Unavailable);
        }
        let entry = io(entry)?;
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let dir = entry.path();
        let fds = io(descriptors(&dir, &mut budget))?;
        if fds.is_disjoint(&inodes) {
            continue;
        }
        if binary(&io(fs::metadata(dir.join("exe")))?) != s.binary
            || identity(&io(fs::metadata(dir.join("ns/net")))?) != s.net
            || identity(&io(fs::metadata(dir.join("root")))?) != root
        {
            return Err(Different);
        }
        let stat = io(bounded(io(File::open(dir.join("stat")))?, 4096))?;
        let start = stat
            .rsplit_once(") ")
            .and_then(|(_, s)| s.split_ascii_whitespace().nth(19))
            .and_then(|v| v.parse().ok())
            .ok_or(Unavailable)?;
        let cmd = io(bounded(io(File::open(dir.join("cmdline")))?, 8192))?;
        let group = p.profile(&cmd)?;
        for &inode in fds.intersection(&inodes) {
            s.claim(inode, pid, start, group)?;
        }
    }
    Ok(s)
}
pub(super) fn read(doc: &Document) -> Sockets {
    let p = match Plan::new(doc) {
        Ok(p) => p,
        Err(e) => return e,
    };
    p.stable(sample(&p), sample(&p))
}
