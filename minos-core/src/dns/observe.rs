//! Read-only Linux evidence. Disk contents cannot establish what a daemon
//! has loaded. Require a guarded restart and fresh probes before activation.
use super::{syntax, Config, Exception};
use std::{net::SocketAddr, path::Path};
#[derive(Debug, PartialEq, Eq)]
pub enum ObserveError {
    Io,
    Limit,
    Process,
    Executable,
    NetworkNamespace,
    MultiplePrimaries,
    Listener,
    Path,
    Stale,
    Syntax(syntax::SyntaxError),
}

#[derive(PartialEq, Eq)]
pub struct ProxyProcess {
    pub listener: SocketAddr,
    /// Sensitive. Compare all arguments with package settings, never log them.
    pub argv: Vec<String>,
}

#[derive(PartialEq, Eq)]
pub struct Snapshot {
    pub instance: String,
    pub primary: SocketAddr,
    /// Every observed primary binding, including single-protocol listeners.
    pub primary_listeners: BTreeSet<SocketAddr>,
    pub generated: Config,
    pub included: Vec<Exception>,
    pub proxies: Vec<ProxyProcess>,
    pub resolv_servers: Vec<SocketAddr>,
    generation: Generation,
}

/// Require two consistent observations. A stopped proxy produces an empty
/// list. The caller must reconcile it with the requested mode and UCI.
pub fn snapshot() -> Result<Snapshot, ObserveError> {
    snapshot_at(Path::new("/"))
}

impl Snapshot {
    /// A successful init invocation alone is not evidence that the services
    /// loaded the new configuration. Require new PID/start pairs.
    #[cfg(feature = "isolated-rescue")]
    pub fn replaced(&self, before: &Self) -> bool {
        self.generation.processes.iter().all(|(pid, start, ..)| {
            !before
                .generation
                .processes
                .iter()
                .any(|(old, s, ..)| (old, s) == (pid, start))
        })
    }
    /// Compare complete evidence again after external checks or probes.
    pub fn unchanged(&self) -> Result<(), ObserveError> {
        if self == &snapshot()? {
            Ok(())
        } else {
            Err(ObserveError::Stale)
        }
    }
}

use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::{self, File, Metadata},
    io::{self, Read},
    net::IpAddr,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::PathBuf,
};
use ObserveError::{Limit, Listener, Path as UnsafePath, Process, Stale};
type Check<T> = Result<T, ObserveError>;
impl From<io::Error> for ObserveError {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

impl From<syntax::SyntaxError> for ObserveError {
    fn from(e: syntax::SyntaxError) -> Self {
        Self::Syntax(e)
    }
}

#[derive(Default, PartialEq, Eq)]
struct Generation {
    files: Vec<(String, Stamp, [u8; 32])>,
    processes: Vec<(u32, u64, Stamp, Stamp)>,
    listeners: BTreeSet<(SocketAddr, bool, u64)>,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Stamp(u64, u64, i64, i64);
fn stamp(m: Metadata) -> Stamp {
    Stamp(m.dev(), m.ino(), m.ctime(), m.ctime_nsec())
}

pub(crate) fn bounded(f: File, max: usize) -> Check<String> {
    let mut s = String::new();
    f.take(max as u64 + 1).read_to_string(&mut s)?;
    if s.len() > max {
        return Err(Limit);
    }
    Ok(s)
}

fn pinned(f: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()))
}

// Traverse only real directories beneath the pinned root. Inspect type
// with O_PATH before opening for data, including for device nodes and FIFOs.
pub(super) fn descend(root: &File, name: &str) -> Check<File> {
    let mut f = root.try_clone()?;
    for part in name.strip_prefix('/').ok_or(UnsafePath)?.split('/') {
        if matches!(part, "" | "." | "..") || !f.metadata()?.is_dir() {
            return Err(UnsafePath);
        }
        // OpenOptions may strip O_PATH on the target. Pass it directly.
        let part = CString::new(part).map_err(|_| UnsafePath)?;
        // SAFETY: f and the NUL-terminated single component remain live.
        // No creation flags are supplied, so openat needs no mode argument.
        let fd = unsafe {
            libc::openat(
                f.as_raw_fd(),
                part.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: openat returned a new descriptor, transferred exactly once.
        f = unsafe { File::from_raw_fd(fd) };
        // SAFETY: f is live and F_GETFL takes no further arguments.
        let flags = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 || flags & libc::O_PATH == 0 {
            return Err(UnsafePath);
        }
    }
    Ok(f)
}

struct Sources<'a> {
    host: File,
    jail: File,
    remaining: usize,
    generation: &'a mut Generation,
}

impl Sources<'_> {
    fn view(root: &File, path: &str) -> Check<File> {
        // OpenWrt /var -> tmp on the host. ujail mounts /var/etc directly.
        let name = if let Some(rest) = path.strip_prefix("/var/") {
            match fs::read_link(pinned(root).join("var")) {
                Ok(dest) if dest.as_os_str() == "tmp" || dest.as_os_str() == "/tmp" => {
                    format!("/tmp/{rest}")
                }
                Ok(_) => return Err(UnsafePath),
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) => path.to_owned(),
                Err(e) => return Err(e.into()),
            }
        } else {
            path.to_owned()
        };
        descend(root, &name)
    }
    fn open(&self, path: &str) -> Check<File> {
        let host = Self::view(&self.host, path)?;
        let jail = Self::view(&self.jail, path)?;
        if stamp(host.metadata()?) != stamp(jail.metadata()?) {
            return Err(Stale);
        }
        Ok(jail)
    }
    // A package-triggered reload may atomically replace the generated
    // file while ujail still holds a bind mount of the unlinked inode.
    // Never generalize this to includes, linked copies or resolv files.
    fn generated_pair(
        &mut self,
        instance: &str,
        host: File,
        jail: File,
        owner: u32,
    ) -> Check<String> {
        if !valid_instance(instance) {
            return Err(UnsafePath);
        }
        let path = &format!("/var/etc/dnsmasq.conf.{instance}");
        let a = host.metadata()?;
        let b = jail.metadata()?;
        if a.dev() == b.dev() && a.ino() == b.ino() {
            if stamp(a) != stamp(b) {
                return Err(Stale);
            }
            return self.read_text(path, jail, 1);
        }
        if !a.is_file()
            || !b.is_file()
            || a.dev() != b.dev()
            || a.uid() != owner
            || b.uid() != owner
            || a.gid() != b.gid()
            || a.mode() != b.mode()
            || a.mode() & 0o7022 != 0
            || a.len() != b.len()
            || b.nlink() != 0
            || a.nlink() != 1
        {
            return Err(Stale);
        }
        let host_text = self.read_text(path, host.try_clone()?, 1)?;
        let active = self.read_text(path, jail.try_clone()?, 0)?;
        if host_text != active
            || stamp(a) != stamp(host.metadata()?)
            || stamp(b) != stamp(jail.metadata()?)
        {
            return Err(Stale);
        }
        Ok(active)
    }
    fn record(&mut self, path: &str, id: Stamp, text: &str) -> Check<()> {
        let files = &mut self.generation.files;
        if files.len() >= 128 {
            return Err(Limit);
        }
        if files.iter().any(|(_, other, _)| *other == id) {
            return Err(UnsafePath);
        }
        files.push((path.into(), id, Sha256::digest(text).into()));
        Ok(())
    }
    fn text(&mut self, path: &str) -> Check<String> {
        self.read_text(path, self.open(path)?, 1)
    }
    fn read_text(&mut self, path: &str, f: File, links: u64) -> Check<String> {
        let meta = f.metadata()?;
        if !meta.is_file() || meta.nlink() != links {
            return Err(UnsafePath);
        }
        let id = stamp(meta);
        let text = bounded(File::open(pinned(&f))?, self.remaining)?;
        if stamp(f.metadata()?) != id {
            return Err(Stale);
        }
        self.remaining -= text.len();
        self.record(path, id, &text)?;
        Ok(text)
    }
    fn entries(&mut self, path: &str) -> Check<Vec<String>> {
        let f = self.open(path)?;
        if !f.metadata()?.is_dir() {
            return Err(UnsafePath);
        }
        let id = stamp(f.metadata()?);
        let mut out = vec![];
        for entry in fs::read_dir(pinned(&f))? {
            if out.len() >= 128 {
                return Err(Limit);
            }
            let name = entry?.file_name().into_string().map_err(|_| UnsafePath)?;
            if name.starts_with('.')
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
            {
                return Err(UnsafePath);
            }
            out.push(format!("{path}/{name}"));
        }
        if stamp(f.metadata()?) != id {
            return Err(Stale);
        }
        self.record(path, id, "")?;
        out.sort();
        Ok(out)
    }
    fn configuration(&mut self, instance: &str) -> Check<Configuration> {
        let path = format!("/var/etc/dnsmasq.conf.{instance}");
        let contents = self.generated_pair(
            instance,
            Self::view(&self.host, &path)?,
            Self::view(&self.jail, &path)?,
            0,
        )?;
        let parsed = syntax::parse(&contents)?;
        let servers = match parsed.resolv_file.as_deref() {
            Some(path @ "/tmp/resolv.conf.d/resolv.conf.auto") => {
                syntax::parse_resolv(&self.text(path)?)?
            }
            None if parsed.config.no_resolv => vec![],
            _ => return Err(UnsafePath),
        };
        let mut included = vec![];
        let mut zones = BTreeMap::<String, BTreeSet<Option<SocketAddr>>>::new();
        let mut register = |d: &Exception| -> Check<()> {
            let targets = zones.entry(d.domain.clone()).or_default();
            if (!targets.is_empty() && (d.target.is_none() || targets.contains(&None)))
                || !targets.insert(d.target)
            {
                return Err(syntax::SyntaxError::Conflict.into());
            }
            Ok(())
        };
        for d in &parsed.config.domains {
            register(d)?
        }
        for entry in parsed.includes {
            let paths = match entry {
                syntax::Include::Dir(p) if p == format!("/tmp/dnsmasq.{instance}.d") => {
                    self.entries(&p)?
                }
                syntax::Include::File(p) if STOCK_INCLUDES.contains(&p.as_str()) => vec![p],
                _ => return Err(UnsafePath),
            };
            for path in paths {
                for d in syntax::parse_included(&self.text(&path)?)? {
                    if parsed.config.domains.len() + included.len() >= 4096 {
                        return Err(Limit);
                    }
                    register(&d)?;
                    included.push(d)
                }
            }
        }
        Ok(Configuration {
            generated: parsed.config,
            included,
            servers,
        })
    }
}

const STOCK_INCLUDES: [&str; 4] = [
    "/etc/dnsmasq.conf",
    "/usr/share/dnsmasq/dhcpbogushostname.conf",
    "/usr/share/dnsmasq/rfc6761.conf",
    "/usr/share/dnsmasq/trust-anchors.conf",
];

/// Before WAN there may be no daemon or jail. Check the stock init
/// script's possible sources on the host. This never grants live proof.
pub(crate) fn boot_includes(root: &Path, uid: u32, instance: &str) -> Check<()> {
    if !valid_instance(instance) {
        return Err(UnsafePath);
    }
    let present = |name: &str| match fs::symlink_metadata(root.join(&name[1..])) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(ObserveError::Io),
    };
    let read = || -> Check<Generation> {
        let mut generation = Generation::default();
        let host = File::open(root)?;
        let mut sources = Sources {
            jail: host.try_clone()?,
            host,
            generation: &mut generation,
            remaining: syntax::MAX_BYTES,
        };
        // OpenWrt prefers the instance override to /etc/dnsmasq.conf.
        if present(&format!("/etc/dnsmasq.{instance}.conf"))? {
            return Err(UnsafePath);
        }
        let trusted = |m: &Metadata| m.uid() == uid && m.mode() & 0o7022 == 0;
        for dir in ["/etc", "/usr", "/usr/share", "/usr/share/dnsmasq"] {
            if present(dir)? {
                let m = sources.open(dir)?.metadata()?;
                if !m.is_dir() || !trusted(&m) {
                    return Err(UnsafePath);
                }
            }
        }
        let dir = format!("/tmp/dnsmasq.{instance}.d");
        let mut paths = Vec::new();
        if present(&dir)? {
            if !trusted(&sources.open(&dir)?.metadata()?) {
                return Err(UnsafePath);
            }
            paths = sources.entries(&dir)?;
        }
        for path in STOCK_INCLUDES {
            if present(path)? {
                paths.push(path.to_owned());
            }
        }
        for path in paths {
            let file = sources.open(&path)?;
            if !trusted(&file.metadata()?) {
                return Err(UnsafePath);
            }
            let text = sources.read_text(&path, file, 1)?;
            if syntax::parse_included(&text)?
                .iter()
                .any(|d| d.target.is_some())
            {
                return Err(UnsafePath);
            }
        }
        Ok(generation)
    };
    if read()? != read()? {
        return Err(Stale);
    }
    Ok(())
}

struct Configuration {
    generated: Config,
    included: Vec<Exception>,
    servers: Vec<SocketAddr>,
}

fn valid_instance(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn instance(argv: &[String]) -> Check<&str> {
    let [exe, c, conf, k, x, pid] = argv else {
        return Err(Process);
    };
    let id = conf.strip_prefix("/var/etc/dnsmasq.conf.").ok_or(Process)?;
    if exe != "/usr/sbin/dnsmasq"
        || c != "-C"
        || k != "-k"
        || x != "-x"
        || !valid_instance(id)
        || pid != &format!("/var/run/dnsmasq/dnsmasq.{id}.pid")
    {
        return Err(Process);
    }
    Ok(id)
}

struct Daemon {
    dir: PathBuf,
    argv: Vec<String>,
    fds: BTreeSet<u64>,
}

pub(crate) fn descriptors(dir: &Path, budget: &mut usize) -> Check<BTreeSet<u64>> {
    let mut fds = BTreeSet::new();
    let entries = match fs::read_dir(dir.join("fd")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(fds),
        result => result?,
    };
    for (i, entry) in entries.enumerate() {
        *budget = budget.checked_sub(1).ok_or(Limit)?;
        if i >= 4096 {
            return Err(Limit);
        }
        let path = match fs::read_link(entry?.path()) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            v => v?,
        };
        if let Some(n) = path
            .to_str()
            .and_then(|s| s.strip_prefix("socket:["))
            .and_then(|s| s.strip_suffix(']'))
        {
            fds.insert(n.parse().map_err(|_| Process)?);
        }
    }
    Ok(fds)
}

struct Services {
    primary: Daemon,
    proxies: Vec<Daemon>,
    shared: BTreeSet<u64>,
}

fn processes(root: &Path, g: &mut Generation) -> Check<Services> {
    let proc = root.join("proc");
    // nsfs may recreate the inode with a fresh ctime on each lookup.
    let ns = fs::metadata(proc.join("self/ns/net"))?;
    let mut pids = BTreeSet::new();
    for (i, entry) in fs::read_dir(&proc)?.enumerate() {
        if i >= 8192 {
            return Err(Limit);
        }
        if let Ok(pid) = entry?.file_name().to_string_lossy().parse::<u32>() {
            pids.insert(pid);
        }
    }
    let mut primary = None;
    let mut proxies = vec![];
    let mut budget = 65536;
    let mut seen = BTreeSet::new();
    let mut shared = BTreeSet::new();
    for pid in pids {
        let dir = proc.join(pid.to_string());
        // Even a wrapper or unrelated process can inherit a socket. Count
        // distinct PID holders, ignoring dup() within one descriptor table.
        let fds = descriptors(&dir, &mut budget)?;
        for &inode in &fds {
            if !seen.insert(inode) {
                shared.insert(inode);
            }
        }
        let exe = dir.join("exe");
        let link = match fs::read_link(&exe) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue, // kernel thread or exited
            r => r?,
        };
        let name = match link.file_name().and_then(|n| n.to_str()) {
            Some(n @ ("dnsmasq" | "https-dns-proxy")) => n,
            Some("dnsmasq (deleted)" | "https-dns-proxy (deleted)") => return Err(Process),
            _ => continue,
        };
        let binary = stamp(fs::metadata(exe)?);
        if binary != stamp(fs::metadata(root.join("usr/sbin").join(name))?) {
            return Err(ObserveError::Executable);
        }
        let net = fs::metadata(dir.join("ns/net"))?;
        if (net.dev(), net.ino()) != (ns.dev(), ns.ino()) {
            return Err(ObserveError::NetworkNamespace);
        }
        let stat = bounded(File::open(dir.join("stat"))?, 4096)?;
        let start = stat
            .rsplit_once(") ")
            .and_then(|(_, s)| s.split_ascii_whitespace().nth(19))
            .and_then(|s| s.parse().ok())
            .ok_or(Process)?;
        let cmd = bounded(File::open(dir.join("cmdline"))?, 8192)?;
        let argv: Vec<String> = cmd
            .strip_suffix('\0')
            .ok_or(Process)?
            .split('\0')
            .map(String::from)
            .collect();
        if argv[0] != format!("/usr/sbin/{name}") {
            return Err(Process);
        }
        g.processes
            .push((pid, start, binary, stamp(fs::metadata(dir.join("root"))?)));
        let daemon = Daemon { argv, fds, dir };
        if name == "dnsmasq" {
            if primary.replace(daemon).is_some() {
                return Err(ObserveError::MultiplePrimaries);
            }
        } else {
            if proxies.len() >= 64 {
                return Err(Limit);
            }
            proxies.push(daemon);
        }
    }
    Ok(Services {
        primary: primary.ok_or(Process)?,
        proxies,
        shared,
    })
}

// As in xray::runtime, /proc uses native-endian u32 words.
fn address(s: &str, v6: bool) -> Option<SocketAddr> {
    let (host, port) = s.split_once(':')?;
    if port.len() != 4 || host.len() != if v6 { 32 } else { 8 } {
        return None;
    }
    let word = |s: &str| u32::from_str_radix(s, 16).ok().map(u32::to_ne_bytes);
    let ip = if v6 {
        let mut buf = [0; 16];
        for (i, dst) in buf.chunks_exact_mut(4).enumerate() {
            dst.copy_from_slice(&word(host.get(i * 8..i * 8 + 8)?)?)
        }
        IpAddr::from(buf)
    } else {
        IpAddr::from(word(host)?)
    };
    Some(SocketAddr::new(ip, u16::from_str_radix(port, 16).ok()?))
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Socket {
    pub(crate) addr: SocketAddr,
    pub(crate) udp: bool,
    pub(crate) listening: bool,
    pub(crate) inode: u64,
}

fn sockets(proc: &Path) -> Check<Vec<Socket>> {
    tables(proc, ["udp", "tcp", "udp6", "tcp6"])
}
pub(crate) fn tcp_listeners(proc: &Path) -> Check<Vec<Socket>> {
    tables(proc, ["tcp", "tcp6"])
}
fn tables(proc: &Path, names: impl IntoIterator<Item = &'static str>) -> Check<Vec<Socket>> {
    let mut rows = vec![];
    for table in names {
        let text = bounded(File::open(proc.join("net").join(table))?, 2 * 1024 * 1024)?;
        let mut lines = text.lines();
        if !lines
            .next()
            .is_some_and(|s| s.contains("local_address") && s.contains("inode"))
        {
            return Err(Listener);
        }
        let udp = table.starts_with("udp");
        for line in lines {
            let mut fields = line.split_ascii_whitespace();
            let addr =
                address(fields.nth(1).ok_or(Listener)?, table.ends_with('6')).ok_or(Listener)?;
            let state = fields.nth(1).ok_or(Listener)?;
            let inode = fields
                .nth(5)
                .ok_or(Listener)?
                .parse()
                .map_err(|_| Listener)?;
            let listening = state == if udp { "07" } else { "0A" };
            if udp || listening {
                rows.push(Socket {
                    addr,
                    udp,
                    listening,
                    inode,
                })
            }
        }
    }
    Ok(rows)
}

fn verify(
    rows: &[Socket],
    daemon: &Daemon,
    expected: SocketAddr,
    primary: bool,
    g: &mut Generation,
) -> Check<()> {
    let mut pair = BTreeSet::new();
    for s in rows.iter().filter(|s| s.addr.port() == expected.port()) {
        if !s.listening
            || !daemon.fds.contains(&s.inode)
            || s.inode == 0
            || (!primary && s.addr != expected)
            || s.addr.ip().is_unspecified()
            || s.addr.ip() != s.addr.ip().to_canonical()
            || !pair.insert((s.addr, s.udp))
        {
            return Err(Listener);
        }
        g.listeners.insert((s.addr, s.udp, s.inode));
    }
    if !pair.contains(&(expected, true)) || !pair.contains(&(expected, false)) {
        return Err(Listener);
    }
    Ok(())
}

pub(super) fn collect(root: &Path) -> Check<Snapshot> {
    let mut generation = Generation::default();
    let Services {
        primary: dns,
        proxies: daemons,
        shared,
    } = processes(root, &mut generation)?;
    let config = Sources {
        host: File::open(root)?,
        jail: File::open(dns.dir.join("root"))?,
        remaining: syntax::MAX_BYTES,
        generation: &mut generation,
    }
    .configuration(instance(&dns.argv)?)?;
    let rows = sockets(&root.join("proc"))?;
    let mut inodes = BTreeSet::new();
    for row in &rows {
        if row.listening && !inodes.insert(row.inode) {
            return Err(Listener);
        }
    }
    let primary = SocketAddr::from(([127, 0, 0, 1], 53));
    verify(&rows, &dns, primary, true, &mut generation)?;
    let primary_listeners = generation
        .listeners
        .iter()
        .map(|(addr, _, _)| *addr)
        .collect();
    let mut proxies = vec![];
    for daemon in daemons {
        let mut tcp = rows
            .iter()
            .filter(|s| !s.udp && daemon.fds.contains(&s.inode));
        let listener = tcp.next().ok_or(Listener)?.addr;
        if !listener.ip().is_loopback()
            || listener.port() == 53
            || tcp.next().is_some()
            || rows.iter().any(|s| {
                s.udp && s.listening && s.addr != listener && daemon.fds.contains(&s.inode)
            })
            || proxies
                .iter()
                .any(|p: &ProxyProcess| p.listener == listener)
        {
            return Err(Listener);
        }
        verify(&rows, &daemon, listener, false, &mut generation)?;
        proxies.push(ProxyProcess {
            listener,
            argv: daemon.argv,
        });
    }
    if generation
        .listeners
        .iter()
        .any(|(_, _, inode)| shared.contains(inode))
    {
        return Err(Listener);
    }
    Ok(Snapshot {
        instance: instance(&dns.argv)?.to_owned(),
        primary,
        primary_listeners,
        generated: config.generated,
        included: config.included,
        resolv_servers: config.servers,
        proxies,
        generation,
    })
}

pub(super) fn snapshot_at(root: &Path) -> Check<Snapshot> {
    stable(|| collect(root))
}

pub(super) fn stable(mut read: impl FnMut() -> Check<Snapshot>) -> Check<Snapshot> {
    let first = read()?;
    let second = read()?;
    if second != first {
        eprintln!(
            "minos: DNS changed files={} services={} sockets={}",
            first.generation.files != second.generation.files,
            first.generation.processes != second.generation.processes,
            first.generation.listeners != second.generation.listeners
        );
        return Err(Stale);
    }
    Ok(first)
}

#[test]
fn only_detached_identical_generated_dnsmasq_text_is_acceptable() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!("minos-jail-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let uid = fs::metadata(&root).unwrap().uid();
    let pinned_pair = |bytes: &str, detached: bool, budget: usize, mode: u32| {
        fs::write(root.join("host"), "no-resolv\n").unwrap();
        fs::write(root.join("jail"), bytes).unwrap();
        for path in ["host", "jail"] {
            fs::set_permissions(root.join(path), fs::Permissions::from_mode(mode)).unwrap();
        }
        let dir = File::open(&root).unwrap();
        let host = descend(&dir, "/host").unwrap();
        let jail = descend(&dir, "/jail").unwrap();
        let keep = jail.try_clone().unwrap();
        if detached {
            fs::remove_file(root.join("jail")).unwrap();
        }
        let mut generation = Generation::default();
        let mut sources = Sources {
            host: dir.try_clone().unwrap(),
            jail: dir,
            generation: &mut generation,
            remaining: budget,
        };
        sources.generated_pair("cfg01411c", host, jail, uid)?;
        Ok::<_, ObserveError>((generation, keep))
    };
    assert!(pinned_pair("no-resolv\n", false, 20, 0o644).is_err());
    assert!(pinned_pair("no-resolv\r", true, 20, 0o644).is_err());
    assert!(pinned_pair("no-resolv\n", true, 19, 0o644).is_err());
    let a = pinned_pair("no-resolv\n", true, 20, 0o644).unwrap();
    assert_eq!(a.0.files.len(), 2);
    let b = pinned_pair("no-resolv\n", true, 20, 0o644).unwrap();
    assert!(a.0 != b.0);
    fs::hard_link(root.join("host"), root.join("extra")).unwrap();
    assert!(pinned_pair("no-resolv\n", true, 20, 0o644).is_err());
    fs::remove_file(root.join("extra")).unwrap();
    for mode in [0o666, 0o4644] {
        assert!(pinned_pair("no-resolv\n", true, 20, mode).is_err());
    }
    fs::set_permissions(root.join("host"), fs::Permissions::from_mode(0o644)).unwrap();
    let dir = File::open(&root).unwrap();
    let host = descend(&dir, "/host").unwrap();
    let mut generation = Generation::default();
    let mut sources = Sources {
        host: dir.try_clone().unwrap(),
        jail: dir,
        generation: &mut generation,
        remaining: 100,
    };
    for (instance, owner) in [("../resolv.conf", uid), ("cfg01411c", uid ^ 1)] {
        assert!(sources
            .generated_pair(
                instance,
                host.try_clone().unwrap(),
                a.1.try_clone().unwrap(),
                owner
            )
            .is_err());
    }
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn boot_denies_extra_dns_sources_before_wan() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let root = std::env::temp_dir().join(format!("minos-includes-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let uid = fs::metadata(&root).unwrap().uid();
    for dir in ["etc", "usr/share/dnsmasq", "tmp/dnsmasq.cfg01.d"] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    let check = || boot_includes(&root, uid, "cfg01");
    let plain = root.join("etc/dnsmasq.conf");
    fs::write(&plain, "# stock\n").unwrap();
    let zone = root.join("usr/share/dnsmasq/rfc6761.conf");
    fs::write(&zone, "server=/invalid/\n").unwrap();
    check().unwrap();
    for path in [&plain, &zone, &root.join("tmp/dnsmasq.cfg01.d/extra")] {
        for bad in [
            "server=198.51.100.1",
            "server=/corp/198.51.100.2",
            "conf-file=/etc/custom",
        ] {
            fs::write(path, bad).unwrap();
            assert!(check().is_err());
        }
        fs::write(path, "# local\n").unwrap();
    }
    check().unwrap();
    let override_path = root.join("etc/dnsmasq.cfg01.conf");
    fs::write(&override_path, "# unmanaged\n").unwrap();
    assert!(check().is_err());
    fs::remove_file(override_path).unwrap();
    fs::set_permissions(&plain, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(check().is_err());
    fs::remove_file(&plain).unwrap();
    symlink("missing", &plain).unwrap();
    assert!(check().is_err());
    fs::remove_dir_all(root).unwrap();
}
