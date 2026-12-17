//! Linux adapter for the serialized transaction controller. Guard means all
//! diversion and user access to mutable listeners are fenced externally,
//! including during rollback. No method installs routing or firewall rules.
//! Engine absence is a separate controller event (router output returns to
//! native routing, client transit stays behind the independent barrier).
//! Deployment prerequisite: procd or an independent watchdog must fence
//! access and terminate the whole service group on supervisor crash or
//! missed heartbeat. Drop cannot provide crash recovery or reap a task
//! stuck in uninterruptible kernel sleep. Never share SIGCHLD reaping.
pub use super::probe::HealthState;
pub(crate) use super::probe::Transient;
use super::{probe::Plan, PrivateConfig};
use crate::{
    model::Health,
    relay::server::{Front, Worker},
};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::{self, Read, Write},
    net::{IpAddr, Shutdown, SocketAddr},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{fs::MetadataExt, net::UnixStream},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

#[derive(Debug, Eq, PartialEq, Clone, Copy)]
pub enum Fault {
    Changed,
    Uncertified,
    Config,
    Guard,
    Clock,
    Engine,
    Timeout,
    Payload,
    Helper,
    Backoff,
    Rollback,
}
impl From<io::Error> for Fault {
    fn from(_: io::Error) -> Self {
        Self::Engine
    }
}

pub enum Class {
    Block,
    Direct,
    ClientNode(HealthState),
    RouterNode(HealthState),
}
#[derive(Debug, Eq, PartialEq)]
pub enum Decision {
    Block,
    Direct,
    Tunnel,
    NativeEligible,
}
/// Advisory only, after live classification. Never bypass classification
/// for an entire profile when one of its nodes fails.
pub fn select(class: Class, kill_switch: bool) -> Decision {
    match class {
        Class::Direct => Decision::Direct,
        Class::ClientNode(HealthState::Healthy) | Class::RouterNode(HealthState::Healthy) => {
            Decision::Tunnel
        }
        Class::ClientNode(HealthState::Failed) if !kill_switch => Decision::NativeEligible,
        _ => Decision::Block,
    }
}

const LIMIT: Duration = Duration::from_secs(30);
// Separate budgets for cold GeoSite parsing during preflight and startup.
const LOAD: Duration = Duration::from_secs(20);
fn remaining(end: Instant) -> Result<(), Fault> {
    if Instant::now() >= end {
        Err(Fault::Timeout)
    } else {
        Ok(())
    }
}
fn pause(end: Instant) -> Result<(), Fault> {
    remaining(end)?;
    sleep(Duration::from_millis(10).min(end.saturating_duration_since(Instant::now())));
    remaining(end)
}

pub(super) struct Process {
    child: Child,
    channel: UnixStream,
}
impl Process {
    pub fn launch(
        mut cmd: Command,
        mut input: &[u8],
        end: Instant,
        capture: bool,
    ) -> Result<Self, Fault> {
        remaining(end)?;
        let (channel, peer) = UnixStream::pair()?;
        channel.set_nonblocking(true)?;
        let output = if capture {
            Stdio::from(OwnedFd::from(peer.try_clone()?))
        } else {
            Stdio::null()
        };
        let child = cmd
            .current_dir("/")
            .stdin(OwnedFd::from(peer))
            .stdout(output)
            .stderr(Stdio::null())
            .spawn()?;
        drop(cmd);
        let mut proc = Self { child, channel };
        while !input.is_empty() {
            remaining(end)?;
            match proc.channel.write(input) {
                Ok(0) => return Err(Fault::Engine),
                Ok(n) => input = &input[n..],
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => pause(end)?,
                Err(_) => return Err(Fault::Engine),
            }
        }
        proc.channel.shutdown(Shutdown::Write)?;
        Ok(proc)
    }
    pub fn finish(&mut self, end: Instant) -> Result<Vec<u8>, Fault> {
        let (code, out) = self.outcome(end)?;
        if code != Some(0) {
            return Err(Fault::Engine);
        }
        Ok(out)
    }
    pub(super) fn outcome(&mut self, end: Instant) -> Result<(Option<i32>, Vec<u8>), Fault> {
        loop {
            remaining(end)?;
            if let Some(status) = self.child.try_wait()? {
                let mut out = vec![];
                (&self.channel).take(4).read_to_end(&mut out)?;
                remaining(end)?;
                return Ok((status.code(), out));
            }
            pause(end)?;
        }
    }
    fn terminate(&mut self) -> Result<(), Fault> {
        // Only the unreaped child owned by this handle. No PID files or kill-by-name.
        if self.child.try_wait()?.is_some() {
            return Ok(());
        }
        self.child.kill()?;
        let end = Instant::now() + Duration::from_secs(1);
        while self.child.try_wait()?.is_none() {
            pause(end)?
        }
        Ok(())
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.terminate();
    }
}

#[derive(Hash, Eq, PartialEq)]
struct Socket {
    addr: SocketAddr,
    udp: bool,
}

/// Separate local engine only. Reserve two private ports per affected
/// listener and supply this engine's own DNS inputs and reserved pool.
pub struct Local<'a> {
    pub inputs: &'a super::Inputs,
    pub health: &'a Health,
    pub first_private: u16,
    pub probe_ip: IpAddr,
    pub first_probe: u16,
    pub dual_stack: &'a [u16],
}
impl Local<'_> {
    pub fn candidate(
        &self,
        doc: &crate::model::Document,
        policy: &crate::transit::Policy,
        inventory: &crate::transit::Inventory,
        resolve: impl FnMut(&str) -> Option<IpAddr>,
        accepted_insecure: &[&str],
    ) -> Result<Candidate, super::Error> {
        self.candidate_for(doc, policy, inventory, resolve, accepted_insecure, None)
    }
    pub(crate) fn candidate_for(
        &self,
        doc: &crate::model::Document,
        policy: &crate::transit::Policy,
        inventory: &crate::transit::Inventory,
        resolve: impl FnMut(&str) -> Option<IpAddr>,
        accepted_insecure: &[&str],
        qualification: Option<&Health>,
    ) -> Result<Candidate, super::Error> {
        use super::{inbound, outbound, Error};
        if !self.inputs.transparent.is_empty() {
            return Err(Error::Unsupported);
        }
        let mut config = outbound::compile(
            doc,
            policy,
            inventory,
            resolve,
            &self.inputs.reserved(),
            accepted_insecure,
        )?;
        let mut fronts = vec![];
        inbound::install(
            doc,
            policy,
            self.inputs,
            &mut config,
            super::Binding::Legacy,
            Some(inbound::Adapter {
                next: self.first_private,
                fronts: &mut fronts,
                dual_stack: self.dual_stack,
            }),
        )?;
        let mut c = Candidate::qualified(
            config,
            self.health,
            self.probe_ip,
            self.first_probe,
            self.dual_stack,
            qualification,
        )
        .map_err(|_| Error::Listener)?;
        if fronts.len() > 4
            || fronts
                .iter()
                .any(|f| c.plan.probes.values().any(|p| p.port == f.addr.port()))
        {
            return Err(Error::Limit);
        }
        c.fronts = fronts;
        Ok(c)
    }
}

pub struct Candidate {
    fronts: Vec<Front>,
    input: Vec<u8>,
    sockets: HashSet<Socket>,
    dynamic: HashSet<u16>,
    plan: Plan,
}
impl Candidate {
    pub(crate) fn same_static_input(&self, other: &Self) -> bool {
        self.fronts.is_empty()
            && other.fronts.is_empty()
            && self.input == other.input
            && self.sockets == other.sockets
            && self.dynamic == other.dynamic
            && self.plan.same_static_input(&other.plan)
    }
    pub(crate) fn ports(&self) -> impl Iterator<Item = u16> + '_ {
        self.sockets
            .iter()
            .map(|s| s.addr.port())
            .chain(self.fronts.iter().map(|f| f.addr.port()))
    }

    /// Supply the approved bootstrap IP for the HTTPS 204 probe and reserve
    /// contiguous loopback ports for the selected nodes in stable ID order.
    /// Xray expands IPv4 wildcards to dual stack. Require explicit firewall4
    /// approval for both families on each wildcard user listener.
    pub fn new(
        config: PrivateConfig,
        health: &Health,
        ip: IpAddr,
        first: u16,
        dual_stack: &[u16],
    ) -> Result<Self, Fault> {
        Self::qualified(config, health, ip, first, dual_stack, None)
    }
    pub(crate) fn qualified(
        mut config: PrivateConfig,
        health: &Health,
        ip: IpAddr,
        first: u16,
        dual_stack: &[u16],
        qualification: Option<&Health>,
    ) -> Result<Self, Fault> {
        let plan = Plan::install(&mut config, health, ip, first, qualification)?;
        let mut sockets = HashSet::new();
        let mut dynamic = HashSet::new();
        for inbound in config.config["inbounds"].as_array().ok_or(Fault::Config)? {
            let ip: IpAddr = inbound["listen"]
                .as_str()
                .ok_or(Fault::Config)?
                .parse()
                .map_err(|_| Fault::Config)?;
            let port = inbound["port"].as_u64().ok_or(Fault::Config)? as u16;
            let ip = ip.to_canonical();
            let ip = if ip.is_unspecified() && inbound["settings"]["followRedirect"] != true {
                if !dual_stack.contains(&port) {
                    return Err(Fault::Config);
                }
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
            } else {
                ip
            };
            let addr = SocketAddr::new(ip, port);
            sockets.insert(Socket { addr, udp: false });
            // Mixed ASSOCIATE allocates dynamic UDP sockets. Never report a
            // static UDP listener for it. Reject conflicting reservations.
            if inbound["settings"]["udp"] == true {
                dynamic.insert(port);
            }
            if inbound["settings"]["network"] == "tcp,udp" {
                sockets.insert(Socket { addr, udp: true });
            }
        }
        if sockets.is_empty() || sockets.len() > 512 {
            return Err(Fault::Config);
        }
        let mut input = vec![];
        config
            .write_private(&mut input)
            .map_err(|_| Fault::Config)?;
        if input.len() > 16 << 20 {
            return Err(Fault::Config);
        }
        Ok(Self {
            fronts: vec![],
            plan,
            input,
            sockets,
            dynamic,
        })
    }
}

// /proc prints each native-endian u32 separately, including for IPv6.
fn address(s: &str) -> Option<SocketAddr> {
    let (host, port) = s.split_once(':')?;
    let word = |s: &str| u32::from_str_radix(s, 16).ok().map(u32::to_ne_bytes);
    let ip = match host.len() {
        8 => IpAddr::from(word(host)?),
        32 => {
            let mut buf = [0; 16];
            for (i, dst) in buf.chunks_exact_mut(4).enumerate() {
                dst.copy_from_slice(&word(host.get(i * 8..i * 8 + 8)?)?)
            }
            IpAddr::from(buf).to_canonical()
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, u16::from_str_radix(port, 16).ok()?))
}
fn owns(pid: u32, candidate: &Candidate, end: Instant) -> Result<bool, Fault> {
    let expected = &candidate.sockets;
    let mut fds = HashSet::new();
    for (i, file) in fs::read_dir(format!("/proc/{pid}/fd"))?.enumerate() {
        if i >= 16384 {
            return Err(Fault::Engine);
        }
        remaining(end)?;
        if let Ok(link) = fs::read_link(file?.path()) {
            if link.as_os_str().as_encoded_bytes().starts_with(b"socket:[") {
                fds.insert(link);
            }
        }
    }
    let mut found = HashSet::new();
    for table in ["tcp", "tcp6", "udp", "udp6"] {
        let udp = table.starts_with("udp");
        if candidate.dynamic.is_empty() && !expected.iter().any(|s| s.udp == udp) {
            continue;
        }
        let mut data = String::new();
        File::open(format!("/proc/net/{table}"))?
            .take(4 << 20)
            .read_to_string(&mut data)?;
        if data.len() >= 4 << 20 {
            return Err(Fault::Engine);
        }
        for line in data.lines().skip(1) {
            remaining(end)?;
            let mut f = line.split_ascii_whitespace();
            let local = f.nth(1).ok_or(Fault::Engine)?;
            let listening = f.nth(1) == Some(if udp { "07" } else { "0A" });
            // A connected UDP socket still reserves its local address.
            if !udp && !listening {
                continue;
            }
            let inode = f.nth(5).ok_or(Fault::Engine)?;
            let addr = address(local).ok_or(Fault::Engine)?;
            let socket = Socket { addr, udp };
            let owned = fds.contains(Path::new(&format!("socket:[{inode}]")));
            // Socket tables and fd links are not an atomic snapshot. During
            // startup a new listener can appear between the two reads.
            if listening && expected.contains(&socket) {
                if !owned || !found.insert(socket) {
                    return Ok(false);
                }
                continue;
            }
            if !owned
                && ((udp && candidate.dynamic.contains(&addr.port()))
                    || expected.iter().any(|s| {
                        s.udp == udp
                            && s.addr.port() == addr.port()
                            && (s.addr == addr
                                || s.addr.ip().is_unspecified()
                                || addr.ip().is_unspecified())
                    }))
            {
                return Err(Fault::Engine);
            }
        }
    }
    Ok(found.len() == expected.len())
}

struct Running {
    worker: Option<Worker>,
    process: Process,
    candidate: Candidate,
}
impl Running {
    fn verify(&mut self, binary: &File, end: Instant) -> Result<bool, Fault> {
        if self.worker.as_ref().is_some_and(|w| !w.live()) {
            return Err(Fault::Engine);
        }
        let child = &mut self.process.child;
        if child.try_wait()?.is_some() {
            return Err(Fault::Engine);
        }
        let exe = fs::metadata(format!("/proc/{}/exe", child.id()))?;
        let pinned = binary.metadata()?;
        if (exe.dev(), exe.ino()) != (pinned.dev(), pinned.ino()) {
            return Err(Fault::Engine);
        }
        let ok = owns(child.id(), &self.candidate, end)?;
        if child.try_wait()?.is_some() {
            return Err(Fault::Engine);
        }
        remaining(end)?;
        Ok(ok)
    }
}

// Drift detection under the installer's exclusive generation lock. This
// does not replace signed component verification by the installer.
#[derive(PartialEq)]
struct Stamp(u64, u64, u64, i64, i64);
impl Stamp {
    fn from_metadata(m: fs::Metadata) -> Result<Self, Fault> {
        if !m.is_file() {
            return Err(Fault::Config);
        }
        Ok(Self(m.dev(), m.ino(), m.size(), m.ctime(), m.ctime_nsec()))
    }
}
fn stamp(path: &Path) -> Result<Option<Stamp>, Fault> {
    match fs::metadata(path) {
        Ok(m) => Stamp::from_metadata(m).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => Err(Fault::Config),
    }
}
pub(super) fn engine_command(binary: &File, assets: &Path, test: bool) -> io::Result<Command> {
    // Linux may clear the parent-death signal when exec changes credentials.
    // Check the pinned executable itself under the existing installer lock.
    let meta = binary.metadata()?;
    if !meta.is_file() || meta.mode() & 0o6000 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // SAFETY: the descriptor is live. A zero-sized query writes no bytes.
    let size = unsafe {
        libc::fgetxattr(
            binary.as_raw_fd(),
            c"security.capability".as_ptr(),
            std::ptr::null_mut(),
            0,
        )
    };
    if size >= 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let error = io::Error::last_os_error();
    if !matches!(error.raw_os_error(), Some(libc::ENODATA | libc::ENOTSUP)) {
        return Err(error);
    }
    let mut cmd = Command::new(format!("/proc/self/fd/{}", binary.as_raw_fd()));
    // A transparent UDP client can alternate direct and protected destinations
    // on one source socket. Xray 26.11.9 otherwise reuses its first route.
    cmd.env_clear()
        .env("XRAY_LOCATION_ASSET", assets)
        .env("XRAY_CONE_DISABLED", "true");
    cmd.arg("run");
    if test {
        cmd.arg("-test");
    }
    cmd.args(["-config", "stdin:"]);
    Ok(bind_lifetime(cmd))
}

fn bind_lifetime(cmd: Command) -> Command {
    use std::os::unix::process::CommandExt;
    let parent = std::process::id();
    let mut cmd = cmd;
    // SAFETY: only async-signal-safe Linux syscalls after fork.
    // Check PPID after arming to close the parent-exit race.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() as u32 != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
    cmd
}
#[cfg(test)]
#[test]
fn child_dies_with_launching_thread() {
    use std::os::unix::process::ExitStatusExt;
    let mut child = std::thread::spawn(|| {
        let mut command = Command::new("/bin/sleep");
        command.arg("10");
        bind_lifetime(command).spawn().unwrap()
    })
    .join()
    .unwrap();
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert_eq!(status.signal(), Some(libc::SIGKILL));
            return;
        }
        if Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child outlived its controller")
        }
        sleep(Duration::from_millis(10));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PathLoss {
    Exit,
    Peer(Transient),
}

pub struct Supervisor {
    assets: PathBuf,
    files: Vec<(PathBuf, Option<Stamp>)>,
    binary: File,
    binary_path: PathBuf,
    identity: Stamp,
    certified_udp: bool,
    ca: Option<PathBuf>,
    ca_dir: Option<PathBuf>,
    running: Option<Running>,
    parked: Option<Candidate>,
}
impl Supervisor {
    /// Trusted installation paths only. Pin the executable across replacement
    /// by rename. The installer must keep its assets and trust store immutable.
    pub fn new(binary: PathBuf, assets: PathBuf, ca: Option<PathBuf>) -> Result<Self, Fault> {
        if !binary.is_absolute()
            || !assets.is_absolute()
            || !assets.is_dir()
            || ca
                .as_ref()
                .is_some_and(|p| !p.is_absolute() || !p.is_file())
        {
            return Err(Fault::Config);
        }
        let mut files = vec![];
        for path in [
            assets.join("geoip.dat"),
            assets.join("geosite.dat"),
            PathBuf::from("/usr/bin/curl"),
        ]
        .into_iter()
        .chain(ca.iter().cloned())
        {
            let id = stamp(&path)?;
            files.push((path, id));
        }
        let binary_path = binary;
        let identity = stamp(&binary_path)?.ok_or(Fault::Engine)?;
        let binary = File::open(&binary_path)?;
        let supervisor = Self {
            binary_path,
            identity,
            certified_udp: false,
            assets,
            files,
            binary,
            ca,
            ca_dir: None,
            running: None,
            parked: None,
        };
        supervisor.unchanged()?;
        Ok(supervisor)
    }

    /// Privileged controller only. Supply the SHA-256 from an authenticated
    /// compatibility manifest or an isolated destination-isolation test.
    /// Never derive trust from configuration, version or the installed path.
    /// Hold the installer lock and only replace immutable files by rename.
    pub fn with_transparent_udp(mut self, certified_sha256: [u8; 32]) -> Result<Self, Fault> {
        self.unchanged()?;
        let digest = super::capability::sha256(&self.binary)?;
        self.unchanged()?;
        if digest != certified_sha256 {
            return Err(Fault::Uncertified);
        }
        self.certified_udp = true;
        Ok(self)
    }
    /// Test an already authenticated, immutable installation under the
    /// installer lock. This does not authenticate code or promote an update.
    /// Use a fresh supervisor, separate from the active generation.
    pub fn qualify_transparent_udp(mut self) -> Result<Self, Fault> {
        use super::sandbox::{run, Job};
        let end = Instant::now() + Duration::from_secs(10);
        self.unchanged()?;
        let result = run(
            Job::Qualify(self.binary.try_clone()?, self.assets.clone()),
            end,
        );
        self.unchanged()?;
        remaining(end)?;
        result.map_err(|_| Fault::Uncertified)?;
        self.certified_udp = true;
        Ok(self)
    }
    fn unchanged(&self) -> Result<(), Fault> {
        if stamp(&self.binary_path)
            .map_err(|_| Fault::Changed)?
            .as_ref()
            != Some(&self.identity)
            || Stamp::from_metadata(self.binary.metadata()?)? != self.identity
        {
            return Err(Fault::Changed);
        }
        for (path, id) in &self.files {
            if stamp(path).map_err(|_| Fault::Changed)? != *id {
                return Err(Fault::Changed);
            }
        }
        Ok(())
    }
    fn launch(&self, c: &Candidate, test: bool, end: Instant) -> Result<Process, Fault> {
        self.unchanged()?;
        if !self.certified_udp && c.sockets.iter().any(|socket| socket.udp) {
            return Err(Fault::Uncertified);
        }
        let cmd = engine_command(&self.binary, &self.assets, test)?;
        Process::launch(cmd, &c.input, end, false)
    }
    fn start(&mut self, mut c: Candidate, end: Instant) -> Result<(), Fault> {
        for p in c.plan.probes.values_mut() {
            p.reset()
        }
        let process = self.launch(&c, false, end)?;
        let mut running = Running {
            worker: None,
            process,
            candidate: c,
        };
        let startup = end.min(Instant::now() + LOAD);
        for _ in 0..2 {
            pause(startup)?;
            while !running.verify(&self.binary, startup)? {
                pause(startup)?
            }
        }
        if !running.candidate.fronts.is_empty() {
            running.worker = Some(Worker::start(
                running.candidate.fronts.clone(),
                running.process.child.id(),
            )?);
            if !running.verify(&self.binary, startup)? {
                return Err(Fault::Engine);
            }
        }
        self.running = Some(running);
        Ok(())
    }
    /// Validate a borrowed candidate with Xray -test. Does not prove readiness.
    pub fn preflight(&self, c: &Candidate) -> Result<(), Fault> {
        let end = Instant::now() + LOAD;
        self.launch(c, true, end)?.finish(end)?;
        self.unchanged()
    }

    /// Calls must be serialized. Hold the external guard until the controller
    /// independently confirms readiness. A restored policy starts with unknown
    /// health and may still need intervention if its old node has gone down.
    pub fn replace(
        &mut self,
        c: Candidate,
        mut guarded: impl FnMut() -> bool,
        mut synced: impl FnMut() -> bool,
    ) -> Result<(), Fault> {
        if !guarded() {
            return Err(Fault::Guard);
        }
        self.clock(synced())?;
        self.preflight(&c)?;
        if !guarded() {
            return Err(Fault::Guard);
        }
        self.clock(synced())?;
        self.unchanged()?;
        if let Some(r) = &mut self.running {
            r.worker.take();
            r.process.terminate()?
        }
        let previous = self.running.take().map(|r| r.candidate);
        let end = Instant::now() + LIMIT;
        let result = self
            .start(c, end)
            .and_then(|_| if guarded() { Ok(()) } else { Err(Fault::Guard) })
            .and_then(|_| self.validate(end, &mut synced))
            .and_then(|_| if guarded() { Ok(()) } else { Err(Fault::Guard) });
        if let Err(fault) = result {
            self.stop().map_err(|_| Fault::Rollback)?;
            if let Some(old) = previous {
                if !guarded() {
                    return Err(Fault::Rollback);
                }
                let end = Instant::now() + LIMIT;
                self.start(old, end).map_err(|_| Fault::Rollback)?;
                self.validate(end, &mut synced)
                    .map_err(|_| Fault::Rollback)?;
                if !guarded() {
                    return Err(Fault::Rollback);
                }
            }
            return Err(fault);
        }
        Ok(())
    }
    fn validate(&mut self, end: Instant, synced: &mut impl FnMut() -> bool) -> Result<(), Fault> {
        let ids: Vec<_> = self
            .running
            .as_ref()
            .ok_or(Fault::Engine)?
            .candidate
            .plan
            .probes
            .keys()
            .cloned()
            .collect();
        for id in ids {
            self.clock(synced())?;
            let result = self.poll(&id, end);
            self.clock(synced())?;
            result?;
        }
        self.ready(synced())?;
        remaining(end)
    }
    fn clock(&mut self, synced: bool) -> Result<(), Fault> {
        if synced {
            return Ok(());
        }
        if let Some(r) = &mut self.running {
            for p in r.candidate.plan.probes.values_mut() {
                p.reset()
            }
        }
        Err(Fault::Clock)
    }
    fn live(&mut self, synced: bool) -> Result<&mut Running, Fault> {
        self.clock(synced)?;
        self.unchanged()?;
        let r = self.running.as_mut().ok_or(Fault::Engine)?;
        let status = r.verify(&self.binary, Instant::now() + Duration::from_secs(1));
        if !matches!(status, Ok(true)) {
            for p in r.candidate.plan.probes.values_mut() {
                p.reset()
            }
            return Err(Fault::Engine);
        }
        Ok(r)
    }
    pub(crate) fn retained_pid(
        &mut self,
        candidate: &Candidate,
        synced: bool,
    ) -> Result<u32, Fault> {
        if self.parked.is_some()
            || !self
                .running
                .as_ref()
                .is_some_and(|r| r.candidate.same_static_input(candidate))
        {
            return Err(Fault::Config);
        }
        self.ready(synced)
    }
    pub fn ready(&mut self, synced: bool) -> Result<u32, Fault> {
        let r = self.live(synced)?;
        let now = Instant::now();
        if r.candidate
            .plan
            .probes
            .values()
            .all(|p| p.state(now) == HealthState::Healthy)
        {
            Ok(r.process.child.id())
        } else {
            Err(Fault::Payload)
        }
    }
    pub fn state(&mut self, id: &str, synced: bool) -> Result<HealthState, Fault> {
        Ok(self
            .live(synced)?
            .candidate
            .plan
            .probes
            .get(id)
            .ok_or(Fault::Config)?
            .state(Instant::now()))
    }
    fn poll(&mut self, id: &str, end: Instant) -> Result<(), Fault> {
        let plan = &mut self.running.as_mut().ok_or(Fault::Engine)?.candidate.plan;
        plan.probes.get_mut(id).ok_or(Fault::Config)?.check(
            &plan.url,
            self.ca.as_deref(),
            self.ca_dir.as_deref(),
            end,
        )
    }
    pub(crate) fn trusted_ca_dir(mut self, dir: PathBuf) -> Self {
        self.ca_dir = Some(dir);
        self
    }
    pub(crate) fn peer_success(&self, required: Option<&str>) -> Result<Option<Instant>, Fault> {
        let plan = &self.running.as_ref().ok_or(Fault::Engine)?.candidate.plan;
        if required.is_some_and(|id| {
            plan.probes.len() != 1
                || !plan.probes.contains_key(id)
                || self.ca.is_none()
                || self.ca_dir.is_none()
        }) {
            return Err(Fault::Config);
        }
        plan.oldest()
    }
    pub(crate) fn invalidate_clock(&mut self) {
        let _ = self.clock(false);
    }
    /// Recheck the entire selected generation before its proof expires.
    /// This does not retry failed probes or select alternative routes.
    pub fn renew_peers(
        &mut self,
        end: Instant,
        mut synced: impl FnMut() -> bool,
    ) -> Result<(), Fault> {
        self.live(synced())?;
        let plan = &mut self.running.as_mut().ok_or(Fault::Engine)?.candidate.plan;
        let result = plan.batch(end, |p, url| {
            p.measure(url, self.ca.as_deref(), self.ca_dir.as_deref(), end)
        });
        self.live(synced())?;
        result
    }
    pub fn check(&mut self, id: &str, mut synced: impl FnMut() -> bool) -> Result<(), Fault> {
        self.live(synced())?;
        let result = self.poll(id, Instant::now() + LIMIT);
        self.live(synced())?;
        result
    }
    // Do not infer death from a missing PID, a foreign listener or a
    // helper error. Only our unreaped child handle can witness its exit.
    pub(crate) fn loss(&mut self, synced: bool) -> Result<Option<PathLoss>, Fault> {
        self.clock(synced)?;
        self.unchanged()?;
        if self.parked.is_some() && self.running.is_none() {
            return Ok(None);
        }
        let r = self.running.as_mut().ok_or(Fault::Engine)?;
        if r.process.child.try_wait()?.is_some() {
            return Ok(Some(PathLoss::Exit));
        }
        let active = self.live(synced)?;
        let mut cause = None;
        for probe in active.candidate.plan.probes.values() {
            if let Some(reason) = probe.transient {
                cause = Some(PathLoss::Peer(reason));
            } else if probe.state(Instant::now()) != HealthState::Healthy {
                return Err(Fault::Payload);
            }
        }
        Ok(cause)
    }
    pub(crate) fn verify_parked(&self) -> Result<(), Fault> {
        if self.running.is_some() || self.parked.is_none() {
            return Err(Fault::Engine);
        }
        self.unchanged()
    }
    pub(crate) fn park(&mut self) -> Result<(), Fault> {
        self.unchanged()?;
        if let Some(mut r) = self.running.take() {
            r.worker.take();
            r.process.terminate()?;
            self.parked = Some(r.candidate);
        }
        self.verify_parked()
    }
    /// Reuse only the exact, previously validated configuration and pinned
    /// binary. Recheck all credentials, sockets and application probes.
    pub(crate) fn resume(&mut self, mut synced: impl FnMut() -> bool) -> Result<(), Fault> {
        if self.running.is_some() {
            return Err(Fault::Engine);
        }
        self.clock(synced())?;
        let candidate = self.parked.take().ok_or(Fault::Config)?;
        let end = Instant::now() + LIMIT;
        self.start(candidate, end)?;
        self.validate(end, &mut synced)
    }
    pub fn stop(&mut self) -> Result<(), Fault> {
        self.parked = None;
        if let Some(r) = &mut self.running {
            r.worker.take();
            r.process.terminate()?
        }
        self.running = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_credential_changing_exec_before_spawn() {
        use std::{os::fd::FromRawFd, os::unix::fs::PermissionsExt};
        // SAFETY: this creates a new, empty anonymous file with a static name.
        let fd = unsafe { libc::memfd_create(c"minos-lifetime-test".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        // SAFETY: fd was just created and has a single owner.
        let file = unsafe { File::from_raw_fd(fd) };
        for mode in [0o4700, 0o2700] {
            file.set_permissions(fs::Permissions::from_mode(mode))
                .unwrap();
            assert_eq!(
                engine_command(&file, Path::new("/tmp"), false)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        file.set_permissions(fs::Permissions::from_mode(0o700))
            .unwrap();
        assert!(engine_command(&file, Path::new("/tmp"), true).is_ok());
    }

    #[test]
    #[ignore = "real Xray in isolated MINOS_TOOLS Linux namespace"]
    fn engine_dies_with_launching_thread_while_handle_remains_owned() {
        use std::{net::TcpStream, os::unix::process::ExitStatusExt, thread};
        let assets = PathBuf::from(std::env::var_os("MINOS_TOOLS").unwrap()).join("xray-dist");
        let addr: SocketAddr = "127.0.0.1:18881".parse().unwrap();
        let mut engine = thread::spawn(move || {
            let file = File::open(assets.join("xray")).unwrap();
            let cmd = engine_command(&file, &assets, false).unwrap();
            let cfg = br#"{"inbounds":[{"listen":"127.0.0.1","port":18881,"protocol":"socks"}],"outbounds":[{"protocol":"blackhole"}]}"#;
            let end = Instant::now()+Duration::from_secs(8);
            let mut proc = Process::launch(cmd, cfg, end, false).unwrap();
            loop {
                assert!(proc.child.try_wait().unwrap().is_none());
                if TcpStream::connect_timeout(&addr,Duration::from_millis(100)).is_ok() { break; }
                pause(end).unwrap();
            }
            proc
        }).join().unwrap();
        let end = Instant::now() + Duration::from_secs(2);
        while engine.child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < end, "engine survived the launching thread");
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(engine.child.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err());
    }
    #[test]
    fn stalled_reader_and_stalled_exit_have_deadlines() {
        let start = Instant::now();
        let child = || {
            let mut cmd = Command::new("/usr/bin/sleep");
            cmd.env_clear().arg("20");
            cmd
        };
        assert!(matches!(
            Process::launch(
                child(),
                &vec![0; 4 << 20],
                start + Duration::from_millis(100),
                false
            ),
            Err(Fault::Timeout)
        ));
        let end = Instant::now() + Duration::from_millis(100);
        let mut p = Process::launch(child(), b"test", end, false).unwrap();
        let pid = p.child.id();
        assert_eq!(p.finish(end), Err(Fault::Timeout));
        drop(p);
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        assert!(start.elapsed() < Duration::from_secs(3));
    }
}

#[cfg(test)]
#[path = "../../tests/support/snapshot.rs"]
mod snapshot;
#[cfg(test)]
mod relay_tests {
    use super::*;
    use crate::{
        import::{preview, Snapshot},
        model::*,
        transit::{Inventory, Policy},
        xray::*,
    };
    fn imported() -> Document {
        let data = serde_json::to_vec(&snapshot::fixture()).unwrap();
        preview(Snapshot::decode(&data).unwrap())
            .unwrap()
            .into_candidate()
            .unwrap()
    }
    fn local(d: &Document) -> Result<Candidate, Error> {
        let inputs = Inputs {
            resolver: "127.0.0.1:21553".parse().unwrap(),
            transparent: vec![],
            peer_fake: Some("198.19.0.0/16".parse().unwrap()),
            fake: Some(FakePool {
                network: "198.18.0.0/16".parse().unwrap(),
                size: 4096,
            }),
        };
        Local {
            health: &Health {
                enabled: true,
                timeout_secs: 3,
                interval_secs: 60,
                probe: Some(Secret("https://test.invalid/check".into())),
            },
            inputs: &inputs,
            first_private: 23000,
            probe_ip: "127.0.0.1".parse().unwrap(),
            first_probe: 24000,
            dual_stack: &[10800, 10801, 10802],
        }
        .candidate(
            d,
            &Policy::default(),
            &Inventory::default(),
            |_| Some("127.0.0.1".parse().unwrap()),
            &["n1", "n2", "n3", "n4", "n5", "n6", "n7"],
        )
    }
    #[test]
    fn relay_requires_source_independent_policy() {
        let mut d = imported();
        local(&d).unwrap();
        d.rules
            .iter_mut()
            .find(|r| r.id == "ad")
            .unwrap()
            .alternatives[0]
            .selector
            .sources
            .push(Source::Ip("127.0.0.1".into()));
        assert!(matches!(local(&d), Err(Error::Unsupported)));
    }
    #[test]
    #[ignore = "run via lab/test_relay.py"]
    fn relay_engine() {
        let mut sup = Supervisor::new(
            PathBuf::from(std::env::var("MINOS_TOOLS").unwrap()).join("xray-dist/xray"),
            PathBuf::from(std::env::var("RELAY_ASSETS").unwrap()),
            None,
        )
        .unwrap();
        let mut d = imported();
        // Collision on the second front must tear down the first one too.
        let busy = std::net::UdpSocket::bind("127.0.0.1:10801").unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        assert!(sup.start(local(&d).unwrap(), end).is_err());
        assert!(Instant::now() < end && sup.running.is_none());
        drop(busy);
        for mode in ["import", "restart", "ports"] {
            if mode == "ports" {
                let ad = &mut d
                    .rules
                    .iter_mut()
                    .find(|r| r.id == "ad")
                    .unwrap()
                    .alternatives[0];
                ad.domains.clear();
                ad.ips = vec![Destination::Ip("127.0.0.5".into())];
                ad.selector.ports = vec![crate::model::Range {
                    start: 22000,
                    end: 22000,
                }];
            }
            let c = local(&d).unwrap();
            sup.start(c, Instant::now() + LOAD).unwrap();
            let status = Command::new("python3")
                .arg("../lab/test_relay.py")
                .arg(mode)
                .status()
                .unwrap();
            assert!(status.success());
            assert!(sup.live(true).is_ok());
            if mode == "restart" {
                let r = sup.running.as_mut().unwrap();
                r.process.terminate().unwrap();
                let end = Instant::now() + Duration::from_secs(2);
                while r.worker.as_ref().unwrap().live() {
                    pause(end).unwrap()
                }
                assert!(sup.live(true).is_err());
            }
            sup.stop().unwrap();
        }
    }
}
