use crate::model::Resolver;
use std::net::SocketAddr;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Exception {
    pub domain: String,
    /// None denotes a local-only zone.
    pub target: Option<SocketAddr>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Config {
    pub no_resolv: bool,
    pub servers: Vec<SocketAddr>,
    pub domains: Vec<Exception>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("no_resolv", &self.no_resolv)
            .field("servers", &self.servers.len())
            .field("domains", &self.domains.len())
            .finish()
    }
}

#[derive(Clone)]
pub struct Approval {
    pub domains: Vec<Exception>,
    pub system_confirmed: bool,
    /// External fail-closed protection is already installed and verified.
    pub guarded: bool,
}

#[derive(Clone)]
pub struct Proxy {
    pub running: bool,
    /// Verified package-owned bindings matching the configured instances.
    pub listeners: Vec<SocketAddr>,
}

/// Normalized inventory for exactly one primary dnsmasq.
/// Mark incomplete on unknown directives, unresolved includes, extra general
/// servers from includes, unverified local routes or resolver dependency loops.
#[derive(Clone)]
pub struct Inventory {
    /// Caller assigns a fresh generation for each snapshot, including service restarts.
    pub generation: u64,
    pub primary: SocketAddr,
    pub persisted: Config,
    /// Effective state, including all conf-file and conf-dir entries.
    pub active: Config,
    pub included: Vec<Exception>,
    pub complete: bool,
    /// Any external writer or unresolved ownership conflict.
    pub other_owner: bool,
    /// Package currently manages this primary. Conflicting observed modes set other_owner.
    pub automatic: bool,
    pub backup_present: bool,
    /// Package force_dns configured or still active. Foreign interception sets other_owner.
    pub force_dns: bool,
    pub proxy: Option<Proxy>,
    pub resolv_servers: Vec<SocketAddr>,
}

/// Ordered intentions only. Retain the guard through restart and fresh preflight.
/// Snapshot all affected state before stop can restore stale package backups.
#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    Snapshot,
    StopAutomatic,
    DisableAutomatic,
    DisableForceDns,
    /// Replace only UCI noresolv and server list. Leave includes untouched.
    Pin(Config),
    RestartProxy,
    ReloadPrimary,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    GuardRequired,
    AmbiguousOwner,
    InvalidException,
    ProxyStopped,
    ListenerMismatch,
    ProxyMissing,
    InvalidListener,
    Unsupported,
    ConfirmSystem,
    Incomplete,
    UnsafeSystem,
}

/// Fresh expected-answer successes for this inventory and service generation.
#[derive(Clone)]
pub struct Evidence {
    pub generation: u64,
    pub udp: Vec<SocketAddr>,
    pub tcp: Vec<SocketAddr>,
}

pub struct Plan {
    pub(super) generation: u64,
    pub changes: Vec<Change>,
    pub direct_exceptions: usize,
    required: Vec<SocketAddr>,
}

impl Plan {
    /// Empty until all changes are applied and independently observed.
    pub fn required(&self) -> &[SocketAddr] {
        &self.required
    }
    /// Resolver readiness only. Diversion and firewall policy are separate.
    pub fn ready(&self, e: &Evidence) -> bool {
        self.generation == e.generation
            && !self.required.is_empty()
            && self
                .required
                .iter()
                .all(|s| e.udp.contains(s) && e.tcp.contains(s))
    }
}

fn canonical(s: &SocketAddr) -> bool {
    *s == SocketAddr::new(s.ip().to_canonical(), s.port())
}

fn direct(server: &SocketAddr) -> bool {
    let ip = server.ip().to_canonical();
    canonical(server)
        && server.port() != 0
        && !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, std::net::IpAddr::V4(v) if v.is_broadcast() || v.octets()[0] == 0)
}

fn valid(d: &Exception) -> bool {
    d.domain.len() <= 253
        && d.domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        })
        && d.target.as_ref().is_none_or(direct)
}

pub(super) fn check_domains(domains: &[Exception], i: &Inventory) -> Result<(), Error> {
    // Bound comparison work before copying untrusted inventory.
    if domains.len() > 4096
        || i.active.domains.len() != domains.len()
        || i.persisted.domains.len().checked_add(i.included.len()) != Some(domains.len())
        || domains
            .iter()
            .chain(&i.active.domains)
            .chain(&i.persisted.domains)
            .chain(&i.included)
            .any(|d| d.domain.len() > 253)
    {
        return Err(Error::InvalidException);
    }
    let mut approved = domains.to_vec();
    let mut effective = i.active.domains.clone();
    let mut expected = i.persisted.domains.clone();
    expected.extend_from_slice(&i.included);
    for d in approved
        .iter_mut()
        .chain(&mut effective)
        .chain(&mut expected)
    {
        d.domain.make_ascii_lowercase();
    }
    approved.sort();
    let ambiguous = approved.windows(2).any(|pair| {
        let (x, y) = (&pair[0], &pair[1]);
        x.domain == y.domain && (x.target == y.target || x.target.is_none())
    });
    if ambiguous {
        return Err(Error::InvalidException);
    }
    effective.sort();
    expected.sort();
    if approved != effective || approved != expected || !approved.iter().all(valid) {
        return Err(Error::InvalidException);
    }
    Ok(())
}

fn check_system(a: &Approval, i: &Inventory) -> Result<(), Error> {
    if !a.system_confirmed {
        return Err(Error::ConfirmSystem);
    }
    system_inventory(i)
}

pub(super) fn system_inventory(i: &Inventory) -> Result<(), Error> {
    let c = &i.active;
    if i.automatic
        || i.force_dns
        || c.no_resolv != i.persisted.no_resolv
        || c.servers != i.persisted.servers
    {
        return Err(Error::UnsafeSystem);
    }
    let mut servers = c
        .servers
        .iter()
        .chain(i.resolv_servers.iter().filter(|_| !c.no_resolv))
        .peekable();
    if servers.peek().is_none() || !servers.all(direct) {
        return Err(Error::UnsafeSystem);
    }
    Ok(())
}

pub(crate) fn check_local_servers(servers: &[SocketAddr]) -> Result<(), Error> {
    if !(1..=16).contains(&servers.len())
        || servers.iter().enumerate().any(|(n, s)| {
            !canonical(s)
                || !s.ip().is_loopback()
                || matches!(s.port(), 0 | 53)
                || servers[..n].contains(s)
        })
    {
        return Err(Error::InvalidListener);
    }
    Ok(())
}

pub(super) fn check_proxy(servers: &[SocketAddr], i: &Inventory) -> Result<(), Error> {
    check_local_servers(servers)?;
    let proxy = i.proxy.as_ref().ok_or(Error::ProxyMissing)?;
    if !proxy.running {
        return Err(Error::ProxyStopped);
    }
    if proxy.listeners.len() != servers.len()
        || !servers.iter().all(|s| proxy.listeners.contains(s))
    {
        return Err(Error::ListenerMismatch);
    }
    Ok(())
}

fn reconcile(servers: &[SocketAddr], i: &Inventory) -> Vec<Change> {
    let mut changes = vec![];
    if i.automatic {
        changes.extend([
            Change::Snapshot,
            Change::StopAutomatic,
            Change::DisableAutomatic,
        ]);
    }
    if i.force_dns {
        changes.push(Change::DisableForceDns);
    }
    let drift = |c: &Config| !c.no_resolv || c.servers != servers;
    let pin = i.automatic || drift(&i.persisted);
    if pin {
        changes.push(Change::Pin(Config {
            no_resolv: true,
            servers: servers.to_vec(),
            domains: i.persisted.domains.clone(),
        }));
    }
    if i.automatic || i.force_dns {
        changes.push(Change::RestartProxy);
    }
    if pin || drift(&i.active) {
        changes.push(Change::ReloadPrimary);
    }
    changes
}

/// Validate configuration alignment only. This grants no right to restart
/// services, change DNS ownership or install packet interception.
pub(crate) fn aligned(resolver: &Resolver, i: &Inventory) -> Result<(), Error> {
    if i.primary != "127.0.0.1:53".parse().unwrap()
        || i.automatic
        || i.force_dns
        || i.backup_present
        || i.active.domains.iter().any(|d| d.target.is_some())
    {
        return Err(Error::AmbiguousOwner);
    }
    check_domains(&i.active.domains, i)?;
    match resolver {
        Resolver::System => system_inventory(i),
        Resolver::Dnsmasq { local_doh } => {
            check_proxy(local_doh, i)?;
            if !i.active.no_resolv
                || !i.persisted.no_resolv
                || i.active.servers != *local_doh
                || i.persisted.servers != *local_doh
            {
                return Err(Error::ListenerMismatch);
            }
            Ok(())
        }
        _ => Err(Error::Unsupported),
    }
}

/// Plan only the shared base resolver. Profile features such as ECS, hosts,
/// bootstrap, FakeDNS and interception require separate integration.
pub fn preflight(resolver: &Resolver, a: &Approval, i: &Inventory) -> Result<Plan, Error> {
    if !i.complete {
        return Err(Error::Incomplete);
    }
    if i.other_owner || (i.backup_present && !i.automatic) {
        return Err(Error::AmbiguousOwner);
    }
    if !canonical(&i.primary) || !i.primary.ip().is_loopback() || i.primary.port() != 53 {
        return Err(Error::InvalidListener);
    }
    check_domains(&a.domains, i)?;
    let mut required = vec![i.primary];
    let changes = match resolver {
        Resolver::System => {
            check_system(a, i)?;
            vec![]
        }
        Resolver::Dnsmasq { local_doh } => {
            check_proxy(local_doh, i)?;
            required.extend_from_slice(local_doh);
            reconcile(local_doh, i)
        }
        _ => return Err(Error::Unsupported),
    };
    if !changes.is_empty() {
        if !a.guarded {
            return Err(Error::GuardRequired);
        }
        required.clear();
    }
    Ok(Plan {
        generation: i.generation,
        changes,
        direct_exceptions: a.domains.iter().filter(|d| d.target.is_some()).count(),
        required,
    })
}
