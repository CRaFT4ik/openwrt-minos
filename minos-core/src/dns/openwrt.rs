//! Read-only OpenWrt resolver inventory. Sensitive fields intentionally lack Debug.
//! Assumes trusted root-owned package files, UCI libraries and a controller
//! holding the writer lock. A double read detects drift across observation,
//! but cannot exclude transient changes or prove loaded daemon state.
#[cfg(test)]
mod contracts;

use super::{
    observe::{self, ProxyProcess},
    syntax, Config, Exception, Inventory, Proxy,
};
use std::net::SocketAddr;

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Uci,
    Pending,
    SelfDependency,
    Ownership,
    Endpoint,
    Drift,
    Observation(observe::ObserveError),
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum Firewall {
    #[default]
    Unknown,
    Clear,
    Package,
    Foreign,
}

/// Supplied under the controller lock. Use a fresh generation for each
/// observation. Verify guarded restart and firewall independently.
#[derive(Default, Clone, Copy)]
pub struct Attestation {
    pub generation: u64,
    pub guarded_restart: bool,
    pub firewall: Firewall,
    pub exclusive: bool,
}

pub struct Endpoint {
    pub listener: SocketAddr,
    pub resolver_url: String,
    /// Inventory only. The caller must separately approve and attest any CA file.
    pub ca_certs_file: Option<String>,
    pub force_http1: bool,
    pub bootstrap: Vec<SocketAddr>,
    /// Explicit ECS query parameter. Says nothing about provider policy.
    pub ecs: bool,
}
pub struct Report {
    pub inventory: Inventory,
    /// Package intent only. Verify the actual nft table independently.
    pub notrack_dns: bool,
    /// Configured in package order. Only inventory.proxy.listeners records
    /// confirmed running bindings.
    pub endpoints: Vec<Endpoint>,
}
impl Report {
    pub(crate) fn resolver_ports(&self) -> Check<Vec<u16>> {
        if !self.notrack_dns {
            return Ok(vec![]);
        }
        let proxy = self.inventory.proxy.as_ref().ok_or(Ownership)?;
        if !proxy.running || proxy.listeners.is_empty() {
            return Err(Ownership);
        }
        let mut ports: Vec<_> = proxy.listeners.iter().map(SocketAddr::port).collect();
        ports.sort_unstable();
        Ok(ports)
    }
}

pub(super) struct Live<'a> {
    pub instance: &'a str,
    pub primary: SocketAddr,
    pub primary_listeners: &'a std::collections::BTreeSet<SocketAddr>,
    pub generated: &'a Config,
    pub included: &'a [Exception],
    pub proxies: &'a [ProxyProcess],
    pub resolv_servers: &'a [SocketAddr],
}
use serde::Deserialize;
use serde_json::Value;
use Failure::{Drift, Ownership, Uci};
type Check<T> = Result<T, Failure>;

#[derive(Deserialize)]
struct Packages {
    dns: Vec<Dns>,
    proxy: Vec<Value>,
}
#[derive(Deserialize)]
struct Dns {
    #[serde(rename = ".name")]
    name: String,
    #[serde(default)]
    server: Vec<String>,
    local: Option<String>,
    resolvfile: Option<String>,
    noresolv: Option<String>,
    localuse: Option<String>,
    doh_backup_server: Option<Value>,
    doh_backup_noresolv: Option<String>,
    doh_server: Option<Vec<String>>,
    #[serde(flatten)]
    extra: std::collections::BTreeMap<String, Value>,
}
#[derive(Default, Deserialize)]
struct Tuning {
    tcp_client_limit: Option<String>,
    polling_interval: Option<String>,
    max_idle_time: Option<String>,
    conn_loss_time: Option<String>,
    statistic_interval: Option<String>,
    log_limit: Option<String>,
}
impl Tuning {
    fn values(&self) -> [Option<&str>; 6] {
        [
            self.tcp_client_limit.as_deref(),
            self.polling_interval.as_deref(),
            self.max_idle_time.as_deref(),
            self.conn_loss_time.as_deref(),
            self.statistic_interval.as_deref(),
            self.log_limit.as_deref(),
        ]
    }
}
#[derive(Deserialize)]
struct Main {
    #[serde(flatten)]
    tuning: Tuning,
    dnsmasq_config_update: String,
    force_dns: String,
    #[serde(default = "default_notrack")]
    notrack_dns: String,
    force_http1: Option<String>,
    ca_certs_file: Option<String>,
    listen_addr: Option<String>,
    user: Option<String>,
    group: Option<String>,
}
// /etc/init.d/https-dns-proxy uses config_get_bool with default 1.
fn default_notrack() -> String {
    "1".into()
}
#[derive(Deserialize)]
struct Instance {
    #[serde(flatten)]
    tuning: Tuning,
    listen_port: String,
    listen_addr: Option<String>,
    resolver_url: String,
    bootstrap_dns: String,
    user: Option<String>,
    group: Option<String>,
}

fn flag(s: &str) -> Check<bool> {
    match s {
        "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(Uci),
    }
}

fn bootstrap(s: &str) -> Check<Vec<SocketAddr>> {
    let mut out = vec![];
    for item in s.split(',') {
        let addr = item
            .parse()
            .map(|ip| SocketAddr::new(ip, 53))
            .or_else(|_| item.parse())
            .map_err(|_| Failure::Endpoint)?;
        let ip = addr.ip();
        if ip != ip.to_canonical()
            || ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || addr.port() == 0
            || addr != SocketAddr::new(ip, addr.port())
            || out.len() >= 32
            || out.contains(&addr)
            || matches!(ip,std::net::IpAddr::V4(v) if v.octets()[0]==0 || v.is_broadcast())
        {
            return Err(Failure::Endpoint);
        }
        out.push(addr);
    }
    Ok(out)
}

fn ecs(url: &str) -> Check<bool> {
    let invalid = Failure::Endpoint;
    let (path, query) = url
        .split_once('?')
        .map_or((url, None), |(p, q)| (p, Some(q)));
    let host = path
        .strip_prefix("https://")
        .and_then(|v| v.split_once('/'))
        .map(|(h, _)| h)
        .ok_or(invalid)?;
    let host = match host.split_once(':') {
        Some((host, port)) => {
            let number: u16 = port.parse().map_err(|_| Failure::Endpoint)?;
            if number == 0 || port != number.to_string() {
                return Err(Failure::Endpoint);
            }
            host
        }
        None => host,
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.'))
        || url.contains(['#', '\\'])
        || !url.bytes().all(|c| c.is_ascii_graphic())
    {
        return Err(Failure::Endpoint);
    }
    match query {
        None => Ok(false),
        Some(q)
            if !q.contains(['&', ';'])
                && matches!(q.split_once('='),Some(("edns_client_subnet"|"ecs",v)) if !v.is_empty()) =>
        {
            Ok(true)
        }
        _ => Err(Failure::Endpoint),
    }
}

fn endpoint(main: &Main, i: Instance, running: &[ProxyProcess]) -> Check<Endpoint> {
    let err = || Failure::Endpoint;
    let addr = i
        .listen_addr
        .as_deref()
        .or(main.listen_addr.as_deref())
        .unwrap_or("127.0.0.1");
    let listener = SocketAddr::new(
        addr.parse().map_err(|_| err())?,
        i.listen_port.parse().map_err(|_| err())?,
    );
    if !listener.ip().is_loopback()
        || matches!(listener.port(), 0 | 53)
        || listener.port().to_string() != i.listen_port
    {
        return Err(err());
    }
    let force_http1 = flag(main.force_http1.as_deref().unwrap_or("0"))?;
    if let Some(path) = &main.ca_certs_file {
        let name = path.strip_prefix("/etc/").ok_or_else(err)?;
        if name.starts_with('.')
            || !name.ends_with(".pem")
            || name.len() > 128
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
        {
            return Err(err());
        }
    }
    if !running.is_empty() {
        let p = running
            .iter()
            .find(|p| p.listener == listener)
            .ok_or_else(err)?;
        let mut expected = vec![
            "/usr/sbin/https-dns-proxy",
            "-r",
            &i.resolver_url,
            "-p",
            &i.listen_port,
            "-b",
            &i.bootstrap_dns,
        ];
        let user = i
            .user
            .as_deref()
            .or(main.user.as_deref())
            .unwrap_or("nobody");
        let group = i
            .group
            .as_deref()
            .or(main.group.as_deref())
            .unwrap_or("nogroup");
        if force_http1 {
            expected.push("-x");
        }
        if let Some(path) = &main.ca_certs_file {
            expected.extend(["-C", path.as_str()]);
        }
        expected.extend(["-u", user, "-g", group]);
        let defaults = ["20", "120", "118", "15", "0", "0"];
        let instance = i.tuning.values();
        let global = main.tuning.values();
        let values: Vec<_> = instance
            .iter()
            .zip(global)
            .zip(defaults)
            .map(|((local, global), default)| local.or(global).unwrap_or(default))
            .collect();
        if values
            .iter()
            .any(|v| v.parse::<u32>().ok().is_none_or(|n| n.to_string() != *v))
        {
            return Err(err());
        }
        let mut current = expected[..7].to_vec();
        // OpenWrt append_parm omits values matching its fifth skip argument.
        for n in 0..2 {
            if values[n] != defaults[n] {
                current.extend([["-T", "-i"][n], values[n]]);
            }
        }
        if force_http1 {
            current.push("-x");
        }
        for n in 2..4 {
            if values[n] != defaults[n] {
                current.extend([["-m", "-L"][n - 2], values[n]]);
            }
        }
        if let Some(path) = &main.ca_certs_file {
            current.extend(["-C", path.as_str()]);
        }
        current.extend(["-u", user, "-g", group]);
        for n in 4..6 {
            if values[n] != defaults[n] {
                current.extend([["-s", "-F"][n - 4], values[n]]);
            }
        }
        if p.argv != current || addr != "127.0.0.1" {
            return Err(err());
        }
    }
    Ok(Endpoint {
        listener,
        force_http1,
        ca_certs_file: main.ca_certs_file.clone(),
        ecs: ecs(&i.resolver_url)?,
        resolver_url: i.resolver_url,
        bootstrap: bootstrap(&i.bootstrap_dns)?,
    })
}

struct Package {
    automatic: bool,
    force: bool,
    notrack_dns: bool,
    endpoints: Vec<Endpoint>,
}

fn package(rows: Vec<Value>, running: &[ProxyProcess]) -> Check<Package> {
    if rows.is_empty() {
        if !running.is_empty() {
            return Err(Ownership);
        }
        return Ok(Package {
            automatic: false,
            force: false,
            notrack_dns: false,
            endpoints: vec![],
        });
    }
    if !(2..=17).contains(&rows.len()) || rows[0][".type"] != "main" || rows[0][".name"] != "config"
    {
        return Err(Ownership);
    }
    // The audited init script has no other supported endpoint overrides.
    for (index, row) in rows.iter().enumerate() {
        for key in row.as_object().ok_or(Uci)?.keys() {
            let allowed = match key.as_str() {
                ".name" | ".type" | ".anonymous" | ".index" | "user" | "group" | "listen_addr"
                | "tcp_client_limit" | "polling_interval" | "max_idle_time" | "conn_loss_time"
                | "statistic_interval" | "log_limit" => true,
                "dnsmasq_config_update"
                | "force_http1"
                | "ca_certs_file"
                | "force_dns"
                | "canary_domains_icloud"
                | "canary_domains_mozilla"
                | "notrack_dns"
                | "force_dns_port"
                | "force_dns_src_interface"
                | "procd_trigger_wan6"
                | "heartbeat_domain"
                | "heartbeat_sleep_timeout"
                | "heartbeat_wait_timeout"
                | "force_ip_family" => index == 0,
                "listen_port" | "resolver_url" | "bootstrap_dns" => index != 0,
                _ => false,
            };
            if !allowed {
                return Err(Ownership);
            }
        }
    }
    let mut rows = rows.into_iter();
    let main: Main = serde_json::from_value(rows.next().ok_or(Uci)?).map_err(|_| Uci)?;
    let automatic = match main.dnsmasq_config_update.as_str() {
        "*" => true,
        "-" => false,
        _ => return Err(Ownership),
    };
    let mut endpoints = vec![];
    for row in rows {
        if row[".type"] != "https-dns-proxy" {
            return Err(Ownership);
        }
        let ep = endpoint(
            &main,
            serde_json::from_value(row).map_err(|_| Uci)?,
            running,
        )?;
        if endpoints
            .iter()
            .any(|e: &Endpoint| e.listener == ep.listener)
        {
            return Err(Failure::Endpoint);
        }
        endpoints.push(ep);
    }
    if !running.is_empty() && running.len() != endpoints.len() {
        return Err(Failure::Endpoint);
    }
    Ok(Package {
        automatic,
        force: flag(&main.force_dns)?,
        notrack_dns: flag(&main.notrack_dns)?,
        endpoints,
    })
}

pub(super) fn assemble(bytes: &[u8], live: Live<'_>, a: Attestation) -> Check<Report> {
    let data: Packages = serde_json::from_slice(bytes).map_err(|_| Uci)?;
    let [dns] = data.dns.as_slice() else {
        return Err(Ownership);
    };
    if dns.name != live.instance
        || dns.extra.keys().any(|k| {
            !matches!(
                k.as_str(),
                ".type"
                    | ".index"
                    | ".anonymous"
                    | "domainneeded"
                    | "boguspriv"
                    | "filterwin2k"
                    | "localise_queries"
                    | "rebind_protection"
                    | "rebind_localhost"
                    | "domain"
                    | "expandhosts"
                    | "nonegcache"
                    | "cachesize"
                    | "authoritative"
                    | "readethers"
                    | "leasefile"
                    | "nonwildcard"
                    | "localservice"
                    | "ednspacket_max"
                    | "filter_aaaa"
                    | "filter_a"
                    | "dnssec"
                    | "dnsseccheckunsigned"
                    | "logqueries"
                    | "logdhcp"
                    | "dnsforwardmax"
                    | "addnhosts"
            )
        })
    {
        return Err(Ownership);
    }
    if let Some(localuse) = &dns.localuse {
        flag(localuse)?;
    }
    let persisted = syntax::parse_uci(
        flag(dns.noresolv.as_deref().unwrap_or("0"))?,
        dns.local.as_deref(),
        &dns.server,
    )
    .map_err(|_| Uci)?;
    if &persisted != live.generated
        || dns
            .resolvfile
            .as_deref()
            .is_some_and(|s| s != "/tmp/resolv.conf.d/resolv.conf.auto")
    {
        return Err(Drift);
    }
    let Package {
        automatic,
        force,
        notrack_dns,
        endpoints,
    } = package(data.proxy, live.proxies)?;
    let listeners: Vec<_> = endpoints.iter().map(|e| e.listener).collect();
    let running = !live.proxies.is_empty();
    let backup_present = dns.doh_backup_noresolv.is_some() || dns.doh_backup_server.is_some();
    if (automatic && running) != backup_present
        || backup_present != dns.doh_server.is_some()
        || dns.doh_backup_noresolv.is_some() != dns.doh_backup_server.is_some()
    {
        return Err(Ownership);
    }
    if let Some(b) = &dns.doh_backup_server {
        if b != "" {
            let entries: Vec<String> = serde_json::from_value(b.clone()).map_err(|_| Uci)?;
            if entries.is_empty() {
                return Err(Uci);
            }
            // Repeated package updates can append entries after the initial
            // empty sentinel. Validate the tail without activating backups.
            let start = usize::from(entries[0].is_empty());
            syntax::parse_uci(false, None, &entries[start..]).map_err(|_| Uci)?;
        }
    }
    if !matches!(
        dns.doh_backup_noresolv.as_deref(),
        None | Some("0" | "1" | "-1")
    ) {
        return Err(Uci);
    }
    if let Some(s) = &dns.doh_server {
        let claimed = syntax::parse_uci(true, None, s).map_err(|_| Uci)?;
        if claimed.servers != listeners || !claimed.domains.is_empty() {
            return Err(Ownership);
        }
    }
    if automatic
        && running
        && (!persisted.no_resolv || listeners.iter().any(|s| !persisted.servers.contains(s)))
    {
        return Err(Ownership);
    }
    let mut active = live.generated.clone();
    active.domains.extend_from_slice(live.included);
    let mut upstreams = active.servers.iter().chain(live.resolv_servers);
    let split = active.domains.iter().filter_map(|d| d.target.as_ref());
    let bootstrap = endpoints
        .iter()
        .filter(|_| running)
        .flat_map(|e| &e.bootstrap);
    if upstreams
        .clone()
        .chain(split)
        .chain(bootstrap)
        .any(|addr| live.primary_listeners.contains(addr))
    {
        return Err(Failure::SelfDependency);
    }
    let local_routes_verified = upstreams
        .all(|server| !server.ip().is_loopback() || (running && listeners.contains(server)));
    let inventory = Inventory {
        generation: a.generation,
        primary: live.primary,
        persisted,
        active,
        included: live.included.to_vec(),
        complete: local_routes_verified && a.guarded_restart && a.firewall != Firewall::Unknown,
        other_owner: !a.exclusive
            || a.firewall == Firewall::Foreign
            || (endpoints.is_empty() && a.firewall == Firewall::Package),
        automatic,
        backup_present,
        force_dns: force || a.firewall == Firewall::Package,
        proxy: (!endpoints.is_empty()).then_some(Proxy {
            running,
            listeners: if running { listeners } else { vec![] },
        }),
        resolv_servers: live.resolv_servers.to_vec(),
    };
    Ok(Report {
        inventory,
        notrack_dns,
        endpoints,
    })
}

// The script never writes and never interpolates configuration into code.
// Each foreach traverses real UCI section order. Use fresh cursors for
// changes checks because a loaded cursor can cache stale deltas.
const READ: &str = r#"
import { cursor } from 'uci';
let proxy = 'https-dns-proxy';
let packages = getenv('MINOS_PROXY') == '1' ? ['dhcp', proxy] : ['dhcp'];
function clean(c, name) {
 let changes = c.changes(name);
 if (type(changes) != 'object') exit(2);
 if (length(keys(changes))) exit(3);
}
// Absolute libuci loads select only committed files. A separate savedir
// would still search /tmp/.uci. Never fall back to a named load on error.
let committed = getenv('MINOS_COMMITTED') == '1';
let out = { dns: [], proxy: [] };
for (let name in packages) {
 if (!committed) clean(cursor(), name);
 let c = cursor();
 if (!c.load(committed ? '/etc/config/' + name : name)) exit(2);
 if (!committed) clean(c, name);
 c.foreach(name, null, function(s) {
  if (name == proxy) push(out.proxy, s);
  else if (s['.type'] == 'dnsmasq') push(out.dns, s);
 });
 if (!committed) clean(cursor(), name);
}
if (length(packages) == 2 && !length(out.proxy)) exit(2);
printf('%J', out);
"#;
use std::{
    fs,
    io::{ErrorKind, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

// Exclude atime: libuci and our own reads may update it. Keep raw UCI
// bytes private alongside the identity, even on coarse timestamp filesystems.
#[derive(PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    mode: u32,
    gid: u32,
    size: u64,
    ctime: (i64, i64),
    mtime: (i64, i64),
}
fn stamp(m: fs::Metadata, uid: u32) -> Check<FileStamp> {
    if !m.is_file() || m.uid() != uid || m.mode() & 0o7022 != 0 || m.nlink() != 1 {
        return Err(Ownership);
    }
    Ok(FileStamp {
        dev: m.dev(),
        ino: m.ino(),
        mode: m.mode(),
        gid: m.gid(),
        size: m.len(),
        ctime: (m.ctime(), m.ctime_nsec()),
        mtime: (m.mtime(), m.mtime_nsec()),
    })
}
fn optional(path: &Path, uid: u32) -> Check<Option<FileStamp>> {
    match fs::symlink_metadata(path) {
        Ok(m) => stamp(m, uid).map(Some),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        _ => Err(Uci),
    }
}

fn config(path: &Path, uid: u32) -> Check<Option<(FileStamp, Vec<u8>)>> {
    let Some(before) = optional(path, uid)? else {
        return Ok(None);
    };
    if before.size > syntax::MAX_BYTES as u64 {
        return Err(Uci);
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Uci)?;
    if stamp(file.metadata().map_err(|_| Uci)?, uid)? != before {
        return Err(Drift);
    }
    let mut raw = Vec::new();
    (&mut file)
        .take(before.size + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Uci)?;
    if raw.len() as u64 != before.size || optional(path, uid)?.as_ref() != Some(&before) {
        return Err(Drift);
    }
    Ok(Some((before, raw)))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DnsRead {
    Admission,
    Committed,
}
impl DnsRead {
    pub(crate) fn accepts_delta(self, size: u64) -> bool {
        size == 0 || (self == Self::Committed && size <= syntax::MAX_BYTES as u64)
    }
}

#[derive(PartialEq, Eq)]
struct Inputs {
    mode: DnsRead,
    dhcp: (FileStamp, Vec<u8>),
    proxy: Option<(FileStamp, Vec<u8>)>,
    tools: std::collections::BTreeMap<PathBuf, FileStamp>,
}

pub(crate) fn clean_inputs() -> Check<()> {
    clean_inputs_at(Path::new("/"), 0)
}
pub(crate) fn clean_inputs_at(root: &Path, uid: u32) -> Check<()> {
    check_sources(root, uid, DnsRead::Admission)
}

fn check_sources(root: &Path, uid: u32, mode: DnsRead) -> Check<()> {
    // A runtime override can shadow /etc/config. Never reuse the
    // semantic result across a second config source. Only periodic checks
    // can coexist with bounded, unapplied LuCI edits.
    for name in ["dhcp", "https-dns-proxy"] {
        if optional(&root.join("var/run/uci").join(name), uid)?.is_some()
            || optional(&root.join("tmp/.uci").join(name), uid)?
                .is_some_and(|s| !mode.accepts_delta(s.size))
        {
            return Err(Failure::Pending);
        }
    }
    Ok(())
}

impl Inputs {
    fn read(root: &Path, uid: u32, mode: DnsRead) -> Check<Self> {
        let dhcp = config(&root.join("etc/config/dhcp"), uid)?.ok_or(Ownership)?;
        let proxy = config(&root.join("etc/config/https-dns-proxy"), uid)?;
        let mut tools = std::collections::BTreeMap::new();
        for name in ["usr/sbin/https-dns-proxy", "etc/init.d/https-dns-proxy"] {
            let path = root.join(name);
            let observed = optional(&path, uid)?;
            if observed.is_some() != proxy.is_some() {
                return Err(Ownership);
            }
            if let Some(meta) = observed {
                tools.insert(path, meta);
            }
        }
        for name in ["usr/bin/ucode", "usr/lib/ucode/uci.so"] {
            let path = root.join(name);
            tools.insert(path.clone(), optional(&path, uid)?.ok_or(Uci)?);
        }
        // Pin the installed versioned parser libraries without hardcoding
        // a particular OpenWrt package ABI. Firmware and loader are trusted.
        for dir in ["lib", "usr/lib"] {
            for (i, item) in fs::read_dir(root.join(dir)).map_err(|_| Uci)?.enumerate() {
                if i >= 4096 {
                    return Err(Uci);
                }
                let path = item.map_err(|_| Uci)?.path();
                let name = path.file_name().and_then(|n| n.to_str()).ok_or(Uci)?;
                if ["libuci.so", "libucode.so", "libubox.so", "libjson-c.so"]
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
                {
                    tools.insert(
                        path.clone(),
                        stamp(fs::metadata(path).map_err(|_| Uci)?, uid)?,
                    );
                }
            }
        }
        check_sources(root, uid, mode)?;
        Ok(Self {
            mode,
            dhcp,
            proxy,
            tools,
        })
    }
    fn current(mode: DnsRead) -> Check<Self> {
        Self::read(Path::new("/"), 0, mode)
    }
}

#[cfg(feature = "isolated-rescue")]
pub(super) fn installed() -> Check<bool> {
    Ok(Inputs::current(DnsRead::Admission)?.proxy.is_some())
}

fn uci(live: &impl Fn() -> bool, present: bool, mode: DnsRead) -> Check<Vec<u8>> {
    if !live() {
        return Err(Drift);
    }
    let mut child = Command::new("/usr/bin/ucode")
        .env_clear()
        .current_dir("/")
        .env("MINOS_PROXY", if present { "1" } else { "0" })
        .env(
            "MINOS_COMMITTED",
            if mode == DnsRead::Committed { "1" } else { "0" },
        )
        .args(["-e", READ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Uci)?;
    let mut read = || {
        let mut pipe = child.stdout.take().ok_or(Uci)?;
        // SAFETY: the owned pipe remains open throughout this call.
        if unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
            return Err(Uci);
        }
        let mut buf = vec![];
        let mut block = [0; 8192];
        let start = Instant::now();
        while live() && start.elapsed() < Duration::from_secs(5) {
            match pipe.read(&mut block) {
                Ok(0) => {
                    if let Some(status) = child.try_wait().map_err(|_| Uci)? {
                        return match status.code() {
                            Some(0) => Ok(buf),
                            Some(3) => Err(Failure::Pending),
                            _ => Err(Uci),
                        };
                    }
                }
                Ok(n) if buf.len() + n <= syntax::MAX_BYTES => {
                    buf.extend_from_slice(&block[..n]);
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                _ => return Err(Uci),
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Err(Uci)
    };

    let result = read();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[derive(PartialEq, Eq)]
pub struct Capture {
    inputs: Inputs,
    bytes: Vec<u8>,
    snapshot: observe::Snapshot,
}

pub fn capture() -> Check<Capture> {
    capture_while(&|| true)
}

pub(super) fn capture_while(live: &impl Fn() -> bool) -> Check<Capture> {
    capture_mode(live, DnsRead::Admission)
}

pub(crate) fn capture_mode(live: &impl Fn() -> bool, mode: DnsRead) -> Check<Capture> {
    if !live() {
        return Err(Drift);
    }
    let inputs = Inputs::current(mode)?;
    let bytes = uci(live, inputs.proxy.is_some(), mode)?;
    if !live() {
        return Err(Drift);
    }
    let snapshot = observe::snapshot().map_err(Failure::Observation)?;
    if !live() || Inputs::current(mode)? != inputs || !live() {
        return Err(Drift);
    }
    Ok(Capture {
        inputs,
        bytes,
        snapshot,
    })
}

impl Capture {
    /// Expected loopback notrack ports from this capture's verified bindings.
    pub fn resolver_ports(&self) -> Check<Vec<u16>> {
        self.report(Attestation::default())?.resolver_ports()
    }

    /// Revalidate after external verification and again after packet probes.
    pub fn unchanged(&self) -> Check<()> {
        self.check_live(observe::snapshot)
    }

    /// One half of the RPDB loop's paired check. Always sample on both
    /// sides of the actual probe against the same fully attested baseline.
    pub(crate) fn route_sample(&self) -> Check<()> {
        if self.inputs.mode != DnsRead::Admission {
            return Err(Drift);
        }
        self.check_live(|| observe::collect(Path::new("/")))
    }

    fn check_live(
        &self,
        read: impl FnOnce() -> Result<observe::Snapshot, observe::ObserveError>,
    ) -> Check<()> {
        if Inputs::current(self.inputs.mode)? != self.inputs {
            return Err(Drift);
        }
        let fresh = read().map_err(Failure::Observation)?;
        if Inputs::current(self.inputs.mode)? != self.inputs || fresh != self.snapshot {
            return Err(Drift);
        }
        Ok(())
    }

    /// Combine this snapshot with evidence for the same service generation.
    /// Always follow with ownership preflight and its required packet probes.
    pub fn report(&self, external: Attestation) -> Check<Report> {
        let s = &self.snapshot;
        assemble(
            &self.bytes,
            Live {
                instance: &s.instance,
                primary: s.primary,
                primary_listeners: &s.primary_listeners,
                generated: &s.generated,
                included: &s.included,
                proxies: &s.proxies,
                resolv_servers: &s.resolv_servers,
            },
            external,
        )
    }
}

#[cfg(test)]
mod input_tests {
    use super::*;
    use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};

    #[test]
    fn raw_inputs_detect_replacements_overrides_and_package_drift() {
        let root = std::env::temp_dir().join(format!("minos-dns-inputs-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let uid = fs::metadata(&root).unwrap().uid();
        let read = || Inputs::read(&root, uid, DnsRead::Admission);
        for dir in [
            "etc/config",
            "etc/init.d",
            "tmp/.uci",
            "var/run/uci",
            "lib",
            "usr/lib/ucode",
            "usr/bin",
            "usr/sbin",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let write = |path: &str, bytes: &[u8]| {
            fs::write(root.join(path), bytes).unwrap();
            fs::set_permissions(root.join(path), fs::Permissions::from_mode(0o600)).unwrap();
        };
        for path in [
            "usr/bin/ucode",
            "usr/lib/ucode/uci.so",
            "lib/libuci.so.1",
            "etc/config/dhcp",
        ] {
            write(path, b"before");
        }
        let dhcp = "etc/config/dhcp";
        let initial = read().unwrap();
        assert!(initial == read().unwrap());
        write(dhcp, b"change");
        assert!(initial != read().unwrap());
        write("etc/config/new", b"before");
        fs::rename(root.join("etc/config/new"), root.join(dhcp)).unwrap();
        assert!(initial != read().unwrap());
        for path in ["usr/bin/ucode", "usr/lib/ucode/uci.so", "lib/libuci.so.1"] {
            let before = read().unwrap();
            write(path, b"new version");
            assert!(before != read().unwrap());
        }
        for name in ["dhcp", "https-dns-proxy"] {
            for dir in ["tmp/.uci", "var/run/uci"] {
                let path = format!("{dir}/{name}");
                let active = || Inputs::read(&root, uid, DnsRead::Committed);
                let before = active().unwrap();
                write(&path, b"pending");
                if dir == "tmp/.uci" {
                    assert!(active().unwrap() == before);
                    fs::OpenOptions::new()
                        .write(true)
                        .open(root.join(&path))
                        .unwrap()
                        .set_len(syntax::MAX_BYTES as u64 + 1)
                        .unwrap();
                    assert!(active().is_err());
                } else {
                    assert!(active().is_err());
                }
                assert!(matches!(read(), Err(Failure::Pending)));
                fs::remove_file(root.join(path)).unwrap();
            }
        }
        write("tmp/.uci/dhcp", b"");
        let absent = read().unwrap();
        let proxy = "etc/config/https-dns-proxy";
        write(proxy, b"before");
        assert!(matches!(read(), Err(Ownership)));
        write("etc/init.d/https-dns-proxy", b"script");
        write("usr/sbin/https-dns-proxy", b"binary");
        let installed = read().unwrap();
        assert!(absent != installed);
        write(proxy, b"change");
        assert!(installed != read().unwrap());
        fs::remove_file(root.join(proxy)).unwrap();
        symlink("dhcp", root.join(proxy)).unwrap();
        assert!(read().is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
