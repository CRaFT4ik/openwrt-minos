//! Pure compiler. The caller inventories both families under the apply lock,
//! checks nft_batch, executes rpdb in order, then commits nft_batch atomically.
//! Before activation the system reader must verify priority zero is local,
//! internal links are attached to the supplied prefixes, offload is disabled
//! and effective rp_filter is zero for forwarded return paths. Linux reverse
//! validation there sees a protected iif without the forward packet's mark.
//! Reject incompatible configurations without modifying system settings.
//! Treat any other producer of these mark bits (including tc and restores)
//! as a reservation in both packet and conntrack mark spaces. Reject unknown
//! ownership, unsupported selectors and ambiguous WAN publications. Under
//! the apply lock, verify local WAN addresses and native DNAT mappings
//! (including zone, ingress, origin restrictions and symmetric return route).
//! Verify no spoofed sources or conflicting historical translations can
//! match a publication. Keep the native firewall stable through activation.
//! The kernel matches both conntrack tuples per packet, so no snapshot of
//! active connections or race-prone conntrack mutation is required.
//! The JSON example consumes synthetic snapshots only.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;

pub mod acl;
pub mod dns;

pub(crate) const LOCAL: u32 = 21001;
pub(crate) const INTERNAL: u32 = 21002;
pub(crate) const RESUME: u32 = 100;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub dev: String,
    pub network: IpAddr,
    pub prefix: u8,
}

/// Explicit address bypass scoped to its trusted ingress.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub dev: String,
    pub address: IpAddr,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Tcp,
    Udp,
}

/// Verified native forwarding for connections without an ingress mark.
/// Never infer a publication from an arbitrary conntrack DNAT status.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Publication {
    pub wan: String,
    pub external: IpAddr,
    pub port: u16,
    pub transport: Transport,
    pub zone: u16,
    pub dev: String,
    pub server: IpAddr,
    pub server_port: u16,
}

impl Link {
    fn contains(&self, addr: IpAddr) -> bool {
        let common = match (self.network, addr) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).leading_zeros(),
            (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).leading_zeros(),
            _ => return false,
        };
        common >= self.prefix.into()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub kill_switch: bool,
    pub transparent_port: Option<u16>,
    pub router_vpn: bool,
    pub wan: Vec<String>,
    pub published: Vec<Publication>,
    pub sources: Vec<Source>,
    pub bypass: Vec<String>,
    pub internal: Vec<Link>,
    pub intercept: u32,
    pub trusted: u32,
    pub socket: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            kill_switch: true,
            transparent_port: None,
            router_vpn: false,
            wan: vec![],
            published: vec![],
            sources: vec![],
            bypass: vec![],
            internal: vec![],
            intercept: 1 << 24,
            trusted: 1 << 25,
            socket: 1 << 26,
        }
    }
}

impl Policy {
    pub(crate) fn mask(&self) -> u32 {
        self.intercept | self.trusted | self.socket
    }

    pub fn clear_owned(&self, value: u32) -> u32 {
        value & !self.mask()
    }

    pub(crate) fn validate_policy(&self) -> Result<(), Error> {
        if self.mask().count_ones() != 3
            || ![self.intercept, self.trusted, self.socket]
                .iter()
                .all(|n| n.is_power_of_two())
        {
            return Err(Error::Marks);
        }
        let mut names = BTreeSet::new();
        if self.transparent_port == Some(0) {
            return Err(Error::Listener);
        }
        for name in self.bypass.iter().chain(&self.wan) {
            validate_name(name)?;
            if !names.insert(name) {
                return Err(Error::Interface);
            }
        }
        for source in &self.sources {
            validate_name(&source.dev)?;
            if self.wan.contains(&source.dev) {
                return Err(Error::Interface);
            }
        }
        let mut nets = BTreeSet::new();
        for link in &self.internal {
            validate_name(&link.dev)?;
            if self.wan.contains(&link.dev) {
                return Err(Error::Interface);
            }
            let valid = match link.network {
                IpAddr::V4(addr) => {
                    link.prefix > 0
                        && link.prefix <= 32
                        && u32::from(addr).trailing_zeros() >= 32 - u32::from(link.prefix)
                }
                IpAddr::V6(addr) => {
                    link.prefix > 0
                        && link.prefix <= 128
                        && u128::from(addr).trailing_zeros() >= 128 - u32::from(link.prefix)
                }
            };
            if !valid || !nets.insert((link.network, link.prefix)) {
                return Err(Error::Network);
            }
        }
        let mut endpoints = BTreeSet::new();
        for m in &self.published {
            if !self.wan.contains(&m.wan)
                || m.external.is_ipv4() != m.server.is_ipv4()
                || m.port == 0
                || m.server_port == 0
                || [m.external, m.server]
                    .iter()
                    .any(|a| a.is_unspecified() || a.is_loopback() || a.is_multicast())
                || self.internal.iter().any(|l| l.contains(m.external))
                || !self
                    .internal
                    .iter()
                    .any(|l| l.dev == m.dev && l.contains(m.server))
                || !endpoints.insert((m.zone, m.external, m.transport, m.port))
            {
                return Err(Error::Publication);
            }
        }
        Ok(())
    }
}

pub(crate) fn validate_name(s: &str) -> Result<(), Error> {
    if s.len() > 15
        || matches!(s, "lo" | "." | ".." | "")
        || s.starts_with('-')
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(Error::Interface);
    }
    Ok(())
}

#[derive(Debug)]
pub enum Error {
    Acl,
    MissingGuard,
    Publication,
    Listener,
    Marks,
    Interface,
    Network,
    Foreign,
    Ownership,
}

#[derive(Clone, Copy)]
pub enum Family {
    V4,
    V6,
}

/// Normalize foreign selectors conservatively. Any overlap with a reserved
/// priority, referenced table or mark bit conflicts even for a narrow iif.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub priority: u32,
    /// Explicit null denotes a known tableless action. Missing data is unsafe.
    #[serde(deserialize_with = "Option::deserialize")]
    pub table: Option<u32>,
    pub mask: u32,
}

#[derive(Default, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Foreign {
    /// Exclude only the verified built-in local rule and verified owned objects.
    pub rules: Vec<Rule>,
    pub tables: Vec<u32>,
    pub reserved_bits: u32,
}

#[derive(Default, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Nft {
    #[default]
    Absent,
    /// Verified ownership alone never authorizes retiring a barrier.
    Owned,
    /// Verified ownership and intact active forward guard.
    #[serde(rename = "owned_guarded")]
    OwnedGuarded,
    Foreign,
}

#[derive(Default, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub v4: Foreign,
    pub v6: Foreign,
    pub nft: Nft,
    /// Exact canonical argv reconstructed from active objects with verified
    /// ownership. A protocol number alone is insufficient proof.
    pub owned: Vec<Vec<String>>,
}

impl Inventory {
    pub fn family_mut(&mut self, f: Family) -> &mut Foreign {
        match f {
            Family::V4 => &mut self.v4,
            Family::V6 => &mut self.v6,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Plan {
    #[cfg(target_os = "linux")]
    #[serde(skip)]
    pub(crate) seal: crate::firewall::Seal,
    pub nft_batch: String,
    pub rpdb: Vec<Vec<String>>,
    /// Inverse by index. For a known failure before nft commit, undo the
    /// successful prefix in reverse. On uncertain outcome inventory again.
    pub undo: Vec<Vec<String>>,
}

pub fn compile(p: &Policy, observed: &Inventory) -> Result<Plan, Error> {
    Bindings::default().compile_inner(p, observed, None, None, None)
}

pub fn compile_with_capture(
    p: &Policy,
    observed: &Inventory,
    capture: &dns::Capture,
) -> Result<Plan, Error> {
    Bindings::default().compile_inner(p, observed, Some(capture), None, None)
}

/// Guard preparation or a single default listener with bypass-only ACLs.
/// The caller must attest active internal links and L2 visibility under lock.
pub fn compile_with_acl(
    p: &Policy,
    observed: &Inventory,
    capture: Option<&dns::Capture>,
    ordered: &acl::Ordered,
) -> Result<Plan, Error> {
    Bindings::default().compile_inner(p, observed, capture, Some(ordered), None)
}

/// Private allocations per generation and all other service ports from
/// both snapshots. Include host services, probes, DNS, relays and user fronts.
/// Verify exclusive ownership for both families and transports under lock,
/// including ephemeral allocation and native firewall translations.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reservation {
    pub previous: Vec<u16>,
    pub candidate: Vec<u16>,
    pub services: Vec<u16>,
}

/// Install before starting sockets. Retain through failure and retirement.
/// No active interception. Port reuse requires stopping the old owner first.
pub fn compile_reserved(
    p: &Policy,
    observed: &Inventory,
    capture: Option<&dns::Capture>,
    ordered: &acl::Ordered,
    reservation: &Reservation,
) -> Result<Plan, Error> {
    Bindings::default().compile_reserved(p, observed, capture, ordered, reservation)
}

/// Bind exactly the active origins to controller-approved listeners. Before
/// changing bindings, guard transit and retire old engine sockets. TPROXY
/// can otherwise select established sockets ahead of the requested listener.
/// loopback_isolated attests the controller preconditions documented on
/// dispatch::Settings. Only pair this plan with loopback-only sockets.
pub fn compile_with_dispatch(
    p: &Policy,
    observed: &Inventory,
    capture: Option<&dns::Capture>,
    ordered: &acl::Ordered,
    client_vpn: bool,
    transparent: &[crate::xray::Transparent],
    loopback_isolated: bool,
) -> Result<Plan, Error> {
    Bindings::default().compile_with_dispatch(
        p,
        observed,
        capture,
        ordered,
        client_vpn,
        transparent,
        loopback_isolated,
    )
}

/// Offline plans have no epoch and cannot use the production installer.
#[derive(Debug, Default, Clone)]
pub(crate) struct Bindings {
    pub(crate) epoch: Option<std::sync::Arc<()>>,
    indices: std::collections::BTreeMap<String, u32>,
    groups: std::collections::BTreeMap<String, u32>,
}
impl Bindings {
    #[cfg(target_os = "linux")]
    pub(crate) fn live(
        epoch: std::sync::Arc<()>,
        indices: std::collections::BTreeMap<String, u32>,
        groups: std::collections::BTreeMap<String, u32>,
    ) -> Self {
        Self {
            epoch: Some(epoch),
            indices,
            groups,
        }
    }
    pub(crate) fn trusted_outputs<'a>(&self, p: &'a Policy) -> BTreeSet<&'a str> {
        if self.pinned() {
            p.wan
                .iter()
                .chain(p.internal.iter().map(|l| &l.dev))
                .map(String::as_str)
                .collect()
        } else {
            BTreeSet::new()
        }
    }
    pub(crate) fn group(&self, name: &str) -> u32 {
        self.groups[name]
    }
    fn pinned(&self) -> bool {
        self.epoch.is_some()
    }

    // nft resolves a quoted primary name to an index for iif/oif. A
    // decimal token would instead select a same-named unrelated link.
    fn selector(&self, key: &str, name: &str) -> String {
        let mut out = format!(r#"{key}name "{name}""#);
        if self.pinned() {
            let prefix = if key.starts_with("fib ") { "" } else { "meta " };
            out.push_str(&format!(r#" {prefix}{key} "{name}""#));
            // The FIB query in prerouting has no output group. The
            // forward guard checks the actual device after routing.
            if name != "lo" && !key.starts_with("fib ") {
                out.push_str(&format!(" meta {key}group {}", self.group(name)));
            }
        }
        out
    }
    fn input(&self, name: &str) -> String {
        self.selector("iif", name)
    }
    pub(crate) fn compile_reserved(
        &self,
        p: &Policy,
        observed: &Inventory,
        capture: Option<&dns::Capture>,
        ordered: &acl::Ordered,
        reservation: &Reservation,
    ) -> Result<Plan, Error> {
        if p.transparent_port.is_some()
            || p.router_vpn
            || reservation.services.len() > u16::MAX as usize
        {
            return Err(Error::Listener);
        }
        let mut guard = acl::Dispatch::default();
        for generation in [&reservation.previous, &reservation.candidate] {
            if generation.len() > 1026 {
                return Err(Error::Listener);
            }
            let unique: BTreeSet<_> = generation.iter().copied().collect();
            if unique.len() != generation.len() || unique.contains(&0) || unique.contains(&53) {
                return Err(Error::Listener);
            }
            guard.private.extend(unique);
        }
        if reservation
            .services
            .iter()
            .any(|port| *port == 0 || guard.private.contains(port))
        {
            return Err(Error::Listener);
        }
        self.compile_inner(p, observed, capture, Some(ordered), Some(guard))
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn compile_with_dispatch(
        &self,
        p: &Policy,
        observed: &Inventory,
        capture: Option<&dns::Capture>,
        ordered: &acl::Ordered,
        client_vpn: bool,
        transparent: &[crate::xray::Transparent],
        loopback_isolated: bool,
    ) -> Result<Plan, Error> {
        if !transparent.is_empty() && !loopback_isolated {
            return Err(Error::Listener);
        }
        let dispatch = acl::Dispatch::bind(p, ordered, client_vpn, transparent)?;
        self.compile_inner(p, observed, capture, Some(ordered), Some(dispatch))
    }

    pub(crate) fn compile_inner(
        &self,
        p: &Policy,
        observed: &Inventory,
        capture: Option<&dns::Capture>,
        ordered: Option<&acl::Ordered>,
        dispatch: Option<acl::Dispatch>,
    ) -> Result<Plan, Error> {
        let dispatch = dispatch.unwrap_or(acl::Dispatch {
            client: p.transparent_port,
            router: p.transparent_port,
            ..Default::default()
        });
        p.validate_policy()?;
        if self.pinned()
            && (!self.indices.contains_key("lo")
                || p.internal
                    .iter()
                    .map(|l| &l.dev)
                    .chain(&p.wan)
                    .any(|n| !self.indices.contains_key(n) || !self.groups.contains_key(n))
                || !p.sources.is_empty()
                || !p.bypass.is_empty()
                || ordered.is_none())
        {
            return Err(Error::Interface);
        }
        if p.router_vpn && dispatch.router.is_none() {
            return Err(Error::Listener);
        }
        let rules = match ordered {
            Some(a) => a.normalize(p, self)?,
            None => vec![],
        };
        if let Some(c) = capture {
            c.validate(p)?;
        }
        if matches!(observed.nft, Nft::Foreign) {
            return Err(Error::Ownership);
        }
        for foreign in [&observed.v4, &observed.v6] {
            if foreign.reserved_bits & p.mask() != 0
                || foreign
                    .tables
                    .iter()
                    .any(|t| matches!(*t, LOCAL | INTERNAL))
                || foreign.rules.iter().any(|r| {
                    r.priority <= RESUME
                        || matches!(r.table, Some(LOCAL | INTERNAL))
                        || r.mask & p.mask() != 0
                })
            {
                return Err(Error::Foreign);
            }
        }
        let mut existing: BTreeSet<_> = observed.owned.iter().collect();
        if existing.len() != observed.owned.len() {
            return Err(Error::Ownership);
        }
        let mut rpdb = commands(p);
        rpdb.retain(|cmd| !existing.remove(cmd));
        // Keep the old nft guard until the final atomic commit. Only these
        // two exact terminal rules may be retired by an explicit opt-out.
        if !p.kill_switch {
            for family in FAMILIES {
                let barrier = argv(prohibit(family));
                if existing.remove(&barrier) {
                    // After a flush first restore the guarded generation.
                    // Otherwise a failed commit could temporarily expose transit.
                    if !matches!(observed.nft, Nft::OwnedGuarded) {
                        return Err(Error::MissingGuard);
                    }
                    rpdb.push(inverse(&barrier));
                }
            }
        }
        if !existing.is_empty() {
            return Err(Error::Ownership);
        }
        let nft_batch = batch(p, &observed.nft, capture, &rules, &dispatch, self);
        if ordered.is_some() && nft_batch.len() > 1024 * 1024 {
            return Err(Error::Acl);
        }
        let undo: Vec<_> = rpdb.iter().map(|cmd| inverse(cmd)).collect();
        Ok(Plan {
            #[cfg(target_os = "linux")]
            seal: crate::firewall::Seal::new(p, &nft_batch, self, &observed.nft, &rpdb, &undo),
            nft_batch,
            undo,
            rpdb,
        })
    }
}
const FAMILIES: [&str; 2] = ["-4", "-6"];

fn inverse(command: &[String]) -> Vec<String> {
    // Compiler-generated ip FAMILY rule|route add|del ... only.
    let mut argv = command.to_owned();
    argv[3] = match argv[3].as_str() {
        "add" => "del",
        "del" => "add",
        _ => unreachable!(),
    }
    .into();
    argv
}

fn prohibit(family: &str) -> String {
    format!("ip {family} rule add priority 15 prohibit protocol 242")
}

fn argv(cmd: String) -> Vec<String> {
    cmd.split_ascii_whitespace().map(str::to_owned).collect()
}

pub(crate) enum Entry<'a> {
    Resume,
    Loopback,
    Barrier,
    Deny(u32),
    LocalRoute,
    Proxy(u32),
    InternalRoute(&'a Link),
    Internal,
    Trusted(u32),
}

impl Entry<'_> {
    pub(crate) fn command(&self, family: &str) -> Vec<String> {
        use Entry::*;
        let body = match self {
            Resume => format!("rule add priority {RESUME} nop protocol 242"),
            Loopback => format!("rule add priority 12 iif lo goto {RESUME} protocol 242"),
            Barrier => return argv(prohibit(family)),
            Deny(m) => format!("rule add priority 11 fwmark {m:#x}/{m:#x} prohibit protocol 242"),
            LocalRoute => format!("route add local default dev lo table {LOCAL} proto 242"),
            Proxy(m) => {
                format!("rule add priority 10 fwmark {m:#x}/{m:#x} lookup {LOCAL} protocol 242")
            }
            InternalRoute(l) => format!(
                "route add {}/{} dev {} table {INTERNAL} proto 242",
                l.network, l.prefix, l.dev
            ),
            Internal => format!(
                "rule add priority 14 lookup {INTERNAL} suppress_prefixlength 0 protocol 242"
            ),
            Trusted(m) => {
                format!("rule add priority 13 fwmark {m:#x}/{m:#x} goto {RESUME} protocol 242")
            }
        };
        argv(format!("ip {family} {body}"))
    }
}

pub(crate) fn entries(p: &Policy) -> Vec<(&'static str, Entry<'_>)> {
    use Entry::*;
    let mut out = vec![];
    // Install local continuation before terminal denial in each family.
    for f in FAMILIES {
        out.extend([(f, Resume), (f, Loopback)]);
        if p.kill_switch {
            out.push((f, Barrier));
        }
    }
    for f in FAMILIES {
        out.extend([
            (f, Deny(p.intercept)),
            (f, LocalRoute),
            (f, Proxy(p.intercept)),
        ]);
        for link in &p.internal {
            if link.network.is_ipv4() == (f == "-4") {
                out.push((f, InternalRoute(link)));
            }
        }
        out.extend([(f, Internal), (f, Trusted(p.trusted))]);
    }
    out
}

fn commands(p: &Policy) -> Vec<Vec<String>> {
    entries(p).into_iter().map(|(f, e)| e.command(f)).collect()
}
fn batch(
    p: &Policy,
    state: &Nft,
    capture: Option<&dns::Capture>,
    rules: &[acl::Match],
    dispatch: &acl::Dispatch,
    pins: &Bindings,
) -> String {
    let mut s = String::new();
    if matches!(state, Nft::Owned | Nft::OwnedGuarded) {
        s.push_str("delete table inet minos\n");
    }
    s.push_str("create table inet minos\n");
    s.push_str(
        "add chain inet minos pre { type filter hook prerouting priority -150; policy accept; }\n",
    );
    s.push_str(&format!(
        "add rule inet minos pre iifname != \"lo\" meta mark set meta mark & {:#x}\n",
        p.clear_owned(u32::MAX)
    ));
    if pins.pinned() {
        s.push_str(&format!(
            "add rule inet minos pre meta iif != \"lo\" meta mark set meta mark & {:#x}\n",
            p.clear_owned(u32::MAX)
        ));
    }
    for dev in &p.bypass {
        s.push_str(&format!(
            "add rule inet minos pre iifname \"{dev}\" meta mark set meta mark | {:#x}\n",
            p.trusted
        ));
    }
    for source in &p.sources {
        let family = if source.address.is_ipv4() {
            "ip"
        } else {
            "ip6"
        };
        s.push_str(&format!(
            "add rule inet minos pre iifname \"{}\" {family} saddr {} meta mark set meta mark | {:#x}\n",
            source.dev, source.address, p.trusted
        ));
    }
    // Record WAN provenance before native DNAT. Never restore this bit
    // wholesale: only a published service's actual reply may transit.
    for dev in &p.wan {
        let input = pins.input(dev);
        s.push_str(&format!(
            "add rule inet minos pre {input} ct direction original fib daddr type local ct mark set ct mark | {:#x}\n",
            p.trusted
        ));
    }
    // A conntrack mark can outlive a publication or device. Only
    // offline fixtures retain the generic marked DNAT exception.
    if !pins.pinned() && !p.wan.is_empty() {
        let action = format!("meta mark set meta mark | {:#x}", p.trusted);
        for link in &p.internal {
            let family = if link.network.is_ipv4() { "ip" } else { "ip6" };
            s.push_str(&format!(
                "add rule inet minos pre {} {family} saddr {}/{} ct direction reply ct status dnat ct mark & {:#x} != 0 {action}\n",
                pins.input(&link.dev), link.network, link.prefix, p.trusted
            ));
        }
    }
    // Existing DNAT replies may predate the WAN mark. Require the exact
    // published mapping and symmetric WAN path. A hairpin's peer is local
    // or internal, never routed via the publication's WAN.
    for m in &p.published {
        let family = if m.external.is_ipv4() { "ip" } else { "ip6" };
        let proto = match m.transport {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        };
        s.push_str(&format!(
            "add rule inet minos pre {} {family} saddr {} {proto} sport {} \
             ct zone {} ct direction reply ct status dnat ct original {family} daddr {} \
             ct original proto-dst {} ct reply {family} saddr {} ct reply proto-src {} \
             {} meta mark set meta mark | {:#x}\n",
            pins.input(&m.dev),
            m.server,
            m.server_port,
            m.zone,
            m.external,
            m.port,
            m.server,
            m.server_port,
            pins.selector("fib daddr oif", &m.wan),
            p.trusted
        ));
    }
    acl::classify(&mut s, p, rules);
    if let Some(c) = capture {
        c.render(&mut s, p, pins);
    }
    if !dispatch.private.is_empty() {
        use std::fmt::Write;
        let ports = dispatch
            .private
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        s.push_str("add chain inet minos private { type filter hook input priority -150; }\n");
        writeln!(s, "add rule inet minos private meta mark & {:#x} == 0 meta l4proto {{ tcp, udp }} th dport {{ {ports} }} drop", p.intercept).unwrap();
    }
    if dispatch.client.is_some() || dispatch.router.is_some() {
        transparent(&mut s, p, rules, dispatch, pins);
    }
    if !p.kill_switch {
        return s;
    }
    s.push_str(
        "add chain inet minos guard { type filter hook forward priority -150; policy drop; }\n",
    );
    if pins.pinned() {
        s.push_str("add chain inet minos egress\n");
        for dev in pins.trusted_outputs(p) {
            s.push_str(&format!(
                "add rule inet minos guard {} goto egress\n",
                pins.input(dev)
            ));
        }
        for dev in pins.trusted_outputs(p) {
            s.push_str(&format!(
                "add rule inet minos egress {} meta mark & {:#x} != 0 accept\n",
                pins.selector("oif", dev),
                p.trusted
            ));
        }
    } else {
        s.push_str(&format!(
            "add rule inet minos guard meta mark & {:#x} != 0 accept\n",
            p.trusted
        ));
    }
    let output = if pins.pinned() { "egress" } else { "guard" };
    for link in &p.internal {
        let family = if link.network.is_ipv4() { "ip" } else { "ip6" };
        s.push_str(&format!(
            "add rule inet minos {output} {} {family} daddr {}/{} accept\n",
            pins.selector("oif", &link.dev),
            link.network,
            link.prefix
        ));
    }
    s
}

fn transparent(
    s: &mut String,
    p: &Policy,
    rules: &[acl::Match],
    dispatch: &acl::Dispatch,
    pins: &Bindings,
) {
    use std::fmt::Write;
    let lo = pins.input("lo");
    let out_lo = pins.selector("oif", "lo");
    let mark = p.intercept;
    for port in dispatch
        .client
        .into_iter()
        .chain(dispatch.router)
        .chain(dispatch.selected.values().copied())
        .collect::<BTreeSet<_>>()
    {
        writeln!(s, "add chain inet minos deliver_{port}").unwrap();
        // A failed tproxy expression skips the rest of the rule.
        let targets: &[&str] = if p.transparent_port.is_some() {
            &["to "]
        } else {
            &["ip to 127.0.0.1", "ip6 to [::1]"]
        };
        for target in targets {
            writeln!(
                s,
                "add rule inet minos deliver_{port} meta l4proto {{ tcp, udp }} \
                 tproxy {target}:{port} meta mark set meta mark | {mark:#x} accept"
            )
            .unwrap();
        }
        writeln!(s, "add rule inet minos deliver_{port} drop").unwrap();
    }
    if let Some(port) = dispatch.router {
        writeln!(
            s,
            "add rule inet minos pre {lo} meta mark & {mark:#x} != 0 jump deliver_{port}"
        )
        .unwrap();
    }
    writeln!(s, "add rule inet minos pre {lo} return").unwrap();
    writeln!(
        s,
        "add rule inet minos pre meta mark & {:#x} != 0 return",
        p.trusted
    )
    .unwrap();
    for dev in &p.wan {
        writeln!(s, "add rule inet minos pre {} return", pins.input(dev)).unwrap();
    }
    // A reply lacking trusted provenance must not become a fresh Xray
    // request. Leave only ordinary local/internal delivery via the guard.
    writeln!(
        s,
        "add rule inet minos pre ct direction reply ct status dnat return"
    )
    .unwrap();
    if p.router_vpn {
        writeln!(
            s,
            "add chain inet minos out {{ type route hook output priority -150; policy accept; }}"
        )
        .unwrap();
        writeln!(
            s,
            "add rule inet minos out meta mark & {:#x} != 0 return",
            p.socket
        )
        .unwrap();
        writeln!(s, "add rule inet minos out ct direction reply return").unwrap();
        writeln!(s, "add rule inet minos out {out_lo} return").unwrap();
    }
    for chain in ["pre", "out"] {
        if chain == "out" && !p.router_vpn {
            continue;
        }
        let rule = format!("add rule inet minos {chain}");
        writeln!(
            s,
            "{rule} fib daddr type {{ local, broadcast, multicast }} return"
        )
        .unwrap();
        writeln!(s, "{rule} ip6 daddr fe80::/10 return").unwrap();
        for link in &p.internal {
            let family = if link.network.is_ipv4() { "ip" } else { "ip6" };
            writeln!(
                s,
                "{rule} {family} daddr {}/{} return",
                link.network, link.prefix
            )
            .unwrap();
        }
        let tcp_udp = format!("{rule} meta l4proto {{ tcp, udp }}");
        if chain == "out" {
            // Select only new router connections. Already established direct
            // sessions keep their path across activation. Never propagate the
            // selection to the reply direction or through the forward hook.
            writeln!(
                s,
                "{tcp_udp} ct direction original ct state new ct mark set ct mark | {mark:#x}"
            )
            .unwrap();
            writeln!(s, "{tcp_udp} ct direction original ct mark & {mark:#x} != 0 meta mark set meta mark | {mark:#x}").unwrap();
        } else if let Some(port) = dispatch.client {
            // Bypass already returned via the trusted mark. Replay exactly
            // the same ordered predicates for protected clients after DNS.
            for entry in rules {
                if let Some(selected) = dispatch.selected.get(entry.id) {
                    writeln!(s, "{rule} {} goto deliver_{selected}", entry.predicate).unwrap();
                }
            }
            if pins.pinned() {
                for name in p.internal.iter().map(|l| &l.dev).collect::<BTreeSet<_>>() {
                    writeln!(s, "{tcp_udp} {} jump deliver_{port}", pins.input(name)).unwrap();
                }
            } else {
                writeln!(s, "{tcp_udp} jump deliver_{port}").unwrap();
            }
        }
    }
}
