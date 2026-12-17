//! Shared observations for diagnostics and controller bindings. No implicit
//! policy, continuity or Docker approvals. Never serialize raw inventory.
mod netifd;
mod observe;
#[cfg(test)]
mod tests;
use super::{
    policy::{self, Role},
    Inventory,
};
use crate::model::{Access, Document, Selector, Source};
use ipnet::IpNet;
use netifd::Net;
pub(crate) use observe::Cache;
/// Commissioning only. The live policy still requires a full site binding
/// after the next protected boot, including an operational WAN.
pub(crate) fn standby(inv: &Inventory, ports: [u32; 2], bridge: u32) -> super::Result<bool> {
    let net = observe::openwrt()?;
    Ok(net.standby(inv, ports, bridge))
}
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum State {
    Checking,
    Unavailable,
    Observed,
    Unsupported,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Bridge,
    Ethernet,
    Dsa,
    Other,
    #[default]
    Unknown,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Offload {
    Clear,
    Enabled,
    Unknown,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum Blocker {
    Netifd,
    Topology,
    Lan,
    Wan,
    Dynamic,
    Dsa,
    Bridge,
    MacVisibility,
    Docker,
    Offload,
    Controls,
    Unassigned,
    Overlap,
    Stale,
}
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Side {
    kind: Kind,
    ipv4: bool,
    ipv6: bool,
    dynamic: bool,
    ports: usize,
}
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Docker {
    state: DockerState,
    endpoints: usize,
    publications: usize,
    dormant: usize,
    bridges: usize,
    selectors: usize,
    matched: usize,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Report {
    revision: String,
    state: State,
    lan: Side,
    wan: Side,
    docker: Docker,
    offload: Offload,
    blockers: BTreeSet<Blocker>,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum DockerState {
    Absent,
    #[default]
    Unavailable,
    Unsupported,
    Observed,
}
impl Report {
    fn empty(revision: u64, reason: Option<Blocker>) -> Self {
        Self {
            revision: revision.to_string(),
            state: if reason.is_some() {
                State::Unavailable
            } else {
                State::Checking
            },
            lan: Side::default(),
            wan: Side::default(),
            docker: Docker::default(),
            offload: Offload::Unknown,
            blockers: reason.into_iter().collect(),
        }
    }
    pub(crate) fn valid(&self) -> bool {
        let Ok(revision) = self.revision.parse::<u64>() else {
            return false;
        };
        if revision.to_string() != self.revision
            || self.docker.matched > self.docker.selectors
            || self.docker.selectors > 65536
            || self.docker.endpoints > 1024
            || self.docker.publications > 512
            || self.docker.dormant > 1
            || self.docker.state == DockerState::Absent && self.docker.bridges > 0
            || self.docker.publications > 0 && self.docker.endpoints == 0
            || self.docker.state == DockerState::Observed
                && (self.docker.bridges > self.docker.endpoints
                    || self.docker.endpoints > 0 && self.docker.bridges == 0)
            || self.docker.state != DockerState::Observed
                && (self.docker.endpoints != 0
                    || self.docker.publications != 0
                    || self.docker.dormant != 0)
            || self.docker.bridges > 1024
            || self.lan.ports > 1024
            || self.wan.ports > 1024
        {
            return false;
        }
        match self.state {
            State::Checking | State::Unavailable => {
                self == &Self::empty(revision, self.blockers.first().copied())
            }
            State::Observed => {
                self.blockers.is_empty()
                    && matches!(
                        self.docker.state,
                        DockerState::Absent | DockerState::Observed
                    )
                    && self.docker.bridges == 0
                    && self.offload == Offload::Clear
                    && (self.lan.ipv4 || self.lan.ipv6)
                    && (self.wan.ipv4 || self.wan.ipv6)
                    && self.lan.kind != Kind::Unknown
                    && self.wan.kind != Kind::Unknown
            }
            State::Unsupported => !self.blockers.is_empty(),
        }
    }
}

/// Only the enabled network selectors go to the observer. No private
/// subscription, service credentials or listener passwords are copied.
struct Input {
    revision: u64,
    selectors: Vec<(Selector, bool)>,
}
impl From<&Document> for Input {
    fn from(doc: &Document) -> Self {
        let rules: BTreeSet<_> = doc
            .profiles
            .iter()
            .flat_map(|p| &p.bindings)
            .filter(|b| b.enabled)
            .map(|b| b.rule.as_str())
            .collect();
        let selectors = doc
            .acls
            .iter()
            .filter(|a| a.enabled)
            .map(|a| (a.selector.clone(), matches!(a.action, Access::Bypass)))
            .chain(
                doc.rules
                    .iter()
                    .filter(|r| rules.contains(r.id.as_str()))
                    .flat_map(|r| &r.alternatives)
                    .map(|a| (a.selector.clone(), false)),
            )
            .collect();
        Self {
            revision: doc.revision,
            selectors,
        }
    }
}
fn docker_name(name: &str) -> bool {
    name == "docker0"
        || name.starts_with("br-dkr-")
        || name
            .strip_prefix("br-")
            .is_some_and(|s| s.len() == 12 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}
fn overlaps(a: IpNet, b: IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}
type Networks = BTreeMap<u32, Vec<IpNet>>;
fn networks(inv: &Inventory, issues: &mut BTreeSet<Blocker>) -> Networks {
    let mut result = Networks::new();
    let mut seen = Vec::new();
    for a in &inv.addresses {
        if inv.links.get(&a.index).is_some_and(|l| l.name == "lo") {
            continue;
        }
        match policy::network(a) {
            Ok(None) => (),
            Ok(Some(net)) if seen.len() < 512 => {
                if seen.iter().any(|&old| overlaps(old, net)) {
                    issues.insert(Blocker::Overlap);
                }
                seen.push(net);
                result.entry(a.index).or_default().push(net);
            }
            _ => {
                issues.insert(Blocker::Topology);
            }
        }
    }
    result
}
struct Layout<'a> {
    lan: Option<u32>,
    networks: Networks,
    bridges: BTreeMap<&'a str, (u32, bool)>,
    roles: BTreeMap<u32, Role>,
}
fn layout<'a>(inv: &'a Inventory, net: &Net, r: &mut Report, docker: &[u32]) -> Layout<'a> {
    let issues = &mut r.blockers;
    let mut approved: BTreeSet<_> = docker.iter().copied().collect();
    if approved.len() != docker.len() {
        issues.insert(Blocker::Docker);
    }
    if policy::controls(inv, true).is_err() {
        issues.insert(Blocker::Controls);
    }
    let networks = networks(inv, issues);
    let mut used = BTreeMap::new();
    let lan = net.side(false, inv, &mut used, issues, &mut r.lan);
    let wan = net.side(true, inv, &mut used, issues, &mut r.wan);
    if lan.is_some() && lan == wan {
        issues.insert(Blocker::Overlap);
    }
    net.conduits(inv, &mut used, issues);
    let mut bridges = BTreeMap::new();
    for (&id, l) in &inv.links {
        if l.name == "lo" || used.contains_key(&id) || l.master.is_some() {
            continue;
        }
        if l.kind.as_deref() != Some("bridge") {
            issues.insert(Blocker::Unassigned);
            continue;
        }
        let ports: Vec<_> = inv
            .links
            .iter()
            .filter(|(_, p)| p.master == Some(id))
            .collect();
        if !docker_name(&l.name) && !ports.iter().any(|(_, p)| p.kind.as_deref() == Some("veth")) {
            issues.insert(Blocker::Unassigned);
            continue;
        }
        if r.docker.dormant == 1
            && l.name == "docker0"
            && ports.is_empty()
            && policy::validate_link(l, Role::Dormant).is_ok()
            && !l.carrier
            && l.operstate == libc::IF_OPER_DOWN as u8
        {
            used.insert(id, Role::Dormant);
            continue;
        }
        // Structural matches alone never attest who owns this bridge.
        let matches = policy::validate_link(l, Role::Docker).is_ok()
            && networks.contains_key(&id)
            && ports.iter().any(|(_, p)| p.carrier)
            && ports.iter().all(|(idx, p)| {
                p.kind.as_deref() == Some("veth")
                    && policy::validate_link(p, Role::Port).is_ok()
                    && !networks.contains_key(*idx)
            });
        bridges.insert(l.name.as_str(), (id, matches));
        if !matches || !approved.remove(&id) {
            issues.insert(Blocker::Docker);
        }
        used.insert(id, Role::Docker);
        used.extend(ports.into_iter().map(|(i, _)| (*i, Role::Port)));
    }
    if inv
        .links
        .iter()
        .any(|(i, l)| l.name != "lo" && !used.contains_key(i))
        || net.extra(r.docker.dormant == 1)
    {
        issues.insert(Blocker::Unassigned);
    }
    if !approved.is_empty() {
        issues.insert(Blocker::Docker);
    }
    r.docker.bridges = bridges.len();
    Layout {
        lan,
        networks,
        bridges,
        roles: used,
    }
}
#[cfg(test)]
fn assignments(
    inv: &Inventory,
    net: &Net,
    docker: &[u32],
) -> super::Result<Vec<policy::Assignment>> {
    approved(inv, net, docker, false)
}
fn approved(
    inv: &Inventory,
    net: &Net,
    docker: &[u32],
    inert: bool,
) -> super::Result<Vec<policy::Assignment>> {
    let mut report = Report::empty(0, None);
    report.docker.dormant = usize::from(inert);
    let layout = layout(inv, net, &mut report, docker);
    if !report.blockers.is_empty() || net.hardware() {
        return Err(super::Error::Conflict);
    }
    Ok(layout
        .roles
        .into_iter()
        .map(|(index, role)| {
            let l = &inv.links[&index];
            policy::Assignment {
                index,
                role,
                name: l.name.clone(),
                master: l.master,
            }
        })
        .collect())
}
#[cfg(test)]
fn assess(input: &Input, inv: &Inventory, net: &Net, offload: Offload) -> Report {
    observed(
        input,
        inv,
        net,
        offload,
        Docker {
            state: DockerState::Absent,
            ..Default::default()
        },
    )
}
fn observed(input: &Input, inv: &Inventory, net: &Net, offload: Offload, docker: Docker) -> Report {
    let mut r = Report::empty(input.revision, None);
    let from_engine = docker.bridges;
    r.docker = docker;
    r.offload = offload;
    let Layout {
        lan,
        networks,
        bridges,
        ..
    } = layout(inv, net, &mut r, &[]);
    let issues = &mut r.blockers;
    if offload != Offload::Clear {
        issues.insert(Blocker::Offload);
    }
    if r.docker.state == DockerState::Observed && r.docker.bridges != from_engine {
        r.docker = Docker {
            bridges: r.docker.bridges,
            state: DockerState::Unsupported,
            ..Default::default()
        };
    }
    if r.docker.state == DockerState::Absent && r.docker.bridges > 0 {
        r.docker.state = DockerState::Unavailable;
    }
    if matches!(
        r.docker.state,
        DockerState::Unavailable | DockerState::Unsupported
    ) {
        issues.insert(Blocker::Docker);
    }
    let lan_name = lan
        .and_then(|id| inv.links.get(&id))
        .map(|l| l.name.as_str());
    let locals: BTreeSet<_> = inv.addresses.iter().map(|a| a.local).collect();
    let eligible = |prefix: IpNet, source: IpNet| {
        let ip = source.addr();
        prefix.contains(&source)
            && (source.prefix_len() != source.max_prefix_len()
                || !locals.contains(&ip)
                    && (ip.is_ipv6()
                        || prefix.prefix_len() >= 31
                        || ip != prefix.network() && ip != prefix.broadcast()))
    };
    let mut budget = 1_000_000usize;
    let cost = 1 + bridges.len() + networks.values().map(Vec::len).sum::<usize>();
    for (selector, bypass) in &input.selectors {
        let name = selector.bridge.as_deref();
        let mut target = name.and_then(|n| bridges.get(n).copied());
        let mut docker = name.is_some_and(docker_name) || target.is_some();
        let mut compatible = true;
        if name.is_some() && name != lan_name && target.is_none() {
            issues.insert(Blocker::Bridge);
            compatible = false;
        }
        for source in &selector.sources {
            let Source::Ip(text) = source else {
                // Link type alone cannot prove that the original client's
                // Ethernet source reaches this rule on every eligible path.
                issues.insert(Blocker::MacVisibility);
                compatible = false;
                continue;
            };
            let Ok(source) = text
                .parse::<IpNet>()
                .or_else(|_| text.parse::<std::net::IpAddr>().map(IpNet::from))
            else {
                issues.insert(Blocker::Lan);
                compatible = false;
                continue;
            };
            // Bound total work even with many repeated document selectors.
            let Some(left) = budget.checked_sub(cost) else {
                return Report::empty(input.revision, Some(Blocker::Topology));
            };
            budget = left;
            let mut found = false;
            for &(id, valid) in bridges.values() {
                for &prefix in networks.get(&id).into_iter().flatten() {
                    if overlaps(prefix, source) {
                        docker = true;
                        found = true;
                        compatible &= eligible(prefix, source)
                            && (!*bypass || prefix == source)
                            && name != lan_name
                            && target.is_none_or(|(old, _)| id == old);
                        target = Some((id, valid));
                    }
                }
            }
            if !found
                && !lan
                    .and_then(|id| networks.get(&id))
                    .is_some_and(|nets| nets.iter().any(|&prefix| eligible(prefix, source)))
            {
                issues.insert(Blocker::Lan);
            }
            compatible &= found;
        }
        if docker {
            r.docker.selectors += 1;
            if compatible && target.is_some_and(|(_, ok)| ok) {
                r.docker.matched += 1;
            }
            issues.insert(Blocker::Docker);
        }
    }
    r.state = if issues.is_empty() {
        State::Observed
    } else {
        State::Unsupported
    };
    r
}
/// Held with the kernel watch. No credentials or raw ubus output retained.
pub(super) struct Binding {
    net: Net,
    roles: Vec<policy::Assignment>,
}
impl Binding {
    pub(super) fn wan(&self, name: &str) -> bool {
        self.roles
            .iter()
            .any(|a| matches!(a.role, Role::Wan | Role::DsaWan { .. }) && a.name == name)
    }
    fn agrees(&self, net: &Net, roles: &[policy::Assignment]) -> bool {
        &self.net == net && self.roles == roles
    }
    pub(super) fn recheck(&self) -> super::Result<()> {
        if self.agrees(&observe::openwrt()?, &self.roles) {
            Ok(())
        } else {
            Err(super::Error::Changed)
        }
    }
    pub(super) fn accepts(&self, roles: &[policy::Assignment]) -> bool {
        self.roles == roles
    }
}
/// Historical roles only. The installed writer calls this solely between
/// Live::inventory and Evidence::prepare for an existing receipt. Both
/// boundaries independently resample netifd, offload and the kernel. A
/// successful read here cannot renew the watch or authorize a write.
pub(crate) fn watched_roles(live: &mut super::Evidence) -> super::Result<Vec<policy::Assignment>> {
    live.check()?;
    let read = || {
        let binding = live.openwrt.as_ref().ok_or(super::Error::Changed)?;
        if live.docker.is_some() {
            return Err(super::Error::Conflict);
        }
        let roles = approved(live.inventory(), &binding.net, &[], false)?;
        if !binding.accepts(&roles) {
            return Err(super::Error::Changed);
        }
        Ok(roles)
    };
    let roles = read().inspect_err(|_| live.invalidate())?;
    live.check()?;
    Ok(roles)
}

pub(super) fn bind(
    live: &mut super::Evidence,
    docker: &[u32],
) -> super::Result<Vec<policy::Assignment>> {
    live.check()?;
    let net = observe::openwrt()?;
    let inert = match &live.docker {
        Some(sample) if sample.bridges == docker => sample.inert(),
        None if docker.is_empty() => false,
        _ => return Err(super::Error::Conflict),
    };
    let roles = approved(live.inventory(), &net, docker, inert)?;
    if live
        .openwrt
        .as_ref()
        .is_some_and(|b| !b.agrees(&net, &roles))
    {
        return Err(super::Error::Changed);
    }
    live.openwrt = Some(Binding {
        net,
        roles: roles.clone(),
    });
    live.reobserve()?;
    Ok(roles)
}
