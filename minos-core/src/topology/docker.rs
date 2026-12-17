//! Filtered local Docker observations. Never authorize a bypass, source,
//! publication, firewall or proxy from an Engine response alone.
mod engine;
mod peer;
mod shape;
#[cfg(test)]
mod tests;
use super::{
    policy::{self, Role},
    Error, Inventory, Result,
};
use crate::transit::Transport;
use ipnet::{IpNet, Ipv4Net};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
};
fn need(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(Error::Conflict)
}
#[derive(PartialEq, Eq)]
struct Peer {
    nsid: i32,
    identity: (u64, u64),
    start: u64,
    links: Inventory,
    default: Option<(u32, Ipv4Addr)>,
}
type Ports = BTreeMap<(Transport, u16), (String, Ipv4Addr, u16)>;
#[derive(PartialEq, Eq)]
pub(super) struct Snapshot {
    engine: engine::Engine,
    source: shape::Source,
    peers: BTreeMap<u32, Peer>,
    pub(super) bridges: Vec<u32>,
    pub(super) endpoints: usize,
    pub(super) ports: Ports,
    masquerade: BTreeMap<String, Ipv4Net>,
}
impl Snapshot {
    pub(super) fn inert(&self) -> bool {
        self.bridges.len() != self.masquerade.len()
    }
}
fn mac(s: &str) -> Result<[u8; 6]> {
    let mut bytes = [0; 6];
    let mut parts = s.split(':');
    for b in &mut bytes {
        let part = parts.next().ok_or(Error::Invalid)?;
        need(part.len() == 2 && part.bytes().all(|v| v.is_ascii_hexdigit()))?;
        *b = u8::from_str_radix(part, 16).map_err(|_| Error::Invalid)?;
    }
    need(parts.next().is_none() && bytes != [0; 6] && bytes[0] & 1 == 0)?;
    Ok(bytes)
}
fn addresses(inv: &Inventory, id: u32) -> Result<Vec<(IpAddr, u8)>> {
    let mut out = vec![];
    for a in inv.addresses.iter().filter(|a| a.index == id) {
        if policy::network(a)?.is_some() {
            need(!a.dynamic)?;
            out.push((a.local, a.prefix));
        }
    }
    Ok(out)
}
fn usable(net: Ipv4Net, addr: Ipv4Addr) -> bool {
    net.contains(&addr)
        && addr != net.network()
        && addr != net.broadcast()
        && (1..224).contains(&addr.octets()[0])
        && !addr.is_loopback()
        && !addr.is_link_local()
}
fn verify(host: &Inventory, source: shape::Source, peers: BTreeMap<u32, Peer>) -> Result<Snapshot> {
    let mut networks = BTreeMap::new();
    let mut bridges = vec![];
    let mut masquerade = BTreeMap::<String, Ipv4Net>::new();
    let mut ids = BTreeSet::new();
    let mut endpoints = 0;
    let mut required = BTreeSet::new();
    for n in &source.networks {
        let name = n.bridge()?;
        let [prefix] = n.ipam.config.as_slice() else {
            return Err(Error::Conflict);
        };
        let net: Ipv4Net = prefix.subnet.parse().map_err(|_| Error::Invalid)?;
        need(
            ids.insert(&n.id)
                && net.addr() == net.network()
                && usable(net, prefix.gateway)
                && !masquerade
                    .values()
                    .any(|other| other.contains(&net.network()) || net.contains(&other.network()))
                && masquerade.insert(name.clone(), net).is_none(),
        )?;
        let selected = host.links.iter().find(|(_, l)| l.name == name);
        // This profile supports IPv4 subnets only. Unrelated IPv6 health
        // belongs to the full policy check, never to the overlap proof.
        for address in host.addresses.iter().filter(|a| {
            a.scope == 0 && a.local.is_ipv4() && selected.is_none_or(|(&idx, _)| idx != a.index)
        }) {
            if let Some(IpNet::V4(other)) = policy::network(address)? {
                need(!other.contains(&net.network()) && !net.contains(&other.network()))?;
            }
        }
        let Some((&idx, link)) = selected else {
            need(name == "docker0" && n.containers.is_empty())?;
            continue;
        };
        if name == "docker0" && n.containers.is_empty() {
            policy::validate_link(link, Role::Dormant)?;
            need(
                link.kind.as_deref() == Some("bridge")
                    && !link.carrier
                    && link.operstate == libc::IF_OPER_DOWN as u8
                    && host.links.values().all(|l| l.master != Some(idx))
                    && addresses(host, idx)? == [(IpAddr::V4(prefix.gateway), net.prefix_len())],
            )?;
            continue;
        }
        policy::validate_link(link, Role::Docker)?;
        need(
            addresses(host, idx)? == [(IpAddr::V4(prefix.gateway), net.prefix_len())]
                && !n.containers.is_empty(),
        )?;
        bridges.push(idx);
        let mut count = 0;
        for (&id, l) in host.links.iter().filter(|(_, l)| l.master == Some(idx)) {
            policy::validate_link(l, Role::Port)?;
            need(
                l.kind.as_deref() == Some("veth")
                    && l.carrier
                    && addresses(host, id)?.is_empty()
                    && required.insert(id),
            )?;
            count += 1;
        }
        endpoints += count;
        need(
            count == n.containers.len()
                && endpoints <= 1024
                && networks
                    .insert(&n.name, (idx, name, net, prefix.gateway, n))
                    .is_none(),
        )?;
    }
    bridges.sort_unstable();
    for (&id, l) in &host.links {
        if l.kind.as_deref() == Some("veth") {
            need(required.contains(&id))?;
        }
    }
    let mut ports = Ports::new();
    let mut seen = BTreeSet::new();
    let mut ips = BTreeSet::new();
    let mut macs = BTreeSet::new();
    let mut nsids = BTreeSet::new();
    let mut spaces = BTreeSet::new();
    need(peers.len() == source.containers.len())?;
    for c in source.containers.values() {
        let p = peers.get(&c.pid).ok_or(Error::Conflict)?;
        need(p.nsid >= 0 && nsids.insert(p.nsid) && spaces.insert(p.identity) && p.start > 0)?;
        let mut other = BTreeSet::new();
        let mut target = None;
        for (name, a) in &c.networks {
            let (idx, bridge, net, gw, n) = networks.get(name).ok_or(Error::Conflict)?;
            let ep = n.containers.get(&c.id).ok_or(Error::Conflict)?;
            need(
                a.id == n.id
                    && shape::id(&a.endpoint)
                    && seen.insert(&a.endpoint)
                    && a.endpoint == ep.endpoint
                    && a.prefix == net.prefix_len()
                    && a.gateway == *gw
                    && usable(*net, a.ip)
                    && a.ip != *gw
                    && ips.insert(a.ip)
                    && a.mac == ep.mac
                    && macs.insert((*idx, mac(&a.mac)?))
                    && a.ipam
                        .as_ref()
                        .and_then(|i| i.address)
                        .is_none_or(|ip| ip == a.ip)
                    && a.ipv6.is_empty()
                    && ep.ipv6.is_empty()
                    && a.gw6.is_empty()
                    && a.prefix6 == 0
                    && a.options.as_ref().is_none_or(|o| o.is_empty())
                    && ep.address == format!("{}/{}", a.ip, a.prefix),
            )?;
            let remote = &p.links;
            let mut matches = remote.addresses.iter().filter(|x| x.local == a.ip);
            let ix = matches.next().ok_or(Error::Conflict)?.index;
            need(
                matches.next().is_none()
                    && other.insert(ix)
                    && addresses(remote, ix)? == [(IpAddr::V4(a.ip), a.prefix)],
            )?;
            let user = remote.links.get(&ix).ok_or(Error::Conflict)?;
            let local = user.peer.ok_or(Error::Conflict)?;
            let veth = host.links.get(&local).ok_or(Error::Conflict)?;
            need(
                user.kind.as_deref() == Some("veth")
                    && user.master.is_none()
                    && user.carrier
                    && user.operstate == 6
                    && user.flags & 1 != 0
                    && user.matches_hardware_address(&mac(&a.mac)?)
                    && veth.master == Some(*idx)
                    && veth.peer == Some(ix)
                    && veth.peer_netns == Some(p.nsid)
                    && required.remove(&local),
            )?;
            if p.default == Some((ix, *gw)) {
                need(
                    c.networks
                        .values()
                        .all(|other| other.priority <= a.priority),
                )?;
                target = Some((bridge, a.ip));
            }
        }
        need(p.links.links.iter().all(|(id, l)| {
            (l.name == "lo" && l.hardware_type == 772 && l.flags & 8 != 0) || other.contains(id)
        }))?;
        for (proto, external, inner) in c.bindings()? {
            let (bridge, ip) = target.ok_or(Error::Conflict)?;
            need(
                ports.len() < 512
                    && ports
                        .insert((proto, external), (bridge.clone(), ip, inner))
                        .is_none(),
            )?;
        }
    }
    need(required.is_empty() && endpoints == seen.len())?;
    Ok(Snapshot {
        engine: Default::default(),
        source,
        peers,
        bridges,
        endpoints,
        ports,
        masquerade,
    })
}

use super::Evidence;
use crate::firewall::publications::{Manifest, Producer, Service};
use crate::transit::Publication;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

impl Snapshot {
    pub(super) fn recheck(&self, host: &Inventory) -> Result<()> {
        if capture(host)?.as_ref() != Some(self) {
            return Err(Error::Changed);
        }
        Ok(())
    }
    fn append(&self, host: &Inventory, m: &mut Manifest) -> Result<()> {
        need(
            m.services.len() + self.ports.len() * 2 <= 1024
                && m.docker_masquerade.is_empty()
                && m.services.iter().all(|s| {
                    s.producer == Producer::Fw4
                        && !self
                            .ports
                            .contains_key(&(s.publication.transport, s.publication.port))
                }),
        )?;
        let (&wan, _) = host
            .links
            .iter()
            .find(|(_, l)| l.name == m.wan)
            .ok_or(Error::Conflict)?;
        need(!self.bridges.contains(&wan))?;
        let mut services = vec![];
        if !self.ports.is_empty() {
            for (v4, producer) in [(true, Producer::Docker), (false, Producer::HostProxy)] {
                let mut ips = host
                    .addresses
                    .iter()
                    .filter(|a| a.index == wan && a.scope == 0 && a.local.is_ipv4() == v4);
                let a = ips.next().ok_or(Error::Conflict)?;
                need(ips.next().is_none() && policy::network(a)?.is_some())?;
                for (&(transport, port), (dev, server, server_port)) in &self.ports {
                    services.push(Service {
                        producer,
                        publication: Publication {
                            wan: m.wan.clone(),
                            external: a.local,
                            port,
                            transport,
                            zone: 0,
                            dev: dev.clone(),
                            server: IpAddr::V4(*server),
                            server_port: *server_port,
                        },
                    });
                }
            }
        }
        m.services.extend(services);
        m.docker_masquerade = self
            .masquerade
            .iter()
            .map(|(name, n)| (name.clone(), IpNet::V4(*n)))
            .collect();
        Ok(())
    }
    fn agrees(&self, host: &Inventory, m: &Manifest) -> bool {
        let mut expected = Manifest {
            wan: m.wan.clone(),
            ..Default::default()
        };
        self.append(host, &mut expected).is_ok()
            && m.docker_masquerade == expected.docker_masquerade
            && m.services
                .iter()
                .filter(|s| s.producer != Producer::Fw4)
                .map(signature)
                .eq(expected.services.iter().map(signature))
    }
}
fn signature(
    s: &Service,
) -> (
    Producer,
    &str,
    IpAddr,
    &str,
    u16,
    Transport,
    IpAddr,
    u16,
    u16,
) {
    let x = &s.publication;
    (
        s.producer,
        &x.wan,
        x.external,
        &x.dev,
        x.port,
        x.transport,
        x.server,
        x.server_port,
        x.zone,
    )
}
/// Epoch-bound Engine projection only. Never accept this as application,
/// firewall, source, namespace continuity or authorization evidence.
pub struct Observation {
    epoch: Arc<()>,
    sample: Arc<Snapshot>,
}
impl Observation {
    pub fn bridges(&self) -> &[u32] {
        &self.sample.bridges
    }
    pub fn endpoints(&self) -> usize {
        self.sample.endpoints
    }
    pub fn publications(&self) -> usize {
        self.sample.ports.len()
    }
    pub fn dormant(&self) -> usize {
        usize::from(self.sample.inert())
    }
    fn bound(&self, live: &mut Evidence) -> Result<()> {
        if !Arc::ptr_eq(&self.epoch, &live.epoch)
            || live
                .docker
                .as_ref()
                .is_none_or(|s| !Arc::ptr_eq(s, &self.sample))
        {
            return Err(Error::Changed);
        }
        live.check()
    }
    pub fn recheck(&self, live: &mut Evidence) -> Result<()> {
        self.bound(live)?;
        live.reobserve()
    }
    /// Append exact dual wildcard Docker services only after binding OpenWrt
    /// roles. Project that same renewed snapshot without renewing its lease.
    /// The caller must attest the complete manifest independently. Attestation
    /// repeats the full observation before checking the projection.
    pub fn extend(&self, live: &mut Evidence, m: &mut Manifest) -> Result<()> {
        self.bound(live)?;
        need(live.openwrt.as_ref().is_some_and(|b| b.wan(&m.wan)))?;
        self.sample.append(live.inventory(), m)
    }
}
pub(super) fn capture(host: &Inventory) -> Result<Option<Snapshot>> {
    engine::read(host, Instant::now() + Duration::from_secs(4))
}
pub fn observe(live: &mut Evidence) -> Result<Observation> {
    live.check()?;
    if live.docker.is_none() {
        let sample = capture(live.inventory())
            .and_then(|v| v.ok_or(Error::Io))
            .inspect_err(|_| live.invalidate())?;
        live.docker = Some(Arc::new(sample));
        // Discovery alone has no authority. Binding performs the second
        // full sweep before admitting assignments. Do not extend the lease.
        live.check()?;
    } else {
        live.reobserve()?;
    }
    Ok(Observation {
        epoch: live.epoch.clone(),
        sample: live.docker.clone().ok_or(Error::Changed)?,
    })
}
impl Evidence {
    // The only missing interface tolerated here is the inactive default
    // bridge's exact MASQUERADE entry, never a service or ingress grant.
    pub(crate) fn inert_docker_rule(&self, m: &Manifest) -> Result<bool> {
        let Some(s) = self.docker.as_ref() else {
            return Ok(false);
        };
        need(s.agrees(self.inventory(), m))?;
        Ok(s.inert())
    }
}
pub(super) fn diagnostic(host: &Inventory, until: Instant) -> Result<Option<Snapshot>> {
    engine::read(host, until)
}
