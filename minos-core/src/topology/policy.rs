//! Resolve one controller-approved observation under the apply lock. The
//! controller must start monitoring before observation, verify each identity
//! (including link type, peer, hardware and bridge membership), and abandon
//! every derived plan on any event, monitor gap, or attestation change.
//! A matching second dump cannot detect deletion followed by identical reuse.
use super::*;
use crate::{dispatch, model::Document, transit};
use ipnet::IpNet;
use std::collections::BTreeSet;
use Error::Conflict;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// True only with verified client MAC visibility and source enforcement.
    Client {
        mac_visible: bool,
    },
    /// Controller-owned bridge with container peers. Never infer MAC authority.
    Docker,
    Wan,
    DsaWan {
        conduit: u32,
    },
    DsaPort {
        conduit: u32,
    },
    /// Addressless Ethernet conduit. No ingress rights or group allocation.
    Conduit,
    /// L2 only, with an explicit expected master.
    Port,
    /// Disconnected, or an empty bridge. Reserve addresses without granting
    /// ingress rights. The controller must fence hotplug before forwarding.
    Dormant,
}
/// Expected identity from management evidence independent of the dump.
#[derive(Clone, PartialEq, Eq)]
pub struct Assignment {
    pub index: u32,
    pub name: String,
    pub role: Role,
    pub master: Option<u32>,
}

/// External facts for this exact document, policy and observed generation.
/// Fail closed by default. Never deserialize from administrator input.
#[derive(Clone, Default)]
pub struct Verified {
    /// Approved wildcard ports for this document including both IP families,
    /// all transports, native firewall restrictions and no WAN access.
    /// Use the same allocation for dispatch::Settings::dual_stack.
    pub fw4_dual_stack: Vec<u16>,
    /// Identity, ownership and hotplug fences cover the entire generation.
    pub continuous_identity: bool,
    /// All services able to originate traffic, bind private sockets or
    /// manipulate routing and firewall state have been accounted for.
    pub privileged_services: bool,
    /// Includes independent TCX/BPF, legacy filters and conntrack restores.
    pub exclusive_marks: bool,
    pub offload_disabled: bool,
    /// Verify native publications, zones, existing translations and origins.
    pub native_nat: bool,
    /// No DNAT or relay exposes private endpoints.
    pub loopback_isolated: bool,
    /// Explicit binds, socket ownership, port availability and fw4 access.
    pub listeners: bool,
    /// Both families, local first, symmetric returns and no foreign routing.
    /// Prove actual on-link paths even for IFA_F_NOPREFIXROUTE.
    pub connected_routes: bool,
    /// Docker bridge and peer identities are independently known.
    pub docker_ownership: bool,
    /// Enforce source ownership including anti-spoofing and L2 separation.
    pub source_validation: bool,
}
#[derive(Clone)]
pub struct Intent {
    pub assignments: Vec<Assignment>,
    /// Supply marks and verified native publications only. Dispatch uses
    /// document switches. All networks are derived from live addresses.
    pub policy: transit::Policy,
    pub verified: Verified,
}
/// Topology approval only. Dispatch still validates document and ACL semantics.
pub struct Approved<'a> {
    snapshot: &'a Inventory,
    document: &'a Document,
    pub(super) policy: transit::Policy,
    pub(super) l2: Vec<String>,
}
impl<'a> Approved<'a> {
    pub fn policy(&self) -> &transit::Policy {
        &self.policy
    }
    /// Offline comparison only. Live authorization requires Evidence::prepare.
    pub fn prepare(
        self,
        current: &Inventory,
        foreign: transit::Inventory,
        dns_ready: bool,
    ) -> Result<dispatch::Prepared<'a>> {
        if self.snapshot != current {
            return Err(Error::Changed);
        }
        dispatch::Prepared::new(self.document, self.policy, foreign, self.l2, dns_ready)
            .map_err(|_| Error::Conflict)
    }
}
fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(Conflict)
}

/// Boot check for non-forwarding kernel controls only. Confers no ACL,
/// routing or activation authority. Keep an independent barrier in place.
pub fn cold_isolated(inv: &Inventory) -> Result<()> {
    controls(inv, false)
}
pub(super) fn controls(inv: &Inventory, active: bool) -> Result<()> {
    require(inv.ip_forward == active && !inv.fwmark_reflect4 && !inv.fwmark_reflect6)?;
    for name in ["all", "default"]
        .into_iter()
        .chain(inv.links.values().map(|l| l.name.as_str()))
    {
        let c = inv.controls.get(name).ok_or(Conflict)?;
        require(
            c.forwarding4 == active
                && c.forwarding6 == active
                && !c.route_localnet
                && !c.accept_local
                && !c.src_valid_mark
                && c.rp_filter == 0,
        )?;
        if c.disable_ipv6 {
            require(
                inv.links
                    .values()
                    .any(|l| l.name == name && l.master.is_some()),
            )?;
        }
    }
    Ok(())
}

pub(super) fn validate_link(link: &Link, role: Role) -> Result<()> {
    require(
        link.hardware_type == 1
            && link.flags & libc::IFF_POINTOPOINT as u32 == 0
            && link.vlan_id.is_none(),
    )?;
    let dormant = !link.carrier && link.operstate == libc::IF_OPER_DOWN as u8;
    match role {
        Role::Dormant => {
            require(dormant || (link.kind.as_deref() == Some("bridge") && link.operstate == 0))?
        }
        Role::Port | Role::DsaPort { .. } if dormant => {}
        _ => require(
            link.carrier && link.operstate == libc::IF_OPER_UP as u8 && link.flags & 1 != 0,
        )?,
    }
    require(link.master.is_some() == matches!(role, Role::Port | Role::DsaPort { .. }))?;
    match role {
        Role::DsaPort { conduit } | Role::DsaWan { conduit } => {
            return require(
                link.kind.as_deref() == Some("dsa")
                    && conduit != 0
                    && link.peer == Some(conduit)
                    && link.peer_netns.is_none()
                    && link.vlan_filtering.is_none(),
            )
        }
        Role::Conduit => require(link.kind.is_none() && link.vlan_filtering.is_none())?,
        _ => (),
    }
    match link.kind.as_deref() {
        Some("bridge") => require(
            link.vlan_filtering == Some(false) && link.peer.is_none() && link.peer_netns.is_none(),
        ),
        Some("veth") => require(
            !matches!(role, Role::Docker)
                && link.peer.is_some()
                && link.peer_netns.is_some_and(|id| id >= 0),
        ),
        None => require(
            !matches!(role, Role::Docker) && link.peer.is_none() && link.peer_netns.is_none(),
        ),
        _ => Err(Conflict),
    }
}

fn usable(a: &Address) -> Result<()> {
    require(
        a.valid
            && a.preferred
            && a.peer.is_none()
            && a.flags
                & (libc::IFA_F_OPTIMISTIC
                    | libc::IFA_F_DADFAILED
                    | libc::IFA_F_HOMEADDRESS
                    | libc::IFA_F_DEPRECATED
                    | libc::IFA_F_TENTATIVE)
                == 0,
    )
}

pub(super) fn network(a: &Address) -> Result<Option<IpNet>> {
    usable(a)?;
    if matches!(a.local,IpAddr::V6(v) if v.is_unicast_link_local()) {
        require(a.scope == 253 && a.prefix == 64)?;
        return Ok(None);
    }
    require(a.scope == 0 && a.prefix > 0)?;
    let net = IpNet::new(a.local, a.prefix).map_err(|_| Conflict)?.trunc();
    match a.local {
        IpAddr::V4(v) => {
            require(!v.is_link_local() && !v.is_loopback() && (1..224).contains(&v.octets()[0]))?;
            require(a.prefix >= 31 || (a.local != net.network() && a.local != net.broadcast()))?;
            for reserved in ["0.0.0.0", "127.0.0.1", "169.254.0.1", "224.0.0.1"] {
                require(!net.contains(&reserved.parse::<IpAddr>().unwrap()))?;
            }
        }
        IpAddr::V6(v) => require(
            (v.segments()[0] & 0xe000 == 0x2000 && a.prefix >= 3)
                || (v.segments()[0] & 0xfe00 == 0xfc00 && a.prefix >= 7),
        )?,
    }
    Ok(Some(net))
}

/// Refuse unknown, unassigned or ambiguous devices. Only accept an inventory
/// returned directly by observe. Rebuild intent after any generation change.
pub fn resolve<'a>(
    snapshot: &'a Inventory,
    document: &'a Document,
    intent: Intent,
) -> Result<Approved<'a>> {
    let Intent {
        assignments,
        mut policy,
        verified: v,
    } = intent;
    require(
        v.continuous_identity
            && v.privileged_services
            && v.exclusive_marks
            && v.offload_disabled
            && v.native_nat
            && v.loopback_isolated
            && v.listeners
            && v.connected_routes
            && v.source_validation,
    )?;
    controls(snapshot, true)?;
    policy.kill_switch = document.kill_switch;
    require(
        policy.internal.is_empty()
            && policy.wan.is_empty()
            && policy.sources.is_empty()
            && policy.bypass.is_empty()
            && !policy.router_vpn
            && policy.transparent_port.is_none(),
    )?;
    require(assignments.len() + 1 == snapshot.links.len() && assignments.len() <= 1024)?;
    let (&lo, loopback) = snapshot
        .links
        .iter()
        .find(|(_, l)| l.name == "lo")
        .ok_or(Conflict)?;
    require(
        loopback.hardware_type == 772
            && loopback.flags & 9 == 9
            && loopback.master.is_none()
            && loopback.carrier
            && matches!(loopback.operstate, 0 | 6)
            && loopback.peer.is_none()
            && loopback.peer_netns.is_none()
            && loopback.kind.is_none(),
    )?;
    let mut locals = BTreeSet::new();
    let mut addresses: BTreeMap<u32, Vec<IpNet>> = BTreeMap::new();
    for a in &snapshot.addresses {
        require(snapshot.links.contains_key(&a.index))?;
        if a.index == lo {
            usable(a)?;
            require(a.scope == 254 && a.local.is_loopback() && locals.insert(a.local))?;
            require(match a.local {
                IpAddr::V4(_) => (8..=32).contains(&a.prefix),
                IpAddr::V6(_) => a.prefix == 128,
            })?;
        } else if let Some(net) = network(a)? {
            require(locals.insert(a.local))?;
            addresses.entry(a.index).or_default().push(net);
        }
    }
    require(
        locals.contains(&IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
            && locals.contains(&IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
    )?;
    let roles: BTreeMap<_, _> = assignments.iter().map(|a| (a.index, a.role)).collect();
    let mut conduits = BTreeSet::new();
    for a in &assignments {
        if let Role::DsaPort { conduit } | Role::DsaWan { conduit } = a.role {
            require(matches!(roles.get(&conduit), Some(Role::Conduit)) && conduit != a.index)?;
            conduits.insert(conduit);
            if matches!(a.role, Role::DsaPort { .. }) {
                let master = a.master.ok_or(Conflict)?;
                require(
                    matches!(roles.get(&master), Some(Role::Client { .. }))
                        && snapshot.links.get(&master).and_then(|l| l.kind.as_deref())
                            == Some("bridge"),
                )?;
            }
        }
    }
    let mut docker = Vec::new();
    let mut seen = BTreeSet::new();
    let mut networks = Vec::<IpNet>::new();
    let mut l2 = vec![];
    for Assignment {
        index,
        name,
        role,
        master,
    } in assignments
    {
        let link = snapshot.links.get(&index).ok_or(Conflict)?;
        require(index != lo && seen.insert(index) && link.name == name && link.master == master)?;
        validate_link(link, role)?;
        if role == Role::Conduit {
            require(
                conduits.contains(&index)
                    && !snapshot.addresses.iter().any(|a| a.index == index)
                    && !snapshot.links.values().any(|l| l.master == Some(index)),
            )?;
            continue;
        }
        if matches!(role, Role::Port | Role::DsaPort { .. }) {
            require(!addresses.contains_key(&index))?;
            continue;
        }
        if matches!(role, Role::Dormant) {
            require(!snapshot.links.values().any(|l| l.master == Some(index)))?;
        }
        if link.kind.as_deref() == Some("bridge") && !matches!(role, Role::Dormant) {
            let mut ports = snapshot.links.values().filter(|l| l.master == Some(index));
            require(ports.clone().any(|l| l.carrier))?;
            if matches!(role, Role::Docker) {
                require(v.docker_ownership && ports.all(|l| l.kind.as_deref() == Some("veth")))?;
            }
        }
        match role {
            Role::Wan | Role::DsaWan { .. } => policy.wan.push(name.clone()),
            Role::Client { mac_visible: true } => l2.push(name.clone()),
            _ => {}
        }
        for &net in match addresses.get(&index) {
            None if matches!(role, Role::Dormant) => continue,
            Some(networks) => networks,
            None => return Err(Conflict),
        } {
            require(
                networks.len() < 512
                    && !networks
                        .iter()
                        .any(|n| n.contains(&net.network()) || net.contains(&n.network())),
            )?;
            networks.push(net);
            if matches!(role, Role::Docker) {
                docker.push(net);
            }
            if !matches!(role, Role::Wan | Role::DsaWan { .. } | Role::Dormant) {
                policy.internal.push(transit::Link {
                    dev: name.clone(),
                    network: net.network(),
                    prefix: net.prefix_len(),
                });
            }
        }
    }
    require(!policy.wan.is_empty() && !policy.internal.is_empty())?;
    policy.validate_policy().map_err(|_| Conflict)?;
    let eligible_host = |ip: IpAddr| {
        !locals.contains(&ip)
            && policy.internal.iter().any(|link| {
                let Ok(net) = IpNet::new(link.network, link.prefix) else {
                    return false;
                };
                net.contains(&ip)
                    && (ip.is_ipv6()
                        || link.prefix >= 31
                        || (net.network() != ip && net.broadcast() != ip))
            })
    };
    for rule in document.acls.iter().filter(|r| r.enabled) {
        for source in &rule.selector.sources {
            if let crate::model::Source::Ip(ip) = source {
                let net = ip
                    .parse::<IpNet>()
                    .or_else(|_| ip.parse::<IpAddr>().map(IpNet::from))
                    .map_err(|_| Conflict)?;
                // Reassigned container addresses must never inherit bypass.
                // Only an explicit whole network or bridge grant is supported.
                if matches!(rule.action, crate::model::Access::Bypass) {
                    require(!docker.iter().any(|d| d.contains(&net) && *d != net))?;
                }
                if net.prefix_len() == net.max_prefix_len() {
                    require(eligible_host(net.addr()))?;
                }
            }
        }
    }
    for m in &policy.published {
        require(
            eligible_host(m.server)
                && snapshot.addresses.iter().any(|a| {
                    a.local == m.external && snapshot.links[&a.index].name == m.wan && a.scope == 0
                }),
        )?;
    }
    for listener in document.listeners.iter().filter(|l| l.enabled) {
        if listener.bind.is_unspecified() {
            require(v.fw4_dual_stack.contains(&listener.port))?;
            continue;
        }
        require(snapshot.addresses.iter().any(|a| {
            a.local == listener.bind
                && (a.index == lo
                    || (a.scope == 0
                        && policy
                            .internal
                            .iter()
                            .any(|l| l.dev == snapshot.links[&a.index].name)))
        }))?;
    }
    Ok(Approved {
        snapshot,
        document,
        policy,
        l2,
    })
}
/// Bind the supported OpenWrt layout to this live epoch under controller
/// exclusion, before group reservation and again after any assignment.
/// Supply independently approved Docker bridge indices. Discovery grants
/// no MAC visibility, fw4 exception or service/lease authority. Never
/// transfer the resulting Intent to another epoch. Keep external fences
/// for netifd, lease changes, hotplug and offload across the transaction.
pub fn openwrt_intent(
    live: &mut Evidence,
    policy: transit::Policy,
    verified: Verified,
    docker: &[u32],
) -> Result<Intent> {
    let assignments = site::bind(live, docker).inspect_err(|_| live.invalidate())?;
    Ok(Intent {
        assignments,
        policy,
        verified,
    })
}
