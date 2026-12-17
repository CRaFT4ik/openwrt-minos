//! Equality deliberately ignores uptime, counters and lease countdowns.
use super::*;
use std::net::IpAddr;

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct Addr {
    address: IpAddr,
    mask: u8,
}
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
struct Delegated {
    #[serde(rename = "local-address")]
    local: Option<Addr>,
}
#[derive(Deserialize, PartialEq, Eq)]
struct Lease {
    dhcpserver: Option<std::net::Ipv4Addr>,
    leasetime: Option<u32>,
}
#[derive(Deserialize, PartialEq, Eq)]
struct Route {
    #[serde(rename = "type")]
    kind: Option<String>,
    target: IpAddr,
    mask: u8,
    nexthop: Option<IpAddr>,
    source: Option<String>,
    metric: Option<u32>,
    table: Option<u32>,
}
#[derive(Deserialize, PartialEq, Eq)]
struct Interface {
    autostart: Option<bool>,
    data: Option<Lease>,
    #[serde(default)]
    route: Vec<Route>,
    interface: String,
    up: bool,
    pending: bool,
    available: bool,
    dynamic: bool,
    device: Option<String>,
    l3_device: Option<String>,
    proto: String,
    #[serde(default, rename = "ipv4-address")]
    v4: Vec<Addr>,
    #[serde(default, rename = "ipv6-address")]
    v6: Vec<Addr>,
    #[serde(default, rename = "ipv6-prefix-assignment")]
    delegated: Vec<Delegated>,
}
#[derive(Deserialize, PartialEq, Eq)]
struct Device {
    ifindex: Option<u32>,
    iflink: Option<u32>,
    up: bool,
    present: Option<bool>,
    carrier: Option<bool>,
    #[serde(rename = "type")]
    kind: String,
    devtype: Option<String>,
    #[serde(rename = "bridge-members")]
    members: Option<Vec<String>>,
    #[serde(rename = "hw-tc-offload")]
    hardware: Option<bool>,
}
impl Device {
    // netifd uses a generic type for Linux interfaces. In that case
    // devtype is needed to distinguish Ethernet from other devices.
    fn agrees(&self, id: u32, l: &super::super::Link, issues: &mut BTreeSet<Blocker>) -> bool {
        let expected = l.kind.as_deref().unwrap_or("ethernet");
        let dsa = self.kind == "dsa" || self.devtype.as_deref() == Some("dsa");
        if dsa != (expected == "dsa") {
            issues.insert(Blocker::Dsa);
            return false;
        }
        if self.ifindex.is_some_and(|i| i != id)
            || self.iflink.is_some_and(|i| i != l.peer.unwrap_or(id))
            || (expected != "bridge" && self.members.is_some())
            || (dsa
                && (self.present != Some(true)
                    || self.carrier != Some(l.carrier)
                    || self.devtype.as_deref() != Some("dsa")))
        {
            return false;
        }
        match self.kind.as_str() {
            "Network device" => expected != "bridge" && self.devtype.as_deref() == Some(expected),
            kind => kind == expected && self.devtype.as_deref().is_none_or(|v| v == expected),
        }
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct Net {
    interfaces: BTreeMap<String, Interface>,
    devices: BTreeMap<String, Device>,
}
impl Net {
    pub(super) fn read(dump: &[u8], devices: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        struct Dump {
            interface: Vec<Interface>,
        }
        let dump: Dump = serde_json::from_slice(dump).ok()?;
        let mut interfaces = BTreeMap::new();
        if dump.interface.is_empty() || dump.interface.len() > 256 {
            return None;
        }
        for mut i in dump.interface {
            i.v4.sort();
            i.v6.sort();
            i.delegated.sort();
            if i.interface.is_empty()
                || i.v4.iter().any(|a| !a.address.is_ipv4() || a.mask > 32)
                || i.v6.iter().any(|a| !a.address.is_ipv6() || a.mask > 128)
                || interfaces.insert(i.interface.clone(), i).is_some()
            {
                return None;
            }
        }
        let mut de = serde_json::Deserializer::from_slice(devices);
        let mut devices = serde::Deserializer::deserialize_map(&mut de, Devices).ok()?;
        de.end().ok()?;
        for d in devices.values_mut() {
            if let Some(members) = &mut d.members {
                members.sort();
                if members.windows(2).any(|p| p[0] == p[1]) {
                    return None;
                }
            }
        }
        Some(Self {
            interfaces,
            devices,
        })
    }
    pub(super) fn standby(&self, inv: &Inventory, [port, wan]: [u32; 2], bridge: u32) -> bool {
        let hardware = self.hardware();
        let extra = self.extra(false);
        let wan6 = self.interfaces.contains_key("wan6");
        let attached = inv
            .links
            .get(&port)
            .is_some_and(|p| p.master == Some(bridge));
        if hardware || extra || wan6 || !attached {
            eprintln!("minos: standby layout hardware={hardware} extra={extra} wan6={wan6} attached={attached}");
            return false;
        }
        let mut used = BTreeMap::new();
        let mut issues = BTreeSet::new();
        for (is_wan, index) in [(false, bridge), (true, wan)] {
            let Some(link) = inv.links.get(&index) else {
                eprintln!("minos: standby missing-link wan={is_wan}");
                return false;
            };
            let Some(i) = self.interfaces.get(if is_wan { "wan" } else { "lan" }) else {
                eprintln!("minos: standby missing-interface wan={is_wan}");
                return false;
            };
            let static_proto = i.proto == "static";
            let device_matches = i.device.as_ref() == Some(&link.name);
            if !static_proto || i.dynamic || i.pending || !i.available || !device_matches {
                eprintln!("minos: standby interface wan={is_wan} static={static_proto} dynamic={} pending={} available={} device_matches={device_matches}", i.dynamic, i.pending, i.available);
                return false;
            }
            if is_wan && !i.up {
                // WAN auto=0 can legitimately be idle on first install.
                let manual = i.autostart == Some(false);
                let clean = i.l3_device.is_none()
                    && i.v4.is_empty()
                    && i.v6.is_empty()
                    && i.delegated.is_empty()
                    && i.route.is_empty();
                let addressed = inv.addresses.iter().any(|a| a.index == wan && a.scope == 0);
                if !manual || !clean || addressed {
                    eprintln!("minos: standby idle-wan manual={manual} clean={clean} addressed={addressed}");
                    return false;
                }
                let Some(d) = self.devices.get(&link.name) else {
                    eprintln!("minos: standby missing-wan-device");
                    return false;
                };
                if d.up
                    || d.present == Some(false)
                    || !d.agrees(wan, link, &mut issues)
                    || !issues.is_empty()
                {
                    eprintln!(
                        "minos: standby wan-device up={} absent={} issues={issues:?}",
                        d.up,
                        d.present == Some(false)
                    );
                    return false;
                }
                return true;
            }
            let mut side = Side::default();
            let matched = self.side(is_wan, inv, &mut used, &mut issues, &mut side) == Some(index);
            if !matched || !issues.is_empty() || side.dynamic || !side.ipv4 || !side.ipv6 {
                let global = |a: &&super::super::Address| a.index == index && a.scope == 0;
                let tentative = inv
                    .addresses
                    .iter()
                    .filter(global)
                    .any(|a| a.flags & libc::IFA_F_TENTATIVE != 0);
                let unusable = inv
                    .addresses
                    .iter()
                    .filter(global)
                    .any(|a| policy::network(a).is_err());
                eprintln!("minos: standby side wan={is_wan} matched={matched} dynamic={} ipv4={} ipv6={} tentative={tentative} unusable={unusable} issues={issues:?}", side.dynamic, side.ipv4, side.ipv6);
                return false;
            }
        }
        true
    }
    pub(super) fn hardware(&self) -> bool {
        self.devices.values().any(|d| d.hardware == Some(true))
    }
    pub(super) fn extra(&self, inert: bool) -> bool {
        self.interfaces.keys().any(|name| {
            !matches!(
                name.as_str(),
                "lan" | "wan" | "wan6" | "loopback" | "docker"
            )
        }) || self.interfaces.get("docker").is_some_and(|d| {
            !inert
                || d.up
                || d.available
                || d.pending
                || d.dynamic
                || d.autostart != Some(false)
                || d.proto != "none"
                || d.device.as_deref() != Some("docker0")
                || d.l3_device.is_some()
                || !d.v4.is_empty()
                || !d.v6.is_empty()
                || !d.delegated.is_empty()
                || !d.route.is_empty()
                || self.devices.contains_key("docker0")
        }) || self.interfaces.get("loopback").is_some_and(|lo| {
            !lo.up
                || lo.pending
                || !lo.available
                || lo.dynamic
                || lo.proto != "static"
                || lo.l3_device.as_deref() != Some("lo")
                || lo.device.as_deref() != Some("lo")
                || !lo.delegated.is_empty()
                || lo.v4.iter().chain(&lo.v6).any(|a| !a.address.is_loopback())
        })
    }
    pub(super) fn side(
        &self,
        wan: bool,
        inv: &Inventory,
        used: &mut BTreeMap<u32, Role>,
        issues: &mut BTreeSet<Blocker>,
        side: &mut Side,
    ) -> Option<u32> {
        let (role, label, fault) = if wan {
            (Role::Wan, "wan", Blocker::Wan)
        } else {
            (Role::Client { mac_visible: false }, "lan", Blocker::Lan)
        };
        let Some(main) = self.interfaces.get(label) else {
            issues.insert(fault);
            return None;
        };
        let Some(name) = main.l3_device.as_ref().or(main.device.as_ref()) else {
            issues.insert(fault);
            return None;
        };
        let Some((&idx, link)) = inv.links.iter().find(|(_, l)| l.name == *name) else {
            issues.insert(fault);
            return None;
        };
        let role = if link.kind.as_deref() == Some("dsa") && wan {
            Role::DsaWan {
                conduit: link.peer.unwrap_or(0),
            }
        } else {
            role
        };
        if used.insert(idx, role).is_some()
            || !matches!(link.kind.as_deref(), None | Some("bridge" | "dsa"))
            || policy::validate_link(link, role).is_err()
        {
            issues.insert(fault);
        }
        side.kind = match link.kind.as_deref() {
            Some("bridge") => Kind::Bridge,
            Some("dsa") => Kind::Dsa,
            None if link.hardware_type == 1 && link.peer.is_none() => Kind::Ethernet,
            _ => Kind::Other,
        };
        let mut wanted = BTreeSet::new();
        let other = self.interfaces.get("wan6").filter(|_| wan);
        if other.is_some_and(|i| !i.v4.is_empty() || i.v6.is_empty() || !i.delegated.is_empty()) {
            issues.insert(fault);
        }
        for i in std::iter::once(main).chain(other) {
            if !i.up
                || i.pending
                || !i.available
                || i.l3_device.as_ref() != Some(name)
                || i.device.as_ref() != Some(name)
            {
                issues.insert(fault);
            }
            side.dynamic |= i.dynamic || i.proto != "static" || !i.delegated.is_empty();
            for a in
                i.v4.iter()
                    .chain(&i.v6)
                    .chain(i.delegated.iter().filter_map(|d| d.local.as_ref()))
            {
                if !wanted.insert((a.address, a.mask)) {
                    issues.insert(fault);
                }
            }
        }
        let mut actual = BTreeSet::new();
        for a in inv
            .addresses
            .iter()
            .filter(|a| a.index == idx && a.scope == 0)
        {
            side.dynamic |= a.dynamic;
            if !actual.insert((a.local, a.prefix)) || policy::network(a).is_err() {
                issues.insert(fault);
            }
        }
        if side.dynamic && !supported_dynamic(main, other, wan, inv, idx) {
            issues.insert(Blocker::Dynamic);
        }
        let mut matching = |v4: bool| {
            let family = |a: &&(IpAddr, u8)| a.0.is_ipv4() == v4;
            let good = wanted
                .iter()
                .filter(family)
                .eq(actual.iter().filter(family));
            if !good {
                issues.insert(fault);
            }
            good && actual.iter().any(|a| family(&a))
        };
        side.ipv4 = matching(true);
        side.ipv6 = matching(false);
        if !side.ipv4 && !side.ipv6 {
            issues.insert(fault);
        }
        let Some(dev) = self.devices.get(name) else {
            issues.insert(Blocker::Netifd);
            return Some(idx);
        };
        if !dev.agrees(idx, link, issues)
            || !dev.up
            || dev.present == Some(false)
            || dev.carrier == Some(false)
        {
            issues.insert(fault);
        }
        let mut ports = Vec::new();
        for (&id, p) in inv.links.iter().filter(|(_, l)| l.master == Some(idx)) {
            ports.push(p.name.clone());
            let role = if p.kind.as_deref() == Some("dsa") && !wan {
                Role::DsaPort {
                    conduit: p.peer.unwrap_or(0),
                }
            } else {
                Role::Port
            };
            if used.insert(id, role).is_some()
                || !matches!(p.kind.as_deref(), None | Some("dsa"))
                || policy::validate_link(p, role).is_err()
                || inv.addresses.iter().any(|a| a.index == id && a.scope == 0)
                || self.devices.get(&p.name).is_none_or(|d| {
                    !d.agrees(id, p, issues)
                        || d.present == Some(false)
                        || d.carrier.is_some_and(|v| v != p.carrier)
                        || d.up != (p.flags & 1 != 0)
                })
            {
                issues.insert(Blocker::Bridge);
            }
        }
        ports.sort();
        side.ports = ports.len();
        if side.kind == Kind::Bridge {
            if dev.members.as_ref() != Some(&ports)
                || !inv
                    .links
                    .values()
                    .any(|p| p.master == Some(idx) && p.carrier)
            {
                issues.insert(Blocker::Bridge);
            }
        } else if !ports.is_empty() || dev.members.is_some() {
            issues.insert(Blocker::Bridge);
        }
        Some(idx)
    }
}

struct Devices;
impl<'de> serde::de::Visitor<'de> for Devices {
    type Value = BTreeMap<String, Device>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("netifd devices")
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = BTreeMap::new();
        while let Some((name, device)) = map.next_entry::<String, Device>()? {
            if out.len() >= 1024 || out.insert(name, device).is_some() {
                return Err(serde::de::Error::custom("invalid devices"));
            }
        }
        Ok(out)
    }
}

fn dhcp4(main: &Interface, inv: &Inventory) -> bool {
    let ([addr], [route], Some(lease)) = (main.v4.as_slice(), main.route.as_slice(), &main.data)
    else {
        return false;
    };
    let (IpAddr::V4(ip), Some(IpAddr::V4(gateway)), Some(server)) =
        (addr.address, route.nexthop, lease.dhcpserver)
    else {
        return false;
    };
    let Ok(subnet) = ipnet::Ipv4Net::new(ip, addr.mask) else {
        return false;
    };
    let usable = |a: std::net::Ipv4Addr| {
        (1..224).contains(&a.octets()[0])
            && !a.is_loopback()
            && !a.is_link_local()
            && !inv.addresses.iter().any(|local| local.local == a)
            && (addr.mask >= 31 || a != subnet.network() && a != subnet.broadcast())
    };
    // A relayed server may be remote. The default gateway must itself be
    // on the leased link. Additional routes require separate support.
    lease.leasetime.is_some_and(|s| s > 0)
        && usable(server)
        && usable(gateway)
        && subnet.contains(&gateway)
        && route.target == std::net::Ipv4Addr::UNSPECIFIED
        && route.mask == 0
        && route.kind.as_deref().is_none_or(|v| v == "unicast")
        && route.table.is_none_or(|t| t == 254)
        && route
            .source
            .as_ref()
            .is_some_and(|s| s == &format!("{ip}/32"))
}

// Lease time, server, addresses, local delegation and route identity
// participate in Net equality. Do not compare decrementing lifetimes.
fn supported_dynamic(
    main: &Interface,
    other: Option<&Interface>,
    wan: bool,
    inv: &Inventory,
    idx: u32,
) -> bool {
    if main.dynamic || other.is_some_and(|o| o.dynamic) {
        return false;
    }
    if !wan {
        return main.proto == "static"
            && !main.delegated.is_empty()
            && main.delegated.iter().all(|d| {
                d.local
                    .as_ref()
                    .is_some_and(|a| a.address.is_ipv6() && a.mask <= 128)
            })
            && inv
                .addresses
                .iter()
                .filter(|a| a.index == idx && a.dynamic && a.scope == 0)
                .all(|a| {
                    main.delegated.iter().any(|d| {
                        d.local
                            .as_ref()
                            .is_some_and(|x| x.address == a.local && x.mask == a.prefix)
                    })
                });
    }
    let dhcp = main.proto == "dhcp";
    if dhcp {
        if !dhcp4(main, inv) || !main.v6.is_empty() {
            return false;
        }
    } else if main.proto != "static" {
        return false;
    }
    if !main.delegated.is_empty()
        || other.is_some_and(|o| !matches!(o.proto.as_str(), "static" | "dhcpv6"))
    {
        return false;
    }
    let dhcp6 = other.is_some_and(|i| i.proto == "dhcpv6");
    (dhcp || dhcp6)
        && inv
            .addresses
            .iter()
            .filter(|a| a.index == idx && a.scope == 0 && a.dynamic)
            .all(|a| if a.local.is_ipv4() { dhcp } else { dhcp6 })
}

impl Net {
    pub(super) fn conduits(
        &self,
        inv: &Inventory,
        used: &mut BTreeMap<u32, Role>,
        issues: &mut BTreeSet<Blocker>,
    ) {
        for (&id, user) in &inv.links {
            if user.kind.as_deref() != Some("dsa") {
                continue;
            }
            let Some(&role @ (Role::DsaWan { conduit } | Role::DsaPort { conduit })) =
                used.get(&id)
            else {
                issues.insert(Blocker::Dsa);
                continue;
            };
            let ok = policy::validate_link(user, role).is_ok()
                && id != conduit
                && !inv.addresses.iter().any(|a| a.index == conduit)
                && !inv.links.values().any(|l| l.master == Some(conduit))
                && used.get(&conduit).is_none_or(|r| *r == Role::Conduit)
                && inv.links.get(&conduit).is_some_and(|l| {
                    policy::validate_link(l, Role::Conduit).is_ok()
                        && self.devices.get(&l.name).is_some_and(|d| {
                            d.up && d.present == Some(true)
                                && d.carrier == Some(true)
                                && d.agrees(conduit, l, issues)
                        })
                });
            if ok {
                used.insert(conduit, Role::Conduit);
            } else {
                issues.insert(Blocker::Dsa);
            }
        }
    }
}
