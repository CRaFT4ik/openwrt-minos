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
struct Interface {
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
    fn agrees(&self, expected: &str, issues: &mut BTreeSet<Blocker>) -> bool {
        if self.kind == "dsa" || self.devtype.as_deref() == Some("dsa") {
            issues.insert(Blocker::Dsa);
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
    pub(super) fn hardware(&self) -> bool {
        self.devices.values().any(|d| d.hardware == Some(true))
    }
    pub(super) fn extra(&self) -> bool {
        self.interfaces
            .keys()
            .any(|name| !matches!(name.as_str(), "lan" | "wan" | "wan6" | "loopback"))
    }
    pub(super) fn side(
        &self,
        wan: bool,
        inv: &Inventory,
        used: &mut BTreeSet<u32>,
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
        if !used.insert(idx) || policy::validate_link(link, role).is_err() {
            issues.insert(fault);
        }
        side.kind = match link.kind.as_deref() {
            Some("bridge") => Kind::Bridge,
            Some("dsa") => {
                issues.insert(Blocker::Dsa);
                Kind::Dsa
            }
            None if link.hardware_type == 1 && link.peer.is_none() => Kind::Ethernet,
            _ => Kind::Other,
        };
        let mut wanted = BTreeSet::new();
        let other = self.interfaces.get("wan6").filter(|_| wan);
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
        if side.dynamic {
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
        if !dev.agrees(link.kind.as_deref().unwrap_or("ethernet"), issues)
            || !dev.up
            || dev.present == Some(false)
            || dev.carrier == Some(false)
        {
            issues.insert(fault);
        }
        let mut ports = Vec::new();
        for (&id, p) in inv.links.iter().filter(|(_, l)| l.master == Some(idx)) {
            ports.push(p.name.clone());
            if p.kind.as_deref() == Some("dsa") {
                issues.insert(Blocker::Dsa);
            }
            if !used.insert(id)
                || policy::validate_link(p, Role::Port).is_err()
                || inv.addresses.iter().any(|a| a.index == id && a.scope == 0)
                || self.devices.get(&p.name).is_none_or(|d| {
                    !d.agrees(p.kind.as_deref().unwrap_or("ethernet"), issues)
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
