//! Boot and fenced-transition L3 transit stop. Neither local input nor
//! local output is a forwarding path. This deliberately makes no steady
//! state ACL, DNS, proxy, bridge or uplink readiness claim.
//! Startup admission is available only in the isolated lab build.
use crate::{
    firewall, rpdb, topology,
    transaction::{exchange, identity, Identity, Pair, Writer},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Error, ErrorKind, Result},
    os::unix::fs::MetadataExt,
    process::Command,
    time::Duration,
};

mod handoff;
pub(crate) use handoff::Held;
const TABLE: &str = "minos_rescue";
const PROTOCOL: u8 = 243;
const FAMILIES: [u8; 2] = [2, 10];

fn invalid() -> Error {
    ErrorKind::InvalidData.into()
}
fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or_else(invalid)
}

/// The caller must independently hold startup closed through installation,
/// exclude other owners of the reserved rules and table across writer death,
/// and attest trusted tools, service isolation, no L2 bypass, tunnels, packet
/// cloning, offload, multicast forwarding, or privileged reinjection. Matching
/// rule bytes alone cannot identify a deleted and recreated routing rule.
pub(crate) trait Exclusion {
    fn check(&self) -> Result<()>;
}

pub(crate) fn barrier(family: u8) -> rpdb::Rule {
    rpdb::Rule {
        family,
        priority: 1,
        protocol: PROTOCOL,
        action: 8, // FR_ACT_PROHIBIT
        flags: 2,  // FIB_RULE_INVERT, matches every input except loopback
        iif: Some("lo".into()),
        ..Default::default()
    }
}

// Only for the boot barrier. inspect() separately requires disabled
// broadcast and multicast forwarding. Carrier state does not change
// delivery of these kernel route kinds into a unicast forwarding path.
fn local(r: &rpdb::Route) -> bool {
    if rpdb::safe_local_route(r) {
        return true;
    }
    const RTNH_F_LINKDOWN: u32 = 16;
    r.flags == RTNH_F_LINKDOWN
        && r.protocol == 2
        && r.oif.is_some()
        && matches!(
            (r.family, r.kind, r.dst),
            (2, 3, Some((std::net::IpAddr::V4(_), 32)))
                | (10, 5, Some((std::net::IpAddr::V6(_), 8)))
        )
        && rpdb::safe_local_route(&rpdb::Route {
            flags: 0,
            ..r.clone()
        })
}

fn routes(inv: &rpdb::Inventory) -> Result<[bool; 2]> {
    require(inv.links.get(&1).is_some_and(|s| s == "lo"))?;
    let mut present = [false; 2];
    for (i, family) in FAMILIES.into_iter().enumerate() {
        let local = rpdb::Rule {
            family,
            table: 255,
            action: 1,
            ..Default::default()
        };
        let expected = barrier(family);
        let mut found = false;
        for r in inv.rules.iter().filter(|r| r.family == family) {
            if r.priority == 0 {
                require(
                    !found
                        && matches!(r.protocol, 0 | 2)
                        && *r
                            == rpdb::Rule {
                                protocol: r.protocol,
                                ..local.clone()
                            },
                )?;
                found = true;
            } else if r.priority == expected.priority || r.protocol == PROTOCOL {
                require(!present[i] && *r == expected)?;
                present[i] = true;
            }
        }
        require(found)?;
    }
    for r in &inv.routes {
        require(r.protocol != PROTOCOL && (r.table != 255 || local(r)))?;
    }
    Ok(present)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Owner {
    identity: Identity,
    nonce: [u8; 16],
    handles: Option<[u64; 2]>,
    // Written before submitting a rule. No adoption on first contact.
    claimed: [bool; 2],
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    released: bool,
    #[cfg(any(test, feature = "isolated-rescue"))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gate: Option<startup::Gate>,
}
impl Owner {
    fn marker(&self) -> String {
        format!("minos-{:032x}", u128::from_be_bytes(self.nonce))
    }
    fn batch(&self) -> String {
        let owner = self.marker();
        format!(
            "create table inet {TABLE}\n\
                 create chain inet {TABLE} forward {{ type filter hook forward priority -310; \
                 policy drop; comment \"{owner}\"; }}\n"
        )
    }
}
fn nonce() -> Result<[u8; 16]> {
    let mut value = [0u8; 16];
    // Fail closed rather than blocking on an unseeded early boot.
    // SAFETY: the unique writable buffer has exactly the supplied size.
    if unsafe { libc::getrandom(value.as_mut_ptr().cast(), value.len(), libc::GRND_NONBLOCK) } != 16
    {
        return Err(invalid());
    }
    require(value != [0; 16])?;
    Ok(value)
}
fn bypass(v: &Value) -> bool {
    match v {
        Value::Object(o) => o
            .iter()
            .any(|(k, v)| matches!(k.as_str(), "flow" | "fwd" | "dup" | "queue") || bypass(v)),
        Value::Array(a) => a.iter().any(bypass),
        _ => false,
    }
}
fn table(bytes: &[u8], owner: Option<&Owner>) -> Result<Option<[u64; 2]>> {
    let objects = firewall::decode(bytes).map_err(|_| invalid())?;
    table_objects(&objects, owner)
}
fn table_objects(objects: &[Value], owner: Option<&Owner>) -> Result<Option<[u64; 2]>> {
    let mut handles = [0u64; 2];
    require(
        objects
            .first()
            .is_some_and(|v| v["metainfo"]["json_schema_version"] == 1),
    )?;
    for entry in objects {
        let map = entry.as_object().ok_or_else(invalid)?;
        require(map.len() == 1)?;
        let (kind, v) = map.iter().next().ok_or_else(invalid)?;
        if kind == "metainfo" {
            continue;
        }
        require(kind != "flowtable" && !bypass(v))?;
        let key = if kind == "table" { "name" } else { "table" };
        if v["family"] != "inet" || v[key] != TABLE {
            continue;
        }
        let owner = owner.ok_or_else(invalid)?;
        let h = v["handle"]
            .as_u64()
            .filter(|v| *v != 0)
            .ok_or_else(invalid)?;
        let (slot, expected) = match kind.as_str() {
            "table" => (0, json!({"family":"inet","name":TABLE,"handle":h})),
            "chain" => (
                1,
                json!({"family":"inet","table":TABLE,"name":"forward","handle":h,
                "comment":owner.marker(),"type":"filter","hook":"forward","prio":-310,"policy":"drop"}),
            ),
            _ => return Err(invalid()),
        };
        require(handles[slot] == 0 && *v == expected)?;
        handles[slot] = h;
    }
    if handles == [0, 0] {
        return Ok(None);
    }
    require(!handles.contains(&0))?;
    if let Some(saved) = owner.and_then(|o| o.handles) {
        require(handles == saved)?;
    }
    Ok(Some(handles))
}

#[derive(PartialEq, Eq)]
struct Snapshot {
    handles: Option<[u64; 2]>,
    routes: [bool; 2],
}
pub(crate) struct Guard {
    writer: Writer,
    record: Pair,
}
#[cfg_attr(not(any(test, feature = "isolated-rescue")), allow(dead_code))]
impl Guard {
    pub(crate) fn acquire() -> Result<Self> {
        Self::new(Writer::rescue()?)
    }
    pub(crate) fn new(writer: Writer) -> Result<Self> {
        let record = Pair::new(writer.directory(), "owner", 0, 1024)?;
        Ok(Self { writer, record })
    }
    fn check(&self, fence: &impl Exclusion, owner: Option<&Owner>) -> Result<()> {
        fence.check()?;
        self.writer.check()?;
        let root = fs::symlink_metadata(self.writer.directory())?;
        require(root.is_dir() && root.uid() == 0 && root.mode() & 0o7777 == 0o700)?;
        if let Some(o) = owner {
            require(o.nonce != [0; 16] && o.identity == identity()?)?;
            self.record.verify(o)?;
        }
        Ok(())
    }
    fn nft(&self, args: &[&str], batch: Option<&str>) -> Result<Vec<u8>> {
        let mut cmd = Command::new("/usr/sbin/nft");
        cmd.env_clear().current_dir("/").args(args);
        if batch.is_some() {
            self.writer.inherit(&mut cmd)?;
        }
        exchange(
            cmd,
            batch.unwrap_or_default().as_bytes(),
            Duration::from_secs(3),
        )
        .map_err(|_| invalid())
    }
    fn inspect(&self, fence: &impl Exclusion, owner: Option<&Owner>) -> Result<Snapshot> {
        self.check(fence, owner)?;
        let net = topology::observe().map_err(|_| invalid())?;
        let lo = net.links.get(&1).ok_or_else(invalid)?;
        require(
            lo.name == "lo" && lo.flags & 8 != 0 && lo.hardware_type == 772 && lo.master.is_none(),
        )?;
        // Local-table broadcast and multicast entries must never route
        // through a forwarding path before the priority-one barrier.
        for key in [
            "ipv4/conf/all/bc_forwarding",
            "ipv4/conf/all/mc_forwarding",
            "ipv6/conf/all/mc_forwarding",
        ] {
            require(fs::read_to_string(format!("/proc/sys/net/{key}"))? == "0\n")?;
        }
        let inv = rpdb::observe().map_err(|_| invalid())?;
        let routes = routes(&inv)?;
        let claimed = owner.map_or([false; 2], |o| o.claimed);
        require(
            routes
                .iter()
                .zip(claimed)
                .all(|(&seen, claim)| !seen || claim),
        )?;
        let handles = table(&self.nft(&["-nja", "list", "ruleset"], None)?, owner)?;
        self.check(fence, owner)?;
        Ok(Snapshot { handles, routes })
    }
    pub(crate) fn verify(&mut self, fence: &impl Exclusion) -> Result<()> {
        let owner = self
            .record
            .load_inner::<Owner>(false)?
            .ok_or_else(invalid)?;
        require(!owner.released && owner.handles.is_some() && owner.claimed == [true, true])?;
        let full = Snapshot {
            handles: owner.handles,
            routes: [true, true],
        };
        require(self.inspect(fence, Some(&owner))? == full)?;
        require(self.inspect(fence, Some(&owner))? == full)
    }
    pub(crate) fn install(&mut self, fence: &impl Exclusion) -> Result<()> {
        self.check(fence, None)?;
        let saved = self.record.load::<Owner>()?;
        require(saved.as_ref().is_none_or(|o| !o.released))?;
        let mut live = self.inspect(fence, saved.as_ref())?;
        let mut owner = match saved {
            Some(o) => o,
            None => Owner {
                identity: identity()?,
                nonce: nonce()?,
                handles: None,
                claimed: [false; 2],
                released: false,
                #[cfg(any(test, feature = "isolated-rescue"))]
                gate: None,
            },
        };
        if live.handles.is_none() {
            // Reserve a new nft identity before the atomic create. Never
            // flush, replace, delete or accept any other table contents.
            if owner.handles.take().is_some() {
                owner.nonce = nonce()?;
            }
            self.record.save(&owner)?;
            require(self.inspect(fence, Some(&owner))? == live)?;
            self.nft(&["-n", "-f", "-"], Some(&owner.batch()))?;
            #[cfg(test)]
            tests::cut("cut-nft");
            live = self.inspect(fence, Some(&owner))?;
        }
        if owner.handles.is_none() {
            owner.handles = Some(live.handles.ok_or_else(invalid)?);
            self.record.save(&owner)?;
        }
        for (i, family) in FAMILIES.into_iter().enumerate() {
            if !live.routes[i] {
                if !owner.claimed[i] {
                    owner.claimed[i] = true;
                    self.record.save(&owner)?;
                }
                require(self.inspect(fence, Some(&owner))? == live)?;
                self.writer
                    .rescue_rule(family, true)
                    .map_err(|_| invalid())?;
                #[cfg(test)]
                if i == 0 {
                    tests::cut("cut-v4");
                }
                live = self.inspect(fence, Some(&owner))?;
                require(live.routes[i])?;
            }
        }
        self.verify(fence)
    }
}

#[cfg(any(test, feature = "isolated-rescue"))]
pub mod startup;
#[cfg(test)]
mod tests;
