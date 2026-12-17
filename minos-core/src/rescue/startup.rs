//! Standalone protected startup. Product admission requires an appliance
//! grant in addition to UCI. Isolated builds support a separate lab profile.
use super::*;
use crate::dns::openwrt::DnsRead;
use sha2::{Digest, Sha256};
use std::{net::Ipv4Addr, path::Path, thread};

pub(crate) mod candidate;
pub(crate) mod edits;
pub(crate) mod eligibility;
mod local;
pub(crate) use local::verify_router_dns;
pub(crate) mod plan;
mod publish;
const PROFILE: &str = "isolated-eth1-v1";
const CONFIG: [&str; 3] = ["minos_rescue", "network", "firewall"];
const READ: &str = r#"
import { cursor } from 'uci';
let out={ network:[], minos_rescue:[], defaults:[] };
function clean(name) {
 let changes=cursor().changes(name);
 if (type(changes)!='object'||length(keys(changes))) exit(2);
}
for (let name in ['minos_rescue','network','firewall']) {
 clean(name);
 let c=cursor();
 if (!c.load(name)) exit(2);
 c.foreach(name,null,function(s) {
  if (name!='firewall') push(out[name],s);
  else if (s['.type']=='defaults') push(out.defaults,s);
 });
 clean(name);
}
printf('%J',out);
"#;

fn stamp() -> Result<[u8; 32]> {
    scan_config(
        Path::new("/etc/config"),
        Path::new("/tmp/.uci"),
        0,
        |_, _, _| {},
    )
}

fn scan_config(
    dir: &Path,
    deltas: &Path,
    uid: u32,
    visit: impl FnMut(&str, &fs::Metadata, Vec<u8>),
) -> Result<[u8; 32]> {
    scan_packages(dir, deltas, uid, &CONFIG, DnsRead::Admission, visit)
}
fn scan_packages(
    dir: &Path,
    deltas: &Path,
    uid: u32,
    packages: &[&str],
    mode: DnsRead,
    mut visit: impl FnMut(&str, &fs::Metadata, Vec<u8>),
) -> Result<[u8; 32]> {
    let mut hash = Sha256::new();
    for folder in [dir.parent().ok_or_else(invalid)?, dir] {
        let m = fs::symlink_metadata(folder)?;
        require(m.is_dir() && m.uid() == uid && m.mode() & 0o022 == 0)?;
    }
    for &name in packages {
        let path = dir.join(name);
        let m = fs::symlink_metadata(&path)?;
        require(
            m.is_file()
                && m.uid() == uid
                && m.nlink() == 1
                && m.mode() & 0o022 == 0
                && (name != "minos_rescue" || m.mode() & 0o7777 == 0o600)
                && m.len() > 0
                && m.len() <= 256 * 1024,
        )?;
        match fs::symlink_metadata(deltas.join(name)) {
            Ok(m) => require(
                m.is_file()
                    && mode.accepts_delta(m.len())
                    && m.nlink() == 1
                    && m.uid() == uid
                    && m.mode() & 0o022 == 0,
            )?,
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        use std::{io::Read, os::unix::fs::OpenOptionsExt};
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(&path)?;
        let current = file.metadata()?;
        require(current.dev() == m.dev() && current.ino() == m.ino())?;
        let mut bytes = Vec::new();
        file.take(m.len() + 1).read_to_end(&mut bytes)?;
        let after = fs::symlink_metadata(path)?;
        require(
            after.dev() == m.dev()
                && after.ino() == m.ino()
                && after.ctime() == m.ctime()
                && after.ctime_nsec() == m.ctime_nsec(),
        )?;
        require(bytes.len() as u64 == m.len())?;
        hash.update(m.len().to_be_bytes());
        hash.update(&bytes);
        visit(name, &m, bytes);
    }
    Ok(hash.finalize().into())
}

/// Errors describe a fixed stage only. Never expose input, paths or child output.
#[derive(Clone, Copy, Debug)]
pub enum Stage {
    Owner,
    Files,
    Uci,
    Profile,
    Topology,
    Guard,
    Network,
    Uplink,
    Dispatch,
}
fn run(f: impl FnOnce(&mut Stage) -> Result<()>) -> std::result::Result<(), Stage> {
    let mut stage = Stage::Owner;
    f(&mut stage).map_err(|_| stage)
}
fn config(stage: &mut Stage) -> Result<([u8; 32], Option<[u8; 32]>)> {
    *stage = Stage::Files;
    let before = stamp()?;
    *stage = Stage::Uci;
    let v = settings()?;
    *stage = Stage::Profile;
    validate(&v)?;
    let grant = if one(&v["minos_rescue"])?["profile"] == authority::PROFILE {
        Some(authority::Grant::read()?.digest)
    } else {
        require(cfg!(feature = "isolated-rescue"))?;
        None
    };
    require(stamp()? == before)?;
    Ok((before, grant))
}

fn settings() -> Result<Value> {
    let mut cmd = Command::new("/usr/bin/ucode");
    cmd.env_clear().current_dir("/").args(["-e", READ]);
    let bytes = crate::transaction::exchange_limited(cmd, b"", Duration::from_secs(3), 65536)
        .map_err(|_| invalid())?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn one(v: &Value) -> Result<&Value> {
    let [single] = v.as_array().ok_or_else(invalid)?.as_slice() else {
        return Err(invalid());
    };
    Ok(single)
}
fn text(v: &Value) -> Result<&str> {
    if v.is_array() { one(v)? } else { v }
        .as_str()
        .ok_or_else(invalid)
}
fn fields(s: &Value, allowed: &[&str]) -> Result<()> {
    require(s.as_object().ok_or_else(invalid)?.keys().all(|k| {
        matches!(k.as_str(), ".type" | ".name" | ".anonymous" | ".index")
            || allowed.contains(&k.as_str())
    }))
}
fn addresses(s: &Value) -> Result<(ipnet::Ipv4Net, ipnet::Ipv6Net)> {
    let v4 = if s[".name"] == "wan" {
        let host = text(&s["ipaddr"])?
            .parse::<Ipv4Addr>()
            .map_err(|_| invalid())?;
        let mask = text(&s["netmask"])?
            .parse::<Ipv4Addr>()
            .map_err(|_| invalid())?;
        ipnet::Ipv4Net::with_netmask(host, mask).map_err(|_| invalid())?
    } else {
        text(&s["ipaddr"])?
            .parse::<ipnet::Ipv4Net>()
            .map_err(|_| invalid())?
    };
    let v6 = text(&s["ip6addr"])?
        .parse::<ipnet::Ipv6Net>()
        .map_err(|_| invalid())?;
    require(
        (1..=30).contains(&v4.prefix_len())
            && v4.addr() != v4.network()
            && v4.addr() != v4.broadcast()
            && !v4.addr().is_multicast()
            && !v4.addr().is_loopback()
            && (1..=126).contains(&v6.prefix_len())
            && v6.addr() != v6.network()
            && !v6.addr().is_multicast()
            && !v6.addr().is_loopback()
            && v6.addr().to_ipv4().is_none(),
    )?;
    Ok((v4, v6))
}
fn validate(v: &Value) -> Result<()> {
    let setting = one(&v["minos_rescue"])?;
    fields(setting, &["profile", "enabled"])?;
    require(
        setting[".type"] == "rescue"
            && setting[".name"] == "main"
            && setting["enabled"] == "1"
            && (setting["profile"] == authority::PROFILE
                || (cfg!(any(test, feature = "isolated-rescue")) && setting["profile"] == PROFILE)),
    )?;
    let defaults = one(&v["defaults"])?;
    for key in ["flow_offloading", "flow_offloading_hw"] {
        require(defaults.get(key).is_none_or(|v| v == "0"))?;
    }
    let (mut lan, mut wan) = (None, None);
    let mut seen = [false; 5];
    for s in v["network"].as_array().ok_or_else(invalid)? {
        let kind = s[".type"].as_str().ok_or_else(invalid)?;
        let name = s[".name"].as_str().ok_or_else(invalid)?;
        if kind == "interface" {
            require(s["proto"] == "static")?;
        }
        let index = match (kind, name) {
            ("interface", "loopback") => {
                fields(s, &["device", "proto", "ipaddr"])?;
                require(s["device"] == "lo" && text(&s["ipaddr"])? == "127.0.0.1/8")?;
                0
            }
            ("interface", "lan") => {
                fields(s, &["device", "proto", "ipaddr", "ip6addr"])?;
                require(s["device"] == "br-lan")?;
                lan = Some(addresses(s)?);
                1
            }
            ("interface", "wan") => {
                fields(
                    s,
                    &[
                        "device", "proto", "ipaddr", "netmask", "ip6addr", "auto", "dns",
                    ],
                )?;
                require(s["device"] == "eth1" && s["auto"] == "0")?;
                if let Some(dns) = s.get("dns") {
                    require(setting["profile"] == authority::PROFILE)?;
                    let addr = text(dns)?.parse::<Ipv4Addr>().map_err(|_| invalid())?;
                    require(
                        !addr.is_unspecified()
                            && !addr.is_loopback()
                            && !addr.is_multicast()
                            && !addr.is_broadcast(),
                    )?;
                }
                wan = Some(addresses(s)?);
                2
            }
            ("device", _) => {
                fields(s, &["type", "name", "ports", "stp", "priority"])?;
                require(
                    s["type"] == "bridge" && s["name"] == "br-lan" && text(&s["ports"])? == "eth0",
                )?;
                3
            }
            ("globals", "globals") => {
                fields(s, &["dhcp_default_duid", "ula_prefix"])?;
                4
            }
            _ => return Err(invalid()),
        };
        require(!seen[index])?;
        seen[index] = true;
    }
    let (l4, l6) = lan.ok_or_else(invalid)?;
    let (w4, w6) = wan.ok_or_else(invalid)?;
    require(
        seen[..4].iter().all(|v| *v)
            && !l4.contains(&w4.addr())
            && !w4.contains(&l4.addr())
            && !l6.contains(&w6.addr())
            && !w6.contains(&l6.addr()),
    )
}

#[derive(Deserialize)]
struct Dump {
    interface: Vec<Interface>,
}
#[derive(Deserialize)]
struct Interface {
    interface: String,
    up: bool,
    pending: bool,
    available: bool,
    autostart: bool,
    dynamic: bool,
    device: String,
    proto: String,
    l3_device: Option<String>,
}
fn ready_to_start(bytes: &[u8]) -> Result<()> {
    let dump: Dump = serde_json::from_slice(bytes)?;
    require(dump.interface.len() == 3)?;
    for (name, device) in [("loopback", "lo"), ("lan", "br-lan"), ("wan", "eth1")] {
        let i = dump
            .interface
            .iter()
            .find(|i| i.interface == name)
            .ok_or_else(invalid)?;
        require(
            !i.dynamic
                && i.proto == "static"
                && i.device == device
                && i.l3_device.as_ref().is_none_or(|d| d == device),
        )?;
        match name {
            "wan" => require(
                i.available && !i.pending && !i.up && !i.autostart && i.l3_device.is_none(),
            )?,
            "loopback" => require(i.available && !i.pending && i.up && i.l3_device.is_some())?,
            _ => (), // LAN carrier and LAN readiness never authorize WAN.
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone, Copy)]
#[serde(deny_unknown_fields)]
struct Generation {
    pid: u32,
    start: u64,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Gate {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    router_dns: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grant: Option<[u8; 32]>,
    config: [u8; 32],
    ports: [u32; 2],
    requested: Option<Generation>,
}

fn ubus(args: &[&str], writer: Option<&Writer>) -> Result<Vec<u8>> {
    let mut cmd = Command::new("/bin/ubus");
    cmd.env_clear()
        .current_dir("/")
        .args(["-t", "2", "call"])
        .args(args);
    if let Some(writer) = writer {
        writer.inherit(&mut cmd)?;
    }
    let bytes = exchange(cmd, b"", Duration::from_secs(3)).map_err(|_| invalid())?;
    require(bytes.len() <= 65536)?;
    Ok(bytes)
}
fn generation() -> Result<Generation> {
    let service: Value =
        serde_json::from_slice(&ubus(&["service", "list", r#"{"name":"network"}"#], None)?)?;
    let instances = &service["network"]["instances"];
    let item = &instances["instance1"];
    require(
        instances.as_object().is_some_and(|o| o.len() == 1)
            && item["running"] == true
            && item["command"][0] == "/sbin/netifd",
    )?;
    let pid = u32::try_from(item["pid"].as_u64().ok_or_else(invalid)?).map_err(|_| invalid())?;
    process_generation(pid)
}
fn process_generation(pid: u32) -> Result<Generation> {
    require(pid > 1 && fs::read_link(format!("/proc/{pid}/exe"))? == Path::new("/sbin/netifd"))?;
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    let (_, fields) = stat.rsplit_once(") ").ok_or_else(invalid)?;
    let start = fields
        .split_ascii_whitespace()
        .nth(19)
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    Ok(Generation { pid, start })
}

fn ports(net: &topology::Inventory, cold: bool) -> Result<[u32; 2]> {
    let mut ports = [0; 2];
    let bridge = net
        .links
        .iter()
        .find(|(_, l)| l.name == "br-lan")
        .map(|(id, _)| *id);
    for (&id, link) in &net.links {
        let index = match link.name.as_str() {
            "lo" if id == 1 => continue,
            "eth0" => 0,
            "eth1" => 1,
            "br-lan"
                if !cold && link.kind.as_deref() == Some("bridge") && link.master.is_none() =>
            {
                continue
            }
            _ => return Err(invalid()),
        };
        require(
            link.hardware_type == 1
                && link.kind.is_none()
                && (link.master.is_none() || (index == 0 && link.master == bridge))
                && (!cold || link.flags & 1 == 0),
        )?;
        ports[index] = id;
    }
    require(!ports.contains(&0))?;
    Ok(ports)
}

// A revoked grant must not prevent repair of an existing barrier. It
// prevents any subsequent uplink request or handoff.
struct Lease(Identity);
impl Exclusion for Lease {
    fn check(&self) -> Result<()> {
        require(self.0 == identity()?)
    }
}

/// Establish protection before netifd. A missing or unsuccessful boot hook
/// leaves no authorization for a later watcher to start the uplink.
pub fn early() -> std::result::Result<(), Stage> {
    run(commission)
}
pub fn discard_unpublished() -> std::result::Result<(), Stage> {
    publish::discard_unpublished().map_err(|_| Stage::Files)
}

fn commission(stage: &mut Stage) -> Result<()> {
    let mut guard = Guard::acquire()?;
    let lease = Lease(identity()?);
    require(guard.record.load::<Owner>()?.is_none())?;
    let pending = Path::new(authority::ROOT).join("first-install");
    let staged = match fs::symlink_metadata(&pending) {
        Ok(_) => true,
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    if staged {
        *stage = Stage::Topology;
        let inventory = topology::observe().map_err(|_| invalid())?;
        let initial = ports(&inventory, true)?;
        *stage = Stage::Guard;
        guard.install(&lease)?;
        *stage = Stage::Files;
        let bytes = publish::read_journal()?.ok_or_else(invalid)?;
        plan::apply(&bytes, || {
            guard.verify(&lease)?;
            require(ports(&topology::observe().map_err(|_| invalid())?, true)? == initial)
        })?;
    }
    let (config, grant) = config(stage)?;
    *stage = Stage::Topology;
    let observed = topology::Watch::subscribe()
        .and_then(|w| w.acquire())
        .map_err(|_| invalid())?;
    let ports = ports(observed.inventory(), true)?;
    *stage = Stage::Guard;
    if staged {
        guard.verify(&lease)?;
    } else {
        guard.install(&lease)?;
    }
    *stage = Stage::Owner;
    let mut owner = guard
        .record
        .load_inner::<Owner>(false)?
        .ok_or_else(invalid)?;
    require(owner.gate.is_none())?;
    *stage = Stage::Topology;
    let mut observed = observed;
    observed.reobserve().map_err(|_| invalid())?;
    *stage = Stage::Files;
    require(stamp()? == config)?;
    let router_dns = if let Some(digest) = grant {
        let (current, resolver) =
            authority::Grant::factory(Path::new(authority::ROOT), 0)?.ok_or_else(invalid)?;
        require(current.digest == digest)?;
        if matches!(resolver, crate::model::Resolver::Dnsmasq { .. }) {
            local::install(current.router_dns_v2.ok_or_else(invalid)?)?;
            true
        } else {
            false
        }
    } else {
        false
    };
    *stage = Stage::Owner;
    guard.check(&lease, Some(&owner))?;
    owner.gate = Some(Gate {
        router_dns,
        config,
        grant,
        ports,
        requested: None,
    });
    guard.record.save(&owner)
}

fn matches_grant(gate: &Gate, mode: DnsRead) -> Result<()> {
    match gate.grant {
        Some(hash) => {
            let current = authority::Grant::read()?;
            require(current.digest == hash && gate.router_dns == current.router_dns_v2.is_some())?;
            if let Some(pin) = current.router_dns_v2 {
                local::verify(pin, mode)?;
            }
            Ok(())
        }
        None => require(cfg!(feature = "isolated-rescue")),
    }
}
fn request(
    before: Generation,
    after: Generation,
    prior: Option<Generation>,
    reserve: impl FnOnce() -> Result<()>,
    dispatch: impl FnOnce() -> Result<()>,
) -> Result<()> {
    require(before == after && prior != Some(after))?;
    reserve()?;
    dispatch()
}

type Withdrawal = ([u8; 16], u64);

fn maintain(
    guard: &mut Guard,
    lease: &Lease,
    inactive: &mut Option<Withdrawal>,
) -> Result<Option<Gate>> {
    let owner = guard.record.load::<Owner>()?.ok_or_else(invalid)?;
    guard.check(lease, Some(&owner))?;
    // A watcher never mints boot authority. The old table can outlive
    // withdrawal if the transaction died before atomic nft deletion.
    let gate = owner.gate.ok_or_else(invalid)?;
    if owner.released {
        // Cache only a witnessed publication, never a kernel handle alone.
        // This cache can only deny work, never grant it.
        let key = (owner.nonce, guard.record.sequence());
        if *inactive == Some(key) {
            return Ok(None);
        }
        let live = guard.inspect(lease, Some(&owner))?;
        require(live.routes == [false; 2])?;
        if live.handles.is_none() {
            *inactive = Some(key);
            return Ok(None);
        }
        require(live.handles == owner.handles)?;
        guard.check(lease, Some(&owner))?;
        guard.reenter(lease)?;
        return Ok(Some(gate));
    }
    if guard.verify(lease).is_err() {
        guard.check(lease, Some(&owner))?;
        guard.install(lease)?;
    }
    Ok(Some(gate))
}

fn tick(stage: &mut Stage, inactive: &mut Option<Withdrawal>) -> Result<()> {
    let mut guard = match Guard::acquire() {
        // Another holder, including the transaction writer, is responsible.
        Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
        result => result?,
    };
    let lease = Lease(identity()?);
    *stage = Stage::Guard;
    let Some(gate) = maintain(&mut guard, &lease, inactive)? else {
        return Ok(());
    };
    *stage = Stage::Network;
    let before = generation()?;
    if gate.requested == Some(before) {
        return Ok(());
    }
    *stage = Stage::Files;
    matches_grant(&gate, DnsRead::Admission)?;
    require(stamp()? == gate.config)?;
    *stage = Stage::Uplink;
    ready_to_start(&ubus(&["network.interface", "dump"], None)?)?;
    *stage = Stage::Topology;
    let mut watch = topology::Watch::subscribe()
        .and_then(|w| w.acquire())
        .map_err(|_| invalid())?;
    require(ports(watch.inventory(), false)? == gate.ports)?;
    *stage = Stage::Guard;
    guard.verify(&lease)?;
    *stage = Stage::Owner;
    let mut owner = guard
        .record
        .load_inner::<Owner>(false)?
        .ok_or_else(invalid)?;
    require(owner.gate == Some(gate))?;
    *stage = Stage::Uplink;
    ready_to_start(&ubus(&["network.interface", "dump"], None)?)?;
    let after = generation()?;
    let writer = &guard.writer;
    let record = &mut guard.record;
    // Reserve once before a side effect. A timeout, ifdown or process
    // restart cannot replay the up request for this netifd incarnation.
    *stage = Stage::Dispatch;
    request(
        before,
        after,
        gate.requested,
        || {
            watch.reobserve().map_err(|_| invalid())?;
            matches_grant(&gate, DnsRead::Admission)?;
            require(stamp()? == gate.config)?;
            owner.gate = Some(Gate {
                requested: Some(after),
                ..gate
            });
            record.save(&owner)
        },
        || {
            require(generation()? == after)?;
            writer.check()?;
            ubus(&["network.interface.wan", "up"], Some(writer)).map(drop)
        },
    )
}

/// Keep the guard independently of the ordinary service. A failed
/// observation grants nothing. Retry only from fresh evidence.
pub fn watch(mut report: impl FnMut(Stage)) -> ! {
    let mut inactive = None;
    let mut last: Option<std::time::Instant> = None;
    loop {
        if let Err(stage) = run(|stage| tick(stage, &mut inactive)) {
            if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
                report(stage);
                last = Some(std::time::Instant::now());
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
pub(crate) fn commissioned() -> Result<Guard> {
    commissioning().map(|(guard, _)| guard)
}
fn commissioning() -> Result<(Guard, Gate)> {
    let mut guard = acquire()?;
    let owner = guard.record.load::<Owner>()?.ok_or_else(invalid)?;
    let gate = owner.gate.ok_or_else(invalid)?;
    guard.check(&Lease(identity()?), Some(&owner))?;
    matches_grant(&gate, DnsRead::Admission)?;
    if gate.requested.is_none() {
        return Err(ErrorKind::WouldBlock.into());
    }
    require(gate.requested == Some(generation()?) && stamp()? == gate.config)?;
    require(ports(&topology::observe().map_err(|_| invalid())?, false)? == gate.ports)?;
    Ok((guard, gate))
}

/// Borrow the boot owner's verified incarnation. Config drift or a new
/// netifd process invalidates this generation, even on identical indices.
#[derive(Clone, Copy)]
pub(crate) struct Commission(Gate);
impl Commission {
    #[cfg(feature = "isolated-rescue")]
    pub(crate) fn read() -> Result<Self> {
        let (_, gate) = commissioning()?;
        require(gate.grant.is_none())?;
        Ok(Self(gate))
    }
    pub(crate) fn product(grant: &authority::Grant) -> Result<Self> {
        let (_, gate) = commissioning()?;
        require(gate.grant == Some(grant.digest))?;
        Ok(Self(gate))
    }
    pub(crate) fn check(&self) -> Result<()> {
        if self.0.router_dns {
            matches_grant(&self.0, DnsRead::Committed)?;
        }
        let expected = self.0.requested.ok_or_else(invalid)?;
        require(process_generation(expected.pid)? == expected && stamp()? == self.0.config)
    }
    pub(crate) fn links(&self, inventory: &topology::Inventory) -> Result<[u32; 2]> {
        require(ports(inventory, false)? == self.0.ports)?;
        Ok(self.0.ports)
    }
    pub(crate) fn hold(&self, lease: impl Exclusion + Send + 'static) -> Result<super::Held> {
        let (guard, gate) = commissioning()?;
        require(gate == self.0)?;
        guard.hold(lease)
    }
}
fn acquire() -> Result<Guard> {
    let start = std::time::Instant::now();
    loop {
        match Guard::acquire() {
            Err(e)
                if e.kind() == ErrorKind::WouldBlock
                    && start.elapsed() < Duration::from_secs(3) =>
            {
                thread::sleep(Duration::from_millis(50))
            }
            result => return result,
        }
    }
}

/// A point-in-time check only, never permission to start or release.
pub fn verify() -> std::result::Result<(), Stage> {
    run(|stage| {
        let mut guard = acquire()?;
        *stage = Stage::Guard;
        guard.verify(&Lease(identity()?))
    })
}

#[cfg(test)]
pub(super) mod tests;
