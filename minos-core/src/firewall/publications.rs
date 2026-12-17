//! Narrow native producer grammar. No fields here come from untrusted input.
use super::{
    extensions::{self, Extension},
    receipt::{name, require, single},
    Active, Error, Receipt, Result, Scope,
};

use crate::{
    model::Document,
    topology::{policy::*, Evidence},
    transit::{Policy, Publication, Transport},
};
use ipnet::IpNet;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Producer {
    Fw4,
    Docker,
    HostProxy,
}
pub struct Service {
    pub producer: Producer,
    pub publication: Publication,
}
#[derive(Default)]
pub struct Manifest {
    pub wan: String,
    pub services: Vec<Service>,
    /// Exact loopback HTTPS DNS proxy notrack port list.
    pub resolver_ports: Vec<u16>,
    pub docker_masquerade: Vec<(String, IpNet)>,
    pub wan_masquerade: bool,
    pub dns_redirect: Option<String>,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Proxy {
    pub transport: Transport,
    pub bind: std::net::SocketAddr,
    pub backend: std::net::SocketAddr,
}
#[derive(Default)]
pub struct Checks {
    // All proofs must cover this exact manifest, namespace and observation.
    // These are independent controller inputs, never parsed from configuration.
    pub writer_exclusion: bool,
    pub native_firewall: bool,
    /// For every eligible conntrack tuple verify WAN origin, symmetric egress,
    /// zone zero, trustworthy source ownership, no source translation or
    /// conflicting history (including before boot and after endpoint reuse).
    /// A mark, a matching socket or a current rule cannot supply this proof.
    pub origins_and_history: bool,
    pub listener_ownership: bool,
    /// Complete independently observed Docker proxy endpoints, with
    /// application identity, IPv6-only semantics and bindings verified.
    pub proxy_listeners: Vec<Proxy>,
    pub wildcard_scope: bool,
}
impl Manifest {
    /// Docker's dual wildcard proxy pair can coexist with IPv4 DNAT.
    /// Require both listeners and the matching IPv4 kernel service.
    pub fn check_listeners(&self, checks: &Checks) -> Result<()> {
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
        require(
            self.services.len() <= 1024
                && checks.listener_ownership
                && checks.proxy_listeners.len() <= 2048,
        )?;
        let mut observed: BTreeSet<_> = checks.proxy_listeners.iter().copied().collect();
        require(observed.len() == checks.proxy_listeners.len())?;
        for s in self
            .services
            .iter()
            .filter(|s| s.producer == Producer::HostProxy)
        {
            let p = &s.publication;
            require(self.services.iter().any(|other| {
                let q = &other.publication;
                other.producer == Producer::Docker
                    && p.dev == q.dev
                    && p.server == q.server
                    && p.server_port == q.server_port
                    && p.port == q.port
                    && p.transport == q.transport
            }))?;
            for bind in [
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, p.port)),
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, p.port)),
            ] {
                require(observed.remove(&Proxy {
                    transport: p.transport,
                    bind,
                    backend: SocketAddr::new(p.server, p.server_port),
                }))?;
            }
        }
        require(observed.is_empty())
    }
    pub fn validate(&self, d: &Document) -> Result<()> {
        require(
            self.services.len() <= 1024
                && self.resolver_ports.len() <= 1024
                && self.docker_masquerade.len() <= 512,
        )?;
        let valid = |name: &str| {
            crate::transit::validate_name(name).is_ok() && !name.bytes().all(|b| b.is_ascii_digit())
        };
        require(
            valid(&self.wan)
                && self
                    .dns_redirect
                    .as_ref()
                    .is_none_or(|dev| valid(dev) && dev != &self.wan),
        )?;
        for (idx, (dev, net)) in self.docker_masquerade.iter().enumerate() {
            require(
                valid(dev)
                    && dev != &self.wan
                    && net.addr() == net.network()
                    && net.prefix_len() != 0
                    && !self.docker_masquerade[..idx]
                        .iter()
                        .any(|(_, other)| other.contains(net) || net.contains(other)),
            )?;
        }
        let mut reserved = BTreeSet::from([0, 53]);
        for &p in &self.resolver_ports {
            require(reserved.insert(p))?;
        }
        reserved.extend(d.listeners.iter().filter(|l| l.enabled).map(|l| l.port));
        for profile in &d.dns {
            if let crate::model::Resolver::Dnsmasq { local_doh } = &profile.resolver {
                reserved.extend(local_doh.iter().map(|a| a.port()));
            }
        }
        let mut keys = BTreeSet::new();
        let mut addresses = BTreeMap::new();
        for s in &self.services {
            let p = &s.publication;
            let v4 = p.external.is_ipv4();
            if s.producer == Producer::Docker {
                require(self.docker_masquerade.iter().any(|(dev, net)| {
                    dev == &p.dev
                        && net.contains(&p.server)
                        && (p.server.is_ipv6()
                            || net.prefix_len() >= 31
                            || (p.server != net.network() && p.server != net.broadcast()))
                }))?;
            }
            require(
                valid(&p.dev)
                    && p.zone == 0
                    && p.wan == self.wan
                    && p.dev != p.wan
                    && p.server_port != 0
                    && !reserved.contains(&p.port)
                    && !reserved.contains(&p.server_port)
                    && keys.insert((v4, p.transport, p.port))
                    && addresses
                        .insert(v4, p.external)
                        .is_none_or(|ip| ip == p.external)
                    && if s.producer == Producer::HostProxy {
                        !v4 && p.server.is_ipv4()
                    } else {
                        v4 == p.server.is_ipv4()
                    },
            )?;
            for ip in [p.external, p.server] {
                require(match ip {
                    std::net::IpAddr::V4(a) => {
                        (1..224).contains(&a.octets()[0]) && !a.is_loopback() && !a.is_link_local()
                    }
                    std::net::IpAddr::V6(a) => matches!(a.octets()[0], 0x20..=0x3f | 0xfc | 0xfd),
                })?;
            }
        }
        Ok(())
    }
    /// Kernel-only comparison, never a topology approval. Hold the controller
    /// lock and namespace pin throughout observation, preparation and install.
    /// The native firewall and route proofs must cover wildcard fw4 ingress
    /// (including nonlocal destinations) and Docker LOCAL on every interface,
    /// hairpins, aliases, host output and all independently verified listeners.
    /// A matching kernel mapping alone proves neither permission nor reachability.
    pub fn check_kernel(
        &self,
        d: &Document,
        policy: &Policy,
        active: Active<'_>,
        checks: &Checks,
    ) -> Result<()> {
        self.check_for(d, policy, active, checks, None)
    }
    fn check_for(
        &self,
        d: &Document,
        policy: &Policy,
        active: Active<'_>,
        checks: &Checks,
        held: Option<&crate::rescue::Held>,
    ) -> Result<()> {
        self.validate(d)?;
        require(
            checks.writer_exclusion
                && checks.native_firewall
                && checks.origins_and_history
                && checks.wildcard_scope,
        )?;
        self.check_listeners(checks)?;
        policy.validate_policy().map_err(|_| Error::Invalid)?;
        let inv = super::extensions::observe()?;
        super::foreign::inspect_entries(policy.mask(), active, inv.objects().to_vec())?;
        self.expected()?.compare(&inv, held)
    }

    /// Read-only comparison under the installed controller's lease. Never
    /// grants publication, resolver restart or firewall write authority.
    pub(crate) fn audit_dns(
        &self,
        evidence: &mut Evidence,
        d: &Document,
        policy: &Policy,
        active: Option<(&Receipt, Scope)>,
        held: Option<&crate::rescue::Held>,
    ) -> Result<()> {
        self.validate(d)
            .inspect_err(|_| eprintln!("minos: DNS audit manifest"))?;
        policy.validate_policy().map_err(|_| Error::Invalid)?;
        require(
            self.services.is_empty()
                && self.docker_masquerade.is_empty()
                && self.dns_redirect.is_none()
                && self.wan_masquerade
                && policy.published.is_empty()
                && policy.wan == [self.wan.as_str()],
        )?;
        let active = match active {
            Some((receipt, scope)) => Some((receipt.pinned_digest(evidence)?, scope)),
            None => {
                evidence.reobserve().map_err(|_| Error::Changed)?;
                None
            }
        };
        let inv = extensions::observe()?;
        super::foreign::inspect_entries(policy.mask(), active, inv.objects().to_vec())
            .inspect_err(|_| eprintln!("minos: DNS audit foreign"))?;
        dns_hooks(inv.objects(), !self.resolver_ports.is_empty())
            .inspect_err(|_| eprintln!("minos: DNS audit hooks"))?;
        self.expected()?
            .compare(&inv, held)
            .inspect_err(|_| eprintln!("minos: DNS audit native rules"))?;
        evidence.reobserve().map_err(|_| Error::Changed)
    }

    /// For the controller's trusted intent provider only. Pass the result
    /// unchanged to Evidence::prepare within this same monitored epoch.
    /// Renew on each observation, discard on any event or lost exclusion.
    /// A HostProxy is local delivery and never grants a forwarded reply.
    pub fn attest(
        &self,
        evidence: &mut Evidence,
        d: &Document,
        i: Intent,
        active: Option<(&Receipt, Scope)>,
        checks: &Checks,
    ) -> Result<Intent> {
        self.attest_for(evidence, d, i, active, checks, None)
    }
    pub(crate) fn attest_for(
        &self,
        evidence: &mut Evidence,
        d: &Document,
        mut i: Intent,
        active: Option<(&Receipt, Scope)>,
        checks: &Checks,
        held: Option<&crate::rescue::Held>,
    ) -> Result<Intent> {
        self.validate(d)?;
        let active = match active {
            Some((receipt, scope)) => Some((receipt.pinned_digest(evidence)?, scope)),
            None => {
                evidence.reobserve().map_err(|_| Error::Changed)?;
                None
            }
        };
        let inv = evidence.inventory();
        require(i.policy.published.is_empty() && !i.verified.native_nat)?;
        i.policy.published = self
            .services
            .iter()
            .filter(|s| s.producer != Producer::HostProxy)
            .map(|s| s.publication.clone())
            .collect();
        i.verified.native_nat = true;
        let approved = resolve(inv, d, i.clone()).map_err(|_| Error::Conflict)?;
        let policy = approved.policy();
        require(policy.wan == [self.wan.as_str()])?;
        if let Some(dev) = &self.dns_redirect {
            require(policy.internal.iter().any(|l| &l.dev == dev))?;
        }
        let inert = evidence
            .inert_docker_rule(self)
            .map_err(|_| Error::Conflict)?;
        for (dev, net) in &self.docker_masquerade {
            if inert && dev == "docker0" {
                require(
                    i.verified.docker_ownership
                        && !self.services.iter().any(|s| s.publication.dev == "docker0"),
                )?;
                continue;
            }
            require(
                i.verified.docker_ownership
                    && policy.internal.iter().any(|l| {
                        &l.dev == dev && l.network == net.network() && l.prefix == net.prefix_len()
                    })
                    // resolve verified this assignment's exact bridge and veth peers.
                    // Client would skip the container address bypass restrictions.
                    && i.assignments.iter().any(|a| &a.name == dev && matches!(a.role, Role::Docker)),
            )?;
        }
        let wan: Vec<_> = inv
            .addresses
            .iter()
            .filter(|a| inv.links[&a.index].name == self.wan && a.scope == 0)
            .collect();
        for s in &self.services {
            let p = &s.publication;
            require(
                wan.iter()
                    .filter(|a| a.local.is_ipv4() == p.external.is_ipv4())
                    .map(|a| a.local)
                    .eq([p.external]),
            )?;
        }
        self.check_for(d, policy, active, checks, held)?;
        evidence.reobserve().map_err(|_| Error::Changed)?;
        Ok(i)
    }
}
fn meta(key: &str, op: &str, right: impl Into<Value>) -> Value {
    json!({"match":{"op":op,"left":{"meta":{"key":key}},"right":right.into()}})
}
fn field(protocol: &str, key: &str, op: &str, right: impl Into<Value>) -> Value {
    json!({"match":{"op":op,"left":{"payload":{"protocol":protocol,"field":key}},"right":right.into()}})
}
fn family(v4: bool) -> &'static str {
    if v4 {
        "ip"
    } else {
        "ip6"
    }
}
fn nfproto(v4: bool) -> Value {
    meta("nfproto", "==", if v4 { 2 } else { 10 })
}
const FW: (&str, &str) = ("inet", "fw4");
const DNS: (&str, &str) = ("inet", "https_dns_proxy_notrack");

// The only admitted NAT paths have disjoint predicates. No fall-through
// actions, arbitrary jumps, ranges, sets or order-dependent overrides.
type Chain = (&'static str, &'static str, &'static str);
#[derive(Default)]
struct Expected {
    chains: BTreeMap<Chain, BTreeSet<String>>,
}
impl Expected {
    fn rule(
        &mut self,
        table: (&'static str, &'static str),
        chain: &'static str,
        expr: Value,
    ) -> Result<()> {
        require(
            self.chains
                .entry((table.0, table.1, chain))
                .or_default()
                .insert(expr.to_string()),
        )
    }
}
impl Manifest {
    fn expected(&self) -> Result<Expected> {
        let mut e = Expected::default();
        let counter = json!({"counter":null});
        if self.wan_masquerade {
            e.rule(
                FW,
                "srcnat",
                json!([meta("oifname","==",self.wan.as_str()),{"jump":{"target":"srcnat_wan"}}]),
            )?;
            e.rule(FW, "srcnat_wan", json!([nfproto(true),{"masquerade":null}]))?;
        }
        if let Some(dev) = &self.dns_redirect {
            e.rule(
                FW,
                "dstnat",
                json!([meta("iifname","==",dev.as_str()),{"jump":{"target":"dstnat_lan"}}]),
            )?;
            for proto in ["tcp", "udp"] {
                e.rule(
                    FW,
                    "dstnat_lan",
                    json!([field(proto,"dport","==",53),counter,{"redirect":{"port":53}}]),
                )?;
            }
        }
        if !self.resolver_ports.is_empty() {
            let ports = if self.resolver_ports.len() == 1 {
                json!(self.resolver_ports[0])
            } else {
                json!({"set":self.resolver_ports})
            };
            for (p, a) in [("dport", "daddr"), ("sport", "saddr")] {
                let both = meta("l4proto", "==", json!({"set":[6,17]}));
                let port = field("th", p, "==", ports.clone());
                let lo = field(
                    "ip",
                    a,
                    "==",
                    json!({"prefix":{"addr":"127.0.0.0","len":8}}),
                );
                e.rule(DNS, "raw_output", json!([both,port,lo,{"notrack":null}]))?;
            }
        }
        if self.services.iter().any(|s| s.producer == Producer::Fw4) {
            e.rule(
                FW,
                "dstnat",
                json!([meta("iifname","==",self.wan.as_str()),{"jump":{"target":"dstnat_wan"}}]),
            )?;
        }
        let mut docker = BTreeSet::new();
        for (dev, net) in &self.docker_masquerade {
            let v4 = net.addr().is_ipv4();
            let f = family(v4);

            docker.insert(v4);
            let prefix = json!({"prefix":{"addr":net.addr(),"len":net.prefix_len()}});
            let source = field(f, "saddr", "==", prefix);
            let egress = meta("oifname", "!=", dev.as_str());
            let action = json!({"xt":{"type":"target","name":"MASQUERADE"}});
            e.rule(
                (f, "nat"),
                "POSTROUTING",
                json!([source, egress, counter, action]),
            )?;
        }
        for s in &self.services {
            let p = &s.publication;
            let v4 = p.external.is_ipv4();
            let f = family(v4);
            let dport = field(
                match p.transport {
                    Transport::Tcp => "tcp",
                    Transport::Udp => "udp",
                },
                "dport",
                "==",
                p.port,
            );
            match s.producer {
                Producer::Fw4 => {
                    let target = json!({"dnat":{"family":f,"addr":p.server,"port":p.server_port}});
                    e.rule(
                        FW,
                        "dstnat_wan",
                        json!([nfproto(v4), dport, counter, target]),
                    )?;
                }
                Producer::Docker => {
                    let ingress = meta("iifname", "!=", p.dev.as_str());
                    let target = json!({"backend":[p.server,p.server_port]});
                    e.rule(
                        (f, "nat"),
                        "DOCKER",
                        json!([ingress, dport, counter, target]),
                    )?;
                }
                Producer::HostProxy => {}
            }
        }
        for v4 in docker {
            let f = family(v4);
            let local = json!({"xt":{"type":"match","name":"addrtype"}});
            let jump = json!({"jump":{"target":"DOCKER"}});
            let lo = if v4 {
                json!({"prefix":{"addr":"127.0.0.0","len":8}})
            } else {
                json!("::1")
            };
            e.rule((f, "nat"), "PREROUTING", json!([local, counter, jump]))?;
            e.rule(
                (f, "nat"),
                "OUTPUT",
                json!([field(f, "daddr", "!=", lo), local, counter, jump]),
            )?;
        }
        Ok(e)
    }
}
// Filtering policy remains an independent controller proof. Only support
// the producer base chains with known ordering relative to conntrack.
fn filter_hook(table: (&str, &str), chain: &str, v: &Value) -> Result<()> {
    let (kind, hook, prio) = match (table, chain) {
        (FW, "input" | "forward" | "output" | "prerouting") => ("filter", chain, 0),
        (FW, "raw_prerouting") | (("ip" | "ip6", "raw"), "PREROUTING") => {
            ("filter", "prerouting", -300)
        }
        (FW, "raw_output") => ("filter", "output", -300),
        (FW, "mangle_output") => ("route", "output", -150),
        (FW, "mangle_prerouting" | "mangle_postrouting" | "mangle_input" | "mangle_forward") => {
            ("filter", &chain[7..], -150)
        }
        (("ip" | "ip6", "filter"), "FORWARD") => ("filter", "forward", 0),
        _ => return Err(Error::Invalid),
    };
    require(v["type"] == kind && v["hook"] == hook && v["prio"] == prio)
}
fn hook(table: (&str, &str), chain: &str, v: &Value) -> Result<()> {
    let (kind, hook, prio) = match (table, chain) {
        (FW, "dstnat") | (("ip" | "ip6", "nat"), "PREROUTING") => ("nat", "prerouting", -100),
        (FW, "srcnat") | (("ip" | "ip6", "nat"), "POSTROUTING") => ("nat", "postrouting", 100),
        (("ip" | "ip6", "nat"), "OUTPUT") => ("nat", "output", -100),
        (DNS, "raw_output") => ("filter", "output", -300),
        _ => return require(v.get("hook").is_none()),
    };
    require(v["type"] == kind && v["hook"] == hook && v["prio"] == prio && v["policy"] == "accept")
}
// An empty redirect list is not proof of an installed fw4 prerouting hook.
// The shared comparison checks the hook attributes and complete rule sets.
fn dns_hooks(objects: &[Value], notrack: bool) -> Result<()> {
    let mut table = false;
    let mut dst = false;
    let mut src = false;
    let mut package = false;
    let mut raw = false;
    for obj in objects {
        let (kind, v) = single(obj)?;
        if v[if kind == "table" { "name" } else { "table" }] == DNS.1 {
            require(notrack && v["family"] == DNS.0)?;
            match kind {
                "table" => package = true,
                "chain" if v["name"] == "raw_output" => raw = true,
                "rule" if v["chain"] == "raw_output" => (),
                _ => return Err(Error::Invalid),
            }
        }
        if v["family"] != FW.0 {
            continue;
        }
        match kind {
            "table" if v["name"] == FW.1 => table = true,
            "chain" if v["table"] == FW.1 => {
                dst |= v["name"] == "dstnat";
                src |= v["name"] == "srcnat";
            }
            _ => {}
        }
    }
    require(table && dst && src && package == notrack && raw == notrack)
}

impl Expected {
    fn compare(
        self,
        inv: &extensions::Inventory,
        held: Option<&crate::rescue::Held>,
    ) -> Result<()> {
        self.compare_rows(inv.objects(), inv.extensions(), held)
    }
    fn compare_rows(
        self,
        objects: &[Value],
        extensions: &BTreeMap<(usize, usize), Extension>,
        held: Option<&crate::rescue::Held>,
    ) -> Result<()> {
        let rescue = held
            .map(|h| h.chain(objects))
            .transpose()
            .map_err(|_| Error::Conflict)?;
        // Keys borrow the listing during this call.
        let mut chains: BTreeMap<(&str, &str, &str), _> = self.chains;
        let mut present = BTreeSet::new();
        for (index, obj) in objects.iter().enumerate().skip(1) {
            let (kind, v) = single(obj)?;
            if kind == "table" || rescue.is_some_and(|chain| std::ptr::eq(obj, chain)) {
                continue;
            }
            let f = name(&v["family"])?;
            let t = name(&v["table"])?;
            let table = (f, t);
            if table == ("inet", "minos") {
                continue;
            } // receipt already verified
            let chain = name(&v[if kind == "chain" { "name" } else { "chain" }])?;
            let key = (f, t, chain);
            let controlled = matches!(table, ("ip" | "ip6", "nat") | DNS)
                || table == FW
                    && matches!(
                        chain,
                        "dstnat" | "srcnat" | "dstnat_wan" | "dstnat_lan" | "srcnat_wan"
                    );
            if kind == "chain" {
                if controlled {
                    hook(table, chain, v)?;
                    present.insert(key);
                } else if v.get("hook").is_some() {
                    filter_hook(table, chain, v)?;
                }
                continue;
            }
            let mut expr = v["expr"].as_array().ok_or(Error::Invalid)?.clone();
            for (j, stmt) in expr.iter_mut().enumerate() {
                let (op, arg) = single(stmt)?;
                if !controlled {
                    let affects_nat = match op {
                        "dnat" | "redirect" | "masquerade" | "notrack" => true,
                        "xt" => matches!(name(&arg["name"])?, "DNAT" | "MASQUERADE" | "addrtype"),
                        "jump" | "goto" if table == FW => matches!(
                            name(&arg["target"])?,
                            "dstnat_wan" | "srcnat_wan" | "dstnat_lan"
                        ),
                        _ => false,
                    };
                    require(!affects_nat)?;
                } else if op == "counter" {
                    *stmt = json!({"counter":null});
                } else if let Some(Extension::Dnat(backend)) = extensions.get(&(index, j)) {
                    *stmt = json!({"backend":[backend.ip(),backend.port()]});
                }
            }
            if controlled {
                require(
                    chains
                        .get_mut(&key)
                        .is_some_and(|set| set.remove(&Value::Array(expr).to_string())),
                )?;
            }
        }
        require(
            chains
                .iter()
                .all(|(k, rules)| rules.is_empty() && present.contains(k)),
        )
    }
}

#[cfg(test)]
mod dns_tests {
    use super::*;

    fn fw4() -> Vec<Value> {
        vec![
            json!({"metainfo":{"version":"1","release_name":"test","json_schema_version":1}}),
            json!({"table":{"family":"inet","name":"fw4","handle":1}}),
            json!({"chain":{"family":"inet","table":"fw4","name":"dstnat","handle":1,
                "type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}}),
            json!({"chain":{"family":"inet","table":"fw4","name":"srcnat","handle":2,
                "type":"nat","hook":"postrouting","prio":100,"policy":"accept"}}),
            json!({"chain":{"family":"inet","table":"fw4","name":"srcnat_wan","handle":3}}),
            json!({"rule":{"family":"inet","table":"fw4","chain":"srcnat","handle":4,
                "expr":[meta("oifname","==","eth1"),{"jump":{"target":"srcnat_wan"}}]}}),
            json!({"rule":{"family":"inet","table":"fw4","chain":"srcnat_wan","handle":5,
                "expr":[nfproto(true),{"masquerade":null}]}}),
        ]
    }

    fn audit(rows: &[Value], resolver_ports: Vec<u16>) -> Result<()> {
        let m = Manifest {
            wan: "eth1".into(),
            wan_masquerade: true,
            resolver_ports,
            ..Default::default()
        };
        crate::firewall::foreign::inspect_entries(Policy::default().mask(), None, rows.to_vec())?;
        dns_hooks(rows, !m.resolver_ports.is_empty())?;
        m.expected()?.compare_rows(rows, &BTreeMap::new(), None)
    }

    #[test]
    fn require_fw4_hooks_and_reject_even_a_second_redirect_to_primary() {
        let rows = fw4();
        audit(&rows, vec![]).unwrap();
        for i in 1..rows.len() {
            let mut bad = rows.clone();
            bad.remove(i);
            assert!(audit(&bad, vec![]).is_err());
        }
        let mut bad = rows.clone();
        bad[2]["chain"]["prio"] = json!(-101);
        assert!(audit(&bad, vec![]).is_err());
        for port in [53, 2004] {
            let mut bad = rows.clone();
            bad.push(
                json!({"rule":{"family":"inet","table":"fw4","chain":"dstnat",
                "handle":6,"expr":[field("udp","dport","==",53),{"redirect":{"port":port}}]}}),
            );
            assert!(audit(&bad, vec![]).is_err());
        }
    }

    #[test]
    fn only_exact_package_raw_output_pair_is_allowed() {
        let mut rows = fw4();
        let ports = || vec![5053, 5054, 5055];
        audit(&rows, vec![]).unwrap();
        assert!(audit(&rows, ports()).is_err());
        rows.push(json!({"table":{"family":"inet","name":DNS.1,"handle":2}}));
        assert!(audit(&rows, vec![]).is_err());
        assert!(audit(&rows, ports()).is_err());
        rows.push(
            json!({"chain":{"family":"inet","table":DNS.1,"name":"raw_output","handle":1,
            "type":"filter","hook":"output","prio":-300,"policy":"accept"}}),
        );
        assert!(audit(&rows, vec![]).is_err());
        assert!(audit(&rows, ports()).is_err());
        for (handle, port, addr) in [(2, "dport", "daddr"), (3, "sport", "saddr")] {
            rows.push(
                json!({"rule":{"family":"inet","table":DNS.1,"chain":"raw_output",
                "handle":handle,"expr":[meta("l4proto","==",json!({"set":[6,17]})),
                field("th",port,"==",json!({"set":[5053,5054,5055]})),
                field("ip",addr,"==",json!({"prefix":{"addr":"127.0.0.0","len":8}})),
                {"notrack":null}]}}),
            );
        }
        audit(&rows, ports()).unwrap();
        let mut extra_chain = rows.clone();
        extra_chain
            .push(json!({"chain":{"family":"inet","table":DNS.1,"name":"stale","handle":4}}));
        assert!(audit(&extra_chain, ports()).is_err());
        assert!(audit(&rows, vec![]).is_err());
        assert!(audit(&rows, vec![5053, 5054, 2004]).is_err());
        let mut extra = rows.last().unwrap().clone();
        extra["rule"]["handle"] = json!(4);
        rows.push(extra);
        assert!(audit(&rows, ports()).is_err());
        rows.pop();
        rows.pop();
        assert!(audit(&rows, ports()).is_err());
    }
}
