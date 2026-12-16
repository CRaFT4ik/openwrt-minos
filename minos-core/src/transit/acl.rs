//! Ordered transport exceptions. Only the controller can attest that a link
//! is active and that the observed source MAC belongs to the client.
use super::{Error, Policy};
use crate::model::{Access, Acl, Range, Source, Transport};
use ipnet::IpNet;
use serde::Deserialize;
use std::{collections::BTreeSet, fmt::Write, net::IpAddr};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ordered {
    pub rules: Vec<Acl>,
    pub l2: Vec<String>,
}

/// One resolved source alternative. Keep the action typed for subsequent
/// origin selection. No user-provided identifiers enter nft syntax.
pub(super) struct Match<'a> {
    pub(super) predicate: String,
    pub(super) id: &'a str,
    pub(super) action: &'a Access,
}

fn network(value: &str) -> Result<IpNet, Error> {
    if value.len() > 49 {
        return Err(Error::Acl);
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(ip.into());
    }
    let net = value.parse::<IpNet>().map_err(|_| Error::Acl)?;
    if net.addr() != net.network() || !value.ends_with(&format!("/{}", net.prefix_len())) {
        return Err(Error::Acl);
    }
    Ok(net)
}

fn transport(proto: Transport, ports: &[Range]) -> Result<String, Error> {
    let mut expr = match proto {
        Transport::Both => "meta l4proto { tcp, udp }",
        Transport::Tcp => "meta l4proto tcp",
        Transport::Udp => "meta l4proto udp",
    }
    .to_owned();
    if ports.is_empty() {
        return Ok(expr);
    }
    // nft interval sets reject overlapping elements.
    let mut ranges: Vec<_> = ports.iter().map(|r| (r.start, r.end)).collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::new();
    for (start, end) in ranges {
        if start == 0 || start > end {
            return Err(Error::Acl);
        }
        if let Some((_, last)) = merged.last_mut() {
            if start <= last.saturating_add(1) {
                *last = (*last).max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    expr.push_str(" th dport { ");
    for (i, (start, end)) in merged.into_iter().enumerate() {
        if i > 0 {
            expr.push_str(", ");
        }
        write!(expr, "{start}").unwrap();
        if start != end {
            write!(expr, "-{end}").unwrap();
        }
    }
    expr.push_str(" }");
    Ok(expr)
}

impl Ordered {
    fn verify_links(&self, p: &Policy) -> Result<BTreeSet<&String>, Error> {
        if !p.sources.is_empty()
            || !p.bypass.is_empty()
            || p.internal.len() > 256
            || p.wan.len() > 256
            || p.published.len() > 1024
            || self.rules.len() > 1024
            || self.l2.len() > p.internal.len()
        {
            return Err(Error::Acl);
        }
        let mut l2 = BTreeSet::new();
        for dev in &self.l2 {
            if !l2.insert(dev) || !p.internal.iter().any(|l| &l.dev == dev) {
                return Err(Error::Interface);
            }
        }
        for link in &p.internal {
            if p.internal
                .iter()
                .any(|other| other.dev != link.dev && other.contains(link.network))
            {
                return Err(Error::Network);
            }
        }
        Ok(l2)
    }

    pub(super) fn normalize<'a>(
        &'a self,
        p: &Policy,
        pins: &super::Bindings,
    ) -> Result<Vec<Match<'a>>, Error> {
        let l2 = self.verify_links(p)?;
        let mut resolved = Resolved {
            pins,
            rules: vec![],
            bytes: 0,
        };
        for rule in self.rules.iter().filter(|a| a.enabled) {
            let s = &rule.selector;
            if s.sources.len() > 1024
                || s.ports.len() > 256
                || (matches!(rule.action, Access::Bypass)
                    && s.bridge.is_none()
                    && s.sources.is_empty())
                || (matches!(rule.action, Access::Protect { .. }) && p.transparent_port.is_some())
            {
                return Err(Error::Acl);
            }
            let l4 = transport(s.transport, &s.ports)?;
            if s.sources.is_empty() {
                resolved.add(rule, None, &l4, p, &l2)?;
            }
            for source in &s.sources {
                resolved.add(rule, Some(source), &l4, p, &l2)?;
            }
        }
        Ok(resolved.rules)
    }
}

struct Resolved<'a, 'p> {
    pins: &'p super::Bindings,
    rules: Vec<Match<'a>>,
    bytes: usize,
}

impl<'a> Resolved<'a, '_> {
    fn add(
        &mut self,
        rule: &'a Acl,
        source: Option<&Source>,
        l4: &str,
        p: &Policy,
        l2: &BTreeSet<&String>,
    ) -> Result<(), Error> {
        let (ip, mac) = match source {
            None => (None, None),
            Some(Source::Ip(v)) => (Some(network(v)?), None),
            Some(Source::Mac(v)) => {
                if v.len() != 17
                    || !v
                        .split(':')
                        .all(|part| part.len() == 2 && part.bytes().all(|c| c.is_ascii_hexdigit()))
                {
                    return Err(Error::Acl);
                }
                (None, Some(v))
            }
        };
        let before = self.rules.len();
        for link in &p.internal {
            if rule
                .selector
                .bridge
                .as_ref()
                .is_some_and(|b| b != &link.dev)
                || ip.is_some_and(|n| n.prefix_len() < link.prefix || !link.contains(n.addr()))
            {
                continue;
            }
            // Dropping one candidate link could let a later bypass
            // win over a MAC protection we cannot evaluate there.
            if mac.is_some() && !l2.contains(&link.dev) {
                return Err(Error::Interface);
            }
            let net =
                ip.unwrap_or(IpNet::new(link.network, link.prefix).map_err(|_| Error::Network)?);
            let family = if net.addr().is_ipv4() { "ip" } else { "ip6" };
            let mut predicate = format!("{} {family} saddr {net}", self.pins.input(&link.dev));
            if let Some(addr) = mac {
                write!(predicate, " ether saddr {addr}").unwrap();
            }
            write!(predicate, " {l4}").unwrap();
            self.bytes += predicate.len();
            if self.rules.len() >= 4096 || self.bytes > 512 * 1024 {
                return Err(Error::Acl);
            }
            self.rules.push(Match {
                predicate,
                id: &rule.id,
                action: &rule.action,
            });
        }
        if self.rules.len() == before {
            return Err(Error::Acl);
        }
        Ok(())
    }
}

pub(super) fn classify(batch: &mut String, p: &Policy, rules: &[Match]) {
    if rules.is_empty() {
        return;
    }
    writeln!(batch, "add chain inet minos acl").unwrap();
    writeln!(batch, "add rule inet minos pre jump acl").unwrap();
    for rule in rules {
        write!(batch, "add rule inet minos acl {}", rule.predicate).unwrap();
        if matches!(rule.action, Access::Bypass) {
            write!(batch, " meta mark set meta mark | {:#x}", p.trusted).unwrap();
        }
        // Both actions stop evaluation. Never persist an ACL in conntrack.
        batch.push_str(" return\n");
    }
}

#[derive(Default)]
pub(crate) struct Dispatch<'a> {
    pub private: BTreeSet<u16>,
    pub client: Option<u16>,
    pub router: Option<u16>,
    pub selected: std::collections::BTreeMap<&'a str, u16>,
}

impl<'a> Dispatch<'a> {
    pub fn bind(
        p: &Policy,
        ordered: &Ordered,
        clients: bool,
        bindings: &'a [crate::xray::Transparent],
    ) -> Result<Self, Error> {
        use crate::xray::Origin;
        if p.transparent_port.is_some()
            || ordered.rules.len() > 1024
            || bindings.len() > ordered.rules.len() + 2
        {
            return Err(Error::Listener);
        }
        let mut plan = Self::default();
        for b in bindings {
            if matches!(b.port, 0 | 53) || !plan.private.insert(b.port) {
                return Err(Error::Listener);
            }
            let previous = match &b.origin {
                Origin::Client => plan.client.replace(b.port),
                Origin::Router => plan.router.replace(b.port),
                Origin::Acl(id) => plan.selected.insert(id, b.port),
            };
            if previous.is_some() {
                return Err(Error::Listener);
            }
        }
        let mut ids = BTreeSet::new();
        let mut required = 0;
        for a in ordered.rules.iter().filter(|a| a.enabled) {
            if a.id.is_empty() || !ids.insert(&a.id) {
                return Err(Error::Listener);
            }
            if clients && matches!(a.action, Access::Protect { .. }) {
                required += 1;
                if !plan.selected.contains_key(a.id.as_str()) {
                    return Err(Error::Listener);
                }
            }
        }
        if plan.client.is_some() != clients
            || plan.router.is_some() != p.router_vpn
            || plan.selected.len() != required
        {
            return Err(Error::Listener);
        }
        Ok(plan)
    }
}
