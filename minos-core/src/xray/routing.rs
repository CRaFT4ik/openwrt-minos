use super::{
    outbound::{BLOCK, DIRECT},
    Error, Inputs, PrivateConfig,
};
use crate::model::*;
use serde_json::{json, Value};
use std::collections::HashMap;

fn domain(d: &Domain) -> String {
    match d {
        Domain::Full(s) => format!("full:{s}"),
        Domain::Suffix(s) => format!("domain:{s}"),
        Domain::Keyword(s) => format!("keyword:{s}"),
        Domain::Regexp(s) => format!("regexp:{s}"),
        Domain::Geosite(s) => format!("geosite:{s}"),
    }
}

fn fields(a: &Alternative) -> Result<Value, Error> {
    let s = &a.selector;
    if s.bridge.is_some() || a.protocols.contains(&Protocol::Dns) {
        return Err(Error::Unsupported);
    }
    let mut r = json!({});
    if !s.sources.is_empty() {
        r["source"] = json!(s
            .sources
            .iter()
            .map(|src| match src {
                Source::Ip(v) => Ok(v),
                Source::Mac(_) => Err(Error::Unsupported),
            })
            .collect::<Result<Vec<_>, _>>()?);
    }
    if !s.ports.is_empty() {
        r["port"] = json!(s
            .ports
            .iter()
            .map(|p| format!("{}-{}", p.start, p.end))
            .collect::<Vec<_>>()
            .join(","));
    }
    if s.transport != Transport::Both {
        r["network"] = json!(s.transport)
    }
    if !a.protocols.is_empty() {
        r["protocol"] = json!(a.protocols)
    }
    if !a.ips.is_empty() {
        r["ip"] = json!(a
            .ips
            .iter()
            .map(|ip| match ip {
                Destination::Geoip(s) => format!("geoip:{s}"),
                Destination::Ip(s) => s.clone(),
            })
            .collect::<Vec<_>>());
    }
    if !a.domains.is_empty() {
        r["domain"] = json!(a.domains.iter().map(domain).collect::<Vec<_>>())
    }
    Ok(r)
}

pub(super) struct Program<'a> {
    doc: &'a Document,
    config: &'a mut PrivateConfig,
    inbounds: Vec<Value>,
    rules: Vec<Value>,
    strategy: Option<Strategy>,
    nested: HashMap<&'a str, String>,
    remaining: usize,
    fake: Option<bool>,
}
impl<'a> Program<'a> {
    pub fn new(doc: &'a Document, config: &'a mut PrivateConfig) -> Self {
        Self {
            doc,
            config,
            inbounds: vec![],
            rules: vec![],
            strategy: None,
            nested: HashMap::new(),
            remaining: 8 << 20,
            fake: None,
        }
    }
    fn profile(&self, r: &Route) -> Result<Option<&'a Profile>, Error> {
        let id = match r {
            Route::Profile(id) => id,
            Route::Node(id) => match &self
                .doc
                .nodes
                .iter()
                .find(|n| n.id == *id)
                .ok_or(Error::Document)?
                .settings
            {
                NodeSettings::Shunt { profile } => profile,
                _ => return Ok(None),
            },
            _ => return Ok(None),
        };
        self.doc
            .profiles
            .iter()
            .find(|p| p.id == *id)
            .map(Some)
            .ok_or(Error::Document)
    }
    /// Xray selects one outbound for the entire SOCKS UDP association.
    /// Only unconditional routes are safe, including through shunt aliases.
    pub fn check_udp(&self, route: &Route, pool: bool) -> Result<(), Error> {
        if pool {
            return Err(Error::UdpIsolationRequired);
        }
        let mut next = route;
        // Document validation has already ruled out cycles.
        while let Some(p) = self.profile(next)? {
            if p.fake_dns || p.bindings.iter().any(|b| b.enabled) {
                return Err(Error::UdpIsolationRequired);
            }
            next = &p.fallback;
        }
        Ok(())
    }

    // The adapter changes the TCP source. Check reachable rules independently
    // of the nested-chain cache, including shunt aliases and fallbacks.
    #[cfg(target_os = "linux")]
    pub fn check_relay(&self, route: &Route) -> Result<(), Error> {
        let mut pending = vec![route];
        let mut seen = std::collections::HashSet::new();
        while let Some(route) = pending.pop() {
            let Some(p) = self.profile(route)? else {
                continue;
            };
            if !seen.insert(&p.id) {
                continue;
            }
            pending.push(&p.fallback);
            for b in p.bindings.iter().filter(|b| b.enabled) {
                pending.push(&b.route);
                let rule = self
                    .doc
                    .rules
                    .iter()
                    .find(|r| r.id == b.rule)
                    .ok_or(Error::Document)?;
                if rule
                    .alternatives
                    .iter()
                    .any(|a| !a.selector.sources.is_empty())
                {
                    return Err(Error::Unsupported);
                }
            }
        }
        Ok(())
    }
    fn redirect(&mut self) -> String {
        let outs = self.config.config["outbounds"].as_array_mut().unwrap();
        let tag = format!("jump-{}", outs.len());
        outs.push(json!({"tag":tag,"protocol":"loopback","settings":{"inboundTag":tag}}));
        tag
    }
    fn target(&mut self, r: &Route, parent: Option<&Profile>) -> Result<String, Error> {
        if let Some(p) = self.profile(r)? {
            if let Some(q) = parent {
                if (q.sniffing, q.fake_dns) != (p.sniffing, p.fake_dns) {
                    return Err(Error::Unsupported);
                }
            }
            if let Some(tag) = self.nested.get(p.id.as_str()) {
                return Ok(tag.clone());
            }
            let tag = self.redirect();
            self.nested.insert(&p.id, tag.clone());
            self.chain(p, &tag)?;
            return Ok(tag);
        }
        Ok(match r {
            Route::Direct => DIRECT,
            Route::Block => BLOCK,
            Route::Node(id) => self.config.node_tag(id).ok_or(Error::Document)?,
            _ => return Err(Error::Document),
        }
        .to_owned())
    }
    fn emit(&mut self, mut rule: Value, tags: &[String], target: &str) -> Result<(), Error> {
        rule["inboundTag"] = json!(tags);
        rule["outboundTag"] = json!(target);
        self.remaining = self
            .remaining
            .checked_sub(rule.to_string().len())
            .ok_or(Error::Limit)?;
        if self.rules.len() >= 8192 {
            return Err(Error::Limit);
        }
        self.rules.push(rule);
        Ok(())
    }
    fn chain(&mut self, p: &Profile, tag: &str) -> Result<(), Error> {
        if self
            .strategy
            .replace(p.strategy)
            .is_some_and(|s| s != p.strategy)
            || p.matcher != Matcher::Hybrid
        {
            return Err(Error::Unsupported);
        }
        // Xray's FakeDNS pool changes destination handling engine-wide.
        if self
            .fake
            .replace(p.fake_dns)
            .is_some_and(|previous| previous != p.fake_dns)
        {
            return Err(Error::Dns);
        }
        let mut tags = vec![tag.to_owned()];
        let fallback = self.target(&p.fallback, Some(p))?;
        let mut prior_ip = false;
        for b in p.bindings.iter().filter(|b| b.enabled) {
            // Reverse lookup is isolated. Selective answer generation requires
            // the DNS controller and cannot be emulated with a global resolver.
            if b.fake_dns {
                return Err(Error::Dns);
            }
            let target = if matches!(b.route, Route::Default) {
                fallback.clone()
            } else {
                self.target(&b.route, Some(p))?
            };
            let rule = self
                .doc
                .rules
                .iter()
                .find(|r| r.id == b.rule)
                .ok_or(Error::Document)?;
            for a in &rule.alternatives {
                // Loopback preserves source and destination, but Xray clears
                // the sniffed protocol when it dispatches the next inbound.
                let redispatched = self.nested.contains_key(p.id.as_str()) || tags.len() > 1;
                if !a.protocols.is_empty() && (p.sniffing == Sniffing::Off || redispatched) {
                    return Err(Error::Unsupported);
                }
                let next = if a.exclude_domains.is_empty() {
                    None
                } else {
                    // A jump restarts routing. Never skip a pending second-pass IP match.
                    if prior_ip && p.strategy == Strategy::IpIfNonMatch {
                        return Err(Error::Unsupported);
                    }
                    let next = self.redirect();
                    self.emit(
                        json!({"domain":a.exclude_domains.iter().map(domain).collect::<Vec<_>>()}),
                        &tags,
                        &next,
                    )?;
                    Some(next)
                };
                self.emit(fields(a)?, &tags, &target)?;
                prior_ip |= !a.ips.is_empty();
                if let Some(next) = next {
                    tags.push(next)
                }
            }
        }
        // An unconditional match would suppress Xray's DNS second pass.
        let end = if p.strategy == Strategy::IpIfNonMatch {
            json!({"ip":["0.0.0.0/0","::/0"]})
        } else {
            json!({})
        };
        self.emit(end, &tags, &fallback)
    }
    pub fn add(&mut self, mut socket: Value, r: &Route) -> Result<(), Error> {
        let tag = format!("in-{}", self.inbounds.len());
        socket["tag"] = json!(tag);
        if let Some(p) = self.profile(r)? {
            if p.sniffing == Sniffing::Off && p.fake_dns {
                return Err(Error::Dns);
            }
            if p.sniffing != Sniffing::Off {
                let mut dest = vec!["http", "tls", "quic"];
                if p.fake_dns {
                    dest.push("fakedns")
                }
                socket["sniffing"] = json!({"enabled":true,"destOverride":dest,"routeOnly":p.sniffing==Sniffing::RouteOnly});
            }
            self.chain(p, &tag)?;
        } else {
            let target = self.target(r, None)?;
            self.emit(json!({}), &[tag], &target)?;
        }
        self.inbounds.push(socket);
        Ok(())
    }
    pub fn finish(mut self, i: &Inputs) -> Result<(), Error> {
        if self.fake.unwrap_or(false) != i.fake.is_some() {
            return Err(Error::Dns);
        }
        if let Some(pool) = &i.fake {
            // Never proxy stale synthetic addresses through any inbound.
            // With IPOnDemand a leading IP rule would force premature lookups.
            if self.strategy == Some(Strategy::IpOnDemand) {
                return Err(Error::Unsupported);
            }
            let n = pool.network;
            if n.prefix_len() < 15
                || n.network() != n.addr()
                || !(198 == n.addr().octets()[0] && matches!(n.addr().octets()[1], 18 | 19))
                || pool.size == 0
                || u32::from(pool.size) >= 1u32 << (32 - n.prefix_len())
            {
                return Err(Error::Dns);
            }
            self.rules
                .insert(0, json!({"ip":[n.to_string()],"outboundTag":BLOCK}));
            self.config.config["fakedns"] = json!([{"ipPool":n.to_string(),"poolSize":pool.size}]);
        }
        let strategy = match self.strategy.unwrap_or(Strategy::AsIs) {
            Strategy::AsIs => "AsIs",
            Strategy::IpIfNonMatch => "IPIfNonMatch",
            Strategy::IpOnDemand => "IPOnDemand",
        };
        let ip = i.resolver.ip();
        self.emit(
            json!({"ip":[ip],"port":i.resolver.port(),"network":"udp"}),
            &["resolver".into()],
            DIRECT,
        )?;
        let c = &mut self.config.config;
        c["dns"] = json!({"tag":"resolver","servers":[{"address":ip,"port":i.resolver.port()}],"disableFallback":true});
        c["outbounds"][1]["settings"] = json!({"domainStrategy":"ForceIP"});
        c["inbounds"] = Value::Array(self.inbounds);
        c["routing"] =
            json!({"domainStrategy":strategy,"domainMatcher":"hybrid","rules":self.rules});
        Ok(())
    }
}
