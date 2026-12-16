use super::*;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

#[derive(Debug, serde::Serialize)]
pub struct Issue {
    pub field: &'static str,
    pub index: Option<usize>,
    pub code: &'static str,
}

fn text(s: &str, n: usize) -> bool {
    !s.trim().is_empty() && s.len() <= n && !s.chars().any(char::is_control)
}
// Empty pieces are inert and whitespace in a PassWall keyword is literal.
fn keyword_rows(rows: &[Secret]) -> bool {
    rows.len() <= 256
        && rows
            .iter()
            .all(|s| s.0.len() <= 256 && !s.0.chars().any(char::is_control))
}
// Legacy stores used only the row limits above. Apply the expansion
// budget to new imports and refreshes without invalidating old stores.
pub(crate) fn bounded_keywords(rows: &[Secret]) -> bool {
    keyword_rows(rows)
        && rows
            .iter()
            .flat_map(|s| s.0.split('|'))
            .filter(|w| !w.is_empty())
            .take(1025)
            .count()
            <= 1024
}
// Tilde is excluded from all ordinary IDs, including those from previous
// versions. Only the subscription allocator can issue these node names.
pub(crate) fn generated_revision(id: &str) -> Option<u64> {
    if id.len() != 23 {
        return None;
    }
    let (revision, serial) = id.strip_prefix("r~")?.split_once('-')?;
    if revision.len() != 16
        || serial.len() != 4
        || !revision
            .bytes()
            .chain(serial.bytes())
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    u64::from_str_radix(revision, 16)
        .ok()
        .filter(|&rev| rev != 0)
}
fn token(s: &str, n: usize) -> bool {
    !s.is_empty()
        && s.len() <= n
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}
pub(crate) fn hostname(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}
fn host(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
        || hostname(s) && !s.bytes().all(|c| c.is_ascii_digit() || c == b'.')
}
fn https(s: &str) -> bool {
    if !text(s, 4096) || s.contains(char::is_whitespace) || s.contains(['\\', '#']) {
        return false;
    }
    let Some(rest) = s.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    let valid_port =
        |p: &str| p.bytes().all(|c| c.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|v| v > 0);
    if let Some(literal) = authority.strip_prefix('[') {
        let Some((addr, suffix)) = literal.split_once(']') else {
            return false;
        };
        return addr.parse::<std::net::Ipv6Addr>().is_ok()
            && (suffix.is_empty() || suffix.strip_prefix(':').is_some_and(valid_port));
    }
    let (name, port) = authority
        .split_once(':')
        .map_or((authority, None), |(n, p)| (n, Some(p)));
    host(name) && port.is_none_or(valid_port)
}
fn dns_destination(ip: IpAddr) -> bool {
    let addr = ip.to_canonical();
    !addr.is_unspecified() && !addr.is_multicast()
}
fn ip(s: &str) -> bool {
    s.len() <= 49
        && (s.parse::<IpAddr>().is_ok()
            || s.parse::<ipnet::IpNet>().is_ok_and(|n| {
                n.addr() == n.network() && s.ends_with(&format!("/{}", n.prefix_len()))
            }))
}
fn mac(s: &str) -> bool {
    s.len() == 17 && s.split(':').all(|p| hex(p, 2))
}
fn hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|c| c.is_ascii_hexdigit())
}
fn range(r: &Range) -> bool {
    r.start > 0 && r.start <= r.end
}
fn selector(s: &Selector) -> bool {
    s.sources.len() <= 1024
        && s.ports.len() <= 256
        && s.ports.iter().all(range)
        && s.bridge.as_ref().is_none_or(|s| token(s, 15))
        && s.sources.iter().all(|source| match source {
            Source::Ip(s) => ip(s),
            Source::Mac(s) => mac(s),
        })
}
// Xray limits counted repetitions, including nested products. Other
// dialect differences still require preflight with the actual Xray binary.
fn repeat_limit(ast: &regex_syntax::ast::Ast, budget: u32) -> bool {
    use regex_syntax::ast::{Ast, RepetitionKind, RepetitionRange};
    match ast {
        Ast::Repetition(rep) => {
            let count = match rep.op.kind {
                RepetitionKind::Range(
                    RepetitionRange::Exactly(n)
                    | RepetitionRange::AtLeast(n)
                    | RepetitionRange::Bounded(_, n),
                ) => n,
                _ => 1,
            };
            count <= budget && repeat_limit(&rep.ast, budget / count.max(1))
        }
        Ast::Group(group) => repeat_limit(&group.ast, budget),
        Ast::Alternation(alt) => alt.asts.iter().all(|ast| repeat_limit(ast, budget)),
        Ast::Concat(seq) => seq.asts.iter().all(|ast| repeat_limit(ast, budget)),
        _ => true,
    }
}
fn domain(d: &Domain) -> bool {
    match d {
        Domain::Full(s) | Domain::Suffix(s) => hostname(s),
        Domain::Keyword(s) => text(s, 256) && !s.contains(char::is_whitespace),
        Domain::Geosite(s) => s.len() <= 128 && s.split('@').all(|part| token(part, 64)),
        Domain::Regexp(s) => domain_regexp(s),
    }
}
pub(crate) fn domain_regexp(s: &str) -> bool {
    text(s, 1024)
        && regex_syntax::ast::parse::ParserBuilder::new()
            .nest_limit(32)
            .build()
            .parse(s)
            .is_ok_and(|ast| repeat_limit(&ast, 1000))
}
fn alternative(a: &Alternative) -> bool {
    selector(&a.selector)
        && a.protocols.len() <= 5
        && a.domains.len() <= 4096
        && a.exclude_domains.len() <= 4096
        && a.ips.len() <= 4096
        && a.domains.iter().chain(&a.exclude_domains).all(domain)
        && a.ips.iter().all(|i| match i {
            Destination::Ip(s) => ip(s),
            Destination::Geoip(s) => token(s, 64),
        })
        && (!a.domains.is_empty()
            || !a.ips.is_empty()
            || !a.protocols.is_empty()
            || !a.selector.sources.is_empty()
            || a.selector.bridge.is_some()
            || !a.selector.ports.is_empty()
            || a.selector.transport != Transport::Both)
}
fn auth(a: &Option<Auth>) -> bool {
    a.as_ref()
        .is_none_or(|a| text(&a.username.0, 255) && text(&a.password.0, 255))
}
pub(crate) fn vision(v: &Vision) -> bool {
    let uuid = &v.uuid.0;
    let key = &v.public_key.0;
    let sid = &v.short_id.0;
    host(&v.host.0)
        && v.port > 0
        && hostname(&v.sni.0)
        && v.timeout_secs > 0
        && uuid.len() == 36
        && uuid.split('-').map(str::len).eq([8, 4, 4, 4, 12])
        && uuid.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-')
        && key.len() == 43
        && key
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
        && sid.len() <= 16
        && sid.len().is_multiple_of(2)
        && hex(sid, sid.len())
        && v.spider_x
            .as_ref()
            .is_none_or(|s| text(&s.0, 1024) && s.0.starts_with('/'))
        && v.fragment.as_ref().is_none_or(|f| {
            range(&f.length) && range(&f.max_split) && f.delay_ms.start <= f.delay_ms.end
        })
}
fn collides(a: &Listener, b: &Listener) -> bool {
    let x = a.bind.to_canonical();
    let y = b.bind.to_canonical();
    a.enabled
        && b.enabled
        && a.port == b.port
        && a.transport().overlaps(b.transport())
        // Both Xray and the relay expand either wildcard to dual stack.
        && (x == y || x.is_unspecified() || y.is_unspecified())
}

// Profile references include indirect edges through shunt nodes.
// Bound recursion by the number of profiles and visit each edge once.
fn cyclic(i: usize, edges: &[Vec<usize>], active: &mut [bool], done: &mut [bool]) -> bool {
    if active[i] {
        return true;
    }
    if done[i] {
        return false;
    }
    active[i] = true;
    if edges[i].iter().any(|&j| cyclic(j, edges, active, done)) {
        return true;
    }
    active[i] = false;
    done[i] = true;
    false
}

impl Document {
    pub fn validate(&self) -> Result<(), Vec<Issue>> {
        macro_rules! check {
            ($condition:expr, $field:literal, $code:literal $(, $i:expr)?) => {
                if !($condition) {
                    return Err(vec![Issue {
                        field: $field,
                        index: None$(.or(Some($i)))?,
                        code: $code,
                    }]);
                }
            };
        }
        check!(self.version == 1, "version", "unsupported");
        macro_rules! ids {
            ($rows:ident,$cap:literal $(,$extra:expr)?) => {{
                let mut ids = HashMap::new();
                if self.$rows.len() > $cap {
                    return Err(vec![Issue {
                        field: stringify!($rows),
                        index: None,
                        code: "limit",
                    }]);
                }
                for (i, r) in self.$rows.iter().enumerate() {
                    if !(token(&r.id, 64) $(|| ($extra)(r))?) || ids.insert(r.id.as_str(), i).is_some() {
                        return Err(vec![Issue {
                            field: stringify!($rows),
                            index: Some(i),
                            code: "invalid_or_duplicate_id",
                        }]);
                    }
                }
                ids
            }};
        }
        let nodes = ids!(nodes, 1024, |n: &Node| n.subscription.is_some()
            && matches!(n.settings, NodeSettings::VlessRealityVision(_))
            && generated_revision(&n.id).is_some_and(|epoch| epoch <= self.revision));
        let profiles = ids!(profiles, 128);
        let rules = ids!(rules, 1024);
        let dns = ids!(dns, 128);
        let subscriptions = ids!(subscriptions, 128);
        ids!(listeners, 128);
        ids!(acls, 1024);
        check!(
            profiles.contains_key(self.default_profile.as_str()),
            "default_profile",
            "missing"
        );
        check!(
            dns.contains_key(self.default_dns.as_str()),
            "default_dns",
            "missing"
        );
        for (i, n) in self.nodes.iter().enumerate() {
            check!(
                n.subscription
                    .as_ref()
                    .is_none_or(|id| subscriptions.contains_key(id.as_str())),
                "nodes.subscription",
                "missing",
                i
            );
            check!(
                match &n.settings {
                    NodeSettings::Socks {
                        host: h,
                        port,
                        auth: a,
                    } => host(&h.0) && *port > 0 && auth(a),
                    NodeSettings::VlessRealityVision(v) => vision(v),
                    NodeSettings::Shunt { profile } => profiles.contains_key(profile.as_str()),
                },
                "nodes.settings",
                "invalid",
                i
            );
        }
        let valid = |r: &Route| match r {
            Route::Profile(id) => profiles.contains_key(id.as_str()),
            Route::Node(id) => nodes.contains_key(id.as_str()),
            Route::Direct | Route::Block => true,
            Route::Default => false,
        };
        for (i, r) in self.rules.iter().enumerate() {
            check!(
                !r.alternatives.is_empty()
                    && r.alternatives.len() <= 64
                    && r.alternatives.iter().all(alternative),
                "rules.alternatives",
                "invalid",
                i
            );
        }
        let mut edges = vec![vec![]; profiles.len()];
        for (i, p) in self.profiles.iter().enumerate() {
            let mut seen = HashSet::new();
            check!(
                p.bindings.len() <= rules.len()
                    && p.bindings
                        .iter()
                        .all(|b| rules.contains_key(b.rule.as_str()) && seen.insert(&b.rule)),
                "profiles.bindings",
                "missing_or_duplicate",
                i
            );
            check!(valid(&p.fallback), "profiles.fallback", "invalid_route", i);
            for route in p.bindings.iter().map(|b| &b.route).chain([&p.fallback]) {
                if matches!(route, Route::Default) {
                    continue;
                }
                check!(valid(route), "profiles.bindings", "invalid_route", i);
                let profile = match route {
                    Route::Profile(id) => id,
                    Route::Node(id) => match &self.nodes[nodes[id.as_str()]].settings {
                        NodeSettings::Shunt { profile } => profile,
                        _ => continue,
                    },
                    _ => continue,
                };
                edges[i].push(profiles[profile.as_str()]);
            }
        }
        let mut active = vec![false; edges.len()];
        let mut done = active.clone();
        for i in 0..edges.len() {
            check!(
                !cyclic(i, &edges, &mut active, &mut done),
                "profiles",
                "cycle",
                i
            );
        }
        for (i, a) in self.acls.iter().enumerate() {
            check!(selector(&a.selector), "acls.selector", "invalid", i);
            if a.enabled && matches!(a.action, Access::Bypass) {
                check!(
                    a.selector.bridge.is_some() || !a.selector.sources.is_empty(),
                    "acls.selector",
                    "unscoped_bypass",
                    i
                );
            }
            if let Access::Protect { profile, dns: id } = &a.action {
                check!(
                    profiles.contains_key(profile.as_str()) && dns.contains_key(id.as_str()),
                    "acls.action",
                    "missing",
                    i
                );
            }
        }
        for (i, l) in self.listeners.iter().enumerate() {
            check!(
                l.port != 0
                    && auth(&l.auth)
                    && !l.bind.to_canonical().is_multicast()
                    && valid(&l.route),
                "listeners",
                "invalid",
                i
            );
            check!(
                !self.listeners[..i].iter().any(|other| collides(l, other)),
                "listeners.bind",
                "collision",
                i
            );
        }
        for (i, d) in self.dns.iter().enumerate() {
            check!(
                d.bootstrap.len() <= 16
                    && d.bootstrap.iter().copied().all(dns_destination)
                    && d.hosts.len() <= 1024
                    && d.hosts.iter().all(|m| hostname(&m.domain)
                        && !m.addresses.is_empty()
                        && m.addresses.len() <= 64)
                    && d.edns_subnet.as_ref().is_none_or(|s| ip(s)),
                "dns",
                "invalid",
                i
            );
            let mut names = HashSet::new();
            check!(
                d.hosts
                    .iter()
                    .all(|m| names.insert(m.domain.to_ascii_lowercase())),
                "dns.hosts",
                "duplicate",
                i
            );
            check!(
                match &d.resolver {
                    Resolver::System => true,
                    Resolver::TunnelTcp { upstream, node } =>
                        upstream.port() > 0
                            && dns_destination(upstream.ip())
                            && nodes.get(node.as_str()).is_some_and(|&i| !matches!(
                                self.nodes[i].settings,
                                NodeSettings::Shunt { .. }
                            )),
                    Resolver::Dnsmasq { local_doh } =>
                        !local_doh.is_empty()
                            && local_doh.len() <= 16
                            && local_doh
                                .iter()
                                .all(|a| a.ip().is_loopback() && a.port() != 0),
                    Resolver::Doh { endpoint, route } => https(&endpoint.0) && valid(route),
                },
                "dns.resolver",
                "invalid",
                i
            );
        }
        let schedule = |s: &Schedule| s.hour < 24 && s.minute < 60 && valid(&s.route);
        for (i, s) in self.subscriptions.iter().enumerate() {
            check!(
                https(&s.url.0)
                    && s.hwid
                        .iter()
                        .chain(&s.user_agent)
                        .all(|value| text(&value.0, 1024))
                    && schedule(&s.schedule)
                    && s.filter_mode <= 5
                    && keyword_rows(&s.include)
                    && keyword_rows(&s.exclude),
                "subscriptions",
                "invalid",
                i
            );
        }
        check!(self.updates.len() <= 5, "updates", "limit");
        for (i, u) in self.updates.iter().enumerate() {
            check!(
                schedule(&u.schedule)
                    && self.updates[..i].iter().all(|o| o.component != u.component)
                    && (matches!(u.component, Component::Geoip | Component::Geosite)
                        == (u.source == UpdateSource::Runetfreedom)),
                "updates",
                "invalid",
                i
            );
        }
        let h = &self.health;
        check!(
            h.timeout_secs > 0
                && h.timeout_secs <= h.interval_secs
                && (!h.enabled || h.probe.is_some())
                && h.probe.as_ref().is_none_or(|p| https(&p.0)),
            "health",
            "invalid"
        );
        check!((1..=4096).contains(&self.log.max_kib), "log", "invalid");
        Ok(())
    }
}
