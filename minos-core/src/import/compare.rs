use super::*;
use serde::Deserialize;
use std::net::SocketAddr;

/// Normalized facts from the local observer. Pair consecutive domain and
/// IP alternatives only when network (TCP+UDP), tag and route agree.
/// A listener tuple records port, protocol, *effective* route and bind address.
/// Bypasses are ordered unconditional TCP+UDP bridge returns only.
/// The observer must reject any unrepresentable or incomplete observation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Runtime {
    rules: Vec<ObservedRule>,
    fallback: String,
    pub bypasses: Vec<String>,
    pub listeners: Vec<(u16, ListenerKind, String, std::net::IpAddr)>,
    pub local_doh: Vec<SocketAddr>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservedRule {
    id: String,
    domains: Vec<String>,
    ips: Vec<String>,
    bittorrent: bool,
    route: String,
}

fn target(route: &Route) -> &str {
    match route {
        Route::Direct => "_direct",
        Route::Block => "_blackhole",
        Route::Default => "_default",
        Route::Profile(n) | Route::Node(n) => n,
    }
}
fn equivalent(rule: &Rule, r: &ObservedRule) -> bool {
    let mut domains = Vec::new();
    let mut ips = Vec::new();
    let mut torrent = false;
    for a in &rule.alternatives {
        torrent |= a.protocols.contains(&Protocol::Bittorrent);
        for d in &a.domains {
            domains.push(match d {
                Domain::Suffix(v) => format!("domain:{v}"),
                Domain::Full(v) => format!("full:{v}"),
                Domain::Keyword(v) => format!("keyword:{v}"),
                Domain::Regexp(v) => format!("regexp:{v}"),
                Domain::Geosite(v) => format!("geosite:{v}"),
            })
        }
        for ip in &a.ips {
            ips.push(match ip {
                Destination::Geoip(v) => format!("geoip:{v}"),
                Destination::Ip(v) => v.clone(),
            })
        }
    }
    domains == r.domains && ips == r.ips && torrent == r.bittorrent
}

pub(super) fn check(d: &Document, r: &Runtime, p: &mut Preview) -> Parsed<()> {
    let main = d
        .profiles
        .iter()
        .find(|m| m.id == d.default_profile)
        .ok_or(Malformed)?;
    // The observer attests only the main policy. A freedom result on
    // a local listener cannot establish how a transit shunt behaves.
    for route in main
        .bindings
        .iter()
        .filter(|b| b.enabled)
        .map(|b| &b.route)
        .chain([&main.fallback])
    {
        if matches!(route,Route::Node(id) if d.profiles.iter().any(|m|m.id==*id)) {
            p.unsupported(None, "unobserved_shunt", true);
            break;
        }
    }
    let mut rules = r.rules.iter();
    for b in main.bindings.iter().filter(|b| b.enabled) {
        let rule = d.rules.iter().find(|x| x.id == b.rule).ok_or(Malformed)?;
        if !rules
            .next()
            .is_some_and(|x| x.id == b.rule && x.route == target(&b.route) && equivalent(rule, x))
        {
            p.unsupported(None, "runtime_rule", true);
            break;
        }
    }
    if rules.next().is_some() || target(&main.fallback) != r.fallback {
        p.unsupported(None, "runtime_default_or_order", true)
    }
    let ports = d
        .listeners
        .iter()
        .filter(|l| l.enabled)
        .map(|l| (l.port, l.kind, target(&l.route), l.bind));
    if !ports.eq(r
        .listeners
        .iter()
        .map(|(port, k, t, bind)| (*port, *k, t.as_str(), *bind)))
    {
        p.unsupported(None, "runtime_listener", true)
    }
    if !d
        .acls
        .iter()
        .filter(|a| a.enabled)
        .filter_map(|a| a.selector.bridge.as_ref())
        .eq(&r.bypasses)
    {
        p.unsupported(None, "runtime_bypass", true)
    }
    Ok(())
}
