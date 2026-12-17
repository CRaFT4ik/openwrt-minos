//! Compare the independent primary generated file only. PassWall2 26.12.1
//! util_xray.lua expands alternatives in order and resolves _default early.
//! Neither a label nor a successful comparison attests a running Xray.
use super::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use Routing::{Different, Unsupported as Unknown};
type Check<T = ()> = Result<T, Routing>;

fn keys(v: &Value, allowed: &[&str]) -> Check {
    if v.as_object()
        .is_some_and(|o| o.keys().all(|k| allowed.contains(&k.as_str())))
    {
        Ok(())
    } else {
        Err(Unknown)
    }
}
fn check(ok: bool) -> Check {
    if ok {
        Ok(())
    } else {
        Err(Different)
    }
}
fn tag(v: &Value) -> Check<&str> {
    v["tag"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 1024 && !s.contains('\0'))
        .ok_or(Unknown)
}
fn span(r: &Range) -> String {
    format!("{}-{}", r.start, r.end)
}
fn peer(n: &NodeSettings, ob: &Value, fragment: Option<&Fragment>) -> Check {
    keys(
        ob,
        &["protocol", "tag", "settings", "streamSettings", "mux"],
    )?;
    check(ob["mux"] == json!({"enabled":false}))?;
    let mut stream = json!({"method":"raw","sockopt":{"mark":255,"domainStrategy":"UseIP"}});
    if let Some(f) = fragment {
        stream["finalmask"] = json!({"tcp":[{"type":"fragment","settings":{"packets":"tlshello",
      "lengths":[span(&f.length)],"delays":[span(&f.delay_ms)],"maxSplit":span(&f.max_split)}}]});
    }
    match n {
        NodeSettings::Socks { host, port, auth } => {
            check(ob["protocol"] == "socks")?;
            let mut settings = json!({"address":host.0.to_ascii_lowercase(),"port":port,"level":0});
            if let Some(auth) = auth {
                settings["user"] = json!(auth.username.0);
                settings["pass"] = json!(auth.password.0);
            }
            check(ob["settings"] == settings)?;
        }
        NodeSettings::VlessRealityVision(v) => {
            check(
                ob["protocol"] == "vless"
                    && ob["settings"]
                        == json!({"address":v.host.0.to_ascii_lowercase(),"port":v.port,"level":0,
        "id":v.uuid.0,"flow":"xtls-rprx-vision","encryption":"none"}),
            )?;
            stream["security"] = json!("reality");
            stream["realitySettings"] = json!({"serverName":v.sni.0,"publicKey":v.public_key.0,"shortId":v.short_id.0,
      "spiderX":v.spider_x.as_ref().map_or("/",|s|s.0.as_str()),"fingerprint":v.fingerprint});
        }
        NodeSettings::Shunt { .. } => return Err(Unknown),
    }
    check(ob["streamSettings"] == stream)
}
fn same_host(a: &str, b: &str) -> bool {
    use std::net::IpAddr;
    match (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
        (Ok(a), Ok(b)) => a.to_canonical() == b.to_canonical(),
        _ => a.eq_ignore_ascii_case(b),
    }
}

// Detect ambiguous saved identities without repeatedly constructing
// JSON for unrelated nodes when the policy has many bindings.
fn same_identity(a: &NodeSettings, b: &NodeSettings) -> bool {
    match (a, b) {
        (NodeSettings::VlessRealityVision(a), NodeSettings::VlessRealityVision(b)) => {
            a.port == b.port
                && same_host(&a.host.0, &b.host.0)
                && a.uuid.0.eq_ignore_ascii_case(&b.uuid.0)
        }
        (
            NodeSettings::Socks {
                host: a,
                port: p,
                auth: x,
            },
            NodeSettings::Socks {
                host: b,
                port: q,
                auth: y,
            },
        ) => {
            p == q
                && same_host(&a.0, &b.0)
                && x.as_ref().map(|u| &u.username.0) == y.as_ref().map(|u| &u.username.0)
        }
        _ => false,
    }
}
fn destination(doc: &Document, route: &Route, ob: &Value, fragment: Option<&Fragment>) -> Check {
    match route {
        Route::Direct => check(
            *ob == json!({"tag":"direct","protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]},"streamSettings":{"sockopt":{"mark":255,"domainStrategy":"UseIP"}}}),
        ),
        Route::Block => check(*ob == json!({"tag":"blackhole","protocol":"blackhole"})),
        Route::Node(id) => {
            let n = doc.nodes.iter().find(|n| n.id == *id).ok_or(Unknown)?;
            peer(&n.settings, ob, fragment)?;
            if doc
                .nodes
                .iter()
                .any(|other| other.id != *id && same_identity(&n.settings, &other.settings))
            {
                return Err(Unknown);
            }
            Ok(())
        }
        _ => Err(Unknown),
    }
}

// Ignore only synthetic DNS dispatch at the front. The actual inbound
// namespace must exclude all server tags. No other selectors are allowed.
fn dns_prefix(root: &Value, outs: &BTreeMap<&str, &Value>, rules: &[Value]) -> Check<usize> {
    let mut inputs = BTreeSet::new();
    for inbound in root["inbounds"].as_array().ok_or(Unknown)? {
        keys(
            inbound,
            &[
                "tag",
                "listen",
                "protocol",
                "port",
                "settings",
                "streamSettings",
                "sniffing",
            ],
        )?;
        let name = tag(inbound)?;
        if name == "dns-in" {
            keys(inbound, &["tag", "listen", "protocol", "port", "settings"])?;
        }
        if !inputs.insert(name) || name.starts_with("dns-in-") {
            return Err(Unknown);
        }
        if name == "dns-in"
            && (inbound["protocol"] != "tunnel"
                || inbound["listen"] != "127.0.0.1"
                || inbound["settings"] != json!({"allowedNetwork":"tcp,udp"})
                || !inbound["port"]
                    .as_u64()
                    .is_some_and(|n| (1..=65535).contains(&n)))
        {
            return Err(Unknown);
        }
    }
    let mut servers = BTreeSet::new();
    if let Some(list) = root["dns"].get("servers") {
        for s in list.as_array().ok_or(Unknown)? {
            if s.get("tag").is_some() && !servers.insert(tag(s)?) {
                return Err(Unknown);
            }
        }
    }
    let mut seen = BTreeSet::new();
    for rule in rules.iter().take_while(|r| r.get("inboundTag").is_some()) {
        keys(rule, &["inboundTag", "outboundTag"])?;
        let [single] = rule["inboundTag"].as_array().ok_or(Unknown)?.as_slice() else {
            return Err(Unknown);
        };
        let name = single.as_str().ok_or(Unknown)?;
        let target = rule["outboundTag"].as_str().ok_or(Unknown)?;
        if !seen.insert(name) {
            return Err(Unknown);
        }
        if name == "dns-in" {
            if !inputs.contains(name)
                || target != "dns-out"
                || outs.get(target).is_none_or(|o| o["protocol"] != "dns")
            {
                return Err(Unknown);
            }
        } else if !name.starts_with("dns-in-")
            || !servers.contains(name)
            || target != "direct"
            || !outs.contains_key(target)
        {
            return Err(Unknown);
        }
    }
    if inputs.contains("dns-in") != seen.contains("dns-in")
        || outs.contains_key("dns-out") != seen.contains("dns-in")
    {
        return Err(Unknown);
    }
    Ok(seen.len())
}

fn selectors(a: &Alternative) -> Check<(&'static str, &'static str, Vec<String>)> {
    if !a.domains.is_empty() {
        return Ok((
            " Domains",
            "domains",
            a.domains
                .iter()
                .map(|d| match d {
                    Domain::Suffix(v) => format!("domain:{v}"),
                    Domain::Full(v) => format!("full:{v}"),
                    Domain::Keyword(v) => format!("keyword:{v}"),
                    Domain::Regexp(v) => format!("regexp:{v}"),
                    Domain::Geosite(v) => format!("geosite:{v}"),
                })
                .collect(),
        ));
    }
    if !a.ips.is_empty() {
        return Ok((
            " IP",
            "ip",
            a.ips
                .iter()
                .map(|i| match i {
                    Destination::Geoip(v) => format!("geoip:{v}"),
                    Destination::Ip(v) => v.clone(),
                })
                .collect(),
        ));
    }
    if a.protocols == [Protocol::Bittorrent] {
        return Ok(("", "protocol", vec!["bittorrent".into()]));
    }
    Err(Unknown)
}

fn compare_file(doc: &Document, tags: &Tags, fragment: Option<&Fragment>, root: &Value) -> Check {
    keys(
        root,
        &[
            "env",
            "log",
            "dns",
            "fakedns",
            "inbounds",
            "outbounds",
            "routing",
            "policy",
            "version",
        ],
    )?;
    let routing = &root["routing"];
    keys(routing, &["domainStrategy", "domainMatcher", "rules"])?;
    let main = doc
        .profiles
        .iter()
        .find(|p| p.id == doc.default_profile)
        .ok_or(Unknown)?;
    let strategy = match main.strategy {
        Strategy::IpIfNonMatch => "IPIfNonMatch",
        Strategy::IpOnDemand => "IPOnDemand",
        Strategy::AsIs => "AsIs",
    };
    check(routing["domainStrategy"] == strategy && routing["domainMatcher"] == "hybrid")?;
    let mut outs = BTreeMap::new();
    let outbounds = root["outbounds"].as_array().ok_or(Unknown)?;
    for ob in outbounds {
        let name = tag(ob)?;
        if outs.insert(name, ob).is_some() {
            return Err(Unknown);
        }
        match name {
            "direct" => destination(doc, &Route::Direct, ob, fragment)?,
            "blackhole" => destination(doc, &Route::Block, ob, fragment)?,
            _ => (),
        }
    }
    let observed = routing["rules"].as_array().ok_or(Unknown)?;
    let skip = dns_prefix(root, &outs, observed)?;
    let mut rules = observed[skip..].iter();
    // Xray's implicit fallthrough uses the first outbound, including
    // when the IPIfNonMatch port rule does not select traffic.
    let first = outbounds.first().ok_or(Unknown)?;
    let default = tag(first)?;
    destination(doc, &main.fallback, first, fragment)?;
    let mut used = BTreeSet::from([default]);
    for binding in main.bindings.iter().filter(|b| b.enabled) {
        let rule = doc
            .rules
            .iter()
            .find(|r| r.id == binding.rule)
            .ok_or(Unknown)?;
        let label = tags.get(&binding.rule).ok_or(Unknown)?;
        let mut paired = None;
        for alt in &rule.alternatives {
            let observed = rules.next().ok_or(Different)?;
            let name = observed["outboundTag"].as_str().ok_or(Unknown)?;
            if paired.replace(name).is_some_and(|n| n != name) {
                return Err(Different);
            }
            let (suffix, key, values) = selectors(alt)?;
            check(
                *observed
                    == json!({"ruleTag":format!("{label}{suffix}"),"network":"tcp,udp","outboundTag":name,(key):values}),
            )?;
            if matches!(binding.route, Route::Default) {
                check(name == default)?
            } else {
                destination(
                    doc,
                    &binding.route,
                    outs.get(name).ok_or(Different)?,
                    fragment,
                )?
            }
            used.insert(name);
        }
    }
    let last = rules.next().ok_or(Different)?;
    let (k, v) = if strategy == "IPIfNonMatch" {
        ("port", "1-65535")
    } else {
        ("network", "tcp,udp")
    };
    check(
        *last == json!({"ruleTag":"default","outboundTag":default,(k):v}) && rules.next().is_none(),
    )?;
    if outs
        .keys()
        .any(|&s| !used.contains(s) && !matches!(s, "direct" | "blackhole" | "dns-out"))
    {
        return Err(Unknown);
    }
    Ok(())
}

pub(super) fn compare(
    doc: &Document,
    tags: &Tags,
    fragment: Option<&Fragment>,
    bytes: &[u8],
) -> Routing {
    let Ok(root) = crate::firewall::strict_json(bytes) else {
        return Unknown;
    };
    compare_file(doc, tags, fragment, &root)
        .err()
        .unwrap_or(Routing::Matched)
}
