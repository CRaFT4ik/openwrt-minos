use super::*;
use compare::Runtime;
use std::net::{IpAddr, Ipv4Addr};
use uci::boolean;

fn global<'a>(rows: &'a mut [Section], kind: &str) -> Parsed<&'a mut Section> {
    rows.iter_mut().find(|r| r.kind == kind).ok_or(Malformed)
}
fn route(v: String) -> Route {
    match v.as_str() {
        "_direct" => Route::Direct,
        "_blackhole" => Route::Block,
        "_default" => Route::Default,
        _ => Route::Node(v),
    }
}
fn selector() -> Selector {
    Selector {
        ports: vec![],
        sources: vec![],
        bridge: None,
        transport: Transport::Both,
    }
}
fn alternative() -> Alternative {
    Alternative {
        selector: selector(),
        domains: vec![],
        ips: vec![],
        exclude_domains: vec![],
        protocols: vec![],
    }
}
fn rule(s: &mut Section, p: &mut Preview) -> Parsed<Rule> {
    // A rule ID is also a dynamic option key in every shunt.
    if s.id.ends_with("_fakedns")
        || matches!(
            s.id.as_str(),
            "type"
                | "protocol"
                | "remarks"
                | "domainStrategy"
                | "domainMatcher"
                | "default_node"
                | "fakedns"
                | "enable_geoview_ip"
                | "write_ipset_direct"
        )
    {
        return Err(Duplicate);
    }
    s.expect("network", "tcp,udp")?;
    let mut alternatives = vec![];
    let mut domains = vec![];
    for line in s.list("domain_list") {
        let (k, v) = line.split_once(':').ok_or(Unsupported)?;
        domains.push(match k {
            "domain" => Domain::Suffix(v.into()),
            "full" => Domain::Full(v.into()),
            "geosite" => Domain::Geosite(v.into()),
            "keyword" => Domain::Keyword(v.into()),
            "regexp" => Domain::Regexp(v.into()),
            _ => return Err(Unsupported),
        })
    }
    if !domains.is_empty() {
        alternatives.push(Alternative {
            domains,
            ..alternative()
        })
    }
    let ips: Vec<_> = s
        .list("ip_list")
        .into_iter()
        .map(|line| match line.strip_prefix("geoip:") {
            Some(v) => Destination::Geoip(v.into()),
            None => Destination::Ip(line),
        })
        .collect();
    if !ips.is_empty() {
        alternatives.push(Alternative {
            ips,
            ..alternative()
        })
    }
    if let Some(v) = s.optional("protocol")? {
        if !alternatives.is_empty() || v != "bittorrent" {
            return Err(Unsupported);
        }
        alternatives.push(Alternative {
            protocols: vec![Protocol::Bittorrent],
            ..alternative()
        })
    }
    s.finish(p, "remarks", "")?;
    Ok(Rule {
        id: s.id.clone(),
        alternatives,
    })
}

fn span(v: String) -> Parsed<Range> {
    let (a, b) = v.split_once('-').ok_or(Malformed)?;
    Ok(Range {
        start: a.parse().map_err(|_| Malformed)?,
        end: b.parse().map_err(|_| Malformed)?,
    })
}
struct Xray {
    fragment: Option<Fragment>,
    sniffing: Sniffing,
}
fn xray(s: &mut Section, p: &mut Preview) -> Parsed<Xray> {
    let sniffing = if s.flag("sniffing_override_dest")? {
        Sniffing::Override
    } else {
        Sniffing::RouteOnly
    };
    s.expect("noise", "0")?;
    let fragment = if s.flag("fragment")? {
        s.expect("fragment_packets", "tlshello")?;
        Some(Fragment {
            packets: Packets::Tlshello,
            length: span(s.get("fragment_lengths")?)?,
            max_split: span(s.get("fragment_maxSplit")?)?,
            delay_ms: span(s.get("fragment_delays")?)?,
        })
    } else {
        None
    };
    s.finish(p, "", "")?;
    Ok(Xray { fragment, sniffing })
}

fn profile(s: &mut Section, d: &Document, x: &Xray, p: &mut Preview) -> Parsed<Profile> {
    let strategy = match s.get("domainStrategy")?.as_str() {
        "IPIfNonMatch" => Strategy::IpIfNonMatch,
        "IPOnDemand" => Strategy::IpOnDemand,
        "AsIs" => Strategy::AsIs,
        _ => return Err(Unsupported),
    };
    s.expect("domainMatcher", "hybrid")?;
    let geoview_ip = s.flag("enable_geoview_ip")?;
    let fake_dns = s
        .optional("fakedns")?
        .map(|v| boolean(&v))
        .transpose()?
        .unwrap_or(false);
    if s.flag("write_ipset_direct")? {
        if s.id != d.default_profile {
            return Err(Unsupported);
        }
        p.difference("direct_ipset_replaced")
    }
    let default = s.optional("default_node")?;
    let mut bindings = vec![];
    for r in &d.rules {
        let binding = s.optional(&r.id)?;
        let fake = s
            .optional(&format!("{}_fakedns", r.id))?
            .map(|v| boolean(&v))
            .transpose()?;
        if binding.is_some() || fake.is_some() {
            bindings.push(Binding {
                rule: r.id.clone(),
                enabled: binding.is_some(),
                route: binding.map(route).unwrap_or(Route::Default),
                fake_dns: fake.unwrap_or(false),
            });
        }
    }
    let fallback = match default {
        Some(v) => route(v),
        // Provisional only. Alias must be referenced and verified against
        // observed freedom listeners before releasing the document.
        None if bindings.is_empty() && s.id != d.default_profile => Route::Direct,
        _ => return Err(Malformed),
    };
    s.finish(p, "remarks", "")?;
    Ok(Profile {
        id: s.id.clone(),
        strategy,
        sniffing: x.sniffing,
        geoview_ip,
        fake_dns,
        matcher: Matcher::Hybrid,
        bindings,
        fallback,
    })
}

fn node(
    s: &mut Section,
    d: &mut Document,
    x: &Xray,
    groups: &[(Secret, String)],
    p: &mut Preview,
) -> Parsed<()> {
    s.expect("type", "Xray")?;
    let mut subscription = None;
    let settings = match s.get("protocol")?.as_str() {
        "_shunt" => {
            d.profiles.push(profile(s, d, x, p)?);
            NodeSettings::Shunt {
                profile: s.id.clone(),
            }
        }
        "socks" => {
            s.expect("transport", "raw")?;
            s.expect("tls", "0")?;
            let auth = match (s.optional("username")?, s.optional("password")?) {
                (Some(u), Some(v)) => Some(Auth {
                    username: u.into(),
                    password: v.into(),
                }),
                (None, None) => None,
                _ => return Err(Malformed),
            };
            let settings = NodeSettings::Socks {
                host: s.get("address")?.into(),
                port: s.number("port")?,
                auth,
            };
            s.finish(
                p,
                "remarks group",
                "tcpMptcp=0 tcp_fast_open=0 tcp_guise=none",
            )?;
            settings
        }
        "vless" => {
            for (key, v) in [
                ("transport", "raw"),
                ("flow", "xtls-rprx-vision"),
                ("encryption", "none"),
                ("tls", "1"),
                ("utls", "1"),
                ("reality", "1"),
            ] {
                s.expect(key, v)?
            }
            let group = s.optional("group")?;
            if group.as_ref().is_some_and(|g| g.trim().is_empty()) {
                return Err(Malformed);
            }
            let mut ids = groups.iter().filter(|(g, _)| Some(&g.0) == group.as_ref());
            match s.optional("add_mode")?.as_deref() {
                Some("2") => {
                    subscription = Some(ids.next().ok_or(Malformed)?.1.clone());
                    if ids.next().is_some() {
                        return Err(Duplicate);
                    }
                }
                None if ids.next().is_some() => return Err(Malformed),
                None | Some("1") => {}
                _ => return Err(Unsupported),
            }
            let fingerprint = match s.get("fingerprint")?.as_str() {
                "chrome" => Fingerprint::Chrome,
                "firefox" => Fingerprint::Firefox,
                "safari" => Fingerprint::Safari,
                "edge" => Fingerprint::Edge,
                "randomized" => {
                    p.difference("randomized_fingerprint");
                    Fingerprint::Randomized
                }
                _ => return Err(Unsupported),
            };
            let allow_insecure = s.flag("tls_allowInsecure")?;
            if allow_insecure {
                p.difference("insecure_tls")
            }
            let v = Vision {
                host: s.get("address")?.into(),
                port: s.number("port")?,
                uuid: s.get("uuid")?.into(),
                sni: s.get("tls_serverName")?.into(),
                public_key: s.get("reality_publicKey")?.into(),
                short_id: s.get("reality_shortId")?.into(),
                spider_x: s.optional("reality_spiderX")?.map(Secret::from),
                fingerprint,
                fingerprint_override: None,
                timeout_secs: s.number("timeout")?,
                allow_insecure,
                fragment: x.fragment.clone(),
                noise: false,
            };
            s.finish(p, "remarks", "tcp_guise=none")?;
            NodeSettings::VlessRealityVision(v)
        }
        _ => return Err(Unsupported),
    };
    d.nodes.push(Node {
        id: s.id.clone(),
        settings,
        subscription,
    });
    Ok(())
}

fn schedule(s: &mut Section, check: bool, automatic: bool) -> Parsed<Schedule> {
    use Weekday::*;
    let weekday = match s.get("update_week_mode")?.as_str() {
        "0" => Sunday,
        "1" => Monday,
        "2" => Tuesday,
        "3" => Wednesday,
        "4" => Thursday,
        "5" => Friday,
        "6" => Saturday,
        _ => return Err(Unsupported),
    };
    let time = s.get("update_time_mode")?;
    let (h, m) = time.split_once(':').ok_or(Malformed)?;
    Ok(Schedule {
        weekday,
        hour: h.parse().map_err(|_| Malformed)?,
        minute: m.parse().map_err(|_| Malformed)?,
        check,
        automatic,
        route: Route::Direct,
    })
}
fn updates(s: &mut Section, d: &mut Document, p: &mut Preview) -> Parsed<()> {
    let enabled = s.flag("auto_update")?;
    let schedule = schedule(s, enabled, enabled)?;
    for (component, key) in [(Component::Geoip, "geoip"), (Component::Geosite, "geosite")] {
        let check = s.flag(&format!("{key}_update"))?;
        let url = s.get(&format!("{key}_url"))?;
        let suffix = format!("russia-v2ray-rules-dat/releases/latest/download/{key}.dat");
        if !["runetfreedom", "RunetFreedom"]
            .iter()
            .any(|org| url == format!("https://github.com/{org}/{suffix}"))
        {
            p.unsupported(Some(s.index), "geo_source", true)
        }
        d.updates.push(Update {
            component,
            source: UpdateSource::Runetfreedom,
            schedule: Schedule {
                check: enabled && check,
                automatic: enabled && check,
                ..schedule.clone()
            },
        })
    }
    for k in ["week_update", "time_update"] {
        if s.optional(k)?.is_some() {
            p.ignore(s, "stale_schedule")
        }
    }
    s.finish(p, "v2ray_location_asset", "")
}
struct Keywords {
    mode: u8,
    include: Vec<Secret>,
    exclude: Vec<Secret>,
}
fn keywords(s: &mut Section, global: bool) -> Parsed<Keywords> {
    let mode = match s.optional("filter_keyword_mode")?.as_deref() {
        None if global => 0,
        None => 5,
        Some(v) if matches!(v, "0" | "1" | "2" | "3" | "4") => v.as_bytes()[0] - b'0',
        Some("5") if !global => 5,
        _ => return Err(Unsupported),
    };
    Ok(Keywords {
        mode,
        include: s.keywords("filter_keep_list")?,
        exclude: s.keywords("filter_discard_list")?,
    })
}
fn inherit(d: &mut Document, defaults: Keywords) -> Parsed<()> {
    let count = d
        .subscriptions
        .iter()
        .filter(|s| s.filter_mode == 5)
        .count();
    if count == 0 {
        return Ok(());
    }
    // Measure the additional escaped bytes over the two empty array
    // placeholders, including quotes and separators. Modes are one digit.
    let growth = |list: &[Secret]| -> Parsed<usize> {
        let borrowed: Vec<_> = list.iter().map(|s| s.0.as_str()).collect();
        serde_json::to_vec(&borrowed)
            .map_err(|_| Malformed)?
            .len()
            .checked_sub(2)
            .ok_or(Limit)
    };
    let extra = growth(&defaults.include)?
        .checked_add(growth(&defaults.exclude)?)
        .and_then(|n| n.checked_mul(count))
        .ok_or(Limit)?;
    if !crate::private::fits_import(d, extra) {
        return Err(Limit);
    }
    for s in d.subscriptions.iter_mut().filter(|s| s.filter_mode == 5) {
        s.filter_mode = defaults.mode;
        s.include = defaults.include.clone();
        s.exclude = defaults.exclude.clone();
    }
    Ok(())
}
fn subscription(
    s: &mut Section,
    d: &mut Document,
    p: &mut Preview,
    defaults: Option<&Keywords>,
) -> Parsed<(Secret, String)> {
    let group = s.get("remark")?;
    if group.trim().is_empty() {
        return Err(Malformed);
    }
    s.expect("access_mode", "direct")?;
    let insecure = s.flag("allowInsecure")?;
    if insecure {
        p.unsupported(Some(s.index), "insecure_subscription", false)
    }
    let mut local = keywords(s, false)?;
    // Mode 5 remains a placeholder until the entire document is budgeted.
    if local.mode == 5 && (!local.include.is_empty() || !local.exclude.is_empty()) {
        if defaults.is_none() {
            return Err(Unsupported);
        }
        p.ignore(s, "inactive_local_keywords");
        local.include.clear();
        local.exclude.clear();
    }
    d.subscriptions.push(Subscription {
        id: s.id.clone(),
        url: s.get("url")?.into(),
        hwid: s.optional("hwid")?.map(Secret::from),
        user_agent: s.optional("user_agent")?.map(Secret::from),
        schedule: schedule(s, !insecure, false)?,
        filter_mode: local.mode,
        include: local.include,
        exclude: local.exclude,
    });
    s.finish(p,"expired_date hysteria_down_mbps hysteria_up_mbps md5 rem_traffic","boot_update=0 hysteria2_type=global ss_type=global trojan_type=global vless_type=global vmess_type=global")?;
    Ok((group.into(), s.id.clone()))
}

fn acl(s: &mut Section, active: bool, r: Option<&Runtime>, p: &mut Preview) -> Parsed<Acl> {
    let enabled = s.flag("enabled")? && active;
    let bridge = s.optional("interface")?;
    let sources = s
        .list("sources")
        .into_iter()
        .map(|v| {
            if v.len() == 17 && v.matches(':').count() == 5 {
                Source::Mac(v)
            } else {
                Source::Ip(v)
            }
        })
        .collect::<Vec<_>>();
    let tcp = s.get("tcp_no_redir_ports")?;
    s.expect("udp_no_redir_ports", &tcp)?;
    let mut ports = vec![];
    if enabled && (!sources.is_empty() || bridge.is_none()) {
        return Err(Unsupported);
    }
    match tcp.as_str() {
        "1:65535" => {}
        "53" if enabled
            && bridge
                .as_ref()
                .is_some_and(|b| r.is_some_and(|r| r.bypasses.contains(b))) =>
        {
            p.difference("bridge_override")
        }
        "53" if !enabled || r.is_none() => ports.push(Range { start: 53, end: 53 }),
        _ => return Err(Unsupported),
    }
    match s.get("dns_hosts_mode")?.as_str() {
        "disable" => {}
        "default" if !enabled => {}
        _ => return Err(Unsupported),
    }
    s.finish(p, "remarks", "")?;
    Ok(Acl {
        id: s.id.clone(),
        enabled,
        selector: Selector {
            bridge,
            sources,
            ports,
            ..selector()
        },
        action: Access::Bypass,
    })
}

fn ip(v: &str) -> Parsed<IpAddr> {
    v.parse().map_err(|_| Malformed)
}
fn dns(g: &mut Section, r: Option<&Runtime>, p: &mut Preview) -> Parsed<Vec<DnsProfile>> {
    g.expect("direct_dns_protocol", "tcp")?;
    g.expect("direct_dns_query_strategy", "UseIP")?;
    g.expect("remote_dns_protocol", "doh")?;
    g.expect("remote_dns_query_strategy", "UseIPv4")?;
    g.expect("remote_dns_detour", "direct")?;
    let mut bootstrap = vec![ip(&g.get("direct_dns")?)?];
    let remote = g.get("remote_dns_doh")?;
    let mut parts = remote.split(',');
    let url = parts.next().ok_or(Malformed)?;
    for v in parts {
        bootstrap.push(ip(v)?)
    }
    let mut hosts = vec![];
    let mut names = std::collections::HashSet::new();
    for line in g.list("dns_hosts") {
        let mut parts = line.split_whitespace();
        let domain = parts.next().ok_or(Malformed)?.to_owned();
        if !names.insert(domain.to_ascii_lowercase()) {
            return Err(Duplicate);
        }
        let addresses = parts.map(ip).collect::<Parsed<_>>()?;
        hosts.push(Mapping { domain, addresses });
    }
    p.difference("dns_path");
    let edns_subnet = g.optional("remote_dns_client_ip")?;
    if edns_subnet.is_some() {
        p.difference("edns_privacy")
    }
    let legacy = DnsProfile {
        id: "legacy".into(),
        resolver: Resolver::Doh {
            endpoint: url.into(),
            route: Route::Direct,
        },
        intercept_53: g.flag("dns_redirect")?,
        block_853: true,
        bootstrap,
        edns_subnet,
        hosts,
        fake_dns: false,
    };
    let Some(r) = r else {
        return Ok(vec![legacy]);
    };
    let local = DnsProfile {
        id: "local".into(),
        resolver: Resolver::Dnsmasq {
            local_doh: r.local_doh.clone(),
        },
        ..legacy.clone()
    };
    Ok(vec![local, legacy])
}

fn bind(local: bool) -> IpAddr {
    if local {
        Ipv4Addr::LOCALHOST.into()
    } else {
        Ipv4Addr::UNSPECIFIED.into()
    }
}
fn proxy(s: &mut Section, d: &mut Document, active: bool, p: &mut Preview) -> Parsed<()> {
    let enabled = s.flag("enabled")? && active;
    let id = s.get("node")?;
    let target = match d.profiles.iter().find(|m| m.id == id) {
        Some(m) if m.id == d.default_profile => Route::Profile(id),
        Some(m)
            if m.bindings.is_empty()
                && !m.fake_dns
                && !m.geoview_ip
                && matches!(m.fallback, Route::Direct) =>
        {
            Route::Direct
        }
        Some(_) if enabled => return Err(Unsupported),
        Some(_) => Route::Profile(id),
        None => route(id),
    };
    let listener = Listener {
        id: s.id.clone(),
        enabled,
        port: s.number("port")?,
        kind: ListenerKind::MixedUdp,
        route: target,
        auth: None,
        bind: bind(false),
    };
    d.listeners.push(listener.clone());
    if let Some(port) = s.optional("http_port")?.filter(|v| v != "0") {
        d.listeners.push(Listener {
            id: format!("{}_http", s.id),
            kind: ListenerKind::Http,
            port: port.parse().map_err(|_| Malformed)?,
            ..listener
        });
    }
    s.finish(p, "", "")
}

pub(super) fn convert(
    rows: &mut [Section],
    runtime: &Runtime,
    p: &mut Preview,
) -> Parsed<Document> {
    parse(rows, Some(runtime), p).map(|(d, _)| d)
}

/// Private comparison only. No generated runtime, bridge grants or local DoH destinations.
#[cfg(target_os = "linux")]
pub(super) fn inspect(
    rows: &mut [Section],
    p: &mut Preview,
) -> Parsed<(Document, Option<Fragment>)> {
    let parsed = parse(rows, None, p)?;
    parsed.0.validate().map_err(|_| InvalidPolicy)?;
    Ok(parsed)
}
fn parse(
    rows: &mut [Section],
    runtime: Option<&Runtime>,
    p: &mut Preview,
) -> Parsed<(Document, Option<Fragment>)> {
    let g = global(rows, "global")?;
    g.expect("enabled", "1")?;
    let acl_enable = g.flag("acl_enable")?;
    let socks = g.flag("socks_enabled")?;
    let mut d = Document {
        client_vpn: g.flag("client_proxy")?,
        router_vpn: g.flag("localhost_proxy")?,
        default_profile: g.get("node")?,
        profiles: vec![],
        default_dns: if runtime.is_some() { "local" } else { "legacy" }.into(),
        dns: dns(g, runtime, p)?,
        listeners: vec![],
        ..Document::default()
    };
    g.expect("loglevel", "error")?;
    d.log.level = Level::Error;
    d.listeners.push(Listener {
        id: "primary".into(),
        enabled: socks,
        port: g.number("node_socks_port")?,
        kind: ListenerKind::MixedUdp,
        route: Route::Profile(d.default_profile.clone()),
        auth: None,
        bind: bind(g.flag("node_socks_bind_local")?),
    });
    g.finish(p, "timestamp", "log_node=1")?;
    let delay = global(rows, "global_delay")?;
    d.start_delay_secs = delay.number("start_delay")?;
    p.difference("guard_immediate");
    delay.finish(p, "", "start_daemon=1")?;
    let x = xray(global(rows, "global_xray")?, p)?;
    updates(global(rows, "global_rules")?, &mut d, p)?;
    // Bound replication before expanding any global keyword lists.
    if rows.iter().filter(|s| s.kind == "subscribe_list").count() > 128 {
        return Err(Limit);
    }
    let defaults = rows
        .iter_mut()
        .find(|s| s.kind == "global_subscribe")
        .map(|s| keywords(s, true))
        .transpose()?;
    let mut groups = vec![];
    let mut aliases = vec![];
    for s in rows.iter_mut() {
        match s.kind.as_str() {
            "global" | "global_delay" | "global_xray" | "global_rules" | "nodes" => {}
            "global_haproxy" => s.finish(p, "", "balancing_enable=0")?,
            "global_other" => {
                s.finish(p, "url_test_url show_node_info", "auto_detection_time=0")?
            }
            "global_app" => {
                s.finish(p, "geoview_file hysteria_file sing_box_file xray_file", "")?
            }
            "global_subscribe" => s.finish(p, "", "")?,
            "global_singbox" => s.finish(p, "", "")?,
            "global_forwarding" => {
                p.difference("dual_stack_guard");
                s.finish(p,"","accept_icmp=0 accept_icmpv6=0 ipv6_tproxy=0 prefer_nft=1 tcp_proxy_way=tproxy tcp_redir_ports=1:65535 udp_redir_ports=1:65535")?
            }
            "subscribe_list" => groups.push(subscription(s, &mut d, p, defaults.as_ref())?),
            "shunt_rules" => d.rules.push(rule(s, p)?),
            "acl_rule" => d.acls.push(acl(s, acl_enable, runtime, p)?),
            "socks" => {
                if socks && s.is("enabled", "1") {
                    aliases.push(s.peek("node")?.to_owned())
                }
            }
            _ => p.unsupported(Some(s.index), "unknown_section", true),
        }
    }
    for s in rows.iter_mut().filter(|s| s.kind == "nodes") {
        if s.is("protocol", "_shunt") && !s.has("default_node") && !aliases.contains(&s.id) {
            return Err(Unsupported);
        }
        node(s, &mut d, &x, &groups, p)?;
    }
    for s in rows.iter_mut().filter(|s| s.kind == "socks") {
        proxy(s, &mut d, socks, p)?
    }
    if d.listeners
        .iter()
        .any(|l| l.exposure() == Exposure::Firewall4)
    {
        p.difference("firewall4_input")
    }
    if let Some(global) = defaults {
        inherit(&mut d, global)?;
    }
    p.mapped.sort_unstable();
    Ok((d, x.fragment))
}
