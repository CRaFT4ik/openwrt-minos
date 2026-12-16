use minos_core::{import::*, model::*};
use serde_json::{json, Value};

fn section(kind: &str, id: &str, opts: Value) -> Value {
    json!({"kind":kind,"id":id,"options":opts.as_object().unwrap().iter().collect::<Vec<_>>()})
}
fn fixture() -> Value {
    let mut sections = vec![
        section(
            "global",
            "g",
            json!({
                "enabled":"1",
                "client_proxy":"1",
                "localhost_proxy":"1",
                "acl_enable":"1",
                "socks_enabled":"1",
                "node":"main",
                "node_socks_port":"10800",
                "node_socks_bind_local":"0",
                "direct_dns":"192.0.2.1",
                "direct_dns_protocol":"tcp",
                "direct_dns_query_strategy":"UseIP",
                "remote_dns_protocol":"doh",
                "remote_dns_doh":"https://resolver.invalid/dns-query,192.0.2.2",
                "remote_dns_detour":"direct",
                "remote_dns_query_strategy":"UseIPv4",
                "dns_hosts":"one.invalid 192.0.2.1\ntwo.invalid 192.0.2.2\nthree.invalid 192.0.2.3",
                "dns_redirect":"1",
                "remote_dns_client_ip":"192.0.2.0/24",
                "loglevel":"error"
            }),
        ),
        section(
            "global_delay",
            "delay",
            json!({"start_delay":"20","start_daemon":"1"}),
        ),
        section(
            "global_xray",
            "x",
            json!({
                "fragment":"1",
                "fragment_packets":"tlshello",
                "fragment_lengths":"100-200",
                "fragment_maxSplit":"100-200",
                "fragment_delays":"10-20",
                "noise":"0",
                "sniffing_override_dest":"0"
            }),
        ),
        section(
            "global_rules",
            "geo",
            json!({
                "auto_update":"1",
                "geoip_update":"1",
                "geosite_update":"1",
                "week_update":"1",
                "time_update":"3",
                "update_week_mode":"6",
                "update_time_mode":"6:00",
                "geoip_url":"https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geoip.dat",
                "geosite_url":"https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/geosite.dat"
            }),
        ),
        section(
            "subscribe_list",
            "sub",
            json!({
                "remark":"private-group",
                "url":"https://private.invalid/private-token",
                "allowInsecure":"1",
                "access_mode":"direct",
                "filter_keyword_mode":"5",
                "update_week_mode":"5",
                "update_time_mode":"4:00",
                "hwid":"private-id",
                "user_agent":"private-agent"
            }),
        ),
        section(
            "nodes",
            "main",
            json!({
                "type":"Xray",
                "protocol":"_shunt",
                "domainStrategy":"IPIfNonMatch",
                "domainMatcher":"hybrid",
                "enable_geoview_ip":"1",
                "write_ipset_direct":"1",
                "fakedns":"1",
                "dns":"_direct",
                "canary2_fakedns":"1",
                "torrent":"_direct",
                "ad":"_blackhole",
                "private":"_direct",
                "warp":"n1",
                "de":"n2",
                "blocked":"_default",
                "ru":"_direct",
                "default_node":"n3"
            }),
        ),
        section(
            "nodes",
            "alias",
            json!({
                "type":"Xray",
                "protocol":"_shunt",
                "domainStrategy":"IPOnDemand",
                "domainMatcher":"hybrid",
                "enable_geoview_ip":"0",
                "write_ipset_direct":"0"
            }),
        ),
        section(
            "nodes",
            "s",
            json!({
                "type":"Xray",
                "protocol":"socks",
                "transport":"raw",
                "tls":"0",
                "address":"private.invalid",
                "port":"1080",
                "username":"u",
                "password":"private-pw"
            }),
        ),
        section(
            "socks",
            "proxy",
            json!({"enabled":"1","node":"alias","port":"10801","http_port":"10802"}),
        ),
    ];
    for i in 1..=7 {
        sections.push(section(
            "nodes",
            &format!("n{i}"),
            json!({
                "type":"Xray",
                "protocol":"vless",
                "transport":"raw",
                "encryption":"none",
                "flow":"xtls-rprx-vision",
                "group":"private-group",
                "add_mode":"2",
                "tls":"1",
                "utls":"1",
                "reality":"1",
                "address":"private.invalid",
                "port":"443",
                "uuid":"12345678-1234-1234-1234-123456789abc",
                "reality_publicKey":"A".repeat(43),
                "reality_shortId":"abcd",
                "tls_serverName":"private.invalid",
                "tls_allowInsecure":"1",
                "fingerprint":if i<=5{"chrome"}else{"firefox"},
                "timeout":"60"
            }),
        ));
    }
    let mut rules = vec![];
    for (id, n, ips, route) in [
        ("dns", 4, 9, "_direct"),
        ("canary", 4, 0, ""),
        ("canary2", 8, 0, ""),
        ("torrent", 0, 0, "_direct"),
        ("ad", 1, 0, "_blackhole"),
        ("private", 1, 1, "_direct"),
        ("warp", 17, 0, "n1"),
        ("de", 4, 0, "n2"),
        ("blocked", 1, 1, "_default"),
        ("sanctions", 47, 0, ""),
        ("ru", 2, 1, "_direct"),
    ] {
        let mut opts = json!({"network":"tcp,udp"});
        let domains: Vec<_> = (0..n)
            .map(|i| match id {
                "ad" | "private" | "blocked" | "ru" => format!("geosite:{id}{i}"),
                "de" | "sanctions" if i < 2 => format!("geosite:{id}{i}"),
                "canary" if i < 2 => format!("full:{i}.invalid"),
                _ => format!("domain:{id}{i}.invalid"),
            })
            .collect();
        let addresses: Vec<_> = (0..ips)
            .map(|i| {
                if ips == 1 {
                    format!("geoip:{id}")
                } else {
                    format!("192.0.2.{i}")
                }
            })
            .collect();
        if n > 0 {
            opts["domain_list"] = json!(domains.join("\r\n"))
        } else {
            opts["protocol"] = json!("bittorrent")
        }
        if ips > 0 {
            opts["ip_list"] = json!(addresses)
        }
        if !route.is_empty() {
            rules.push(
                json!({"id":id,"domains":domains,"ips":addresses,"bittorrent":n==0,"route":route}),
            )
        }
        sections.push(section("shunt_rules", id, opts));
    }
    for i in 0..5 {
        let p = if i == 0 { "53" } else { "1:65535" };
        let mut opts = json!({
            "enabled":if i<2{"1"}else{"0"},
            "tcp_no_redir_ports":p,
            "udp_no_redir_ports":p,
            "dns_hosts_mode":"disable"
        });
        if i < 3 {
            opts["interface"] = json!(format!("br-test{i}"))
        } else {
            opts["sources"] = json!(["192.0.2.11", "192.0.2.12"])
        }
        sections.push(section("acl_rule", &format!("acl{i}"), opts));
    }
    json!({
        "sections":sections,
        "runtime":{
            "rules":rules,"fallback":"n3",
            "bypasses":["br-test0","br-test1"],
            "listeners":[
                [10800,"mixed_udp","main","0.0.0.0"],
                [10801,"mixed_udp","_direct","0.0.0.0"],
                [10802,"http","_direct","0.0.0.0"]
            ],
            "local_doh":["127.0.0.1:5053","127.0.0.1:5054","127.0.0.1:5055"]
        }
    })
}
fn run(v: &Value) -> Result<Preview, ImportError> {
    preview(Snapshot::decode(&serde_json::to_vec(v).unwrap())?)
}
fn blocked(v: &Value) -> bool {
    run(v).ok().and_then(Preview::into_candidate).is_none()
}
#[test]
fn test_effective_profile() {
    let p = run(&fixture()).unwrap();
    assert!(p
        .unsupported
        .iter()
        .any(|r| !r.blocking && r.reason == "insecure_subscription"));
    let d = p.into_candidate().unwrap();
    assert_eq!(
        (
            d.nodes.len(),
            d.rules.len(),
            d.acls.len(),
            d.subscriptions.len(),
            d.listeners.len()
        ),
        (10, 11, 5, 1, 3)
    );
    let vision: Vec<_> = d
        .nodes
        .iter()
        .filter_map(|n| {
            if let NodeSettings::VlessRealityVision(v) = &n.settings {
                assert_eq!(n.subscription.as_deref(), Some("sub"));
                Some(v)
            } else {
                None
            }
        })
        .collect();
    assert_eq!(vision.len(), 7);
    assert_eq!(
        vision
            .iter()
            .filter(|v| v.fingerprint == Fingerprint::Chrome)
            .count(),
        5
    );
    assert!(vision.iter().all(|v| v.allow_insecure && !v.noise));
    let f = vision[0].fragment.as_ref().unwrap();
    assert_eq!(
        (
            f.packets,
            f.length.start,
            f.length.end,
            f.max_split.start,
            f.max_split.end,
            f.delay_ms.start,
            f.delay_ms.end
        ),
        (Packets::Tlshello, 100, 200, 100, 200, 10, 20)
    );
    assert_eq!(d.profiles.len(), 2);
    assert!(matches!(
        d.nodes[2].settings,
        NodeSettings::Socks { auth: Some(_), .. }
    ));
    let m = &d.profiles[0];
    assert!(m.fake_dns && m.geoview_ip && m.sniffing == Sniffing::RouteOnly);
    assert!(matches!(&m.fallback,Route::Node(id) if id=="n3"));
    assert_eq!(
        m.bindings
            .iter()
            .filter(|b| b.enabled)
            .map(|b| b.rule.as_str())
            .collect::<Vec<_>>(),
        ["dns", "torrent", "ad", "private", "warp", "de", "blocked", "ru"]
    );
    assert_eq!(d.rules[0].alternatives.len(), 2);
    assert_eq!(d.rules[0].alternatives[0].domains.len(), 4);
    assert_eq!(d.rules[0].alternatives[1].ips.len(), 9);
    assert_eq!(d.rules[6].alternatives[0].domains.len(), 17);
    assert_eq!(d.rules[7].alternatives[0].domains.len(), 4);
    let s = &d.subscriptions[0];
    assert_eq!(
        (
            s.filter_mode,
            s.schedule.weekday,
            s.schedule.hour,
            s.schedule.automatic
        ),
        (5, Weekday::Friday, 4, false)
    );
    assert_eq!(d.updates.len(), 2);
    assert!(d
        .updates
        .iter()
        .all(|u| u.schedule.weekday == Weekday::Saturday && u.schedule.hour == 6));
    assert!(d.kill_switch && d.start_delay_secs == 20);
}
#[test]
fn test_disabled_rules() {
    let d = run(&fixture()).unwrap().into_candidate().unwrap();
    assert!(d.profiles[0]
        .bindings
        .iter()
        .all(|b| !b.enabled || !["canary", "canary2", "sanctions"].contains(&b.rule.as_str())));
    assert_eq!(
        d.acls
            .iter()
            .filter(|a| a.enabled && a.selector.ports.is_empty())
            .count(),
        2
    );
    let mut v = fixture();
    v["runtime"]["rules"].as_array_mut().unwrap().swap(6, 7);
    assert!(blocked(&v));
}
#[test]
fn test_multiline_and_unknown() {
    let mut v = fixture();
    v["sections"][0]["options"]
        .as_array_mut()
        .unwrap()
        .push(json!(["future", "a\n$(private-command)"]));
    assert!(blocked(&v));
    let mut v = fixture();
    v["sections"][0]["options"]
        .as_array_mut()
        .unwrap()
        .push(json!(["enabled", "1"]));
    assert!(blocked(&v));
    assert!(Snapshot::decode(&vec![0; 4_194_305]).is_err());
}
#[test]
fn test_dns_path_change() {
    let p = run(&fixture()).unwrap();
    for reason in [
        "dns_path",
        "bridge_override",
        "guard_immediate",
        "insecure_tls",
    ] {
        assert!(p.differences.contains(&reason))
    }
    let d = p.into_candidate().unwrap();
    let dns = &d.dns[0];
    assert!(matches!(&dns.resolver,Resolver::Dnsmasq{local_doh} if local_doh.len()==3));
    assert_eq!(dns.bootstrap.len(), 2);
    assert_eq!(dns.hosts.len(), 3);
    assert_eq!(dns.edns_subnet.as_deref(), Some("192.0.2.0/24"));
}
#[test]
fn test_direct_alias() {
    let mut v = fixture();
    let d = run(&v).unwrap().into_candidate().unwrap();
    assert!(d
        .listeners
        .iter()
        .all(|l| l.exposure() == Exposure::Firewall4));
    assert!(d.listeners[1..]
        .iter()
        .all(|l| matches!(l.route, Route::Direct)));
    assert_eq!(d.listeners[2].kind, ListenerKind::Http);
    v["runtime"]["listeners"][2][2] = json!("n1");
    assert!(blocked(&v));
}
#[test]
fn test_redaction() {
    let mut v = fixture();
    v["sections"][1]["options"]
        .as_array_mut()
        .unwrap()
        .push(json!(["private-key", "$(private-value)\n"]));
    for x in [fixture(), v] {
        let p = run(&x);
        assert!(!format!("{p:?}").contains("private-"));
        if let Ok(p) = p {
            assert!(!serde_json::to_string(&p).unwrap().contains("private-"))
        }
    }
}
fn replace(v: &mut Value, id: &str, key: &str, value: Value) {
    options(v, id).iter_mut().find(|o| o[0] == key).unwrap()[1] = value;
}
#[test]
fn ambiguous_identifiers_and_missing_references() {
    let mut v = fixture();
    let rows = v["sections"].as_array_mut().unwrap();
    rows.push(section(
        "shunt_rules",
        "canary2_fakedns",
        json!({"network":"tcp,udp","domain_list":"domain:other.invalid"}),
    ));
    assert!(blocked(&v));
    let mut v = fixture();
    replace(&mut v, "main", "default_node", json!("absent"));
    v["runtime"]["fallback"] = json!("absent");
    assert!(blocked(&v));
}
#[test]
fn runtime_bind_is_authoritative() {
    let mut v = fixture();
    replace(&mut v, "g", "node_socks_bind_local", json!("1"));
    assert!(blocked(&v));
}
#[test]
fn changed_semantics_block() {
    let mut v = fixture();
    replace(
        &mut v,
        "dns",
        "domain_list",
        json!("domain:one.invalid\ndomain:two.invalid"),
    );
    assert!(blocked(&v));
    let mut v = fixture();
    v["runtime"]["bypasses"] = json!(["br-test1"]);
    assert!(blocked(&v));
    let mut v = fixture();
    replace(&mut v, "n1", "transport", json!("ws"));
    assert!(blocked(&v));
}
#[test]
fn headers_and_legacy_dns_are_private() {
    for (k, value) in [
        ("hwid", "x\r\nprivate-test".into()),
        ("user_agent", "x".repeat(1025)),
    ] {
        let mut v = fixture();
        replace(&mut v, "sub", k, json!(value));
        assert!(blocked(&v));
    }
    let d = run(&fixture()).unwrap().into_candidate().unwrap();
    assert!(d.subscriptions[0].hwid.is_some() && d.subscriptions[0].user_agent.is_some());
    assert!(matches!(
        d.dns[1].resolver,
        Resolver::Doh {
            route: Route::Direct,
            ..
        }
    ));
    assert!(!serde_json::to_string(&d.public())
        .unwrap()
        .contains("private-"));
}

fn options<'a>(v: &'a mut Value, id: &str) -> &'a mut Vec<Value> {
    v["sections"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|r| r["id"] == id)
        .unwrap()["options"]
        .as_array_mut()
        .unwrap()
}

#[test]
fn transit_cannot_borrow_listener_evidence() {
    let mut v = fixture();
    replace(&mut v, "main", "default_node", json!("alias"));
    v["runtime"]["fallback"] = json!("alias");
    assert!(blocked(&v));
    let mut v = fixture();
    replace(&mut v, "main", "warp", json!("alias"));
    v["runtime"]["rules"][4]["route"] = json!("alias");
    assert!(blocked(&v));
}

#[test]
fn secondary_listener_needs_observed_routes() {
    let mut v = fixture();
    options(&mut v, "alias").extend([json!(["ad", "_direct"]), json!(["default_node", "n1"])]);
    for i in 1..=2 {
        v["runtime"]["listeners"][i][2] = json!("alias");
    }
    assert!(blocked(&v));
    replace(&mut v, "alias", "default_node", json!("n2"));
    assert!(blocked(&v));
}
#[test]
fn empty_alias_must_not_hide_active_options() {
    let mut v = fixture();
    options(&mut v, "alias").push(json!(["fakedns", "1"]));
    assert!(blocked(&v));
    let mut v = fixture();
    replace(&mut v, "alias", "enable_geoview_ip", json!("1"));
    assert!(blocked(&v));
}
#[test]
fn matching_group_without_provenance() {
    let mut v = fixture();
    options(&mut v, "n1").retain(|pair| pair[0] != "add_mode");
    assert!(blocked(&v));
}
#[test]
fn empty_group_cannot_link() {
    for name in ["", "  "] {
        let mut v = fixture();
        replace(&mut v, "sub", "remark", json!(name));
        for i in 1..=7 {
            replace(&mut v, &format!("n{i}"), "group", json!(name));
        }
        assert!(blocked(&v));
    }
}
#[test]
fn dns_hosts_are_case_insensitive() {
    let mut v = fixture();
    replace(
        &mut v,
        "g",
        "dns_hosts",
        json!("one.invalid 192.0.2.1\nONE.invalid 192.0.2.2"),
    );
    assert!(blocked(&v));
}
#[test]
fn observed_main_and_terminal_listeners() {
    for target in ["main", "n1"] {
        let mut v = fixture();
        options(&mut v, "alias").push(json!(["default_node", "_direct"]));
        replace(&mut v, "proxy", "node", json!(target));
        for i in 1..=2 {
            v["runtime"]["listeners"][i][2] = json!(target);
        }
        assert!(!blocked(&v));
    }
}

#[test]
fn preserve_manual_provenance_and_multiple_dns_addresses() {
    let mut v = fixture();
    replace(&mut v, "n1", "add_mode", json!("1"));
    replace(
        &mut v,
        "g",
        "dns_hosts",
        json!("one.invalid 192.0.2.1 192.0.2.2"),
    );
    let d = run(&v).unwrap().into_candidate().unwrap();
    assert!(d
        .nodes
        .iter()
        .find(|n| n.id == "n1")
        .unwrap()
        .subscription
        .is_none());
    assert_eq!(d.dns[0].hosts[0].addresses.len(), 2);
    let mut second = v["sections"][4].clone();
    second["id"] = json!("second");
    v["sections"].as_array_mut().unwrap().push(second);
    assert!(blocked(&v));
}

#[test]
fn unsupported_fixed_value_is_not_mapped() {
    let mut v = fixture();
    let rows = v["sections"].as_array_mut().unwrap();
    let idx = rows.len();
    rows.extend([
        section("global_haproxy", "ha", json!({"balancing_enable":"0"})),
        section(
            "global_forwarding",
            "fw",
            json!({
"accept_icmp":"0","accept_icmpv6":"0","ipv6_tproxy":"0","prefer_nft":"1",
"tcp_proxy_way":"tproxy","tcp_redir_ports":"1:65535","udp_redir_ports":"1:65535"}),
        ),
        section(
            "global_app",
            "app",
            json!({"geoview_file":"synthetic","xray_file":"synthetic"}),
        ),
        section(
            "global_other",
            "other",
            json!({"auto_detection_time":"0","show_node_info":"1"}),
        ),
        section(
            "global_subscribe",
            "defaults",
            json!({"filter_keyword_mode":"1"}),
        ),
        section("global_singbox", "singbox", json!({})),
    ]);
    assert!(!blocked(&v));
    replace(&mut v, "ha", "balancing_enable", json!("1"));
    let p = run(&v).unwrap();
    assert!(!p.mapped.contains(&idx));
    assert!(p.into_candidate().is_none());
}
