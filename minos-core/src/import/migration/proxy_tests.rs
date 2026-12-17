use super::*;
use serde_json::{json, Value};
use source::{Fault, File};
const MAIN: &str = include_str!("../../../../lab/fixtures/passwall2-tproxy.uci");
const SIDE: &str = include_str!("../../../../lab/fixtures/passwall2-side.uci");
fn input() -> String {
    format!("{MAIN}\n{SIDE}")
}
fn files() -> [Value; 2] {
    [
        include_str!("../../../../lab/fixtures/passwall2-tproxy.json"),
        include_str!("../../../../lab/fixtures/passwall2-side.json"),
    ]
    .map(|s| serde_json::from_str(s).unwrap())
}
fn inspect(text: &str, mut read: impl FnMut(&str) -> Result<File, Fault>) -> Report {
    let (raw, export) = tests::capture(text);
    let rows = source::sections(raw, &serde_json::to_vec(&export).unwrap()).unwrap();
    let report = Report::inspect_paths(
        1,
        rows,
        |doc, tags, fragment, aliases| {
            let (r, p) = source::profiles(doc, tags, fragment, aliases, |f| read(f.path()));
            let s = if doc.listeners.iter().any(|l| l.enabled) {
                Sockets::Wildcard6
            } else {
                Sockets::Disabled
            };
            (r, s, p)
        },
        || None,
    );
    assert!(report.valid());
    report
}
fn file(v: &Value) -> File {
    File {
        bytes: serde_json::to_vec(v).unwrap(),
        stamp: (1, 1, 1, 1),
    }
}
fn check(text: &str, v: &[Value; 2]) -> Report {
    inspect(text, |path| match path {
        "/tmp/etc/passwall2/acl/acl_default.json" => Ok(file(&v[0])),
        "/tmp/etc/passwall2/side+http.json" => Ok(file(&v[1])),
        _ => panic!(),
    })
}
#[test]
fn packaged_profiles_and_independent_socket_facts() {
    let mut report = check(&input(), &files());
    assert_eq!(
        (report.state, report.routing, report.proxy_paths),
        (State::Observed, Routing::Matched, ProxyPaths::Matched)
    );
    assert_eq!(report.sockets, Sockets::Wildcard6);
    let text = serde_json::to_string(&report).unwrap();
    assert!(text.contains("\"proxy_paths\":\"matched\""));
    for hidden in ["10801", "side", "dns.invalid", "alias", "peer", "socks-in"] {
        assert!(!text.contains(hidden));
    }
    report.routing = Routing::Different;
    assert!(!report.valid());
    report.proxy_paths = ProxyPaths::Unchecked;
    assert!(!report.valid());
    assert_eq!(check(MAIN, &files()).proxy_paths, ProxyPaths::Matched);
    let disabled = check(
        &MAIN.replace("socks_enabled '1'", "socks_enabled '0'"),
        &files(),
    );
    assert_eq!(disabled.proxy_paths, ProxyPaths::Disabled);
}
#[test]
fn wrong_settings_routes_port_bind_tag_or_extra_exit_never_match() {
    for i in 0..21 {
        let mut v = files();
        match i {
            0 => v[0]["inbounds"][0]["listen"] = json!("0.0.0.0"),
            1 => v[0]["inbounds"][0]["settings"]["udp"] = json!(false),
            2 => v[1]["inbounds"][0]["settings"]["auth"] = json!("password"),
            3 => v[1]["inbounds"][1]["settings"]["allowTransparent"] = json!(true),
            4 => v[1]["inbounds"][1]["port"] = json!(10803),
            5 => v[1]["inbounds"][0]["listen"] = json!("::"),
            6 => v[1]["routing"]["rules"][0]["outboundTag"] = json!("blackhole"),
            7 => v[1]["outbounds"].as_array_mut().unwrap().reverse(),
            8 => v[1]["inbounds"][1]["tag"] = json!("socks-in"),
            9 => v[1]["outbounds"][0]["settings"]["redirect"] = json!("private"),
            10 => v[1]["routing"]["rules"]
                .as_array_mut()
                .unwrap()
                .insert(0, json!({"network":"tcp","outboundTag":"blackhole"})),
            11 => v[0]["routing"]["rules"][0]["inboundTag"] = json!(["socks-in"]),
            12 => v[0]["inbounds"][2]["port"] = json!(10801),
            13 => v[1]["inbounds"][1]["protocol"] = json!("socks"),
            14 => v[1]["outbounds"]
                .as_array_mut()
                .unwrap()
                .push(json!({"tag":"x","protocol":"freedom"})),
            15 => v[1]["outbounds"][1]["tag"] = json!("direct"),
            16 => v[0]["dns"]["tag"] = json!("socks-in"),
            17 => {
                v[0]["inbounds"][0]["settings"]["accounts"] =
                    json!([{"user":"hidden","pass":"private"}])
            }
            18 => v[1]["inbounds"][1]["streamSettings"] = json!({"security":"tls"}),
            19 => v[0]["inbounds"][0]["protocol"] = json!("http"),
            _ => v[1]["routing"]["domainStrategy"] = json!("AsIs"),
        }
        let r = check(&input(), &v);
        assert!(
            matches!(
                r.proxy_paths,
                ProxyPaths::Unsupported | ProxyPaths::Different
            ),
            "case {i}"
        );
        assert!(!serde_json::to_string(&r).unwrap().contains("hidden"));
    }
}
#[test]
fn require_stable_trusted_files_and_fixed_paths() {
    for bad in [
        "",
        "../alias",
        "side+http",
        "side/name",
        "foo.bar",
        "something\0",
    ] {
        assert!(proxy::Generated::side(bad, true).is_none());
    }
    let v = files();
    for i in 0..4 {
        let mut main = 0;
        let mut side = 0;
        let r = inspect(&input(), |path| {
            if path.ends_with("acl_default.json") {
                main += 1;
                let mut f = file(&v[0]);
                if i == 3 && main > 1 {
                    f.stamp.0 += 1;
                }
                Ok(f)
            } else {
                side += 1;
                match i {
                    0 => Err(Fault::Missing),
                    1 => Err(Fault::Source),
                    2 if side > 1 => Err(Fault::Missing),
                    _ => Ok(file(&v[1])),
                }
            }
        });
        assert_eq!(
            r.proxy_paths,
            if i == 0 {
                ProxyPaths::Missing
            } else {
                ProxyPaths::Unavailable
            }
        );
        assert_eq!(
            r.routing,
            if i == 3 {
                Routing::Unavailable
            } else {
                Routing::Matched
            }
        );
    }
}

fn fake_input() -> String {
    input()
        .replace("node_socks_bind_local '1'", "node_socks_bind_local '0'")
        .replace(
            "domainStrategy 'AsIs'",
            "domainStrategy 'IPIfNonMatch'\n option fakedns '1'",
        )
}

fn fake_files() -> [Value; 2] {
    let mut v = files();
    let main = &mut v[0];
    main["fakedns"] = json!([{"ipPool":"198.18.0.0/16","poolSize":65535}]);
    main["inbounds"][0]["listen"] = json!("0.0.0.0");
    for i in [2, 3] {
        main["inbounds"][i]["sniffing"]["destOverride"]
            .as_array_mut()
            .unwrap()
            .push(json!("fakedns"));
    }
    main["routing"]["domainStrategy"] = json!("IPIfNonMatch");
    let last = main["routing"]["rules"]
        .as_array_mut()
        .unwrap()
        .last_mut()
        .unwrap();
    last.as_object_mut().unwrap().remove("network");
    last["port"] = json!("1-65535");
    v
}

#[test]
fn packaged_fakedns_is_bound_to_the_main_profile_and_both_transparent_listeners_only() {
    let text = fake_input();
    let r = check(&text, &fake_files());
    assert_eq!(
        (r.routing, r.proxy_paths),
        (Routing::Matched, ProxyPaths::Matched)
    );
    for case in 0..10 {
        let mut v = fake_files();
        match case {
            0 => v[0]["fakedns"][0]["ipPool"] = json!("198.19.0.0/16"),
            1 => v[0]["fakedns"][0]["poolSize"] = json!(65536),
            2 => {
                v[0]["fakedns"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"ipPool":"2001:2::/48","poolSize":65535}));
            }
            3 => {
                v[0].as_object_mut().unwrap().remove("fakedns");
            }
            4 | 5 => {
                v[0]["inbounds"][case - 2]["sniffing"]["destOverride"]
                    .as_array_mut()
                    .unwrap()
                    .pop();
            }
            6 => {
                v[0]["inbounds"][0]["sniffing"]["destOverride"] =
                    json!(["http", "tls", "quic", "fakedns"])
            }
            7 => v[1]["fakedns"] = v[0]["fakedns"].clone(),
            8 => v[0]["inbounds"][0]["listen"] = json!("127.0.0.1"),
            _ => v[0]["inbounds"][2]["sniffing"]["routeOnly"] = json!(false),
        }
        assert_ne!(
            check(&text, &v).proxy_paths,
            ProxyPaths::Matched,
            "mutation {case}"
        );
    }
    let mut v = files();
    v[0]["fakedns"] = fake_files()[0]["fakedns"].clone();
    assert_ne!(check(&input(), &v).proxy_paths, ProxyPaths::Matched);
    let disabled = text.replace("option fakedns '1'", "option fakedns '0'");
    assert_ne!(
        check(&disabled, &fake_files()).proxy_paths,
        ProxyPaths::Matched
    );
}

#[test]
fn secondary_without_http_requires_its_own_file_and_exact_alias_strategy() {
    let mut v = files();
    let text = input().replace("option http_port '10802'", "option http_port '0'");
    let test = |text: &str, v: &[Value; 2]| {
        inspect(text, |path| match path {
            "/tmp/etc/passwall2/acl/acl_default.json" => Ok(file(&v[0])),
            "/tmp/etc/passwall2/side.json" => Ok(file(&v[1])),
            _ => panic!(),
        })
        .proxy_paths
    };
    assert_eq!(test(&text, &v), ProxyPaths::Different);
    v[1]["inbounds"].as_array_mut().unwrap().pop();
    assert_eq!(test(&text, &v), ProxyPaths::Matched);
    assert_eq!(
        test(&text.replace("IPOnDemand", "AsIs"), &v),
        ProxyPaths::Unsupported
    );
}
