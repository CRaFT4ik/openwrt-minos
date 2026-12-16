use minos_core::{
    draft::{Draft, DraftError::*},
    model::Document,
};
use serde_json::{json, to_value, Value};

fn request(patch: Value) -> Vec<u8> {
    json!({"version":1,"base_revision":"0","patch":patch})
        .to_string()
        .into_bytes()
}
fn approval(review: &Value) -> Value {
    json!({"version":1,"base_revision":review["base_revision"],"edit_id":review["edit_id"],"acknowledge_disarm":true})
}

#[test]
fn independent_flags_and_masked_review() {
    for bits in 0..8 {
        let (client, router, kill) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
        let mut active = Document {
            client_vpn: !client,
            router_vpn: !router,
            kill_switch: !kill,
            ..Document::default()
        };
        active.listeners[0].auth = Some(minos_core::model::Auth {
            username: "private".into(),
            password: "hidden".into(),
        });
        let before = to_value(&active).unwrap();
        let mut draft = Draft::default();
        let patch = json!({"client_vpn":client,"router_vpn":router,"kill_switch":kill});
        let review = to_value(draft.review(&active, &request(patch.clone())).unwrap()).unwrap();
        let mut confirm = approval(&review);
        let warnings = if kill {
            confirm
                .as_object_mut()
                .unwrap()
                .remove("acknowledge_disarm");
            json!([])
        } else {
            json!(["disarm_kill_switch"])
        };
        assert_eq!(
            review,
            json!({"version":1,"base_revision":"0","edit_id":confirm["edit_id"],"changes":patch,"warnings":warnings})
        );
        assert_eq!(review["edit_id"].as_str().unwrap().len(), 32);
        let candidate = draft
            .prepare(&active, confirm.to_string().as_bytes())
            .unwrap();
        let mut expected = before.clone();
        for field in ["client_vpn", "router_vpn", "kill_switch"] {
            expected[field] = patch[field].clone();
        }
        assert_eq!(to_value(candidate).unwrap(), expected);
        assert_eq!(to_value(active).unwrap(), before);
    }
}

#[test]
fn disarm_requires_fresh_specific_approval() {
    let active = Document::default();
    let mut draft = Draft::default();
    let disarm = request(json!({"kill_switch":false,"router_vpn":false}));
    for ack in [
        None,
        Some(json!(false)),
        Some(Value::Null),
        Some(json!("true")),
    ] {
        let review = to_value(draft.review(&active, &disarm).unwrap()).unwrap();
        assert_eq!(review["changes"], json!({"kill_switch":false}));
        let mut confirm = approval(&review);
        confirm
            .as_object_mut()
            .unwrap()
            .remove("acknowledge_disarm");
        if let Some(value) = ack {
            confirm["acknowledge_disarm"] = value;
        }
        assert!(draft
            .prepare(&active, confirm.to_string().as_bytes())
            .is_err());
    }
    let old = approval(&to_value(draft.review(&active, &disarm).unwrap()).unwrap()).to_string();
    draft
        .review(
            &active,
            &request(json!({"kill_switch":false,"router_vpn":true})),
        )
        .unwrap();
    draft.review(&active, &disarm).unwrap();
    assert_eq!(
        draft.prepare(&active, old.as_bytes()).unwrap_err(),
        ExpiredEdit
    );
    let mut other = Draft::default();
    other.review(&active, &disarm).unwrap();
    assert_eq!(
        other.prepare(&active, old.as_bytes()).unwrap_err(),
        ExpiredEdit
    );
    let fresh = approval(&to_value(draft.review(&active, &disarm).unwrap()).unwrap()).to_string();
    let candidate = draft.prepare(&active, fresh.as_bytes()).unwrap();
    assert!(candidate.client_vpn && !candidate.router_vpn && !candidate.kill_switch);
    assert_eq!(
        draft.prepare(&active, fresh.as_bytes()).unwrap_err(),
        ExpiredEdit
    );
}

#[test]
fn stale_and_large_revisions() {
    let mut active = Document {
        revision: u64::MAX,
        ..Document::default()
    };
    let mut draft = Draft::default();
    assert_eq!(
        draft
            .review(&active, &request(json!({"kill_switch":false})))
            .unwrap_err(),
        Conflict
    );
    let review=to_value(draft.review(&active,br#"{"version":1,"base_revision":"18446744073709551615","patch":{"kill_switch":false}}"#).unwrap()).unwrap();
    assert_eq!(review["base_revision"], "18446744073709551615");
    active.revision -= 1;
    assert_eq!(
        draft
            .prepare(&active, approval(&review).to_string().as_bytes())
            .unwrap_err(),
        Conflict
    );
}

#[test]
fn strict_wire_format_and_invalidated_edits() {
    let active = Document::default();
    let mut draft = Draft::default();
    for invalid in [
        r#"[1,"0",{"kill_switch":false}]"#,
        r#"{"version":1,"base_revision":"0","patch":[false,true,false]}"#,
        r#"{"version":1,"base_revision":"0","patch":{"kill_switch":true,"kill_switch":false}}"#,
        r#"{"version":1,"base_revision":"0","base_revision":"0","patch":{"kill_switch":false}}"#,
        r#"{"version":2,"base_revision":"0","patch":{"kill_switch":false}}"#,
        r#"{"version":1,"base_revision":0,"patch":{"kill_switch":false}}"#,
        r#"{"version":1,"base_revision":"00","patch":{"kill_switch":false}}"#,
        r#"{"version":1,"base_revision":"+0","patch":{"kill_switch":false}}"#,
        r#"{"version":1,"base_revision":"18446744073709551616","patch":{"kill_switch":false}}"#,
        r#"{"version":1,"base_revision":"0","patch":{"kill_switch":false},"extra":1}"#,
        r#"{"version":1,"base_revision":"0","patch":{"kill_switch":false}}{}"#,
    ] {
        assert_eq!(
            draft.review(&active, invalid.as_bytes()).unwrap_err(),
            Malformed
        );
    }
    for patch in [
        json!({}),
        json!({"client_vpn":true}),
        json!({"client_vpn":null,"kill_switch":false}),
        json!({"kill_switch":0}),
        json!({"kill_switch":"false"}),
        json!({"nodes":[],"kill_switch":false}),
    ] {
        let old = approval(
            &to_value(
                draft
                    .review(&active, &request(json!({"kill_switch":false})))
                    .unwrap(),
            )
            .unwrap(),
        );
        assert!(draft.review(&active, &request(patch)).is_err());
        assert_eq!(
            draft
                .prepare(&active, old.to_string().as_bytes())
                .unwrap_err(),
            ExpiredEdit
        );
    }
}

#[test]
fn approval_cannot_supply_a_new_patch_or_rebind_to_a_new_revision() {
    let active = Document::default();
    let mut draft = Draft::default();
    let patch = request(json!({"kill_switch":false}));
    for extra in [
        json!({"patch":{"client_vpn":false}}),
        json!({"version":2}),
        json!({"base_revision":"00"}),
        json!({"edit_id":null}),
    ] {
        let mut confirm = approval(&to_value(draft.review(&active, &patch).unwrap()).unwrap());
        confirm
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        assert_eq!(
            draft
                .prepare(&active, confirm.to_string().as_bytes())
                .unwrap_err(),
            Malformed
        );
    }
    let mut confirm = approval(&to_value(draft.review(&active, &patch).unwrap()).unwrap());
    confirm["base_revision"] = json!("1");
    let newer = Document {
        revision: 1,
        ..active
    };
    assert_eq!(
        draft
            .prepare(&newer, confirm.to_string().as_bytes())
            .unwrap_err(),
        ExpiredEdit
    );
}

fn approved(active: &Document, row: Value) -> Document {
    let mut draft = Draft::default();
    let review = to_value(draft.review(active, &request(json!({"row":row}))).unwrap()).unwrap();
    assert_eq!(review["changes"], json!({"row":row}));
    assert_eq!(review["warnings"], json!(["access_change"]));
    let ack = json!({"version":1,"base_revision":"0","edit_id":review["edit_id"],"acknowledge_access":true});
    draft.prepare(active, ack.to_string().as_bytes()).unwrap()
}

#[test]
fn ordered_access_edits_validate_every_candidate() {
    let mut active = Document::default();
    for (id, bind, port) in [("local", "127.0.0.1", 10801), ("wan", "::", 10802)] {
        let value = json!({"id":id,"enabled":true,"bind":bind,"port":port,"kind":"mixed","route":"direct","authenticated":false});
        active = approved(
            &active,
            json!({"section":"listeners","id":id,"op":"insert","index":1,"value":value}),
        );
    }
    active = approved(
        &active,
        json!({"section":"listeners","id":"local","op":"move","index":0}),
    );
    assert_eq!(active.listeners[0].port, 10801);
    assert_eq!(active.listeners[1].port, 10800);
    assert_eq!(active.listeners[2].port, 10802);
    active = approved(
        &active,
        json!({"section":"listeners","id":"local","op":"remove"}),
    );
    assert_eq!(active.listeners[0].port, 10800);
    let mut acl = json!({"id":"docker","enabled":true,"selector":{"sources":[],"bridge":"br-dkr-lan","ports":[],"transport":"both"},"action":"bypass"});
    active = approved(
        &active,
        json!({"section":"acls","id":"docker","op":"insert","index":0,"value":acl}),
    );
    acl["action"] = json!({"protect":{"profile":"main","dns":"local"}});
    acl["selector"] = json!({"sources":[{"ip":"198.51.100.0/24"},{"ip":"2001:db8::/64"},{"mac":"02:00:00:00:00:01"}],"bridge":null,"ports":[{"start":443,"end":445}],"transport":"udp"});
    active = approved(
        &active,
        json!({"section":"acls","id":"docker","op":"replace","value":acl}),
    );
    assert_eq!(to_value(&active.acls[0]).unwrap(), acl);
    acl["action"]["protect"]["dns"] = json!("missing");
    let listener = json!({"id":"other","enabled":true,"bind":"0.0.0.0","port":10800,"kind":"mixed","route":"direct","authenticated":false});
    for row in [
        json!({"section":"listeners","id":"other","op":"insert","index":0,"value":listener}),
        json!({"section":"listeners","id":"proxy","op":"replace","value":listener}),
        json!({"section":"listeners","id":"proxy","op":"remove","index":null}),
        json!({"section":"listeners","id":"proxy","op":"move","index":2}),
        json!({"section":"listeners","id":"proxy","op":"remove","value":listener}),
        json!({"section":"acls","id":"docker","op":"replace","value":acl}),
        json!({"section":"acls","id":"docker","op":"remove","index":0}),
        json!({"section":"profiles","id":"main","op":"remove"}),
    ] {
        assert!(
            Draft::default()
                .review(&active, &request(json!({"row":row})))
                .is_err(),
            "{row}"
        );
    }
    let row = json!({"section":"listeners","id":"proxy","op":"remove"});
    for flag in ["kill_switch", "client_vpn", "router_vpn"] {
        assert!(Draft::default()
            .review(&active, &request(json!({"row":row,(flag):true})))
            .is_err());
    }
}

#[test]
fn row_wire_requires_named_fields_even_for_nested_structures() {
    let valid = json!({"id":"docker","enabled":true,"selector":{"sources":[],"bridge":"br-dkr-lan","ports":[{"start":443,"end":445}],"transport":"tcp"},"action":"bypass"});
    for (path, alias) in [
        ("/selector", json!([[], "br-dkr-lan", [], "tcp"])),
        ("/selector/ports/0", json!([443, 445])),
        ("/action", json!({"protect":["main","local"]})),
        ("/action", json!({"bypass":null})),
    ] {
        let mut value = valid.clone();
        *value.pointer_mut(path).unwrap() = alias;
        let row = json!({"section":"acls","op":"insert","index":0,"id":"docker","value":value});
        assert!(
            matches!(
                Draft::default().review(&Document::default(), &request(json!({"row":row}))),
                Err(Malformed)
            ),
            "{path}"
        );
    }
}

#[test]
fn access_limits_and_consent_do_not_expand_boolean_contract() {
    let d = Document::default();
    let mut draft = Draft::default();
    let mut large = request(json!({"kill_switch":false}));
    large.resize(1025, b' ');
    let newer = Document {
        revision: 1,
        ..Document::default()
    };
    assert!(matches!(draft.review(&newer, &large), Err(Malformed)));
    let row = json!({"section":"listeners","id":"proxy","op":"remove"});
    let mut padded = request(json!({"row":row}));
    padded.resize(4096, b' ');
    let review = to_value(draft.review(&d, &padded).unwrap()).unwrap();
    let a = json!({"version":1,"edit_id":review["edit_id"],"base_revision":"0","acknowledge_access":false});
    assert!(matches!(
        draft.prepare(&d, a.to_string().as_bytes()),
        Err(AccessRequired)
    ));
    padded.push(b' ');
    assert!(matches!(draft.review(&d, &padded), Err(Malformed)));
    let review = to_value(
        draft
            .review(&d, &request(json!({"kill_switch":false})))
            .unwrap(),
    )
    .unwrap();
    let mut a = approval(&review);
    a["acknowledge_access"] = json!(true);
    assert!(matches!(
        draft.prepare(&d, a.to_string().as_bytes()),
        Err(Malformed)
    ));
}

#[test]
fn routing_graph_and_priority_survive_review_with_all_conditions() {
    let mut d = Document::default();
    let selector = json!({"sources":[{"ip":"2001:db8::/64"},{"mac":"02:00:00:00:00:01"}],"bridge":"br-lan","ports":[{"start":443,"end":445}],"transport":"tcp"});
    let first = json!({"selector":selector,"domains":[{"geosite":"example@blue"},{"full":"a.example"},{"suffix":"example"},{"keyword":"test"},{"regexp":"^api[0-9]+"}],"exclude_domains":[{"full":"private.example"}],"ips":[{"geoip":"TEST"},{"ip":"198.51.100.0/24"}],"protocols":["tls","http"]});
    let second = json!({"selector":{"sources":[],"bridge":null,"ports":[],"transport":"udp"},"domains":[],"exclude_domains":[],"ips":[],"protocols":["quic","dns"]});
    for (i, id) in ["media", "work"].iter().enumerate() {
        let rule = json!({"id":id,"alternatives":[first]});
        d = approved(
            &d,
            json!({"section":"rules","op":"insert","id":id,"index":i,"value":rule}),
        );
    }
    let rule = json!({"id":"work","alternatives":[first,second]});
    d = approved(
        &d,
        json!({"section":"rules","op":"replace","id":"work","value":rule}),
    );
    assert_eq!(to_value(&d.rules[1]).unwrap(), rule);
    let extra = json!({"id":"backup","strategy":"as_is","sniffing":"off","matcher":"hybrid","fake_dns":false,"geoview_ip":false,"bindings":[],"fallback":"direct"});
    d = approved(
        &d,
        json!({"section":"route_profiles","op":"insert","id":"backup","index":1,"value":extra}),
    );
    let mut profile = json!({"id":"main","strategy":"ip_on_demand","sniffing":"override","matcher":"linear","fake_dns":true,"geoview_ip":true,"bindings":[
 {"rule":"work","enabled":true,"fake_dns":true,"route":{"profile":"backup"}},
 {"rule":"media","enabled":false,"fake_dns":false,"route":"default"}],"fallback":"direct"});
    let replace =
        |v: &Value| json!({"section":"route_profiles","op":"replace","id":v["id"],"value":v});
    d = approved(&d, replace(&profile));
    profile["bindings"].as_array_mut().unwrap().reverse();
    d = approved(&d, replace(&profile));
    assert_eq!(to_value(&d.profiles[0]).unwrap(), profile);
    let mut cycle = extra.clone();
    cycle["fallback"] = json!({"profile":"main"});
    let remove = |section: &str, id: &str| json!({"section":section,"op":"remove","id":id});
    for row in [
        remove("rules", "media"),
        remove("route_profiles", "main"),
        remove("route_profiles", "backup"),
        remove("rule_ids", "work"),
        replace(&cycle),
        json!({"section":"rules","op":"replace","id":"work","value":profile}),
    ] {
        assert!(
            matches!(
                Draft::default().review(&d, &request(json!({"row":row}))),
                Err(Malformed)
            ),
            "{row}"
        );
    }
    for (path, bad) in [
        ("/bindings/0/rule", json!("absent")),
        ("/bindings/0/rule", json!("work")),
        ("/fallback", json!({"node":"absent"})),
        ("/fallback", json!("default")),
        ("/bindings/1/route", json!({"profile":"absent"})),
    ] {
        let mut invalid = profile.clone();
        *invalid.pointer_mut(path).unwrap() = bad;
        assert!(
            matches!(
                Draft::default().review(&d, &request(json!({"row":replace(&invalid)}))),
                Err(Malformed)
            ),
            "{invalid}"
        );
    }
    profile["bindings"] = json!([]);
    d = approved(&d, replace(&profile));
    d = approved(&d, remove("rules", "media"));
    d = approved(&d, remove("route_profiles", "backup"));
    assert_eq!(d.rules[0].id, "work");
    assert_eq!(d.profiles.len(), 1);
}

fn reject_row(d: &Document, row: Value) {
    assert!(
        matches!(
            Draft::default().review(d, &request(json!({"row":row}))),
            Err(Malformed)
        ),
        "{row}"
    );
}
#[test]
fn resolver_edits_validate_hosts_upstreams_and_referenced_profiles() {
    use minos_core::model::{Node, NodeSettings};
    let mut d = Document::default();
    d.nodes.push(Node {
        id: "exit".into(),
        subscription: None,
        settings: NodeSettings::Socks {
            host: "hidden.example".into(),
            port: 443,
            auth: None,
        },
    });
    let mut v = json!({"id":"office","intercept_53":true,"block_853":true,"fake_dns":true,"edns_subnet":"198.51.100.0/24","bootstrap":["192.0.2.1","2001:db8::1"],"hosts":[{"domain":"example.test","addresses":["192.0.2.4","2001:db8::2"]}],"resolver":{"dnsmasq":{"local_doh":["127.0.0.1:5053","[::1]:5054"]}}});
    let replace =
        |v: &Value| json!({"section":"dns_profiles","op":"replace","id":"office","value":v});
    d = approved(
        &d,
        json!({"section":"dns_profiles","op":"insert","id":"office","index":1,"value":v}),
    );
    assert_eq!(json!(d.public().dns[1]), v);
    for resolver in [
        json!({"dnsmasq":{"local_doh":["198.51.100.1:53"]}}),
        json!({"tunnel_tcp":{"upstream":"192.0.2.1:53","node":"missing"}}),
        json!({"doh":{"route":"direct"}}),
    ] {
        v["resolver"] = resolver;
        reject_row(&d, replace(&v));
    }
    v["resolver"] = json!({"tunnel_tcp":{"upstream":"[2001:db8::a]:53","node":"exit"}});
    d = approved(&d, replace(&v));
    assert_eq!(json!(d.public().dns[1]), v);
    v["resolver"] = json!("system");
    d = approved(&d, replace(&v));
    v["hosts"]
        .as_array_mut()
        .unwrap()
        .push(json!({"domain":"EXAMPLE.test","addresses":["192.0.2.5"]}));
    reject_row(&d, replace(&v));
    reject_row(
        &d,
        json!({"section":"dns_profiles","op":"remove","id":"local"}),
    );
    d = approved(
        &d,
        json!({"section":"dns_profiles","op":"remove","id":"office"}),
    );
    assert_eq!(d.dns.len(), 1);
}

#[test]
fn component_sources_and_enabled_routes_are_explicit() {
    use minos_core::model::{Node, NodeSettings, UpdateSource::*};
    let mut d = Document::default();
    d.nodes.push(Node {
        id: "shunt".into(),
        subscription: None,
        settings: NodeSettings::Shunt {
            profile: "main".into(),
        },
    });
    let schedule = json!({"check":true,"automatic":false,"weekday":"daily","hour":23,"minute":59,"route":"direct"});
    let insert = |id: &str| json!({"section":"updates","op":"insert","id":id,"index":0,"value":{"id":id,"schedule":schedule}});
    reject_row(&d, insert("unknown"));
    for (id, source) in [
        ("geoip", Runetfreedom),
        ("geosite", Runetfreedom),
        ("minos", SignedPackage),
        ("xray", SignedPackage),
        ("geoview", SignedPackage),
    ] {
        let row = insert(id);
        d = approved(&d, row.clone());
        assert_eq!(json!(d.updates[0].component), id);
        assert_eq!(d.updates[0].source, source);
        assert_eq!(json!(d.updates[0].schedule), schedule);
        reject_row(&d, row);
    }
    let mut replace = json!({"section":"updates","op":"replace","id":"minos","value":{"id":"minos","schedule":schedule}});
    for (key, value) in [
        ("route", json!("block")),
        ("route", json!({"node":"shunt"})),
        ("route", json!({"profile":"main"})),
        ("hour", json!(24)),
        ("minute", json!(60)),
        ("weekday", json!("holiday")),
    ] {
        let mut bad = replace.clone();
        bad["value"]["schedule"][key] = value;
        reject_row(&d, bad);
    }
    replace["value"]["schedule"]["check"] = json!(false);
    replace["value"]["schedule"]["route"] = json!("block");
    d = approved(&d, replace.clone());
    replace["value"]["schedule"]["route"] = json!("direct");
    replace["value"]["schedule"]["automatic"] = json!(true);
    reject_row(&d, replace.clone());
    replace["value"]["schedule"]["check"] = json!(true);
    replace["value"]["source"] = json!("signed_package");
    reject_row(&d, replace);
    assert_eq!(json!(d.updates[2].schedule.route), "block");
    assert_eq!(json!(d.updates[3].schedule), schedule);
    d = approved(&d, json!({"section":"updates","op":"remove","id":"minos"}));
    assert_eq!(d.updates.len(), 4);
}
