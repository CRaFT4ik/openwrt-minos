use super::super::{Address, Controls, Link};
use super::*;
use serde_json::{json, Value};

fn link(name: &str, kind: Option<&str>, master: Option<u32>) -> Link {
    Link {
        group: 0,
        name: name.into(),
        hardware_type: if name == "lo" { 772 } else { 1 },
        kind: kind.map(String::from),
        flags: if name == "lo" { 9 } else { 1 },
        operstate: 6,
        carrier: true,
        master,
        peer: None,
        peer_netns: None,
        vlan_filtering: (kind == Some("bridge")).then_some(false),
        vlan_id: None,
        qdisc: "noqueue".into(),
        tx_queues: None,
        hardware_address: vec![0; 6],
    }
}
fn address(index: u32, local: &str, prefix: u8) -> Address {
    Address {
        index,
        local: local.parse().unwrap(),
        prefix,
        peer: None,
        scope: if index == 1 { 254 } else { 0 },
        flags: 128,
        dynamic: false,
        valid: true,
        preferred: true,
        protocol: None,
        created: 1,
        updated: 1,
    }
}
fn controls() -> Controls {
    Controls {
        forwarding4: true,
        forwarding6: true,
        route_localnet: false,
        accept_local: false,
        src_valid_mark: false,
        rp_filter: 0,
        disable_ipv6: false,
    }
}
fn fixture() -> (Inventory, Value, Value) {
    let mut inv = Inventory {
        ip_forward: true,
        ..Default::default()
    };
    for (i, l) in [
        (1, link("lo", None, None)),
        (2, link("bridge-private", Some("bridge"), None)),
        (3, link("port-private", None, Some(2))),
        (4, link("wan-private", None, None)),
    ] {
        inv.controls.insert(l.name.clone(), controls());
        inv.links.insert(i, l);
    }
    inv.controls.insert("all".into(), controls());
    inv.controls.insert("default".into(), controls());
    inv.addresses = vec![
        address(1, "127.0.0.1", 8),
        address(1, "::1", 128),
        address(2, "192.168.3.1", 24),
        address(2, "fd00:3::1", 64),
        address(4, "198.51.100.1", 24),
        address(4, "2001:db8:4::1", 64),
    ];
    let net = |name: &str, dev: &str, v4: &str, v6: &str| {
        json!({"interface":name,"device":dev,"l3_device":dev,
        "up":true,"available":true,"pending":false,"dynamic":false,"proto":"static","username":"private","ipv4-address":[{"address":v4,"mask":24}],"ipv6-address":[{"address":v6,"mask":64}]})
    };
    let dump = json!({"interface":[net("lan","bridge-private","192.168.3.1","fd00:3::1"),net("wan","wan-private","198.51.100.1","2001:db8:4::1")]});
    let devices = json!({"bridge-private":{"bridge-members":["port-private"],"type":"bridge","up":true},"wan-private":{"type":"ethernet","up":true},"port-private":{"type":"ethernet","up":true}});
    (inv, dump, devices)
}
fn report(inv: &Inventory, dump: &Value, devices: &Value) -> Report {
    let net = Net::read(
        &dump.to_string().into_bytes(),
        &devices.to_string().into_bytes(),
    )
    .unwrap();
    assess(
        &Input::from(&Document::default()),
        inv,
        &net,
        Offload::Clear,
    )
}
#[test]
fn matching_roles_redact_and_reordering_is_not_drift() {
    let (inv, mut dump, devices) = fixture();
    let expected = report(&inv, &dump, &devices);
    assert_eq!(expected.state, State::Observed);
    assert!(expected.lan.ipv4 && expected.lan.ipv6 && expected.wan.ipv4 && expected.wan.ipv6);
    assert_eq!(expected.lan.ports, 1);
    let encoded = serde_json::to_string(&expected).unwrap();
    for secret in [
        "private", "198.51", "2001:", "fd00", "192.168", "username", "device",
    ] {
        assert!(!encoded.contains(secret))
    }
    dump["interface"].as_array_mut().unwrap().reverse();
    assert_eq!(report(&inv, &dump, &devices), expected);
}
#[test]
fn dsa_dynamic_and_bridge_disagreement_are_distinct() {
    let (mut inv, mut dump, mut dev) = fixture();
    inv.links.get_mut(&3).unwrap().kind = Some("dsa".into());
    dump["interface"][1]["proto"] = json!("dhcp");
    let r = report(&inv, &dump, &dev);
    assert_eq!(r.state, State::Unsupported);
    assert!(
        r.blockers.contains(&Blocker::Dsa)
            && r.wan.dynamic
            && r.blockers.contains(&Blocker::Dynamic)
    );
    assert!(r.lan.ipv4 && r.wan.ipv6);
    dev["bridge-private"]["bridge-members"] = json!(["wan-private"]);
    assert!(report(&inv, &dump, &dev)
        .blockers
        .contains(&Blocker::Bridge));
    dump["interface"][1]["ipv4-address"][0]["mask"] = json!(25);
    assert!(report(&inv, &dump, &dev).blockers.contains(&Blocker::Wan));
    dump["interface"].as_array_mut().unwrap().pop();
    assert!(report(&inv, &dump, &dev).blockers.contains(&Blocker::Wan));
}
#[test]
fn named_docker_exclusion_requires_veth_membership_and_never_grants_ownership() {
    let (mut inv, dump, dev) = fixture();
    let net = Net::read(
        &dump.to_string().into_bytes(),
        &dev.to_string().into_bytes(),
    )
    .unwrap();
    let mut doc = Document::default();
    doc.acls.push(serde_json::from_value(json!({"id":"private","enabled":true,"selector":{"sources":[],"bridge":"br-dkr-abc","ports":[],"transport":"both"},"action":"bypass"})).unwrap());
    let input = Input::from(&doc);
    let before = assess(&input, &inv, &net, Offload::Clear);
    assert_eq!(before.docker.selectors, 1);
    assert_eq!(before.docker.matched, 0);
    assert!(before.blockers.contains(&Blocker::Docker));
    inv.links
        .insert(5, link("br-dkr-abc", Some("bridge"), None));
    inv.addresses.push(address(5, "172.21.0.1", 16));
    let mut port = link("veth0", Some("veth"), Some(5));
    port.peer = Some(27);
    port.peer_netns = Some(1);
    inv.links.insert(6, port);
    let r = assess(&input, &inv, &net, Offload::Enabled);
    assert_eq!(r.docker.matched, 1);
    assert_eq!(r.docker.bridges, 1);
    assert!(r.blockers.contains(&Blocker::Docker) && r.blockers.contains(&Blocker::Offload));
    let mut scoped = Input::from(&doc);
    let mut check = |addr: &str| {
        scoped.selectors[0].0.bridge = None;
        scoped.selectors[0].0.sources = vec![Source::Ip(addr.into())];
        assess(&scoped, &inv, &net, Offload::Clear)
    };
    assert_eq!(check("172.21.0.0/16").docker.matched, 1);
    assert_eq!(check("172.21.0.2").docker.matched, 0);
    for addr in [
        "192.168.3.1",
        "192.168.3.255",
        "198.51.100.2",
        "203.0.113.0/24",
    ] {
        assert!(check(addr).blockers.contains(&Blocker::Lan));
    }
    assert!(!check("192.168.3.2").blockers.contains(&Blocker::Lan));
    inv.links.get_mut(&6).unwrap().master = Some(2);
    assert_eq!(assess(&input, &inv, &net, Offload::Clear).docker.matched, 0);
}

#[test]
fn ordinary_lan_mac_exclusion_needs_visibility_evidence() {
    let (inv, dump, dev) = fixture();
    let net = Net::read(dump.to_string().as_bytes(), dev.to_string().as_bytes()).unwrap();
    let mut doc = Document::default();
    doc.acls.push(serde_json::from_value(json!({"id":"mac","enabled":true,"selector":{"sources":[],"bridge":null,"ports":[],"transport":"both"},"action":"bypass"})).unwrap());
    doc.acls[0].selector.sources = vec![Source::Mac("02:00:00:00:00:01".into())];
    let report = |d: &Document| assess(&Input::from(d), &inv, &net, Offload::Clear);
    let blocked = report(&doc);
    assert_eq!(blocked.state, State::Unsupported);
    assert!(blocked.blockers.contains(&Blocker::MacVisibility));
    assert_eq!(blocked.docker.selectors, 0);
    doc.acls[0].enabled = false;
    assert_eq!(report(&doc).state, State::Observed);
}

#[test]
fn kernel_and_device_types_must_agree_for_ports_and_both_roles() {
    let (inv, dump, devices) = fixture();
    for name in ["port-private", "wan-private", "bridge-private"] {
        for (field, kind) in [("devtype", "dsa"), ("devtype", "unknown"), ("type", "bad")] {
            let mut dev = devices.clone();
            dev[name][field] = json!(kind);
            let result = report(&inv, &dump, &dev);
            assert_eq!(result.state, State::Unsupported);
            if kind == "dsa" {
                assert!(result.blockers.contains(&Blocker::Dsa));
            }
        }
    }
}
fn dsa_fixture() -> (Inventory, Value, Value) {
    let (mut inv, dump, mut dev) = fixture();
    inv.links.insert(5, link("cpu", None, None));
    inv.controls.insert("cpu".into(), controls());
    dev["cpu"] = json!({"type":"Network device","devtype":"ethernet","up":true,"present":true,"carrier":true,"ifindex":5});
    for id in [3, 4] {
        let l = inv.links.get_mut(&id).unwrap();
        l.kind = Some("dsa".into());
        l.peer = Some(5);
        dev[&l.name] = json!({"type":"Network device","devtype":"dsa","up":true,"present":true,"carrier":true,"ifindex":id,"iflink":5});
    }
    (inv, dump, dev)
}
fn parsed(dump: &Value, dev: &Value) -> Net {
    Net::read(dump.to_string().as_bytes(), dev.to_string().as_bytes()).unwrap()
}
fn checked() -> policy::Verified {
    policy::Verified {
        continuous_identity: true,
        privileged_services: true,
        exclusive_marks: true,
        offload_disabled: true,
        native_nat: true,
        loopback_isolated: true,
        listeners: true,
        connected_routes: true,
        source_validation: true,
        ..Default::default()
    }
}
#[test]
fn dsa_conduit_and_users_are_distinct_roles() {
    let (inv, dump, dev) = dsa_fixture();
    let net = parsed(&dump, &dev);
    let r = report(&inv, &dump, &dev);
    assert_eq!(r.state, State::Observed, "{r:?}");
    assert_eq!(r.wan.kind, Kind::Dsa);
    let rows = assignments(&inv, &net, &[]).unwrap();
    assert!(rows
        .iter()
        .any(|a| a.index == 5 && matches!(a.role, Role::Conduit)));
    let mut intent = policy::Intent {
        assignments: rows,
        policy: Default::default(),
        verified: checked(),
    };
    let doc = Document::default();
    let approved = policy::resolve(&inv, &doc, intent.clone()).unwrap();
    assert_eq!(approved.policy().wan, ["wan-private"]);
    assert!(approved
        .policy()
        .internal
        .iter()
        .all(|l| l.dev == "bridge-private"));
    assert!(approved.l2.is_empty());
    for role in [
        Role::Wan,
        Role::DsaWan { conduit: 3 },
        Role::Port,
        Role::Client { mac_visible: true },
    ] {
        intent
            .assignments
            .iter_mut()
            .find(|a| a.index == 4)
            .unwrap()
            .role = role;
        assert!(policy::resolve(&inv, &doc, intent.clone()).is_err());
    }
    intent
        .assignments
        .iter_mut()
        .find(|a| a.index == 4)
        .unwrap()
        .role = Role::DsaWan { conduit: 5 };
    intent.verified.continuous_identity = false;
    assert!(policy::resolve(&inv, &doc, intent).is_err());
}
#[test]
fn incomplete_dsa_and_masquerading_links_never_bind() {
    for i in 0..15 {
        let (mut inv, dump, mut dev) = dsa_fixture();
        match i {
            0 => inv.links.get_mut(&4).unwrap().peer = Some(4),
            1 => inv.links.get_mut(&4).unwrap().peer_netns = Some(0),
            2 => inv.links.get_mut(&3).unwrap().peer = Some(4),
            3 => inv.links.get_mut(&5).unwrap().kind = Some("veth".into()),
            4 => inv.links.get_mut(&5).unwrap().master = Some(2),
            5 => inv.addresses.push(address(5, "192.168.9.2", 24)),
            6 => dev["wan-private"]["ifindex"] = json!(7),
            7 => dev["port-private"]["iflink"] = json!(4),
            8 => dev["wan-private"]["devtype"] = json!("ethernet"),
            9 => dev["cpu"]["carrier"] = json!(false),
            10 => {
                dev.as_object_mut().unwrap().remove("cpu");
            }
            11 => inv.links.get_mut(&5).unwrap().carrier = false,
            12 => inv.links.get_mut(&3).unwrap().kind = None,
            13 => inv.links.get_mut(&4).unwrap().peer = None,
            _ => dev["cpu"]["devtype"] = json!("dsa"),
        }
        assert_eq!(
            report(&inv, &dump, &dev).state,
            State::Unsupported,
            "case {i}"
        );
        assert!(
            assignments(&inv, &parsed(&dump, &dev), &[]).is_err(),
            "case {i}"
        );
    }
}
fn dhcp_fixture() -> (Inventory, Value, Value) {
    let (mut inv, mut dump, dev) = fixture();
    inv.addresses.retain(|a| a.index != 4 || a.local.is_ipv4());
    let wan = &mut dump["interface"][1];
    wan["proto"] = json!("dhcp");
    wan["ipv6-address"] = json!([]);
    wan["data"] = json!({"dhcpserver":"198.51.100.2","leasetime":3600});
    wan["route"] =
        json!([{"target":"0.0.0.0","mask":0,"nexthop":"198.51.100.2","source":"198.51.100.1/32"}]);
    (inv, dump, dev)
}
#[test]
fn dynamic_lease_must_be_consistent_and_l3_identity_stable() {
    let (mut inv, dump, dev) = dhcp_fixture();
    let r = report(&inv, &dump, &dev);
    assert_eq!(r.state, State::Observed, "{r:?}");
    assert!(r.wan.dynamic && r.wan.ipv4 && !r.wan.ipv6);
    let first = parsed(&dump, &dev);
    for field in ["dhcpserver", "leasetime"] {
        let mut changed = dump.clone();
        changed["interface"][1]["data"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(first != parsed(&changed, &dev));
        assert_eq!(report(&inv, &changed, &dev).state, State::Unsupported);
    }
    let mut changed = dump.clone();
    changed["interface"][1]["route"][0]["nexthop"] = json!("198.51.100.3");
    assert!(first != parsed(&changed, &dev));
    changed["interface"][1]["l3_device"] = json!("port-private");
    assert_eq!(report(&inv, &changed, &dev).state, State::Unsupported);
    let mut dual = dump.clone();
    dual["interface"].as_array_mut().unwrap().push(json!({"interface":"wan6","device":"wan-private","l3_device":"wan-private","proto":"dhcpv6","up":true,"available":true,"pending":false,"dynamic":false,"ipv6-address":[{"address":"2001:db8:4::1","mask":64}]}));
    assert_eq!(report(&inv, &dual, &dev).state, State::Unsupported);
    inv.addresses.push(address(4, "2001:db8:4::1", 64));
    assert_eq!(report(&inv, &dual, &dev).state, State::Observed);
}
#[test]
fn bound_roles_and_lease_do_not_survive_substitution() {
    let (inv, mut dump, dev) = dhcp_fixture();
    let net = parsed(&dump, &dev);
    let roles = assignments(&inv, &net, &[]).unwrap();
    let binding = Binding {
        net,
        roles: roles.clone(),
    };
    assert!(binding.agrees(&parsed(&dump, &dev), &roles));
    let mut other = roles.clone();
    other[0].role = Role::Client { mac_visible: true };
    assert!(!binding.agrees(&parsed(&dump, &dev), &other));
    dump["interface"][1]["data"]["leasetime"] = json!(7200);
    assert!(!binding.agrees(&parsed(&dump, &dev), &roles));
}
#[test]
fn docker_ownership_and_bridge_identity_are_separate_gates() {
    let (mut inv, dump, dev) = fixture();
    let net = parsed(&dump, &dev);
    inv.links
        .insert(5, link("br-dkr-abc", Some("bridge"), None));
    inv.controls.insert("br-dkr-abc".into(), controls());
    inv.addresses.push(address(5, "172.21.0.1", 16));
    let mut port = link("veth0", Some("veth"), Some(5));
    port.peer = Some(27);
    port.peer_netns = Some(1);
    inv.links.insert(6, port);
    inv.controls.insert("veth0".into(), controls());
    for ids in [&[][..], &[6], &[5, 5], &[5, 2]] {
        assert!(assignments(&inv, &net, ids).is_err())
    }
    let intent = policy::Intent {
        assignments: assignments(&inv, &net, &[5]).unwrap(),
        verified: checked(),
        policy: Default::default(),
    };
    let doc = Document::default();
    assert!(policy::resolve(&inv, &doc, intent.clone()).is_err());
    let mut approved = intent;
    approved.verified.docker_ownership = true;
    assert!(policy::resolve(&inv, &doc, approved).is_ok());
}
#[test]
fn no_observed_status_without_an_address_on_both_sides() {
    let (inv, dump, dev) = dhcp_fixture();
    let expected = report(&inv, &dump, &dev);
    assert!(expected.valid());
    for lan in [true, false] {
        let mut r = expected.clone();
        let side = if lan { &mut r.lan } else { &mut r.wan };
        side.ipv4 = false;
        side.ipv6 = false;
        assert!(!r.valid());
    }
}
#[test]
fn masquerading_interface_must_not_shadow_verified_roles() {
    let (inv, dump, dev) = fixture();
    for name in ["loopback", "wan6"] {
        let mut other = dump.clone();
        let mut alias = dump["interface"][1].clone();
        alias["interface"] = json!(name);
        alias["ipv6-address"] = json!([]);
        if name == "wan6" {
            other["interface"][1]["ipv4-address"] = json!([]);
        }
        other["interface"].as_array_mut().unwrap().push(alias);
        assert_eq!(report(&inv, &other, &dev).state, State::Unsupported);
        assert!(assignments(&inv, &parsed(&other, &dev), &[]).is_err());
    }
}
#[test]
fn dhcp_route_must_be_a_main_table_unicast_for_the_same_lease() {
    for i in 0..15 {
        let (inv, mut dump, dev) = dhcp_fixture();
        let lease = &mut dump["interface"][1];
        let route = &mut lease["route"][0];
        match i {
            0 => route["nexthop"] = json!("::1"),
            1 => route["nexthop"] = json!("198.51.100.1"),
            2 => route["nexthop"] = json!("198.51.100.0"),
            3 => route["nexthop"] = json!("198.51.100.255"),
            4 => route["nexthop"] = json!("203.0.113.1"),
            5 => route["target"] = json!("::"),
            6 => route["source"] = json!("198.51.100.3/32"),
            7 => route["source"] = json!("198.51.100.1/24"),
            8 => route["type"] = json!("blackhole"),
            9 => route["mask"] = json!(1),
            10 => route["table"] = json!(100),
            11 => {
                route.as_object_mut().unwrap().remove("source");
            }
            12 => lease["route"] = json!([]),
            13 => lease["data"]["dhcpserver"] = json!("198.51.100.255"),
            _ => lease["data"]["dhcpserver"] = json!("192.168.3.1"),
        }
        assert_eq!(
            report(&inv, &dump, &dev).state,
            State::Unsupported,
            "case {i}"
        );
        assert!(assignments(&inv, &parsed(&dump, &dev), &[]).is_err());
    }
    let (inv, mut dump, dev) = dhcp_fixture();
    dump["interface"][1]["data"]["dhcpserver"] = json!("203.0.113.5");
    assert_eq!(report(&inv, &dump, &dev).state, State::Observed);
}
#[test]
fn inert_default_requires_absent_unavailable_explicitly_disabled_entry() {
    let (_, mut dump, dev) = fixture();
    dump["interface"].as_array_mut().unwrap().push(json!({"interface":"docker","up":false,"pending":false,"available":false,"autostart":false,"dynamic":false,"proto":"none","device":"docker0"}));
    let net = parsed(&dump, &dev);
    assert!(!net.extra(true));
    assert!(net.extra(false));
    for (k, v) in [
        ("up", json!(true)),
        ("available", json!(true)),
        ("pending", json!(true)),
        ("autostart", json!(true)),
        ("device", json!("docker1")),
        ("l3_device", json!("docker0")),
        ("proto", json!("static")),
    ] {
        let mut bad = dump.clone();
        bad["interface"][2][k] = v;
        assert!(parsed(&bad, &dev).extra(true));
    }
}

#[test]
fn docker_report_requires_consistent_counts_and_state() {
    let (inv, dump, dev) = dhcp_fixture();
    let expected = report(&inv, &dump, &dev);
    for state in [
        DockerState::Unsupported,
        DockerState::Unavailable,
        DockerState::Absent,
        DockerState::Observed,
    ] {
        let mut sample = expected.clone();
        sample.docker.state = state;
        match state {
            DockerState::Absent => sample.docker.bridges = 3,
            DockerState::Observed => sample.docker.publications = 2,
            _ => (),
        }
        assert!(!sample.valid());
    }
}

#[test]
fn unclaimed_bridge_does_not_imply_engine_ownership() {
    let (mut inv, dump, dev) = fixture();
    let net = parsed(&dump, &dev);
    let input = Input::from(&Document::default());
    let mut link = link("docker0", Some("bridge"), None);
    link.carrier = false;
    link.operstate = 2;
    inv.links.insert(5, link);
    inv.addresses.push(address(5, "172.17.0.1", 16));
    inv.controls.insert("docker0".into(), controls());
    let roles = approved(&inv, &net, &[], true).unwrap();
    assert!(roles
        .iter()
        .any(|a| a.index == 5 && a.role == Role::Dormant));
    assert!(approved(&inv, &net, &[], false).is_err());
    let report = observed(
        &input,
        &inv,
        &net,
        Offload::Clear,
        Docker {
            state: DockerState::Observed,
            ..Default::default()
        },
    );
    assert!(report.valid());
    assert_eq!(report.docker.state, DockerState::Unsupported);
}

#[test]
fn watched_roles_require_live_static_binding_and_consistent_layout() {
    for case in ["matching", "unbound", "roles", "master", "event"] {
        let (mut inv, dump, devices) = fixture();
        let net = Net::read(dump.to_string().as_bytes(), devices.to_string().as_bytes()).unwrap();
        let roles = approved(&inv, &net, &[], false).unwrap();
        if case == "master" {
            inv.links.get_mut(&3).unwrap().master = None;
        }
        let (mut live, events) = super::super::Evidence::sampled_watch(inv);
        if case != "unbound" {
            live.openwrt = Some(Binding {
                net,
                roles: roles.clone(),
            });
        }
        if case == "roles" {
            live.openwrt.as_mut().unwrap().roles.reverse();
        }
        if case == "event" {
            events.send(&[1, 2, 3]).unwrap();
        }
        if case == "matching" {
            assert!(watched_roles(&mut live).unwrap() == roles);
            assert!(live.check().is_ok());
        } else {
            assert!(watched_roles(&mut live).is_err());
            assert!(live.check().is_err());
        }
    }
}

#[test]
fn standby_requires_ordinary_static_links_even_with_wan_intentionally_down() {
    let (mut inv, mut dump, mut devices) = fixture();
    let check = |i: &Inventory, d: &Value, v: &Value| {
        Net::read(d.to_string().as_bytes(), v.to_string().as_bytes())
            .unwrap()
            .standby(i, [3, 4], 2)
    };
    assert!(check(&inv, &dump, &devices));
    dump["interface"][1]["proto"] = json!("dhcp");
    assert!(!check(&inv, &dump, &devices));
    dump["interface"][1] = json!({"interface":"wan","device":"wan-private","proto":"static","up":false,"pending":false,"available":true,"dynamic":false,"autostart":false});
    assert!(!check(&inv, &dump, &devices));
    inv.addresses.retain(|a| a.index != 4);
    devices["wan-private"]["up"] = json!(false);
    assert!(check(&inv, &dump, &devices));
    devices["wan-private"]["devtype"] = json!("dsa");
    assert!(!check(&inv, &dump, &devices));
}
