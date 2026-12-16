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
