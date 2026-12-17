use super::*;
use serde_json::{json, Value};

#[test]
fn product_profile_needs_exclusive_matching_authority() {
    let mut profile = fixture();
    profile["minos_rescue"][0]["profile"] = json!("static-bridge-v1");
    assert!(validate(&profile).is_ok());
    profile["network"][3]["dns"] = json!(["198.51.100.2"]);
    assert!(validate(&profile).is_ok());
    profile["network"][3]["dns"] = json!(["0.0.0.0"]);
    assert!(validate(&profile).is_err());
}
pub(super) fn fixture() -> Value {
    json!({
        "minos_rescue":[{".type":"rescue",".name":"main","enabled":"1","profile":"isolated-eth1-v1"}],
        "network":[
            {".type":"interface",".name":"loopback","device":"lo","proto":"static","ipaddr":"127.0.0.1/8"},
            {".type":"device",".name":"cfg1","name":"br-lan","type":"bridge","ports":["eth0"]},
            {".type":"interface",".name":"lan","device":"br-lan","proto":"static","ipaddr":"192.0.2.1/24","ip6addr":"2001:db8:1::1/64"},
            {".type":"interface",".name":"wan","device":"eth1","proto":"static","ipaddr":"198.51.100.1","netmask":"255.255.255.0","ip6addr":"2001:db8:4::1/64","auto":"0"}
        ],
        "defaults":[{".type":"defaults",".name":"cfg2"}]
    })
}

#[test]
fn explicit_static_profile_only() {
    let v = fixture();
    validate(&v).unwrap();
    let mut list = v.clone();
    list["network"][0]["ipaddr"] = json!(["127.0.0.1/8"]);
    validate(&list).unwrap();
    list["network"][0]["ipaddr"] = json!(["127.0.0.1/8", "127.0.0.2/8"]);
    assert!(validate(&list).is_err());
    for (path, bad) in [
        ("/network/2/ipaddr", json!("198.51.100.2/24")),
        ("/network/3/ip6addr", json!("2001:db8:1::2/64")),
        ("/network/3/ipaddr", json!("198.51.100.255")),
        ("/network/3/auto", json!("1")),
        ("/network/3/auto", json!(false)),
        ("/network/3/proto", json!("dhcp")),
        ("/network/3/device", json!("eth0")),
        ("/network/3/ip6addr", json!("::/0")),
        ("/network/3/netmask", json!("0.0.0.0")),
        ("/network/1/ports", json!(["eth0", "eth1"])),
        ("/network/2/device", json!("eth1")),
        ("/minos_rescue/0/enabled", json!("0")),
        ("/minos_rescue/0/profile", json!("other")),
    ] {
        let mut changed = v.clone();
        *changed.pointer_mut(path).unwrap() = bad;
        assert!(validate(&changed).is_err(), "{path}");
    }
    let mut bad = v.clone();
    bad["network"][3].as_object_mut().unwrap().remove("auto");
    assert!(validate(&bad).is_err());
    let mut bad = v.clone();
    bad["network"]
        .as_array_mut()
        .unwrap()
        .push(json!({".type":"interface",".name":"wan6"}));
    assert!(validate(&bad).is_err());
    let mut bad = v;
    bad["defaults"][0]["flow_offloading"] = json!("1");
    assert!(validate(&bad).is_err());
}

fn down() -> Value {
    json!({"interface":[
        {"interface":"loopback","proto":"static","device":"lo","l3_device":"lo",
        "available":true,"pending":false,"up":true,"autostart":true,"dynamic":false},
        {"interface":"wan","proto":"static","device":"eth1",
        "available":true,"pending":false,"up":false,"autostart":false,"dynamic":false},
        {"interface":"lan","proto":"static","device":"br-lan",
        "available":false,"pending":false,"up":false,"autostart":true,"dynamic":false}
    ]})
}

#[test]
fn ready_without_lan_carrier_but_never_on_an_ambiguous_wan() {
    let v = down();
    let ready = |v: &Value| ready_to_start(&serde_json::to_vec(v).unwrap()).is_ok();
    assert!(ready(&v));
    for (path, bad) in [
        ("/interface/0/up", json!(false)),
        ("/interface/1/autostart", json!(true)),
        ("/interface/1/available", json!(false)),
        ("/interface/1/pending", json!(true)),
        ("/interface/1/device", json!("eth0")),
        ("/interface/1/dynamic", json!(true)),
        ("/interface/1/up", json!(true)),
        ("/interface/1/proto", json!("dhcp")),
    ] {
        let mut changed = v.clone();
        *changed.pointer_mut(path).unwrap() = bad;
        assert!(!ready(&changed), "{path}");
    }
    let mut extra = v.clone();
    extra["interface"]
        .as_array_mut()
        .unwrap()
        .push(v["interface"][1].clone());
    assert!(!ready(&extra));
    assert!(ready_to_start(b"{}").is_err());
}

#[test]
fn no_replay_for_same_or_uncertain_generation() {
    let a = Generation {
        pid: 100,
        start: 200,
    };
    let next = Generation {
        pid: 100,
        start: 300,
    };
    let mut calls = 0;
    let mut dispatch = || {
        calls += 1;
        Ok(())
    };
    assert!(request(a, a, None, || Err(invalid()), &mut dispatch).is_err());
    assert!(request(a, next, None, || Ok(()), &mut dispatch).is_err());
    assert!(request(a, a, Some(a), || Ok(()), &mut dispatch).is_err());
    assert!(request(next, next, Some(a), || Ok(()), &mut dispatch).is_ok());
    assert_eq!(calls, 1);
}

pub(in crate::rescue) fn exercise(guard: &mut Guard, action: &str) {
    let lease = Lease(identity().unwrap());
    let gate = Gate {
        router_dns: false,
        grant: None,
        config: [255; 32],
        ports: [2, 3],
        requested: Some(Generation {
            pid: 1234,
            start: 100,
        }),
    };
    match action {
        "no-gate" => assert!(maintain(guard, &lease, &mut None).is_err()),
        "maintain" => {
            assert!(maintain(guard, &lease, &mut None).unwrap() == Some(gate));
            assert!(
                guard
                    .record
                    .load_inner::<Owner>(false)
                    .unwrap()
                    .unwrap()
                    .gate
                    == Some(gate)
            );
        }
        "withdrawn" => {
            let mut inactive = None;
            assert!(maintain(guard, &lease, &mut inactive).unwrap().is_none());
            assert_eq!(
                inactive,
                Some((
                    guard
                        .record
                        .load_inner::<Owner>(false)
                        .unwrap()
                        .unwrap()
                        .nonce,
                    guard.record.sequence()
                ))
            );
            assert!(maintain(guard, &lease, &mut inactive).unwrap().is_none());
        }
        "fixture-release" => {
            let mut owner = guard.record.load_inner::<Owner>(false).unwrap().unwrap();
            owner.released = true;
            guard.record.save(&owner).unwrap();
        }
        "fixture-admit" | "fixture-withdraw" => {
            guard.verify(&lease).unwrap();
            let mut owner = guard.record.load_inner::<Owner>(false).unwrap().unwrap();
            owner.gate = (action == "fixture-admit").then_some(gate);
            guard.record.save(&owner).unwrap();
        }
        _ => panic!(),
    }
}

#[test]
fn standby_projects_only_explicit_product_boot_changes() {
    use eligibility::Ineligible::*;
    let mut v = fixture();
    v["minos_rescue"][0]["enabled"] = json!("0");
    assert_eq!(eligibility::preview(v.clone()), Err(Profile));
    v["minos_rescue"][0]["profile"] = json!(authority::PROFILE);
    assert_eq!(eligibility::preview(v.clone()), Ok(false));
    v["network"][3]["auto"] = json!("1");
    assert_eq!(eligibility::preview(v.clone()), Ok(true));
    v["network"][3].as_object_mut().unwrap().remove("auto");
    assert_eq!(eligibility::preview(v.clone()), Ok(true));
    for (field, value, reason) in [
        ("/network/3/proto", json!("dhcp"), Topology),
        ("/network/3/device", json!("wan"), Topology),
        ("/network/1/ports", json!(["lan1"]), Topology),
        ("/minos_rescue/0/enabled", json!("1"), Profile),
        ("/minos_rescue/0/profile", json!(PROFILE), Profile),
    ] {
        let mut bad = v.clone();
        *bad.pointer_mut(field).unwrap() = value;
        assert_eq!(eligibility::preview(bad), Err(reason));
    }
    for bad in [
        json!(false),
        json!(""),
        json!(null),
        json!("true"),
        json!(["1"]),
    ] {
        v["network"][3]["auto"] = bad;
        assert_eq!(eligibility::preview(v.clone()), Err(Topology));
    }
    v["network"][3]["auto"] = json!("1");
    for key in ["flow_offloading", "flow_offloading_hw"] {
        let mut bad = v.clone();
        bad["defaults"][0][key] = json!("1");
        assert_eq!(eligibility::preview(bad), Err(Offload));
    }
}
