#![cfg(target_os = "linux")]
use minos_core::{
    firewall::{assess, observe, Controller, Error, Receipt, Scope},
    transit::{self, Inventory, Nft, Policy},
};
use serde_json::{json, Value};

const SCOPE: Scope = Scope {
    boot: [7; 16],
    generation: 1,
};

struct Capture(Vec<u8>, Vec<u8>);
impl Controller for Capture {
    fn check(&mut self, _: &str) -> Result<(), Error> {
        Ok(())
    }
    fn commit(&mut self, _: &str) -> Result<Vec<u8>, Error> {
        Ok(self.0.clone())
    }
    fn readback(&mut self) -> Result<Vec<u8>, Error> {
        Ok(self.1.clone())
    }
}

// Numeric WSL echo of the default policy.
fn fixture() -> Value {
    json!({"nftables": [
        {"create":{"table":{"family":"inet","name":"minos","handle":1,
            "comment":"minos-38c0367db3c7b01f002ba2d020b6bb817c96b26a1550f57bf802444cdde8f32f"}}},
        {"add":{"chain":{"family":"inet","table":"minos","name":"pre","handle":1,"type":"filter","hook":"prerouting","prio":-150,"policy":"accept"}}},
        {"add":{"rule":{"family":"inet","table":"minos","chain":"pre","handle":2,"expr":[
            {"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"lo"}},
            {"mangle":{"key":{"meta":{"key":"mark"}},"value":{"&":[{"meta":{"key":"mark"}},4177526783u32]}}}
        ]}}},
        {"add":{"chain":{"family":"inet","table":"minos","name":"guard","handle":3,"type":"filter","hook":"forward","prio":-150,"policy":"drop"}}},
        {"add":{"rule":{"family":"inet","table":"minos","chain":"guard","handle":4,"expr":[
            {"match":{"op":"!=","left":{"&":[{"meta":{"key":"mark"}},33554432]},"right":0}},{"accept":null}
        ]}}}
    ]})
}
fn capture(e: Value) -> Capture {
    let a = &e["nftables"];
    let list = json!({"nftables":[{"metainfo":{"version":"1.1.3","release_name":"lab","json_schema_version":1}},
        a[0]["create"],a[1]["add"],a[3]["add"],a[2]["add"],a[4]["add"]]});
    Capture(e.to_string().into_bytes(), list.to_string().into_bytes())
}
#[test]
fn reopen_requires_exact_installation() {
    let mut c = capture(fixture());
    let mut plan = transit::compile(&Policy::default(), &Inventory::default()).unwrap();
    let r = Receipt::install(&plan, SCOPE, &mut c).unwrap();
    let saved = r.bytes();
    let verify = |scope, list: &[u8]| Receipt::reopen(&saved, scope, list);
    assert!(matches!(verify(SCOPE, &c.1), Ok(Nft::OwnedGuarded)));
    assert!(verify(
        Scope {
            generation: 2,
            ..SCOPE
        },
        &c.1
    )
    .is_err());
    assert!(verify(
        Scope {
            boot: [8; 16],
            ..SCOPE
        },
        &c.1
    )
    .is_err());
    let mut missing = fixture();
    missing["nftables"][0]["create"]["table"]
        .as_object_mut()
        .unwrap()
        .remove("comment");
    assert!(Receipt::install(&plan, SCOPE, &mut capture(missing)).is_err());
    for bad in [
        json!("minos-INVALID"),
        json!(format!("minos-{}", "a".repeat(64))),
        json!(false),
    ] {
        let mut stale = fixture();
        stale["nftables"][0]["create"]["table"]["comment"] = bad;
        let mut pair = capture(stale);
        assert!(verify(SCOPE, &pair.1).is_err());
        assert!(Receipt::install(&plan, SCOPE, &mut pair).is_err());
    }
    let mut stale = fixture();
    stale["nftables"][0]["create"]["table"]["handle"] = json!(7);
    c.1 = capture(stale).1;
    assert!(verify(SCOPE, &c.1).is_err());
    assert!(Receipt::install(&plan, SCOPE, &mut c).is_err());
    plan.nft_batch
        .push_str("add rule inet minos guard accept\n");
    assert!(Receipt::install(&plan, SCOPE, &mut capture(fixture())).is_err());
}
#[test]
fn even_agreeing_snapshots_require_guard_semantics_and_unique_handles() {
    let p = transit::compile(&Policy::default(), &Inventory::default()).unwrap();
    for (path, v) in [
        ("/3/add/chain/prio", json!(0)),
        ("/3/add/chain/policy", json!("accept")),
        ("/3/add/chain/hook", json!("input")),
        ("/4/add/rule/expr/0/match/left/&/1", json!(1)),
        ("/4/add/rule/handle", json!(2)),
        ("/3/add/chain/handle", json!(1)),
        ("/4/add/rule/expr", json!([{"accept":null}])),
        ("/2/add/rule/expr", json!([{"unknown":null}])),
        ("/2/add/rule/expr/1/mangle/value/&/1", json!(1)),
        ("/1/add/chain/name", json!("other")),
    ] {
        let mut e = fixture();
        *e["nftables"].pointer_mut(path).unwrap() = v;
        assert!(
            Receipt::install(&p, SCOPE, &mut capture(e)).is_err(),
            "{path}"
        );
    }
    let mut c = capture(fixture());
    c.0 = String::from_utf8(c.0)
        .unwrap()
        .replace("\"mark\"", "\"mark\",\"key\":\"mark\"")
        .into_bytes();
    assert!(Receipt::install(&p, SCOPE, &mut c).is_err());
}

struct Lab(Vec<u8>);
// The driver runs only in an empty disposable network namespace.
impl minos_core::firewall::RetirementController for Lab {
    fn verify_independent_barrier(&mut self) -> Result<(), Error> {
        Ok(())
    }
}
fn nft(args: &[&str], input: &str) -> Result<Vec<u8>, Error> {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut child = Command::new("nft")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    out.status.success().then_some(out.stdout).ok_or(Error::Io)
}
impl Controller for Lab {
    fn check(&mut self, b: &str) -> Result<(), Error> {
        nft(&["-cnj", "-f", "-"], b).map(drop)
    }
    fn commit(&mut self, b: &str) -> Result<Vec<u8>, Error> {
        self.0 = nft(&["-nje", "-f", "-"], b)?;
        Ok(self.0.clone())
    }
    fn readback(&mut self) -> Result<Vec<u8>, Error> {
        nft(&["-nj", "list", "table", "inet", "minos"], "")
    }
}

#[test]
#[ignore = "disposable namespace only"]
fn kernel_receipt() {
    assert_eq!(
        std::env::var("MINOS_FIREWALL_LAB").as_deref(),
        Ok("isolated")
    );
    let mut lab = Lab(vec![]);
    let mut i = Inventory::default();
    let mut old: Option<([u8; 32], Scope)> = None;
    for generation in 1..=5 {
        let scope = Scope {
            generation,
            ..SCOPE
        };
        let mut p: Policy = serde_json::from_value(json!({
            "kill_switch":generation!=3,
            "internal":[{"dev":"lan","network":"192.0.2.0","prefix":24},{"dev":"lan","network":"2001:db8::","prefix":64},
                 {"dev":"lan","network":"192.0.3.1","prefix":32},{"dev":"lan","network":"2001:db8:1::1","prefix":128}],
            "transparent_port":matches!(generation,2|3).then_some(32567),"router_vpn":matches!(generation,2|3)})).unwrap();
        let acl = serde_json::from_value(json!({
            "rules":[{"id":"client","enabled":true,"action":"bypass",
            "selector":{"bridge":"lan","sources":[],"transport":"both","ports":[{"start":43,"end":43},{"start":53,"end":80}]}}],"l2":[]})).unwrap();
        let mode = match generation {
            4 => "blocked",
            5 => "disabled",
            _ => "forced",
        };
        let capture =
            serde_json::from_value(json!({"ingress":["lan"],"mode":mode,"block_853":true}))
                .unwrap();
        if generation == 1 {
            p.bypass.push("guest".into());
        }
        let plan = if generation == 1 {
            transit::compile(&p, &i)
        } else if generation >= 4 {
            use minos_core::xray::{Origin, Transparent};
            transit::compile_with_dispatch(
                &p,
                &i,
                Some(&capture),
                &acl,
                true,
                &[Transparent {
                    origin: Origin::Client,
                    port: 32000,
                }],
                true,
            )
        } else {
            transit::compile_with_acl(&p, &i, Some(&capture), &acl)
        }
        .unwrap();
        let (r, proof) = Receipt::install_with_retirement(&plan, scope, &mut lab).unwrap();
        Receipt::verify_retirement(&proof, &r.bytes(), scope, &mut lab).unwrap();
        let list = lab.readback().unwrap();
        if generation == 1 {
            let mut replay = Capture(lab.0.clone(), list.clone());
            assert!(Receipt::install(
                &plan,
                Scope {
                    generation: 2,
                    ..scope
                },
                &mut replay
            )
            .is_err());
            assert!(Receipt::install(
                &plan,
                Scope {
                    boot: [9; 16],
                    ..scope
                },
                &mut replay
            )
            .is_err());
            p.bypass[0] = "other".into();
            let changed = transit::compile(&p, &i).unwrap();
            assert!(Receipt::install(&changed, scope, &mut replay).is_err());
        }
        i.nft = observe(&p, Some((&r.bytes(), scope))).unwrap();
        assert_eq!(matches!(i.nft, Nft::OwnedGuarded), p.kill_switch);
        if let Some((saved, previous)) = old {
            assert!(Receipt::reopen(&saved, previous, &list).is_err());
        }
        old = Some((r.bytes(), scope));
        if generation == 2 {
            let mut changed = serde_json::from_slice::<Value>(&list).unwrap();
            let set = changed["nftables"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .filter_map(|v| v.pointer_mut("/rule/expr")?.as_array_mut())
                .flatten()
                .find_map(|s| s.pointer_mut("/match/right/set"))
                .unwrap();
            *set = json!([1]);
            assert!(
                Receipt::reopen(&r.bytes(), scope, &serde_json::to_vec(&changed).unwrap()).is_err()
            );
        }
        let mut v: Value = serde_json::from_slice(&list).unwrap();
        let a = v["nftables"].as_array_mut().unwrap();
        let last = a.len() - 1;
        a.swap(last, last - 1);
        assert!(Receipt::reopen(&r.bytes(), scope, &v.to_string().into_bytes()).is_err());
    }
    let (saved, scope) = old.unwrap();
    nft(&["-f", "-"], "add table inet minos { flags dormant; }\n").unwrap();
    assert!(Receipt::reopen(&saved, scope, &lab.readback().unwrap()).is_err());
    nft(&["delete", "table", "inet", "minos"], "").unwrap();
}

#[test]
fn rejects_partial_extra_dormant_and_unsupported_objects() {
    let p = transit::compile(&Policy::default(), &Inventory::default()).unwrap();
    let mut c = capture(fixture());
    let saved = Receipt::install(&p, SCOPE, &mut c).unwrap().bytes();
    let current: Value = serde_json::from_slice(&c.1).unwrap();
    let reject = |v: Value| {
        assert!(Receipt::reopen(&saved, SCOPE, &serde_json::to_vec(&v).unwrap()).is_err())
    };
    for idx in 0..6 {
        let mut v = current.clone();
        let objects = v["nftables"].as_array_mut().unwrap();
        objects.remove(idx);
        reject(v);
    }
    let mut v = current.clone();
    v["nftables"][1]["table"]["flags"] = json!(["dormant"]);
    reject(v);
    let mut v = current.clone();
    v["nftables"][0]["metainfo"]["json_schema_version"] = json!(2);
    reject(v);
    let mut v = current.clone();
    v["nftables"]
        .as_array_mut()
        .unwrap()
        .push(json!({"chain":{"family":"inet","table":"minos","name":"rogue","handle":5}}));
    reject(v);
    let mut v = current;
    v["nftables"]
        .as_array_mut()
        .unwrap()
        .push(json!({"set":{}}));
    reject(v);
    assert!(Receipt::reopen(&saved, SCOPE, &vec![0; 4 * 1024 * 1024 + 1]).is_err());
    let mut echo = fixture();
    echo["nftables"].as_array_mut().unwrap().pop();
    c.0 = serde_json::to_vec(&echo).unwrap();
    assert!(Receipt::install(&p, SCOPE, &mut c).is_err());
}

fn docker(expr: Value) -> Value {
    json!({"nftables":[{"metainfo":{"version":"1.1.7","release_name":"lab","json_schema_version":1}},
 {"table":{"family":"ip","name":"filter","handle":1}},
 {"chain":{"family":"ip","table":"filter","name":"FORWARD","handle":1,"type":"filter","hook":"forward","prio":0,"policy":"drop"}},
 {"chain":{"family":"ip","table":"filter","name":"DOCKER","handle":2}},
 {"rule":{"family":"ip","table":"filter","chain":"FORWARD","handle":3,"expr":[{"jump":{"target":"DOCKER"}}]}},
 {"rule":{"family":"ip","table":"filter","chain":"DOCKER","handle":4,"expr":expr}}]})
}
fn check_pair(a: &Value, b: &Value) -> Result<Nft, Error> {
    assess(
        &Policy::default(),
        None,
        a.to_string().as_bytes(),
        b.to_string().as_bytes(),
    )
}
#[test]
fn rejects_restores_maps_and_overlapping_mark_users() {
    for (reg, other) in [("meta", "ct"), ("ct", "meta")] {
        let key = json!({reg:{"key":"mark"}});
        let write = |v: Value| docker(json!([{"mangle":{"key":key,"value":v}}]));
        let safe = write(json!({"|":[{"&":[key,4294967042u32]},2]}));
        assert!(matches!(check_pair(&safe, &safe), Ok(Nft::Absent)));
        for value in [
            json!({other:{"key":"mark"}}),
            json!(0),
            json!({"&":[key,255]}),
            json!({"^":[key,33554432]}),
            json!({"map":{"key":key,"data":{"set":[[1,2]]}}}),
        ] {
            let v = write(value);
            assert!(check_pair(&v, &v).is_err());
        }
        let read = |mask: u32| {
            docker(json!([{"match":{"op":"!=","left":{"&":[key,mask]},"right":1}},{"return":null}]))
        };
        assert!(check_pair(&read(3), &read(3)).is_ok());
        assert!(check_pair(&read(1 << 24), &read(1 << 24)).is_err());
    }
}
#[test]
fn rejects_unsupported_modes_and_stale_state_but_accepts_counter_drift() {
    let a = docker(json!([{"counter":{"bytes":3,"packets":1}},{"accept":null}]));
    let mut b = a.clone();
    b["nftables"][5]["rule"]["expr"][0]["counter"]["packets"] = json!(2);
    assert!(check_pair(&a, &b).is_ok());
    b["nftables"][2]["chain"]["policy"] = json!("accept");
    assert!(matches!(check_pair(&a, &b), Err(Error::Changed)));
    for (path, val) in [
        ("/2/chain/type", json!("unknown")),
        ("/4/rule/expr/0/jump/target", json!("FORWARD")),
        ("/2/chain/hook", json!("ingress")),
        ("/2/chain/policy", json!("bogus")),
        ("/5/rule/chain", json!("orphan")),
        ("/5/rule/expr/0/counter/bytes", json!(-1)),
    ] {
        let mut v = a.clone();
        *v["nftables"].pointer_mut(path).unwrap() = val;
        assert!(check_pair(&v, &v).is_err());
    }
    for stmt in [
        json!({"flow":{"op":"add","flowtable":"@ft"}}),
        json!({"xt":{}}),
        json!({"vmap":{"key":{"ct":{"key":"state"}},"data":{"set":[[2,{"flow":{}}]]}}}),
    ] {
        let v = docker(json!([stmt]));
        assert!(check_pair(&v, &v).is_err());
    }
    let mut ft = a;
    ft["nftables"]
        .as_array_mut()
        .unwrap()
        .push(json!({"flowtable":{"family":"ip","table":"filter","name":"ft","handle":6}}));
    assert!(matches!(check_pair(&ft, &ft), Err(Error::Offload)));
}
#[test]
fn requires_receipt_and_expected_presence() {
    let p = Policy::default();
    let mut c = capture(fixture());
    let r = Receipt::install(
        &transit::compile(&p, &Inventory::default()).unwrap(),
        SCOPE,
        &mut c,
    )
    .unwrap();
    let active = Some((&r.bytes(), SCOPE));
    assert!(matches!(
        assess(&p, active, &c.1, &c.1),
        Ok(Nft::OwnedGuarded)
    ));
    assert!(assess(&p, None, &c.1, &c.1).is_err());
    let empty = docker(json!([{"drop":null}])).to_string();
    assert!(assess(&p, active, empty.as_bytes(), empty.as_bytes()).is_err());
}
#[test]
#[ignore]
fn vm_fw4() {
    let read = |kind| {
        std::fs::read(format!(
            "{}/minos-synthetic-{kind}.json",
            std::env::var("MINOS_TOOLS").unwrap()
        ))
        .unwrap()
    };
    for kind in ["doh", "docker", "ports", "fw4"] {
        let a = read(kind);
        assert!(matches!(
            assess(&Policy::default(), None, &a, &a),
            Ok(Nft::Absent)
        ));
    }
    let b = read("flow");
    assert!(matches!(
        assess(&Policy::default(), None, &b, &b),
        Err(Error::Offload)
    ));
}
#[test]
#[ignore]
fn kernel_foreign() {
    assert_eq!(std::env::var("MINOS_FIREWALL_LAB").unwrap(), "isolated");
    let check = || observe(&Policy::default(), None);
    assert!(matches!(check(), Ok(Nft::Absent)));
    nft(
        &["-f", "-"],
        "table inet sample {
 chain test {
 type filter hook prerouting priority -120; policy accept;
 meta mark set meta mark & 0xFFFFFF00 | 2
 ct mark set ct mark & 0xFFFFFF00 | 0x42
 }
}
",
    )
    .unwrap();
    assert!(matches!(check(), Ok(Nft::Absent)));
    nft(
        &["-f", "-"],
        "add rule inet sample test meta mark set ct mark\n",
    )
    .unwrap();
    assert!(matches!(check(), Err(Error::Conflict)));
}

#[test]
fn xt_compatibility_is_narrow() {
    for (mode, name, safe) in [
        ("match", "addrtype", true),
        ("match", "conntrack", true),
        ("target", "MASQUERADE", true),
        ("target", "DNAT", true),
        ("target", "CONNMARK", false),
        ("match", "mark", false),
        ("target", "addrtype", false),
    ] {
        let v = docker(json!([{"xt":{"type":mode,"name":name}}]));
        assert_eq!(check_pair(&v, &v).is_ok(), safe);
    }
}

#[test]
fn transition_protects_active_and_candidate_bits() {
    let p = Policy::default();
    let mut c = capture(fixture());
    let r = Receipt::install(
        &transit::compile(&p, &Inventory::default()).unwrap(),
        SCOPE,
        &mut c,
    )
    .unwrap();
    let active = Some((&r.bytes(), SCOPE));
    let candidate = Policy {
        trusted: 1 << 27,
        ..p
    };
    let pair = |reg: &str, bit: u32, n: u64| {
        let key = json!({reg:{"key":"mark"}});
        let mut v = docker(
            json!([{"counter":{"bytes":n,"packets":1}},{"mangle":{"key":key,"value":{"|":[key,bit]}}}]),
        );
        let live: Value = serde_json::from_slice(&c.1).unwrap();
        v["nftables"]
            .as_array_mut()
            .unwrap()
            .extend_from_slice(&live["nftables"].as_array().unwrap()[1..]);
        serde_json::to_vec(&v).unwrap()
    };
    for reg in ["meta", "ct"] {
        assert!(matches!(
            assess(
                &candidate,
                active,
                &pair(reg, 1, 0),
                &pair(reg, 1, u64::MAX)
            ),
            Ok(Nft::OwnedGuarded)
        ));
        for bit in [1 << 25, 1 << 27] {
            let v = pair(reg, bit, 0);
            assert!(matches!(
                assess(&candidate, active, &v, &v),
                Err(Error::Conflict)
            ));
        }
    }
}
#[test]
fn rejects_malformed_operands_and_cyclic_targets() {
    for (left, right) in [
        (json!("@set"), json!(1)),
        (json!({"meta":{"key":"iifname"}}), json!("@set")),
        (json!({"|":[1,2,4]}), json!(1)),
        (json!({"|":[1]}), json!(1)),
        (json!({"concat":[1]}), json!(1)),
    ] {
        let v = docker(json!([{"match":{"left":left,"right":right,"op":"=="}}]));
        assert!(check_pair(&v, &v).is_err());
    }
    for op in ["jump", "goto"] {
        let mut v = docker(json!([{op:{"target":"DOCKER"}}]));
        assert!(check_pair(&v, &v).is_err());
        let a = v["nftables"].as_array_mut().unwrap();
        a[5]["rule"]["expr"][0][op]["target"] = json!("other");
        a.insert(
            4,
            json!({"chain":{"family":"ip","table":"filter","name":"other","handle":5}}),
        );
        a.push(json!({"rule":{"family":"ip","table":"filter","chain":"other","handle":6,"expr":[{"jump":{"target":"DOCKER"}}]}}));
        assert!(check_pair(&v, &v).is_err());
    }
}

#[test]
fn only_loopback_dns_output_can_skip_tracking() {
    let mut v = docker(
        json!([{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":[6,17]}}},
 {"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":{"set":[5053,5054]}}},
 {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":{"prefix":{"addr":"127.0.0.0","len":8}}}},{"notrack":null}]),
    );
    v["nftables"].as_array_mut().unwrap().remove(4);
    v["nftables"][3]["chain"] = json!({"family":"ip","table":"filter","name":"DOCKER","handle":2,"type":"filter","hook":"output","prio":-300,"policy":"accept"});
    assert!(check_pair(&v, &v).is_ok());
    for ports in [
        json!(8053),
        json!({"set":[5053,5054,5055]}),
        json!({"set":[4053,8053]}),
    ] {
        let mut b = v.clone();
        b["nftables"][4]["rule"]["expr"][1]["match"]["right"] = ports;
        assert!(check_pair(&b, &b).is_ok());
    }
    for (path, val) in [
        ("/3/chain/hook", json!("prerouting")),
        ("/4/rule/expr/2/match/right/prefix/len", json!(0)),
        ("/4/rule/expr/1/match/right/set/0", json!(5054)),
        ("/4/rule/expr/1/match/right/set/0", json!(65536)),
        ("/4/rule/expr/1/match/right", json!(0)),
        ("/4/rule/expr/1/match/right", json!({"set":[]})),
        ("/4/rule/expr", json!([{"notrack":null}])),
    ] {
        let mut b = v.clone();
        *b["nftables"].pointer_mut(path).unwrap() = val;
        assert!(check_pair(&b, &b).is_err());
    }
}
#[test]
fn restricted_dns_redirect_and_constant_dnat() {
    for (port, action) in [
        (53, json!({"redirect":{"port":53}})),
        (
            443,
            json!({"dnat":{"family":"ip","addr":"192.0.2.3","port":443}}),
        ),
    ] {
        let mut v = docker(
            json!([{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":port}},{"counter":{"bytes":0,"packets":0}},action]),
        );
        assert!(check_pair(&v, &v).is_ok());
        let arg = if port == 53 { "redirect" } else { "dnat" };
        for val in [json!(0), json!(65536), json!({"meta":{"key":"mark"}})] {
            v["nftables"][5]["rule"]["expr"][2][arg]["port"] = val;
            assert!(check_pair(&v, &v).is_err());
        }
    }
}
#[test]
fn docker_user_reject_mark_compatibility() {
    let mut v = docker(json!([{"xt":{"type":"target","name":"REJECT"}}]));
    assert!(check_pair(&v, &v).is_err());
    v["nftables"][3]["chain"]["name"] = json!("DOCKER-USER");
    v["nftables"][4]["rule"]["expr"][0]["jump"]["target"] = json!("DOCKER-USER");
    v["nftables"][5]["rule"]["chain"] = json!("DOCKER-USER");
    assert!(check_pair(&v, &v).is_ok());
    let mut other = v.clone();
    for obj in other["nftables"].as_array_mut().unwrap().iter_mut().skip(1) {
        obj.as_object_mut().unwrap().values_mut().next().unwrap()["family"] = json!("ip6");
    }
    assert!(check_pair(&other, &other).is_err());
    v["nftables"][5]["rule"]["expr"][0]["xt"]["type"] = json!("match");
    assert!(check_pair(&v, &v).is_err());
}
