use super::*;
use serde_json::json;
fn sample() -> State {
    State {
        dhcp: vec![
            json!({".name":"cfg1",".type":"dnsmasq","local":"/lan/","noresolv":"1",
         "server":["/acme.example/198.51.100.2","/mask.icloud.com/","127.0.0.1#5053","127.0.0.1#5054","127.0.0.1#5055"],
         "doh_backup_server":["/acme.example/198.51.100.2"],"doh_backup_noresolv":"-1",
         "doh_server":["127.0.0.1#5053","127.0.0.1#5054","127.0.0.1#5055"]}),
            json!({".type":"host","ip":"192.168.1.5"}),
        ],
        proxy: vec![
            json!({".name":"config",".type":"main","dnsmasq_config_update":"*","force_dns":"1"}),
            json!({".type":"https-dns-proxy","listen_port":"5053"}),
        ],
    }
}
#[test]
fn predict_restoration_and_preserve_unrelated_lists() {
    let source = sample();
    let states = Steps::new(&source).unwrap();
    assert_eq!(
        states.stopped.dhcp[0]["server"],
        json!(["/acme.example/198.51.100.2"])
    );
    assert!(states.stopped.dhcp[0].get("noresolv").is_none());
    assert_eq!(states.pinned.dhcp[0]["server"], source.dhcp[0]["server"]);
    assert_eq!(states.pinned.dhcp[1], source.dhcp[1]);
    assert_eq!(states.pinned.proxy[1], source.proxy[1]);
    assert_eq!(states.pinned.proxy[0]["dnsmasq_config_update"], "-");
    assert_eq!(states.pinned.proxy[0]["force_dns"], "0");
    assert!(states.pinned.dhcp[0].get("doh_server").is_none());
}
#[test]
fn only_adjacent_crash_states_can_resume() {
    let source = sample();
    let s = Steps::new(&source).unwrap();
    for (phase, before, after) in [
        (Phase::Stop, &source, &s.stopped),
        (Phase::Disable, &s.stopped, &s.disabled),
        (Phase::Pin, &s.disabled, &s.pinned),
    ] {
        assert!(s.resume(phase, before).is_ok());
        assert!(s.resume(phase, after).is_ok());
        let mut drift = after.clone();
        drift.dhcp[1]["ip"] = json!("192.168.1.8");
        assert!(s.resume(phase, &drift).is_err());
        let mut drift = before.clone();
        drift.proxy[1]["listen_port"] = json!("5059");
        assert!(s.resume(phase, &drift).is_err());
    }
    assert!(s.resume(Phase::Pin, &source).is_err());
    assert!(s.resume(Phase::Ready, &s.disabled).is_err());
}
#[test]
fn invalid_snapshot_cannot_recover() {
    let j = Intent::new(sample(), [4; 32]);
    let mut raw = j.encode().unwrap();
    assert!(Intent::decode(&raw).is_ok());
    raw[60] ^= 1;
    assert!(Intent::decode(&raw).is_err());
    assert!(Intent::decode(&raw[..30]).is_err());
}
#[test]
fn no_revival_of_stale_unapproved_plaintext() {
    let mut stale = sample();
    stale.dhcp[0]["doh_backup_server"] = json!(["192.0.2.2"]);
    assert!(Steps::new(&stale).is_err());
    let mut approved = sample();
    approved.dhcp[0]["doh_backup_noresolv"] = json!("1");
    assert_eq!(
        Steps::new(&approved).unwrap().stopped.dhcp[0]["noresolv"],
        "1"
    );
}

#[test]
fn no_incomplete_fence_or_extra_accepts() {
    let mut objects = barrier(false);
    for (index, row) in objects.iter_mut().enumerate() {
        let object = row.as_object_mut().unwrap().values_mut().next().unwrap();
        object["handle"] = json!(index + 1);
    }
    assert!(fenced(&objects, false));
    assert!(!fenced(&objects, true));
    for n in 0..objects.len() {
        let mut bad = objects.clone();
        bad.remove(n);
        assert!(!fenced(&bad, false));
    }
    let mut bad = objects.clone();
    bad[3]["rule"]["expr"][2] = json!({"accept":null});
    assert!(!fenced(&bad, false));
    bad = objects.clone();
    bad.insert(3, objects[3].clone());
    assert!(!fenced(&bad, false));
    bad = objects;
    bad[1]["chain"]["policy"] = json!("accept");
    assert!(!fenced(&bad, false));
}
#[test]
fn out_of_scope_forwarding_and_canary_shadow_denied() {
    fn exception(s: &str) -> super::super::Exception {
        syntax::parse_included(s).unwrap().pop().unwrap()
    }
    let acme = exception("server=/acme.example/198.51.100.2");
    let mut zones = vec![acme, exception("server=/lan/")];
    assert!(approval(&zones, false).is_ok());
    zones.push(exception("server=/minos.example/"));
    assert!(approval(&zones, false).is_err());
    zones.pop();
    zones.push(exception("server=/private.local/192.0.2.1"));
    assert!(approval(&zones, false).is_err());
    zones.truncate(1);
    zones[0].target = None;
    assert!(approval(&zones, false).is_err());
}

#[test]
fn durable_intent_requires_exact_selection_and_no_pending() {
    let root = std::env::temp_dir().join(format!("minos-dns-{}", std::process::id()));
    let mut store = crate::store::Store::open_for_test(&root).unwrap();
    let data = Intent::new(sample(), [4; 32]).encode().unwrap();
    assert!(store.dns_record().unwrap().is_none());
    store.dns_publish(&data).unwrap();
    drop(store);
    let mut store = crate::store::Store::open_for_test(&root).unwrap();
    assert!(store.dns_record().unwrap().unwrap() == data);
    let revision = store.stage(store.load().unwrap(), 0).unwrap();
    assert!(store.dns_record().is_err());
    assert!(store.dns_publish(&data).is_err());
    store.confirm(revision).unwrap();
    assert!(store.dns_record().is_err());
    assert!(store.dns_publish(&data).is_err());
    drop(store);
    std::fs::remove_dir_all(root).unwrap()
}

#[test]
#[ignore = "disconnected OpenWrt ARM fixture only"]
fn guest() {
    let case = std::env::var("MINOS_DNS_CASE").unwrap();
    let action = match case.as_str() {
        "apply" | "cut-stop" | "cut-proxy" | "cut-pin" => Action::Apply,
        "recover" => Action::Recover,
        "check" => Action::Check,
        "system" => Action::System,
        _ => panic!("invalid isolated DNS action"),
    };
    run(action, |phase| {
        if matches!(
            (phase, case.as_str()),
            (Phase::Stop, "cut-stop") | (Phase::Disable, "cut-proxy") | (Phase::Pin, "cut-pin")
        ) {
            eprintln!("DNS interrupted");
            // SAFETY: this ignored fixture sends SIGKILL only to its own test process.
            unsafe {
                libc::raise(libc::SIGKILL);
            }
            panic!("signal failed")
        }
    })
    .unwrap();
    eprintln!("DNS verified");
}

#[test]
fn identify_package_firewall_only_by_complete_shape() {
    let mut rows = barrier(false);
    for (n, item) in rows.iter_mut().enumerate() {
        item.as_object_mut().unwrap().values_mut().next().unwrap()["handle"] = json!(n + 1);
    }
    rows.push(json!({"table":{"family":"inet","name":"fw4","handle":90}}));
    assert!(host::audit(&rows, false).unwrap() == Firewall::Clear);
    for (chain, port, suffix, verdict) in [
        (
            "forward_lan",
            853,
            "rule 1",
            json!({"jump":{"target":"handle_reject"}}),
        ),
        (
            "dstnat_lan",
            53,
            "redirect 0",
            json!({"redirect":{"port":53}}),
        ),
    ] {
        for protocol in ["udp", "tcp"] {
            assert!(rows.len() == 6 || host::audit(&rows, false).is_err());
            rows.push(json!({"rule":{"family":"inet","table":"fw4","chain":chain,"comment":format!("!fw4: ubus:https-dns-proxy[instance1] {suffix}"),"expr":[{"match":{"op":"==","left":{"payload":{"protocol":protocol,"field":"dport"}},"right":port}},{"counter":{}},verdict]}}));
        }
    }
    assert!(host::audit(&rows, false).unwrap() == Firewall::Package);
    let mut extra = rows.last().unwrap().clone();
    extra["rule"]["comment"] = json!("foreign");
    rows.push(extra);
    assert!(host::audit(&rows, false).is_err());
    rows.pop();
    rows[8]["rule"]["expr"][2]["redirect"]["port"] = json!(54);
    assert!(host::audit(&rows, false).is_err());
}
#[test]
fn restart_cannot_adopt_unreviewed_proxy() {
    let mut p=super::super::observe::ProxyProcess{listener:([127,0,0,1],5053).into(),argv:"/usr/sbin/https-dns-proxy -r https://198.51.100.2:8443/dns-query -p 5053 -b 198.51.100.2 -x -C /etc/minos-ca.pem -u nobody -g nogroup".split_whitespace().map(str::to_string).collect()};
    assert!(reviewed_proxy(&p));
    p.argv[2] = "https://other.invalid/dns-query".into();
    assert!(!reviewed_proxy(&p));
}

#[test]
fn no_recovery_over_changed_effective_sources() {
    let source = sample();
    let s = Steps::new(&source).unwrap();
    let pinned = projected(&s.pinned).unwrap();
    let stopped = projected(&s.stopped).unwrap();
    assert!(s.expected_dns(Phase::Restart, &s.pinned, &stopped).is_ok());
    assert!(s.expected_dns(Phase::Restart, &s.pinned, &pinned).is_ok());
    assert!(s.expected_dns(Phase::Ready, &s.pinned, &stopped).is_err());
    let mut drift = stopped.clone();
    drift.servers.push(([198, 51, 100, 3], 53).into());
    assert!(s.expected_dns(Phase::Restart, &s.pinned, &drift).is_err());
    assert!(s.expected_dns(Phase::Disable, &s.stopped, &drift).is_err());
}
