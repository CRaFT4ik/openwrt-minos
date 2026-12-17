use super::*;
use crate::dns::{observe::ProxyProcess, syntax};
use serde_json::json;
fn local(running: bool) -> openwrt::Report {
    let url = "https://private.invalid/dns-query?ecs=192.0.2.0/24";
    let uci = json!({"dns":[{".name":"cfg1","noresolv":"1","server":["127.0.0.1#5053","/private.invalid/192.0.2.3"]}],
        "proxy":[{".type":"main",".name":"config","dnsmasq_config_update":"-","force_dns":"0"},
        {".type":"https-dns-proxy","listen_port":"5053","bootstrap_dns":"192.0.2.1,192.0.2.2","resolver_url":url}]});
    let args = format!(
        "/usr/sbin/https-dns-proxy -r {url} -p 5053 -b 192.0.2.1,192.0.2.2 -u nobody -g nogroup"
    );
    let processes: Vec<_> = running
        .then(|| ProxyProcess {
            listener: "127.0.0.1:5053".parse().unwrap(),
            argv: args.split_whitespace().map(str::to_owned).collect(),
        })
        .into_iter()
        .collect();
    let config =
        syntax::parse("no-resolv\nserver=127.0.0.1#5053\nserver=/private.invalid/192.0.2.3")
            .unwrap()
            .config;
    openwrt::assemble(
        &serde_json::to_vec(&uci).unwrap(),
        openwrt::Live {
            instance: "cfg1",
            primary: "127.0.0.1:53".parse().unwrap(),
            primary_listeners: &["127.0.0.1:53".parse().unwrap()].into(),
            generated: &config,
            included: &syntax::parse_included("server=/lan/").unwrap(),
            proxies: &processes,
            resolv_servers: &[],
        },
        Default::default(),
    )
    .unwrap()
}

fn target() -> Input {
    Input {
        revision: u64::MAX,
        intent: Intent::Local,
        servers: vec!["127.0.0.1:5053".parse().unwrap()],
    }
}
#[test]
fn active_destinations_and_private_counts() {
    let mut sample = local(true);
    let mut input = target();
    let r = input.assess(&sample);
    assert_eq!(
        (r.path, r.proxy, r.state),
        (Path::Local, Proxy::Running, State::Aligned)
    );
    assert_eq!(
        (r.servers, r.listeners, r.exceptions, r.bootstrap, r.ecs),
        (1, 1, 1, 2, 1)
    );
    assert!(r.valid());
    let wire = serde_json::to_string(&r).unwrap();
    for text in [
        "private",
        "192.0",
        "127.",
        "https://",
        "5053",
        "lan",
        "dns-query",
    ] {
        assert!(!wire.contains(text));
    }
    sample.inventory.automatic = true;
    sample.inventory.backup_present = true;
    sample.inventory.force_dns = true;
    let r = input.assess(&sample);
    assert_eq!(r.state, State::Unconfirmed);
    assert!(r.backup && r.automatic && r.force_dns);
    input.servers.push("127.0.0.1:5054".parse().unwrap());
    assert_eq!(input.assess(&sample).state, State::Mismatch);
}
#[test]
fn missing_stopped_and_running_are_distinct() {
    let input = target();
    let mut sample = local(false);
    let stopped = input.assess(&sample);
    assert_eq!(
        (stopped.proxy, stopped.listeners, stopped.state),
        (Proxy::Stopped, 0, State::Mismatch)
    );
    sample.inventory.proxy = None;
    sample.endpoints.clear();
    let absent = input.assess(&sample);
    assert_eq!(
        (absent.proxy, absent.state),
        (Proxy::Absent, State::Mismatch)
    );
    sample.inventory.active.servers.clear();
    sample.inventory.active.no_resolv = false;
    sample.inventory.persisted.servers.clear();
    sample.inventory.persisted.no_resolv = false;
    sample
        .inventory
        .resolv_servers
        .push("192.0.2.3:53".parse().unwrap());
    let sys = Input::from(&Document::default());
    let r = sys.assess(&sample);
    assert_eq!(
        (r.intent, r.path, r.servers, r.state),
        (Intent::System, Path::System, 1, State::Aligned)
    );
    sample.inventory.resolv_servers.clear();
    assert_ne!(sys.assess(&sample).state, State::Aligned);
}
#[test]
fn no_resolv_required_even_with_empty_system_file() {
    let mut sample = local(true);
    sample.inventory.active.no_resolv = false;
    sample.inventory.persisted.no_resolv = false;
    assert_eq!(target().assess(&sample).state, State::Mismatch);
    sample
        .inventory
        .resolv_servers
        .push("192.0.2.3:53".parse().unwrap());
    let r = target().assess(&sample);
    assert_eq!(
        (r.path, r.servers, r.state),
        (Path::Mixed, 2, State::Mismatch)
    );
    sample.inventory.active.no_resolv = true;
    sample.inventory.persisted.no_resolv = true;
    assert_eq!(target().assess(&sample).state, State::Aligned);
}
#[test]
fn unavailable_never_carries_previous_facts() {
    let input = target();
    for (f, reason) in [
        (Failure::Pending, Reason::Pending),
        (Failure::Drift, Reason::Stale),
        (Failure::Endpoint, Reason::Endpoint),
    ] {
        let mut r = input.failed(f);
        assert_eq!(
            (r.state, r.reason, r.path, r.proxy),
            (State::Unavailable, reason, Path::Unknown, Proxy::Unknown)
        );
        assert!(r.valid());
        r.servers = 1;
        assert!(!r.valid());
    }
    let s = Sample {
        at: Duration::from_secs(1),
        report: input.assess(&local(true)),
    };
    assert!(s.fresh(u64::MAX, AGE));
    assert!(!s.fresh(1, AGE));
    assert!(!s.fresh(u64::MAX, AGE + Duration::from_secs(1)));
    assert!(!s.fresh(u64::MAX, Duration::ZERO));
}

#[test]
fn intent_uses_selected_profile_and_requires_all_listeners() {
    let mut doc = Document::default();
    let mut second = doc.dns[0].clone();
    second.id = "alternate".into();
    second.resolver = Resolver::Dnsmasq {
        local_doh: target().servers,
    };
    doc.default_dns = second.id.clone();
    doc.dns.push(second);
    let mut observed = local(true);
    let input = Input::from(&doc);
    assert_eq!(input.assess(&observed).state, State::Aligned);
    observed
        .inventory
        .proxy
        .as_mut()
        .unwrap()
        .listeners
        .push("127.0.0.1:5054".parse().unwrap());
    assert_eq!(input.assess(&observed).state, State::Mismatch);
    doc.dns[1].resolver = Resolver::TunnelTcp {
        upstream: "192.0.2.3:53".parse().unwrap(),
        node: "private".into(),
    };
    let r = Input::from(&doc).assess(&observed);
    assert_eq!(
        (r.state, r.reason),
        (State::Unconfirmed, Reason::Unsupported)
    );
}

#[test]
fn cancelled_capture_must_stop_before_uci() {
    assert!(matches!(
        openwrt::capture_while(&|| false),
        Err(Failure::Drift)
    ));
}

#[test]
fn reject_impossible_proxy_or_backup_state() {
    let mut r = target().assess(&local(false));
    assert!(r.valid());
    r.proxy = Proxy::Absent;
    assert!(!r.valid());
    r.proxy = Proxy::Stopped;
    r.state = State::Mismatch;
    r.listeners = 0;
    r.bootstrap = 1;
    r.ecs = 1;
    assert!(r.valid());
    r.ecs = 2;
    assert!(!r.valid());
    r.ecs = 1;
    r.backup = true;
    assert!(!r.valid());
}

#[test]
fn migration_checks_exact_selected_service_without_claiming_custody() {
    let mut i = local(true);
    assert!(
        matches!(migration(&i,true),Some(Resolver::Dnsmasq{local_doh}) if local_doh==target().servers)
    );
    assert!(migration(&i, false).is_none());
    i.inventory.automatic = true;
    i.inventory.backup_present = true;
    assert!(migration(&i, true).is_some());
    i.inventory.active.servers.clear();
    assert!(migration(&i, true).is_none());
    let mut i = local(false);
    assert!(migration(&i, true).is_none());
    i.inventory.proxy = None;
    i.endpoints.clear();
    i.inventory.active.servers.clear();
    i.inventory.persisted.servers.clear();
    i.inventory.active.no_resolv = false;
    i.inventory.persisted.no_resolv = false;
    assert!(migration(&i, false).is_none());
    i.inventory
        .resolv_servers
        .push("192.0.2.3:53".parse().unwrap());
    assert!(matches!(migration(&i, false), Some(Resolver::System)));
}
