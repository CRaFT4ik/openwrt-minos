#![cfg(target_os = "linux")]
use minos_core::dns::{observe, syntax, Config, Exception, Inventory, Proxy};
use observe::ProxyProcess;
#[path = "../src/dns/openwrt.rs"]
#[allow(
    dead_code,
    reason = "Private parser is compiled here without its transaction adapter callers."
)]
pub mod openwrt;
use openwrt::*;
use serde_json::{json, Value};

fn manual() -> Value {
    json!({
        "dns": [{
            ".name": "cfg1",
            "noresolv": "1",
            "server": ["127.0.0.1#5053", "/acme.example/192.0.2.1"],
            "local": "/lan/"
        }],
        "proxy": [{
            ".name":"config", ".type":"main",
            "dnsmasq_config_update":"-", "force_dns":"0"
        },{
            ".type":"https-dns-proxy",
            "resolver_url":"https://secret.test/dns-query",
            "listen_port":"5053", "bootstrap_dns":"192.0.2.2,2001:db8::1"
        }]
    })
}

fn running() -> Vec<ProxyProcess> {
    let args = "/usr/sbin/https-dns-proxy -r https://secret.test/dns-query \
                -p 5053 -b 192.0.2.2,2001:db8::1 -u nobody -g nogroup";
    vec![ProxyProcess {
        listener: "127.0.0.1:5053".parse().unwrap(),
        argv: args.split_whitespace().map(str::to_owned).collect(),
    }]
}
fn inspect(v: Value, p: &[ProxyProcess], a: Attestation) -> Result<Report, Failure> {
    let generated = syntax::parse(
        "no-resolv\nlocal=/lan/\nserver=127.0.0.1#5053\nserver=/acme.example/192.0.2.1",
    )
    .unwrap()
    .config;
    assemble(
        v.to_string().as_bytes(),
        Live {
            instance: "cfg1",
            primary: "127.0.0.1:53".parse().unwrap(),
            primary_listeners: &["127.0.0.1:53".parse().unwrap()].into(),
            generated: &generated,
            included: &syntax::parse_included("server=/test/").unwrap(),
            proxies: p,
            resolv_servers: &[],
        },
        a,
    )
}
fn verified() -> Attestation {
    Attestation {
        generation: 123,
        guarded_restart: true,
        firewall: Firewall::Clear,
        exclusive: true,
    }
}
#[test]
fn notrack_requires_exact_running_ports_only_when_enabled() {
    let mut v = manual();
    let mut processes = running();
    for port in ["5055", "5054"] {
        let mut row = v["proxy"][1].clone();
        row["listen_port"] = json!(port);
        v["proxy"].as_array_mut().unwrap().push(row);
        let mut process = running().pop().unwrap();
        process.listener.set_port(port.parse().unwrap());
        process.argv[4] = port.to_owned();
        processes.push(process);
    }
    let ports = |v, p: &[ProxyProcess]| inspect(v, p, verified())?.resolver_ports();
    assert_eq!(ports(v.clone(), &processes).unwrap(), [5053, 5054, 5055]);
    for enabled in ["0", "1"] {
        v["proxy"][0]["notrack_dns"] = json!(enabled);
        let expected = if enabled == "1" {
            vec![5053, 5054, 5055]
        } else {
            vec![]
        };
        assert_eq!(ports(v.clone(), &processes).unwrap(), expected);
        assert_eq!(ports(v.clone(), &[]).is_err(), enabled == "1");
        assert!(ports(v.clone(), &processes[..1]).is_err());
    }
    for invalid in [json!("2"), json!(null), json!(1), json!(["1"])] {
        v["proxy"][0]["notrack_dns"] = invalid;
        assert!(ports(v.clone(), &processes).is_err());
    }
    v["proxy"] = json!([]);
    assert!(ports(v, &[]).unwrap().is_empty());
}

#[test]
fn gated_manual_with_includes() {
    let r = inspect(manual(), &running(), verified()).unwrap();
    assert!(r.inventory.complete && !r.inventory.automatic && !r.inventory.force_dns);
    assert_eq!(r.inventory.active.domains.len(), 3);
    assert_eq!(r.inventory.persisted.domains.len(), 2);
    assert_eq!(r.inventory.generation, 123);
    assert_eq!(r.endpoints[0].bootstrap.len(), 2);
    assert!(!r.endpoints[0].ecs);
    assert!(
        !inspect(manual(), &running(), Attestation::default())
            .unwrap()
            .inventory
            .complete
    );
    let mut a = verified();
    a.firewall = Firewall::Package;
    assert!(
        inspect(manual(), &running(), a)
            .unwrap()
            .inventory
            .force_dns
    );
    a.firewall = Firewall::Unknown;
    assert!(!inspect(manual(), &running(), a).unwrap().inventory.complete);
}
#[test]
fn detects_automatic_and_residual_backup() {
    let mut v = manual();
    v["dns"][0]["doh_backup_server"] = json!(["192.0.2.1"]);
    v["dns"][0]["doh_backup_noresolv"] = json!("1");
    assert!(matches!(
        inspect(v.clone(), &running(), verified()),
        Err(Failure::Ownership)
    ));
    v["proxy"][0]["dnsmasq_config_update"] = json!("*");
    v["proxy"][0]["force_dns"] = json!("1");
    v["dns"][0]["doh_server"] = json!(["127.0.0.1#5053"]);
    let i = inspect(v, &running(), verified()).unwrap().inventory;
    assert!(i.automatic && i.force_dns && i.backup_present);
}
#[test]
fn distinguishes_stopped_and_missing() {
    let mut v = manual();
    assert!(
        !inspect(v.clone(), &[], verified())
            .unwrap()
            .inventory
            .proxy
            .unwrap()
            .running
    );
    v["proxy"] = json!([]);
    assert!(inspect(v.clone(), &[], verified())
        .unwrap()
        .inventory
        .proxy
        .is_none());
    assert!(matches!(
        inspect(v, &running(), verified()),
        Err(Failure::Ownership)
    ));
}
#[test]
fn rejects_drift_untyped_lists_and_unknown_owner() {
    for (field, val) in [
        ("server", json!("127.0.0.1#5053")),
        ("server", json!(["192.0.2.3"])),
        ("noresolv", json!("0")),
        (".name", json!("cfg2")),
        ("doh_other", json!("0")),
        ("upstream", json!("other")),
    ] {
        let mut v = manual();
        v["dns"][0][field] = val;
        assert!(inspect(v, &running(), verified()).is_err());
    }
    let mut v = manual();
    v["proxy"][0]["dnsmasq_config_update"] = json!("other");
    assert!(matches!(
        inspect(v, &running(), verified()),
        Err(Failure::Ownership)
    ));
}
#[test]
fn endpoint_discrepancies_and_ecs() {
    for arg in [2, 4, 6, 8] {
        let mut p = running();
        p[0].argv[arg] = "bad".into();
        assert!(matches!(
            inspect(manual(), &p, verified()),
            Err(Failure::Endpoint)
        ));
    }
    let mut p = running();
    p[0].argv[2].push_str("?edns_client_subnet=192.0.2.0/24");
    let mut v = manual();
    v["proxy"][1]["resolver_url"] = json!(p[0].argv[2]);
    assert!(inspect(v, &p, verified()).unwrap().endpoints[0].ecs);
}

#[test]
fn rejects_unobserved_proxy_options_and_nonstandard_dns_sources() {
    for (section, key) in [
        (0, "ecs"),
        (1, "proxy_server"),
        (1, "disabled"),
        (1, "edns_client_subnet"),
    ] {
        let mut v = manual();
        v["proxy"][section][key] = json!("1");
        assert!(inspect(v, &running(), verified()).is_err());
    }
    let mut v = manual();
    v["dns"][0]["serversfile"] = json!("/tmp/untrusted");
    assert!(inspect(v, &running(), verified()).is_err());
}
#[test]
fn denies_unverified_local_routes_and_foreign_owners() {
    let mut v = manual();
    v["proxy"] = json!([]);
    assert!(!inspect(v, &[], verified()).unwrap().inventory.complete);
    for a in [
        Attestation {
            exclusive: false,
            ..verified()
        },
        Attestation {
            firewall: Firewall::Foreign,
            ..verified()
        },
    ] {
        assert!(
            inspect(manual(), &running(), a)
                .unwrap()
                .inventory
                .other_owner
        );
    }
}
#[test]
fn bare_system_requires_explicit_approval() {
    use minos_core::{
        dns::{preflight, Approval, Error},
        model::Resolver,
    };
    let cfg = syntax::parse("resolv-file=/tmp/resolv.conf.d/resolv.conf.auto")
        .unwrap()
        .config;
    let primary = "127.0.0.1:53".parse().unwrap();
    let r = assemble(
        br#"{"dns":[{".name":"cfg1","resolvfile":"/tmp/resolv.conf.d/resolv.conf.auto"}],"proxy":[]}"#,
        Live {
            instance: "cfg1",
            primary,
            primary_listeners: &[primary].into(),
            generated: &cfg,
            included: &[],
            proxies: &[],
            resolv_servers: &["192.0.2.1:53".parse().unwrap()],
        },
        verified(),
    ).unwrap();
    let mut a = Approval {
        domains: vec![],
        system_confirmed: false,
        guarded: true,
    };
    assert!(matches!(
        preflight(&Resolver::System, &a, &r.inventory),
        Err(Error::ConfirmSystem)
    ));
    a.system_confirmed = true;
    assert!(preflight(&Resolver::System, &a, &r.inventory).is_ok());
}

#[test]
fn keeps_package_order_independent_of_pid_order() {
    let mut p = running();
    let mut second = running().pop().unwrap();
    second.listener.set_port(5054);
    second.argv[4] = "5054".into();
    p.insert(0, second);
    let mut v = manual();
    let row = v["proxy"][1].clone();
    v["proxy"].as_array_mut().unwrap().push(row);
    v["proxy"][2]["listen_port"] = json!("5054");
    let r = inspect(v, &p, verified()).unwrap();
    assert_eq!(r.endpoints[0].listener.port(), 5053);
    assert_eq!(r.endpoints[1].listener.port(), 5054);
}
#[test]
fn rejects_partial_automatic_metadata_and_conflicting_ownership() {
    let mut v = manual();
    v["proxy"][0]["dnsmasq_config_update"] = json!("*");
    v["dns"][0]["doh_server"] = json!(["127.0.0.1#5053"]);
    v["dns"][0]["doh_backup_noresolv"] = json!("-1");
    assert!(matches!(
        inspect(v.clone(), &running(), verified()),
        Err(Failure::Ownership)
    ));
    v["dns"][0]["doh_backup_server"] = json!("");
    assert!(inspect(v.clone(), &running(), verified()).is_ok());
    assert!(matches!(
        inspect(v, &[], verified()),
        Err(Failure::Ownership)
    ));
}

#[test]
fn empty_backup_sentinel_only_at_start_and_never_used_for_resolution() {
    let mut v = manual();
    v["proxy"][0]["dnsmasq_config_update"] = json!("*");
    v["dns"][0]["doh_server"] = json!(["127.0.0.1#5053"]);
    v["dns"][0]["doh_backup_noresolv"] = json!("-1");
    for val in [
        json!(["192.0.2.1", ""]),
        json!(["", ""]),
        json!(["", "invalid"]),
        json!([]),
    ] {
        v["dns"][0]["doh_backup_server"] = val;
        assert!(inspect(v.clone(), &running(), verified()).is_err());
    }
    v["dns"][0]["doh_backup_server"] =
        json!(["", "/mask.icloud.com/", "127.0.0.1#5053", "192.0.2.1"]);
    let i = inspect(v.clone(), &running(), verified())
        .unwrap()
        .inventory;
    assert_eq!(i.active.servers.len(), 1);
    assert_eq!(i.persisted.domains.len(), 2);
    v["dns"][0]["doh_backup_server"] = json!([""]);
    assert!(inspect(v, &running(), verified()).is_ok());
}

#[test]
fn primary_bindings_cannot_be_upstream_dependencies() {
    let processes = running();
    let mut v = manual();
    v["dns"][0]["noresolv"] = json!("0");
    v["dns"][0]["server"]
        .as_array_mut()
        .unwrap()
        .push(json!("192.0.2.3"));
    let generated = syntax::parse(
            "resolv-file=/tmp/resolv.conf.d/resolv.conf.auto\nlocal=/lan/\nserver=127.0.0.1#5053\nserver=/acme.example/192.0.2.1\nserver=192.0.2.3",
        ).unwrap().config;
    let primary = "127.0.0.1:53".parse().unwrap();
    let check = |listener: &str| {
        assemble(
            v.to_string().as_bytes(),
            Live {
                instance: "cfg1",
                primary,
                primary_listeners: &[primary, listener.parse().unwrap()].into(),
                generated: &generated,
                included: &syntax::parse_included(
                    "server=/test/2001:db8::5\nserver=/alt/192.0.2.6#5353",
                )
                .unwrap(),
                proxies: &processes,
                resolv_servers: &["[2001:db8::4]:53".parse().unwrap()],
            },
            verified(),
        )
    };
    for (source, listener) in [
        ("general", "192.0.2.3:53"),
        ("resolv", "[2001:db8::4]:53"),
        ("generated", "192.0.2.1:53"),
        ("included", "[2001:db8::5]:53"),
        ("bootstrap", "[2001:db8::1]:53"),
    ] {
        assert_eq!(
            check(listener).err(),
            Some(Failure::SelfDependency),
            "{source}"
        );
    }
    assert!(check("192.0.2.6:53").unwrap().inventory.complete);
}

#[test]
fn explicit_tls_endpoint_requires_exact_live_flags() {
    let mut v = manual();
    let mut p = running();
    v["proxy"][0]["force_http1"] = json!("1");
    v["proxy"][0]["ca_certs_file"] = json!("/etc/minos-ca.pem");
    v["proxy"][1]["resolver_url"] = json!("https://198.51.100.2:8443/dns-query");
    p[0].argv[2] = "https://198.51.100.2:8443/dns-query".into();
    assert!(inspect(v.clone(), &p, verified()).is_err());
    p[0].argv
        .splice(7..7, ["-x", "-C", "/etc/minos-ca.pem"].map(String::from));
    assert!(inspect(v.clone(), &p, verified()).is_ok());
    p[0].argv[9] = "/tmp/file".into();
    assert!(inspect(v.clone(), &p, verified()).is_err());
    p[0].argv[9] = "/etc/minos-ca.pem".into();
    for host in [
        "example:0",
        "example:65536",
        "example:",
        "example:4:5",
        "example:08443",
    ] {
        p[0].argv[2] = format!("https://{host}/dns-query");
        v["proxy"][1]["resolver_url"] = json!(p[0].argv[2]);
        assert!(inspect(v.clone(), &p, verified()).is_err());
    }
}

#[test]
fn current_proxy_command_omits_defaults_and_matches_only_configured_overrides() {
    let processes = running();
    assert!(inspect(manual(), &processes, Attestation::default()).is_ok());
    let mut altered = running();
    altered[0].argv.splice(7..7, ["-i".into(), "121".into()]);
    assert!(inspect(manual(), &altered, Attestation::default()).is_err());
    let mut configured = manual();
    configured["proxy"][0]["polling_interval"] = json!("121");
    assert!(inspect(configured, &altered, Attestation::default()).is_ok());
    let mut explicit_defaults = manual();
    explicit_defaults["proxy"][0]["polling_interval"] = json!("120");
    assert!(inspect(explicit_defaults, &processes, Attestation::default()).is_ok());
    let mut changed = running();
    changed[0]
        .argv
        .extend(["-t".into(), "127.0.0.1:10800".into()]);
    assert!(inspect(manual(), &changed, Attestation::default()).is_err());
}

#[test]
fn explicit_primary_localuse_stays_in_the_captured_config() {
    for mode in ["0", "1"] {
        let mut v = manual();
        v["dns"][0]["localuse"] = json!(mode);
        assert!(inspect(v, &running(), Attestation::default()).is_ok());
    }
    for bad in ["2", "yes", ""] {
        let mut v = manual();
        v["dns"][0]["localuse"] = json!(bad);
        assert!(inspect(v, &running(), Attestation::default()).is_err());
    }
}
