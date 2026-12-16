#![cfg(target_os = "linux")]
use minos_core::firewall::extensions::{observe, Extension::*};

#[test]
#[ignore = "preloaded private network only"]
fn kernel_extensions() {
    let stage = std::env::var("MINOS_EXTENSIONS_STAGE").unwrap();
    let v4 = match stage.as_str() {
        "unsupported" => {
            assert!(matches!(
                observe(),
                Err(minos_core::firewall::Error::Invalid)
            ));
            return;
        }
        "original" => "172.18.0.3:443",
        "changed" | "reject" => "172.18.0.12:1443",
        _ => panic!("missing lab stage"),
    };
    let inventory = observe().unwrap();
    let mut expected = vec![
        LocalDestination,
        LocalDestination,
        EstablishedRelated,
        Masquerade,
        LocalDestination,
        LocalDestination,
        EstablishedRelated,
        Masquerade,
        Dnat(v4.parse().unwrap()),
        Dnat("172.18.0.7:18120".parse().unwrap()),
        Dnat("[2001:db8:40::3]:443".parse().unwrap()),
        Dnat("[2001:db8:40::7]:18120".parse().unwrap()),
    ];
    if stage == "reject" {
        expected.push(RejectPortUnreachable);
    }
    for (&(object, statement), value) in inventory.extensions() {
        let rule = &inventory.objects()[object]["rule"];
        let xt = &rule["expr"][statement]["xt"];
        match value {
            Dnat(addr) => {
                assert_eq!(rule["family"], if addr.is_ipv4() { "ip" } else { "ip6" });
                assert_eq!(rule["chain"], "DOCKER");
                assert_eq!(xt["name"], "DNAT");
                assert_eq!(
                    rule["expr"][1]["match"]["right"],
                    if addr.port() == 18120 { 18120 } else { 443 }
                );
            }
            LocalDestination => assert_eq!(xt["name"], "addrtype"),
            EstablishedRelated => assert_eq!(xt["name"], "conntrack"),
            RejectPortUnreachable => {
                assert_eq!(xt["name"], "REJECT");
                assert_eq!(rule["chain"], "DOCKER-USER");
            }
            Masquerade => assert_eq!(xt["name"], "MASQUERADE"),
        }
        expected.remove(expected.iter().position(|v| v == value).unwrap());
    }
    assert!(expected.is_empty());
}

#[test]
#[ignore = "preloaded private OpenWrt Docker guest only"]
fn kernel_docker() {
    let inventory = observe().unwrap();
    let mut expected = vec![
        LocalDestination,
        LocalDestination,
        EstablishedRelated,
        EstablishedRelated,
        Masquerade,
        Masquerade,
        RejectPortUnreachable,
        Dnat("172.18.0.3:9443".parse().unwrap()),
        Dnat("172.18.0.3:18120".parse().unwrap()),
    ];
    for (&(object, statement), value) in inventory.extensions() {
        let rule = &inventory.objects()[object]["rule"];
        assert_eq!(rule["family"], "ip");
        let (table, chain, target) = match value {
            Dnat(addr) => {
                let (protocol, port) = if addr.port() == 9443 {
                    ("tcp", 18443)
                } else {
                    ("udp", 18120)
                };
                let m = &rule["expr"][1]["match"];
                assert_eq!(m["left"]["payload"]["protocol"], protocol);
                assert_eq!(m["left"]["payload"]["field"], "dport");
                assert_eq!(m["right"], port);
                ("nat", "DOCKER", "DNAT")
            }
            RejectPortUnreachable => ("filter", "DOCKER-USER", "REJECT"),
            EstablishedRelated => ("filter", "DOCKER-CT", "conntrack"),
            Masquerade => ("nat", "POSTROUTING", "MASQUERADE"),
            LocalDestination => {
                let chain = rule["chain"].as_str().unwrap();
                assert!(matches!(chain, "PREROUTING" | "OUTPUT"));
                ("nat", chain, "addrtype")
            }
        };
        assert_eq!(rule["table"], table);
        assert_eq!(rule["chain"], chain);
        assert_eq!(rule["expr"][statement]["xt"]["name"], target);
        expected.remove(expected.iter().position(|v| v == value).unwrap());
    }
    assert!(expected.is_empty());
}
