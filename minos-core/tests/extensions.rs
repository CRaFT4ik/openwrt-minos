#![cfg(target_os = "linux")]
use minos_core::firewall::extensions::{observe, Extension::*};

#[test]
#[ignore = "preloaded private network only"]
fn kernel_extensions() {
    let v4 = match std::env::var("MINOS_EXTENSIONS_STAGE").unwrap().as_str() {
        "original" => "172.18.0.3:443",
        "changed" => "172.18.0.12:1443",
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
            Masquerade => assert_eq!(xt["name"], "MASQUERADE"),
        }
        expected.remove(expected.iter().position(|v| v == value).unwrap());
    }
    assert!(expected.is_empty());
}
