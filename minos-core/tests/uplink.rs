//! Read-only witness used by the isolated OpenWrt DHCP rehearsal. The
//! external harness changes WAN only after observing the readiness line.
#![cfg(target_os = "linux")]
use minos_core::{
    model::Document,
    topology::{
        policy::{openwrt_intent, resolve, Role, Verified},
        Error, Watch,
    },
};
use std::{io::Write, net::Ipv4Addr, time::Duration};

#[test]
#[ignore = "OpenWrt ARM guest with an isolated DHCP server and controlled lease change"]
fn rebind() {
    let stage = std::env::var("MINOS_TEST_UPLINK").unwrap();
    let expected = match stage.as_str() {
        "first" => Ipv4Addr::new(198, 51, 100, 1),
        "second" => Ipv4Addr::new(198, 51, 100, 3),
        _ => panic!("missing guest stage"),
    };
    let mut live = Watch::subscribe().unwrap().acquire().unwrap();
    let intent = openwrt_intent(&mut live, Default::default(), Verified::default(), &[]).unwrap();
    let wan: Vec<_> = intent
        .assignments
        .iter()
        .filter(|a| a.role == Role::Wan)
        .collect();
    assert_eq!(wan.len(), 1);
    assert_eq!(wan[0].name, "eth1");
    let index = wan[0].index;
    let client = intent
        .assignments
        .iter()
        .find(|a| a.name == "br-lan")
        .unwrap();
    assert!(matches!(client.role, Role::Client { .. }));
    assert!(intent
        .assignments
        .iter()
        .any(|a| { a.name == "eth0" && a.role == Role::Port && a.master == Some(client.index) }));
    let mut ips = live
        .inventory()
        .addresses
        .iter()
        .filter(|a| a.index == index && a.local.is_ipv4());
    assert_eq!(ips.next().unwrap().local, expected);
    assert!(ips.next().is_none());
    // Network discovery alone may never authorize an activation.
    assert!(resolve(live.inventory(), &Document::default(), intent).is_err());
    live.reobserve().unwrap();
    if stage == "first" {
        println!("UPLINK_READY");
        std::io::stdout().flush().unwrap();
        for _ in 0..7 {
            if let Err(e) = live.poll(Duration::from_secs(1)) {
                assert_eq!(e, Error::Changed);
                assert_eq!(live.reobserve(), Err(Error::Changed));
                return;
            }
        }
        panic!("no link change before lease deadline");
    }
}
