#![cfg(target_os = "linux")]
use minos_core::{rpdb::Error, topology::observe};

#[test]
#[ignore = "isolated lab only"]
fn kernel() {
    let stage = std::env::var("STAGE").unwrap();
    let result = observe();
    if stage == "conflict" {
        assert_eq!(result.err(), Some(Error::Conflict));
        return;
    }
    let snapshot = result.unwrap();
    let id = |name: &str| {
        *snapshot
            .links
            .iter()
            .find(|(_, l)| l.name == name)
            .unwrap()
            .0
    };
    let docker = &snapshot.links[&id("docker")];
    assert_eq!(docker.kind.as_deref(), Some("veth"));
    assert!(docker.peer.is_some());
    assert!(snapshot.controls["all"].forwarding6);
    assert!(snapshot
        .addresses
        .iter()
        .any(|a| a.index == id("lan") && a.local.to_string() == "2001:db8:1::1" && a.prefix == 64));
    match stage.as_str() {
        "mq" => {
            assert_eq!(snapshot.links[&id("lan")].qdisc, "mq");
            assert!(snapshot
                .qdiscs
                .iter()
                .any(|q| q.index == id("lan") && q.kind == "fq_codel" && q.parent == 0x10001));
        }
        "bridge" => {
            assert_eq!(docker.master, Some(id("br0")));
            assert_eq!(snapshot.links[&id("br0")].vlan_filtering, Some(true))
        }
        "initial" | "changed" => {
            let changed = stage == "changed";
            assert_eq!(docker.flags & 1 == 0, changed);
            assert_eq!(snapshot.controls["default"].route_localnet, changed);
            assert_ne!(snapshot.controls["lan"].forwarding4, changed);
            assert_eq!(
                snapshot.addresses.iter().any(|a| a.index == id("wan")
                    && a.local.to_string() == "198.51.100.77"
                    && a.prefix == 28
                    && a.flags & 32 != 0
                    && a.dynamic),
                changed
            );
        }
        _ => panic!(),
    }
}
