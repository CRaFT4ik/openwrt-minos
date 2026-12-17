//! Read-only verification inside an isolated OpenWrt guest with Docker.
#![cfg(target_os = "linux")]
use minos_core::{
    firewall::publications::{Manifest, Producer},
    model::Document,
    topology::{
        docker,
        policy::{openwrt_intent, resolve, Role, Verified},
        Error, Watch,
    },
};
use std::{io::Write, time::Duration};

#[test]
#[ignore = "OpenWrt ARM lab only, three Docker bridges and a published container"]
fn multihomed() {
    let mut live = Watch::subscribe().unwrap().acquire().unwrap();
    let observed = docker::observe(&mut live).unwrap();
    assert_eq!(observed.endpoints(), 3);
    assert_eq!(observed.bridges().len(), 3);
    assert_eq!(observed.dormant(), 1);
    assert_eq!(observed.publications(), 2);
    let intent = openwrt_intent(
        &mut live,
        Default::default(),
        Verified::default(),
        observed.bridges(),
    )
    .unwrap();
    let mut names: Vec<_> = intent
        .assignments
        .iter()
        .filter(|a| a.role == Role::Docker)
        .map(|a| a.name.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["br-dkr-gw", "br-dkr-gw-dir", "br-dkr-lan"]);
    let mut manifest = Manifest {
        wan: "eth1".into(),
        ..Default::default()
    };
    observed.extend(&mut live, &mut manifest).unwrap();
    manifest.validate(&Document::default()).unwrap();
    assert_eq!(manifest.services.len(), 4);
    for (external, target) in [(18443, 9443), (18120, 18120)] {
        for producer in [Producer::Docker, Producer::HostProxy] {
            assert!(manifest.services.iter().any(|s| {
                let p = &s.publication;
                s.producer == producer
                    && p.port == external
                    && p.server_port == target
                    && p.dev == "br-dkr-lan"
                    && p.server.to_string() == "172.18.0.3"
            }));
        }
    }
    assert!(resolve(live.inventory(), &Document::default(), intent).is_err());
    println!("DOCKER_READY");
    std::io::stdout().flush().unwrap();
    for _ in 0..7 {
        if let Err(e) = live.poll(Duration::from_secs(1)) {
            assert_eq!(e, Error::Changed);
            assert!(observed.recheck(&mut live).is_err());
            return;
        }
    }
    panic!("membership change not observed");
}
