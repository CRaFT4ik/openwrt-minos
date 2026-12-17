//! Privileged operations are internal to the trusted Linux controller.
// Private adapters are wired into the controller in the following tasks.
#![allow(dead_code)]
mod apply;
#[cfg(feature = "isolated-rescue")]
pub(crate) use apply::guest;
pub(crate) use apply::{
    activate, check_dns_settings, probe_dependencies, Replacement, StartupToken,
};
mod journal;
mod linux;
mod lock;
mod recover;
mod run;

// The independent startup guard shares lock, journal and bounded netlink/nft
// primitives, but has its own directory, writer and ownership record.
pub(crate) use journal::{identity, Identity, Pair};
pub(crate) use lock::Writer;
pub(crate) use run::{exchange, exchange_limited};

#[cfg(test)]
mod tests {
    use super::{lock::Writer, run::Nft};
    use crate::{
        firewall::{Controller, Receipt, Scope},
        rpdb,
        topology::{groups::*, Watch},
        transit,
    };
    use std::process::Command;

    fn ip(args: &[&str]) -> String {
        let out = Command::new("ip").args(args).output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    }

    #[test]
    #[ignore = "disposable namespace only, lab/test_transaction.py"]
    fn kernel() {
        assert_eq!(
            std::env::var("MINOS_TRANSACTION_LAB").as_deref(),
            Ok("isolated")
        );
        let path = std::env::temp_dir().join(format!("minos-kernel-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        let writer = Writer::lab(&path);
        let p = transit::Policy {
            internal: vec![
                transit::Link {
                    dev: "b0".into(),
                    network: "192.0.2.0".parse().unwrap(),
                    prefix: 24,
                },
                transit::Link {
                    dev: "b0".into(),
                    network: "2001:db8::".parse().unwrap(),
                    prefix: 64,
                },
            ],
            ..Default::default()
        };
        ip(&["link", "add", "b1", "type", "bridge"]);
        ip(&["link", "set", "b1", "addrgenmode", "none"]);
        ip(&["link", "set", "b1", "up"]);
        let mut e = Watch::subscribe().unwrap().acquire().unwrap();
        let id = *e
            .inventory()
            .links
            .iter()
            .find(|(_, l)| l.name == "b0")
            .unwrap()
            .0;
        let r = Pool::new(456789, 456789)
            .unwrap()
            .reserve(
                &mut e,
                &[(id, "b0")],
                Checks {
                    policy: &p,
                    active: None,
                    exclusive: true,
                    opaque_users_excluded: true,
                    durable_range: true,
                },
            )
            .unwrap();
        let (mut e, admission) = r.assign(e, |writes| writer.assign(&writes[0])).unwrap();
        admission.verify(&mut e).unwrap();
        assert!(ip(&["link", "show", "dev", "b0"]).contains("456789"));
        let links = rpdb::observe().unwrap().links;
        let mut stale = links.clone();
        let other = *links.iter().find(|(_, n)| n.as_str() == "b1").unwrap().0;
        stale.insert(id, "b1".into());
        stale.insert(other, "b0".into());
        // Each internal route is the first owned entry referring to b0.
        for index in [15, 9] {
            let before = rpdb::observe().unwrap();
            assert!(writer
                .routing(&mut e, &p, &stale, &[], index, true)
                .is_err());
            assert!(
                before == rpdb::observe().unwrap(),
                "stale route {index} changed inventory"
            );
        }
        let mut owned = vec![];
        for i in 0..18 {
            writer
                .routing(&mut e, &p, &links, &owned, i, true)
                .unwrap_or_else(|err| panic!("add {i}: {err:?}"));
            owned.push(i);
        }
        for family in ["-4", "-6"] {
            assert!(ip(&[family, "rule", "show"]).contains("prohibit"));
            assert!(ip(&[family, "route", "show", "table", "21002"]).contains("b0"));
        }
        let mut nft = Nft::new(&writer);
        let plan = transit::compile(&p, &Default::default()).unwrap();
        let scope = Scope {
            boot: [1; 16],
            generation: 1,
        };
        Receipt::install(&plan, scope, &mut nft).unwrap();
        assert!(nft.submitted());
        let mut failed = Nft::new(&writer);
        assert!(failed.commit("create table inet minos\n").is_err());
        assert!(failed.submitted());
        assert!(failed.commit("delete table inet minos\n").is_err());
        let mut retire = Nft::new(&writer);
        retire.check("delete table inet minos\n").unwrap();
        retire.commit("delete table inet minos\n").unwrap();
        while let Some(&i) = owned.last() {
            if i == 2 {
                let barrier = [
                    "-4", "rule", "add", "priority", "15", "iif", "lo", "prohibit", "protocol",
                    "242",
                ];
                ip(&barrier);
                assert!(writer
                    .routing(&mut e, &p, &links, &owned, i, false)
                    .is_err());
                assert_eq!(
                    ip(&["-4", "rule", "show"])
                        .lines()
                        .filter(|l| l.starts_with("15:"))
                        .count(),
                    2
                );
                ip(&[
                    "-4", "rule", "del", "priority", "15", "iif", "lo", "prohibit", "protocol",
                    "242",
                ]);
                // Neither a stale journal nor a missing ownership claim authorizes a deletion.
                assert!(writer
                    .routing(&mut e, &p, &links, &owned[..2], i, false)
                    .is_err());
                ip(&[
                    "-4", "rule", "del", "priority", "15", "prohibit", "protocol", "242",
                ]);
                ip(&[
                    "-4", "rule", "add", "priority", "15", "iif", "lo", "prohibit", "protocol",
                    "242",
                ]);
                assert!(writer
                    .routing(&mut e, &p, &links, &owned, i, false)
                    .is_err());
                assert!(ip(&["-4", "rule", "show"])
                    .lines()
                    .any(|l| l.starts_with("15:") && l.contains("iif lo")));
                ip(&[
                    "-4", "rule", "del", "priority", "15", "iif", "lo", "prohibit", "protocol",
                    "242",
                ]);
                ip(&[
                    "-4", "rule", "add", "priority", "15", "prohibit", "protocol", "242",
                ]);
            }
            writer
                .routing(&mut e, &p, &links, &owned, i, false)
                .unwrap_or_else(|err| panic!("delete {i}: {err:?}"));
            owned.pop();
        }
        assert!(writer.clear_group(id, "b0", 456788).is_err());
        writer.clear_group(id, "b0", 456789).unwrap();
        assert!(!ip(&["link", "show", "dev", "b0"]).contains("456789"));
        drop(writer);
        std::fs::remove_dir_all(path).unwrap();
    }
}
