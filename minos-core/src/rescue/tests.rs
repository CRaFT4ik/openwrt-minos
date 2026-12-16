use super::*;
use std::path::Path;

struct Lab(String);
impl Exclusion for Lab {
    fn check(&self) -> Result<()> {
        require(self.0 != "untrusted")
    }
}

#[test]
#[ignore = "isolated lab/test_rescue.py or disposable guest only"]
fn kernel() {
    let lab = Lab(std::env::var("MINOS_RESCUE_ACTION").unwrap());
    let opened = match std::env::var("MINOS_RESCUE_LAB").as_deref() {
        Ok("guest") => Guard::acquire(),
        Ok("isolated") => {
            let path = std::env::var("MINOS_RESCUE_DIR").unwrap();
            let root = Path::new(&path);
            assert!(root.starts_with("/tmp") && root != Path::new("/tmp"));
            Writer::try_lab(root).and_then(Guard::new)
        }
        _ => panic!(),
    };
    if lab.0 == "locked" {
        assert!(matches!(opened,Err(ref e) if e.kind()==ErrorKind::WouldBlock));
        return;
    }
    let mut guard = opened.unwrap();
    match lab.0.as_str() {
        "install" => {
            guard.install(&lab).unwrap();
            guard.verify(&lab).unwrap();
        }
        "verify" => guard.verify(&lab).unwrap(),
        "invalid" => assert!(guard.verify(&lab).is_err()),
        "denied" | "untrusted" => assert!(guard.install(&lab).is_err()),
        "cut-nft" | "cut-v4" => {
            guard.install(&lab).unwrap();
            panic!("expected crash")
        }
        _ => panic!(),
    }
}

pub(super) fn cut(point: &str) {
    if std::env::var("MINOS_RESCUE_ACTION").as_deref() == Ok(point) {
        eprintln!("\n{point}");
        unsafe {
            libc::raise(libc::SIGKILL);
        }
        panic!()
    }
}

#[test]
fn reserved_rule_cannot_match_weaker_or_duplicate_forms() {
    let mut inv = rpdb::Inventory::default();
    inv.links.insert(1, "lo".into());
    for family in [2, 10] {
        inv.rules.push(rpdb::Rule {
            family,
            table: 255,
            action: 1,
            protocol: 2,
            ..Default::default()
        });
        inv.rules.push(barrier(family));
    }
    assert_eq!(routes(&inv).unwrap(), [true, true]);
    let rule = barrier(2);
    for changed in [
        rpdb::Rule {
            flags: 0,
            ..rule.clone()
        },
        rpdb::Rule {
            mark: Some(1),
            ..rule.clone()
        },
        rpdb::Rule {
            protocol: 242,
            ..rule.clone()
        },
        rpdb::Rule {
            priority: 0,
            ..rule.clone()
        },
        rpdb::Rule {
            iif: Some("wan".into()),
            ..rule.clone()
        },
        rpdb::Rule {
            unsupported: true,
            ..rule.clone()
        },
    ] {
        let mut bad = inv.clone();
        bad.rules[1] = changed;
        assert!(routes(&bad).is_err());
    }
    inv.rules.push(rule);
    assert!(routes(&inv).is_err());
}
