//! For the disposable ARM guest with the synthetic 38-section configuration.
#![cfg(target_os = "linux")]
use minos_core::{
    import::migration::adoption::{Bridges, Choices, Consent, Dns, Error, Proposal},
    model::Health,
};
use std::{io::Write, path::Path, time::Duration};

fn choices(bridges: Bridges) -> Choices {
    Choices {
        dns: Dns::Original,
        bridges,
        health: Some(Health {
            enabled: true,
            interval_secs: 60,
            timeout_secs: 5,
            probe: Some("https://health.invalid/check".into()),
        }),
    }
}

fn consent(wider: bool) -> Consent {
    Consent {
        reviewed: true,
        wider,
        exposure: true,
    }
}

#[test]
#[ignore = "requires packaged PassWall2 and an external fixture change in an isolated guest"]
fn recheck_the_private_source_before_handoff() {
    let before = std::fs::read("/etc/config/passwall2").unwrap();
    assert!(before == include_bytes!("../../lab/fixtures/shape/shape.uci").as_slice());
    let proposed = Proposal::capture(choices(Bridges::Effective)).unwrap();
    let s = proposed.summary();
    assert_eq!(
        (
            s.sections,
            s.nodes,
            s.profiles,
            s.rules,
            s.acls,
            s.subscriptions
        ),
        (38, 8, 2, 11, 5, 1)
    );
    assert_eq!((s.saved_full, s.effective_full, s.widened), (1, 2, 1));
    assert!(s.wildcard6);
    assert!(matches!(
        proposed.confirm(consent(false)),
        Err(Error::Consent)
    ));
    let approved = Proposal::capture(choices(Bridges::Effective)).unwrap();
    assert!(approved.confirm(consent(true)).is_ok());
    let saved = Proposal::capture(choices(Bridges::Saved)).unwrap();
    assert_eq!(saved.summary().widened, 0);
    assert!(saved.confirm(consent(false)).is_ok());
    let stale = Proposal::capture(choices(Bridges::Effective)).unwrap();
    assert!(std::fs::read("/etc/config/passwall2").unwrap() == before);
    println!("ADOPTION_READY");
    std::io::stdout().flush().unwrap();
    for _ in 0..150 {
        if Path::new("/tmp/shape-changed").exists() {
            assert!(matches!(stale.confirm(consent(true)), Err(Error::Changed)));
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("fixture change not observed");
}
