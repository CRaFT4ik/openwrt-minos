use minos_core::transit::{
    compile, compile_with_capture,
    dns::{Capture, Mode},
    Inventory, Policy,
};
use serde_json::json;

fn policy() -> Policy {
    serde_json::from_value(json!({
        "wan":["wan"], "bypass":["trusted"], "internal":[
           {"dev":"lan","network":"192.0.2.0","prefix":28},
           {"dev":"trusted","network":"192.0.2.16","prefix":28}
        ]
    }))
    .unwrap()
}

fn forced(names: &[&str]) -> Capture {
    Capture {
        ingress: names.iter().map(|s| s.to_string()).collect(),
        mode: Mode::Forced,
        block_853: true,
    }
}

#[test]
fn rejects_ambiguous_or_excluded_ingress() {
    let mut p = policy();
    for names in [
        vec![],
        vec!["wan"],
        vec!["trusted"],
        vec!["lo"],
        vec!["lan", "lan"],
        vec!["lan", "unknown"],
        vec!["*"],
    ] {
        assert!(compile_with_capture(&p, &Inventory::default(), &forced(&names)).is_err());
    }
    p.internal[1].network = "192.0.2.8".parse().unwrap();
    p.internal[1].prefix = 29;
    assert!(compile_with_capture(&p, &Inventory::default(), &forced(&["lan"])).is_err());
}

#[test]
fn capture_leaves_routes_alone_and_disabled_is_inert() {
    let p = policy();
    let inv = Inventory::default();
    let base = compile(&p, &inv).unwrap();
    let mut c = forced(&["lan"]);
    let active = compile_with_capture(&p, &inv, &c).unwrap();
    assert_eq!(base.rpdb, active.rpdb);
    assert_eq!(base.undo, active.undo);
    assert_ne!(base.nft_batch, active.nft_batch);
    c.mode = Mode::Disabled;
    c.block_853 = false;
    assert_eq!(
        base.nft_batch,
        compile_with_capture(&p, &inv, &c).unwrap().nft_batch
    );
}
