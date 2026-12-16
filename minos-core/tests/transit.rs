use minos_core::transit::*;

#[test]
fn incomplete_inventory_rejected() {
    let bad = r#"{"v4":{},"v6":{},"nft":"absent","owned":[]}"#;
    assert!(serde_json::from_str::<Inventory>(bad).is_err());
    let inv = Inventory {
        nft: Nft::Foreign,
        ..Inventory::default()
    };
    assert!(compile(&Policy::default(), &inv).is_err());
}

#[test]
fn reject_ambiguous_routes() {
    for (network, prefix) in [
        ("0.0.0.0", 0),
        ("::", 0),
        ("2001:db8::1", 64),
        ("192.0.2.1", 30),
    ] {
        let p = Policy {
            internal: vec![Link {
                dev: "lan".into(),
                network: network.parse().unwrap(),
                prefix,
            }],
            ..Policy::default()
        };
        assert!(compile(&p, &Inventory::default()).is_err());
    }
}

#[test]
fn invalid_interface() {
    for name in [
        "lo",
        "",
        "br-guest*",
        "lan\nflush ruleset",
        "a123456789012345",
        "a\"",
    ] {
        let p = Policy {
            bypass: vec![name.into()],
            ..Policy::default()
        };
        assert!(compile(&p, &Inventory::default()).is_err());
    }
}

#[test]
fn overlapping_marks() {
    let mut p = Policy::default();
    p.socket = p.intercept;
    assert!(compile(&p, &Inventory::default()).is_err());
}

#[test]
fn foreign_rule_conflict() {
    for family in [Family::V4, Family::V6] {
        for (priority, table, mask) in [
            (12, None, 0),
            (500, Some(21001), 0),
            (300, None, Policy::default().trusted),
        ] {
            let rule = Rule {
                priority,
                table,
                mask,
            };
            let mut inv = Inventory::default();
            inv.family_mut(family).rules.push(rule);
            assert!(compile(&Policy::default(), &inv).is_err());
        }
        let mut inv = Inventory::default();
        inv.family_mut(family).tables.push(21002);
        assert!(compile(&Policy::default(), &inv).is_err());
    }
}

#[test]
fn unrelated_bits_preserved() {
    let p = Policy::default();
    assert_eq!(p.clear_owned(0xffffffff), 0xf8ffffff);
    assert_eq!(p.clear_owned(0x80000010), 0x80000010);
}

#[test]
fn exact_replay_only() {
    let mut inv = Inventory::default();
    let p = Policy::default();
    inv.owned = compile(&p, &inv).unwrap().rpdb;
    assert!(!inv.owned.is_empty());
    assert!(compile(&p, &inv).unwrap().rpdb.is_empty());
    inv.owned[0].push("extra".into());
    assert!(compile(&p, &inv).is_err());
}
