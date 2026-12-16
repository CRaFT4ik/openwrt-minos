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
fn explicit_table_required_in_both_families() {
    use serde_json::json;
    let empty = json!({"tables":[],"rules":[],"reserved_bits":0});
    for family in ["v4", "v6"] {
        let mut observed = json!({"v4":empty,"v6":empty,"owned":[],"nft":"absent"});
        observed[family]["rules"] = json!([{"priority":500,"mask":0}]);
        assert!(
            serde_json::from_value::<Inventory>(observed.clone()).is_err(),
            "{family}"
        );
        observed[family]["rules"][0]["table"] = json!(null);
        let inventory = serde_json::from_value::<Inventory>(observed).unwrap();
        assert!(compile(&Policy::default(), &inventory).is_ok());
    }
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

#[test]
fn validate_transparent_policy() {
    for input in [
        r#"{"transparent_port":0}"#,
        r#"{"router_vpn":true}"#,
        r#"{"wan":["wan*"]}"#,
        r#"{"wan":["wan"],"bypass":["wan"]}"#,
    ] {
        let p: Policy = serde_json::from_str(input).unwrap();
        assert!(compile(&p, &Inventory::default()).is_err());
    }
}

#[test]
fn publications_require_unambiguous_endpoints() {
    use serde_json::json;
    let valid = json!({
        "wan": ["wan"],
        "internal": [{"dev":"docker","network":"192.0.2.4","prefix":30}],
        "published": [{
            "wan":"wan","external":"198.51.100.1","port":18444,"transport":"tcp",
            "zone":0,"dev":"docker","server":"192.0.2.6","server_port":18219
        }]
    });
    let accepted = |policy| {
        let p: Policy = serde_json::from_value(policy).unwrap();
        compile(&p, &Inventory::default()).is_ok()
    };
    assert!(accepted(valid.clone()));
    for (field, value) in [
        ("wan", json!("unknown")),
        ("external", json!("192.0.2.5")),
        ("external", json!("2001:db8::1")),
        ("port", json!(0)),
        ("dev", json!("lan")),
        ("server", json!("192.0.2.2")),
        ("server_port", json!(0)),
    ] {
        let mut bad = valid.clone();
        bad["published"][0][field] = value;
        assert!(!accepted(bad), "{field}");
    }
    let mut ambiguous = valid.clone();
    ambiguous["published"]
        .as_array_mut()
        .unwrap()
        .push(valid["published"][0].clone());
    ambiguous["published"][1]["server_port"] = json!(22);
    assert!(!accepted(ambiguous));
}

#[test]
fn switch_delta_is_reversible_and_owned() {
    let on: Policy = serde_json::from_str("{}").unwrap();
    let off: Policy = serde_json::from_str(r#"{"kill_switch":false}"#).unwrap();
    assert!(on.kill_switch && !off.kill_switch);
    let mut inv = Inventory::default();
    let enabled = compile(&on, &inv).unwrap();
    let disabled = compile(&off, &inv).unwrap();
    assert!(!disabled.nft_batch.contains(" guard "));
    inv.owned = enabled.rpdb;
    // After an nft flush never remove the last barrier ahead of commit.
    assert!(compile(&off, &inv).is_err());
    inv.nft = Nft::Owned;
    assert!(compile(&off, &inv).is_err());
    inv.nft = Nft::OwnedGuarded;
    let disable = compile(&off, &inv).unwrap();
    assert_eq!(disable.rpdb.len(), 2);
    for (family, cmd) in ["-4", "-6"].into_iter().zip(&disable.rpdb) {
        assert_eq!(
            cmd.join(" "),
            format!("ip {family} rule del priority 15 prohibit protocol 242")
        );
    }
    inv.owned = disabled.rpdb;
    inv.nft = Nft::Owned;
    assert!(compile(&off, &inv).unwrap().rpdb.is_empty());
    let enable = compile(&on, &inv).unwrap();
    assert_eq!(enable.rpdb, disable.undo);
    assert_eq!(disable.rpdb, enable.undo);
    for (add, del) in enable.rpdb.iter().zip(&disable.rpdb) {
        inv.owned.push(add.clone());
        for state in [Nft::Owned, Nft::Absent, Nft::Foreign] {
            inv.nft = state;
            assert!(compile(&off, &inv).is_err());
        }
        inv.nft = Nft::OwnedGuarded;
        assert_eq!(compile(&off, &inv).unwrap().rpdb, std::slice::from_ref(del));
        inv.owned.pop();
    }
    inv.owned.last_mut().unwrap().push("unknown".into());
    assert!(compile(&off, &inv).is_err());
}
