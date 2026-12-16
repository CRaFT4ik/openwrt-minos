use minos_core::{
    draft::{Draft, DraftError::*},
    model::Document,
};
use serde_json::{json, to_value, Value};

fn request(patch: Value) -> Vec<u8> {
    json!({"version":1,"base_revision":"0","patch":patch})
        .to_string()
        .into_bytes()
}
fn approval(review: &Value) -> Value {
    json!({"version":1,"base_revision":review["base_revision"],"edit_id":review["edit_id"],"acknowledge_disarm":true})
}

#[test]
fn independent_flags_and_masked_review() {
    for bits in 0..8 {
        let (client, router, kill) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
        let mut active = Document {
            client_vpn: !client,
            router_vpn: !router,
            kill_switch: !kill,
            ..Document::default()
        };
        active.listeners[0].auth = Some(minos_core::model::Auth {
            username: "private".into(),
            password: "hidden".into(),
        });
        let before = to_value(&active).unwrap();
        let mut draft = Draft::default();
        let patch = json!({"client_vpn":client,"router_vpn":router,"kill_switch":kill});
        let review = to_value(draft.review(&active, &request(patch.clone())).unwrap()).unwrap();
        let mut confirm = approval(&review);
        let warnings = if kill {
            confirm
                .as_object_mut()
                .unwrap()
                .remove("acknowledge_disarm");
            json!([])
        } else {
            json!(["disarm_kill_switch"])
        };
        assert_eq!(
            review,
            json!({"version":1,"base_revision":"0","edit_id":confirm["edit_id"],"changes":patch,"warnings":warnings})
        );
        assert_eq!(review["edit_id"].as_str().unwrap().len(), 32);
        let candidate = draft
            .prepare(&active, confirm.to_string().as_bytes())
            .unwrap();
        let mut expected = before.clone();
        for field in ["client_vpn", "router_vpn", "kill_switch"] {
            expected[field] = patch[field].clone();
        }
        assert_eq!(to_value(candidate).unwrap(), expected);
        assert_eq!(to_value(active).unwrap(), before);
    }
}

#[test]
fn disarm_requires_fresh_specific_approval() {
    let active = Document::default();
    let mut draft = Draft::default();
    let disarm = request(json!({"kill_switch":false,"router_vpn":false}));
    for ack in [
        None,
        Some(json!(false)),
        Some(Value::Null),
        Some(json!("true")),
    ] {
        let review = to_value(draft.review(&active, &disarm).unwrap()).unwrap();
        assert_eq!(review["changes"], json!({"kill_switch":false}));
        let mut confirm = approval(&review);
        confirm
            .as_object_mut()
            .unwrap()
            .remove("acknowledge_disarm");
        if let Some(value) = ack {
            confirm["acknowledge_disarm"] = value;
        }
        assert!(draft
            .prepare(&active, confirm.to_string().as_bytes())
            .is_err());
    }
    let old = approval(&to_value(draft.review(&active, &disarm).unwrap()).unwrap()).to_string();
    draft
        .review(
            &active,
            &request(json!({"kill_switch":false,"router_vpn":true})),
        )
        .unwrap();
    draft.review(&active, &disarm).unwrap();
    assert_eq!(
        draft.prepare(&active, old.as_bytes()).unwrap_err(),
        ExpiredEdit
    );
    let mut other = Draft::default();
    other.review(&active, &disarm).unwrap();
    assert_eq!(
        other.prepare(&active, old.as_bytes()).unwrap_err(),
        ExpiredEdit
    );
    let fresh = approval(&to_value(draft.review(&active, &disarm).unwrap()).unwrap()).to_string();
    let candidate = draft.prepare(&active, fresh.as_bytes()).unwrap();
    assert!(candidate.client_vpn && !candidate.router_vpn && !candidate.kill_switch);
    assert_eq!(
        draft.prepare(&active, fresh.as_bytes()).unwrap_err(),
        ExpiredEdit
    );
}

#[test]
fn stale_and_large_revisions() {
    let mut active = Document {
        revision: u64::MAX,
        ..Document::default()
    };
    let mut draft = Draft::default();
    assert_eq!(
        draft
            .review(&active, &request(json!({"kill_switch":false})))
            .unwrap_err(),
        Conflict
    );
    let review=to_value(draft.review(&active,br#"{"version":1,"base_revision":"18446744073709551615","patch":{"kill_switch":false}}"#).unwrap()).unwrap();
    assert_eq!(review["base_revision"], "18446744073709551615");
    active.revision -= 1;
    assert_eq!(
        draft
            .prepare(&active, approval(&review).to_string().as_bytes())
            .unwrap_err(),
        Conflict
    );
}

#[test]
fn strict_wire_format_and_invalidated_edits() {
    let active = Document::default();
    let mut draft = Draft::default();
    for invalid in [
        r#"[1,"0",{"kill_switch":false}]"#,
        r#"{"version":1,"base_revision":"0","patch":[false,true,false]}"#,
        r#"{"version":1,"base_revision":"0","patch":{"kill_switch":true,"kill_switch":false}}"#,
        r#"{"version":1,"base_revision":"0","base_revision":"0","patch":{"kill_switch":false}}"#,
        r#"{"version":2,"base_revision":"0","patch":{"kill_switch":false}}"#,
        r#"{"version":1,"base_revision":0,"patch":{"kill_switch":false}}"#,
        r#"{"version":1,"base_revision":"00","patch":{"kill_switch":false}}"#,
        r#"{"version":1,"base_revision":"+0","patch":{"kill_switch":false}}"#,
        r#"{"version":1,"base_revision":"18446744073709551616","patch":{"kill_switch":false}}"#,
        r#"{"version":1,"base_revision":"0","patch":{"kill_switch":false},"extra":1}"#,
        r#"{"version":1,"base_revision":"0","patch":{"kill_switch":false}}{}"#,
    ] {
        assert_eq!(
            draft.review(&active, invalid.as_bytes()).unwrap_err(),
            Malformed
        );
    }
    for patch in [
        json!({}),
        json!({"client_vpn":true}),
        json!({"client_vpn":null,"kill_switch":false}),
        json!({"kill_switch":0}),
        json!({"kill_switch":"false"}),
        json!({"nodes":[],"kill_switch":false}),
    ] {
        let old = approval(
            &to_value(
                draft
                    .review(&active, &request(json!({"kill_switch":false})))
                    .unwrap(),
            )
            .unwrap(),
        );
        assert!(draft.review(&active, &request(patch)).is_err());
        assert_eq!(
            draft
                .prepare(&active, old.to_string().as_bytes())
                .unwrap_err(),
            ExpiredEdit
        );
    }
}

#[test]
fn approval_cannot_supply_a_new_patch_or_rebind_to_a_new_revision() {
    let active = Document::default();
    let mut draft = Draft::default();
    let patch = request(json!({"kill_switch":false}));
    for extra in [
        json!({"patch":{"client_vpn":false}}),
        json!({"version":2}),
        json!({"base_revision":"00"}),
        json!({"edit_id":null}),
    ] {
        let mut confirm = approval(&to_value(draft.review(&active, &patch).unwrap()).unwrap());
        confirm
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        assert_eq!(
            draft
                .prepare(&active, confirm.to_string().as_bytes())
                .unwrap_err(),
            Malformed
        );
    }
    let mut confirm = approval(&to_value(draft.review(&active, &patch).unwrap()).unwrap());
    confirm["base_revision"] = json!("1");
    let newer = Document {
        revision: 1,
        ..active
    };
    assert_eq!(
        draft
            .prepare(&newer, confirm.to_string().as_bytes())
            .unwrap_err(),
        ExpiredEdit
    );
}
