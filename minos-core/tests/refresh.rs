use minos_core::{
    import::{preview as migrate, Snapshot},
    model::*,
    subscription::{preview, Changes},
    transit::{Inventory, Policy},
    xray::compile_outbounds,
};
use serde_json::{json, Value};
#[path = "support/snapshot.rs"]
mod snapshot;

const KEY: &str = "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo";
const IDS: [&str; 7] = ["n1", "n2", "n3", "n4", "n5", "n6", "n7"];

fn imported() -> Document {
    let mut v = snapshot::fixture();
    for row in v["sections"].as_array_mut().unwrap() {
        let id = row["id"].as_str().unwrap().to_owned();
        if IDS.contains(&id.as_str()) {
            for pair in row["options"].as_array_mut().unwrap() {
                match pair[0].as_str().unwrap() {
                    "address" => pair[1] = json!(format!("{id}.invalid")),
                    "reality_publicKey" => pair[1] = json!(KEY),
                    _ => {}
                }
            }
        }
        if id == "sub" {
            for pair in row["options"].as_array_mut().unwrap() {
                if pair[0] == "filter_keyword_mode" {
                    pair[1] = json!("0");
                }
            }
        }
    }
    migrate(Snapshot::decode(&serde_json::to_vec(&v).unwrap()).unwrap())
        .unwrap()
        .into_candidate()
        .unwrap()
}
fn line(i: usize) -> String {
    let fp = if i <= 5 { "chrome" } else { "firefox" };
    format!("vless://12345678-1234-1234-1234-123456789abc@n{i}.invalid:443?security=reality&type=tcp&encryption=none&flow=xtls-rprx-vision&sni=private.invalid&fp={fp}&pbk={KEY}&sid=abcd#private-remark")
}
fn feed() -> String {
    (1..=7).rev().map(line).collect::<Vec<_>>().join("\n")
}
fn vision<'a>(d: &'a mut Document, id: &str) -> &'a mut Vision {
    let n = d.nodes.iter_mut().find(|n| n.id == id).unwrap();
    let NodeSettings::VlessRealityVision(v) = &mut n.settings else {
        panic!()
    };
    v
}
fn compile(d: &Document) -> minos_core::xray::PrivateConfig {
    compile_outbounds(
        d,
        &Policy::default(),
        &Inventory::default(),
        |_| Some("192.0.2.1".parse().unwrap()),
        &IDS,
    )
    .unwrap()
}
fn config(d: &Document) -> Value {
    let mut output = vec![];
    compile(d).write_private(&mut output).unwrap();
    serde_json::from_slice(&output).unwrap()
}
#[test]
fn reorder_and_remarks_do_not_change_any_record() {
    let d = imported();
    let plan = preview(
        &d,
        "sub",
        feed().replace("private-remark", "anything").as_bytes(),
    )
    .unwrap();
    assert_eq!(
        plan.changes(),
        Changes {
            unchanged: 7,
            ..Default::default()
        }
    );
    assert_eq!(plan.candidate().revision, d.revision);
    assert!(config(plan.candidate()) == config(&d));
    let diagnostic = format!(
        "{plan:?}{}",
        serde_json::to_string(&plan.changes()).unwrap()
    );
    for secret in [KEY, "n1", "private", "invalid", "sub", "12345678", "443"] {
        assert!(!diagnostic.contains(secret));
    }
}
#[test]
fn explicit_local_policy_and_ids_survive_authenticated_changes() {
    let mut d = imported();
    let v = vision(&mut d, "n1");
    v.fingerprint_override = Some(Fingerprint::Safari);
    v.timeout_secs = 72;
    let input = feed()
        .replacen("private.invalid", "changed.invalid", 1)
        .replace("fp=chrome", "fp=edge");
    let plan = preview(&d, "sub", input.as_bytes()).unwrap();
    assert_eq!(
        plan.changes(),
        Changes {
            updated: 6,
            unchanged: 1,
            ..Default::default()
        }
    );
    let mut candidate = plan.candidate().clone();
    assert!(d
        .nodes
        .iter()
        .map(|n| &n.id)
        .eq(candidate.nodes.iter().map(|n| &n.id)));
    let v = vision(&mut candidate, "n1");
    assert_eq!(v.timeout_secs, 72);
    assert_eq!(v.fingerprint_override, Some(Fingerprint::Safari));
    assert_eq!(v.fingerprint, Fingerprint::Edge);
    assert!(v.allow_insecure && v.fragment.is_some());
    let json = config(&candidate);
    let streams = json["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|out| &out["streamSettings"]["realitySettings"]);
    assert!(streams.clone().any(|r| r["fingerprint"] == "safari"));
    assert!(streams
        .clone()
        .any(|r| r["serverName"] == "changed.invalid"));
    assert_eq!(
        preview(&candidate, "sub", input.as_bytes())
            .unwrap()
            .changes()
            .unchanged,
        7
    );
}
#[test]
fn changed_identity_cannot_take_a_referenced_id() {
    let mut d = imported();
    d.profiles[0].fallback = Route::Node("n7".into());
    for (from, to) in [
        ("n7.invalid", "other.invalid"),
        (":443", ":8443"),
        ("12345678", "12345679"),
    ] {
        let body = feed().replacen(from, to, 1);
        assert!(preview(&d, "sub", body.as_bytes()).is_err());
    }
    let body = feed().replace("sid=abcd", "sid=00ff");
    let p = preview(&d, "sub", body.as_bytes()).unwrap();
    assert_eq!(p.changes().rotated, 7);
    assert!(matches!(&p.candidate().profiles[0].fallback,Route::Node(n) if n=="n7"));
}
#[test]
fn reject_ties_and_unsupported_owned_nodes() {
    let mut d = imported();
    assert!(preview(&d, "other", feed().as_bytes()).is_err());
    let mut duplicate = d.nodes.iter().find(|n| n.id == "n1").unwrap().clone();
    duplicate.id = "other".into();
    d.nodes.push(duplicate);
    assert!(preview(&d, "sub", feed().as_bytes()).is_err());
    d.nodes.last_mut().unwrap().subscription = None;
    assert!(preview(&d, "sub", feed().as_bytes()).is_err());
    d.nodes.pop();
    vision(&mut d, "n1").noise = true;
    assert!(preview(&d, "sub", feed().as_bytes()).is_err());
    let mut d = imported();
    d.nodes
        .iter_mut()
        .find(|n| matches!(n.settings, NodeSettings::Socks { .. }))
        .unwrap()
        .subscription = Some("sub".into());
    assert!(preview(&d, "sub", feed().as_bytes()).is_err());
}
#[test]
fn reserved_id_grammar_is_specific_to_owned_vision() {
    let source = imported();
    let input = format!("{}\n{}", feed(), line(8));
    let mut d = preview(&source, "sub", input.as_bytes())
        .unwrap()
        .candidate()
        .clone();
    assert_eq!(
        d.nodes.last().unwrap().id,
        format!("r~{:016x}-0000", d.revision)
    );
    d.revision = 15;
    for id in [
        "r~0000000000000000-0000",
        "r~0000000000000010-0000",
        "r~000000000000000F-0000",
        "r~000000000000000f-000A",
        "r~0000000000000001-00+0",
        "r~0000000000000001-00000",
        "r~0000000000000001-000",
        "r~1-0000",
        "r~~0000000000000001-0000",
    ] {
        d.nodes.last_mut().unwrap().id = id.into();
        assert!(d.validate().is_err());
    }
    let id = "r~000000000000000f-00af";
    d.nodes.last_mut().unwrap().id = id.into();
    d.profiles[0].fallback = Route::Node(id.into());
    d.validate().unwrap();
    assert!(compile(&d).node_tag(id).is_some());
    let mut other = d.clone();
    other.listeners[0].id = id.into();
    assert!(other.validate().is_err());
    for owner in [None, Some("absent".to_string())] {
        let mut wrong = d.clone();
        wrong.nodes.last_mut().unwrap().subscription = owner;
        assert!(wrong.validate().is_err());
    }
    d.nodes.last_mut().unwrap().settings = NodeSettings::Socks {
        host: "example.invalid".into(),
        port: 80,
        auth: None,
    };
    assert!(d.validate().is_err());
}
#[test]
fn disabled_and_job_references_protect_removed_nodes() {
    let mut d = imported();
    let extra = format!("{}\n{}", feed(), line(8));
    let p = preview(&d, "sub", extra.as_bytes()).unwrap();
    d = p.candidate().clone();
    let id = d.nodes.last().unwrap().id.clone();
    assert!(!vision(&mut d, &id).allow_insecure);
    let pruned = preview(&d, "sub", feed().as_bytes()).unwrap();
    assert_eq!(pruned.changes().removed, 1);
    let again = preview(pruned.candidate(), "sub", extra.as_bytes()).unwrap();
    assert_ne!(again.candidate().nodes.last().unwrap().id, id);
    for kind in 0..6 {
        let mut old = d.clone();
        let route = Route::Node(id.clone());
        match kind {
            0 => {
                old.listeners[0].enabled = false;
                old.listeners[0].route = route;
            }
            1 => {
                old.profiles[0].bindings[0].enabled = false;
                old.profiles[0].bindings[0].route = route;
            }
            2 => {
                old.dns[0].resolver = Resolver::TunnelTcp {
                    upstream: "192.0.2.1:53".parse().unwrap(),
                    node: id.clone(),
                }
            }
            3 => {
                old.dns[0].resolver = Resolver::Doh {
                    endpoint: "https://dns.invalid/".into(),
                    route,
                }
            }
            4 => old.subscriptions[0].schedule.route = route,
            _ => old.updates[0].schedule.route = route,
        }
        old.validate().unwrap();
        assert!(preview(&old, "sub", feed().as_bytes()).is_err());
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "isolated unshare -n with MINOS_TOOLS"]
fn real_xray_refresh() {
    use std::{
        path::PathBuf,
        process::{Command, Stdio},
    };
    let mut d = imported();
    vision(&mut d, "n1").fingerprint_override = Some(Fingerprint::Safari);
    let body = feed()
        .replace("private.invalid", "updated.invalid")
        .replace("sid=abcd", "sid=01af");
    let plan = preview(&d, "sub", body.as_bytes()).unwrap();
    let xray = PathBuf::from(std::env::var_os("MINOS_TOOLS").unwrap()).join("xray-dist/xray");
    let mut child = Command::new("/usr/bin/timeout")
        .arg("8")
        .arg(xray)
        .args(["run", "-config", "stdin:", "-test"])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    compile(plan.candidate())
        .write_private(child.stdin.take().unwrap())
        .unwrap();
    assert!(child.wait().unwrap().success());
}

#[cfg(all(target_os = "linux", debug_assertions))]
mod staging {
    use super::*;
    use minos_core::{store::Store, subscription::Approval};
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, MetadataExt},
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(1);
            let root = PathBuf::from(format!(
                "/tmp/minos-refresh-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            Self(root)
        }
        fn init(&self, d: Document) -> Store {
            let mut store = Store::open_for_test(&self.0).unwrap();
            let revision = store.stage(d, 0).unwrap();
            store.confirm(revision).unwrap();
            store
        }
        fn files(&self) -> Vec<(u64, u64, i64, i64)> {
            let mut out: Vec<_> = fs::read_dir(&self.0)
                .unwrap()
                .map(|e| {
                    let m = e.unwrap().metadata().unwrap();
                    (m.ino(), m.len(), m.mtime(), m.mtime_nsec())
                })
                .collect();
            out.sort_unstable();
            out
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn review() -> Approval<'static> {
        Approval::Reviewed {
            source_verified: true,
            accepted_insecure: &IDS,
            allow_rotation: false,
            allow_random: false,
            allow_removals: false,
        }
    }
    fn auto() -> Approval<'static> {
        Approval::Automatic {
            source_verified: true,
            accepted_insecure: &IDS,
        }
    }
    fn with_extra(id: &str, manual: bool) -> Document {
        let d = imported();
        let body = format!("{}\n{}", feed(), line(8));
        let mut d = preview(&d, "sub", body.as_bytes())
            .unwrap()
            .candidate()
            .clone();
        let n = d.nodes.last_mut().unwrap();
        n.id = id.into();
        if manual {
            n.subscription = None;
        }
        d.validate().unwrap();
        d
    }
    #[test]
    fn ordinary_stage_cannot_issue_or_resurrect_reserved_ids() {
        let root = Temp::new();
        let mut store = Store::open_for_test(&root.0).unwrap();
        let before = root.files();
        for manual in [true, false] {
            for generation in [1, 3, u64::MAX - 1, u64::MAX] {
                let mut forged = with_extra("extra", manual);
                forged.nodes.last_mut().unwrap().id = format!("r~{generation:016x}-0000");
                assert!(store.stage(forged, 0).is_err());
                assert_eq!(root.files(), before);
            }
        }
        let r = store.stage(imported(), 0).unwrap();
        store.confirm(r).unwrap();
        let d = store.load().unwrap();
        let body = format!("{}\n{}", feed(), line(8).replace("n8.invalid", "192.0.2.1"));
        let p = store.preview_refresh(&d, "sub", body.as_bytes()).unwrap();
        let r = p.stage(&mut store, review(), |_| true).unwrap().unwrap();
        store.confirm(r).unwrap();
        let mut edited = store.load().unwrap();
        let id = edited.nodes.last().unwrap().id.clone();
        for host in ["substitute.invalid", "::ffff:192.0.2.1"] {
            let mut substituted = edited.clone();
            vision(&mut substituted, &id).host = host.into();
            substituted.validate().unwrap();
            assert!(store.stage(substituted, r).is_err());
        }
        let mut reassigned = edited.clone();
        let mut other = reassigned.subscriptions[0].clone();
        other.id = "other".into();
        other.url = "https://other.invalid/private".into();
        reassigned.subscriptions.push(other);
        reassigned.nodes.last_mut().unwrap().subscription = Some("other".into());
        reassigned.validate().unwrap();
        assert!(store.stage(reassigned, r).is_err());
        vision(&mut edited, &id).timeout_secs = 75;
        let r = store.stage(edited.clone(), r).unwrap();
        store.confirm(r).unwrap();
        let r = store.stage(imported(), r).unwrap();
        store.confirm(r).unwrap();
        drop(store);
        let mut store = Store::open_for_test(&root.0).unwrap();
        assert!(store.stage(edited, r).is_err());
    }
    #[test]
    fn old_names_are_ordinary_even_in_discarded_slots() {
        for manual in [true, false] {
            for pending in [true, false] {
                let root = Temp::new();
                let old = with_extra("r0000000000000003-0000", manual);
                let mut store = root.init(if pending {
                    with_extra("rffffffffffffffff-ffff", manual)
                } else {
                    old.clone()
                });
                let r = store
                    .stage(if pending { old } else { imported() }, 1)
                    .unwrap();
                assert_eq!(r, 2);
                if !pending {
                    // Simulate a cut after confirmation, before slot cleanup.
                    let obsolete = root.0.join("generation-b");
                    let prior = fs::read(&obsolete).unwrap();
                    store.confirm(r).unwrap();
                    use std::io::Write;
                    use std::os::unix::fs::OpenOptionsExt;
                    fs::OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .mode(0o600)
                        .open(obsolete)
                        .unwrap()
                        .write_all(&prior)
                        .unwrap();
                }
                drop(store);
                let mut store = Store::open_for_test(&root.0).unwrap();
                let d = store.load().unwrap();
                assert_eq!(d.revision, if pending { 1 } else { 2 });
                let mut input = format!("{}\n{}", feed(), line(9));
                if pending && !manual {
                    input.push_str(&format!("\n{}", line(8)));
                }
                let p = store.preview_refresh(&d, "sub", input.as_bytes()).unwrap();
                let r = p.stage(&mut store, review(), |_| true).unwrap().unwrap();
                assert_eq!(r, 3);
                store.confirm(r).unwrap();
                let after = store.load().unwrap();
                assert_eq!(after.nodes.last().unwrap().id, "r~0000000000000003-0000");
                let r = store.stage(imported(), r).unwrap();
                store.confirm(r).unwrap();
            }
        }
    }
    fn changed() -> String {
        feed().replace("private.invalid", "new.invalid")
    }
    #[test]
    fn no_stage_on_check_only_unchanged_pending_preflight_or_unapproved() {
        let root = Temp::new();
        let mut store = root.init(imported());
        let before = root.files();
        let d = store.load().unwrap();
        assert_eq!(
            preview(&d, "sub", feed().as_bytes()).unwrap().stage(
                &mut store,
                review(),
                |_| panic!()
            ),
            Ok(None)
        );
        let input = changed();
        let plan = || preview(&d, "sub", input.as_bytes()).unwrap();
        assert_eq!(
            plan().stage(&mut store, Approval::CheckOnly, |_| panic!()),
            Ok(None)
        );
        assert_eq!(
            plan().stage(&mut store, review(), |_| false),
            Err(minos_core::subscription::Error::Preflight)
        );
        assert!(plan().stage(&mut store, auto(), |_| true).is_err());
        for (source_verified, accepted_insecure) in
            [(false, &IDS[..]), (true, &[][..]), (true, &["wrong"][..])]
        {
            let grant = Approval::Reviewed {
                source_verified,
                accepted_insecure,
                allow_rotation: true,
                allow_random: true,
                allow_removals: true,
            };
            assert!(plan().stage(&mut store, grant, |_| true).is_err());
        }
        assert_eq!(root.files(), before);
        let mut pending = d.clone();
        pending.kill_switch = false;
        let r = store.stage(pending, d.revision).unwrap();
        let pending = store.load().unwrap();
        let saved = root.files();
        assert!(preview(&pending, "sub", input.as_bytes())
            .unwrap()
            .stage(&mut store, review(), |_| true)
            .is_err());
        assert_eq!(root.files(), saved);
        assert_eq!(store.load().unwrap().revision, r);
        store.rollback(r).unwrap();
    }
    #[test]
    fn exact_private_source_binds_even_same_revision() {
        let a = Temp::new();
        let b = Temp::new();
        let mut first = a.init(imported());
        let d = first.load().unwrap();
        let mut altered = imported();
        altered.subscriptions[0].hwid = Some("other-private-header".into());
        let mut second = b.init(altered);
        let before = b.files();
        let body = changed();
        let p = || preview(&d, "sub", body.as_bytes()).unwrap();
        assert!(p().stage(&mut second, review(), |_| panic!()).is_err());
        assert_eq!(b.files(), before);
        let mut unrelated = d.clone();
        unrelated.start_delay_secs += 1;
        let next = first.stage(unrelated, d.revision).unwrap();
        first.confirm(next).unwrap();
        let before = a.files();
        assert!(p().stage(&mut first, review(), |_| panic!()).is_err());
        assert_eq!(a.files(), before);
    }
    #[test]
    fn approved_staging_and_recovery_with_unrecycled_additions() {
        let root = Temp::new();
        let mut store = root.init(imported());
        let d = store.load().unwrap();
        let input = format!("{}\n{}", feed(), line(8));
        let plan = preview(&d, "sub", input.as_bytes()).unwrap();
        let id = plan.candidate().nodes.last().unwrap().id.clone();
        let staged = plan
            .stage(&mut store, review(), |c| {
                assert_eq!(c.revision, d.revision + 1);
                assert!(compile(c).node_tag(&id).is_some());
                true
            })
            .unwrap()
            .unwrap();
        assert_eq!(store.load().unwrap().revision, staged);
        drop(store);
        let mut store = Store::open_for_test(&root.0).unwrap();
        assert_eq!(store.load().unwrap().revision, d.revision);
        let p = store.preview_refresh(&d, "sub", input.as_bytes()).unwrap();
        assert_ne!(p.candidate().nodes.last().unwrap().id, id);
        let fresh = p.stage(&mut store, review(), |_| true).unwrap().unwrap();
        assert!(fresh > staged);
        store.confirm(fresh).unwrap();
        let d = store.load().unwrap();
        let unchanged = preview(&d, "sub", input.as_bytes()).unwrap();
        assert_eq!(unchanged.stage(&mut store, review(), |_| false), Ok(None));
        let removed = preview(&d, "sub", feed().as_bytes()).unwrap();
        assert!(removed.stage(&mut store, review(), |_| true).is_err());
        let r = preview(&d, "sub", feed().as_bytes())
            .unwrap()
            .stage(
                &mut store,
                Approval::Reviewed {
                    source_verified: true,
                    accepted_insecure: &IDS,
                    allow_rotation: false,
                    allow_random: false,
                    allow_removals: true,
                },
                |_| true,
            )
            .unwrap()
            .unwrap();
        store.rollback(r).unwrap();
    }
    #[test]
    fn automatic_cannot_approve_rotation_or_new_randomization() {
        let root = Temp::new();
        let mut d = imported();
        d.subscriptions[0].schedule.automatic = true;
        let mut store = root.init(d);
        let d = store.load().unwrap();
        for input in [
            feed().replace(KEY, "3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"),
            feed().replace("sid=abcd", "sid=00ff"),
            feed().replace("fp=chrome", "fp=randomized"),
        ] {
            let plan = || preview(&d, "sub", input.as_bytes()).unwrap();
            assert!(plan().stage(&mut store, auto(), |_| true).is_err());
            assert!(plan().stage(&mut store, review(), |_| true).is_err());
        }
        let r = preview(&d, "sub", changed().as_bytes())
            .unwrap()
            .stage(&mut store, auto(), |_| true)
            .unwrap()
            .unwrap();
        assert_eq!(r, 2);
        store.confirm(r).unwrap();
        let d = store.load().unwrap();
        let change = feed()
            .replace(KEY, "3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08")
            .replace("fp=chrome", "fp=random");
        let p = preview(&d, "sub", change.as_bytes()).unwrap();
        assert_eq!(p.changes().rotated, 7);
        assert_eq!(p.changes().randomized, 5);
        assert!(p
            .stage(
                &mut store,
                Approval::Reviewed {
                    source_verified: true,
                    accepted_insecure: &IDS,
                    allow_rotation: true,
                    allow_random: true,
                    allow_removals: false
                },
                |_| true
            )
            .unwrap()
            .is_some());
    }
}

#[test]
fn other_subscriptions_and_manual_records_keep_private_settings() {
    let mut d = imported();
    let mut other = d.subscriptions[0].clone();
    other.id = "other".into();
    other.url = "https://other.invalid/private".into();
    d.subscriptions.push(other);
    let template = d.nodes.iter().find(|n| n.id == "n1").unwrap().clone();
    for (name, owner) in [("manual", None), ("separate", Some("other".to_string()))] {
        let mut n = template.clone();
        n.id = name.into();
        n.subscription = owner;
        if let NodeSettings::VlessRealityVision(v) = &mut n.settings {
            v.host = format!("{name}.invalid").into();
            v.allow_insecure = false;
            v.fingerprint_override = Some(Fingerprint::Safari);
        }
        d.nodes.push(n);
    }
    let body = feed().replace("private.invalid", "updated.invalid");
    let plan = preview(&d, "sub", body.as_bytes()).unwrap();
    let before = config(&d);
    let after = config(plan.candidate());
    let last = before["outbounds"].as_array().unwrap().len() - 2;
    for index in last..last + 2 {
        assert!(before["outbounds"][index] == after["outbounds"][index]);
    }
    let steal = body.replace("n1.invalid", "separate.invalid");
    assert!(preview(&d, "sub", steal.as_bytes()).is_err());
}
#[test]
fn canonical_ipv6_and_dns_spelling_never_skip_endpoint_checks() {
    let mut d = imported();
    vision(&mut d, "n1").host = "2001:DB8:0::1".into();
    let input = feed()
        .replace("n1.invalid", "[2001:db8::1]")
        .replace("n2.invalid", "N2.INVALID")
        .replace("9abc", "9ABC");
    assert_eq!(
        preview(&d, "sub", input.as_bytes())
            .unwrap()
            .changes()
            .unchanged,
        7
    );
    vision(&mut d, "n1").host = "::ffff:192.0.2.1".into();
    let mapped = feed().replace("n1.invalid", "192.0.2.1");
    assert!(preview(&d, "sub", mapped.as_bytes()).is_err());
}
