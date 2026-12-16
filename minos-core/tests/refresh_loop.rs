//! Real data-plane gate in a fresh loopback-only namespace. Synthetic credentials only.
#![cfg(all(target_os = "linux", debug_assertions))]
use minos_core::{
    import::{preview, Snapshot},
    model::{Fingerprint, NodeSettings},
    store::Store,
    subscription::Approval,
    transit::{Inventory, Policy},
    xray::compile_outbounds,
};
use std::{
    fs,
    io::{BufRead, BufReader},
    os::unix::fs::DirBuilderExt,
    process::{Command, Stdio},
};
#[path = "support/snapshot.rs"]
mod snapshot;

struct Scratch(std::path::PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const IDS: [&str; 7] = ["n1", "n2", "n3", "n4", "n5", "n6", "n7"];

#[test]
#[ignore = "requires unshare -n with only lo up, MINOS_TOOLS, Xray and OpenSSL"]
fn rotated_subscription_requires_a_working_exit() {
    let mut d =
        preview(Snapshot::decode(&serde_json::to_vec(&snapshot::fixture()).unwrap()).unwrap())
            .unwrap()
            .into_candidate()
            .unwrap();
    d.subscriptions[0].filter_mode = 0;
    for node in &mut d.nodes {
        if let NodeSettings::VlessRealityVision(v) = &mut node.settings {
            v.host = format!("{}.invalid", node.id).into();
            v.port = 23441;
            v.sni = "old.invalid".into();
            v.public_key = "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo".into();
            v.fingerprint_override = (node.id == "n6").then_some(Fingerprint::Firefox);
        }
    }
    let path = std::env::temp_dir().join(format!("minos-refresh-loop-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let _cleanup = Scratch(path.clone());
    let mut store = Store::open_for_test(&path).unwrap();
    let original = store.stage(d, 0).unwrap();
    store.confirm(original).unwrap();
    // Reject a bad key first. Then stage the real key, preserving the manual
    // fingerprint on n6, and simulate losing the controller before confirmation.
    for valid in [false, true] {
        let mut child = Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../lab/refresh_loop.py"
            ))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let mut key = String::new();
        output.read_line(&mut key).unwrap();
        assert_eq!(key.trim().len(), 43);
        let key = if valid {
            key.trim()
        } else {
            "Z0FBPTdVqS3e5NQMkTtZfXBDaODiXW0m-Qw8Uo3XR1E"
        };
        let feed=(1..=7).rev().map(|i|format!(
            "vless://12345678-1234-1234-1234-123456789abc@n{i}.invalid:23441?security=reality&type=tcp&encryption=none&flow=xtls-rprx-vision&sni=front.invalid&fp=chrome&pbk={key}&sid=abcd#renamed{i}"
        )).collect::<Vec<_>>().join("\n");
        let current = store.load().unwrap();
        let refresh = store
            .preview_refresh(&current, "sub", feed.as_bytes())
            .unwrap();
        assert_eq!(refresh.changes().rotated, 7);
        let approval = Approval::Reviewed {
            source_verified: true,
            accepted_insecure: &IDS,
            allow_rotation: true,
            allow_removals: false,
            allow_random: false,
        };
        let mut tested = false;
        let result = refresh.stage(&mut store, approval, |candidate| {
            let cfg = compile_outbounds(
                candidate,
                &Policy::default(),
                &Inventory::default(),
                |_| Some("127.0.0.1".parse().unwrap()),
                &IDS,
            )
            .unwrap();
            cfg.write_private(child.stdin.take().unwrap()).unwrap();
            let status = child.wait().unwrap().code();
            assert_eq!(status, Some(if valid { 0 } else { 10 }));
            tested = true;
            status == Some(0)
        });
        assert!(tested);
        if valid {
            let staged = result.unwrap().unwrap();
            assert_eq!(store.load().unwrap().revision, staged);
        } else {
            assert_eq!(result, Err(minos_core::subscription::Error::Preflight));
            assert_eq!(store.load().unwrap().revision, original);
        }
    }
    drop(store);
    assert_eq!(
        Store::open_for_test(&path)
            .unwrap()
            .load()
            .unwrap()
            .revision,
        original
    );
}
