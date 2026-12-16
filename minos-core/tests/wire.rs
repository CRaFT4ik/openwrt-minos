#![cfg(target_os = "linux")]
use minos_core::{
    firewall::{Controller, Error, Receipt, RetirementController, Scope},
    transit::{compile, Inventory, Policy},
};
use std::process::Command;

fn nft(args: &[&str], input: &str) -> Vec<u8> {
    use std::{io::Write, process::Stdio};
    let mut child = Command::new("nft")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{input}");
    out.stdout
}
fn apply(input: &str) {
    nft(&["-f", "-"], input);
}
fn ip(args: &str) {
    assert!(Command::new("ip")
        .args(args.split_whitespace())
        .status()
        .unwrap()
        .success());
}
#[derive(Default)]
struct Lab {
    barrier: bool,
    mutate: bool,
    stale: bool,
    previous: Vec<u8>,
    fixture: bool,
}
impl Lab {
    // Exercise numeric iif and anonymous sets before the bound compiler lands.
    fn batch(&self, b: &str) -> String {
        if self.fixture {
            // SAFETY: the name is a static NUL-terminated interface name.
            let id = unsafe { libc::if_nametoindex(c"br-test".as_ptr()) };
            assert_ne!(id, 0);
            b.replace("iifname \"br-test\"",&format!("iifname \"br-test\" meta iif {} meta l4proto {{tcp, udp}} th dport {{443,853}}",id))
        } else {
            b.into()
        }
    }
}
impl Controller for Lab {
    fn check(&mut self, b: &str) -> Result<(), Error> {
        nft(&["-cnj", "-f", "-"], &self.batch(b));
        Ok(())
    }
    fn commit(&mut self, b: &str) -> Result<Vec<u8>, Error> {
        Ok(nft(&["-nje", "-f", "-"], &self.batch(b)))
    }
    fn readback(&mut self) -> Result<Vec<u8>, Error> {
        let out = nft(&["-nj", "list", "table", "inet", "minos"], "");
        if self.mutate {
            apply("create table inet drift");
        }
        if self.stale {
            return Ok(self.previous.clone());
        }
        self.previous = out.clone();
        Ok(out)
    }
}
impl RetirementController for Lab {
    fn verify_independent_barrier(&mut self) -> Result<(), Error> {
        self.barrier.then_some(()).ok_or(Error::Conflict)
    }
}
const SCOPE: Scope = Scope {
    boot: [1; 16],
    generation: 1,
};

#[test]
#[ignore = "disposable namespace only"]
fn kernel_wire() {
    assert_eq!(std::env::var("MINOS_WIRE_LAB").as_deref(), Ok("isolated"));
    let mut policy = Policy::default();
    policy.bypass.push("br-test".into());
    let plan = compile(&policy, &Inventory::default()).unwrap();
    let mut lab = Lab::default();
    for mode in ["drift", "stale", "normal"] {
        lab.mutate = mode == "drift";
        lab.stale = mode == "stale";
        let result = Receipt::install_with_retirement(&plan, SCOPE, &mut lab);
        assert_eq!(result.is_ok(), mode == "normal");
        apply("delete table inet minos");
    }
    ip("link add br-test type bridge");
    lab.fixture = true;
    let (r, proof) = Receipt::install_with_retirement(&plan, SCOPE, &mut lab).unwrap();
    let saved = r.bytes();
    Receipt::reopen(&saved, SCOPE, &lab.readback().unwrap()).unwrap();
    let verify = |l: &mut Lab| Receipt::verify_retirement(&proof, &saved, SCOPE, l);
    assert_eq!(verify(&mut lab), Err(Error::Conflict));
    lab.barrier = true;
    verify(&mut lab).unwrap();
    assert!(Receipt::verify_retirement(&proof, &[1; 32], SCOPE, &mut lab).is_err());
    assert!(Receipt::verify_retirement(
        &proof,
        &saved,
        Scope {
            generation: 2,
            ..SCOPE
        },
        &mut lab
    )
    .is_err());
    apply("table inet other { chain pre { tcp dport {443, 853} accept; }\n counter c {}\n}");
    ip("link set br-test name renamed");
    for action in ["link add br-test type bridge", "link del renamed"] {
        ip(action);
        assert!(Receipt::reopen(&saved, SCOPE, &lab.readback().unwrap()).is_err());
        verify(&mut lab).unwrap();
    }
    for (add, undo) in [
        ("add counter inet minos x", "delete counter inet minos x"),
        (
            "add set inet minos x { type ipv4_addr; }",
            "delete set inet minos x",
        ),
        (
            "add chain inet minos pre { policy drop; }",
            "add chain inet minos pre { policy accept; }",
        ),
        (
            "add table inet minos { flags dormant; }",
            "add table inet minos",
        ),
    ] {
        apply(add);
        assert!(verify(&mut lab).is_err(), "{add}");
        apply(undo);
        verify(&mut lab).unwrap();
    }
    let listing: serde_json::Value = serde_json::from_slice(&lab.readback().unwrap()).unwrap();
    let rules = listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.get("rule"))
        .filter(|v| v["chain"] == "pre")
        .collect::<Vec<_>>();
    apply(&format!(
        "replace rule inet minos pre handle {} drop",
        rules[0]["handle"]
    ));
    assert!(verify(&mut lab).is_err());
    apply("delete table inet other\ndelete table inet minos\ndelete table inet drift");
    ip("link del br-test");
}
