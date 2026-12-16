fn intent(inv: &Inventory, roles: &[(&str, Role)]) -> Intent {
    Intent {
        assignments: roles
            .iter()
            .map(|(name, role)| Assignment {
                name: name.to_string(),
                role: *role,
                master: inv
                    .links
                    .values()
                    .find(|l| l.name == *name)
                    .and_then(|l| l.master),
                index: inv
                    .links
                    .iter()
                    .find(|(_, l)| l.name == *name)
                    .map_or(0, |(i, _)| *i),
            })
            .collect(),
        policy: transit::Policy::default(),
        verified: Verified {
            fw4_dual_stack: vec![],
            continuous_identity: true,
            privileged_services: true,
            exclusive_marks: true,
            offload_disabled: true,
            native_nat: true,
            loopback_isolated: true,
            listeners: true,
            connected_routes: true,
            docker_ownership: true,
            source_validation: true,
        },
    }
}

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
struct Lab;
impl Controller for Lab {
    fn check(&mut self, b: &str) -> Result<(), Error> {
        nft(&["-cnj", "-f", "-"], b);
        Ok(())
    }
    fn commit(&mut self, b: &str) -> Result<Vec<u8>, Error> {
        Ok(nft(&["-nje", "-f", "-"], b))
    }
    fn readback(&mut self) -> Result<Vec<u8>, Error> {
        Ok(nft(&["-nj", "list", "table", "inet", "minos"], ""))
    }
}
const SCOPE: Scope = Scope {
    boot: [1; 16],
    generation: 1,
};
