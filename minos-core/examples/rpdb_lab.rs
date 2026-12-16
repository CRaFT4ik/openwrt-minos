//! Read-only synthetic journal. Current link IDs stand in for saved lab IDs.
//! Never produces a compiler inventory or a plan.
#[cfg(target_os = "linux")]
fn main() -> Result<(), &'static str> {
    use minos_core::{
        rpdb::{observe, Journal},
        transit::Policy,
    };
    use std::io::Read;
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        policy: Policy,
        installed: bool,
    }
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| "input")?;
    if bytes.len() > 65536 {
        return Err("limit");
    }
    let input: Input = serde_json::from_slice(&bytes).map_err(|_| "input")?;
    let inv = observe().map_err(|_| "observe")?;
    let journal = if input.installed {
        Journal::full(&input.policy, &inv.links)
    } else {
        Journal::cold(&input.policy)
    }
    .map_err(|_| "journal")?;
    let report = journal.inspect(&inv).map_err(|_| "conflict")?;
    println!(
        "{}",
        serde_json::json!({"matched":report.matched(),"missing":report.missing().len()})
    );
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1)
}
