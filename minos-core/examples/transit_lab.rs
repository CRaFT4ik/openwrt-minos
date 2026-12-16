use minos_core::transit::{
    acl::Ordered, compile, compile_with_acl, compile_with_capture, dns::Capture, Inventory, Policy,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    policy: Policy,
    observed: Inventory,
    capture: Option<Capture>,
    acl: Option<Ordered>,
}

fn main() -> Result<(), String> {
    let input: Request =
        serde_json::from_reader(std::io::stdin().lock()).map_err(|e| e.to_string())?;
    let plan = match (input.acl, input.capture) {
        (Some(a), c) => compile_with_acl(&input.policy, &input.observed, c.as_ref(), &a),
        (None, Some(c)) => compile_with_capture(&input.policy, &input.observed, &c),
        (None, None) => compile(&input.policy, &input.observed),
    }
    .map_err(|e| format!("{e:?}"))?;
    serde_json::to_writer(std::io::stdout().lock(), &plan).map_err(|e| e.to_string())
}
