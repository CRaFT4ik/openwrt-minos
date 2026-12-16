use minos_core::transit::{
    acl::Ordered, compile, compile_with_acl, compile_with_capture, dns::Capture, Inventory, Policy,
};
use minos_core::{
    transit::compile_with_dispatch,
    xray::{Origin, Transparent},
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Dispatch {
    loopback_isolated: bool,
    client_vpn: bool,
    transparent: Vec<Binding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    #[serde(with = "LabOrigin")]
    origin: Origin,
    port: u16,
}

#[derive(Deserialize)]
#[serde(remote = "Origin", rename_all = "snake_case", deny_unknown_fields)]
enum LabOrigin {
    Client,
    Router,
    Acl(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    policy: Policy,
    dispatch: Option<Dispatch>,
    reservation: Option<minos_core::transit::Reservation>,
    observed: Inventory,
    capture: Option<Capture>,
    acl: Option<Ordered>,
}

fn main() -> Result<(), String> {
    let input: Request =
        serde_json::from_reader(std::io::stdin().lock()).map_err(|e| e.to_string())?;
    let plan = if let Some(r) = input.reservation {
        if input.dispatch.is_some() {
            return Err("reservation requires inactive dispatch".into());
        }
        minos_core::transit::compile_reserved(
            &input.policy,
            &input.observed,
            input.capture.as_ref(),
            input.acl.as_ref().ok_or("reservation requires acl")?,
            &r,
        )
    } else if let Some(d) = input.dispatch {
        let bindings: Vec<_> = d
            .transparent
            .into_iter()
            .map(|b| Transparent {
                origin: b.origin,
                port: b.port,
            })
            .collect();
        compile_with_dispatch(
            &input.policy,
            &input.observed,
            input.capture.as_ref(),
            input.acl.as_ref().ok_or("dispatch requires acl")?,
            d.client_vpn,
            &bindings,
            d.loopback_isolated,
        )
    } else {
        match (input.acl, input.capture) {
            (Some(a), c) => compile_with_acl(&input.policy, &input.observed, c.as_ref(), &a),
            (None, Some(c)) => compile_with_capture(&input.policy, &input.observed, &c),
            (None, None) => compile(&input.policy, &input.observed),
        }
    }
    .map_err(|e| format!("{e:?}"))?;
    serde_json::to_writer(std::io::stdout().lock(), &plan).map_err(|e| e.to_string())
}
