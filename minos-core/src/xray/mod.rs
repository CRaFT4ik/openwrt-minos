mod inbound;
mod outbound;
mod private;
mod routing;
use crate::{model::Document, transit};
pub use inbound::{FakePool, Inputs, Origin, Transparent};
pub use outbound::compile_outbounds;
pub use private::PrivateConfig;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Document,
    Transit,
    Endpoint,
    Noise,
    Insecure,
    Write,
    Listener,
    Dns,
    Unsupported,
    Limit,
}

/// Compile one engine. The caller owns firewall authorization, diversion to each
/// dedicated port and DNS isolation. This does not install any firewall rules.
pub fn compile(
    doc: &Document,
    policy: &transit::Policy,
    inventory: &transit::Inventory,
    resolve: impl FnMut(&str) -> Option<IpAddr>,
    accepted_insecure: &[&str],
    inputs: &Inputs,
) -> Result<PrivateConfig, Error> {
    let mut config = compile_outbounds(doc, policy, inventory, resolve, accepted_insecure)?;
    inbound::install(doc, policy, inputs, &mut config)?;
    Ok(config)
}
