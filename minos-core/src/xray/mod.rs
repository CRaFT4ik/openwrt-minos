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
    UdpIsolationRequired,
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
    compile_engine(
        doc,
        policy,
        inventory,
        resolve,
        accepted_insecure,
        inputs,
        Binding::Legacy,
    )
}

pub(crate) enum Binding {
    Legacy,
    Loopback,
}

pub(crate) fn compile_engine(
    doc: &Document,
    policy: &transit::Policy,
    inventory: &transit::Inventory,
    resolve: impl FnMut(&str) -> Option<IpAddr>,
    accepted_insecure: &[&str],
    inputs: &Inputs,
    binding: Binding,
) -> Result<PrivateConfig, Error> {
    let mut config = outbound::compile(
        doc,
        policy,
        inventory,
        resolve,
        &inputs.reserved(),
        accepted_insecure,
    )?;
    inbound::install(doc, policy, inputs, &mut config, binding, None)?;
    Ok(config)
}
#[cfg(target_os = "linux")]
mod capability;
#[cfg(target_os = "linux")]
mod probe;
#[cfg(target_os = "linux")]
pub mod runtime;
#[cfg(target_os = "linux")]
mod sandbox;
