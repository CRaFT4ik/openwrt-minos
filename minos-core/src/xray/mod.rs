mod outbound;
mod private;
pub use outbound::compile_outbounds;
pub use private::PrivateConfig;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Document,
    Transit,
    Endpoint,
    Noise,
    Insecure,
    Write,
}
