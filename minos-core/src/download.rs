//! HTTPS download policy and authenticated exchange. No implicit DNS or
//! ambient proxies. Only the trusted controller supplies route evidence.
#[cfg(target_os = "linux")]
mod http;
mod origin;
mod request;
#[cfg(target_os = "linux")]
mod tls;
#[cfg(target_os = "linux")]
pub use tls::{Artifact, Client, Transport};

pub use request::{Evidence, Hardware, Headers, Request};

/// Closed diagnostics. Never forward a URL parser or transport error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    Source,
    Route,
    Url,
    Address,
    Redirect,
    Header,
    Version,
    Hardware,
    Trust,
    Time,
    Timeout,
    Busy,
    Transport,
    Tls,
    Framing,
    Status,
    Limit,
}
