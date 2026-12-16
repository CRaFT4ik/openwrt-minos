//! Pure HTTPS download policy. No I/O, implicit resolution or ambient
//! proxy configuration. Only the trusted controller supplies evidence.
mod origin;
mod request;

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
}
