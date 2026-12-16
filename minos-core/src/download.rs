//! HTTPS download policy and authenticated exchange. No implicit DNS or
//! ambient proxies. Only the trusted controller supplies route evidence.
#[cfg(target_os = "linux")]
mod http;
mod origin;
/// Offline validation for a changed feed. Preserve an exact HTTPS origin
/// whenever an existing record might supply private request headers.
pub(crate) fn accepts_feed_url(url: &str, pinned: Option<&str>) -> bool {
    let Ok(next) = origin::Endpoint::parse(url) else {
        return false;
    };
    pinned.is_none_or(|old| {
        origin::Endpoint::parse(old).is_ok_and(|prior| prior.origin == next.origin)
    })
}
mod request;
#[cfg(target_os = "linux")]
mod tls;
#[cfg(all(target_os = "linux", any(test, debug_assertions)))]
pub use tls::Transport;
#[cfg(target_os = "linux")]
pub use tls::{Artifact, Client};
#[cfg(target_os = "linux")]
mod route;
#[cfg(target_os = "linux")]
mod subscription;
#[cfg(target_os = "linux")]
pub(crate) use route::Pinned;
#[cfg(target_os = "linux")]
pub use route::{Controller, Lease, Path};
#[cfg(target_os = "linux")]
pub use subscription::{Grant, Review};
#[cfg(target_os = "linux")]
pub(crate) use tls::deadline;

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
    Conflict,
    Denied,
    Preflight,
    Storage,
    Invalid,
}
