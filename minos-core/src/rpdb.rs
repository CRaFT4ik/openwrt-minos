//! Read-only Linux routing inventory. Reinspect under the controller lock.
//! Even consecutive equal dumps cannot prove interface lifetime or atomicity.
use std::{collections::BTreeMap, net::IpAddr};
mod netlink;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Io,
    Limit,
    Invalid,
    Changed,
}
type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Inventory {
    pub rules: Vec<Rule>,
    pub routes: Vec<Route>,
    pub links: BTreeMap<u32, String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Rule {
    pub family: u8,
    pub table: u32,
    pub protocol: u8,
    /// Contains semantics outside this model. Never eligible for exact matching.
    pub unsupported: bool,
    pub flags: u32,
    pub priority: u32,
    pub action: u8,
    pub mark: Option<u32>,
    pub mask: Option<u32>,
    pub goto: Option<u32>,
    pub suppress: Option<u32>,
    pub iif: Option<String>,
    pub src: Option<(IpAddr, u8)>,
    pub dst: Option<(IpAddr, u8)>,
    pub tos: u8,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Route {
    pub family: u8,
    pub table: u32,
    pub protocol: u8,
    /// Contains semantics outside this model. Never eligible for exact matching.
    pub unsupported: bool,
    pub flags: u32,
    pub kind: u8,
    pub scope: u8,
    pub oif: Option<u32>,
    pub metric: Option<u32>,
    pub dst: Option<(IpAddr, u8)>,
    pub pref: Option<u8>,
}

/// Returns two agreeing observations of the modeled fields. Unsupported
/// attributes are represented by presence only. Equality does not prove ownership.
pub fn observe() -> Result<Inventory> {
    netlink::observe()
}
