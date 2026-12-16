//! Structural validation and configured selector evidence for original
//! Xray database pairs. This does not authenticate bytes or authorize use.
//! Xray preflight remains necessary, especially for regex dialect details.
use crate::model::{Destination, Document, Domain};
use std::collections::BTreeMap;

mod dat;
#[cfg(target_os = "linux")]
mod storage;
#[cfg(target_os = "linux")]
pub use storage::Selection;
#[cfg(target_os = "linux")]
mod tools;
#[cfg(target_os = "linux")]
pub use tools::{Query, Tools, Verified};

#[cfg(target_os = "linux")]
mod pair;
#[cfg(target_os = "linux")]
mod release;
#[cfg(target_os = "linux")]
pub use pair::{check, download, Candidate, Check, Checked, Grant, Job};
#[cfg(target_os = "linux")]
pub use release::Release;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    Document,
    Invalid,
    Limit,
    Missing,
    Metadata,
    Tool,
    Storage,
    Space,
    Busy,
    Timeout,
    Conflict,
    Integrity,
    Denied,
    Download(crate::download::Error),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Counts {
    pub categories: usize,
    pub records: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Summary {
    pub geoip: Counts,
    pub geosite: Counts,
}

type Result<T> = std::result::Result<T, Error>;
// A category may have several independent attribute conjunctions.
type Required = BTreeMap<String, Vec<Vec<String>>>;

fn require(map: &mut Required, selector: &str, left: &mut usize) -> Result<()> {
    *left = left.checked_sub(1).ok_or(Error::Limit)?;
    let mut parts = selector.split('@');
    let name = parts.next().ok_or(Error::Document)?.to_ascii_uppercase();
    let mut keys: Vec<_> = parts.map(str::to_ascii_lowercase).collect();
    keys.sort_unstable();
    keys.dedup();
    if keys.len() > dat::ATTRIBUTES {
        return Err(Error::Limit);
    }
    map.entry(name).or_default().push(keys);
    Ok(())
}

/// Verify every record, including unused categories, and all registered
/// rules, including exclusions and unbound rules. Never rebuild a database
/// from this summary. Only the original byte slices retain Xray semantics.
pub fn validate(document: &Document, geoip: &[u8], geosite: &[u8]) -> Result<Summary> {
    let (mut ip, mut site) = requirements(document)?;
    let (geoip, _) = dat::read(geoip, dat::Kind::Ip, &mut ip)?;
    let (geosite, _) = dat::read(geosite, dat::Kind::Site, &mut site)?;
    if !ip.is_empty() || !site.is_empty() {
        return Err(Error::Missing);
    }
    Ok(Summary { geoip, geosite })
}

fn requirements(document: &Document) -> Result<(Required, Required)> {
    document.validate().map_err(|_| Error::Document)?;
    let mut ip = Required::new();
    let mut site = Required::new();
    let mut left = 16_384;
    for alt in document.rules.iter().flat_map(|r| &r.alternatives) {
        for dest in &alt.ips {
            if let Destination::Geoip(name) = dest {
                require(&mut ip, name, &mut left)?;
            }
        }
        for domain in alt.domains.iter().chain(&alt.exclude_domains) {
            if let Domain::Geosite(selector) = domain {
                require(&mut site, selector, &mut left)?;
            }
        }
    }
    Ok((ip, site))
}
