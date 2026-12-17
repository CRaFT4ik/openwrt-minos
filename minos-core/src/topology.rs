//! Short-lived observations only. Equality does not prove continuity across
//! deletion and reuse, even with matching hardware address and ifindex.
//! Use Watch for link, address and TC notifications. The caller owns policy
//! validation, fencing and independent producer checks (including TCX, BPF
//! links and legacy packet filters).
pub mod docker;
pub mod groups;
mod linux;
mod observe;
pub(crate) mod site;
mod watch;
pub use crate::rpdb::Error;
pub use observe::observe;
use std::{collections::BTreeMap, net::IpAddr};
pub use watch::{Evidence, Watch};

/// Private read-only phase. It may inspect multiple views of a single
/// generation, but cannot export authorization before the full rescan.
pub(crate) struct Inspection<'a>(&'a mut Evidence);
impl Inspection<'_> {
    pub(crate) fn check(&mut self, epoch: &std::sync::Arc<()>) -> std::io::Result<()> {
        if !std::sync::Arc::ptr_eq(epoch, &self.0.epoch) {
            self.0.invalidate();
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        self.0
            .check()
            .map_err(|_| std::io::ErrorKind::InvalidData.into())
    }
}
/// Non-clonable postflight, consumed immediately by the route writer.
/// Its live watch and original deadline remain mandatory on both sides.
pub(crate) struct Postflight<'a>(&'a mut Evidence);
impl Postflight<'_> {
    pub(crate) fn check(&mut self) -> Result<()> {
        self.0.check()
    }
}
type Result<T> = std::result::Result<T, Error>;

// No Debug or serialization of raw observations.
#[derive(PartialEq, Eq, Default)]
pub struct Inventory {
    pub links: BTreeMap<u32, Link>,
    pub addresses: Vec<Address>,
    /// Includes all, default and every observed device.
    pub controls: BTreeMap<String, Controls>,
    pub ip_forward: bool,
    pub fwmark_reflect4: bool,
    pub fwmark_reflect6: bool,
    pub qdiscs: Vec<Qdisc>,
}

#[derive(PartialEq, Eq)]
pub struct Qdisc {
    pub index: u32,
    pub parent: u32,
    pub handle: u32,
    pub kind: String,
}

#[derive(PartialEq, Eq)]
pub struct Link {
    pub group: u32,
    pub name: String,
    pub hardware_type: u16,
    pub kind: Option<String>,
    pub flags: u32,
    pub operstate: u8,
    pub carrier: bool,
    pub master: Option<u32>,
    pub peer: Option<u32>,
    pub peer_netns: Option<i32>,
    pub vlan_filtering: Option<bool>,
    pub vlan_id: Option<u16>,
    pub qdisc: String,
    pub tx_queues: Option<u32>,
    hardware_address: Vec<u8>,
}

#[derive(PartialEq, Eq)]
pub struct Address {
    pub index: u32,
    pub local: IpAddr,
    pub peer: Option<IpAddr>,
    pub prefix: u8,
    pub scope: u8,
    pub flags: u32,
    pub dynamic: bool,
    pub preferred: bool,
    pub valid: bool,
    pub protocol: Option<u8>,
    // Compare kernel timestamps, not continuously decreasing lease counters.
    created: u32,
    updated: u32,
}

#[derive(PartialEq, Eq)]
pub struct Controls {
    pub forwarding4: bool,
    pub forwarding6: bool,
    pub route_localnet: bool,
    pub accept_local: bool,
    pub src_valid_mark: bool,
    pub rp_filter: u8,
    pub disable_ipv6: bool,
}
pub mod policy;

use crate::{dispatch, model::Document, transit};

impl Evidence {
    /// Production compiler entry. Hold writer exclusion and independently
    /// attest every assignment and external fact for this exact observation.
    /// Require the continuous post-assignment epoch even for opt-out.
    /// Keep external fences for address, membership and group changes.
    pub fn prepare<'a>(
        &mut self,
        admission: &groups::Admission,
        document: &'a Document,
        intent: policy::Intent,
        inventory: transit::Inventory,
        dns_ready: bool,
    ) -> Result<dispatch::Prepared<'a>> {
        admission.verify(self)?;
        match &self.openwrt {
            Some(binding) if !binding.accepts(&intent.assignments) => return Err(Error::Changed),
            None if self
                .inventory()
                .links
                .values()
                .any(|l| l.kind.as_deref() == Some("dsa")) =>
            {
                return Err(Error::Conflict)
            }
            _ => (),
        }
        let approved = policy::resolve(self.inventory(), document, intent)?;
        let mut indices = BTreeMap::new();
        for (&index, link) in &self.inventory().links {
            if index == 0
                || link.name.bytes().all(|b| b.is_ascii_digit())
                || indices.insert(link.name.clone(), index).is_some()
            {
                return Err(Error::Conflict);
            }
        }
        let groups = admission
            .writes
            .iter()
            .map(|w| (w.name().to_owned(), w.group()))
            .collect();
        let bindings = transit::Bindings::live(self.epoch.clone(), indices, groups);
        let prepared = dispatch::Prepared::compile(
            document,
            approved.policy,
            inventory,
            approved.l2,
            dns_ready,
            bindings,
        )
        .map_err(|_| Error::Conflict)?;
        self.check()?;
        Ok(prepared)
    }

    pub(crate) fn inspect<T>(
        &mut self,
        epoch: &std::sync::Arc<()>,
        read: impl FnOnce(&mut Inspection<'_>) -> std::io::Result<T>,
    ) -> std::io::Result<(T, Postflight<'_>)> {
        let mut scope = Inspection(self);
        scope.check(epoch)?;
        let value = read(&mut scope).inspect_err(|_| self.invalidate())?;
        self.authorize(epoch)
            .map_err(|_| std::io::ErrorKind::InvalidData)?;
        Ok((value, Postflight(self)))
    }
    pub(crate) fn postflight(&mut self) -> Result<Postflight<'_>> {
        self.reobserve()?;
        Ok(Postflight(self))
    }
    pub(crate) fn authorize(&mut self, epoch: &std::sync::Arc<()>) -> Result<()> {
        if !std::sync::Arc::ptr_eq(epoch, &self.epoch) {
            return Err(Error::Changed);
        }
        self.reobserve()?;
        self.check()
    }
}
