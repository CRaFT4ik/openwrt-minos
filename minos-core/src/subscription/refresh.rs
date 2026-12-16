//! Reconcile only the selected subscription in a validated, trusted snapshot.
//! Transport provenance and functional testing remain controller obligations.
use super::{parse, Error};
use crate::model::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::IpAddr,
};

/// Aggregate public preview. Rotations and randomized fingerprints are
/// subsets of the added or updated records.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct Changes {
    pub added: usize,
    pub removed: usize,
    pub updated: usize,
    pub rotated: usize,
    pub randomized: usize,
    pub unchanged: usize,
}
impl Changes {
    fn changed(&self) -> bool {
        self.added + self.removed + self.updated > 0
    }
}
pub struct Refresh<'a> {
    source: &'a Document,
    candidate: Document,
    changes: Changes,
    automatic: bool,
}
#[cfg(target_os = "linux")]
pub(crate) struct Offer {
    index: usize,
    original: [u8; 32],
    candidate: Document,
    changes: Changes,
}
#[cfg(target_os = "linux")]
pub(crate) struct Report {
    pub result: crate::schedule::Outcome,
    pub offer: Option<Box<Offer>>,
}
#[cfg(target_os = "linux")]
impl From<crate::schedule::Outcome> for Report {
    fn from(result: crate::schedule::Outcome) -> Self {
        Self {
            result,
            offer: None,
        }
    }
}
#[cfg(target_os = "linux")]
impl Offer {
    pub(crate) fn bind(self, source: &Document, index: usize) -> Result<Refresh<'_>, Error> {
        if self.index != index
            || !source
                .subscriptions
                .get(index)
                .is_some_and(|s| s.schedule.automatic && s.schedule.check)
            || crate::service::source(source).ok() != Some(self.original)
        {
            return Err(Error::Conflict);
        }
        Ok(Refresh {
            source,
            candidate: self.candidate,
            automatic: true,
            changes: self.changes,
        })
    }
}
#[cfg(all(target_os = "linux", feature = "isolated-rescue"))]
impl Refresh<'_> {
    pub(super) fn report(self, index: usize) -> Report {
        use crate::schedule::Outcome;
        if !self.changes.changed() {
            return Outcome::NoChange.into();
        }
        if !self.automatic {
            return Outcome::Changes.into();
        }
        if !self.approved(Approval::Automatic {
            source_verified: true,
            accepted_insecure: &[],
        }) {
            return Outcome::ReviewRequired.into();
        }
        let Ok(original) = crate::service::source(self.source) else {
            return Outcome::Conflict.into();
        };
        Report {
            result: Outcome::Changes,
            offer: Some(Box::new(Offer {
                index,
                original,
                candidate: self.candidate,
                changes: self.changes,
            })),
        }
    }
}

impl fmt::Debug for Refresh<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.changes.fmt(f)
    }
}
impl Refresh<'_> {
    pub fn changes(&self) -> Changes {
        self.changes
    }
    /// Trusted controller-only access for review and preflight. Never log
    /// the document or expose its contents as a public refresh report.
    pub fn candidate(&self) -> &Document {
        &self.candidate
    }
}

type Identity = (String, u16, String);
fn identity(v: &Vision) -> Identity {
    let host = v
        .host
        .0
        .parse::<IpAddr>()
        .map(|ip| ip.to_canonical().to_string())
        .unwrap_or_else(|_| v.host.0.to_ascii_lowercase());
    (host, v.port, v.uuid.0.to_ascii_lowercase())
}

/// The model has already checked the grammar, owner and VLESS type.
/// A normal edit can retain or delete a generated ID, never reissue it.
#[cfg(target_os = "linux")]
pub(crate) fn valid_node_ids(current: &Document, next: &Document, refresh: bool) -> bool {
    let existing: BTreeMap<_, _> = current.nodes.iter().map(|n| (&n.id, n)).collect();
    for n in &next.nodes {
        let Some(epoch) = generated_revision(&n.id) else {
            continue;
        };
        let Some(old) = existing.get(&n.id) else {
            if !refresh || epoch != next.revision {
                return false;
            }
            continue;
        };
        let (NodeSettings::VlessRealityVision(x), NodeSettings::VlessRealityVision(y)) =
            (&old.settings, &n.settings)
        else {
            return false;
        };
        // Canonical addresses alone would conflate IPv4 with mapped IPv6.
        if old.subscription != n.subscription
            || x.host.0.contains(':') != y.host.0.contains(':')
            || identity(x) != identity(y)
        {
            return false;
        }
    }
    true
}

fn risky(fp: Fingerprint) -> bool {
    matches!(fp, Fingerprint::Random | Fingerprint::Randomized)
}

fn update(old: &mut Vision, new: Vision, changes: &mut Changes) {
    // Retain original spelling of identity fields and every local option.
    // No implicit migration of an insecure marker to an added service.
    let rotated = old.public_key.0 != new.public_key.0
        || !old.short_id.0.eq_ignore_ascii_case(&new.short_id.0);
    fn path(s: &Secret) -> &str {
        s.0.as_str()
    }
    if !rotated
        && old.sni.0 == new.sni.0
        && old.fingerprint == new.fingerprint
        && old.spider_x.as_ref().map(path) == new.spider_x.as_ref().map(path)
    {
        changes.unchanged += 1;
        return;
    }
    changes.updated += 1;
    changes.rotated += usize::from(rotated);
    changes.randomized += usize::from(new.fingerprint != old.fingerprint && risky(new.fingerprint));
    old.sni = new.sni;
    old.fingerprint = new.fingerprint;
    old.public_key = new.public_key;
    old.short_id = new.short_id;
    old.spider_x = new.spider_x;
}

/// Pure dry run. For stores with burned revisions use Store::preview_refresh
/// so generated IDs use the next unissued generation, even after rollback.
pub fn preview<'a>(source: &'a Document, id: &str, body: &[u8]) -> Result<Refresh<'a>, Error> {
    reconcile(source, id, body, source.revision.checked_add(1))
}
pub(super) fn reconcile<'a>(
    source: &'a Document,
    id: &str,
    body: &[u8],
    next: Option<u64>,
) -> Result<Refresh<'a>, Error> {
    source.validate().map_err(|_| Error::Invalid)?;
    let sub = source
        .subscriptions
        .iter()
        .find(|s| s.id == id)
        .ok_or(Error::Invalid)?;
    let mut incoming = BTreeMap::new();
    for v in parse(sub, body)?.nodes {
        if incoming.insert(identity(&v), v).is_some() {
            return Err(Error::Invalid);
        }
    }
    let mut owned = BTreeSet::new();
    for n in &source.nodes {
        let selected = n.subscription.as_deref() == Some(id);
        match &n.settings {
            NodeSettings::VlessRealityVision(v) => {
                let key = identity(v);
                if v.noise {
                    return Err(Error::Invalid);
                }
                if selected {
                    // A legacy mapped IPv6 spelling must not turn a change
                    // of address family into a retained service.
                    if v.host
                        .0
                        .parse::<std::net::Ipv6Addr>()
                        .is_ok_and(|ip| ip.to_ipv4_mapped().is_some())
                        || !owned.insert(key)
                    {
                        return Err(Error::Invalid);
                    }
                } else if incoming.contains_key(&key) {
                    return Err(Error::Invalid);
                }
            }
            _ if selected => return Err(Error::Invalid),
            _ => {}
        }
    }
    if source.nodes.len() - owned.len() + incoming.len() > 1024 {
        return Err(Error::Invalid);
    }
    let mut candidate = source.clone();
    let mut changes = Changes::default();
    candidate.nodes.retain_mut(|n| {
        if n.subscription.as_deref() != Some(id) {
            return true;
        }
        let NodeSettings::VlessRealityVision(old) = &mut n.settings else {
            unreachable!()
        };
        if let Some(new) = incoming.remove(&identity(old)) {
            update(old, new, &mut changes);
            true
        } else {
            changes.removed += 1;
            false
        }
    });
    changes.added = incoming.len();
    if changes.changed() {
        let revision = next.ok_or(Error::Invalid)?;
        candidate.revision = revision;
        // All reserved names in the source are from earlier revisions.
        // BTreeMap order is independent of provider labels and feed order.
        for (serial, v) in incoming.into_values().enumerate() {
            let fresh = format!("r~{revision:016x}-{serial:04x}");
            changes.randomized += usize::from(risky(v.fingerprint));
            candidate.nodes.push(Node {
                id: fresh,
                subscription: Some(id.into()),
                settings: NodeSettings::VlessRealityVision(v),
            });
        }
        // Document validation traverses every route, even disabled bindings,
        // listeners, tunnel DNS, DoH and non-running schedules.
        candidate.validate().map_err(|_| Error::Invalid)?;
        if !crate::private::fits_import(&candidate, 0) {
            return Err(Error::Invalid);
        }
    }
    Ok(Refresh {
        source,
        candidate,
        changes,
        automatic: sub.schedule.automatic,
    })
}

#[cfg(target_os = "linux")]
use crate::store::{Store, StoreError};
#[cfg(target_os = "linux")]
/// Trusted controller input for this exact review. Source verification
/// covers authenticated origin, exact subscription, complete transfer
/// and freshness. These grants must never be supplied by a provider.
#[derive(Default)]
pub enum Approval<'a> {
    #[default]
    CheckOnly,
    Automatic {
        source_verified: bool,
        accepted_insecure: &'a [&'a str],
    },
    Reviewed {
        source_verified: bool,
        accepted_insecure: &'a [&'a str],
        allow_rotation: bool,
        allow_random: bool,
        allow_removals: bool,
    },
}
#[cfg(target_os = "linux")]
fn storage(error: StoreError) -> Error {
    match error {
        StoreError::Busy | StoreError::Conflict => Error::Conflict,
        _ => Error::Storage,
    }
}
#[cfg(target_os = "linux")]
impl Store {
    /// Read-only, including after a prior rollback consumed a revision.
    pub fn preview_refresh<'a>(
        &self,
        source: &'a Document,
        id: &str,
        body: &[u8],
    ) -> Result<Refresh<'a>, Error> {
        let next = self.refresh_next(source).map_err(storage)?;
        reconcile(source, id, body, next)
    }
}
#[cfg(target_os = "linux")]
impl Refresh<'_> {
    fn approved(&self, grant: Approval<'_>) -> bool {
        let ids = match grant {
            Approval::Automatic {
                source_verified: true,
                accepted_insecure,
            } if self.automatic
                && self.changes.rotated == 0
                && self.changes.randomized == 0
                && self.changes.removed == 0 =>
            {
                accepted_insecure
            }
            Approval::Reviewed {
                source_verified: true,
                accepted_insecure,
                allow_rotation,
                allow_random,
                allow_removals,
            } if (allow_rotation || self.changes.rotated == 0)
                && (allow_random || self.changes.randomized == 0)
                && (allow_removals || self.changes.removed == 0) =>
            {
                accepted_insecure
            }
            _ => return false,
        };
        // Every remaining marker came from the matching confirmed node.
        // Require an explicit exact set including unaffected manual nodes.
        if ids.len() > self.candidate.nodes.len() {
            return false;
        }
        let expected: BTreeSet<_> = self
            .candidate
            .nodes
            .iter()
            .filter_map(|n| match &n.settings {
                NodeSettings::VlessRealityVision(v) if v.allow_insecure => Some(n.id.as_str()),
                _ => None,
            })
            .collect();
        expected.len() == ids.len() && ids.iter().copied().collect::<BTreeSet<_>>() == expected
    }
    /// Stage only, under the exclusive store lock. Functional preflight
    /// must cover the exact candidate and actual trusted runtime. Preserve
    /// the firewall barrier and latest confirmed generation on error.
    /// On uncertain storage failure reopen the store for normal recovery.
    #[cfg(any(test, debug_assertions))]
    pub fn stage(
        self,
        store: &mut Store,
        grant: Approval<'_>,
        preflight: impl FnOnce(&Document) -> bool,
    ) -> Result<Option<u64>, Error> {
        self.stage_checked(store, grant, preflight, || true)
    }
    pub(crate) fn stage_checked(
        self,
        store: &mut Store,
        grant: Approval<'_>,
        preflight: impl FnOnce(&Document) -> bool,
        admit: impl FnOnce() -> bool,
    ) -> Result<Option<u64>, Error> {
        let next = store.refresh_next(self.source).map_err(storage)?;
        if !self.changes.changed() || matches!(grant, Approval::CheckOnly) {
            return Ok(None);
        }
        if next != Some(self.candidate.revision) {
            return Err(Error::Conflict);
        }
        if !self.approved(grant) {
            return Err(Error::Denied);
        }
        if !preflight(&self.candidate) {
            return Err(Error::Preflight);
        }
        if store.refresh_next(self.source).map_err(storage)? != next {
            return Err(Error::Conflict);
        }
        store
            .stage_refresh(self.candidate, self.source.revision, admit)
            .map(Some)
            .map_err(storage)
    }
}
