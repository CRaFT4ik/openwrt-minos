use super::{observe, Error, Inventory, Result, Route, Rule};
use crate::transit::{self, Entry, Policy, INTERNAL, LOCAL, RESUME};
use std::collections::{BTreeMap, BTreeSet};

/// Reconstruct only from a trusted, version-matched generation. Indices
/// denote successfully installed entries in the original cold plan.
/// The dispatch coordinator may retain its base policy with router_vpn
/// disabled. Enabling router diversion changes nft rules only. The transit
/// compiler separately verifies the required listener for the active policy.
pub struct Journal {
    mask: u32,
    links: BTreeMap<u32, String>,
    rules: BTreeMap<Rule, usize>,
    routes: BTreeMap<Route, usize>,
    commands: BTreeMap<usize, Vec<String>>,
}

/// Diagnostic only. Missing indices do not grant deletion or repair authority.
#[derive(Debug)]
pub struct Report {
    matched: usize,
    missing: Vec<usize>,
}
impl Report {
    pub fn matched(&self) -> usize {
        self.matched
    }
    pub fn missing(&self) -> &[usize] {
        &self.missing
    }
}

/// Controller attestations scoped to this lock, namespace and generation.
/// Supply complete foreign packet and conntrack mark reservations, and
/// independently verify device lifetime (including same-index replacement).
pub struct Evidence {
    pub nft: transit::Nft,
    pub reserved_bits: u32,
    pub lifetime_verified: bool,
}

impl Journal {
    // The writer encodes only the same entries used by exact inspection.
    pub(crate) fn rule(&self, index: usize) -> Option<&Rule> {
        self.rules
            .iter()
            .find_map(|(r, &i)| (i == index).then_some(r))
    }

    pub(crate) fn route(&self, index: usize) -> Option<&Route> {
        self.routes
            .iter()
            .find_map(|(r, &i)| (i == index).then_some(r))
    }

    pub fn cold(policy: &Policy) -> Result<Self> {
        Self::partial(policy, &BTreeMap::new(), &[])
    }
    pub fn full(policy: &Policy, links: &BTreeMap<u32, String>) -> Result<Self> {
        Self::build(policy, links, None)
    }
    pub fn partial(
        policy: &Policy,
        links: &BTreeMap<u32, String>,
        indices: &[usize],
    ) -> Result<Self> {
        if indices.len() > 16384 {
            return Err(Error::Journal);
        }
        let set: BTreeSet<_> = indices.iter().copied().collect();
        if set.len() != indices.len() {
            return Err(Error::Journal);
        }
        Self::build(policy, links, Some(set))
    }
    fn build(
        p: &Policy,
        links: &BTreeMap<u32, String>,
        mut indices: Option<BTreeSet<usize>>,
    ) -> Result<Self> {
        if [
            p.internal.len(),
            p.wan.len(),
            p.sources.len(),
            p.published.len(),
            p.bypass.len(),
        ]
        .into_iter()
        .any(|len| len > 1024)
            || links.len() > 16384
        {
            return Err(Error::Limit);
        }
        p.validate_policy().map_err(|_| Error::Journal)?;
        let mut journal = Self {
            mask: p.mask(),
            links: BTreeMap::new(),
            rules: BTreeMap::new(),
            routes: BTreeMap::new(),
            commands: BTreeMap::new(),
        };
        let mut names = BTreeMap::new();
        for (&id, name) in links {
            if id == 0 || id > i32::MAX as u32 || names.insert(name.as_str(), id).is_some() {
                return Err(Error::Journal);
            }
        }
        for (index, (f, entry)) in transit::entries(p).into_iter().enumerate() {
            if indices.as_mut().is_some_and(|set| !set.remove(&index)) {
                continue;
            }
            journal.commands.insert(index, entry.command(f));
            let v6 = f == "-6";
            let family = if v6 { 10 } else { 2 };
            use Entry::*;
            let mut rule = Rule {
                family,
                protocol: 242,
                ..Default::default()
            };
            let (priority, action, table) = match entry {
                Resume => (RESUME, 3, 0),
                Loopback => {
                    let id = *names.get("lo").ok_or(Error::Journal)?;
                    journal.links.insert(id, "lo".into());
                    rule.iif = Some("lo".into());
                    rule.goto = Some(RESUME);
                    (12, 2, 0)
                }
                Barrier => (15, 8, 0),
                Deny(m) | Proxy(m) | Trusted(m) => {
                    rule.mark = Some(m);
                    rule.mask = Some(m);
                    match entry {
                        Deny(_) => (11, 8, 0),
                        Proxy(_) => (10, 1, LOCAL),
                        _ => {
                            rule.goto = Some(RESUME);
                            (13, 2, 0)
                        }
                    }
                }
                Internal => {
                    rule.suppress = Some(0);
                    (14, 1, INTERNAL)
                }
                LocalRoute | InternalRoute(_) => {
                    let (dev, table, dst, kind, scope) = match entry {
                        InternalRoute(l) => (
                            l.dev.as_str(),
                            INTERNAL,
                            Some((l.network, l.prefix)),
                            1,
                            253,
                        ),
                        _ => ("lo", LOCAL, None, 2, 254),
                    };
                    let id = *names.get(dev).ok_or(Error::Journal)?;
                    journal.links.insert(id, dev.into());
                    journal.routes.insert(
                        Route {
                            family,
                            table,
                            protocol: 242,
                            kind,
                            scope: if v6 { 0 } else { scope },
                            oif: Some(id),
                            metric: v6.then_some(1024),
                            pref: v6.then_some(0),
                            dst,
                            ..Default::default()
                        },
                        index,
                    );
                    continue;
                }
            };
            rule.priority = priority;
            rule.action = action;
            rule.table = table;
            journal.rules.insert(rule, index);
        }
        if indices.is_some_and(|s| !s.is_empty()) {
            return Err(Error::Journal);
        }
        Ok(journal)
    }

    pub fn inspect(&self, inv: &Inventory) -> Result<Report> {
        self.compare(inv).map(|(r, _)| r)
    }

    /// The controller must hold its apply lock across evidence collection,
    /// this fresh inspection and compilation. All other transit gates still apply.
    pub fn reinspect_under_lock(&self, evidence: Evidence) -> Result<transit::Inventory> {
        self.combine(&observe()?, evidence)
    }

    // Only the transaction writer may account for a second, currently
    // held guard. Never accept a caller-supplied inventory as fresh here.
    pub(crate) fn reinspect_for(
        &self,
        writer: &crate::transaction::Writer,
        evidence: Evidence,
    ) -> Result<transit::Inventory> {
        self.combine(&writer.routes()?, evidence)
    }

    fn combine(&self, inv: &Inventory, e: Evidence) -> Result<transit::Inventory> {
        let (report, mut result) = self.compare(inv)?;
        if !e.lifetime_verified
            || e.reserved_bits & self.mask != 0
            || matches!(e.nft, transit::Nft::Foreign)
        {
            return Err(Error::Conflict);
        }
        if !report.missing.is_empty() && !matches!(e.nft, transit::Nft::OwnedGuarded) {
            return Err(Error::Guard);
        }
        result.nft = e.nft;
        result.v4.reserved_bits = e.reserved_bits;
        result.v6.reserved_bits = e.reserved_bits;
        Ok(result)
    }

    fn compare(&self, inv: &Inventory) -> Result<(Report, transit::Inventory)> {
        if self
            .links
            .iter()
            .any(|(id, name)| inv.links.get(id) != Some(name))
        {
            return Err(Error::Conflict);
        }
        let mut result = transit::Inventory::default();
        let mut local = BTreeSet::new();
        let mut seen = BTreeSet::new();
        let priorities: BTreeSet<_> = inv.rules.iter().map(|r| (r.family, r.priority)).collect();
        for r in &inv.rules {
            let foreign = family(&mut result, r.family)?;
            if r.priority == 0 {
                let expected = Rule {
                    family: r.family,
                    protocol: r.protocol,
                    table: 255,
                    action: 1,
                    ..Default::default()
                };
                if !matches!(r.protocol, 0 | 2) || r != &expected || !local.insert(r.family) {
                    return Err(Error::Conflict);
                }
            } else if let Some(&index) = self.rules.get(r) {
                if !seen.insert(index) {
                    return Err(Error::Conflict);
                }
            } else {
                let mask = foreign_mask(r, &priorities)?;
                if r.priority <= RESUME
                    || matches!(r.table, LOCAL | INTERNAL)
                    || mask & self.mask != 0
                {
                    return Err(Error::Conflict);
                }
                foreign.rules.push(transit::Rule {
                    priority: r.priority,
                    table: (r.table != 0).then_some(r.table),
                    mask,
                });
            }
        }
        if local.len() != 2 {
            return Err(Error::Conflict);
        }
        for r in &inv.routes {
            let foreign = family(&mut result, r.family)?;
            if r.table == 255 && !safe_local_route(r) {
                return Err(Error::Conflict);
            }
            if !matches!(r.table, LOCAL | INTERNAL) {
                foreign.tables.push(r.table);
            } else {
                let index = *self.routes.get(r).ok_or(Error::Conflict)?;
                if !seen.insert(index) {
                    return Err(Error::Conflict);
                }
            }
        }
        let mut missing = Vec::new();
        for (&index, cmd) in &self.commands {
            if seen.contains(&index) {
                result.owned.push(cmd.clone());
            } else {
                missing.push(index)
            }
        }
        Ok((
            Report {
                matched: seen.len(),
                missing,
            },
            result,
        ))
    }
}

// Priority zero consults RT_TABLE_LOCAL before any Minos rule. A successful
// unicast lookup there would bypass even an intact prohibit barrier.
pub(crate) fn safe_local_route(r: &Route) -> bool {
    if r.unsupported || r.flags != 0 {
        return false;
    }
    match (r.family, r.kind) {
        (_, 2 | 6..=8) => true, // local delivery or terminal rejection
        (2, 3) => true,         // IPv4 broadcast
        // IPv6 subnet-router anycast has metric zero. Linux normalizes
        // userspace metric zero to 1024 even with protocol kernel, and
        // the resulting lookup can select WAN instead of loopback.
        (10, 4) => matches!(
            r.dst,
            Some((std::net::IpAddr::V6(_), 128)) if r.protocol == 2 && r.metric == Some(0)
        ),
        (10, 5) => matches!(
            r.dst,
            Some((std::net::IpAddr::V6(addr), 8)) if r.protocol == 2 && addr.octets()[0] == 0xff
        ),
        _ => false,
    }
}

fn family(inv: &mut transit::Inventory, id: u8) -> Result<&mut transit::Foreign> {
    match id {
        2 => Ok(&mut inv.v4),
        10 => Ok(&mut inv.v6),
        _ => Err(Error::Conflict),
    }
}

fn foreign_mask(r: &Rule, priorities: &BTreeSet<(u8, u32)>) -> Result<u32> {
    if r.unsupported || r.flags & !2 != 0 {
        return Err(Error::Conflict);
    }
    match (r.action, r.table, r.goto) {
        (1, 1.., None) => {}
        (2, 0, Some(target)) if target > r.priority && priorities.contains(&(r.family, target)) => {
        }
        (3 | 6..=8, 0, None) => {}
        _ => return Err(Error::Conflict),
    }
    match (r.mark, r.mask) {
        (None, None) => Ok(0),
        (Some(_), None) => Ok(u32::MAX),
        (_, Some(0)) => Err(Error::Conflict),
        (_, Some(mask)) => Ok(mask),
    }
}
