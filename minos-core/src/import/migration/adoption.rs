//! Private, read-only PassWall2 adoption. Choices contain intentions only.
//! A confirmation is single use. It grants no runtime, socket, DNS or
//! firewall authority and performs no network operations or durable writes.
#[cfg(test)]
mod tests;
use super::{
    bypass, labels, owners, passwall, proxy, source, Preview, ProxyPaths, Routing, Section, Sockets,
};
use crate::{dns::openwrt, model::*, private, service::now};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, time::Duration};
#[cfg(test)]
pub(crate) use tests::service_fixture;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dns {
    Original,
    System,
    Local,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Bridges {
    Saved,
    Effective,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    Source,
    Profiles,
    Sockets,
    Bridges,
    Dns,
    Health,
    Unsupported,
    Consent,
    Expired,
    Changed,
}
#[derive(Clone)]
pub struct Choices {
    pub dns: Dns,
    pub bridges: Bridges,
    pub health: Option<Health>,
}
#[derive(Default)]
pub struct Consent {
    pub reviewed: bool,
    pub wider: bool,
    pub exposure: bool,
}
fn warnings<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<&'static str>, D::Error> {
    const CODES: &[&str] = &[
        "direct_ipset_replaced",
        "randomized_fingerprint",
        "insecure_tls",
        "stale_schedule",
        "insecure_subscription",
        "inactive_local_keywords",
        "bridge_override",
        "dns_path",
        "edns_privacy",
        "guard_immediate",
        "dual_stack_guard",
        "firewall4_input",
        "legacy_metadata",
        "bridge_narrowed",
        "system_resolver",
        "local_doh_ownership",
        "wildcard6",
    ];
    let mut list = Vec::new();
    for item in Vec::<String>::deserialize(d)? {
        let code = CODES
            .iter()
            .copied()
            .find(|code| *code == item && !list.contains(code))
            .ok_or_else(|| serde::de::Error::custom("invalid warning"))?;
        list.push(code);
    }
    Ok(list)
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub sections: usize,
    pub nodes: usize,
    pub profiles: usize,
    pub rules: usize,
    pub acls: usize,
    pub subscriptions: usize,
    pub listeners: usize,
    pub exposed: usize,
    pub wildcard6: bool,
    pub widened: usize,
    pub saved_full: usize,
    pub effective_full: usize,
    pub local_doh: usize,
    #[serde(deserialize_with = "warnings")]
    pub warnings: Vec<&'static str>,
    pub dns: Dns,
    pub bridges: Bridges,
    pub health: bool,
}

#[derive(PartialEq, Eq)]
struct Evidence {
    source: source::File,
    files: BTreeMap<proxy::Generated, source::File>,
    sockets: Option<owners::Sample>,
    table: Vec<u8>,
    resolver: Option<openwrt::Capture>,
}
struct Record {
    evidence: Evidence,
    summary: Summary,
    candidate: Document,
}
pub struct Proposal {
    record: Record,
    choices: Choices,
    expires: Duration,
}
pub struct Confirmed {
    proposal: Proposal,
    #[cfg(test)]
    fixture: Option<TestCapture>,
}
#[cfg(test)]
type TestCapture = fn(&Choices) -> Result<Record, Error>;
impl Confirmed {
    pub(crate) fn summary(&self) -> &Summary {
        self.proposal.summary()
    }
    pub(crate) fn revalidate(self, end: Duration) -> Result<Document, Error> {
        #[cfg(test)]
        if let Some(capture) = self.fixture {
            return self.recheck(end, capture);
        }
        self.recheck(end, read)
    }
    fn recheck(
        self,
        end: Duration,
        capture: impl FnOnce(&Choices) -> Result<Record, Error>,
    ) -> Result<Document, Error> {
        Ok(self.proposal.fresh(end, capture)?.candidate)
    }
    /// Count only. The controller must revalidate the destination and assign a
    /// new revision under writer exclusion before considering this candidate.
    pub fn enabled_listeners(&self) -> usize {
        self.proposal
            .record
            .candidate
            .listeners
            .iter()
            .filter(|l| l.enabled)
            .count()
    }
}
fn clock() -> Result<Duration, Error> {
    now().map_err(|_| Error::Expired)
}
impl Proposal {
    pub fn capture(choices: Choices) -> Result<Self, Error> {
        let expires = clock()? + Duration::from_secs(120);
        let record = read(&choices)?;
        Ok(Self {
            record,
            choices,
            expires,
        })
    }
    pub fn summary(&self) -> &Summary {
        &self.record.summary
    }
    pub fn confirm(self, consent: Consent) -> Result<Confirmed, Error> {
        self.finish(consent, read)
    }
    fn finish(
        self,
        consent: Consent,
        recheck: impl FnOnce(&Choices) -> Result<Record, Error>,
    ) -> Result<Confirmed, Error> {
        if clock()? >= self.expires {
            return Err(Error::Expired);
        }
        let s = &self.record.summary;
        if !consent.reviewed
            || s.widened != 0 && !consent.wider
            || s.exposed != 0 && !consent.exposure
        {
            return Err(Error::Consent);
        }
        let current = self.fresh(self.expires, recheck)?;
        Ok(Confirmed {
            #[cfg(test)]
            fixture: None,
            proposal: Proposal {
                record: current,
                ..self
            },
        })
    }
    fn fresh(
        &self,
        end: Duration,
        recheck: impl FnOnce(&Choices) -> Result<Record, Error>,
    ) -> Result<Record, Error> {
        let until = self.expires.min(end);
        if clock()? >= until {
            return Err(Error::Expired);
        }
        let current = recheck(&self.choices).map_err(|_| Error::Changed)?;
        if self.record.evidence != current.evidence
            || self.record.summary != current.summary
            || private::encode(&self.record.candidate).map_err(|_| Error::Changed)?
                != private::encode(&current.candidate).map_err(|_| Error::Changed)?
        {
            return Err(Error::Changed);
        }
        if clock()? >= until {
            return Err(Error::Expired);
        }
        Ok(current)
    }
}

fn read(c: &Choices) -> Result<Record, Error> {
    let start = clock()?;
    let (file, rows) = source::load().map_err(|_| Error::Source)?;
    let record = build(
        c,
        file,
        rows,
        source::generated,
        owners::sample,
        bypass::read,
        resolver,
    )?;
    if source::file().map_err(|_| Error::Changed)? != record.evidence.source {
        return Err(Error::Changed);
    }
    if clock()?
        .checked_sub(start)
        .is_none_or(|d| d >= Duration::from_secs(15))
    {
        return Err(Error::Expired);
    }
    Ok(record)
}
fn resolver(dns: Dns) -> Result<(openwrt::Capture, Resolver), Error> {
    let capture = openwrt::capture().map_err(|_| Error::Dns)?;
    let report = capture.report(Default::default()).map_err(|_| Error::Dns)?;
    let selected = crate::dns::path::migration(&report, dns == Dns::Local).ok_or(Error::Dns)?;

    Ok((capture, selected))
}

fn health(d: &mut Document, c: &Choices) -> Result<(), Error> {
    let main = d
        .profiles
        .iter()
        .find(|p| p.id == d.default_profile)
        .ok_or(Error::Unsupported)?;
    let active = main
        .bindings
        .iter()
        .filter(|b| b.enabled)
        .map(|b| &b.route)
        .chain([&main.fallback])
        .any(|r| matches!(r, Route::Node(_)));
    if let Some(h) = &c.health {
        if !h.enabled
            || h.interval_secs < crate::dispatch::ACTIVE_WINDOW_SECS
            || h.timeout_secs > 30
            || !h.probe.as_ref().is_some_and(|p| {
                p.0.bytes()
                    .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\' | b'#'))
            })
        {
            return Err(Error::Health);
        }
        d.health = h.clone();
        d.validate().map_err(|_| Error::Health)?;
    } else if active {
        return Err(Error::Health);
    }
    Ok(())
}

fn select_dns(d: &mut Document, selected: Resolver) -> Result<usize, Error> {
    let [original] = d.dns.as_slice() else {
        return Err(Error::Dns);
    };
    let count = match &selected {
        Resolver::System => 0,
        Resolver::Dnsmasq { local_doh } => local_doh.len(),
        _ => return Err(Error::Dns),
    };
    d.default_dns = "local".into();
    d.dns.insert(
        0,
        DnsProfile {
            id: d.default_dns.clone(),
            resolver: selected,
            ..original.clone()
        },
    );
    Ok(count)
}

fn build(
    c: &Choices,
    file: source::File,
    mut rows: Vec<Section>,
    mut generated: impl FnMut(&proxy::Generated) -> Result<source::File, source::Fault>,
    mut sockets: impl FnMut(&owners::Plan) -> Result<owners::Sample, Sockets>,
    mut table: impl FnMut() -> Option<Vec<u8>>,
    select: impl FnOnce(Dns) -> Result<(openwrt::Capture, Resolver), Error>,
) -> Result<Record, Error> {
    let (tags, aliases) = labels(&rows);
    let mut review = Preview::default();
    let (mut d, fragment) =
        passwall::inspect(&mut rows, &mut review).map_err(|_| Error::Unsupported)?;
    if review.mapped.len() != rows.len() || review.unsupported.iter().any(|f| f.blocking) {
        return Err(Error::Unsupported);
    }
    health(&mut d, c)?;
    let mut files = BTreeMap::new();
    let (routing, paths) = source::profiles(&d, &tags, fragment.as_ref(), &aliases, |key| {
        let first = generated(key)?;
        files.entry(key.clone()).or_insert_with(|| first.clone());
        Ok(first)
    });
    if routing != Routing::Matched || !matches!(paths, ProxyPaths::Matched | ProxyPaths::Disabled) {
        return Err(Error::Profiles);
    }
    let plan = match owners::Plan::new(&d) {
        Ok(p) => Some(p),
        Err(Sockets::Disabled) if paths == ProxyPaths::Disabled => None,
        _ => return Err(Error::Sockets),
    };
    let mut owner = || {
        plan.as_ref()
            .map(&mut sockets)
            .transpose()
            .map_err(|_| Error::Sockets)
    };
    let initial = owner()?;
    let wildcard6 = match (&plan, &initial) {
        (Some(plan), Some(s)) => match plan.classify(s) {
            Sockets::Observed => false,
            Sockets::Wildcard6 => true,
            _ => return Err(Error::Sockets),
        },
        _ => false,
    };
    let mut rules = || {
        table()
            .and_then(|b| bypass::evidence(&b))
            .ok_or(Error::Bridges)
    };
    let (observed, nft) = rules()?;
    let mut expected = d.acls.iter_mut().filter(|a| a.enabled);
    let mut saved_full = 0;
    let mut effective_full = 0;
    let mut widened = 0;
    for (bridge, full) in observed {
        let acl = expected.next().ok_or(Error::Bridges)?;
        if acl.selector.bridge.as_ref() != Some(&bridge) {
            return Err(Error::Bridges);
        }
        let saved = acl.selector.ports.is_empty();
        if saved && !full {
            return Err(Error::Bridges);
        }
        saved_full += usize::from(saved);
        effective_full += usize::from(full);
        if !saved && full {
            if c.bridges == Bridges::Effective {
                acl.selector.ports.clear();
                widened += 1;
                review.difference("bridge_override");
            } else {
                review.difference("bridge_narrowed");
            }
        }
    }
    if expected.next().is_some() {
        return Err(Error::Bridges);
    }
    let mut local_doh = 0;
    let resolver = if c.dns != Dns::Original {
        let (capture, selection) = select(c.dns)?;
        local_doh = select_dns(&mut d, selection)?;
        review.difference(if c.dns == Dns::System {
            "system_resolver"
        } else {
            "local_doh_ownership"
        });
        Some(capture)
    } else {
        None
    };
    if wildcard6 {
        review.difference("wildcard6");
    }
    for f in review.unsupported.iter().chain(&review.ignored) {
        if !review.differences.contains(&f.reason) {
            review.differences.push(f.reason);
        }
    }
    d.validate().map_err(|_| Error::Unsupported)?;
    if !private::fits_import(&d, 0) {
        return Err(Error::Unsupported);
    }
    if rules()?.1 != nft
        || owner()? != initial
        || resolver
            .as_ref()
            .is_some_and(|capture| capture.unchanged().is_err())
        || files
            .iter()
            .any(|(key, first)| !generated(key).is_ok_and(|f| f == *first))
    {
        return Err(Error::Changed);
    }
    let summary = Summary {
        sections: rows.len(),
        nodes: d
            .nodes
            .iter()
            .filter(|n| !matches!(n.settings, NodeSettings::Shunt { .. }))
            .count(),
        profiles: d.profiles.len(),
        rules: d.rules.len(),
        acls: d.acls.len(),
        subscriptions: d.subscriptions.len(),
        listeners: d.listeners.iter().filter(|l| l.enabled).count(),
        exposed: d
            .listeners
            .iter()
            .filter(|l| l.enabled && l.exposure() == Exposure::Firewall4)
            .count(),
        wildcard6,
        widened,
        saved_full,
        effective_full,
        local_doh,
        warnings: review.differences,
        dns: c.dns,
        bridges: c.bridges,
        health: d.health.enabled,
    };
    Ok(Record {
        summary,
        candidate: d,
        evidence: Evidence {
            source: file,
            files,
            sockets: initial,
            table: nft,
            resolver,
        },
    })
}
