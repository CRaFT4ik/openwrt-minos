//! The access wire format has no field capable of carrying listener credentials.
use super::{
    object, present,
    sources::{Details, Input, Summary},
    DraftError,
    DraftError::*,
};
use crate::model::{
    Acl, Component, DnsProfile, Document, Listener, ListenerKind, NodeSettings, Profile, PublicDns,
    PublicResolver, Resolver, Route, Rule, Schedule, Update, UpdateSource,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Section {
    Acls,
    Listeners,
    Profiles,
    Rules,
    RouteProfiles,
    RuleIds,
    Nodes,
    NodeDetails,
    Feeds,
    Dns,
    DnsProfiles,
    SubscriptionSchedules,
    Updates,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Proxy {
    id: String,
    enabled: bool,
    bind: IpAddr,
    port: u16,
    kind: ListenerKind,
    authenticated: bool,
    route: Route,
}
impl From<&Listener> for Proxy {
    fn from(l: &Listener) -> Self {
        Self {
            id: l.id.clone(),
            enabled: l.enabled,
            bind: l.bind,
            port: l.port,
            kind: l.kind,
            authenticated: l.auth.is_some(),
            route: l.route.clone(),
        }
    }
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
enum Item {
    Source(Summary),
    Details(Details),
    Dns(PublicDns),
    Job { id: String, schedule: Schedule },
    Rule(Rule),
    Profile(Profile),
    Acl(Acl),
    Proxy(Proxy),
    Reference { id: String },
}
impl Item {
    fn matches(&self, section: Section) -> bool {
        matches!(
            (self, section),
            (Self::Details(_), Section::NodeDetails)
                | (Self::Dns(_), Section::DnsProfiles)
                | (
                    Self::Job { .. },
                    Section::SubscriptionSchedules | Section::Updates
                )
                | (Self::Rule(_), Section::Rules)
                | (Self::Profile(_), Section::RouteProfiles)
                | (Self::Acl(_), Section::Acls)
                | (Self::Proxy(_), Section::Listeners)
                | (
                    Self::Reference { .. },
                    Section::Profiles
                        | Section::Nodes
                        | Section::Dns
                        | Section::RuleIds
                        | Section::Feeds
                )
        )
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Op {
    Insert,
    Replace,
    Remove,
    Move,
}

pub(super) fn some_object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    object(d).map(Some)
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Row {
    pub(super) section: Section,
    op: Op,
    id: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    index: Option<usize>,
    #[serde(
        default,
        deserialize_with = "some_object",
        skip_serializing_if = "Option::is_none"
    )]
    value: Option<Item>,
}
fn component_id(component: Component) -> &'static str {
    match component {
        Component::Geosite => "geosite",
        Component::Geoip => "geoip",
        Component::Xray => "xray",
        Component::Geoview => "geoview",
        Component::Minos => "minos",
    }
}

fn schedule(value: &Item, active: &Document) -> Result<Schedule, DraftError> {
    let Item::Job { schedule, .. } = value else {
        return Err(Malformed);
    };
    // Mirror the scheduler's concrete transport choices. Keep disabled
    // jobs representable even when their saved path is currently blocked.
    if schedule.check {
        match &schedule.route {
            Route::Direct => {}
            Route::Node(id)
                if active
                    .nodes
                    .iter()
                    .any(|n| n.id == *id && !matches!(n.settings, NodeSettings::Shunt { .. })) => {}
            _ => return Err(Malformed),
        }
    } else if schedule.automatic {
        return Err(Malformed);
    }
    Ok(schedule.clone())
}

fn dns_profile(value: &Item, old: Option<&DnsProfile>) -> Result<DnsProfile, DraftError> {
    let Item::Dns(p) = value else {
        return Err(Malformed);
    };
    let resolver = match (&p.resolver, old.map(|d| &d.resolver)) {
        (PublicResolver::Doh { route }, Some(Resolver::Doh { endpoint, .. })) => Resolver::Doh {
            endpoint: endpoint.clone(),
            route: route.clone(),
        },
        (PublicResolver::Doh { .. }, _) | (_, Some(Resolver::Doh { .. })) => return Err(Malformed),
        (PublicResolver::System, _) => Resolver::System,
        (PublicResolver::TunnelTcp { upstream, node }, _) => Resolver::TunnelTcp {
            upstream: *upstream,
            node: node.clone(),
        },
        (PublicResolver::Dnsmasq { local_doh }, _) => Resolver::Dnsmasq {
            local_doh: local_doh.clone(),
        },
    };
    Ok(DnsProfile {
        id: p.id.clone(),
        resolver,
        intercept_53: p.intercept_53,
        block_853: p.block_853,
        bootstrap: p.bootstrap.clone(),
        edns_subnet: p.edns_subnet.clone(),
        hosts: p.hosts.clone(),
        fake_dns: p.fake_dns,
    })
}
impl Row {
    // After duplicate-sensitive typed decoding, check the public JSON shape.
    // Serde also accepts positional arrays for structs and objects for unit
    // variants. Only the spelling of an already parsed IP may normalize.
    pub(super) fn check_wire(&self, bytes: &[u8]) -> Result<(), DraftError> {
        let wire: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| Malformed)?;
        let submitted = &wire["patch"]["row"];
        let mut canonical = serde_json::to_value(self).map_err(|_| Malformed)?;
        if matches!(self.value, Some(Item::Proxy(_))) {
            let bind = &submitted["value"]["bind"];
            if !bind.is_string() {
                return Err(Malformed);
            }
            canonical["value"]["bind"] = bind.clone();
        }
        if *submitted != canonical {
            return Err(Malformed);
        }
        Ok(())
    }

    pub(super) fn valid(&self) -> bool {
        let editable = match self.section {
            Section::NodeDetails | Section::Feeds => !matches!(self.op, Op::Move),
            Section::SubscriptionSchedules => matches!(self.op, Op::Replace),
            Section::Acls
            | Section::Listeners
            | Section::Rules
            | Section::RouteProfiles
            | Section::DnsProfiles
            | Section::Updates => true,
            _ => false,
        };
        editable
            && self.index.is_some() == matches!(self.op, Op::Insert | Op::Move)
            && self.value.is_some() == matches!(self.op, Op::Insert | Op::Replace)
            && self.value.as_ref().is_none_or(|v| {
                if let Item::Source(summary) = v {
                    return matches!(self.section, Section::NodeDetails | Section::Feeds)
                        && summary.id == self.id
                        && summary.valid(self.section == Section::Feeds);
                }
                v.matches(self.section)
                    && match v {
                        Item::Dns(d) => d.id == self.id,
                        Item::Job { id, .. } => *id == self.id,
                        Item::Rule(r) => r.id == self.id,
                        Item::Profile(p) => p.id == self.id,
                        Item::Acl(a) => a.id == self.id,
                        Item::Proxy(l) => {
                            l.id == self.id && !(matches!(self.op, Op::Insert) && l.authenticated)
                        }
                        Item::Source(_) | Item::Details(_) | Item::Reference { .. } => false,
                    }
            })
    }

    pub(super) fn apply(
        &self,
        active: &Document,
        private: Option<&Input>,
    ) -> Result<Document, DraftError> {
        if !self.valid() || (private.is_some() && !matches!(self.value, Some(Item::Source(_)))) {
            return Err(Malformed);
        }
        let mut d = active.clone();
        match self.section {
            Section::NodeDetails => {
                if active
                    .nodes
                    .iter()
                    .any(|n| n.id == self.id && n.subscription.is_some())
                {
                    return Err(Malformed);
                }
                self.edit(
                    &mut d.nodes,
                    |n| &n.id,
                    |value, old| match value {
                        Item::Source(s) => s.node(old, private),
                        _ => Err(Malformed),
                    },
                )?;
            }
            Section::Feeds => self.edit(
                &mut d.subscriptions,
                |s| &s.id,
                |value, old| match value {
                    Item::Source(s) => s.feed(old, private),
                    _ => Err(Malformed),
                },
            )?,
            Section::DnsProfiles => {
                if matches!(self.op, Op::Remove)
                    && active
                        .dns
                        .iter()
                        .any(|p| p.id == self.id && matches!(p.resolver, Resolver::Doh { .. }))
                {
                    return Err(Malformed);
                }
                self.edit(&mut d.dns, |p| &p.id, dns_profile)?;
            }
            Section::SubscriptionSchedules => self.edit(
                &mut d.subscriptions,
                |s| &s.id,
                |value, old| {
                    let mut job = old.ok_or(Malformed)?.clone();
                    job.schedule = schedule(value, active)?;
                    Ok(job)
                },
            )?,
            Section::Updates => self.edit(
                &mut d.updates,
                |u| component_id(u.component),
                |value, _| {
                    let component = Component::deserialize(serde::de::value::StrDeserializer::<
                        serde::de::value::Error,
                    >::new(&self.id))
                    .map_err(|_| Malformed)?;
                    let source = match component {
                        Component::Geosite | Component::Geoip => UpdateSource::Runetfreedom,
                        Component::Xray | Component::Geoview | Component::Minos => {
                            UpdateSource::SignedPackage
                        }
                    };
                    Ok(Update {
                        component,
                        source,
                        schedule: schedule(value, active)?,
                    })
                },
            )?,
            Section::Rules => self.edit(
                &mut d.rules,
                |r| &r.id,
                |value, _| match value {
                    Item::Rule(r) => Ok(r.clone()),
                    _ => Err(Malformed),
                },
            )?,
            Section::RouteProfiles => self.edit(
                &mut d.profiles,
                |p| &p.id,
                |value, _| match value {
                    Item::Profile(p) => Ok(p.clone()),
                    _ => Err(Malformed),
                },
            )?,
            Section::Acls => self.edit(
                &mut d.acls,
                |a| &a.id,
                |value, _| match value {
                    Item::Acl(a) => Ok(a.clone()),
                    _ => Err(Malformed),
                },
            )?,
            Section::Listeners => self.edit(
                &mut d.listeners,
                |l| &l.id,
                |value, old| {
                    let Item::Proxy(p) = value else {
                        return Err(Malformed);
                    };
                    let auth = old.and_then(|l| l.auth.clone());
                    if auth.is_some() != p.authenticated {
                        return Err(Malformed);
                    }
                    Ok(Listener {
                        id: p.id.clone(),
                        enabled: p.enabled,
                        bind: p.bind,
                        port: p.port,
                        kind: p.kind,
                        route: p.route.clone(),
                        auth,
                    })
                },
            )?,
            _ => return Err(Malformed),
        }
        d.validate().map_err(|_| Malformed)?;
        Ok(d)
    }

    fn edit<T: Serialize>(
        &self,
        rows: &mut Vec<T>,
        id: impl Fn(&T) -> &str,
        build: impl FnOnce(&Item, Option<&T>) -> Result<T, DraftError>,
    ) -> Result<(), DraftError> {
        let found = rows.iter().position(|v| id(v) == self.id);
        match (self.op, found, self.index, &self.value) {
            (Op::Insert, None, Some(i), Some(v)) if i <= rows.len() => {
                rows.insert(i, build(v, None)?)
            }
            (Op::Replace, Some(i), None, Some(v)) => {
                let updated = build(v, Some(&rows[i]))?;
                // The source builders compare private fields before returning.
                // All other edits retain credentials and can compare masked views.
                if !matches!(self.value, Some(Item::Source(_)))
                    && serde_json::to_vec(&updated).map_err(|_| Malformed)?
                        == serde_json::to_vec(&rows[i]).map_err(|_| Malformed)?
                {
                    return Err(NoChanges);
                }
                rows[i] = updated;
            }
            (Op::Move, Some(i), Some(to), None) if to < rows.len() => {
                if i == to {
                    return Err(NoChanges);
                }
                let row = rows.remove(i);
                rows.insert(to, row);
            }
            (Op::Remove, Some(i), None, None) => {
                rows.remove(i);
            }
            _ => return Err(Malformed),
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod pages {
    use super::*;
    const PAGE: usize = 24;
    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        section: Section,
        offset: usize,
    }
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Catalog {
        section: Section,
        revision: String,
        total: usize,
        offset: usize,
        items: Vec<Item>,
    }
    impl std::fmt::Debug for Catalog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Catalog(..)")
        }
    }
    impl Catalog {
        pub(crate) fn read(d: &Document, payload: &[u8]) -> Result<Self, DraftError> {
            let req: Request = crate::draft::decode(payload)?;
            if serde_json::from_slice::<serde_json::Value>(payload).map_err(|_| Malformed)?
                != serde_json::to_value(&req).map_err(|_| Malformed)?
            {
                return Err(Malformed);
            }
            let Request { section, offset } = req;
            let total = match section {
                Section::Acls => d.acls.len(),
                Section::Listeners => d.listeners.len(),
                Section::Profiles | Section::RouteProfiles => d.profiles.len(),
                Section::Rules | Section::RuleIds => d.rules.len(),
                Section::Nodes | Section::NodeDetails => d.nodes.len(),
                Section::Dns | Section::DnsProfiles => d.dns.len(),
                Section::Updates => d.updates.len(),
                Section::SubscriptionSchedules | Section::Feeds => d.subscriptions.len(),
            };
            if offset > total {
                return Err(Malformed);
            }
            let mut items = Vec::new();
            // Reserve 256 bytes for bounded envelope, counters and separators.
            let mut remaining = crate::draft::MAX_REPLY - 256;
            for i in offset..total.min(offset + PAGE) {
                let item = match section {
                    Section::NodeDetails => Item::Details(Details::from(&d.nodes[i])),
                    Section::Feeds => Item::Reference {
                        id: d.subscriptions[i].id.clone(),
                    },
                    Section::DnsProfiles => Item::Dns(PublicDns::from(&d.dns[i])),
                    Section::SubscriptionSchedules => Item::Job {
                        id: d.subscriptions[i].id.clone(),
                        schedule: d.subscriptions[i].schedule.clone(),
                    },
                    Section::Updates => Item::Job {
                        id: component_id(d.updates[i].component).into(),
                        schedule: d.updates[i].schedule.clone(),
                    },
                    Section::Rules => Item::Rule(d.rules[i].clone()),
                    Section::RouteProfiles => Item::Profile(d.profiles[i].clone()),
                    Section::RuleIds => Item::Reference {
                        id: d.rules[i].id.clone(),
                    },
                    Section::Acls => Item::Acl(d.acls[i].clone()),
                    Section::Listeners => Item::Proxy(Proxy::from(&d.listeners[i])),
                    Section::Profiles => Item::Reference {
                        id: d.profiles[i].id.clone(),
                    },
                    Section::Nodes => Item::Reference {
                        id: d.nodes[i].id.clone(),
                    },
                    Section::Dns => Item::Reference {
                        id: d.dns[i].id.clone(),
                    },
                };
                let len = serde_json::to_vec(&item).map_err(|_| Unavailable)?.len();
                if len > remaining {
                    if items.is_empty() {
                        return Err(Unavailable);
                    }
                    break;
                }
                remaining -= len;
                items.push(item);
            }
            Ok(Self {
                section,
                revision: d.revision.to_string(),
                total,
                offset,
                items,
            })
        }
        pub(crate) fn valid(&self) -> bool {
            self.revision
                .parse::<u64>()
                .is_ok_and(|v| v.to_string() == self.revision)
                && self.total
                    <= match self.section {
                        Section::Nodes
                        | Section::NodeDetails
                        | Section::Acls
                        | Section::Rules
                        | Section::RuleIds => 1024,
                        Section::Updates => 5,
                        _ => 128,
                    }
                && self.offset <= self.total
                && self.items.len() <= PAGE.min(self.total - self.offset)
                && self.items.is_empty() == (self.offset == self.total)
                && self.items.iter().all(|i| i.matches(self.section))
        }
    }
}
#[cfg(target_os = "linux")]
pub use pages::Catalog;
