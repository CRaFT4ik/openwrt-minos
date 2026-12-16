use super::*;
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct PublicDocument {
    pub version: u32,
    pub revision: u64,
    pub client_vpn: bool,
    pub router_vpn: bool,
    pub kill_switch: bool,
    pub default_profile: String,
    pub default_dns: String,
    pub nodes: Vec<PublicNode>,
    pub profiles: Vec<Profile>,
    pub rules: Vec<Rule>,
    pub acls: Vec<Acl>,
    pub listeners: Vec<PublicListener>,
    pub dns: Vec<PublicDns>,
    pub subscriptions: Vec<PublicSubscription>,
    pub updates: Vec<Update>,
    pub start_delay_secs: u16,
    pub health_enabled: bool,
    pub log: Log,
}
#[derive(Debug, Serialize)]
pub struct PublicNode {
    pub id: String,
    pub subscription: Option<String>,
    pub kind: &'static str,
    pub insecure: bool,
    pub fingerprint: Option<Fingerprint>,
    pub profile: Option<String>,
}
#[derive(Debug, Serialize)]
pub struct PublicSubscription {
    pub id: String,
    pub schedule: Schedule,
    pub filter_mode: u8,
}
#[derive(Debug, Serialize)]
pub struct PublicListener {
    pub id: String,
    pub enabled: bool,
    pub bind: std::net::IpAddr,
    pub port: u16,
    pub kind: ListenerKind,
    pub authenticated: bool,
    pub route: Route,
    pub exposure: Exposure,
}
impl Document {
    pub fn public(&self) -> PublicDocument {
        PublicDocument {
            version: self.version,
            revision: self.revision,
            client_vpn: self.client_vpn,
            router_vpn: self.router_vpn,
            kill_switch: self.kill_switch,
            default_profile: self.default_profile.clone(),
            default_dns: self.default_dns.clone(),
            nodes: self
                .nodes
                .iter()
                .map(|n| {
                    let (kind, insecure, fingerprint, profile) = match &n.settings {
                        NodeSettings::Socks { .. } => ("socks", false, None, None),
                        NodeSettings::Shunt { profile } => {
                            ("shunt", false, None, Some(profile.clone()))
                        }
                        NodeSettings::VlessRealityVision(v) => (
                            "vless_reality_vision",
                            v.allow_insecure,
                            Some(v.fingerprint_override.unwrap_or(v.fingerprint)),
                            None,
                        ),
                    };
                    PublicNode {
                        id: n.id.clone(),
                        subscription: n.subscription.clone(),
                        kind,
                        insecure,
                        fingerprint,
                        profile,
                    }
                })
                .collect(),
            profiles: self.profiles.clone(),
            rules: self.rules.clone(),
            acls: self.acls.clone(),
            listeners: self
                .listeners
                .iter()
                .map(|l| PublicListener {
                    id: l.id.clone(),
                    enabled: l.enabled,
                    bind: l.bind,
                    port: l.port,
                    kind: l.kind,
                    authenticated: l.auth.is_some(),
                    route: l.route.clone(),
                    exposure: l.exposure(),
                })
                .collect(),
            dns: self
                .dns
                .iter()
                .map(|d| PublicDns {
                    id: d.id.clone(),
                    intercept_53: d.intercept_53,
                    block_853: d.block_853,
                    fake_dns: d.fake_dns,
                    edns_subnet: d.edns_subnet.clone(),
                    bootstrap: d.bootstrap.clone(),
                    hosts: d.hosts.clone(),
                    resolver: match &d.resolver {
                        Resolver::System => PublicResolver::System,
                        Resolver::Dnsmasq { local_doh } => PublicResolver::Dnsmasq {
                            local_doh: local_doh.clone(),
                        },
                        Resolver::Doh { route, .. } => PublicResolver::Doh {
                            route: route.clone(),
                        },
                        Resolver::TunnelTcp { upstream, node } => PublicResolver::TunnelTcp {
                            upstream: *upstream,
                            node: node.clone(),
                        },
                    },
                })
                .collect(),
            subscriptions: self
                .subscriptions
                .iter()
                .map(|s| PublicSubscription {
                    id: s.id.clone(),
                    schedule: s.schedule.clone(),
                    filter_mode: s.filter_mode,
                })
                .collect(),
            updates: self.updates.clone(),
            start_delay_secs: self.start_delay_secs,
            health_enabled: self.health.enabled,
            log: self.log.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PublicDns {
    pub id: String,
    pub intercept_53: bool,
    pub block_853: bool,
    pub fake_dns: bool,
    pub edns_subnet: Option<String>,
    pub bootstrap: Vec<std::net::IpAddr>,
    pub hosts: Vec<Mapping>,
    pub resolver: PublicResolver,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicResolver {
    System,
    Dnsmasq {
        local_doh: Vec<std::net::SocketAddr>,
    },
    Doh {
        route: Route,
    },
    TunnelTcp {
        upstream: std::net::SocketAddr,
        node: String,
    },
}
