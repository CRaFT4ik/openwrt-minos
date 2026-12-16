use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct Secret(pub(crate) String);
impl From<&str> for Secret {
    fn from(s: &str) -> Self {
        Self(s.into())
    }
}
impl From<String> for Secret {
    fn from(s: String) -> Self {
        Self(s)
    }
}
impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}
// A masked export cannot accidentally be loaded as a replacement credential.
impl Serialize for Secret {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_none()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    pub version: u32,
    pub revision: u64,
    pub client_vpn: bool,
    pub router_vpn: bool,
    #[serde(default = "protected")]
    pub kill_switch: bool,
    pub default_profile: String,
    pub default_dns: String,
    pub nodes: Vec<Node>,
    pub profiles: Vec<Profile>,
    pub rules: Vec<Rule>,
    pub acls: Vec<Acl>,
    pub listeners: Vec<Listener>,
    pub dns: Vec<DnsProfile>,
    pub subscriptions: Vec<Subscription>,
    pub updates: Vec<Update>,
    pub start_delay_secs: u16,
    pub health: Health,
    pub log: Log,
}
fn protected() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub id: String,
    pub subscription: Option<String>,
    pub settings: NodeSettings,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum NodeSettings {
    VlessRealityVision(Vision),
    Socks {
        host: Secret,
        port: u16,
        auth: Option<Auth>,
    },
    Shunt {
        profile: String,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    pub username: Secret,
    pub password: Secret,
}
/// Raw TCP, REALITY and xtls-rprx-vision are fixed by the variant.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vision {
    pub host: Secret,
    pub port: u16,
    pub uuid: Secret,
    pub sni: Secret,
    pub public_key: Secret,
    pub short_id: Secret,
    pub spider_x: Option<Secret>,
    pub fingerprint: Fingerprint,
    pub fingerprint_override: Option<Fingerprint>,
    pub timeout_secs: u16,
    pub allow_insecure: bool,
    pub fragment: Option<Fragment>,
    pub noise: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fingerprint {
    Chrome,
    Firefox,
    Safari,
    Edge,
    Randomized,
    Random,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fragment {
    pub packets: Packets,
    pub length: Range,
    pub max_split: Range,
    pub delay_ms: Range,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Packets {
    Tlshello,
    All,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Range {
    pub start: u16,
    pub end: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Route {
    Node(String),
    Profile(String),
    Direct,
    Block,
    Default,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub id: String,
    pub strategy: Strategy,
    pub sniffing: Sniffing,
    pub geoview_ip: bool,
    pub fake_dns: bool,
    pub matcher: Matcher,
    pub bindings: Vec<Binding>,
    pub fallback: Route,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Matcher {
    Hybrid,
    Linear,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    AsIs,
    IpIfNonMatch,
    IpOnDemand,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sniffing {
    Off,
    RouteOnly,
    Override,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub rule: String,
    pub route: Route,
    pub fake_dns: bool,
    pub enabled: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub alternatives: Vec<Alternative>,
}
/// Alternatives are ORed. Fields within one alternative are ANDed.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alternative {
    pub selector: Selector,
    pub domains: Vec<Domain>,
    pub exclude_domains: Vec<Domain>,
    pub ips: Vec<Destination>,
    pub protocols: Vec<Protocol>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Domain {
    Full(String),
    Suffix(String),
    Keyword(String),
    Regexp(String),
    Geosite(String),
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Destination {
    Ip(String),
    Geoip(String),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Http,
    Tls,
    Bittorrent,
    Quic,
    Dns,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selector {
    pub sources: Vec<Source>,
    pub bridge: Option<String>,
    pub ports: Vec<Range>,
    pub transport: Transport,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Source {
    Ip(String),
    Mac(String),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
    Udp,
    Both,
}
impl Transport {
    pub fn overlaps(self, other: Self) -> bool {
        self == other || self == Self::Both || other == Self::Both
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acl {
    pub id: String,
    pub enabled: bool,
    pub selector: Selector,
    pub action: Access,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Access {
    Bypass,
    Protect { profile: String, dns: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    pub id: String,
    pub enabled: bool,
    pub bind: IpAddr,
    pub port: u16,
    pub kind: ListenerKind,
    pub auth: Option<Auth>,
    pub route: Route,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListenerKind {
    Mixed,
    MixedUdp,
    Http,
}
impl Listener {
    pub fn transport(&self) -> Transport {
        match self.kind {
            ListenerKind::MixedUdp => Transport::Both,
            _ => Transport::Tcp,
        }
    }
    pub fn exposure(&self) -> Exposure {
        if self.bind.to_canonical().is_loopback() {
            Exposure::Loopback
        } else {
            Exposure::Firewall4
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    Loopback,
    Firewall4,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsProfile {
    pub id: String,
    pub resolver: Resolver,
    pub intercept_53: bool,
    pub block_853: bool,
    pub bootstrap: Vec<IpAddr>,
    pub edns_subnet: Option<String>,
    pub hosts: Vec<Mapping>,
    pub fake_dns: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Resolver {
    System,
    TunnelTcp { upstream: SocketAddr, node: String },
    Dnsmasq { local_doh: Vec<SocketAddr> },
    Doh { endpoint: Secret, route: Route },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub domain: String,
    pub addresses: Vec<IpAddr>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subscription {
    pub id: String,
    pub url: Secret,
    pub hwid: Option<Secret>,
    pub user_agent: Option<Secret>,
    pub schedule: Schedule,
    pub filter_mode: u8,
    pub include: Vec<Secret>,
    pub exclude: Vec<Secret>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    pub component: Component,
    pub schedule: Schedule,
    pub source: UpdateSource,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateSource {
    Runetfreedom,
    SignedPackage,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Component {
    Geosite,
    Geoip,
    Xray,
    Geoview,
    Minos,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    pub check: bool,
    pub automatic: bool,
    pub weekday: Weekday,
    pub hour: u8,
    pub minute: u8,
    pub route: Route,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Weekday {
    Monday,
    Tuesday,
    Wednesday,
    Thursday,
    Friday,
    Saturday,
    Sunday,
    Daily,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    pub enabled: bool,
    pub interval_secs: u16,
    pub timeout_secs: u16,
    pub probe: Option<Secret>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Log {
    pub level: Level,
    pub max_kib: u16,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Off,
    Error,
    Warn,
    Info,
    Debug,
}

impl Default for Document {
    fn default() -> Self {
        Self {
            version: 1,
            revision: 0,
            client_vpn: true,
            router_vpn: false,
            kill_switch: true,
            default_profile: "main".into(),
            default_dns: "local".into(),
            nodes: vec![],
            rules: vec![],
            acls: vec![],
            subscriptions: vec![],
            updates: vec![],
            profiles: vec![Profile {
                id: "main".into(),
                strategy: Strategy::IpIfNonMatch,
                sniffing: Sniffing::RouteOnly,
                geoview_ip: false,
                fake_dns: false,
                matcher: Matcher::Hybrid,
                bindings: vec![],
                fallback: Route::Block,
            }],
            dns: vec![DnsProfile {
                id: "local".into(),
                resolver: Resolver::System,
                intercept_53: true,
                block_853: true,
                bootstrap: vec![],
                edns_subnet: None,
                hosts: vec![],
                fake_dns: false,
            }],
            listeners: vec![Listener {
                id: "proxy".into(),
                enabled: true,
                bind: std::net::Ipv4Addr::LOCALHOST.into(),
                port: 10800,
                kind: ListenerKind::Mixed,
                auth: None,
                route: Route::Profile("main".into()),
            }],
            start_delay_secs: 0,
            health: Health {
                enabled: false,
                interval_secs: 60,
                timeout_secs: 5,
                probe: None,
            },
            log: Log {
                level: Level::Warn,
                max_kib: 256,
            },
        }
    }
}
