use super::{
    origin::{public, Endpoint, Origin},
    Error,
};
use crate::model::{Component, Document, NodeSettings, Route, Subscription, Update, UpdateSource};
use ipnet::IpNet;
use std::{
    fmt,
    net::{IpAddr, SocketAddr},
};

/// Trusted migration evidence. The controller freezes the imported
/// PassWall2 version rather than consulting the running OS on each hop.
#[derive(Default)]
pub struct Headers<'a> {
    pub passwall_version: Option<&'a str>,
    pub hardware: Hardware<'a>,
}
/// Explicit opt-in for this source and exact HTTPS origin. The controller
/// supplies precomputed identifiers. No hardware inspection happens here.
#[derive(Default)]
pub enum Hardware<'a> {
    #[default]
    Off,
    Literal {
        origin: &'a str,
    },
    OpenWrt {
        origin: &'a str,
        release: &'a str,
        model: &'a str,
        sha256: &'a str,
    },
}

/// Controller assertions for one resolution under the selected route.
/// Include every local address, site network and translation prefix.
/// Snapshot equality alone cannot prove current route availability or
/// inventory freshness. Recheck the controller lease before each dial.
pub struct Evidence<'a> {
    pub source: &'a Document,
    pub route: &'a Route,
    pub local: &'a [IpAddr],
    pub excluded: &'a [IpNet],
}

pub(super) enum Job<'a> {
    Subscription(&'a Subscription),
    Update(&'a Update),
}
impl Job<'_> {
    fn route(&self) -> &Route {
        match self {
            Self::Subscription(s) => &s.schedule.route,
            Self::Update(u) => &u.schedule.route,
        }
    }
}

/// Immutable planned request. Callers cannot turn a dry-run redirect into
/// a new download source or retrieve unredacted wire data.
pub struct Request<'a> {
    pub(super) source: &'a Document,
    pub(super) job: Job<'a>,
    pub(super) initial: Endpoint,
    allowed: Vec<Origin>,
    headers: String,
    #[cfg(all(target_os = "linux", feature = "isolated-rescue"))]
    pub(crate) no_redirects: bool,
    #[cfg(target_os = "linux")]
    geo: Option<Geo>,
}

#[cfg(target_os = "linux")]
enum Geo {
    Metadata(usize),
    Asset,
}

#[cfg(target_os = "linux")]
fn asset_redirect(url: &str) -> bool {
    let Some(rest) = url.strip_prefix(
        "https://release-assets.githubusercontent.com/github-production-release-asset/",
    ) else {
        return false;
    };
    let route = rest.split('?').next().unwrap_or_default();
    let Some((repo, file)) = route.split_once('/') else {
        return false;
    };
    !repo.starts_with('0')
        && repo.bytes().all(|b| b.is_ascii_digit())
        && repo.parse::<u64>().is_ok()
        && !file.is_empty()
        && file != "."
        && file != ".."
        && file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Request([redacted])")
    }
}

fn field(s: &str) -> Result<&str, Error> {
    if s.is_empty()
        || s.len() > 1024
        || s.trim() != s
        || !s.bytes().all(|b| (32..=126).contains(&b))
    {
        return Err(Error::Header);
    }
    Ok(s)
}
fn passwall(version: Option<&str>) -> Result<&str, Error> {
    let s = version.ok_or(Error::Version)?;
    if s.len() > 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
    {
        return Err(Error::Version);
    }
    let base = s.split('-').next().unwrap_or_default();
    if base.split('.').count() != 3
        || !base
            .split('.')
            .all(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(Error::Version);
    }
    Ok(base)
}
fn subscription_headers(
    s: &Subscription,
    origin: &Origin,
    h: Headers<'_>,
) -> Result<String, Error> {
    let mut out = match s.user_agent.as_ref().map(|s| s.0.as_str()) {
        None | Some("curl") => String::new(),
        Some("passwall2") => format!(
            "User-Agent: passwall2/{}\r\n",
            passwall(h.passwall_version)?
        ),
        Some(value) => format!("User-Agent: {}\r\n", field(value)?),
    };
    let approved = |value| Origin::approved(value).as_ref() == Ok(origin);
    match (s.hwid.as_ref().map(|s| s.0.as_str()), h.hardware) {
        (None | Some("0"), _) => {}
        (
            Some("1"),
            Hardware::OpenWrt {
                origin,
                release,
                model,
                sha256,
            },
        ) if approved(origin)
            && sha256.len() == 64
            && sha256.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f')) =>
        {
            out.push_str(&format!(
                "X-Device-OS: OpenWrt\r\nX-Ver-OS: {}\r\nX-Device-Model: {}\r\nX-HWID: {sha256}\r\n",
                field(release)?, field(model)?
            ));
        }
        (Some("1"), _) => return Err(Error::Hardware),
        (Some(id), Hardware::Literal { origin }) if approved(origin) => {
            out.push_str(&format!("X-HWID: {}\r\n", field(id)?));
        }
        _ => return Err(Error::Hardware),
    }
    Ok(out)
}

impl<'a> Request<'a> {
    /// Bind the job to this precise immutable snapshot and subscription.
    /// Missing and curl-sentinel agents omit the product-specific UA.
    pub fn subscription(
        source: &'a Document,
        id: &str,
        headers: Headers<'_>,
    ) -> Result<Self, Error> {
        if source.subscriptions.len() > 128 || id.len() > 64 {
            return Err(Error::Source);
        }
        let s = source
            .subscriptions
            .iter()
            .find(|s| s.id == id)
            .ok_or(Error::Source)?;
        let initial = Endpoint::parse(&s.url.0)?;
        let headers = subscription_headers(s, &initial.origin, headers)?;
        Self::new(source, Job::Subscription(s), initial, vec![], headers)
    }
    /// The controller supplies an approved initial URL. Additional HTTPS
    /// origins (scheme, host and port only) are allowed for databases only.
    pub fn update(
        source: &'a Document,
        component: Component,
        url: &str,
        origins: &[&str],
    ) -> Result<Self, Error> {
        if source.updates.len() > 5 {
            return Err(Error::Source);
        }
        let u = source
            .updates
            .iter()
            .find(|u| u.component == component)
            .ok_or(Error::Source)?;
        if origins.len() > 16 || (!origins.is_empty() && u.source != UpdateSource::Runetfreedom) {
            return Err(Error::Redirect);
        }
        let allowed = origins
            .iter()
            .map(|s| Origin::approved(s))
            .collect::<Result<_, _>>()?;
        Self::new(
            source,
            Job::Update(u),
            Endpoint::parse(url)?,
            allowed,
            concat!("User-Agent: Minos/", env!("CARGO_PKG_VERSION"), "\r\n").into(),
        )
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn geo_metadata(
        source: &'a Document,
        component: Component,
        url: &str,
        limit: usize,
    ) -> Result<Self, Error> {
        let mut r = Self::update(source, component, url, &[])?;
        r.geo = Some(Geo::Metadata(limit));
        Ok(r)
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn geo_asset(
        source: &'a Document,
        component: Component,
        url: &str,
    ) -> Result<Self, Error> {
        let mut r = Self::update(
            source,
            component,
            url,
            &["https://release-assets.githubusercontent.com"],
        )?;
        r.geo = Some(Geo::Asset);
        Ok(r)
    }
    #[cfg(target_os = "linux")]
    pub(super) fn update_limit(&self) -> usize {
        match self.geo {
            Some(Geo::Metadata(limit)) => limit,
            _ => 32 << 20,
        }
    }

    fn new(
        source: &'a Document,
        job: Job<'a>,
        initial: Endpoint,
        allowed: Vec<Origin>,
        headers: String,
    ) -> Result<Self, Error> {
        source.validate().map_err(|_| Error::Source)?;
        match job.route() {
            Route::Direct => {}
            Route::Node(id)
                if source
                    .nodes
                    .iter()
                    .any(|n| n.id == *id && !matches!(n.settings, NodeSettings::Shunt { .. })) => {}
            _ => return Err(Error::Route),
        }
        let plan = Self {
            source,
            job,
            initial,
            allowed,
            headers,
            #[cfg(all(target_os = "linux", feature = "isolated-rescue"))]
            no_redirects: false,
            #[cfg(target_os = "linux")]
            geo: None,
        };
        plan.head(&plan.initial)?;
        Ok(plan)
    }
    pub(super) fn head(&self, endpoint: &Endpoint) -> Result<String, Error> {
        if self.initial.origin != endpoint.origin && !self.allowed.contains(&endpoint.origin) {
            return Err(Error::Redirect);
        }
        let head = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\n{}Accept-Encoding: identity\r\nConnection: close\r\n\r\n",
            endpoint.target, endpoint.origin.authority(), self.headers
        );
        if head.len() > 8192 {
            return Err(Error::Header);
        }
        Ok(head)
    }
    /// Dry run only. Real hops must originate in authenticated responses.
    pub fn check_redirects(&self, locations: &[&str]) -> Result<(), Error> {
        if locations.len() > 5 {
            return Err(Error::Redirect);
        }
        let mut history = vec![self.initial.clone()];
        for location in locations {
            self.follow(&mut history, location)?;
        }
        Ok(())
    }
    pub(super) fn follow(&self, history: &mut Vec<Endpoint>, location: &str) -> Result<(), Error> {
        #[cfg(all(target_os = "linux", feature = "isolated-rescue"))]
        if self.no_redirects {
            return Err(Error::Redirect);
        }
        if history.len() > 5 {
            return Err(Error::Redirect);
        }
        #[cfg(target_os = "linux")]
        match self.geo {
            Some(Geo::Metadata(_)) => return Err(Error::Redirect),
            Some(Geo::Asset) if history.len() != 1 || !asset_redirect(location) => {
                return Err(Error::Redirect)
            }
            _ => {}
        }
        let next = history.last().ok_or(Error::Redirect)?.resolve(location)?;
        if history.contains(&next) {
            return Err(Error::Redirect);
        }
        self.head(&next)?;
        history.push(next);
        Ok(())
    }
    /// Dry run for a complete answer set. Pass no answers for literal IPs.
    pub fn check_answers(&self, evidence: Evidence<'_>, answers: &[IpAddr]) -> Result<(), Error> {
        self.pin(&self.initial, evidence, answers).map(|_| ())
    }
    pub(super) fn pin(
        &self,
        endpoint: &Endpoint,
        evidence: Evidence<'_>,
        answers: &[IpAddr],
    ) -> Result<SocketAddr, Error> {
        self.check_lease(&evidence)?;
        self.address(endpoint, evidence, answers)
    }
    pub(super) fn check_lease(&self, evidence: &Evidence<'_>) -> Result<(), Error> {
        if !std::ptr::eq(self.source, evidence.source) {
            return Err(Error::Source);
        }
        match (self.job.route(), evidence.route) {
            (Route::Node(a), Route::Node(b)) if a == b => {}
            (Route::Direct, Route::Direct) => {}
            _ => return Err(Error::Route),
        }
        if evidence.local.is_empty()
            || evidence.local.len() > 4096
            || evidence.excluded.is_empty()
            || evidence.excluded.len() > 4096
        {
            return Err(Error::Address);
        }
        Ok(())
    }
    fn address(
        &self,
        endpoint: &Endpoint,
        evidence: Evidence<'_>,
        answers: &[IpAddr],
    ) -> Result<SocketAddr, Error> {
        if answers.len() > 64 {
            return Err(Error::Address);
        }
        let literal = endpoint.origin.host.parse::<IpAddr>().ok();
        if literal.is_some() != answers.is_empty() {
            return Err(Error::Address);
        }
        let addresses = literal.as_slice();
        let candidates = if addresses.is_empty() {
            answers
        } else {
            addresses
        };
        if !candidates.iter().all(|&ip| {
            public(ip)
                && !evidence.local.iter().any(|a| a.to_canonical() == ip)
                && !evidence.excluded.iter().any(|n| match (n, ip) {
                    (IpNet::V6(prefix), IpAddr::V4(v4)) => prefix.contains(&v4.to_ipv6_mapped()),
                    _ => n.contains(&ip),
                })
        }) {
            return Err(Error::Address);
        }
        Ok(SocketAddr::new(candidates[0], endpoint.origin.port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Schedule, Weekday};
    fn fixture() -> Document {
        let mut source = Document::default();
        source.subscriptions.push(Subscription {
            id: "fixture".into(),
            url: "https://A.invalid:9443/a%2F?x=%2b+%20&y=%FF".into(),
            user_agent: Some("passwall2".into()),
            hwid: Some("0".into()),
            schedule: Schedule {
                route: Route::Direct,
                check: true,
                automatic: false,
                weekday: Weekday::Daily,
                hour: 0,
                minute: 0,
            },
            filter_mode: 0,
            include: vec![],
            exclude: vec![],
        });
        source
    }
    #[test]
    fn database_redirects_keep_only_public_product_agent() {
        let mut d = fixture();
        d.updates.push(Update {
            component: Component::Geoip,
            source: UpdateSource::Runetfreedom,
            schedule: d.subscriptions[0].schedule.clone(),
        });
        let r = Request::update(
            &d,
            Component::Geoip,
            "https://metadata.invalid/db",
            &["https://objects.invalid"],
        )
        .unwrap();
        let other = r
            .initial
            .resolve("https://objects.invalid/signed?key=%2F")
            .unwrap();
        for endpoint in [&r.initial, &other] {
            let head = r.head(endpoint).unwrap();
            assert!(head.contains(concat!(
                "User-Agent: Minos/",
                env!("CARGO_PKG_VERSION"),
                "\r\n"
            )));
            assert!(!head.contains("passwall2") && !head.contains("X-HWID"));
        }
    }
    #[test]
    fn exact_private_wire_material() {
        let mut d = fixture();
        for hwid in [None, Some("0".into())] {
            d.subscriptions[0].hwid = hwid;
            let r = Request::subscription(
                &d,
                "fixture",
                Headers {
                    passwall_version: Some("26.12.1-9"),
                    hardware: Hardware::Literal {
                        origin: "https://a.invalid:9443",
                    },
                },
            )
            .unwrap();
            let head = r.head(&r.initial).unwrap();
            assert!(head=="GET /a%2F?x=%2b+%20&y=%FF HTTP/1.1\r\nHost: a.invalid:9443\r\nUser-Agent: passwall2/26.12.1\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n");
            let evidence = Evidence {
                source: &d,
                route: &Route::Direct,
                local: &["1.1.1.1".parse().unwrap()],
                excluded: &["9.9.9.0/24".parse().unwrap()],
            };
            let pinned = r
                .pin(
                    &r.initial,
                    evidence,
                    &["8.8.8.8".parse().unwrap(), "8.8.4.4".parse().unwrap()],
                )
                .unwrap();
            assert!(pinned == "8.8.8.8:9443".parse().unwrap());
        }
        d.subscriptions[0].url = "https://[2606:4700:4700::1111]?x=%40".into();
        d.subscriptions[0].user_agent = Some("Private Agent/3".into());
        let r = Request::subscription(&d, "fixture", Headers::default()).unwrap();
        assert!(r.head(&r.initial).unwrap().starts_with("GET /?x=%40 HTTP/1.1\r\nHost: [2606:4700:4700::1111]\r\nUser-Agent: Private Agent/3\r\n"));
    }

    #[test]
    fn device_headers_require_approved_origin_and_do_not_escape() {
        let mut d = fixture();
        d.subscriptions[0].user_agent = Some("curl".into());
        d.subscriptions[0].hwid = Some("1".into());
        let hash = "a".repeat(64);
        let make = |origin, model| {
            Request::subscription(
                &d,
                "fixture",
                Headers {
                    hardware: Hardware::OpenWrt {
                        origin,
                        model,
                        release: "release",
                        sha256: &hash,
                    },
                    ..Default::default()
                },
            )
        };
        assert!(make("https://a.invalid", "device").is_err());
        assert!(make("https://a.invalid:9443", "device\r\nInjected").is_err());
        let r = make("https://A.invalid:9443", "device").unwrap();
        let same = r.initial.resolve("/new").unwrap();
        let head = r.head(&same).unwrap();
        assert!(!head.contains("User-Agent"));
        assert!(head.contains(&format!("X-Device-OS: OpenWrt\r\nX-Ver-OS: release\r\nX-Device-Model: device\r\nX-HWID: {hash}\r\n")));
        let other = r.initial.resolve("https://b.invalid/new").unwrap();
        assert!(r.head(&other).is_err());
    }
}
