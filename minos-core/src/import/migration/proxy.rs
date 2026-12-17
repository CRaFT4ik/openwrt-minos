//! Compare generated local proxy settings. No inference about TCP owners,
//! dual-stack bindings, DNS resolution or active packet delivery.
use super::{
    source::{Fault, File},
    *,
};
use serde_json::{json, Value};
use ProxyPaths::{Different, Matched, Missing, Unavailable, Unsupported as Unknown};
type Check<T = ()> = Result<T, ProxyPaths>;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Generated(String);
impl Generated {
    const MAIN: &str = "/tmp/etc/passwall2/acl/acl_default.json";
    pub(super) fn primary() -> Self {
        Self(Self::MAIN.into())
    }
    pub(super) fn is_primary(&self) -> bool {
        self.0 == Self::MAIN
    }
    pub(super) fn side(id: &str, http: bool) -> Option<Self> {
        if id.is_empty()
            || id.len() > 64
            || !id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            return None;
        }
        let suffix = if http { "+http" } else { "" };
        Some(Self(format!("/tmp/etc/passwall2/{id}{suffix}.json")))
    }
    pub(super) fn path(&self) -> &str {
        &self.0
    }
}

fn require(ok: bool) -> Check {
    if ok {
        Ok(())
    } else {
        Err(Different)
    }
}
fn parse(bytes: &[u8], fake: bool) -> Check<Value> {
    let root = crate::firewall::strict_json(bytes).map_err(|_| Unknown)?;
    let keys = root.as_object().ok_or(Unknown)?;
    if !keys.keys().all(|k| {
        matches!(
            k.as_str(),
            "env"
                | "log"
                | "dns"
                | "fakedns"
                | "inbounds"
                | "outbounds"
                | "policy"
                | "version"
                | "routing"
        )
    }) {
        return Err(Unknown);
    }
    require(
        root["env"] == json!({"XRAY_LOCATION_ASSET":"/usr/share/v2ray/"})
            && root["version"] == json!({"min":"26.9.9"})
            && root["policy"]
                == json!({"levels":{"0":{"statsUserUplink":false,"statsUserDownlink":false}}})
            && root["log"] == json!({"loglevel":"error"}),
    )?;
    // The importer only admits UseIPv4 for the remote query strategy.
    // The pool is separate from the DNS server and routing comparisons.
    require(if fake {
        root["fakedns"] == json!([{"ipPool":"198.18.0.0/16","poolSize":65535}])
    } else {
        root.get("fakedns").is_none()
    })?;
    // DNS dispatch uses synthetic inbound names. Never let a generated
    // server or outbound alias collide with a real inbound.
    let mut seen = BTreeSet::new();
    for row in root["inbounds"]
        .as_array()
        .ok_or(Unknown)?
        .iter()
        .filter(|v| v.get("tag").is_some())
        .chain(root["outbounds"].as_array().ok_or(Unknown)?)
        .chain(std::iter::once(&root["dns"]))
        .chain(root["dns"]["servers"].as_array().ok_or(Unknown)?)
    {
        let name = row["tag"].as_str().ok_or(Unknown)?;
        if name.is_empty() || name.contains('\0') || !seen.insert(name) {
            return Err(Unknown);
        }
    }
    Ok(root)
}
fn socks(l: &Listener) -> Value {
    json!({
        "port":l.port,"protocol":"socks","tag":"socks-in","listen":l.bind,
        "settings":{"udp":true,"auth":"noauth"},
        "sniffing":{"enabled":true,"routeOnly":true,"destOverride":["http","tls","quic"]}
    })
}
fn port(input: &Value, doc: &Document) -> Check<u16> {
    let n = input["port"]
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
        .ok_or(Unknown)?;
    require(n > 0 && !doc.listeners.iter().any(|l| l.enabled && l.port == n))?;
    Ok(n)
}
fn primary(doc: &Document, l: &Listener, bytes: &[u8]) -> Check {
    let main = doc
        .profiles
        .iter()
        .find(|p| p.id == doc.default_profile)
        .ok_or(Unknown)?;
    if !matches!(&l.route, Route::Profile(id) if *id == main.id)
        || main.sniffing != Sniffing::RouteOnly
    {
        return Err(Unknown);
    }
    let fake = main.fake_dns;
    let root = parse(bytes, fake)?;
    let mut overrides = vec!["http", "tls", "quic"];
    if fake {
        overrides.push("fakedns");
    }
    let [local, dns, tcp, udp] = root["inbounds"].as_array().ok_or(Unknown)?.as_slice() else {
        return Err(Different);
    };
    let d = port(dns, doc)?;
    let p = port(tcp, doc)?;
    require(
        p != d
            && *local == socks(l)
            && *dns
                == json!({"port":d,"protocol":"tunnel","tag":"dns-in","listen":"127.0.0.1","settings":{"allowedNetwork":"tcp,udp"}}),
    )?;
    for (row, proto) in [(tcp, "tcp"), (udp, "udp")] {
        require(
            *row == json!({
                "port":p,"protocol":"tunnel","tag":format!("{proto}_redir"),
                "streamSettings":{"sockopt":{"tproxy":"tproxy"}},
                "sniffing":{"enabled":true,"routeOnly":true,"destOverride":overrides,"metadataOnly":false},
                "settings":{"allowedNetwork":proto,"followRedirect":true}
            }),
        )?;
    }
    Ok(())
}

fn secondary(l: &Listener, http: Option<&Listener>, root: &Value) -> Check {
    let mut inbounds = vec![socks(l)];
    if let Some(h) = http {
        inbounds.push(json!({"port":h.port,"listen":h.bind,"protocol":"http","settings":{"allowTransparent":false}}));
    }
    require(root["inbounds"] == Value::Array(inbounds))?;
    // Check both the implicit first exit and the sole explicit fallback.
    require(
        root["outbounds"]
            == json!([
              {"tag":"direct","protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]},
               "streamSettings":{"sockopt":{"mark":255,"domainStrategy":"UseIP"}}},
              {"tag":"blackhole","protocol":"blackhole"}
            ]),
    )?;
    require(
        root["routing"]
            == json!({"domainStrategy":"IPOnDemand","domainMatcher":"hybrid",
    "rules":[{"network":"tcp,udp","ruleTag":"default","outboundTag":"direct"}]}),
    )
}
fn compare(
    doc: &Document,
    aliases: &Tags,
    bytes: &[u8],
    read: &mut impl FnMut(&Generated) -> Result<File, Fault>,
) -> Check {
    let mut listeners = doc.listeners.iter().filter(|l| l.enabled).peekable();
    let l = listeners.next().ok_or(Unknown)?;
    if l.id != "primary" || l.auth.is_some() || l.kind != ListenerKind::MixedUdp {
        return Err(Unknown);
    }
    primary(doc, l, bytes)?;
    let mut saved = vec![];
    while let Some(l) = listeners.next() {
        let h = listeners.next_if(|h| h.kind == ListenerKind::Http);
        let alias = aliases.get(&l.id).ok_or(Unknown)?;
        if saved.len() >= 16
            || l.kind != ListenerKind::MixedUdp
            || l.auth.is_some()
            || !matches!(l.route, Route::Direct)
            || h.is_some_and(|h| {
                h.id != format!("{}_http", l.id)
                    || h.auth.is_some()
                    || h.bind != l.bind
                    || !matches!(h.route, Route::Direct)
            })
            || !doc.profiles.iter().any(|p| {
                p.id == *alias
                    && p.id != doc.default_profile
                    && p.bindings.is_empty()
                    && !p.fake_dns
                    && !p.geoview_ip
                    && matches!(p.fallback, Route::Direct)
                    && p.strategy == Strategy::IpOnDemand
                    && p.sniffing == Sniffing::RouteOnly
            })
        {
            return Err(Unknown);
        }
        let key = Generated::side(&l.id, h.is_some()).ok_or(Unknown)?;
        let first = read(&key).map_err(|e| match e {
            Fault::Missing => Missing,
            Fault::Invalid(_) => Unknown,
            _ => Unavailable,
        })?;
        secondary(l, h, &parse(&first.bytes, false)?)?;
        saved.push((key, first));
    }
    if saved
        .into_iter()
        .any(|(key, first)| !read(&key).is_ok_and(|after| after == first))
    {
        return Err(Unavailable);
    }
    Ok(())
}
pub(super) fn check(
    doc: &Document,
    aliases: &Tags,
    bytes: &[u8],
    read: &mut impl FnMut(&Generated) -> Result<File, Fault>,
) -> ProxyPaths {
    compare(doc, aliases, bytes, read).err().unwrap_or(Matched)
}
