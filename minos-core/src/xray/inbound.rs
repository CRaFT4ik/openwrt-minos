use super::{routing::Program, Error, PrivateConfig};
use crate::{model::*, transit};
use serde_json::{json, Value};
use std::{collections::HashSet, net::SocketAddr};

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Origin {
    Client,
    Router,
    /// ID of a protected ACL already selected by the kernel, including
    /// interface, source, network, ports and priority.
    Acl(String),
}

#[derive(Clone)]
pub struct Transparent {
    pub origin: Origin,
    pub port: u16,
}

/// Reserved exclusively for this engine by the DNS controller.
#[derive(Clone)]
pub struct FakePool {
    pub network: ipnet::Ipv4Net,
    pub size: u16,
}

pub struct Inputs {
    /// Controlled UDP resolver. Must never forward back to this engine.
    pub resolver: SocketAddr,
    pub transparent: Vec<Transparent>,
    pub fake: Option<FakePool>,
    /// Disjoint synthetic range owned by a different resolver/engine.
    /// Guard it even on an engine that does not issue fake answers.
    pub peer_fake: Option<ipnet::Ipv4Net>,
}
impl Inputs {
    pub(super) fn reserved(&self) -> Vec<ipnet::Ipv4Net> {
        self.fake
            .iter()
            .map(|pool| pool.network)
            .chain(self.peer_fake)
            .collect()
    }
}

fn listener(l: &Listener) -> Result<Value, Error> {
    // A second socket sharing an authenticated client's IP can inject
    // datagrams during UDP ASSOCIATE, even from a different source port.
    if l.kind == ListenerKind::MixedUdp && l.auth.is_some() {
        return Err(Error::Unsupported);
    }
    let http = l.kind == ListenerKind::Http;
    let mut settings = if http {
        json!({})
    } else {
        json!({"udp":l.kind==ListenerKind::MixedUdp,"auth":if l.auth.is_some(){"password"}else{"noauth"}})
    };
    if let Some(a) = &l.auth {
        if a.username.0.contains(':') {
            return Err(Error::Listener);
        }
        settings["accounts"] = json!([{"user":a.username.0,"pass":a.password.0}]);
    }
    Ok(
        json!({"listen":l.bind.to_canonical(),"port":l.port,"protocol":if http{"http"}else{"mixed"},"settings":settings}),
    )
}

fn selection<'a>(doc: &'a Document, o: &Origin) -> Result<&'a str, Error> {
    match o {
        Origin::Client if doc.client_vpn => Ok(&doc.default_profile),
        Origin::Router if doc.router_vpn => Ok(&doc.default_profile),
        Origin::Acl(id) if doc.client_vpn => {
            let a = doc
                .acls
                .iter()
                .find(|a| a.enabled && &a.id == id)
                .ok_or(Error::Listener)?;
            match &a.action {
                Access::Protect { profile, dns } if dns == &doc.default_dns => Ok(profile),
                _ => Err(Error::Unsupported),
            }
        }
        _ => Err(Error::Listener),
    }
}

#[cfg(target_os = "linux")]
pub(super) struct Adapter<'a> {
    pub next: u16,
    pub fronts: &'a mut Vec<crate::relay::server::Front>,
    pub dual_stack: &'a [u16],
}
#[cfg(not(target_os = "linux"))]
pub(super) type Adapter<'a> = &'a ();

pub(super) fn install(
    doc: &Document,
    policy: &transit::Policy,
    i: &Inputs,
    c: &mut PrivateConfig,
    binding: super::Binding,
    #[allow(unused_mut, unused_variables)] mut adapter: Option<Adapter<'_>>,
) -> Result<(), Error> {
    // The existing one-port diversion can only select the default client.
    // A caller preparing distinct router / ACL sockets must supply separate
    // kernel dispatch before activating them.
    if policy.router_vpn {
        return Err(Error::Unsupported);
    }
    if policy.transparent_port.is_some_and(|port| {
        !i.transparent
            .iter()
            .any(|t| t.origin == Origin::Client && t.port == port)
    }) {
        return Err(Error::Listener);
    }
    let reserved = i.reserved();
    for (index, pool) in reserved.iter().enumerate() {
        if pool.prefix_len() < 15
            || pool.addr() != pool.network()
            || !matches!(pool.addr().octets(), [198, 18 | 19, _, _])
            || reserved[..index]
                .iter()
                .any(|other| other.contains(pool) || pool.contains(other))
        {
            return Err(Error::Dns);
        }
        for link in &policy.internal {
            if let std::net::IpAddr::V4(addr) = link.network {
                let net = ipnet::Ipv4Net::new(addr, link.prefix).map_err(|_| Error::Transit)?;
                if net.contains(pool) || pool.contains(&net) {
                    return Err(Error::Dns);
                }
            }
        }
    }
    let dns = i.resolver;
    if !dns.ip().is_loopback() || dns.port() == 0 {
        return Err(Error::Dns);
    }
    let mut ports = HashSet::from([dns.port()]);
    let mut origins = HashSet::new();
    let mut program = Program::new(doc, c);
    for l in doc.listeners.iter().filter(|l| l.enabled) {
        if l.port == dns.port() {
            return Err(Error::Listener);
        }
        ports.insert(l.port);
        if l.kind == ListenerKind::MixedUdp {
            let native = program.check_udp(&l.route, !reserved.is_empty());
            #[cfg(target_os = "linux")]
            if let (Err(Error::UdpIsolationRequired), Some(a)) = (&native, adapter.as_mut()) {
                if l.auth.is_some() || !i.transparent.is_empty() {
                    return Err(Error::Unsupported);
                }
                program.check_relay(&l.route)?;
                let bind = l.bind.to_canonical();
                if bind.is_unspecified() && !a.dual_stack.contains(&l.port) {
                    return Err(Error::Listener);
                }
                let port = a.next;
                a.next = port.checked_add(2).ok_or(Error::Limit)?;
                if port == 0
                    || (port..a.next).any(|p| {
                        p == dns.port() || doc.listeners.iter().any(|x| x.enabled && x.port == p)
                    })
                {
                    return Err(Error::Listener);
                }
                let front = crate::relay::server::Front::new(SocketAddr::new(bind, l.port), port)
                    .map_err(|_| Error::Listener)?;
                // HTTP has its own parser and cannot negotiate UDP. Only the
                // adapter can authenticate to the UDP-capable inbound.
                program.add(json!({"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"udp":true,"auth":"password","accounts":[{"user":"relay","pass":front.key}]}}),&l.route)?;
                program.add(
                    json!({"listen":"127.0.0.1","port":port+1,"protocol":"http","settings":{}}),
                    &l.route,
                )?;
                a.fronts.push(front);
                continue;
            }
            native?;
        }
        program.add(listener(l)?, &l.route)?;
    }
    for t in &i.transparent {
        if t.port == 0 || !ports.insert(t.port) || !origins.insert(&t.origin) {
            return Err(Error::Listener);
        }
        let profile = selection(doc, &t.origin)?;
        let addresses: &[&str] = match binding {
            super::Binding::Legacy => &["::"],
            super::Binding::Loopback => &["127.0.0.1", "::1"],
        };
        for address in addresses {
            let socket = json!({"listen":address,"port":t.port,"protocol":"dokodemo-door",
            "settings":{"network":"tcp,udp","followRedirect":true},
            "streamSettings":{"sockopt":{"tproxy":"tproxy","mark":policy.socket}}});
            program.add(socket, &Route::Profile(profile.to_owned()))?;
        }
    }
    program.finish(i)
}
