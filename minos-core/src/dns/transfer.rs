//! Standalone, disconnected guest. No UI, daemon or production entry point.
//! All transitions run under the same controller locks and a persistent,
//! separately commissioned output and forwarding barrier. No automatic
//! restoration of a plaintext backup on error. Recovery can move forward
//! only from an observed boundary of the last durable operation.
use super::syntax;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io;

mod host;
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq)]
#[cfg_attr(not(test), allow(dead_code))]
enum Action {
    Apply,
    Recover,
    Check,
    System,
}

const ACME: &str = "/acme.example/198.51.100.2";
const LIMIT: usize = 1024 * 1024;
type Result<T> = io::Result<T>;
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or_else(invalid)
}
fn checked<T, E>(r: std::result::Result<T, E>) -> Result<T> {
    r.map_err(|_| invalid())
}

/// Every section, in package order. Includes active backup options and
/// unrelated entries. Never derive Debug or pass configuration via argv.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    dhcp: Vec<Value>,
    proxy: Vec<Value>,
}
impl State {
    fn primary(&mut self) -> Result<&mut serde_json::Map<String, Value>> {
        let mut rows = self.dhcp.iter_mut().filter(|v| v[".type"] == "dnsmasq");
        let row = rows.next().ok_or_else(invalid)?;
        require(rows.next().is_none())?;
        row.as_object_mut().ok_or_else(invalid)
    }
}
fn local() -> Vec<String> {
    (5053..=5055).map(|p| format!("127.0.0.1#{p}")).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
enum Phase {
    Stop,
    Disable,
    Pin,
    Restart,
    Ready,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    original: State,
    context: [u8; 32],
    phase: Phase,
}
impl Intent {
    fn new(original: State, context: [u8; 32]) -> Self {
        Self {
            original,
            context,
            phase: Phase::Stop,
        }
    }
    fn encode(&self) -> Result<Vec<u8>> {
        let payload = checked(serde_json::to_vec(self))?;
        require(payload.len() <= LIMIT - 32)?;
        let mut out = Sha256::digest(&payload).to_vec();
        out.extend_from_slice(&payload);
        Ok(out)
    }
    fn decode(raw: &[u8]) -> Result<Self> {
        require((33..=LIMIT).contains(&raw.len()))?;
        let (hash, payload) = raw.split_at(32);
        require(hash == &Sha256::digest(payload)[..])?;
        checked(serde_json::from_slice(payload))
    }
}

fn projected(state: &State) -> Result<super::Config> {
    let mut sections = state.dhcp.iter().filter(|v| v[".type"] == "dnsmasq");
    let row = sections.next().ok_or_else(invalid)?;
    require(sections.next().is_none())?;
    let servers: Vec<String> = checked(serde_json::from_value(row["server"].clone()))?;
    checked(syntax::parse_uci(
        row["noresolv"] == "1",
        row["local"].as_str(),
        &servers,
    ))
}
struct Steps<'a> {
    original: &'a State,
    stopped: State,
    disabled: State,
    pinned: State,
}
impl<'a> Steps<'a> {
    fn new(original: &'a State) -> Result<Self> {
        let mut pinned = original.clone();
        let main = pinned.proxy.first_mut().ok_or_else(invalid)?;
        require(main[".type"] == "main" && main[".name"] == "config")?;
        let automatic = main["dnsmasq_config_update"] == "*";
        require(automatic || main["dnsmasq_config_update"] == "-")?;
        main["dnsmasq_config_update"] = json!("-");
        main["force_dns"] = json!("0");
        let mut stopped = original.clone();
        let dns = stopped.primary()?;
        let mut entries: Vec<String> = checked(serde_json::from_value(
            dns.get("server").cloned().unwrap_or(json!([])),
        ))?;
        entries.retain(|v| v.starts_with('/'));
        require(entries.iter().any(|v| v == ACME))?;
        if automatic {
            let saved = dns.remove("doh_backup_noresolv").ok_or_else(invalid)?;
            require(dns.remove("doh_server") == Some(json!(local())))?;
            // Only a backup retaining the reviewed split route is supported.
            require(dns.remove("doh_backup_server") == Some(json!([ACME])))?;
            match saved.as_str() {
                Some("-1") => {
                    dns.remove("noresolv");
                }
                Some("0" | "1") => {
                    dns.insert("noresolv".into(), saved);
                }
                _ => return Err(invalid()),
            }
            let mut restored = entries.clone();
            for (key, names) in [
                (
                    "canary_domains_icloud",
                    &["/mask.icloud.com/", "/mask-h2.icloud.com/"][..],
                ),
                ("canary_domains_mozilla", &["/use-application-dns.net/"][..]),
            ] {
                if main[key] != "0" {
                    restored.retain(|s| !names.contains(&s.as_str()))
                }
            }
            dns.insert("server".into(), json!(restored));
        }
        let disabled = State {
            dhcp: stopped.dhcp.clone(),
            proxy: pinned.proxy.clone(),
        };
        pinned.dhcp = stopped.dhcp.clone();
        let dns = pinned.primary()?;
        entries.extend(local());
        dns.insert("server".into(), json!(entries));
        dns.insert("noresolv".into(), json!("1"));
        Ok(Self {
            original,
            stopped,
            disabled,
            pinned,
        })
    }
    fn boundary(&self, p: Phase) -> (&State, &State) {
        match p {
            Phase::Stop => (self.original, &self.stopped),
            Phase::Disable => (&self.stopped, &self.disabled),
            Phase::Pin => (&self.disabled, &self.pinned),
            Phase::Restart | Phase::Ready => (&self.pinned, &self.pinned),
        }
    }
    fn expected_dns(&self, phase: Phase, state: &State, active: &super::Config) -> Result<()> {
        // A power cut between committing the pin and restarting dnsmasq
        // leaves either the exact old generation or the new one active.
        require(
            *active == projected(state)?
                || matches!(phase, Phase::Pin | Phase::Restart)
                    && state == &self.pinned
                    && *active == projected(&self.disabled)?,
        )
    }
    fn resume(&self, p: Phase, state: &State) -> Result<bool> {
        let (before, after) = self.boundary(p);
        require(state == before || state == after)?;
        Ok(state == after)
    }
}

const TABLE: &str = "minos_dns_hold";
fn barrier(system: bool) -> Vec<Value> {
    let mut out = vec![json!({"table":{"family":"inet","name":TABLE}})];
    for (hook, policy) in [("forward", "drop"), ("output", "accept")] {
        out.push(json!({"chain":{"family":"inet","table":TABLE,"name":hook,"type":"filter","hook":hook,"prio":300,"policy":policy}}));
    }
    for pass in [true, false] {
        if pass && !system {
            continue;
        }
        for proto in ["udp", "tcp"] {
            let port = json!({"match":{"op":"==","left":{"payload":{"protocol":proto,"field":"dport"}},"right":53}});
            let expr = if pass {
                json!([{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"eth1"}},
      {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"198.51.100.2"}},port,{"accept":null}])
            } else {
                json!([{"match":{"op":"!=","left":{"meta":{"key":"oifname"}},"right":"lo"}},port,{"drop":null}])
            };
            out.push(json!({"rule":{"family":"inet","table":TABLE,"chain":"output","expr":expr}}));
        }
    }
    out
}
fn fenced(rows: &[Value], system: bool) -> bool {
    let want = barrier(system);
    rows.len() == want.len()
        && rows.iter().zip(want).all(|(item, mut expected)| {
            let Some((kind, body)) = expected.as_object_mut().and_then(|o| o.iter_mut().next())
            else {
                return false;
            };
            let Some(id) = item[kind]["handle"].as_u64() else {
                return false;
            };
            body["handle"] = json!(id);
            id > 0 && item == &expected
        })
}
fn approval(zones: &[super::Exception], system: bool) -> Result<super::Approval> {
    let acme = checked(syntax::parse_included("server=/acme.example/198.51.100.2"))?;
    require(zones.contains(&acme[0]))?;
    for zone in zones {
        let domain = zone.domain.to_ascii_lowercase();
        require(
            (zone.target.is_none() || zone == &acme[0])
                && domain != "example"
                && domain != "minos.example"
                && !domain.ends_with(".minos.example"),
        )?;
    }
    Ok(super::Approval {
        domains: zones.to_vec(),
        system_confirmed: system,
        guarded: true,
    })
}

use super::{
    observe::Snapshot,
    openwrt::{self, Attestation, Firewall, Live},
    Answer, Check, Plan,
};
use crate::model::Resolver;
use host::{Host, Service};
use std::time::{Duration, Instant};

// Even after a crash between UCI commit and daemon reload, never stop or
// restart another operator's service. The ordinary full package/argv
// comparison remains mandatory at admission and after the guarded restart.
fn reviewed_proxy(p: &super::observe::ProxyProcess) -> bool {
    let port = p.listener.port();
    (5053..=5055).contains(&port)
        && p.listener == ([127, 0, 0, 1], port).into()
        && p.argv
            == [
                "/usr/sbin/https-dns-proxy",
                "-r",
                "https://198.51.100.2:8443/dns-query",
                "-p",
                &port.to_string(),
                "-b",
                "198.51.100.2",
                "-x",
                "-C",
                "/etc/minos-ca.pem",
                "-u",
                "nobody",
                "-g",
                "nogroup",
            ]
}
fn inspect(state: &State, s: &Snapshot, fw: Firewall, system: bool) -> Result<Plan> {
    let primary: Vec<_> = state
        .dhcp
        .iter()
        .filter(|v| v[".type"] == "dnsmasq")
        .collect();
    let data = checked(serde_json::to_vec(
        &json!({"dns":primary,"proxy":state.proxy}),
    ))?;
    let report = openwrt::assemble(
        &data,
        Live {
            instance: &s.instance,
            primary: s.primary,
            primary_listeners: &s.primary_listeners,
            generated: &s.generated,
            included: &s.included,
            proxies: &s.proxies,
            resolv_servers: &s.resolv_servers,
        },
        Attestation {
            generation: std::collections::hash_map::RandomState::new().hash_one(0u8),
            guarded_restart: true,
            firewall: fw,
            exclusive: true,
        },
    )
    .map_err(|why| {
        eprintln!("DNS inventory {why:?}");
        invalid()
    })?;
    let i = report.inventory;
    let server = ([198, 51, 100, 2], 53).into();
    require(i.resolv_servers.iter().all(|v| *v == server))?;
    let resolver = if system {
        require(report.endpoints.is_empty() && i.active.servers.iter().all(|v| *v == server))?;
        Resolver::System
    } else {
        require(
            report.endpoints.len() == 3
                && state.proxy[0]["heartbeat_domain"] == "-"
                && (fw == Firewall::Package) == (state.proxy[0]["force_dns"] == "1"),
        )?;
        let mut local_doh = vec![];
        for (port, ep) in (5053..=5055).zip(report.endpoints) {
            require(
                ep.listener == ([127, 0, 0, 1], port).into()
                    && ep.resolver_url == "https://198.51.100.2:8443/dns-query"
                    && ep.ca_certs_file.as_deref() == Some("/etc/minos-ca.pem")
                    && ep.force_http1
                    && ep.bootstrap == [server],
            )?;
            local_doh.push(ep.listener);
        }
        require(i.active.servers.iter().all(|v| local_doh.contains(v)))?;
        Resolver::Dnsmasq { local_doh }
    };
    checked(super::preflight(
        &resolver,
        &approval(&i.active.domains, system)?,
        &i,
    ))
}
use std::hash::BuildHasher;
fn canary() -> Result<Check> {
    let nonce = std::collections::hash_map::RandomState::new().hash_one(0u8);
    checked(Check::new(
        &format!("probe-{nonce:x}.minos.example"),
        Answer::A([209, 0, 0, 4]),
    ))
}
fn verify(host: &Host, expected: &State, context: [u8; 32], system: bool) -> Result<()> {
    let s = host.snapshot()?;
    require(host.context(&s) == context && host.state()? == *expected)?;
    let plan = inspect(expected, &s, host.guard()?, system)?;
    require(plan.changes.is_empty())?;
    eprintln!("DNS path checks");
    let evidence = plan
        .probe(&canary()?, Duration::from_secs(12))
        .map_err(|why| {
            eprintln!("DNS probe {why:?}");
            invalid()
        })?;
    require(
        plan.ready(&evidence) && host.guard()? == Firewall::Clear && host.state()? == *expected,
    )?;
    checked(s.unchanged())
}
fn settle<T>(mut f: impl FnMut() -> Result<T>) -> Result<T> {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        match f() {
            Err(_) if Instant::now() < end => std::thread::sleep(Duration::from_millis(300)),
            result => return result,
        }
    }
}

fn begin(host: &mut Host, action: Action) -> Result<Option<Intent>> {
    let state = host.state()?;
    let s = host.snapshot()?;
    let context = host.context(&s);
    let system = action == Action::System;
    eprintln!("DNS initial plan");
    let plan = inspect(&state, &s, host.guard()?, system)?;
    if system {
        verify(host, &state, context, true)?;
        return Ok(None);
    }
    let steps = Steps::new(&state)?;
    require((plan.changes.is_empty()) == (steps.pinned == state))?;
    eprintln!("DNS provider checks");
    for p in &s.proxies {
        canary()?
            .listener(p.listener, Duration::from_secs(4))
            .map_err(|why| {
                eprintln!("DNS provider {why:?}");
                invalid()
            })?;
    }
    checked(s.unchanged())?;
    require(host.state()? == state && checked(host.store.dns_record())?.is_none())?;
    let intent = Intent::new(state, context);
    checked(host.store.dns_publish(&intent.encode()?))?;
    Ok(Some(intent))
}

// Only an ignored test driver can reach this private guest implementation.
// System is independently authorized and never a recovery fallback.
#[cfg_attr(not(test), allow(dead_code))]
fn run(action: Action, mut cut: impl FnMut(Phase)) -> Result<()> {
    eprintln!("DNS admission");
    let mut host = Host::open(action == Action::System)?;
    eprintln!("DNS inventory");
    let mut intent = match checked(host.store.dns_record())? {
        Some(raw) => {
            let j = Intent::decode(&raw)?;
            require(
                action == Action::Recover
                    || j.phase == Phase::Ready && matches!(action, Action::Check | Action::Apply),
            )?;
            j
        }
        None => {
            require(matches!(action, Action::Apply | Action::System))?;
            let Some(j) = begin(&mut host, action)? else {
                return Ok(());
            };
            j
        }
    };
    let steps = Steps::new(&intent.original)?;
    loop {
        let phase = intent.phase;
        eprintln!("DNS phase {phase:?}");
        let state = host.state()?;
        let finished = steps.resume(phase, &state)?;
        let (_, after) = steps.boundary(phase);
        let s = host.snapshot()?;
        let fw = host.guard()?;
        require(
            host.context(&s) == intent.context
                && checked(host.store.dns_record())? == Some(intent.encode()?),
        )?;
        steps.expected_dns(phase, &state, &s.generated)?;
        intent.phase = match phase {
            Phase::Stop => {
                if !finished {
                    inspect(&state, &s, fw, false)?;
                    checked(s.unchanged())?;
                    host.service(Service::Stop, &state)?;
                    settle(|| {
                        let stopped = host.snapshot()?;
                        require(stopped.proxies.is_empty() && host.guard()? == Firewall::Clear)
                    })?;
                }
                Phase::Disable
            }
            Phase::Disable | Phase::Pin => {
                if !finished {
                    if steps.original != &steps.stopped && phase == Phase::Disable {
                        require(s.proxies.is_empty() && fw == Firewall::Clear)?;
                    }
                    host.commit(&state, after, phase == Phase::Pin)?;
                }
                if phase == Phase::Disable {
                    Phase::Pin
                } else {
                    Phase::Restart
                }
            }
            Phase::Restart => {
                host.service(
                    if s.proxies.is_empty() {
                        Service::Start
                    } else {
                        Service::Restart
                    },
                    after,
                )?;
                host.service(Service::Reload, after)?;
                settle(|| {
                    let current = host.snapshot()?;
                    require(
                        current.proxies.len() == 3
                            && current.replaced(&s)
                            && host.guard()? == Firewall::Clear,
                    )
                })?;
                verify(&host, after, intent.context, false)?;
                Phase::Ready
            }
            Phase::Ready => return verify(&host, after, intent.context, false),
        };
        require(host.state()? == *after)?;
        cut(phase);
        host.guard()?;
        checked(host.store.dns_publish(&intent.encode()?))?;
        if intent.phase == Phase::Ready {
            return Ok(());
        }
    }
}
