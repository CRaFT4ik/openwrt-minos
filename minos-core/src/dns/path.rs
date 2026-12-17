//! Diagnostic comparison of the selected base resolver with UCI, generated
//! configuration, process identities and sockets. This creates no approval,
//! attestation, packet evidence or activation authority. In particular a
//! loopback probe could forward to an upstream and is deliberately omitted.
#[cfg(test)]
mod tests;

use super::{
    observe::ObserveError,
    openwrt::{self, Failure},
    ownership,
};
use crate::{
    model::{Document, Resolver},
    service::now,
};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{Builder, JoinHandle},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum State {
    Checking,
    Unavailable,
    Unconfirmed,
    Aligned,
    Mismatch,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Intent {
    System,
    Local,
    Tunnel,
    Doh,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Path {
    Unknown,
    System,
    Local,
    Mixed,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Proxy {
    Unknown,
    Absent,
    Stopped,
    Running,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Reason {
    None,
    Pending,
    Inventory,
    Stale,
    Ownership,
    Endpoint,
    Unsupported,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Report {
    revision: String,
    state: State,
    intent: Intent,
    path: Path,
    proxy: Proxy,
    servers: usize,
    listeners: usize,
    exceptions: usize,
    bootstrap: usize,
    ecs: usize,
    no_resolv: bool,
    automatic: bool,
    backup: bool,
    force_dns: bool,
    reason: Reason,
}
impl Report {
    fn empty(revision: u64, intent: Intent, reason: Reason) -> Self {
        Self {
            revision: revision.to_string(),
            intent,
            state: if reason == Reason::None {
                State::Checking
            } else {
                State::Unavailable
            },
            reason,
            path: Path::Unknown,
            proxy: Proxy::Unknown,
            servers: 0,
            listeners: 0,
            exceptions: 0,
            bootstrap: 0,
            ecs: 0,
            no_resolv: false,
            automatic: false,
            backup: false,
            force_dns: false,
        }
    }
    pub(crate) fn valid(&self) -> bool {
        let Ok(revision) = self.revision.parse::<u64>() else {
            return false;
        };
        if matches!(self.state, State::Checking | State::Unavailable) {
            return self == &Self::empty(revision, self.intent, self.reason);
        }
        let proxy_ok = match self.proxy {
            Proxy::Unknown => false,
            Proxy::Absent => {
                self.bootstrap == 0 && self.ecs == 0 && !self.automatic && !self.force_dns
            }
            Proxy::Stopped => self.bootstrap > 0 && self.ecs <= self.bootstrap,
            Proxy::Running => {
                self.ecs <= self.listeners
                    && self.bootstrap >= self.listeners
                    && self.bootstrap <= self.listeners.saturating_mul(32)
            }
        };
        revision.to_string() == self.revision
            && self.servers <= 128
            && self.listeners <= 16
            && self.exceptions <= 4096
            && self.bootstrap <= 512
            && self.ecs <= 16
            && proxy_ok
            && self.backup == (self.automatic && self.proxy == Proxy::Running)
            && (self.listeners > 0) == (self.proxy == Proxy::Running)
            && (self.servers == 0) == (self.path == Path::Unknown)
            && (self.state != State::Aligned
                || (self.reason == Reason::None
                    && !self.automatic
                    && !self.force_dns
                    && !self.backup
                    && match self.intent {
                        Intent::System => self.path == Path::System,
                        Intent::Local => {
                            self.no_resolv
                                && self.path == Path::Local
                                && self.servers == self.listeners
                        }
                        _ => false,
                    }))
    }
}

// Do not move credentials, URLs or policy graphs into the worker.
struct Input {
    revision: u64,
    intent: Intent,
    servers: Vec<SocketAddr>,
}
impl From<&Document> for Input {
    fn from(d: &Document) -> Self {
        // The controller only admits validated confirmed documents.
        let profile = d
            .dns
            .iter()
            .find(|p| p.id == d.default_dns)
            .expect("validated DNS reference");
        let (intent, servers) = match &profile.resolver {
            Resolver::System => (Intent::System, vec![]),
            Resolver::Dnsmasq { local_doh } => (Intent::Local, local_doh.clone()),
            Resolver::TunnelTcp { .. } => (Intent::Tunnel, vec![]),
            Resolver::Doh { .. } => (Intent::Doh, vec![]),
        };
        Self {
            revision: d.revision,
            intent,
            servers,
        }
    }
}
impl Input {
    fn failed(&self, err: Failure) -> Report {
        let reason = match err {
            Failure::Drift | Failure::Observation(ObserveError::Stale) => Reason::Stale,
            Failure::Pending => Reason::Pending,
            Failure::Ownership => Reason::Ownership,
            Failure::Endpoint
            | Failure::SelfDependency
            | Failure::Observation(ObserveError::Listener) => Reason::Endpoint,
            _ => Reason::Inventory,
        };
        Report::empty(self.revision, self.intent, reason)
    }
    fn assess(&self, s: &openwrt::Report) -> Report {
        let i = &s.inventory;
        let c = &i.active;
        let mut r = Report::empty(self.revision, self.intent, Reason::None);
        r.no_resolv = c.no_resolv;
        r.automatic = i.automatic;
        r.backup = i.backup_present;
        r.force_dns = i.force_dns;
        r.exceptions = c.domains.iter().filter(|d| d.target.is_some()).count();
        r.ecs = s.endpoints.iter().filter(|e| e.ecs).count();
        r.bootstrap = s.endpoints.iter().map(|e| e.bootstrap.len()).sum();
        r.proxy = match &i.proxy {
            None => Proxy::Absent,
            Some(p) if p.running => {
                r.listeners = p.listeners.len();
                Proxy::Running
            }
            Some(_) => Proxy::Stopped,
        };
        let mut local = 0;
        for addr in c
            .servers
            .iter()
            .chain(i.resolv_servers.iter().filter(|_| !c.no_resolv))
        {
            r.servers += 1;
            local += usize::from(addr.ip().is_loopback());
        }
        r.path = if r.servers == 0 {
            Path::Unknown
        } else if local == 0 {
            Path::System
        } else if local == r.servers {
            Path::Local
        } else {
            Path::Mixed
        };
        // This checks the same structural constraints used at handover. The
        // inventory itself cannot supply operator approval of exceptions.
        let domains_ok = ownership::check_domains(&c.domains, i).is_ok();
        let (state, reason) = match self.intent {
            Intent::Doh | Intent::Tunnel => (State::Unconfirmed, Reason::Unsupported),
            Intent::Local
                if ownership::check_proxy(&self.servers, i).is_err()
                    || !c.no_resolv
                    || !i.persisted.no_resolv
                    || c.servers != self.servers
                    || i.persisted.servers != self.servers =>
            {
                (State::Mismatch, Reason::Endpoint)
            }
            Intent::System if r.path != Path::System => (State::Mismatch, Reason::Endpoint),
            _ if !domains_ok || r.automatic || r.force_dns || r.backup => {
                (State::Unconfirmed, Reason::Ownership)
            }
            Intent::System if ownership::system_inventory(i).is_err() => {
                (State::Mismatch, Reason::Endpoint)
            }
            _ => (State::Aligned, Reason::None),
        };
        r.state = state;
        r.reason = reason;
        r
    }
}

/// Validate just the observed source of a migration proposal. Package
/// ownership and packet readiness are checked independently at activation.
pub(crate) fn migration(s: &openwrt::Report, local: bool) -> Option<Resolver> {
    let i = &s.inventory;
    ownership::check_domains(&i.active.domains, i).ok()?;
    if local {
        let servers = &i.active.servers;
        ownership::check_proxy(servers, i).ok()?;
        if !i.active.no_resolv || !i.persisted.no_resolv || i.persisted.servers != *servers {
            return None;
        }
        Some(Resolver::Dnsmasq {
            local_doh: servers.clone(),
        })
    } else {
        ownership::system_inventory(i).ok()?;
        Some(Resolver::System)
    }
}

// The age includes the observation itself. Never refresh a timestamp on a
// read. There is only one joinable worker, even during revision changes.
const AGE: Duration = Duration::from_secs(9);
struct Sample {
    at: Duration,
    report: Report,
}
impl Sample {
    fn fresh(&self, revision: u64, time: Duration) -> bool {
        self.report.revision == revision.to_string()
            && time.checked_sub(self.at).is_some_and(|age| age < AGE)
    }
}
#[derive(Default)]
pub(crate) struct Cache {
    last: Option<Sample>,
    worker: Option<JoinHandle<Sample>>,
    cancelled: Arc<AtomicBool>,
}
impl Cache {
    pub(crate) fn read(&mut self, doc: &Document) -> Report {
        let input = Input::from(doc);
        let intent = input.intent;
        let empty = |reason| Report::empty(doc.revision, intent, reason);
        let Ok(at) = now() else {
            return empty(Reason::Stale);
        };
        if let Some(worker) = &self.worker {
            if !worker.is_finished() {
                return empty(Reason::None);
            }
            self.last = self.worker.take().and_then(|w| w.join().ok());
        }
        if let Some(s) = &self.last {
            if s.fresh(doc.revision, at) {
                return s.report.clone();
            }
            self.last = None;
        }
        let cancelled = self.cancelled.clone();
        let deadline = Instant::now() + Duration::from_secs(7);
        self.worker = Builder::new()
            .spawn(move || {
                let live = || !cancelled.load(Ordering::Acquire) && Instant::now() < deadline;
                let result = openwrt::capture_while(&live)
                    .and_then(|snapshot| snapshot.report(Default::default()));
                let mut report = match result {
                    Ok(observed) => input.assess(&observed),
                    Err(err) => input.failed(err),
                };
                if !live() || !report.valid() {
                    report = input.failed(Failure::Drift);
                }
                Sample { at, report }
            })
            .ok();
        empty(if self.worker.is_some() {
            Reason::None
        } else {
            Reason::Inventory
        })
    }
}
impl Drop for Cache {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
