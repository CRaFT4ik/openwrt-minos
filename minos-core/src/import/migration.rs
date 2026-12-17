//! On-demand fixed-source UCI inventory. No runtime, preview or candidate
//! is returned. Only the aggregate report survives the worker.
mod bypass;
#[cfg(test)]
mod bypass_tests;
mod owners;
#[cfg(test)]
mod owners_tests;
mod parity;
#[cfg(test)]
mod parity_tests;
mod proxy;
#[cfg(test)]
mod proxy_tests;
mod source;
#[cfg(test)]
mod tests;
use super::*;
use crate::service::now;
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    thread::{Builder, JoinHandle},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Checking,
    Unavailable,
    Missing,
    Pending,
    Invalid,
    Unsupported,
    Observed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    None,
    Source,
    Stale,
    Limit,
    Duplicate,
    Syntax,
    Policy,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Routing {
    Unchecked,
    Missing,
    Unavailable,
    Unsupported,
    Different,
    Matched,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Sockets {
    Unchecked,
    Unavailable,
    Missing,
    Different,
    Observed,
    Wildcard6,
    Disabled,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Bypass {
    Unchecked,
    None,
    Unavailable,
    Unsupported,
    Different,
    Matched,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProxyPaths {
    Unchecked,
    Disabled,
    Matched,
    Different,
    Missing,
    Unavailable,
    Unsupported,
}
type Tags = std::collections::BTreeMap<String, String>;
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    revision: String,
    state: State,
    reason: Reason,
    routing: Routing,
    sockets: Sockets,
    proxy_paths: ProxyPaths,
    bypass: Bypass,
    enabled: usize,
    expected_full: usize,
    full: usize,
    dns: usize,
    sections: usize,
    nodes: usize,
    profiles: usize,
    rules: usize,
    acls: usize,
    listeners: usize,
    subscriptions: usize,
    mapped: usize,
    unknown: usize,
}
impl Report {
    fn empty(revision: u64, state: State, reason: Reason) -> Self {
        Self {
            revision: revision.to_string(),
            state,
            reason,
            routing: Routing::Unchecked,
            sockets: Sockets::Unchecked,
            proxy_paths: ProxyPaths::Unchecked,
            bypass: Bypass::Unchecked,
            enabled: 0,
            expected_full: 0,
            full: 0,
            dns: 0,
            sections: 0,
            nodes: 0,
            profiles: 0,
            rules: 0,
            acls: 0,
            listeners: 0,
            subscriptions: 0,
            mapped: 0,
            unknown: 0,
        }
    }
    fn failed(&mut self, err: ImportError) {
        self.state = State::Invalid;
        self.reason = match err {
            Malformed => Reason::Syntax,
            Limit => Reason::Limit,
            Unsupported => {
                self.state = State::Unsupported;
                Reason::Unknown
            }
            Duplicate => Reason::Duplicate,
            InvalidPolicy => Reason::Policy,
        }
    }
    #[cfg(test)]
    fn inspect(revision: u64, rows: Vec<Section>) -> Self {
        Self::assess(revision, rows, |_, _, _| {
            (Routing::Missing, Sockets::Unavailable)
        })
    }
    #[cfg(test)]
    fn assess(
        revision: u64,
        rows: Vec<Section>,
        compare: impl FnOnce(&Document, &Tags, Option<&Fragment>) -> (Routing, Sockets),
    ) -> Self {
        Self::survey(revision, rows, compare, || None)
    }
    #[cfg(test)]
    fn survey(
        revision: u64,
        rows: Vec<Section>,
        compare: impl FnOnce(&Document, &Tags, Option<&Fragment>) -> (Routing, Sockets),
        table: impl FnOnce() -> Option<Vec<u8>>,
    ) -> Self {
        Self::inspect_paths(
            revision,
            rows,
            |doc, tags, fragment, _| {
                let (r, s) = compare(doc, tags, fragment);
                (
                    r,
                    s,
                    if s == Sockets::Disabled {
                        ProxyPaths::Disabled
                    } else {
                        ProxyPaths::Unavailable
                    },
                )
            },
            table,
        )
    }
    fn inspect_paths(
        revision: u64,
        mut rows: Vec<Section>,
        compare: impl FnOnce(
            &Document,
            &Tags,
            Option<&Fragment>,
            &Tags,
        ) -> (Routing, Sockets, ProxyPaths),
        table: impl FnOnce() -> Option<Vec<u8>>,
    ) -> Self {
        // The importer reduces an empty shunt alias to Direct. Preserve the
        // actual section relationship privately for the generated file check.
        let aliases = rows
            .iter()
            .filter(|s| s.kind == "socks")
            .filter_map(|s| Some((s.id.clone(), s.peek("node").ok()?.to_owned())))
            .collect();
        let tags = rows
            .iter()
            .filter(|s| s.kind == "shunt_rules")
            .filter_map(|s| Some((s.id.clone(), s.peek("remarks").ok()?.to_string())))
            .collect();
        let mut r = Self::empty(revision, State::Observed, Reason::None);
        r.sections = rows.len();
        for row in &rows {
            match row.kind.as_str() {
                "nodes" if row.is("protocol", "_shunt") => r.profiles += 1,
                "nodes" => r.nodes += 1,
                "shunt_rules" => r.rules += 1,
                "acl_rule" => r.acls += 1,
                "socks" => r.listeners += 1,
                "subscribe_list" => r.subscriptions += 1,
                _ => (),
            }
        }
        let mut checks = Preview::default();
        let result = passwall::inspect(&mut rows, &mut checks);
        r.mapped = checks.mapped.len();
        r.unknown = checks
            .unsupported
            .iter()
            .filter(|f| f.blocking)
            .filter_map(|f| f.section)
            .collect::<BTreeSet<_>>()
            .len();
        match result {
            Err(e) => r.failed(e),
            Ok(_) if r.unknown != 0 || r.mapped != r.sections => r.failed(Unsupported),
            Ok((doc, fragment)) => {
                (r.routing, r.sockets, r.proxy_paths) =
                    compare(&doc, &tags, fragment.as_ref(), &aliases);
                bypass::assess(&doc, &mut r, table);
            }
        }
        r
    }
    pub(crate) fn valid(&self) -> bool {
        if !self
            .revision
            .parse::<u64>()
            .is_ok_and(|r| r.to_string() == self.revision)
            || (self.state == State::Observed) == (self.routing == Routing::Unchecked)
            || (self.state == State::Observed) == (self.sockets == Sockets::Unchecked)
            || (self.state == State::Observed) == (self.proxy_paths == ProxyPaths::Unchecked)
            || (self.sockets == Sockets::Disabled) != (self.proxy_paths == ProxyPaths::Disabled)
            || self.proxy_paths == ProxyPaths::Matched && self.routing != Routing::Matched
            || self.sections > 4096
            || !self.valid_bypass()
            || self.mapped > self.sections
            || self.unknown > self.sections - self.mapped
        {
            return false;
        }
        let counts = [
            self.nodes,
            self.profiles,
            self.rules,
            self.acls,
            self.listeners,
            self.subscriptions,
        ];
        if counts.iter().any(|&v| v > self.sections) || counts.iter().sum::<usize>() > self.sections
        {
            return false;
        }
        match self.state {
            State::Checking | State::Pending | State::Missing => {
                self.sections == 0 && self.reason == Reason::None
            }
            State::Unavailable => {
                self.sections == 0 && matches!(self.reason, Reason::Source | Reason::Stale)
            }
            State::Invalid => matches!(
                self.reason,
                Reason::Limit | Reason::Duplicate | Reason::Syntax | Reason::Policy
            ),
            State::Unsupported => self.reason == Reason::Unknown && self.sections > 0,
            State::Observed => {
                self.reason == Reason::None && self.sections > 0 && self.sections == self.mapped
            }
        }
    }
}
struct Sample {
    at: Duration,
    report: Report,
}
impl Sample {
    fn fresh(&self, revision: u64, t: Duration) -> bool {
        self.report.revision == revision.to_string()
            && t.checked_sub(self.at)
                .is_some_and(|age| age < Duration::from_secs(9))
    }
}
#[derive(Default)]
pub(crate) struct Cache {
    worker: Option<JoinHandle<Sample>>,
    last: Option<Sample>,
}
impl Cache {
    pub(crate) fn read(&mut self, revision: u64) -> Report {
        let stale = || Report::empty(revision, State::Unavailable, Reason::Stale);
        let checking = || Report::empty(revision, State::Checking, Reason::None);
        let Ok(at) = now() else {
            return stale();
        };
        if let Some(worker) = &self.worker {
            if !worker.is_finished() {
                return checking();
            }
            self.last = self.worker.take().and_then(|w| w.join().ok());
        }
        if let Some(last) = &self.last {
            if last.fresh(revision, at) {
                return last.report.clone();
            }
            self.last = None;
        }
        let until = Instant::now() + Duration::from_secs(7);
        self.worker = Builder::new()
            .spawn(move || {
                let mut report = source::read(revision);
                if !report.valid() || Instant::now() >= until {
                    report = Report::empty(revision, State::Unavailable, Reason::Stale);
                }
                Sample { at, report }
            })
            .ok();
        if self.worker.is_some() {
            checking()
        } else {
            stale()
        }
    }
}
impl Drop for Cache {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
