use super::{
    runtime::{Fault, Process},
    PrivateConfig,
};
use crate::model::{Document, Health};
use serde_json::json;
use std::{
    collections::{BTreeMap, HashSet},
    net::IpAddr,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HealthState {
    Healthy,
    Failed,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transient {
    Reply,
    Disconnect,
}

fn retryable(code: Option<i32>, output: &[u8]) -> Option<Transient> {
    match (code, output) {
        (Some(0), b"404" | b"503") => Some(Transient::Reply),
        // Never sufficient on its own. A separate direct check must prove
        // transport loss. Certificate and local helper failures are terminal.
        (Some(28 | 35 | 52 | 55 | 56), b"000") => Some(Transient::Disconnect),
        _ => None,
    }
}

pub(super) struct Probe {
    pub(super) transient: Option<Transient>,
    pub(super) port: u16,
    timeout: Duration,
    interval: Duration,
    last: Option<Instant>,
    failures: u8,
    outcome: HealthState,
}
impl Probe {
    pub fn state(&self, now: Instant) -> HealthState {
        if self
            .last
            .is_some_and(|t| now.duration_since(t) < self.interval)
        {
            self.outcome
        } else {
            HealthState::Unknown
        }
    }
    pub fn reset(&mut self) {
        self.last = None;
        self.transient = None;
        self.failures = 0;
        self.outcome = HealthState::Unknown;
    }
    pub fn check(
        &mut self,
        url: &str,
        ca: Option<&Path>,
        ca_dir: Option<&Path>,
        deadline: Instant,
    ) -> Result<(), Fault> {
        let retry = self.interval * (1 << self.failures.saturating_sub(1).min(4));
        if self.last.is_some_and(|t| t.elapsed() < retry) {
            return Err(Fault::Backoff);
        }
        self.measure(url, ca, ca_dir, deadline)
    }
    // A commissioned active path needs more frequent proof than the
    // initial two-engine startup window. Never retry a failed probe here.
    pub fn success(&self) -> Result<Instant, Fault> {
        if self.state(Instant::now()) != HealthState::Healthy {
            return Err(Fault::Payload);
        }
        self.last.ok_or(Fault::Payload)
    }
    pub(super) fn measure(
        &mut self,
        url: &str,
        ca: Option<&Path>,
        ca_dir: Option<&Path>,
        deadline: Instant,
    ) -> Result<(), Fault> {
        let end = deadline.min(Instant::now() + self.timeout);
        let result = payload(
            Command::new("/usr/bin/curl"),
            url,
            self.port,
            ca,
            ca_dir,
            end,
            &mut self.transient,
        );
        self.record(result);
        result
    }
    fn record(&mut self, result: Result<(), Fault>) {
        self.outcome = match result {
            Ok(()) => HealthState::Healthy,
            Err(Fault::Payload) => HealthState::Failed,
            Err(_) => HealthState::Unknown,
        };
        self.last = Some(Instant::now());
        self.failures = if result.is_ok() {
            0
        } else {
            self.failures.saturating_add(1)
        };
    }
}

fn payload(
    mut cmd: Command,
    url: &str,
    port: u16,
    ca: Option<&Path>,
    ca_dir: Option<&Path>,
    end: Instant,
    cause: &mut Option<Transient>,
) -> Result<(), Fault> {
    *cause = None;
    cmd.env_clear();
    cmd.args([
        "-q",
        "--silent",
        "--proxy",
        "",
        "--proto",
        "=https",
        "--no-location",
        "--globoff",
        "--max-filesize",
        "4096",
        "--output",
        "/dev/null",
        "--write-out",
        "%{http_code}",
        "--connect-to",
        &format!("::127.0.0.1:{port}"),
        "--config",
        "-",
    ]);
    if let Some(path) = ca {
        cmd.arg("--cacert").arg(path);
    }
    if let Some(dir) = ca_dir {
        cmd.arg("--capath").arg(dir);
        // Keep a bounded, machine-readable exit before the hard supervisor deadline.
        let seconds = end
            .saturating_duration_since(Instant::now())
            .as_secs()
            .max(1);
        cmd.arg("--max-time").arg(seconds.to_string());
    }
    let input = format!("url = \"{url}\"\n");
    // A nonzero exit may be local. Only a completed authenticated HTTP
    // exchange can provide negative evidence for native eligibility.
    let mut proc = Process::launch(cmd, input.as_bytes(), end, true).map_err(|_| Fault::Helper)?;
    let (code, output) = proc.outcome(end).map_err(|_| Fault::Helper)?;
    *cause = retryable(code, &output);
    if code != Some(0) {
        return Err(Fault::Helper);
    }
    match output.as_slice() {
        b"204" => Ok(()),
        [b'2'..=b'5', b'0'..=b'9', b'0'..=b'9'] => Err(Fault::Payload),
        _ => Err(Fault::Helper),
    }
}

pub(super) struct Plan {
    pub probes: BTreeMap<String, Probe>,
    pub url: String,
}
impl Plan {
    #[cfg(test)]
    pub(super) fn same_static_input(&self, other: &Self) -> bool {
        self.url == other.url
            && self.probes.len() == other.probes.len()
            && self.probes.iter().all(|(id, p)| {
                other.probes.get(id).is_some_and(|q| {
                    p.port == q.port && p.timeout == q.timeout && p.interval == q.interval
                })
            })
    }
    pub fn oldest(&self) -> Result<Option<Instant>, Fault> {
        let mut oldest = None;
        for probe in self.probes.values() {
            let at = probe.success()?;
            oldest = Some(at.min(oldest.unwrap_or(at)));
        }
        Ok(oldest)
    }

    // At most four helpers per engine. All workers share one deadline,
    // including subsequent chunks. Never detach workers on partial failure.
    pub fn batch(
        &mut self,
        end: Instant,
        measure: impl Fn(&mut Probe, &str) -> Result<(), Fault> + Sync,
    ) -> Result<(), Fault> {
        self.oldest()?;
        let url = &self.url;
        let measure = &measure;
        let mut pending = self.probes.values_mut();
        while pending.len() != 0 {
            if Instant::now() >= end {
                return Err(Fault::Timeout);
            }
            std::thread::scope(|scope| {
                let mut jobs = Vec::with_capacity(4);
                let mut result = Ok(());
                for probe in pending.by_ref().take(4) {
                    match std::thread::Builder::new().spawn_scoped(scope, move || {
                        probe.success()?;
                        measure(probe, url)
                    }) {
                        Ok(job) => jobs.push(job),
                        Err(_) => {
                            result = Err(Fault::Helper);
                            break;
                        }
                    }
                }
                for job in jobs {
                    result = result.and(job.join().unwrap_or(Err(Fault::Helper)));
                }
                result
            })?;
        }
        if Instant::now() >= end {
            return Err(Fault::Timeout);
        }
        self.oldest().map(|_| ())
    }
    pub fn install(
        c: &mut PrivateConfig,
        h: &Health,
        ip: IpAddr,
        first: u16,
        qualification: Option<&Health>,
    ) -> Result<Self, Fault> {
        let h = qualification.unwrap_or(h);
        let rules = c.config["routing"]["rules"]
            .as_array()
            .ok_or(Fault::Config)?;
        let selected: HashSet<_> = rules
            .iter()
            .filter_map(|r| r["outboundTag"].as_str())
            .collect();
        let mut probes = BTreeMap::new();
        for (id, node) in &c.nodes {
            if qualification.is_none() && !selected.contains(node.tag.as_str()) {
                continue;
            }
            if probes.len() >= 64 {
                return Err(Fault::Config);
            }
            let port = first
                .checked_add(probes.len() as u16)
                .ok_or(Fault::Config)?;
            if port == 0
                || c.config["dns"]["servers"][0]["port"] == port
                || c.config["inbounds"]
                    .as_array()
                    .ok_or(Fault::Config)?
                    .iter()
                    .any(|v| v["port"] == port)
            {
                return Err(Fault::Config);
            }
            let timeout = h.timeout_secs.min(node.timeout_secs.unwrap_or(u16::MAX));
            probes.insert(
                id.clone(),
                Probe {
                    port,
                    timeout: Duration::from_secs(timeout.into()),
                    interval: Duration::from_secs(h.interval_secs.into()),
                    last: None,
                    failures: 0,
                    outcome: HealthState::Unknown,
                    transient: None,
                },
            );
        }
        if probes.is_empty() {
            return Ok(Self {
                probes,
                url: String::new(),
            });
        }
        // Require an explicit healthy path before accepting a new tunnel generation.
        let doc = Document {
            health: h.clone(),
            ..Document::default()
        };
        doc.validate().map_err(|_| Fault::Config)?;
        let ip = ip.to_canonical();
        if !h.enabled
            || h.timeout_secs > 30
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip == std::net::Ipv4Addr::BROADCAST
        {
            return Err(Fault::Config);
        }
        let url = h.probe.as_ref().ok_or(Fault::Config)?.0.clone();
        if !url
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\' | b'#'))
        {
            return Err(Fault::Config);
        }
        let authority = url
            .strip_prefix("https://")
            .ok_or(Fault::Config)?
            .split(['/', '?'])
            .next()
            .ok_or(Fault::Config)?;
        let suffix = authority.split_once(']').map_or(authority, |(_, s)| s);
        let dest = match suffix.split_once(':') {
            Some((_, s)) => s.parse::<u16>().map_err(|_| Fault::Config)?,
            None => 443,
        };
        for (id, p) in &probes {
            let tag = format!("probe-{}", p.port);
            // Fixed forward only. A loopback client cannot choose an arbitrary destination.
            c.config["inbounds"].as_array_mut().ok_or(Fault::Config)?.push(json!({"tag":tag,"listen":"127.0.0.1","port":p.port,"protocol":"dokodemo-door","settings":{"network":"tcp","address":ip,"port":dest}}));
            let out = &c.nodes[id].tag;
            c.config["routing"]["rules"]
                .as_array_mut()
                .ok_or(Fault::Config)?
                .push(json!({"inboundTag":[tag],"outboundTag":out}));
        }
        Ok(Self { probes, url })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn renewal_requires_every_selected_exit_and_keeps_oldest_stamp() {
        let mut plan = Plan {
            probes: BTreeMap::new(),
            url: String::new(),
        };
        assert_eq!(plan.oldest(), Ok(None));
        let old = Instant::now() - Duration::from_secs(5);
        for port in 1..=9 {
            plan.probes.insert(
                port.to_string(),
                Probe {
                    port,
                    timeout: Duration::from_secs(1),
                    interval: Duration::from_secs(60),
                    last: Some(if port == 7 { old } else { Instant::now() }),
                    failures: 0,
                    outcome: HealthState::Healthy,
                    transient: None,
                },
            );
        }
        assert_eq!(plan.oldest(), Ok(Some(old)));
        let end = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            plan.batch(Instant::now(), |_, _| unreachable!()),
            Err(Fault::Timeout)
        );
        assert_eq!(plan.oldest(), Ok(Some(old)));
        plan.batch(end, |p, _| {
            p.record(Ok(()));
            Ok(())
        })
        .unwrap();
        assert!(plan.oldest().unwrap().unwrap() > old);
        plan.probes
            .get_mut("7")
            .unwrap()
            .record(Err(Fault::Payload));
        assert_eq!(plan.oldest(), Err(Fault::Payload));
        assert_eq!(plan.batch(end, |_, _| unreachable!()), Err(Fault::Payload));
    }
    #[test]
    fn qualification_never_restamps_cached_or_expired_success() {
        let interval = Duration::from_secs(60);
        let mut p = Probe {
            port: 0,
            timeout: Duration::ZERO,
            interval,
            last: None,
            failures: 0,
            outcome: HealthState::Unknown,
            transient: None,
        };
        let check = |p: &mut Probe| p.success();
        assert_eq!(check(&mut p), Err(Fault::Payload));
        p.record(Ok(()));
        let last = p.last;
        assert_eq!(p.success().ok(), last);
        assert_eq!(p.last, last);
        p.last = Some(Instant::now() - interval);
        assert_eq!(check(&mut p), Err(Fault::Payload));
        p.record(Err(Fault::Helper));
        assert_eq!(check(&mut p), Err(Fault::Payload));
        assert_eq!(p.state(Instant::now()), HealthState::Unknown);
        p.record(Err(Fault::Payload));
        assert_eq!(check(&mut p), Err(Fault::Payload));
        assert_eq!(p.state(Instant::now()), HealthState::Failed);
    }
    #[test]
    fn only_a_confirmed_outage_may_be_retried() {
        assert_eq!(retryable(Some(0), b"404"), Some(Transient::Reply));
        assert_eq!(retryable(Some(0), b"503"), Some(Transient::Reply));
        assert_eq!(retryable(Some(35), b"000"), Some(Transient::Disconnect));
        for code in [2, 3, 7, 23, 26, 27, 51, 58, 60, 77, 90] {
            assert_eq!(retryable(Some(code), b"000"), None);
        }
        for status in [b"204", b"302", b"401", b"403", b"000"] {
            assert_eq!(retryable(Some(0), status), None);
        }
        assert_eq!(retryable(None, b""), None);
    }
    #[test]
    fn spawn_error_is_unknown_even_after_failure() {
        let interval = Duration::from_secs(5);
        let mut p = Probe {
            port: 1,
            timeout: interval,
            interval,
            last: None,
            failures: 0,
            outcome: HealthState::Unknown,
            transient: None,
        };
        p.record(Err(Fault::Payload));
        let t = p.last.unwrap();
        assert_eq!(p.state(t), HealthState::Failed);
        assert_eq!(p.state(t + interval), HealthState::Unknown);
        let result = payload(
            Command::new("/nonexistent/minos/helper"),
            "https://origin.test/",
            1,
            None,
            None,
            t + interval,
            &mut None,
        );
        assert_eq!(result, Err(Fault::Helper));
        p.record(result);
        assert_eq!(p.state(Instant::now()), HealthState::Unknown);
        assert_eq!(p.failures, 2);
        assert_eq!(p.check("", None, None, t + interval), Err(Fault::Backoff));
    }
}
