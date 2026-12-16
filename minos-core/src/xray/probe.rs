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

pub(super) struct Probe {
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
    #[cfg(feature = "isolated-rescue")]
    pub fn renew(&mut self, url: &str, ca: &Path, dir: &Path) -> Result<(), Fault> {
        let now = Instant::now();
        if self.state(now) != HealthState::Healthy {
            return Err(Fault::Payload);
        }
        if self
            .last
            .is_some_and(|last| now.duration_since(last) < Duration::from_secs(4))
        {
            return Ok(());
        }
        self.measure(url, Some(ca), Some(dir), now + self.timeout)
    }
    fn measure(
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
) -> Result<(), Fault> {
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
    }
    let input = format!("url = \"{url}\"\n");
    // A nonzero exit may be local. Only a completed authenticated HTTP
    // exchange can provide negative evidence for native eligibility.
    let mut proc = Process::launch(cmd, input.as_bytes(), end, true).map_err(|_| Fault::Helper)?;
    match proc.finish(end).map_err(|_| Fault::Helper)?.as_slice() {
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
    #[cfg(feature = "isolated-rescue")]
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
        };
        let check = |p: &mut Probe| p.renew("", Path::new(""), Path::new(""));
        assert_eq!(check(&mut p), Err(Fault::Payload));
        p.record(Ok(()));
        let last = p.last;
        assert_eq!(check(&mut p), Ok(()));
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
    fn spawn_error_is_unknown_even_after_failure() {
        let interval = Duration::from_secs(5);
        let mut p = Probe {
            port: 1,
            timeout: interval,
            interval,
            last: None,
            failures: 0,
            outcome: HealthState::Unknown,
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
        );
        assert_eq!(result, Err(Fault::Helper));
        p.record(result);
        assert_eq!(p.state(Instant::now()), HealthState::Unknown);
        assert_eq!(p.failures, 2);
        assert_eq!(p.check("", None, None, t + interval), Err(Fault::Backoff));
    }
}
