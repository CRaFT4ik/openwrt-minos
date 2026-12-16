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
    port: u16,
    timeout: Duration,
    interval: Duration,
    last: Option<Instant>,
    failures: u8,
}
impl Probe {
    pub fn state(&self, now: Instant) -> HealthState {
        if self.failures > 0 {
            HealthState::Failed
        } else if self
            .last
            .is_some_and(|t| now.duration_since(t) < self.interval)
        {
            HealthState::Healthy
        } else {
            HealthState::Unknown
        }
    }
    pub fn reset(&mut self) {
        self.last = None;
        self.failures = 0;
    }
    pub fn check(&mut self, url: &str, ca: Option<&Path>, deadline: Instant) -> Result<(), Fault> {
        let retry = self.interval * (1 << self.failures.saturating_sub(1).min(4));
        if self.last.is_some_and(|t| t.elapsed() < retry) {
            return Err(Fault::Backoff);
        }
        let end = deadline.min(Instant::now() + self.timeout);
        let result = payload(url, self.port, ca, end);
        self.last = Some(Instant::now());
        self.failures = if result.is_ok() {
            0
        } else {
            self.failures.saturating_add(1)
        };
        result
    }
}

fn payload(url: &str, port: u16, ca: Option<&Path>, end: Instant) -> Result<(), Fault> {
    let mut cmd = Command::new("/usr/bin/curl");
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
    let input = format!("url = \"{url}\"\n");
    let mut proc = Process::launch(cmd, input.as_bytes(), end, true).map_err(|_| Fault::Payload)?;
    if proc.finish(end).map_err(|_| Fault::Payload)? == b"204" {
        Ok(())
    } else {
        Err(Fault::Payload)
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
    ) -> Result<Self, Fault> {
        let rules = c.config["routing"]["rules"]
            .as_array()
            .ok_or(Fault::Config)?;
        let selected: HashSet<_> = rules
            .iter()
            .filter_map(|r| r["outboundTag"].as_str())
            .collect();
        let mut probes = BTreeMap::new();
        for (id, node) in &c.nodes {
            if !selected.contains(node.tag.as_str()) {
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
