//! One on-demand observer per service. No commands or parameters from RPC.
//! Retain only the redacted projection plus the original netlink watch.
use super::*;
use crate::{
    firewall,
    service::now,
    topology::{Evidence, Watch},
    transaction::exchange_limited,
};
use std::{
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{Builder, JoinHandle},
    time::{Duration, Instant},
};

const CONFIG: &str = r#"
import { cursor } from 'uci';
let c=cursor(), n=0, enabled=0;
if (!c.load('firewall')) exit(2);
let changes=c.changes('firewall');
if (type(changes)!='object'||length(keys(changes))) exit(2);
c.foreach('firewall','defaults',function(s){
    n++;
    for (let k in ['flow_offloading','flow_offloading_hw']) {
        if (!(k in s) || s[k]=='0') continue;
        if (s[k]!='1') exit(2);
        enabled=1;
    }
});
if (n!=1) exit(2);
printf('%d',enabled);
"#;
const AGE: Duration = Duration::from_secs(9);

struct Read {
    until: Instant,
    cancelled: Arc<AtomicBool>,
}
impl Read {
    fn command(&self, program: &str, args: &[&str], max: usize) -> Option<Vec<u8>> {
        let mut cmd = Command::new(program);
        cmd.env_clear().current_dir("/").args(args);
        let budget = self
            .until
            .checked_duration_since(Instant::now())?
            .min(Duration::from_secs(2));
        if self.cancelled.load(Ordering::Acquire) || budget.is_zero() {
            return None;
        }
        exchange_limited(cmd, b"", budget, max).ok()
    }
    fn network(&self) -> Option<Net> {
        let read = |obj, op| self.command("/bin/ubus", &["-t", "1", "call", obj, op], 512 << 10);
        Net::read(
            &read("network.interface", "dump")?,
            &read("network.device", "status")?,
        )
    }
    fn offload(&self, net: &Net) -> Offload {
        if net.hardware() {
            return Offload::Enabled;
        }
        let config = self.command("/usr/bin/ucode", &["-e", CONFIG], 1);
        let tables = self.command("/usr/sbin/nft", &["-nja", "list", "ruleset"], 1 << 20);
        offload(config.as_deref(), tables.as_deref())
    }
    fn docker(&self, inv: &Inventory) -> Docker {
        use crate::topology::{docker, Error};
        let mut r = Docker::default();
        let capture = || docker::diagnostic(inv, self.until);
        match capture() {
            Ok(None) => r.state = DockerState::Absent,
            Ok(Some(s)) if capture().is_ok_and(|second| second.as_ref() == Some(&s)) => {
                r.state = DockerState::Observed;
                r.dormant = usize::from(s.inert());
                r.bridges = s.bridges.len();
                r.endpoints = s.endpoints;
                r.publications = s.ports.len();
            }
            Err(Error::Conflict | Error::Invalid) => r.state = DockerState::Unsupported,
            _ => (),
        }
        r
    }
    fn collect(&self, input: &Input) -> Result<(Report, Evidence), Blocker> {
        let mut live = Watch::subscribe()
            .and_then(Watch::acquire)
            .map_err(|_| Blocker::Topology)?;
        let first = self.network().ok_or(Blocker::Netifd)?;
        let state = self.offload(&first);
        let docker = self.docker(live.inventory());
        let second = self.network().ok_or(Blocker::Netifd)?;
        if second != first || self.offload(&second) != state {
            return Err(Blocker::Stale);
        }
        if self.until <= Instant::now() {
            return Err(Blocker::Stale);
        }
        live.reobserve().map_err(|_| Blocker::Stale)?;
        let report = observed(input, live.inventory(), &first, state, docker);
        live.check().map_err(|_| Blocker::Stale)?;
        if !report.valid() || self.until <= Instant::now() {
            return Err(Blocker::Stale);
        }
        Ok((report, live))
    }
}
fn offload(config: Option<&[u8]>, bytes: Option<&[u8]>) -> Offload {
    let tables = bytes.and_then(|b| firewall::decode(b).ok());
    if config == Some(b"1")
        || tables.as_ref().is_some_and(|t| {
            t.iter().any(|o| {
                o.get("flowtable").is_some()
                    || o["rule"]["expr"]
                        .as_array()
                        .is_some_and(|expr| expr.iter().any(|s| s.get("flow").is_some()))
            })
        })
    {
        return Offload::Enabled;
    }
    if config == Some(b"0")
        && tables.as_ref().is_some_and(|t| {
            t.first()
                .is_some_and(|o| o["metainfo"]["json_schema_version"] == 1)
                && t.iter().skip(1).all(|o| {
                    o.as_object().is_some_and(|m| {
                        m.len() == 1
                            && m.iter().all(|(k, v)| {
                                matches!(
                                    k.as_str(),
                                    "table"
                                        | "chain"
                                        | "rule"
                                        | "set"
                                        | "map"
                                        | "element"
                                        | "counter"
                                        | "quota"
                                        | "limit"
                                        | "ct helper"
                                        | "ct timeout"
                                        | "ct expectation"
                                        | "synproxy"
                                ) && v.is_object()
                                    && (k != "rule"
                                        || v["expr"]
                                            .as_array()
                                            .is_some_and(|expr| expr.iter().all(|s| s.is_object())))
                            })
                    })
                })
        })
    {
        Offload::Clear
    } else {
        Offload::Unknown
    }
}

struct Sample {
    report: Report,
    live: Option<Evidence>,
    at: Duration,
}
impl Sample {
    fn fresh(&mut self, revision: u64, time: Duration) -> bool {
        self.report.revision == revision.to_string()
            && time.checked_sub(self.at).is_some_and(|age| age < AGE)
            && self.live.as_mut().is_none_or(|watch| watch.check().is_ok())
    }
}
#[derive(Default)]
pub(crate) struct Cache {
    worker: Option<JoinHandle<Sample>>,
    cancelled: Arc<AtomicBool>,
    last: Option<Sample>,
}
impl Cache {
    pub(crate) fn read(&mut self, doc: &Document) -> Report {
        let unavailable = || Report::empty(doc.revision, Some(Blocker::Stale));
        let Ok(at) = now() else { return unavailable() };
        if let Some(worker) = &self.worker {
            if !worker.is_finished() {
                return Report::empty(doc.revision, None);
            }
            self.last = self.worker.take().and_then(|w| w.join().ok());
        }
        if let Some(last) = &mut self.last {
            if last.fresh(doc.revision, at) {
                return last.report.clone();
            }
            self.last = None;
        }
        let input = Input::from(doc);
        let read = Read {
            until: Instant::now() + Duration::from_secs(7),
            cancelled: self.cancelled.clone(),
        };
        self.worker = Builder::new()
            .spawn(move || {
                let (report, live) = match read.collect(&input) {
                    Ok((report, watch)) => (report, Some(watch)),
                    Err(reason) => (Report::empty(input.revision, Some(reason)), None),
                };
                Sample { report, live, at }
            })
            .ok();
        if self.worker.is_none() {
            return unavailable();
        }
        Report::empty(doc.revision, None)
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

pub(super) fn openwrt() -> crate::topology::Result<Net> {
    use crate::topology::Error;
    let read = Read {
        until: Instant::now() + Duration::from_secs(3),
        cancelled: Arc::default(),
    };
    let net = read.network().ok_or(Error::Changed)?;
    if read.offload(&net) != Offload::Clear || Instant::now() >= read.until {
        return Err(Error::Conflict);
    }
    Ok(net)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sample_cannot_cross_revision_or_lease() {
        let mut sample = Sample {
            report: Report::empty(17, Some(Blocker::Netifd)),
            live: None,
            at: Duration::from_secs(1),
        };
        assert!(sample.fresh(17, AGE));
        assert!(!sample.fresh(18, AGE));
        assert!(!sample.fresh(17, AGE + Duration::from_secs(1)));
        assert!(!sample.fresh(17, Duration::ZERO));
    }
    #[test]
    fn acceleration_requires_both_observations() {
        let clean = br#"{"nftables":[{"metainfo":{"json_schema_version":1}}]}"#;
        assert_eq!(offload(Some(b"0"), Some(clean)), Offload::Clear);
        assert_eq!(offload(None, Some(clean)), Offload::Unknown);
        let invalid = br#"{"nftables":[{"metainfo":{"json_schema_version":1}},{"rule":{}}]}"#;
        assert_eq!(offload(Some(b"0"), Some(invalid)), Offload::Unknown);
        let flow = br#"{"nftables":[{"metainfo":{"json_schema_version":1}},{"rule":{"expr":[{"flow":{"op":"add","flowtable":"foo"}}]}}]}"#;
        assert_eq!(offload(Some(b"0"), Some(flow)), Offload::Enabled);
        assert_eq!(offload(Some(b"1"), None), Offload::Enabled);
        assert_eq!(
            offload(Some(b"0"), Some(br#"{"nftables":[{"flowtable":{}}]}"#)),
            Offload::Enabled
        );
        assert_eq!(offload(Some(b"0"), Some(b"{}")), Offload::Unknown);
    }
}
