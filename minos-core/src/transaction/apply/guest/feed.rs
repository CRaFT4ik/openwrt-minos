//! Standalone commission for the disconnected ARM feed fixture. Static
//! inventory and route ownership are external prerequisites of this image.
//! Never reuse a peer grant, system roots or ambient DNS for feed traffic.
use super::*;
use crate::{
    download::{self, Error as Fault},
    model::Subscription,
    schedule::{Calendar, Clock, Outcome, Tick, Zone},
    service::runner::{Checks, Provider},
    subscription::Report,
};
use ipnet::IpNet;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use tokio::sync::oneshot::Receiver;

const MARK: &str = "/etc/minos-isolated-feed";
const CA: &str = "/etc/minos-ca.pem";
const URL: &str = "https://209.0.0.4:9443/feed";
const LIMIT: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Grant([peer::Stamp; 2]);
impl Grant {
    fn stamps() -> Result<Self> {
        Ok(Self([
            peer::stamp(MARK, 0o600, 82)?,
            peer::stamp(CA, 0o644, 65536)?,
        ]))
    }
    pub(super) fn read() -> Result<Self> {
        let before = Self::stamps()?;
        let expected = format!("isolated-eth1-v1\n{:x}\n", Sha256::digest(fs::read(CA)?));
        require(fs::read(MARK)? == expected.as_bytes() && before == Self::stamps()?)?;
        Ok(before)
    }
}
pub(super) fn eligible(feed: &Subscription) -> bool {
    feed.url.0 == URL
        && feed.hwid.is_none()
        && feed.user_agent.is_none()
        && matches!(feed.schedule.route, Path::Direct)
}

struct ProviderLease {
    grant: Grant,
    lease: Lease,
    wall: SystemTime,
    started: Instant,
    epoch: u64,
    policy: transit::Policy,
    issued: Instant,
}

impl Guest {
    pub(super) fn checks(&self, policy: &transit::Policy, epoch: u64) -> Result<Checks> {
        let grant = self.feed.ok_or_else(invalid)?;
        self.lease.check()?;
        require(self.synced() && grant == Grant::stamps()?)?;
        Ok(Checks(Box::new(ProviderLease {
            grant,
            lease: Lease {
                peer: self.lease.peer,
                commission: self.lease.commission,
                ns: identity()?,
                token: self.lease.token,
            },
            wall: self.wall,
            started: self.started,
            epoch,
            policy: policy.clone(),
            issued: Instant::now(),
        })))
    }
}
impl ProviderLease {
    fn clock(&self) -> Option<Clock> {
        if self.wall.elapsed().ok()?.abs_diff(self.started.elapsed()) >= Duration::from_secs(1) {
            return None;
        }
        // UTC and the isolated image RTC are part of the commissioning
        // contract. The initial synchronization is valid for one day.
        let monotonic = crate::service::now().ok()?.as_secs();
        let unix = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()?
            .as_secs() as i64;
        let synced_at = monotonic.checked_sub(self.started.elapsed().as_secs())?;
        (monotonic - synced_at <= 86400).then_some(Clock {
            unix,
            monotonic,
            synced_at: Some(synced_at),
            zone_at: Some(monotonic),
            zone_generation: 1,
        })
    }
    async fn transfer(
        &self,
        doc: &Document,
        index: usize,
        next: Option<u64>,
    ) -> std::result::Result<Report, Fault> {
        let feed = &doc.subscriptions[index];
        if !doc.kill_switch || !eligible(feed) {
            return Err(Fault::Denied);
        }
        let pem = fs::read(CA).map_err(|_| Fault::Trust)?;
        if Grant::stamps().ok() != Some(self.grant) {
            return Err(Fault::Denied);
        }
        let client = download::Client::roots(&pem)?;
        let inventory = topology::observe().map_err(|_| Fault::Route)?;
        self.lease
            .commission
            .links(&inventory)
            .map_err(|_| Fault::Route)?;
        let mut local = vec![];
        let mut excluded = vec![];
        for address in inventory.addresses {
            local.push(address.local);
            excluded.push(IpNet::new(address.local, address.prefix).map_err(|_| Fault::Address)?);
        }
        let mut network = Network {
            owner: self,
            source: doc,
            local,
            excluded,
        };
        let mut request =
            download::Request::subscription(doc, &feed.id, download::Headers::default())?;
        request.no_redirects = true;
        let artifact = client
            .download(
                request,
                &mut network,
                LIMIT.saturating_sub(self.issued.elapsed()),
            )
            .await?;
        Ok(artifact.feed_outcome(index, next))
    }
}
impl Provider for ProviderLease {
    fn sample(&self) -> Option<(Calendar, Tick)> {
        self.lease.check().ok()?;
        if Grant::stamps().ok() != Some(self.grant) {
            return None;
        }
        Some((
            Calendar::new(1, Zone::Posix("UTC0")).ok()?,
            Tick {
                clock: self.clock()?,
                epoch: self.epoch,
            },
        ))
    }
    fn eligible(&self, feed: &Subscription) -> bool {
        eligible(feed)
    }
    fn run(
        self: Box<Self>,
        doc: Document,
        index: usize,
        next: Option<u64>,
        cancel: Receiver<()>,
    ) -> Option<Report> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()?;
        rt.block_on(async {
            tokio::select! {
                biased;
                _=cancel=>None,
                result=self.transfer(&doc,index,next)=>match result{
                    Ok(outcome) if self.issued.elapsed()<LIMIT && self.clock().is_some()=>Some(outcome),
                    Ok(_) | Err(Fault::Denied | Fault::Route | Fault::Time)=>None,
                    Err(Fault::Timeout|Fault::Transport|Fault::Busy)=>Some(Outcome::Transient.into()),
                    Err(_)=>Some(Outcome::Permanent.into())
                }
            }
        })
    }
}
struct Network<'a> {
    owner: &'a ProviderLease,
    source: &'a Document,
    local: Vec<IpAddr>,
    excluded: Vec<IpNet>,
}
impl download::Controller for Network<'_> {
    fn lease(&self) -> std::result::Result<download::Lease<'_>, Fault> {
        let owner = self.owner;
        owner.lease.check().map_err(|_| Fault::Denied)?;
        if Grant::stamps().ok() != Some(owner.grant) {
            return Err(Fault::Denied);
        }
        Ok(download::Lease {
            evidence: download::Evidence {
                source: self.source,
                route: &Path::Direct,
                local: &self.local,
                excluded: &self.excluded,
            },
            epoch: owner.epoch,
            time_verified: owner.issued.elapsed() < LIMIT && owner.clock().is_some(),
            path: download::Path::Direct(&owner.policy),
        })
    }
    async fn resolve(
        &mut self,
        _: &str,
        _: tokio::time::Instant,
    ) -> std::result::Result<Vec<IpAddr>, Fault> {
        Err(Fault::Denied)
    }
}
