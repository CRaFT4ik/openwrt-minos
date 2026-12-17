//! Product-only admission. No RPC, environment variable or guest marker
//! can provide an installation grant or an initial journal.
use super::*;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use ActivationBlocker::*;
type Admission<T> = std::result::Result<T, ActivationBlocker>;

pub(super) fn product_grant(e: Error) -> ActivationBlocker {
    if e.kind() == ErrorKind::NotFound {
        NotCommissioned
    } else {
        Configuration
    }
}
pub(crate) fn check_dns_settings(doc: &Document) -> Result<crate::dns::openwrt::Capture> {
    dns_snapshot(doc, DnsRead::Admission)
}
pub(super) fn dns_snapshot(doc: &Document, mode: DnsRead) -> Result<crate::dns::openwrt::Capture> {
    use crate::dns::{self, openwrt};
    let snapshot = verified(
        openwrt::capture_mode(&|| true, mode)
            .inspect_err(|reason| eprintln!("minos: DNS observation {reason:?}")),
    )?;
    let resolver = &doc
        .dns
        .iter()
        .find(|p| p.id == doc.default_dns)
        .ok_or_else(invalid)?
        .resolver;
    let report = verified(snapshot.report(openwrt::Attestation::default()))?;
    verified(
        dns::aligned(resolver, &report.inventory)
            .inspect_err(|reason| eprintln!("minos: DNS selection {reason:?}")),
    )?;
    Ok(snapshot)
}

// Retry only a read-only admission attempt while netifd and its resolver
// settle. Never retry ownership drift, a failed launch or any journal action.
fn settle<T, S: Eq>(
    inspect: impl FnMut() -> Admission<(T, S)>,
    wait: impl FnMut() -> bool,
) -> Admission<(T, S)> {
    settle_at(inspect, wait, Instant::now)
}

fn settle_at<T, S: Eq>(
    mut inspect: impl FnMut() -> Admission<(T, S)>,
    mut wait: impl FnMut() -> bool,
    now: impl Fn() -> Instant,
) -> Admission<(T, S)> {
    // dnsmasq can answer briefly during boot before netifd regenerates
    // its configuration. Require the same daemon, listeners and files
    // on both sides of the interval before consuming the install permit.
    // The first sample still has to arrive within the original admission
    // window. Its confirmation must be fresh, even on a fast initial boot.
    // A changed result cannot start another window after admission expires.
    let start = now();
    let cutoff = start + Duration::from_secs(12);
    let mut previous: Option<(S, Instant)> = None;
    loop {
        let result = inspect();
        let at = now();
        let blocker = match result {
            Ok((platform, evidence)) => {
                if previous
                    .as_ref()
                    .is_some_and(|(sample, end)| sample == &evidence && at < *end)
                {
                    return Ok((platform, evidence));
                }
                eprintln!(
                    "minos: DNS baseline elapsed-ms {} previous {}",
                    at.saturating_duration_since(start).as_millis(),
                    match previous.as_ref() {
                        None => "none",
                        Some((_, end)) if at >= *end => "expired",
                        Some(_) => "changed",
                    }
                );
                previous = Some((evidence, at + Duration::from_secs(5)));
                Resolver
            }
            Err(reason @ (Topology | Resolver)) => {
                previous = None;
                reason
            }
            Err(reason) => return Err(reason),
        };
        if at >= cutoff || !wait() {
            return Err(blocker);
        }
        let limit = previous
            .as_ref()
            .map_or(cutoff, |(_, end)| cutoff.max(*end));
        if now() >= limit {
            return Err(blocker);
        }
    }
}
const CA: &str = "/etc/ssl/certs/ca-certificates.crt";
const CAPATH: &str = "/etc/ssl/certs";
const CURL: &str = "/usr/bin/curl";
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Dependencies([(u64, u64, i64, i64, u64); 3]);
impl Dependencies {
    pub(super) fn read() -> Result<Self> {
        for path in ["/etc/ssl", "/usr", "/usr/bin"] {
            trusted(path, true)?;
        }
        let stamp = |path: &str| -> Result<_> {
            let m = trusted(path, path == CAPATH)?;
            require(m.mode() & 0o111 != 0 || path == CA)?;
            require(m.len() <= 16 << 20 && (path == CAPATH || m.len() > 0))?;
            Ok((m.dev(), m.ino(), m.ctime(), m.ctime_nsec(), m.len()))
        };
        Ok(Self([stamp(CURL)?, stamp(CA)?, stamp(CAPATH)?]))
    }
    pub(super) fn check(&self) -> Result<()> {
        require(*self == Self::read()?)
    }
    pub(super) fn engine(&self) -> Result<Supervisor> {
        self.check()?;
        Ok(verified(Supervisor::new(
            ENGINE.into(),
            ASSETS.into(),
            Some(CA.into()),
        ))?
        .trusted_ca_dir(CAPATH.into()))
    }
}

/// Use the same HTTPS dependency identities at commissioning and every
/// runtime lease check. This read does not construct or launch an engine.
pub(crate) fn probe_dependencies() -> Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let dependencies = Dependencies::read()?;
    Ok(Sha256::digest(serde_json::to_vec(&dependencies.0)?).into())
}

// Reserve transparent inputs for both origins, one private relay pair
// per possible listener and one probe per engine for the single peer.
// No relay is needed for either TCP protocol in this profile.
pub(super) fn local_listener(l: &crate::model::Listener) -> bool {
    l.enabled
        && l.bind == Ipv4Addr::LOCALHOST
        && l.port >= 1024
        && !matches!(l.port, 17991 | 17992 | 23000..=23005 | 24000 | 25000)
        && l.auth.is_none()
        && matches!(l.kind, ListenerKind::Mixed | ListenerKind::Http)
}

pub(super) fn base_policy(d: &Document) -> bool {
    if d.validate().is_err()
        || d.health.probe.is_some()
        || !(1..=3).contains(&d.listeners.len())
        || !d.listeners.iter().all(local_listener)
    {
        return false;
    }
    let mut expected = Document {
        revision: d.revision,
        kill_switch: d.kill_switch,
        router_vpn: d.router_vpn,
        // A feed is inert configuration. No runtime use without a separate
        // scoped grant and a scheduler permit.
        subscriptions: d.subscriptions.clone(),
        ..Default::default()
    };
    // Only the protocol and port vary on the primary. Keep its exact
    // identity and route through the main profile, even without a peer.
    let resolver = &d.dns[0].resolver;
    match resolver {
        crate::model::Resolver::System => (),
        crate::model::Resolver::Dnsmasq { local_doh }
            if crate::dns::check_local_servers(local_doh).is_ok() => {}
        _ => return false,
    }
    expected.dns[0].resolver = resolver.clone();
    expected.listeners[0].port = d.listeners[0].port;
    expected.listeners[0].kind = d.listeners[0].kind;
    for extra in &d.listeners[1..] {
        if !matches!(extra.route, crate::model::Route::Direct) {
            return false;
        }
        expected.listeners.push(extra.clone());
    }
    // Only this exact block-only profile, default System resolver, mandatory
    // proxy and optional Direct listeners. Include future fields by default.
    serde_json::to_vec(d)
        .is_ok_and(|bytes| serde_json::to_vec(&expected).is_ok_and(|wanted| wanted == bytes))
}

pub(super) fn native_peer(d: &Document, authorized: bool) -> bool {
    !d.kill_switch
        && endpoint(d, authorized).is_ok()
        && matches!(d.profiles[0].fallback, crate::model::Route::Node(_))
}

// Shape check only. Preparation always runs the guarded view. The writer
// checks the confirmed disarm at every unguarded generation and release.
pub(super) fn endpoint(d: &Document, authorized: bool) -> Result<std::net::SocketAddr> {
    use crate::model::{Fingerprint, NodeSettings};
    require(authorized && d.validate().is_ok())?;
    let [node] = d.nodes.as_slice() else {
        return Err(invalid());
    };
    let NodeSettings::VlessRealityVision(v) = &node.settings else {
        return Err(invalid());
    };
    require(
        node.subscription.is_none()
            && !v.allow_insecure
            && v.fragment.is_none()
            && !v.noise
            && v.spider_x.is_none()
            && v.fingerprint_override.is_none()
            && !matches!(v.fingerprint, Fingerprint::Random | Fingerprint::Randomized),
    )?;
    let ip = verified(v.host.0.parse::<std::net::IpAddr>())?;
    require(
        !ip.is_unspecified()
            && !ip.is_multicast()
            && !ip.is_loopback()
            && match ip {
                std::net::IpAddr::V4(a) => {
                    !a.is_link_local()
                        && !a.is_broadcast()
                        && a.octets()[0] != 0
                        && a.octets()[0] < 224
                }
                std::net::IpAddr::V6(a) => a.to_ipv4().is_none() && !a.is_unicast_link_local(),
            },
    )?;
    let mut base = d.clone();
    base.nodes.clear();
    if let crate::model::Route::Node(id) = &base.profiles[0].fallback {
        require(*id == node.id)?;
        base.profiles[0].fallback = crate::model::Route::Block;
    }
    require(base_policy(&base))?;
    Ok((ip, v.port).into())
}

pub(super) fn remote(
    ip: std::net::IpAddr,
    local: std::net::IpAddr,
    peer: Option<std::net::IpAddr>,
    prefix: u8,
    client: bool,
) -> bool {
    if ip == local || peer == Some(ip) {
        return false;
    }
    let Ok(network) = ipnet::IpNet::new(local, prefix) else {
        return false;
    };
    if client && network.contains(&ip) {
        return false;
    }
    match network {
        ipnet::IpNet::V4(net) => prefix >= 31 || (ip != net.network() && ip != net.broadcast()),
        ipnet::IpNet::V6(net) => prefix >= 127 || ip != net.network(),
    }
}
pub(super) fn disconnected(server: std::net::SocketAddr, mark: u32) -> Result<bool> {
    use socket2::{Domain, Socket, Type};
    require(mark != 0)?;
    let s = Socket::new(Domain::for_address(server), Type::STREAM, None)?;
    s.set_mark(mark)?;
    match s.connect_timeout(&server.into(), Duration::from_secs(1)) {
        Ok(()) => Ok(false),
        Err(e) if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::TimedOut) => {
            Ok(true)
        }
        Err(e) => Err(e),
    }
}

// A retry may wait for DNS and links, never adopt a new owner or selection.
// Only preflight can return a retry token. Entering Log::open consumes it.
#[derive(PartialEq, Eq)]
pub(crate) struct StartupToken([u8; 32]);
type Failure = (ActivationBlocker, Option<StartupToken>);

impl StartupToken {
    #[cfg(test)]
    pub(crate) fn fixture() -> Self {
        Self([0; 32])
    }

    fn capture(
        store: &Store,
        doc: &Document,
        grant: installation::Grant,
        dependencies: Option<Dependencies>,
        fresh: bool,
    ) -> Admission<Self> {
        use sha2::{Digest, Sha256};
        store.check_confirmed().map_err(|_| Recovery)?;
        let next = store.refresh_next(doc).map_err(|_| Recovery)?;
        let source = crate::service::source(doc).map_err(|_| Configuration)?;
        let stamp = (
            identity().map_err(|_| Ownership)?,
            grant.id,
            grant.digest,
            dependencies.map(|d| d.0),
            source,
            next,
            fresh,
        );
        let bytes = serde_json::to_vec(&stamp).map_err(|_| Configuration)?;
        Ok(Self(Sha256::digest(bytes).into()))
    }

    fn check(&self, previous: Option<&Self>, stopping: &AtomicBool) -> Admission<()> {
        if stopping.load(Ordering::Acquire) || previous.is_some_and(|p| p != self) {
            return Err(Ownership);
        }
        Ok(())
    }

    fn grant_error(previous: Option<&Self>, error: Error) -> Failure {
        // A missing file on first use means no grant yet. Losing an existing
        // grant while waiting must not offer initial setup again.
        (
            if previous.is_some() {
                Ownership
            } else {
                product_grant(error)
            },
            None,
        )
    }

    fn failure(&self, reason: ActivationBlocker, stopping: &AtomicBool) -> Failure {
        let retry = matches!(reason, Topology | Resolver) && !stopping.load(Ordering::Acquire);
        (reason, retry.then_some(Self(self.0)))
    }
}

pub(crate) fn activate(
    store: &Store,
    previous: Option<&StartupToken>,
    stopping: &AtomicBool,
    owns: &dyn Fn() -> bool,
) -> std::result::Result<impl Runtime, Failure> {
    guarded_activation(
        stopping,
        owns,
        || preflight(store, previous, stopping),
        |(writer, platform, fresh)| launch(store, writer, platform, fresh),
    )
}

fn guarded_activation<T, R>(
    stopping: &AtomicBool,
    owns: &dyn Fn() -> bool,
    inspect: impl FnOnce() -> std::result::Result<T, Failure>,
    start: impl FnOnce(T) -> Admission<R>,
) -> std::result::Result<R, Failure> {
    let check = || {
        if owns() && !stopping.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err((Ownership, None))
        }
    };
    check()?;
    let result = inspect();
    // Check the control endpoint even on failure. A stale owner cannot
    // schedule another attempt or cross the journal boundary.
    check()?;
    start(result?).map_err(|reason| (reason, None))
}

fn preflight(
    store: &Store,
    previous: Option<&StartupToken>,
    stopping: &AtomicBool,
) -> std::result::Result<(Writer, Platform, bool), Failure> {
    let terminal = |reason| (reason, None);
    let root = Path::new(installation::ROOT);
    let (grant, probe) = installation::Grant::settings().map_err(|e| {
        if store.had_grant() {
            terminal(Ownership)
        } else {
            StartupToken::grant_error(previous, e)
        }
    })?;
    if !store.owns_grant(grant) {
        return Err(terminal(Ownership));
    }
    let dependencies = probe
        .as_ref()
        .map(|_| Dependencies::read())
        .transpose()
        .map_err(|_| terminal(Engine))?;
    let doc = store.load().map_err(|_| terminal(Configuration))?;
    if !base_policy(&doc) && endpoint(&doc, probe.is_some()).is_err() {
        return Err(terminal(Configuration));
    }
    let fresh = installation::fresh(root, doc.revision).map_err(|_| terminal(Recovery))?;
    let token = StartupToken::capture(store, &doc, grant, dependencies, fresh).map_err(terminal)?;
    token.check(previous, stopping).map_err(terminal)?;
    let (writer, platform) = qualify(&doc, grant, probe, dependencies, fresh, stopping)
        .map_err(|reason| token.failure(reason, stopping))?;
    let current = installation::Grant::read().map_err(|_| terminal(Ownership))?;
    let permit = installation::fresh(root, doc.revision).map_err(|_| terminal(Recovery))?;
    StartupToken::capture(store, &doc, current, dependencies, permit)
        .map_err(terminal)?
        .check(Some(&token), stopping)
        .map_err(terminal)?;
    Ok((writer, platform, fresh))
}

fn qualify(
    doc: &Document,
    grant: installation::Grant,
    probe: Option<installation::Probe>,
    dependencies: Option<Dependencies>,
    fresh: bool,
    stopping: &AtomicBool,
) -> Admission<(Writer, Platform)> {
    let writer = Writer::acquire().map_err(|_| Ownership)?;
    let (platform, resolver) = settle(
        || {
            let commission = Commission::product(&grant).map_err(|e| {
                if e.kind() == ErrorKind::WouldBlock {
                    Topology
                } else {
                    Ownership
                }
            })?;
            let platform = (|| -> Result<Platform> {
                let live = verified(topology::observe())?;
                let ports = commission.links(&live)?;
                let bridge = live
                    .links
                    .iter()
                    .find(|(_, l)| l.name == "br-lan")
                    .map(|(i, _)| *i)
                    .ok_or_else(invalid)?;
                let platform = Platform {
                    #[cfg(feature = "isolated-rescue")]
                    feed: None,
                    probe: probe.clone(),
                    lease: Lease {
                        #[cfg(feature = "isolated-rescue")]
                        peer: None,
                        installation: Some(grant),
                        dependencies,
                        ns: identity()?,
                        commission,
                        token: grant.id,
                    },
                    ports,
                    bridge,
                    wall: SystemTime::now(),
                    started: Instant::now(),
                };
                platform.check_links(&live)?;
                // Reject unsupported topology before committing the one-time permit.
                let mut evidence = verified(verified(Watch::subscribe())?.acquire())?;
                platform.roles(&mut evidence, doc, None)?;
                Ok(platform)
            })()
            .map_err(|_| Topology)?;
            platform.plan(doc).map_err(|_| Configuration)?;
            platform
                .quiesce(&listener_ports(doc))
                .map_err(|_| Ownership)?;
            platform.lease.check().map_err(|_| Ownership)?;
            let evidence = check_dns_settings(doc).map_err(|_| Resolver)?;
            dns().map_err(|_| Resolver)?;
            Ok((platform, evidence))
        },
        || {
            std::thread::sleep(Duration::from_secs(1));
            !stopping.load(Ordering::Acquire)
        },
    )?;
    (|| -> Result<()> {
        for path in ["/etc", "/usr", "/usr/bin", "/usr/share", ASSETS] {
            trusted(path, true)?;
        }
        require(trusted(ENGINE, false)?.mode() & 0o777 == 0o755)?;
        verified(platform.direct_engine()?.qualify_transparent_udp())?;
        Ok(())
    })()
    .map_err(|_| Engine)?;
    platform.lease.check().map_err(|_| Ownership)?;
    if fresh {
        for name in [
            "/tmp/run/minos/network-v1",
            "/tmp/run/minos/network-v1.witness",
        ] {
            if !matches!(fs::symlink_metadata(name),Err(e) if e.kind()==ErrorKind::NotFound) {
                return Err(Recovery);
            }
        }
    }
    // Engine qualification may outlive the observed DNS generation.
    // Reject drift before creating the journal or consuming runtime-new.
    resolver.unchanged().map_err(|_| {
        eprintln!("minos: DNS changed during engine qualification");
        Resolver
    })?;
    platform.lease.check().map_err(|_| Ownership)?;
    Ok((writer, platform))
}

fn launch(
    store: &Store,
    writer: Writer,
    platform: Platform,
    fresh: bool,
) -> Admission<impl Runtime> {
    let root = Path::new(installation::ROOT);
    eprintln!("minos: runtime checks passed");
    let log = Log::open(writer, fresh).map_err(|_| Recovery)?;
    if fresh {
        fs::remove_file(root.join("runtime-new")).map_err(|_| Recovery)?;
        fs::File::open(root)
            .and_then(|d| d.sync_all())
            .map_err(|_| Recovery)?;
        eprintln!("minos: runtime first activation");
        Adapter::start(store, Machine::new(log).map_err(|_| Recovery)?, platform)
    } else {
        eprintln!("minos: runtime recovery");
        Adapter::recover(store, log, platform)
    }
    .map_err(|_| Recovery)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_doh_is_admitted_without_relaxing_the_rest_of_the_policy() {
        let mut d = Document::default();
        d.dns[0].resolver = crate::model::Resolver::Dnsmasq {
            local_doh: vec![
                "127.0.0.1:5053".parse().unwrap(),
                "127.0.0.1:5054".parse().unwrap(),
                "127.0.0.1:5055".parse().unwrap(),
            ],
        };
        assert!(base_policy(&d));
        d.dns[0].intercept_53 = false;
        assert!(!base_policy(&d));
    }

    #[test]
    fn lost_control_or_shutdown_during_preflight_cannot_open_a_journal() {
        use std::cell::Cell;
        for shutdown in [true, false] {
            let stop = AtomicBool::new(false);
            let owner = Cell::new(true);
            let entered = Cell::new(false);
            let result = guarded_activation(
                &stop,
                &|| owner.get(),
                || {
                    entered.set(true);
                    if shutdown {
                        stop.store(true, Ordering::Release);
                    } else {
                        owner.set(false);
                    }
                    Ok(())
                },
                |()| -> Admission<()> { panic!("journal opened without authority") },
            );
            assert!(entered.get());
            assert!(matches!(result, Err((Ownership, None))));
        }
        let stop = AtomicBool::new(false);
        let post = guarded_activation(&stop, &|| true, || Ok(()), |()| Err::<(), _>(Resolver));
        assert!(matches!(post, Err((Resolver, None))));
    }

    #[test]
    fn only_a_transient_pre_log_failure_can_reschedule_the_same_startup() {
        let stop = AtomicBool::new(false);
        let token = StartupToken::fixture();
        let other = StartupToken([1; 32]);
        assert!(matches!(
            StartupToken::grant_error(None, ErrorKind::NotFound.into()),
            (NotCommissioned, None)
        ));
        for cause in [
            ErrorKind::NotFound,
            ErrorKind::PermissionDenied,
            ErrorKind::InvalidData,
        ] {
            assert!(matches!(
                StartupToken::grant_error(Some(&token), cause.into()),
                (Ownership, None)
            ));
        }
        assert!(token.check(None, &stop).is_ok());
        assert!(token.check(Some(&token), &stop).is_ok());
        assert_eq!(token.check(Some(&other), &stop), Err(Ownership));
        for cause in [
            NotCommissioned,
            Configuration,
            Topology,
            Resolver,
            Engine,
            Ownership,
            Recovery,
            NoObservation,
        ] {
            let (reason, next) = token.failure(cause, &stop);
            assert_eq!(reason, cause);
            assert_eq!(next.is_some(), matches!(cause, Resolver | Topology));
        }
        stop.store(true, Ordering::Release);
        assert!(token.check(Some(&token), &stop).is_err());
        assert!(token.failure(Resolver, &stop).1.is_none());
    }

    fn node() -> Document {
        let mut d = Document::default();
        let v=crate::subscription::manual_link("vless://12345678-1234-1234-1234-123456789abc@198.51.100.2:8443?security=reality&type=tcp&encryption=none&flow=xtls-rprx-vision&sni=sample.invalid&fp=chrome&pbk=hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo&sid=01af").unwrap();
        d.nodes.push(crate::model::Node {
            id: "peer".into(),
            subscription: None,
            settings: crate::model::NodeSettings::VlessRealityVision(v),
        });
        d
    }
    #[test]
    fn peer_may_not_target_local_network_or_directed_broadcast() {
        let local = "198.51.100.1".parse().unwrap();
        let other = "198.51.100.2".parse().unwrap();
        assert!(remote(other, local, None, 24, false));
        assert!(!remote(other, local, None, 24, true));
        assert!(!remote(local, local, None, 24, false));
        assert!(!remote(other, local, Some(other), 24, false));
        for ip in ["198.51.100.0", "198.51.100.255"] {
            assert!(!remote(ip.parse().unwrap(), local, None, 24, false));
        }
        let v6 = "2001:db8:1::1".parse().unwrap();
        assert!(!remote(
            "2001:db8:1::21".parse().unwrap(),
            v6,
            None,
            64,
            true
        ));
        assert!(!remote(
            "2001:db8:1::".parse().unwrap(),
            v6,
            None,
            64,
            false
        ));
    }
    #[test]
    fn outage_only_restores_default_client_forwarding_for_a_single_disarmed_peer() {
        use crate::dispatch::{PeerPath, Prepared};
        use crate::transit::{Inventory, Link, Nft, Policy};
        let plan = |d: &Document, path, complete: bool| {
            let policy = Policy {
                internal: vec![Link {
                    dev: "br-lan".into(),
                    network: "192.168.1.0".parse().unwrap(),
                    prefix: 24,
                }],
                ..Policy::default()
            };
            let mut inv = Inventory {
                nft: Nft::Owned,
                ..Default::default()
            };
            if complete {
                let mut live = policy.clone();
                live.kill_switch = false;
                inv.owned = crate::transit::compile(&live, &Inventory::default())
                    .unwrap()
                    .rpdb;
            }
            Prepared::new(d, policy, inv, vec![], true)
                .unwrap()
                .peer_path(settings(d, "209.0.0.4".parse().unwrap()), path)
        };
        let mut d = node();
        d.profiles[0].fallback = crate::model::Route::Node("peer".into());
        assert!(plan(&d, PeerPath::Native, true).is_err());
        d.kill_switch = false;
        assert!(plan(&d, PeerPath::Native, false).is_err());
        for router in [false, true] {
            d.router_vpn = router;
            let tunnel = plan(&d, PeerPath::Tunnel, true).unwrap().nft_batch;
            let native = plan(&d, PeerPath::Native, true).unwrap().nft_batch;
            assert!(native.contains("redirect to :53") && native.contains("proto-dst 853"));
            assert!(!native.contains("chain inet minos guard "));
            if router {
                assert!(native.contains("meta mark & 0x4000000 != 0 return"));
                assert!(native.contains("out ct direction reply return"));
            }
            assert!(tunnel.contains("jump deliver_17991"));
            assert!(!native.contains("deliver_17991"));
            assert!(native.contains("dport { 17991"));
            assert_eq!(native.contains("jump deliver_17992"), router);
            assert_eq!(native.contains("chain inet minos out "), router);
            assert_eq!(
                native
                    .lines()
                    .filter(|l| l.contains("dport 53"))
                    .collect::<Vec<_>>(),
                tunnel
                    .lines()
                    .filter(|l| l.contains("dport 53"))
                    .collect::<Vec<_>>()
            );
        }
        d.profiles[0].fallback = crate::model::Route::Block;
        assert!(plan(&d, PeerPath::Native, true).is_err());
    }
    fn custom() -> Document {
        let mut d = Document::default();
        d.listeners[0].kind = ListenerKind::Http;
        d.listeners[0].port = 18081;
        for (port, kind) in [(18082, ListenerKind::Mixed), (18083, ListenerKind::Http)] {
            let mut l = d.listeners[0].clone();
            l.port = port;
            l.route = crate::model::Route::Direct;
            l.id = format!("direct-{port}");
            l.kind = kind;
            d.listeners.push(l);
        }
        d
    }
    #[test]
    fn loopback_custom_ports_keep_the_exact_primary_and_direct_roles() {
        let mut d = custom();
        for kind in [ListenerKind::Http, ListenerKind::Mixed] {
            d.listeners[0].kind = kind;
            for port in [1024, 18081, 65535] {
                d.listeners[0].port = port;
                assert!(base_policy(&d));
                assert!(!super::super::base_policy(&d));
            }
        }
        for i in 0..3 {
            for port in [
                0, 22, 53, 1023, 17991, 17992, 23000, 23001, 23002, 23003, 23004, 23005, 24000,
                25000,
            ] {
                let mut bad = custom();
                bad.listeners[i].port = port;
                assert!(!base_policy(&bad));
            }
            for bad in 0..7 {
                let mut d = custom();
                let l = &mut d.listeners[i];
                match bad {
                    0 => l.enabled = false,
                    1 => l.bind = "127.0.0.2".parse().unwrap(),
                    2 => l.bind = "::1".parse().unwrap(),
                    3 => l.kind = ListenerKind::MixedUdp,
                    4 => l.port = if i == 0 { 18082 } else { 18081 },
                    5 => {
                        l.route = if i == 0 {
                            crate::model::Route::Direct
                        } else {
                            crate::model::Route::Profile("main".into())
                        }
                    }
                    _ => {
                        l.auth = Some(crate::model::Auth {
                            username: "user".into(),
                            password: "pass".into(),
                        })
                    }
                }
                assert!(!base_policy(&d));
            }
        }
        let mut d = custom();
        d.listeners[0].id = "other".into();
        assert!(!base_policy(&d));
    }
    #[test]
    fn custom_direct_ports_are_only_on_the_independent_engine() {
        let mut d = node();
        d.listeners = custom().listeners;
        d.profiles[0].fallback = crate::model::Route::Node("peer".into());
        for guarded in [true, false] {
            d.kill_switch = guarded;
            assert!(endpoint(&d, true).is_ok());
            assert!(endpoint(&d, false).is_err());
            let mut bad = d.clone();
            bad.listeners[1].port = 24000;
            assert!(endpoint(&bad, true).is_err());
            let health = crate::model::Health {
                enabled: true,
                probe: Some("https://209.0.0.4:9443/health".into()),
                interval_secs: 60,
                ..d.health.clone()
            };
            let bound = dispatch::Prepared::new(
                &d,
                transit::Policy::default(),
                transit::Inventory::default(),
                vec![],
                true,
            )
            .unwrap()
            .bind_controller(
                settings(&d, "209.0.0.4".parse().unwrap()),
                &[],
                |_| None,
                &[],
                Some(&health),
            )
            .unwrap();
            let mut direct = bound.direct().unwrap().ports().collect::<Vec<_>>();
            direct.sort_unstable();
            assert_eq!(direct, [18082, 18083]);
            let mut local = bound.local().unwrap().ports().collect::<Vec<_>>();
            local.sort_unstable();
            assert_eq!(local, [18081, 25000]);
            assert!(bound
                .transit()
                .unwrap()
                .ports()
                .all(|p| matches!(p, 17991 | 24000)));
        }
    }

    #[test]
    fn separate_direct_stays_independent_of_kill_switch() {
        let mut d = node();
        d.profiles[0].fallback = crate::model::Route::Node("peer".into());
        let mut l = d.listeners[0].clone();
        l.kind = ListenerKind::Http;
        l.port = 10802;
        l.route = crate::model::Route::Direct;
        l.id = "ddns".into();
        d.listeners.push(l);
        for guard in [true, false] {
            d.kill_switch = guard;
            let prepared = dispatch::Prepared::new(
                &d,
                transit::Policy::default(),
                transit::Inventory::default(),
                vec![],
                true,
            )
            .unwrap();
            let health = crate::model::Health {
                enabled: true,
                probe: Some("https://209.0.0.4:9443/health".into()),
                interval_secs: 60,
                ..d.health.clone()
            };
            let bound = prepared
                .bind_controller(
                    settings(&d, "209.0.0.4".parse().unwrap()),
                    &[],
                    |_| None,
                    &[],
                    Some(&health),
                )
                .unwrap();
            assert!(bound.direct().unwrap().ports().any(|port| port == 10802));
            assert!(!bound.local().unwrap().ports().any(|port| port == 10802));
        }
    }
    #[test]
    fn retained_disarm_only_changes_protection_and_advances_revision() {
        let mut old = node();
        old.revision = 8;
        old.kill_switch = true;
        old.profiles[0].fallback = crate::model::Route::Node("peer".into());
        let mut next = old.clone();
        next.kill_switch = false;
        assert!(!adapter::disarm_only(&old, &next).unwrap());
        next.revision += 2;
        assert!(adapter::disarm_only(&old, &next).unwrap());
        assert!(!adapter::disarm_only(&next, &old).unwrap());
        for mutation in 0..5 {
            let mut other = next.clone();
            match mutation {
                0 => other.router_vpn = !next.router_vpn,
                1 => other.listeners[0].port += 1,
                2 => other.kill_switch = true,
                3 => {
                    let crate::model::NodeSettings::VlessRealityVision(node) =
                        &mut other.nodes[0].settings
                    else {
                        panic!()
                    };
                    node.uuid = "12345678-1234-1234-1234-123456789abd".into();
                }
                _ => other.revision = 1,
            }
            assert!(!adapter::disarm_only(&old, &other).unwrap());
        }
    }
    #[test]
    fn a_kill_switch_delta_preserves_the_exact_installed_engine_inputs() {
        let compile = |doc: &Document, url: &str| {
            let prepared = dispatch::Prepared::new(
                doc,
                transit::Policy::default(),
                transit::Inventory::default(),
                vec![],
                true,
            )
            .unwrap();
            let health = crate::model::Health {
                enabled: true,
                probe: Some(url.into()),
                ..doc.health.clone()
            };
            prepared
                .bind_controller(
                    settings(doc, "209.0.0.4".parse().unwrap()),
                    &[],
                    |_| None,
                    &[],
                    Some(&health),
                )
                .unwrap()
        };
        let mut d = node();
        let health = "https://209.0.0.4:9443/health";
        d.profiles[0].fallback = crate::model::Route::Node("peer".into());
        for router in [false, true] {
            d.router_vpn = router;
            for direct in [false, true] {
                d.listeners.truncate(1);
                if direct {
                    let mut extra = d.listeners[0].clone();
                    extra.id = "direct".into();
                    extra.port = 10802;
                    extra.kind = ListenerKind::Http;
                    extra.route = crate::model::Route::Direct;
                    d.listeners.push(extra);
                }
                d.kill_switch = true;
                let guarded = compile(&d, health);
                d.kill_switch = false;
                d.revision += 1;
                let disarmed = compile(&d, health);
                assert!(guarded
                    .transit()
                    .unwrap()
                    .same_static_input(disarmed.transit().unwrap()));
                assert!(guarded
                    .local()
                    .unwrap()
                    .same_static_input(disarmed.local().unwrap()));
                if direct {
                    assert!(guarded
                        .direct()
                        .unwrap()
                        .same_static_input(disarmed.direct().unwrap()));
                }
                assert_ne!(guarded.plan().nft_batch, disarmed.plan().nft_batch);
                let changed = compile(&d, "https://209.0.0.4:9443/other");
                assert!(!guarded
                    .transit()
                    .unwrap()
                    .same_static_input(changed.transit().unwrap()));
                let mut other = d.clone();
                let crate::model::NodeSettings::VlessRealityVision(node) =
                    &mut other.nodes[0].settings
                else {
                    panic!()
                };
                node.port = 443;
                let changed = compile(&other, health);
                assert!(!guarded
                    .transit()
                    .unwrap()
                    .same_static_input(changed.transit().unwrap()));
                assert!(!guarded
                    .local()
                    .unwrap()
                    .same_static_input(changed.local().unwrap()));
            }
        }
    }
    #[test]
    fn commissioned_probe_required_for_manual_peer() {
        let mut d = node();
        assert!(endpoint(&d, false).is_err());
        assert_eq!(endpoint(&d, true).unwrap().port(), 8443);
        d.profiles[0].fallback = crate::model::Route::Node("peer".into());
        assert!(endpoint(&d, true).is_ok());
        d.kill_switch = false;
        assert!(endpoint(&d, true).is_ok());
        assert!(endpoint(&d, false).is_err());
        assert!(native_peer(&d, true));
        assert!(!native_peer(&d, false));
        d.kill_switch = true;
        assert!(!native_peer(&d, true));
        d.kill_switch = false;
        d.profiles[0].fallback = crate::model::Route::Block;
        assert!(endpoint(&d, true).is_ok());
        assert!(!native_peer(&d, true));
        for host in [
            "0.0.0.0",
            "127.0.0.1",
            "224.0.0.251",
            "169.254.1.1",
            "peer.invalid",
            "255.255.255.255",
            "::ffff:127.0.0.1",
        ] {
            let mut d = node();
            let crate::model::NodeSettings::VlessRealityVision(v) = &mut d.nodes[0].settings else {
                panic!()
            };
            v.host = host.into();
            assert!(endpoint(&d, true).is_err());
        }
    }
    #[test]
    fn dns_must_remain_identical_across_a_boot_interval() {
        let mut samples = [
            Ok((1, "old")),
            Ok((2, "new")),
            Err(Resolver),
            Ok((3, "new")),
            Ok((4, "new")),
        ]
        .into_iter();
        assert_eq!(settle(|| samples.next().unwrap(), || true), Ok((4, "new")));
        let mut late = [Ok((1, "a")), Err(Resolver)].into_iter();
        let mut budget = [true, false].into_iter();
        assert_eq!(
            settle(|| late.next().unwrap(), || budget.next().unwrap()),
            Err(Resolver)
        );
        let mut samples = [Ok((1, "a")), Ok((2, "b"))].into_iter();
        let mut waits = [true, false].into_iter();
        assert_eq!(
            settle(|| samples.next().unwrap(), || waits.next().unwrap()),
            Err(Resolver)
        );
        assert_eq!(settle(|| Ok((1, "a")), || false), Err(Resolver));
    }

    #[test]
    fn late_first_sample_gets_one_bounded_confirmation_without_extending_retries() {
        let run = |readings: &[(u64, u8)]| {
            let start = Instant::now();
            let now = std::cell::Cell::new(start);
            let mut readings = readings.iter();
            settle_at(
                || {
                    let &(ms, value) = readings.next().expect("unbounded retry");
                    now.set(start + Duration::from_millis(ms));
                    if value == 0 {
                        Err(Resolver)
                    } else {
                        Ok((ms, value))
                    }
                },
                || true,
                || now.get(),
            )
        };
        assert_eq!(run(&[(10_900, 1), (14_500, 1)]), Ok((14_500, 1)));
        assert_eq!(run(&[(12_000, 1)]), Err(Resolver));
        assert_eq!(run(&[(11_900, 1), (16_900, 1)]), Err(Resolver));
        assert_eq!(run(&[(11_900, 1), (13_500, 2)]), Err(Resolver));
        assert_eq!(run(&[(11_900, 1), (13_500, 0)]), Err(Resolver));
        assert_eq!(run(&[(1_000, 1), (7_000, 1), (9_000, 1)]), Ok((9_000, 1)));
    }

    #[test]
    fn bounded_boot_wait_stops_on_permanent_failures() {
        let mut tries = 0;
        let r = settle(
            || {
                tries += 1;
                if tries < 3 {
                    Err(Topology)
                } else {
                    Ok(((), ()))
                }
            },
            || true,
        );
        assert_eq!(tries, 4);
        assert!(r.is_ok());
        for blocker in [Ownership, Recovery, Engine, Configuration, NotCommissioned] {
            assert_eq!(
                settle(|| Err::<((), ()), _>(blocker), || panic!()),
                Err(blocker)
            );
        }
        assert_eq!(
            settle(|| Err::<((), ()), _>(Resolver), || false),
            Err(Resolver)
        );
    }
}
