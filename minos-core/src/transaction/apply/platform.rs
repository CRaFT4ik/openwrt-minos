//! OpenWrt static bridge runtime. The product and the isolated harness share
//! activation, health and ownership checks. Only the isolated binary can
//! construct the separate guest lease or access lab feed settings.
use crate::{rescue::authority as installation, service::ActivationBlocker};
mod installed;
use super::{
    adapter::{Adapter, Environment, Plan},
    *,
};
use crate::{
    model::{ListenerKind, Route as Path},
    rescue::{startup::Commission, Exclusion, Held},
    service::{Route, Runtime},
    topology::policy::{Assignment, Verified},
    transaction::{identity, Identity, Writer},
};
#[cfg(test)]
use installed::product_grant;
pub(crate) use installed::{activate, check_dns_settings, probe_dependencies, StartupToken};
use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, TcpStream, UdpSocket},
    os::unix::fs::MetadataExt,
    time::{Duration, Instant, SystemTime},
};

#[cfg(feature = "isolated-rescue")]
const MARKER: &str = "/etc/minos-isolated-live";
#[cfg(feature = "isolated-rescue")]
const NEW: &str = "/etc/minos-isolated-new";
const ENGINE: &str = "/usr/bin/xray";
const ASSETS: &str = "/usr/share/xray";
#[cfg(feature = "isolated-rescue")]
const HASH: [u8; 32] = [
    0x6d, 0x6a, 0x59, 0x82, 0x70, 0x9e, 0xac, 0x3d, 0x67, 0xef, 0xa4, 0x32, 0xc8, 0xf5, 0xc1, 0x7c,
    0x19, 0x64, 0x35, 0x2a, 0x2d, 0x94, 0xc9, 0xed, 0xfd, 0xef, 0xbd, 0xe3, 0x10, 0x0a, 0x73, 0x89,
];
const TIMEOUT: Duration = Duration::from_millis(300);

// The isolated lease still admits only its original fixed listener layout.
#[cfg(any(test, feature = "isolated-rescue"))]
fn base_policy(d: &Document) -> bool {
    installed::base_policy(d)
        && matches!(d.dns[0].resolver, crate::model::Resolver::System)
        && d.listeners[0].port == 10800
        && d.listeners[0].kind == ListenerKind::Mixed
        && d.listeners[1..].iter().all(|l| {
            matches!(l.port, 10801 | 10802) && (l.kind == ListenerKind::Mixed || l.port == 10802)
        })
}

fn settings(d: &Document, health: std::net::IpAddr) -> dispatch::Settings<'static> {
    use crate::xray::{Origin, Transparent};
    let mut transparent = vec![Transparent {
        origin: Origin::Client,
        port: 17991,
    }];
    if d.router_vpn {
        transparent.push(Transparent {
            origin: Origin::Router,
            port: 17992,
        });
    }
    dispatch::Settings {
        loopback_isolated: true,
        transparent,
        resolver: (Ipv4Addr::LOCALHOST, 53).into(),
        transit_fake: None,
        local_fake: None,
        first_private: 23000,
        probe_ip: if d.nodes.is_empty() {
            Ipv4Addr::LOCALHOST.into()
        } else {
            health
        },
        transit_probe: 24000,
        local_probe: 25000,
        dual_stack: &[],
    }
}
fn trusted(path: &str, dir: bool) -> Result<fs::Metadata> {
    let m = fs::symlink_metadata(path)?;
    require(
        m.uid() == 0
            && m.mode() & 0o7022 == 0
            && if dir {
                m.is_dir()
            } else {
                m.is_file() && m.nlink() == 1
            },
    )?;
    Ok(m)
}
#[cfg(feature = "isolated-rescue")]
fn marker(path: &str) -> Result<(u64, u64)> {
    let m = trusted(path, false)?;
    let bytes = b"isolated-eth1-v1\n";
    require(
        m.mode() & 0o777 == 0o600 && m.len() == bytes.len() as u64 && fs::read(path)? == bytes,
    )?;
    Ok((m.dev(), m.ino()))
}

struct Lease {
    installation: Option<installation::Grant>,
    dependencies: Option<installed::Dependencies>,
    #[cfg(feature = "isolated-rescue")]
    peer: Option<peer::Grant>,
    commission: Commission,
    ns: Identity,
    token: (u64, u64),
}
impl Lease {
    fn renewed(&self) -> Result<Self> {
        self.check()?;
        Ok(Self {
            #[cfg(feature = "isolated-rescue")]
            peer: self.peer,
            installation: self.installation,
            dependencies: self.dependencies,
            commission: self.commission,
            token: self.token,
            ns: identity()?,
        })
    }
}
impl Exclusion for Lease {
    fn check(&self) -> Result<()> {
        require(self.ns == identity()?)?;
        if let Some(grant) = self.installation {
            require(installation::Grant::read()? == grant)?;
        } else {
            #[cfg(feature = "isolated-rescue")]
            require(marker(MARKER)? == self.token)?;
            #[cfg(not(feature = "isolated-rescue"))]
            return Err(invalid());
        }
        #[cfg(feature = "isolated-rescue")]
        if let Some(grant) = self.peer {
            grant.check()?;
        }
        if let Some(deps) = self.dependencies {
            deps.check()?;
        }
        self.commission.check()
    }
}
fn route_probe<T>(
    pin: &mut Option<T>,
    full: impl FnOnce() -> Result<T>,
    mut sample: impl FnMut(&T) -> Result<()>,
    probe: impl FnOnce() -> Result<()>,
) -> Result<()> {
    if let Some(baseline) = pin.as_ref() {
        sample(baseline)?;
        probe()?;
        sample(baseline)
    } else {
        // Publish the baseline only after the original full proof succeeds.
        *pin = Some(full()?);
        Ok(())
    }
}

struct Platform {
    probe: Option<installation::Probe>,
    #[cfg(feature = "isolated-rescue")]
    feed: Option<feed::Grant>,
    lease: Lease,
    bridge: u32,
    ports: [u32; 2],
    wall: SystemTime,
    started: Instant,
}
impl Platform {
    fn roles(
        &self,
        e: &mut Evidence,
        doc: &Document,
        active: Option<(&Receipt, Scope)>,
    ) -> Result<Intent> {
        self.lease.check()?;
        self.check_links(e.inventory())?;
        self.verify_target(doc, e.inventory())?;
        let [lan, wan] = self.ports;
        let intent = Intent {
            assignments: vec![
                Assignment {
                    index: lan,
                    name: "eth0".into(),
                    role: Role::Port,
                    master: Some(self.bridge),
                },
                Assignment {
                    index: wan,
                    name: "eth1".into(),
                    role: Role::Wan,
                    master: None,
                },
                Assignment {
                    index: self.bridge,
                    name: "br-lan".into(),
                    role: Role::Client {
                        mac_visible: self.lease.installation.is_none(),
                    },
                    master: None,
                },
            ],
            policy: transit::Policy::default(),
            // The owner attests residual exclusive custody, fixed firmware and
            // disabled bypass paths. No wildcard or publication authority.
            verified: Verified {
                fw4_dual_stack: vec![],
                continuous_identity: true,
                privileged_services: true,
                exclusive_marks: true,
                offload_disabled: true,
                native_nat: true,
                loopback_isolated: true,
                listeners: true,
                connected_routes: true,
                docker_ownership: true,
                source_validation: true,
            },
        };
        if self.lease.installation.is_none() {
            return Ok(intent);
        }
        // No other caller may reuse a previous role layout for initial
        // admission. With a receipt, the transaction already runs a fresh
        // full scan on each side of this pure role comparison.
        let live = if active.is_some() {
            Intent {
                assignments: verified(topology::site::watched_roles(e))?,
                policy: intent.policy,
                verified: intent.verified,
            }
        } else {
            verified(policy::openwrt_intent(
                e,
                intent.policy,
                intent.verified,
                &[],
            ))?
        };
        require(
            live.assignments.len() == intent.assignments.len()
                && intent
                    .assignments
                    .iter()
                    .all(|role| live.assignments.contains(role)),
        )?;
        Ok(live)
    }

    fn digest(&self) -> [u8; 32] {
        if let Some(grant) = self.lease.installation {
            return grant.engine;
        }
        #[cfg(feature = "isolated-rescue")]
        return HASH;
        #[cfg(not(feature = "isolated-rescue"))]
        unreachable!()
    }
    fn admitted(&self, d: &Document) -> bool {
        #[cfg(feature = "isolated-rescue")]
        if self.lease.installation.is_none() {
            return peer::admitted(d, self.lease.peer.is_some());
        }
        installed::base_policy(d) || installed::endpoint(d, self.probe.is_some()).is_ok()
    }
    fn verify_target(&self, doc: &Document, inv: &topology::Inventory) -> Result<()> {
        if self.lease.installation.is_some() && !doc.nodes.is_empty() {
            let ip = installed::endpoint(doc, self.probe.is_some())?.ip();
            require(inv.addresses.iter().all(|a| {
                installed::remote(ip, a.local, a.peer, a.prefix, a.index == self.bridge)
            }))?;
        }
        Ok(())
    }
    fn resolver_source(&self, doc: &Document, mode: DnsRead) -> Result<()> {
        self.lease.check()?;
        if self.lease.installation.is_some() {
            let selected = &doc
                .dns
                .iter()
                .find(|dns| dns.id == doc.default_dns)
                .ok_or_else(invalid)?
                .resolver;
            if matches!(selected, crate::model::Resolver::Dnsmasq { .. }) {
                crate::rescue::startup::verify_router_dns(mode)?;
            }
        }
        Ok(())
    }
    fn resolver_proof(
        &self,
        doc: &Document,
        mode: DnsRead,
    ) -> Result<crate::dns::openwrt::Capture> {
        let snapshot = installed::dns_snapshot(doc, mode)?;
        dns().inspect_err(|_| eprintln!("minos: DNS localhost probe"))?;
        verified(snapshot.unchanged())?;
        Ok(snapshot)
    }
    fn resolver(&self, doc: &Document, mode: DnsRead) -> Result<()> {
        self.resolver_source(doc, mode)?;
        if self.lease.installation.is_some() {
            self.resolver_proof(doc, mode).map(drop)
        } else {
            dns().inspect_err(|_| eprintln!("minos: DNS localhost probe"))
        }
    }

    #[cfg(feature = "isolated-rescue")]
    fn inspect() -> Result<Self> {
        for path in ["/etc", "/usr", "/usr/bin", "/usr/share", ASSETS] {
            trusted(path, true)?;
        }
        let token = marker(MARKER)?;
        require(trusted(ENGINE, false)?.mode() & 0o777 == 0o755)?;
        let commission = Commission::read()?;
        let inv = verified(topology::observe())?;
        let ports = commission.links(&inv)?;
        let bridge = inv
            .links
            .iter()
            .find(|(_, l)| l.name == "br-lan")
            .map(|(i, _)| *i)
            .ok_or_else(invalid)?;
        let guest = Self {
            probe: None,
            feed: feed::Grant::read().ok(),
            lease: Lease {
                installation: None,
                dependencies: None,
                peer: peer::Grant::acquire()?,
                commission,
                ns: identity()?,
                token,
            },
            bridge,
            ports,
            wall: SystemTime::now(),
            started: Instant::now(),
        };
        guest.check_links(&inv)?;
        guest.lease.check()?;
        require(guest.synced())?;
        Ok(guest)
    }
    fn check_links(&self, inv: &topology::Inventory) -> Result<()> {
        let [lan, wan] = self.lease.commission.links(inv)?;
        require(
            [lan, wan] == self.ports
                && inv
                    .links
                    .get(&self.bridge)
                    .is_some_and(|l| l.name == "br-lan")
                && inv
                    .links
                    .get(&lan)
                    .is_some_and(|l| l.master == Some(self.bridge)),
        )?;
        for idx in [wan, self.bridge] {
            for v4 in [true, false] {
                require(inv.addresses.iter().any(|a| {
                    a.index == idx
                        && a.scope == 0
                        && a.valid
                        && a.preferred
                        && !a.dynamic
                        && a.local.is_ipv4() == v4
                }))?;
            }
        }
        Ok(())
    }
}

fn query(id: u16) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(b"\x01\0\0\x01\0\0\0\0\0\0\x09localhost\0\0\x01\0\x01");
    q
}
fn localhost(packet: &[u8], q: &[u8]) -> bool {
    let n = q.len();
    packet.len() == n + 16
        && packet[..2] == q[..2]
        && packet[2] & 0xfa == 0x80
        && packet[3] & 0xf == 0
        && packet[4..8] == [0, 1, 0, 1]
        && packet[8..n] == q[8..]
        && packet[n..n + 6] == [192, 12, 0, 1, 0, 1]
        && packet[n + 10..] == [0, 4, 127, 0, 0, 1]
}
fn dns() -> Result<()> {
    let mut id = [0; 2];
    fs::File::open("/dev/urandom")?.read_exact(&mut id)?;
    let q = query(u16::from_be_bytes(id));
    let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    s.connect((Ipv4Addr::LOCALHOST, 53))?;
    s.set_read_timeout(Some(TIMEOUT))?;
    s.set_write_timeout(Some(TIMEOUT))?;
    require(s.send(&q)? == q.len())?;
    let mut buf = [0; 512];
    let n = s.recv(&mut buf)?;
    require(localhost(&buf[..n], &q))
}
fn proxy(l: &crate::model::Listener) -> Result<()> {
    require(installed::local_listener(l))?;
    let port = l.port;
    let mut s = TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), TIMEOUT)?;
    s.set_read_timeout(Some(TIMEOUT))?;
    s.set_write_timeout(Some(TIMEOUT))?;
    if l.kind == ListenerKind::Http {
        // Hostless origin-form request has no forwarding destination.
        let expected = b"HTTP/1.1 400 Bad Request\r\n";
        s.write_all(b"GET / HTTP/1.1\r\n\r\n")?;
        let mut reply = [0; 26];
        s.read_exact(&mut reply)?;
        return require(reply == *expected);
    }
    s.write_all(&[5, 1, 0])?;
    let mut buf = [0; 2];
    s.read_exact(&mut buf)?;
    require(buf == [5, 0])
}

fn check_ports(confirmed: &Document, d: &Document) -> Result<()> {
    let mut new_ports = Vec::new();
    for l in &d.listeners {
        if !confirmed.listeners.iter().any(|old| old.port == l.port) {
            new_ports.push(l.port);
        }
    }
    if d.router_vpn && !confirmed.router_vpn {
        new_ports.push(17992);
    }
    if confirmed.nodes.is_empty() && !d.nodes.is_empty() {
        new_ports.extend([24000, 25000]);
    }
    if !new_ports.is_empty() {
        vacant(&new_ports)?;
    }
    Ok(())
}
fn vacant(ports: &[u16]) -> Result<()> {
    vacant_except(ports, &[])
}
fn vacant_except(ports: &[u16], retained: &[u16]) -> Result<()> {
    for table in ["tcp", "tcp6", "udp", "udp6"] {
        let mut bytes = String::new();
        fs::File::open(format!("/proc/net/{table}"))?
            .take(4 << 20)
            .read_to_string(&mut bytes)?;
        require(bytes.starts_with("  sl") || bytes.contains("local_address"))?;
        require(bytes.len() < 4 << 20)?;
        for line in bytes.lines().skip(1) {
            let mut fields = line.split_ascii_whitespace();
            let (ip, port) = fields
                .nth(1)
                .and_then(|s| s.split_once(':'))
                .ok_or_else(invalid)?;
            let state = fields.nth(1).ok_or_else(invalid)?;
            if table.starts_with("udp") || state == "0A" {
                let port = verified(u16::from_str_radix(port, 16))?;
                if ports.contains(&port)
                    && !(table == "tcp" && ip == "0100007F" && retained.contains(&port))
                {
                    return Err(ErrorKind::AddrInUse.into());
                }
            }
        }
    }
    Ok(())
}
fn supervisor() -> Result<Supervisor> {
    verified(Supervisor::new(ENGINE.into(), ASSETS.into(), None))
}
impl Environment for Platform {
    #[cfg(feature = "isolated-rescue")]
    fn feed_checks(
        &self,
        policy: &transit::Policy,
        generation: u64,
    ) -> Option<crate::service::runner::Checks> {
        self.checks(policy, generation).ok()
    }
    fn parked_direct(&self, doc: &Document) -> Result<()> {
        self.lease.check()?;
        require(!doc.nodes.is_empty() && self.admitted(doc))?;
        let mut retained = Vec::new();
        for l in &doc.listeners[1..] {
            require(l.enabled && matches!(l.route, Path::Direct))?;
            proxy(l)?;
            retained.push(l.port);
        }
        require(!retained.is_empty())?;
        let mut ports = listener_ports(doc);
        ports.extend([17991, 17992, 24000, 25000]);
        vacant_except(&ports, &retained)?;
        self.lease.check()
    }
    fn native_forwarding(&self, d: &Document) -> bool {
        self.lease.installation.is_some() && installed::native_peer(d, self.probe.is_some())
    }
    fn allow_recovery(&self) -> bool {
        true
    }
    fn peer_disconnected(&self, doc: &Document, mark: u32) -> Result<bool> {
        self.lease.check()?;
        #[cfg(feature = "isolated-rescue")]
        if self.lease.peer.is_some() {
            return peer::disconnected(mark);
        }
        let endpoint = installed::endpoint(doc, self.probe.is_some())?;
        installed::disconnected(endpoint, mark)
    }
    fn custody(&self, state: &State, selected: &Document) -> Result<()> {
        self.lease.check()?;
        require(self.admitted(selected))?;
        for g in state.incumbent.iter().chain(&state.candidate) {
            self.lifetime(g)?;
        }
        Ok(())
    }
    fn plan(&self, d: &Document) -> Result<Plan> {
        require(self.admitted(d) && self.synced())?;
        self.lease.check()?;
        Ok(Plan {
            epoch: self.lease.token.1,
            launch: true,
        })
    }
    fn check_edit(
        &self,
        confirmed: &Document,
        candidate: &Document,
        inv: &topology::Inventory,
    ) -> std::result::Result<(), crate::service::Error> {
        use crate::service::Error as Refusal;
        // No DNS query, engine launch or filesystem writes during review.
        // Unsupported input must never select a socket to inspect.
        if self.lease.installation.is_none() {
            return Ok(());
        }
        if !self.admitted(candidate) {
            return Err(Refusal::UnsupportedPolicy);
        }
        self.verify_target(candidate, inv)
            .map_err(|_| Refusal::UnsupportedNodes)?;
        crate::dns::openwrt::clean_inputs().map_err(|_| Refusal::UnsupportedDns)?;
        if serde_json::to_vec(&confirmed.dns).ok() != serde_json::to_vec(&candidate.dns).ok() {
            check_dns_settings(candidate).map_err(|_| Refusal::UnsupportedDns)?;
        }
        check_ports(confirmed, candidate).map_err(|e| match e.kind() {
            ErrorKind::AddrInUse => Refusal::PortBusy,
            _ => Refusal::Unavailable,
        })
    }
    fn preflight(
        &self,
        confirmed: &Document,
        d: &Document,
        inv: &topology::Inventory,
    ) -> Result<()> {
        self.verify_target(d, inv)?;
        check_ports(confirmed, d)?;
        self.resolver(d, DnsRead::Admission)
    }
    fn measure(&self, d: &Document, pids: [Option<u32>; 2]) -> Result<[Option<Route>; 2]> {
        let [Some(transit), Some(local)] = pids else {
            return Err(invalid());
        };
        require(transit != local && self.admitted(d))?;
        // Both supervisors attest the pinned binaries, live process handles and
        // exact listeners before and after this check. Verify the protocol too.
        for l in &d.listeners {
            proxy(l)?;
        }
        // With both probes current, the only possible profile is exact
        // main with no rules and one terminal path. Both process handles
        // and the kernel receipt are rechecked before publication.
        let path = match d.profiles[0].fallback {
            Path::Node(_) => Route::Vpn,
            Path::Block => Route::Blocked,
            _ => return Err(invalid()),
        };
        Ok([
            Some(path),
            Some(if d.router_vpn { path } else { Route::Direct }),
        ])
    }
}
impl Safety for Platform {
    fn handoff(&self) -> Result<Option<Held>> {
        self.lease.check()?;
        let lease = self.lease.renewed()?;
        self.lease.commission.hold(lease).map(Some)
    }
    fn rescue(&self, _: &State) -> Result<()> {
        self.lease.check()
    }
    fn quiesce(&self, listeners: &[u16]) -> Result<()> {
        self.lease.check()?;
        if self.probe.is_some() {
            vacant(&[24000, 25000])?;
        }
        #[cfg(feature = "isolated-rescue")]
        if self.lease.peer.is_some() {
            vacant(&[24000, 25000])?;
        }
        vacant(&[listeners, &[17991, 17992]].concat())
    }
    fn services(&self, doc: &Document, _: bool, mode: DnsRead) -> Result<()> {
        self.lease.check()?;
        self.resolver(doc, mode)
    }
    fn route_services(&self, checks: &mut RouteChecks<'_>, launched: bool) -> Result<()> {
        if self.lease.installation.is_none() {
            return self.services(checks.doc, launched, DnsRead::Admission);
        }
        self.lease.check()?;
        self.resolver_source(checks.doc, DnsRead::Admission)?;
        route_probe(
            &mut checks.dns,
            || self.resolver_proof(checks.doc, DnsRead::Admission),
            |baseline| verified(baseline.route_sample()),
            || dns().inspect_err(|_| eprintln!("minos: DNS localhost probe")),
        )
    }
    fn intent(
        &self,
        e: &mut Evidence,
        doc: &Document,
        active: Option<(&Receipt, Scope)>,
        held: Option<&Held>,
        mode: DnsRead,
    ) -> Result<Intent> {
        let live = self.roles(e, doc, active)?;
        let resolved = verified(policy::resolve(e.inventory(), doc, live.clone()))?
            .policy()
            .clone();
        let dns_snapshot = installed::dns_snapshot(doc, mode)?;
        let manifest = crate::firewall::publications::Manifest {
            resolver_ports: verified(dns_snapshot.resolver_ports())?,
            wan: "eth1".into(),
            wan_masquerade: true,
            ..Default::default()
        };
        verified(
            manifest
                .audit_dns(e, doc, &resolved, active, held)
                .inspect_err(|reason| eprintln!("minos: DNS firewall {reason:?}")),
        )?;
        verified(dns_snapshot.unchanged())?;
        Ok(live)
    }
    fn lifetime(&self, g: &Generation) -> Result<()> {
        self.lease.check()?;
        require(g.links.len() == 4)?;
        for (index, name) in [
            (1, "lo"),
            (self.ports[0], "eth0"),
            (self.ports[1], "eth1"),
            (self.bridge, "br-lan"),
        ] {
            require(g.links.get(&index).is_some_and(|s| s == name))?;
        }
        Ok(())
    }
    fn synced(&self) -> bool {
        // The trusted appliance supplies UTC for the commissioned peer.
        // Require a plausible epoch and reject a subsequent step or suspension.
        self.wall
            .duration_since(SystemTime::UNIX_EPOCH)
            .is_ok_and(|t| (1767225600..2082758400).contains(&t.as_secs()))
            && self.wall.elapsed().is_ok_and(|elapsed| {
                elapsed.abs_diff(self.started.elapsed()) < Duration::from_secs(2)
            })
    }
    fn settings(&self, d: &Document) -> Result<dispatch::Settings<'_>> {
        #[cfg(feature = "isolated-rescue")]
        if self.lease.peer.is_some() {
            return Ok(peer::settings(d));
        }
        require(d.nodes.is_empty() || self.probe.is_some())?;
        Ok(settings(
            d,
            self.probe
                .as_ref()
                .map_or_else(|| Ipv4Addr::LOCALHOST.into(), |p| p.ip),
        ))
    }
    fn qualification(&self, doc: &Document) -> Option<crate::model::Health> {
        if doc.nodes.is_empty() {
            return None;
        }
        #[cfg(feature = "isolated-rescue")]
        if self.lease.peer.is_some() {
            return Some(peer::health());
        }
        self.probe.as_ref().map(|p| p.health.clone())
    }
    fn renew(
        &self,
        doc: &Document,
        engines: &mut [Supervisor; 2],
        needed: [bool; 2],
    ) -> Result<()> {
        if let [node] = doc.nodes.as_slice() {
            require(self.admitted(doc))?;
            self.lease.check()?;
            super::renew_selected(engines, needed, Some(&node.id), || self.synced())?;
            self.lease.check()?;
        }
        Ok(())
    }
    fn resolve(&self, _: &str) -> Option<std::net::IpAddr> {
        None
    }
    fn accepted_insecure(&self) -> &[&str] {
        &[]
    }
    fn direct_engine(&self) -> Result<Supervisor> {
        self.lease.check()?;
        verified(supervisor()?.with_transparent_udp(self.digest()))
    }
    fn engines(&self) -> Result<(Supervisor, Supervisor)> {
        let engine = || {
            #[cfg(feature = "isolated-rescue")]
            if let Some(peer) = self.lease.peer {
                return verified(peer.supervisor()?.with_transparent_udp(self.digest()));
            }
            let sup = match self.lease.dependencies {
                Some(deps) => deps.engine()?,
                None => supervisor()?,
            };
            verified(sup.with_transparent_udp(self.digest()))
        };
        Ok((engine()?, engine()?))
    }
}

#[cfg(feature = "isolated-rescue")]
pub(crate) fn open() -> Result<(Store, impl Runtime)> {
    eprintln!("minos: guest admission");
    let guest = Platform::inspect()?;
    let store = verified(Store::open(std::path::Path::new("/etc/minos")))?;
    let writer = Writer::acquire()?;
    let doc = verified(store.load())?;
    guest.plan(&doc)?;
    guest.quiesce(&listener_ports(&doc))?;
    dns()?;
    eprintln!("minos: qualifying isolated engines");
    let engine = verified(supervisor()?.with_transparent_udp(HASH))?;
    verified(engine.qualify_transparent_udp())?;
    guest.lease.check()?;
    let fresh = std::path::Path::new(NEW).try_exists()?;
    if fresh {
        marker(NEW)?;
        require(doc.revision == 0)?;
        for path in [
            "/etc/minos/group-high-v1",
            "/etc/minos/group-high-v1.witness",
            "/tmp/run/minos/network-v1",
            "/tmp/run/minos/network-v1.witness",
        ] {
            require(!std::path::Path::new(path).try_exists()?)?;
        }
    }
    let log = Log::open(writer, fresh)?;
    let adapter = if fresh {
        fs::remove_file(NEW)?;
        fs::File::open("/etc")?.sync_all()?;
        eprintln!("minos: isolated factory activation");
        Adapter::start(&store, Machine::new(log)?, guest)?
    } else {
        eprintln!("minos: isolated recovery");
        Adapter::recover(&store, log, guest)?
    };
    eprintln!("minos: isolated generation verified");
    Ok((store, adapter))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ListenerKind, Route};
    #[test]
    fn route_phase_pins_once_and_blocks_drift_around_each_probe() {
        use std::cell::Cell;
        let full = Cell::new(0);
        let samples = Cell::new(0);
        let probes = Cell::new(0);
        let current = Cell::new(1);
        let run = |pin: &mut Option<u32>, drift: bool| {
            route_probe(
                pin,
                || {
                    full.set(full.get() + 1);
                    probes.set(probes.get() + 1);
                    Ok(current.get())
                },
                |baseline| {
                    samples.set(samples.get() + 1);
                    require(*baseline == current.get())
                },
                || {
                    probes.set(probes.get() + 1);
                    if drift {
                        current.set(2);
                    }
                    Ok(())
                },
            )
        };
        let mut pin = None;
        for _ in 0..18 {
            run(&mut pin, false).unwrap();
        }
        assert_eq!((full.get(), samples.get(), probes.get()), (1, 34, 18));
        assert!(run(&mut pin, true).is_err());
        assert_eq!(probes.get(), 19);
        assert!(run(&mut pin, false).is_err());
        assert_eq!((full.get(), probes.get(), pin), (1, 19, Some(1)));
        let mut next = None;
        run(&mut next, false).unwrap();
        assert_eq!((full.get(), probes.get(), next), (2, 20, Some(2)));
    }

    #[test]
    fn route_phase_rejects_pending_before_or_during_probe() {
        use std::{cell::Cell, os::unix::fs::MetadataExt};
        let root = std::env::temp_dir().join(format!("minos-route-dns-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let uid = fs::metadata(&root).unwrap().uid();
        fs::create_dir_all(root.join("tmp/.uci")).unwrap();
        let delta = root.join("tmp/.uci/dhcp");
        let probes = Cell::new(0);
        let mut pin = Some(());
        let mut run = || {
            route_probe(
                &mut pin,
                || panic!("cannot replace baseline"),
                |_| verified(crate::dns::openwrt::clean_inputs_at(&root, uid)),
                || {
                    probes.set(probes.get() + 1);
                    fs::write(&delta, b"+dhcp.cfg01=host\n")
                },
            )
        };
        assert!(run().is_err());
        assert_eq!(probes.get(), 1);
        assert!(run().is_err());
        assert_eq!(probes.get(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn port_conflict_diagnostics_only_consider_new_ports() {
        let socket = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut active = Document::default();
        active.listeners[0].port = socket.local_addr().unwrap().port();
        assert!(check_ports(&active, &active).is_ok());
        let next = Document::default();
        assert_eq!(
            check_ports(&next, &active).unwrap_err().kind(),
            ErrorKind::AddrInUse
        );
    }

    #[test]
    fn quiescence_covers_moved_and_retained_listener_ports() {
        let old = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let other = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut d = Document::default();
        d.listeners[0].port = old.local_addr().unwrap().port();
        let retired = listener_ports(&d);
        d.listeners[0].port = other.local_addr().unwrap().port();
        let current = listener_ports(&d);
        assert!(vacant(&retired).is_err());
        assert!(vacant(&current).is_err());
        assert!(
            vacant_except(&current, &current).is_err(),
            "UDP is never retained"
        );
        assert_eq!(
            listener_changes(&retired, &current),
            [retired[0], current[0]]
        );
        assert_eq!(listener_changes(&retired, &[]), retired);
        assert_eq!(listener_changes(&[], &current), current);
    }

    #[cfg(feature = "isolated-rescue")]
    #[test]
    #[ignore = "isolated loopback namespace with MINOS_TOOLS/xray-dist"]
    fn independent_http_during_park() {
        for protected in [true, false] {
            check_http_park(protected);
        }
    }
    #[cfg(feature = "isolated-rescue")]
    fn check_http_park(protected: bool) {
        let assets =
            std::path::PathBuf::from(std::env::var("MINOS_TOOLS").unwrap()).join("xray-dist");
        let engine = || Supervisor::new(assets.join("xray"), assets.clone(), None).unwrap();
        let mut d = Document {
            kill_switch: protected,
            client_vpn: false,
            ..Document::default()
        };
        let mut l = d.listeners[0].clone();
        l.kind = ListenerKind::Http;
        l.id = "ddns".into();
        l.route = Route::Direct;
        l.port = 10802;
        d.listeners.push(l);
        let mut settings = peer::settings(&d);
        settings.transparent.clear();
        let bound = dispatch::Prepared::new(
            &d,
            transit::Policy::default(),
            Default::default(),
            vec![],
            true,
        )
        .unwrap()
        .bind_controller(settings, &[], |_| None, &[], Some(&peer::health()))
        .unwrap();
        let (_, _, mut local, direct) = bound
            .launch_all(engine(), engine(), Some(engine()), || true, || true)
            .unwrap();
        let mut direct = direct.unwrap();
        let pid = direct.ready(true).unwrap();
        proxy(&d.listeners[0]).unwrap();
        proxy(&d.listeners[1]).unwrap();
        assert!(local.verify_parked().is_err());
        local.park().unwrap();
        local.verify_parked().unwrap();
        vacant_except(&[10800, 10802], &[10802]).unwrap();
        assert!(proxy(&d.listeners[0]).is_err());
        assert!(vacant_except(&[10800, 10802], &[10800]).is_err());
        proxy(&d.listeners[1]).unwrap();
        assert_eq!(direct.ready(true).unwrap(), pid);
        local.resume(|| true).unwrap();
        assert!(local.verify_parked().is_err());
        proxy(&d.listeners[0]).unwrap();
        assert_eq!(direct.ready(true).unwrap(), pid);
        local.stop().unwrap();
        assert!(local.verify_parked().is_err());
        assert!(direct.ready(false).is_err());
        direct.stop().unwrap();
        vacant(&[10800, 10802]).unwrap();
    }
    #[test]
    fn default_install_needs_an_active_commission_and_fresh_permit() {
        use crate::service::ActivationBlocker;
        assert!(matches!(
            product_grant(ErrorKind::NotFound.into()),
            ActivationBlocker::NotCommissioned
        ));
        assert!(matches!(
            product_grant(ErrorKind::PermissionDenied.into()),
            ActivationBlocker::Configuration
        ));
        assert!(matches!(
            product_grant(invalid()),
            ActivationBlocker::Configuration
        ));
        let mut d = Document::default();
        assert!(base_policy(&d));
        let mut l = d.listeners[0].clone();
        l.id = "ddns".into();
        l.port = 10802;
        l.kind = ListenerKind::Http;
        l.route = Route::Direct;
        d.listeners.push(l);
        assert!(base_policy(&d));
        d.listeners[1].bind = "::".parse().unwrap();
        assert!(!base_policy(&d));
    }
    #[test]
    fn explicit_policy_subset() {
        let mut d = Document::default();
        assert!(base_policy(&d));
        d.kill_switch = false;
        assert!(base_policy(&d));
        let mut extra = d.listeners[0].clone();
        extra.id = "local-direct".to_owned();
        extra.port = 10801;
        extra.route = Route::Direct;
        d.listeners.push(extra);
        assert!(base_policy(&d));
        d.listeners[1].bind = "0.0.0.0".parse().unwrap();
        assert!(!base_policy(&d));
        d.listeners[1].bind = "127.0.0.1".parse().unwrap();
        d.listeners[1].kind = ListenerKind::MixedUdp;
        assert!(!base_policy(&d));
        d.listeners.pop();
        d.client_vpn = false;
        assert!(!base_policy(&d));
        d.client_vpn = true;
        d.profiles[0].fallback = Route::Direct;
        assert!(!base_policy(&d));
        d.profiles[0].fallback = Route::Block;
        d.dns[0].intercept_53 = false;
        assert!(!base_policy(&d));
    }
    #[test]
    fn dns_evidence_must_answer_the_actual_question() {
        let q = query(14);
        let mut packet = q.clone();
        packet[2] = 0x85;
        packet[3] = 0x80;
        packet[7] = 1;
        packet.extend([192, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 127, 0, 0, 1]);
        assert!(localhost(&packet, &q));
        for index in [0, 3, 7, 13, packet.len() - 1] {
            let mut bad = packet.clone();
            bad[index] ^= 1;
            assert!(!localhost(&bad, &q));
        }
        assert!(!localhost(&packet[..packet.len() - 1], &q));
    }
}
#[cfg(feature = "isolated-rescue")]
#[test]
fn explicit_feed_subset() {
    let mut doc = Document::default();
    doc.subscriptions.push(crate::model::Subscription{
        id:"test".into(),url:"https://209.0.0.4:9443/feed".into(),hwid:None,user_agent:None,filter_mode:0,include:vec![],exclude:vec![],
        schedule:serde_json::from_str(r#"{"check":true,"automatic":false,"weekday":"daily","hour":3,"minute":42,"route":"direct"}"#).unwrap()
    });
    assert!(base_policy(&doc));
    let feed = &mut doc.subscriptions[0];
    assert!(feed::eligible(feed));
    feed.schedule.automatic = true;
    assert!(feed::eligible(feed));
    feed.hwid = Some("private".into());
    assert!(!feed::eligible(feed));
    feed.hwid = None;
    feed.url = "https://209.0.0.4:9443/other".into();
    assert!(!feed::eligible(feed));
}
#[cfg(feature = "isolated-rescue")]
mod feed;
#[cfg(feature = "isolated-rescue")]
mod peer;
