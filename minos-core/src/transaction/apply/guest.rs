//! Explicit disconnected ARM guest only. The image owner reserves the
//! network namespace, mark space, loopback and service ports, Xray install,
//! static netifd bridge and fw4 for this boot, including process death.
//! No hotplug, competing privileged writer, DNS redirects, offload, tunnels,
//! untrusted local peers, other engine or non-guest access is permissible.
//! These external facts cannot be established by a matching journal or PID.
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
use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, TcpStream, UdpSocket},
    os::unix::fs::MetadataExt,
    time::{Duration, Instant, SystemTime},
};

const MARKER: &str = "/etc/minos-isolated-live";
const NEW: &str = "/etc/minos-isolated-new";
const ENGINE: &str = "/usr/bin/xray";
const ASSETS: &str = "/usr/share/xray";
const HASH: [u8; 32] = [
    0x6d, 0x6a, 0x59, 0x82, 0x70, 0x9e, 0xac, 0x3d, 0x67, 0xef, 0xa4, 0x32, 0xc8, 0xf5, 0xc1, 0x7c,
    0x19, 0x64, 0x35, 0x2a, 0x2d, 0x94, 0xc9, 0xed, 0xfd, 0xef, 0xbd, 0xe3, 0x10, 0x0a, 0x73, 0x89,
];
const TIMEOUT: Duration = Duration::from_millis(300);

fn supported(d: &Document) -> bool {
    if d.validate().is_err() || d.health.probe.is_some() || !(1..=3).contains(&d.listeners.len()) {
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
    for extra in &d.listeners[1..] {
        if !extra.enabled
            || extra.bind != Ipv4Addr::LOCALHOST
            || !matches!(extra.port, 10801 | 10802)
            || extra.auth.is_some()
            || !(extra.kind == ListenerKind::Mixed
                || (extra.kind == ListenerKind::Http && extra.port == 10802))
            || !matches!(extra.route, Path::Direct)
        {
            return false;
        }
        expected.listeners.push(extra.clone());
    }
    // Only this exact block-only profile, default System resolver, mandatory
    // proxy and optional Direct listeners. Include future fields by default.
    d.listeners[0].auth.is_none()
        && serde_json::to_vec(d)
            .is_ok_and(|bytes| serde_json::to_vec(&expected).is_ok_and(|wanted| wanted == bytes))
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
fn marker(path: &str) -> Result<(u64, u64)> {
    let m = trusted(path, false)?;
    let bytes = b"isolated-eth1-v1\n";
    require(
        m.mode() & 0o777 == 0o600 && m.len() == bytes.len() as u64 && fs::read(path)? == bytes,
    )?;
    Ok((m.dev(), m.ino()))
}

struct Lease {
    peer: Option<peer::Grant>,
    commission: Commission,
    ns: Identity,
    token: (u64, u64),
}
impl Exclusion for Lease {
    fn check(&self) -> Result<()> {
        require(self.ns == identity()? && marker(MARKER)? == self.token)?;
        if let Some(grant) = self.peer {
            grant.check()?;
        }
        self.commission.check()
    }
}
struct Guest {
    feed: Option<feed::Grant>,
    lease: Lease,
    bridge: u32,
    ports: [u32; 2],
    wall: SystemTime,
    started: Instant,
}
impl Guest {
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
            feed: feed::Grant::read().ok(),
            lease: Lease {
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
                require(
                    !ports.contains(&port)
                        || (table == "tcp" && ip == "0100007F" && retained.contains(&port)),
                )?;
            }
        }
    }
    Ok(())
}
fn supervisor() -> Result<Supervisor> {
    Ok(verified(Supervisor::new(ENGINE.into(), ASSETS.into(), None))?.parent_bound())
}
impl Environment for Guest {
    fn feed_checks(
        &self,
        policy: &transit::Policy,
        generation: u64,
    ) -> Option<crate::service::runner::Checks> {
        self.checks(policy, generation).ok()
    }
    fn parked_direct(&self, doc: &Document) -> Result<()> {
        self.lease.check()?;
        require(self.lease.peer.is_some() && !doc.nodes.is_empty() && peer::admitted(doc, true))?;
        let mut retained = Vec::new();
        for l in &doc.listeners[1..] {
            require(l.enabled && matches!(l.route, Path::Direct))?;
            proxy(l)?;
            retained.push(l.port);
        }
        require(!retained.is_empty())?;
        vacant_except(
            &[10800, 10801, 10802, 17991, 17992, 24000, 25000],
            &retained,
        )?;
        self.lease.check()
    }
    fn allow_recovery(&self) -> bool {
        true
    }
    fn peer_disconnected(&self, mark: u32) -> Result<bool> {
        require(self.lease.peer.is_some())?;
        self.lease.check()?;
        peer::disconnected(mark)
    }
    fn custody(&self, state: &State, selected: &Document) -> Result<()> {
        self.lease.check()?;
        require(peer::admitted(selected, self.lease.peer.is_some()))?;
        for g in state.incumbent.iter().chain(&state.candidate) {
            self.lifetime(g)?;
        }
        Ok(())
    }
    fn plan(&self, d: &Document) -> Result<Plan> {
        require(peer::admitted(d, self.lease.peer.is_some()) && self.synced())?;
        self.lease.check()?;
        Ok(Plan {
            epoch: self.lease.token.1,
            launch: true,
        })
    }
    fn preflight(&self, confirmed: &Document, d: &Document) -> Result<()> {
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
        dns()
    }
    fn measure(&self, d: &Document, pids: [Option<u32>; 2]) -> Result<[Option<Route>; 2]> {
        let [Some(transit), Some(local)] = pids else {
            return Err(invalid());
        };
        require(transit != local && peer::admitted(d, self.lease.peer.is_some()))?;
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
impl Safety for Guest {
    fn handoff(&self) -> Result<Option<Held>> {
        self.lease.check()?;
        let lease = Lease {
            peer: self.lease.peer,
            ns: identity()?,
            commission: self.lease.commission,
            token: self.lease.token,
        };
        self.lease.commission.hold(lease).map(Some)
    }
    fn rescue(&self, _: &State) -> Result<()> {
        self.lease.check()
    }
    fn quiesce(&self) -> Result<()> {
        self.lease.check()?;
        if self.lease.peer.is_some() {
            vacant(&[24000, 25000])?;
        }
        vacant(&[10800, 10801, 10802, 17991, 17992])
    }
    fn services(&self, _: &Document, _: bool) -> Result<()> {
        self.lease.check()?;
        dns()
    }
    fn intent(
        &self,
        e: &mut Evidence,
        _: &Document,
        _: Option<(&Receipt, Scope)>,
        _: Option<&Held>,
    ) -> Result<Intent> {
        self.lease.check()?;
        self.check_links(e.inventory())?;
        let [lan, wan] = self.ports;
        Ok(Intent {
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
                    role: Role::Client { mac_visible: true },
                    master: None,
                },
            ],
            policy: transit::Policy::default(),
            // The explicit boot grant covers residual external facts in this
            // fixed, disconnected image. No publications or wildcard approval.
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
        })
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
        // The isolated lab supplies the UTC RTC for the commissioned peer.
        // Require a plausible epoch and reject a subsequent step or suspension.
        self.wall
            .duration_since(SystemTime::UNIX_EPOCH)
            .is_ok_and(|t| (1767225600..2082758400).contains(&t.as_secs()))
            && self.wall.elapsed().is_ok_and(|elapsed| {
                elapsed.abs_diff(self.started.elapsed()) < Duration::from_secs(2)
            })
    }
    fn settings(&self, d: &Document) -> Result<dispatch::Settings<'_>> {
        Ok(peer::settings(d))
    }
    fn qualification(&self, doc: &Document) -> Option<crate::model::Health> {
        (!doc.nodes.is_empty()).then(peer::health)
    }
    fn renew(&self, doc: &Document, engines: &mut [Supervisor; 2]) -> Result<()> {
        if let [node] = doc.nodes.as_slice() {
            self.lease.peer.ok_or_else(invalid)?.check()?;
            peer::renew_pair(
                engines,
                |engine| verified(engine.peer_success(&node.id)),
                |engine| verified(engine.renew_peer(&node.id, || self.synced())),
            )?;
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
        verified(supervisor()?.with_transparent_udp(HASH))
    }
    fn engines(&self) -> Result<(Supervisor, Supervisor)> {
        let engine = || {
            let sup = match self.lease.peer {
                Some(peer) => peer.supervisor()?,
                None => supervisor()?,
            };
            verified(sup.with_transparent_udp(HASH))
        };
        Ok((engine()?, engine()?))
    }
}

pub(crate) fn open() -> Result<(Store, impl Runtime)> {
    eprintln!("minos: guest admission");
    let guest = Guest::inspect()?;
    let store = verified(Store::open(std::path::Path::new("/etc/minos")))?;
    let writer = Writer::acquire()?;
    let doc = verified(store.load())?;
    guest.plan(&doc)?;
    guest.quiesce()?;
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
    #[ignore = "isolated loopback namespace with MINOS_TOOLS/xray-dist"]
    fn independent_http_during_park() {
        let assets =
            std::path::PathBuf::from(std::env::var("MINOS_TOOLS").unwrap()).join("xray-dist");
        let engine = || {
            Supervisor::new(assets.join("xray"), assets.clone(), None)
                .unwrap()
                .parent_bound()
        };
        let mut d = Document {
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
        local.park().unwrap();
        vacant_except(&[10800, 10802], &[10802]).unwrap();
        assert!(proxy(&d.listeners[0]).is_err());
        assert!(vacant_except(&[10800, 10802], &[10800]).is_err());
        proxy(&d.listeners[1]).unwrap();
        assert_eq!(direct.ready(true).unwrap(), pid);
        local.resume(|| true).unwrap();
        proxy(&d.listeners[0]).unwrap();
        assert_eq!(direct.ready(true).unwrap(), pid);
        local.stop().unwrap();
        assert!(direct.ready(false).is_err());
        direct.stop().unwrap();
        vacant(&[10800, 10802]).unwrap();
    }
    #[test]
    fn explicit_policy_subset() {
        let mut d = Document::default();
        assert!(supported(&d));
        d.kill_switch = false;
        assert!(supported(&d));
        let mut extra = d.listeners[0].clone();
        extra.id = "local-direct".to_owned();
        extra.port = 10801;
        extra.route = Route::Direct;
        d.listeners.push(extra);
        assert!(supported(&d));
        d.listeners[1].bind = "0.0.0.0".parse().unwrap();
        assert!(!supported(&d));
        d.listeners[1].bind = "127.0.0.1".parse().unwrap();
        d.listeners[1].kind = ListenerKind::MixedUdp;
        assert!(!supported(&d));
        d.listeners.pop();
        d.client_vpn = false;
        assert!(!supported(&d));
        d.client_vpn = true;
        d.profiles[0].fallback = Route::Direct;
        assert!(!supported(&d));
        d.profiles[0].fallback = Route::Block;
        d.dns[0].intercept_53 = false;
        assert!(!supported(&d));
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
#[test]
fn explicit_feed_subset() {
    let mut doc = Document::default();
    doc.subscriptions.push(crate::model::Subscription{
        id:"test".into(),url:"https://209.0.0.4:9443/feed".into(),hwid:None,user_agent:None,filter_mode:0,include:vec![],exclude:vec![],
        schedule:serde_json::from_str(r#"{"check":true,"automatic":false,"weekday":"daily","hour":3,"minute":42,"route":"direct"}"#).unwrap()
    });
    assert!(supported(&doc));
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
mod feed;
mod peer;
