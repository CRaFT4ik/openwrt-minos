#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        model::{Node, NodeSettings},
        transit,
    };
    fn doc() -> Document {
        let v=crate::subscription::manual_link("vless://12345678-1234-1234-1234-123456789abc@198.51.100.2:8443?security=reality&type=tcp&encryption=none&flow=xtls-rprx-vision&sni=lab.invalid&fp=chrome&pbk=hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo&sid=01af").unwrap();
        let mut d = Document::default();
        d.nodes.push(Node {
            id: "peer".into(),
            subscription: None,
            settings: NodeSettings::VlessRealityVision(v),
        });
        d
    }
    #[test]
    fn one_manual_peer_requires_separate_authority() {
        let mut d = doc();
        assert!(!admitted(&d, false));
        assert!(admitted(&d, true));
        d.profiles[0].fallback = Path::Node("peer".into());
        assert!(admitted(&d, true));
        d.kill_switch = false;
        assert!(!admitted(&d, true));
        d.kill_switch = true;
        let NodeSettings::VlessRealityVision(v) = &mut d.nodes[0].settings else {
            unreachable!()
        };
        v.host = "198.51.100.3".into();
        assert!(!admitted(&d, true));
        let mut d = doc();
        let NodeSettings::VlessRealityVision(v) = &mut d.nodes[0].settings else {
            unreachable!()
        };
        v.sni = "unapproved.invalid".into();
        assert!(!admitted(&d, true));
        let mut d = doc();
        d.nodes[0].subscription = Some("feed".into());
        assert!(!admitted(&d, true));
    }
    #[test]
    fn only_enabled_explicit_direct_listeners_are_independent() {
        let mut d = doc();
        d.profiles[0].fallback = Path::Node("peer".into());
        let build = |d: &Document| {
            dispatch::Prepared::new(
                d,
                transit::Policy {
                    internal: vec![transit::Link {
                        dev: "br-test".into(),
                        network: "192.0.2.0".parse().unwrap(),
                        prefix: 24,
                    }],
                    ..Default::default()
                },
                transit::Inventory::default(),
                vec![],
                true,
            )
            .unwrap()
            .bind_controller(settings(d), &[], |_| None, &[], Some(&health()))
            .unwrap()
        };
        let mut extra = d.listeners[0].clone();
        extra.id = "independent".into();
        extra.port = 10802;
        extra.route = Path::Direct;
        d.listeners.push(extra);
        for kind in [ListenerKind::Mixed, ListenerKind::Http] {
            d.listeners[1].kind = kind;
            assert!(admitted(&d, true));
            let bound = build(&d);
            assert!(!bound.local().unwrap().ports().any(|p| p == 10802));
            assert!(bound.local().unwrap().ports().any(|p| p == 10800));
            assert!(bound.local().unwrap().ports().any(|p| p == 25000));
            assert!(bound.transit().unwrap().ports().any(|p| p == 24000));
            assert_eq!(bound.direct().unwrap().ports().collect::<Vec<_>>(), [10802]);
        }
        d.listeners[1].enabled = false;
        assert!(build(&d).direct().is_none());
        d.listeners[1].enabled = true;
        d.listeners[1].route = Path::Node("peer".into());
        assert!(!admitted(&d, true));
        assert!(build(&d).direct().is_none());
        d.listeners[1].route = Path::Direct;
        d.listeners[1].kind = ListenerKind::MixedUdp;
        assert!(!admitted(&d, true));
        d.listeners[1].kind = ListenerKind::Http;
        d.listeners[1].bind = Ipv4Addr::UNSPECIFIED.into();
        assert!(!admitted(&d, true));
    }
    #[test]
    fn require_both_qualified_paths_even_during_block() {
        let mut d = doc();
        for fallback in [Path::Block, Path::Node("peer".into())] {
            d.profiles[0].fallback = fallback;
            let prepare = || {
                dispatch::Prepared::new(
                    &d,
                    transit::Policy {
                        internal: vec![transit::Link {
                            dev: "br-test".into(),
                            network: "192.0.2.0".parse().unwrap(),
                            prefix: 24,
                        }],
                        ..Default::default()
                    },
                    transit::Inventory::default(),
                    vec![],
                    true,
                )
                .unwrap()
            };
            let ordinary = prepare().bind(settings(&d), |_| None, &[]);
            if matches!(d.profiles[0].fallback, Path::Block) {
                assert!(!ordinary
                    .unwrap()
                    .local()
                    .unwrap()
                    .ports()
                    .any(|p| p == 25000));
            } else {
                assert!(ordinary.is_err());
            }
            let bound = prepare()
                .bind_controller(settings(&d), &[], |_| None, &[], Some(&health()))
                .unwrap();
            assert!(bound.transit().unwrap().ports().any(|p| p == 24000));
            assert!(bound.local().unwrap().ports().any(|p| p == 25000));
            assert!(d.health.probe.is_none() && !d.health.enabled);
        }
    }
    #[test]
    fn paired_renewal_joins_and_rechecks_even_the_first_result() {
        let old = Instant::now() - Duration::from_secs(10);
        let mut pair = [old, Instant::now()];
        let same = pair;
        let stamp = |at: &Instant| Ok(*at);
        assert!(renew_pair(&mut pair, stamp, |_| Ok(())).is_err());
        assert_eq!(pair, same);
        let complete = std::sync::atomic::AtomicU8::new(0);
        assert!(renew_pair(&mut pair, stamp, |at| {
            complete.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if *at == old {
                return Err(invalid());
            }
            *at = Instant::now();
            Ok(())
        })
        .is_err());
        assert_eq!(complete.load(std::sync::atomic::Ordering::SeqCst), 2);
        renew_pair(&mut pair, stamp, |at| {
            *at = Instant::now();
            Ok(())
        })
        .unwrap();
        let recent = pair;
        renew_pair(&mut pair, stamp, |_| panic!("duplicate qualification")).unwrap();
        assert_eq!(pair, recent);
    }
    #[test]
    fn pin_both_prerequisites() {
        let marker = pins(b"test-ca", b"tool");
        assert_ne!(marker, pins(b"test-ca", b"changed"));
        assert_ne!(marker, pins(b"other-ca", b"tool"));
        assert_eq!(marker.len(), 147);
    }
}

use super::*;
use crate::model::{Fingerprint, Health, NodeSettings};
use sha2::{Digest, Sha256};
const GRANT: &str = "/etc/minos-isolated-peer";
const CA: &str = "/etc/minos-ca.pem";
const EMPTY: &str = "/etc/minos-peer-empty";
const CURL: &str = "/usr/bin/curl";
const SERVER: std::net::SocketAddrV4 =
    std::net::SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 2), 8443);
// Distinguish a stopped lab endpoint from an ambiguous local TLS failure.
// No protocol bytes, credentials, DNS queries or alternate destinations.
pub(super) fn disconnected(mark: u32) -> Result<bool> {
    use socket2::{Domain, Socket, Type};
    use std::io::ErrorKind::{ConnectionRefused, TimedOut};
    require(mark != 0)?;
    let s = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    s.set_mark(mark)?;
    match s.connect_timeout(&SERVER.into(), std::time::Duration::from_secs(1)) {
        Ok(()) => Ok(false),
        Err(e) if matches!(e.kind(), ConnectionRefused | TimedOut) => Ok(true),
        Err(e) => Err(e),
    }
}
const HEALTH: Ipv4Addr = Ipv4Addr::new(209, 0, 0, 4);

// A separate image grant permits fixed qualification traffic, including
// the interval between importing this one node and choosing it for main.
// The image owner reserves the peer, TLS origin, root and immutable tools.
fn pins(ca: &[u8], curl: &[u8]) -> String {
    format!(
        "isolated-eth1-v1\n{:x}\n{:x}\n",
        Sha256::digest(ca),
        Sha256::digest(curl)
    )
}
pub(super) type Stamp = (u64, u64, u64, i64, i64);
pub(super) fn stamp(path: &str, mode: u32, max: u64) -> Result<Stamp> {
    let m = trusted(path, path == EMPTY)?;
    require(m.mode() & 0o777 == mode && m.len() <= max)?;
    Ok((m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec()))
}
#[derive(Clone, Copy, PartialEq)]
pub(super) struct Grant([Stamp; 4]);
impl Grant {
    fn inspect() -> Result<Self> {
        let files = [
            stamp(GRANT, 0o600, 147)?,
            stamp(CA, 0o644, 65536)?,
            stamp(CURL, 0o755, 8 << 20)?,
            stamp(EMPTY, 0o700, 65536)?,
        ];
        require(fs::read_dir(EMPTY)?.next().is_none())?;
        Ok(Self(files))
    }
    pub(super) fn acquire() -> Result<Option<Self>> {
        match fs::symlink_metadata(GRANT) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            m => m?,
        };
        let grant = Self::inspect()?;
        require(fs::read(GRANT)? == pins(&fs::read(CA)?, &fs::read(CURL)?).as_bytes())?;
        grant.check()?;
        Ok(Some(grant))
    }
    pub(super) fn check(&self) -> Result<()> {
        require(*self == Self::inspect()?)
    }
    pub(super) fn supervisor(&self) -> Result<Supervisor> {
        self.check()?;
        Ok(verified(Supervisor::new(
            ENGINE.into(),
            ASSETS.into(),
            Some(CA.into()),
        ))?
        .isolated_ca_dir(EMPTY.into())
        .parent_bound())
    }
}
pub(super) fn admitted(d: &Document, authorized: bool) -> bool {
    if d.nodes.is_empty() {
        return supported(d);
    }
    let [node] = d.nodes.as_slice() else {
        return false;
    };
    let NodeSettings::VlessRealityVision(v) = &node.settings else {
        return false;
    };
    if !authorized
        || !d.kill_switch
        || d.validate().is_err()
        || (node.subscription.is_some() && crate::model::generated_revision(&node.id).is_none())
        || v.host.0 != SERVER.ip().to_string()
        || v.port != SERVER.port()
        || v.sni.0 != "lab.invalid"
        || v.fingerprint != Fingerprint::Chrome
        || v.fingerprint_override.is_some()
        || v.spider_x.is_some()
        || v.fragment.is_some()
        || v.noise
        || v.allow_insecure
        || v.timeout_secs != 60
    {
        return false;
    }
    let mut base = d.clone();
    base.nodes.clear();
    if let Path::Node(ref id) = base.profiles[0].fallback {
        if *id != node.id {
            return false;
        }
        base.profiles[0].fallback = Path::Block;
    }
    supported(&base)
}
/// Keep both independent engines in the same cycle. Neither an early
/// failure nor a slow companion may detach a helper from the writer.
pub(super) fn renew_pair<T: Send>(
    pair: &mut [T; 2],
    stamp: impl Fn(&T) -> Result<Instant>,
    refresh: impl Fn(&mut T) -> Result<()> + Sync,
) -> Result<()> {
    let [transit, local] = pair;
    let oldest = stamp(transit)?.min(stamp(local)?);
    if oldest.elapsed() >= Duration::from_secs(4) {
        std::thread::scope(|scope| -> Result<()> {
            let other = std::thread::Builder::new().spawn_scoped(scope, || refresh(transit))?;
            let result = refresh(local);
            other.join().map_err(|_| invalid())??;
            result
        })?;
    }
    let oldest = stamp(transit)?.min(stamp(local)?);
    require(oldest.elapsed() < Duration::from_secs(10))
}
pub(super) fn health() -> Health {
    Health {
        enabled: true,
        timeout_secs: 12,
        interval_secs: 60,
        probe: Some(format!("https://{HEALTH}:9443/health").into()),
    }
}
pub(super) fn settings(d: &Document) -> dispatch::Settings<'static> {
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
            Ipv4Addr::LOCALHOST
        } else {
            HEALTH
        }
        .into(),
        transit_probe: 24000,
        local_probe: 25000,
        dual_stack: &[],
    }
}
