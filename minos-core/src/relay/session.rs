//! One book per no-auth listener. IDs are local to its lifetime.
use super::wire::Endpoint;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Control(u64);
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub struct Flow(u64);

struct Association {
    local: Option<IpAddr>,
    client: SocketAddr,
    last: Instant,
}
struct Route<T> {
    owner: Control,
    target: Endpoint,
    last: Instant,
    upstream: Option<(SocketAddr, T)>,
}

// The control API has no zone ID, so a link-local IPv6 client cannot be bound safely.
// Canonicalize only for validation. Preserve the actual socket family in all keys.
fn valid_peer(peer: IpAddr) -> bool {
    let ip = peer.to_canonical();
    !ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
}

pub struct Book<T> {
    max_controls: usize,
    max_flows: usize,
    idle: Duration,
    next: u64,
    controls: HashMap<Control, Association>,
    flows: HashMap<Flow, Route<T>>,
}
impl<T> Book<T> {
    pub fn new(max_controls: usize, max_flows: usize, idle: Duration) -> Self {
        Self {
            max_controls,
            max_flows,
            idle,
            next: 0,
            controls: HashMap::new(),
            flows: HashMap::new(),
        }
    }
    pub fn expire(&mut self, now: Instant) {
        self.controls
            .retain(|_, a| now.saturating_duration_since(a.last) < self.idle);
        self.flows.retain(|_, f| {
            self.controls.contains_key(&f.owner)
                && now.saturating_duration_since(f.last) < self.idle
        });
    }
    /// Call expire before polling controls for teardown.
    pub fn live(&self, id: Control) -> bool {
        self.controls.contains_key(&id)
    }
    pub fn close(&mut self, id: Control) {
        self.controls.remove(&id);
        self.flows.retain(|_, f| f.owner != id);
    }
    pub fn remove(&mut self, id: Flow) {
        self.flows.remove(&id);
    }
    fn allocate(&mut self) -> Option<u64> {
        self.next = self.next.checked_add(1)?;
        Some(self.next)
    }

    /// Peer IP comes from TCP. Only one unbound association per IP is allowed.
    pub fn open(&mut self, peer: IpAddr, requested: SocketAddr, now: Instant) -> Option<Control> {
        self.open_at(peer, requested, None, now)
    }
    pub(super) fn open_at(
        &mut self,
        peer: IpAddr,
        mut requested: SocketAddr,
        local: Option<IpAddr>,
        now: Instant,
    ) -> Option<Control> {
        self.expire(now);
        if !valid_peer(peer) || self.idle.is_zero() || self.controls.len() >= self.max_controls {
            return None;
        }
        if requested.ip().is_unspecified() {
            requested = SocketAddr::new(peer, requested.port());
        }
        if requested.ip() != peer || self.controls.values().any(|a| a.client == requested) {
            return None;
        }
        let id = Control(self.allocate()?);
        self.controls.insert(
            id,
            Association {
                client: requested,
                local,
                last: now,
            },
        );
        Some(id)
    }

    /// Call only after validating the datagram. Exact bindings take precedence.
    pub fn reserve(&mut self, source: SocketAddr, target: Endpoint, now: Instant) -> Option<Flow> {
        self.reserve_at(source, target, None, now)
    }
    pub(super) fn reserve_at(
        &mut self,
        source: SocketAddr,
        target: Endpoint,
        local: Option<IpAddr>,
        now: Instant,
    ) -> Option<Flow> {
        self.expire(now);
        if source.port() == 0 {
            return None;
        }
        let find = |addr| {
            self.controls
                .iter()
                .find_map(|(&k, a)| (a.client == addr && a.local == local).then_some(k))
        };
        let owner = find(source).or_else(|| find(SocketAddr::new(source.ip(), 0)))?;
        // Bind even when the flow quota prevents forwarding the first packet.
        self.controls.get_mut(&owner)?.client = source;
        let existing = self
            .flows
            .iter()
            .find_map(|(&k, f)| (f.owner == owner && f.target == target).then_some(k));
        let flow = if let Some(id) = existing {
            self.flows.get_mut(&id)?.last = now;
            id
        } else {
            if self.flows.len() >= self.max_flows {
                return None;
            }
            let id = Flow(self.allocate()?);
            self.flows.insert(
                id,
                Route {
                    owner,
                    target,
                    last: now,
                    upstream: None,
                },
            );
            id
        };
        let a = self.controls.get_mut(&owner)?;
        a.last = now;
        Some(flow)
    }

    pub fn install(&mut self, id: Flow, peer: SocketAddr, resource: T, now: Instant) -> bool {
        self.expire(now);
        let Some(route) = self.flows.get_mut(&id) else {
            return false;
        };
        if route.upstream.is_some() || peer.port() == 0 || !valid_peer(peer.ip()) {
            return false;
        }
        route.upstream = Some((peer, resource));
        true
    }

    pub fn resource(&mut self, id: Flow, now: Instant) -> Option<&T> {
        self.expire(now);
        Some(&self.flows.get(&id)?.upstream.as_ref()?.1)
    }

    /// Flow must come from the dedicated receiving socket, never from packet data.
    pub fn reply(
        &mut self,
        id: Flow,
        peer: SocketAddr,
        target: &Endpoint,
        now: Instant,
    ) -> Option<SocketAddr> {
        self.expire(now);
        let f = self.flows.get_mut(&id)?;
        if f.upstream.as_ref()?.0 != peer || &f.target != target {
            return None;
        }
        let a = self.controls.get_mut(&f.owner)?;
        a.last = now;
        f.last = now;
        Some(a.client)
    }
}
