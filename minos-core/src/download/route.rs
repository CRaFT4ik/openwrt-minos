//! Pinned transport. Only the trusted controller knows which live
//! resolver, policy, listener and approved job belong to the same epoch.
use super::{
    tls::{deadline, Transport},
    Artifact, Client, Error, Evidence, Request,
};
use crate::{
    model::{Document, Route},
    transit::Policy,
};
use ipnet::IpNet;
use socket2::SockRef;
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
    time::Instant,
};

/// A SOCKS listener is a dedicated controller-owned no-auth endpoint,
/// force-routed through exactly one node with no direct fallback.
/// Do not reuse a configured user-facing port/address pair, even for
/// the same node. The controller must verify live listener ownership.
pub enum Path<'a> {
    Direct(&'a Policy),
    Socks { node: &'a str, listener: SocketAddr },
}
pub struct Lease<'a> {
    pub evidence: Evidence<'a>,
    pub epoch: u64,
    pub time_verified: bool,
    pub path: Path<'a>,
}
/// The controller must authorize the exact request and hold this lease
/// through staging. Revoke it on any policy, inventory, DNS, clock, header
/// grant or listener change. Epochs must never be reused. Resolution is
/// route-specific, nonblocking and cancellation-safe, with no system fallback.
#[allow(async_fn_in_trait)]
pub trait Controller {
    fn lease(&self) -> Result<Lease<'_>, Error>;
    async fn resolve(&mut self, host: &str, deadline: Instant) -> Result<Vec<IpAddr>, Error>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hop {
    Direct(u32),
    Socks(SocketAddr),
}
fn dedicated(source: &Document, listener: SocketAddr) -> bool {
    let loopback = match listener {
        SocketAddr::V4(v) => v.ip() == &std::net::Ipv4Addr::LOCALHOST,
        SocketAddr::V6(v) => v.ip().is_loopback() && v.flowinfo() == 0 && v.scope_id() == 0,
    };
    loopback
        && listener.port() != 0
        && !source.listeners.iter().any(|l| {
            let bind = l.bind.to_canonical();
            // Either wildcard is expanded to both families by Minos.
            l.port == listener.port() && (bind.is_unspecified() || bind == listener.ip())
        })
}

impl Lease<'_> {
    fn hop(&self) -> Result<Hop, Error> {
        if !self.time_verified {
            return Err(Error::Time);
        }
        if self.epoch == 0 {
            return Err(Error::Route);
        }
        match (&self.path, self.evidence.route) {
            (Path::Direct(p), Route::Direct) => {
                p.validate_policy().map_err(|_| Error::Route)?;
                Ok(Hop::Direct(p.socket))
            }
            (Path::Socks { node, listener }, Route::Node(id))
                if node == id && dedicated(self.evidence.source, *listener) =>
            {
                Ok(Hop::Socks(*listener))
            }
            _ => Err(Error::Route),
        }
    }
}

pub(super) struct Pinned<'a, 's, C> {
    controller: &'s mut C,
    source: &'a Document,
    epoch: u64,
    route: Route,
    local: Vec<IpAddr>,
    excluded: Vec<IpNet>,
    hop: Hop,
}
impl<'a, 's, C: Controller> Pinned<'a, 's, C> {
    pub fn new(request: &Request<'a>, controller: &'s mut C) -> Result<Self, Error> {
        let lease = controller.lease()?;
        request.check_lease(&lease.evidence)?;
        Ok(Self {
            source: request.source,
            epoch: lease.epoch,
            route: lease.evidence.route.clone(),
            local: lease.evidence.local.to_vec(),
            excluded: lease.evidence.excluded.to_vec(),
            hop: lease.hop()?,
            controller,
        })
    }
    pub fn check(&self, until: Instant) -> Result<(), Error> {
        self.authorize()?;
        if Instant::now() >= until {
            return Err(Error::Timeout);
        }
        Ok(())
    }
}
impl<C: Controller> Transport for Pinned<'_, '_, C> {
    fn authorize(&self) -> Result<(), Error> {
        let lease = self.controller.lease()?;
        if !std::ptr::eq(self.source, lease.evidence.source) {
            return Err(Error::Source);
        }
        if lease.epoch != self.epoch
            || lease.hop()? != self.hop
            || self.local != lease.evidence.local
            || self.excluded != lease.evidence.excluded
        {
            return Err(Error::Route);
        }
        match (&self.route, lease.evidence.route) {
            (Route::Direct, Route::Direct) => Ok(()),
            (Route::Node(a), Route::Node(b)) if a == b => Ok(()),
            _ => Err(Error::Route),
        }
    }
    fn evidence(&self) -> Evidence<'_> {
        Evidence {
            source: self.source,
            route: &self.route,
            local: &self.local,
            excluded: &self.excluded,
        }
    }
    fn time_verified(&self) -> bool {
        self.controller.lease().is_ok_and(|l| l.time_verified)
    }
    async fn resolve(&mut self, host: &str, until: Instant) -> Result<Vec<IpAddr>, Error> {
        self.check(until)?;
        self.controller.resolve(host, until).await
    }
    async fn dial(&mut self, target: SocketAddr, until: Instant) -> Result<TcpStream, Error> {
        self.check(until)?;
        match self.hop {
            Hop::Direct(mark) => {
                let socket = if target.is_ipv4() {
                    TcpSocket::new_v4()
                } else {
                    TcpSocket::new_v6()
                }
                .map_err(|_| Error::Transport)?;
                SockRef::from(&socket)
                    .set_mark(mark)
                    .map_err(|_| Error::Route)?;
                if SockRef::from(&socket).mark().ok() != Some(mark) {
                    return Err(Error::Route);
                }
                self.check(until)?;
                let peer = socket.connect(target).await.map_err(|_| Error::Transport)?;
                if peer.peer_addr().ok() != Some(target)
                    || SockRef::from(&peer).mark().ok() != Some(mark)
                {
                    return Err(Error::Route);
                }
                Ok(peer)
            }
            Hop::Socks(listener) => {
                let mut peer = TcpStream::connect(listener)
                    .await
                    .map_err(|_| Error::Transport)?;
                if peer.peer_addr().ok() != Some(listener) {
                    return Err(Error::Route);
                }
                self.check(until)?;
                peer.write_all(&[5, 1, 0])
                    .await
                    .map_err(|_| Error::Transport)?;
                let mut selected = [0; 2];
                peer.read_exact(&mut selected)
                    .await
                    .map_err(|_| Error::Transport)?;
                if selected != [5, 0] {
                    return Err(Error::Route);
                }
                self.check(until)?;
                peer.write_all(&connect_request(target))
                    .await
                    .map_err(|_| Error::Transport)?;
                let mut header = [0; 4];
                peer.read_exact(&mut header)
                    .await
                    .map_err(|_| Error::Transport)?;
                let count = match header {
                    [5, 0, 0, 1] => 6,
                    [5, 0, 0, 4] => 18,
                    _ => return Err(Error::Route),
                };
                let mut bound = [0; 18];
                peer.read_exact(&mut bound[..count])
                    .await
                    .map_err(|_| Error::Transport)?;
                self.check(until)?;
                Ok(peer)
            }
        }
    }
}
fn connect_request(target: SocketAddr) -> Vec<u8> {
    let mut bytes = vec![5, 1, 0];
    match target.ip() {
        IpAddr::V4(ip) => {
            bytes.push(1);
            bytes.extend(ip.octets());
        }
        IpAddr::V6(ip) => {
            bytes.push(4);
            bytes.extend(ip.octets());
        }
    }
    bytes.extend(target.port().to_be_bytes());
    bytes
}
impl Client {
    /// Authenticated transfer only. Use subscription for an exact-store
    /// review. A standalone artifact never authorizes staging.
    pub async fn download<'a>(
        &self,
        request: Request<'a>,
        controller: &mut impl Controller,
        timeout: Duration,
    ) -> Result<Artifact<'a>, Error> {
        let until = deadline(timeout)?;
        let mut pinned = Pinned::new(&request, controller)?;
        self.fetch_until(request, &mut pinned, until).await
    }
}
