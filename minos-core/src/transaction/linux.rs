//! Single journalled effects. Any error may mean an uncertain outcome.
//! Reconcile from a new observation, never issue a speculative inverse.
use super::lock::Writer;
use crate::{
    rpdb::{
        self,
        netlink::{half, word},
        Error, Journal,
    },
    topology::{self, groups::Assignment},
    transit::Policy,
};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};
use Error::{Changed, Conflict, Invalid, Io};
type Result<T> = std::result::Result<T, Error>;

impl Writer {
    // Only from Reservation::assign, with independent lifetime exclusion.
    pub(super) fn assign(&self, a: &Assignment) -> Result<()> {
        self.group(a.index(), a.name(), a.group(), true)
    }

    // Recovery must first establish ownership from the durable journal
    // and exclude all group consumers under a separate barrier.
    pub(super) fn clear_group(&self, index: u32, name: &str, group: u32) -> Result<()> {
        self.group(index, name, group, false)
    }

    fn group(&self, index: u32, name: &str, group: u32, add: bool) -> Result<()> {
        if index == 0
            || index > i32::MAX as u32
            || group == 0
            || group > i32::MAX as u32
            || name == "lo"
        {
            return Err(Invalid);
        }
        self.check().map_err(|_| Changed)?;
        let mut expected = topology::observe()?;
        if expected
            .links
            .iter()
            .any(|(&i, l)| l.group == group && i != index)
        {
            return Err(Conflict);
        }
        let link = expected.links.get_mut(&index).ok_or(Changed)?;
        if link.name != name
            || link.flags & 8 != 0
            || link.hardware_type == 772
            || link.group != if add { 0 } else { group }
        {
            return Err(Conflict);
        }
        link.group = if add { group } else { 0 };
        let mut req = Request::new(16, false);
        req.0.resize(32, 0);
        req.0[20..24].copy_from_slice(&index.to_ne_bytes());
        req.number(27, link.group);
        self.send(req)?;
        if expected != topology::observe()? {
            return Err(Changed);
        }
        self.check().map_err(|_| Changed)
    }

    // The caller supplies the approved policy and durable set of installed
    // cold indices under uninterrupted reservation of priorities, tables and
    // protocol 242. Kernel deletes match subsets. Even an immediate preflight
    // cannot prevent replacement by a privileged writer violating this fence.
    #[cfg(test)]
    pub(super) fn routing(
        &self,
        e: &mut topology::Evidence,
        p: &Policy,
        links: &BTreeMap<u32, String>,
        owned: &[usize],
        index: usize,
        add: bool,
    ) -> Result<()> {
        self.routing_checked(e.postflight()?, p, links, owned, index, add)
    }
    pub(super) fn routing_checked(
        &self,
        mut e: topology::Postflight<'_>,
        p: &Policy,
        links: &BTreeMap<u32, String>,
        owned: &[usize],
        index: usize,
        add: bool,
    ) -> Result<()> {
        self.check().map_err(|_| Changed)?;
        e.check()?;
        let pre = Journal::partial(p, links, owned)?;
        let mut next = owned.to_vec();
        if add {
            next.push(index)
        } else {
            let pos = next
                .iter()
                .position(|&i| i == index)
                .ok_or(Error::Journal)?;
            next.remove(pos);
        }
        let post = Journal::partial(p, links, &next)?;
        let entry = if add { &post } else { &pre };
        let req = Request::routing(entry, index, add)?;
        let mut before = exact(self, &pre)?;
        // The pre-state may not refer to this device yet. Validate the
        // new bindings against the same live inventory before sending.
        if add && post.inspect(&before)?.missing() != [index] {
            return Err(Conflict);
        }
        e.check()?;
        self.send(req)?;
        let mut after = exact(self, &post)?;
        e.check()?;
        let larger = if add { &mut after } else { &mut before };
        if let Some(rule) = entry.rule(index) {
            larger.rules.retain(|r| r != rule)
        }
        if let Some(route) = entry.route(index) {
            larger.routes.retain(|r| r != route)
        }
        if before != after {
            return Err(Changed);
        }
        self.check().map_err(|_| Changed)
    }
}

impl Writer {
    pub(crate) fn routes(&self) -> Result<rpdb::Inventory> {
        self.check().map_err(|_| Changed)?;
        let mut inv = rpdb::observe()?;
        if let Some(held) = &self.shield {
            held.project(&mut inv).map_err(|_| Error::Guard)?;
        }
        Ok(inv)
    }
}
fn exact(writer: &Writer, j: &Journal) -> Result<rpdb::Inventory> {
    let inv = writer.routes()?;
    let report = j.inspect(&inv)?;
    if !report.missing().is_empty()
        || report.matched()
            != inv.rules.iter().filter(|r| r.protocol == 242).count()
                + inv.routes.iter().filter(|r| r.protocol == 242).count()
    {
        return Err(Conflict);
    }
    Ok(inv)
}

struct Request(Vec<u8>);
impl Request {
    fn new(kind: u16, create: bool) -> Self {
        let mut b = vec![0; 16];
        b[4..6].copy_from_slice(&kind.to_ne_bytes());
        // REQUEST | ACK. CREATE and EXCL only for new rules and routes.
        b[6..8].copy_from_slice(&(if create { 0x605u16 } else { 5 }).to_ne_bytes());
        // One request per fresh, unsubscribed socket.
        b[8..12].copy_from_slice(&1u32.to_ne_bytes());
        Self(b)
    }
    fn attr(&mut self, kind: u16, bytes: &[u8]) {
        self.0
            .extend_from_slice(&((bytes.len() + 4) as u16).to_ne_bytes());
        self.0.extend_from_slice(&kind.to_ne_bytes());
        self.0.extend_from_slice(bytes);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
    }
    fn number(&mut self, kind: u16, n: u32) {
        self.attr(kind, &n.to_ne_bytes())
    }
    fn routing(j: &Journal, index: usize, add: bool) -> Result<Self> {
        if let Some(r) = j.rule(index) {
            let mut req = Self::new(if add { 32 } else { 33 }, add);
            req.0
                .extend_from_slice(&[r.family, 0, 0, 0, 0, 0, 0, r.action, 0, 0, 0, 0]);
            req.number(6, r.priority);
            req.attr(21, &[r.protocol]);
            if r.table != 0 {
                req.number(15, r.table)
            }
            if r.iif.as_deref() == Some("lo") {
                req.attr(3, b"lo\0")
            }
            for (k, v) in [(4, r.goto), (10, r.mark), (16, r.mask), (14, r.suppress)] {
                if let Some(n) = v {
                    req.number(k, n)
                }
            }
            return Ok(req);
        }
        let r = j.route(index).ok_or(Error::Journal)?;
        let mut req = Self::new(if add { 24 } else { 25 }, add);
        // Linux normalizes IPv6 scope to universe in the dump.
        let scope = if r.kind == 2 { 254 } else { 253 };
        req.0.extend_from_slice(&[
            r.family,
            r.dst.map_or(0, |(_, n)| n),
            0,
            0,
            0,
            r.protocol,
            scope,
            r.kind,
            0,
            0,
            0,
            0,
        ]);
        req.number(15, r.table);
        req.number(4, r.oif.ok_or(Invalid)?);
        if let Some(metric) = r.metric {
            req.number(6, metric)
        }
        if let Some((ip, _)) = r.dst {
            match ip {
                IpAddr::V4(v) => req.attr(1, &v.octets()),
                IpAddr::V6(v) => req.attr(1, &v.octets()),
            }
        }
        Ok(req)
    }
}

impl Writer {
    pub(crate) fn rescue_rule(&self, family: u8, add: bool) -> Result<()> {
        if !matches!(family, 2 | 10) {
            return Err(Invalid);
        }
        let rule = crate::rescue::barrier(family);
        let mut req = Request::new(if add { 32 } else { 33 }, add);
        req.0
            .extend_from_slice(&[family, 0, 0, 0, 0, 0, 0, rule.action]);
        req.0.extend_from_slice(&rule.flags.to_ne_bytes());
        req.number(6, rule.priority);
        req.attr(21, &[rule.protocol]);
        req.attr(3, b"lo\0");
        self.send(req)
    }
    fn send(&self, mut req: Request) -> Result<()> {
        let len = req.0.len();
        req.0[..4].copy_from_slice(&(len as u32).to_ne_bytes());
        self.check().map_err(|_| Changed)?;
        let size = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // SAFETY: fresh owned nonblocking socket. Zero-initialized netlink
        // address selects automatic binding and kernel destination.
        let (fd, mut addr, port) = unsafe {
            let raw = libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            );
            if raw < 0 {
                return Err(Io);
            }
            let fd = OwnedFd::from_raw_fd(raw);
            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            addr.nl_family = libc::AF_NETLINK as _;
            let mut local = addr;
            let mut n = size;
            if libc::bind(raw, (&addr as *const libc::sockaddr_nl).cast(), size) != 0
                || libc::getsockname(raw, (&mut local as *mut libc::sockaddr_nl).cast(), &mut n)
                    != 0
                || n != size
            {
                return Err(Io);
            }
            (fd, addr, local.nl_pid)
        };
        let raw = fd.as_raw_fd();
        let mut poll = libc::pollfd {
            fd: raw,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut buf = [0; 512];
        let mut n = size;
        // SAFETY: all buffers live for the indicated sizes. MSG_TRUNC
        // reports the full datagram length, checked before slicing below.
        let count = unsafe {
            if libc::sendto(
                raw,
                req.0.as_ptr().cast(),
                len,
                0,
                (&addr as *const libc::sockaddr_nl).cast(),
                size,
            ) != len as isize
                || libc::poll(&mut poll, 1, 1000) != 1
                || poll.revents != libc::POLLIN
            {
                return Err(Io);
            }
            libc::recvfrom(
                raw,
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_TRUNC,
                (&mut addr as *mut libc::sockaddr_nl).cast(),
                &mut n,
            )
        };
        if n != size
            || addr.nl_family != libc::AF_NETLINK as u16
            || addr.nl_pid != 0
            || addr.nl_groups != 0
        {
            return Err(Invalid);
        }
        ack(buf.get(..count as usize).ok_or(Io)?, port, &req)
    }
}
fn ack(b: &[u8], port: u32, req: &Request) -> Result<()> {
    if b.len() != 36
        || word(&b[..4])? != 36
        || half(&b[4..]) != 2
        || !matches!(half(&b[6..]), 0 | 256)
        || b[8..12] != req.0[8..12]
        || word(&b[12..16])? != port
        || word(&b[16..20])? != 0
        || b[20..] != req.0[..16]
    {
        return Err(Invalid);
    }
    Ok(())
}

#[test]
fn ack_requires_exact_success() {
    let req = Request::new(32, true);
    let mut msg = vec![0; 20];
    msg[..4].copy_from_slice(&36u32.to_ne_bytes());
    msg[4..6].copy_from_slice(&2u16.to_ne_bytes());
    msg[8..12].copy_from_slice(&1u32.to_ne_bytes());
    msg[12..16].copy_from_slice(&999u32.to_ne_bytes());
    msg.extend_from_slice(&req.0[..16]);
    ack(&msg, 999, &req).unwrap();
    for i in [0, 4, 6, 8, 12, 16, 20, 24, 26, 28, 32] {
        let mut changed = msg.clone();
        changed[i] ^= 7;
        assert!(ack(&changed, 999, &req).is_err());
    }
    for len in 0..36 {
        assert!(ack(&msg[..len], 999, &req).is_err())
    }
    msg.push(0);
    assert!(ack(&msg, 999, &req).is_err());
}
