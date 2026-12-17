#[derive(Clone, Copy)]
pub(crate) enum Dump {
    Addresses(u8),
    Qdiscs,
    Filters { index: u32, parent: u32 },
    Links,
    Rules(u8),
    Routes(u8),
}

use super::*;
use std::collections::BTreeSet;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};
use Error::{Invalid, Io, Limit};

pub(crate) fn word(data: &[u8]) -> Result<u32> {
    Ok(u32::from_ne_bytes(data.try_into().map_err(|_| Invalid)?))
}
pub(crate) fn byte(data: &[u8]) -> Result<u8> {
    match data {
        [b] => Ok(*b),
        _ => Err(Invalid),
    }
}
pub(crate) fn half(data: &[u8]) -> u16 {
    u16::from_ne_bytes([data[0], data[1]])
}

pub(crate) fn name(data: &[u8]) -> Result<String> {
    let raw = data.strip_suffix(&[0]).ok_or(Invalid)?;
    if raw.is_empty() || raw.len() >= libc::IFNAMSIZ || raw.contains(&0) {
        return Err(Invalid);
    }
    Ok(std::str::from_utf8(raw).map_err(|_| Invalid)?.to_owned())
}

pub(crate) fn attributes<'a>(
    data: &'a [u8],
    visit: impl FnMut(u16, &'a [u8]) -> Result<()>,
) -> Result<()> {
    padded_attributes(data, None, visit)
}

pub(crate) fn padded_attributes<'a>(
    mut data: &'a [u8],
    padding: Option<u16>,
    mut visit: impl FnMut(u16, &'a [u8]) -> Result<()>,
) -> Result<()> {
    let mut seen = BTreeSet::new();
    let mut budget = 256usize;
    while !data.is_empty() {
        if data.len() < 4 {
            return Err(Invalid);
        }
        let len = half(data) as usize;
        let kind = half(&data[2..]);
        budget = budget.checked_sub(1).ok_or(Limit)?;
        let value = data.get(4..len).ok_or(Invalid)?;
        if Some(kind) == padding {
            if !value.is_empty() {
                return Err(Invalid);
            }
        } else {
            if !seen.insert(kind & 0x3fff) {
                return Err(Invalid);
            }
            visit(kind, value)?;
        }
        data = data.get(len.next_multiple_of(4)..).ok_or(Invalid)?;
    }
    Ok(())
}

pub(crate) fn prefix(data: &[u8], family: u8, len: u8) -> Result<(IpAddr, u8)> {
    let addr = match family {
        2 if len <= 32 => IpAddr::from(<[u8; 4]>::try_from(data).map_err(|_| Invalid)?),
        10 if len <= 128 => IpAddr::from(<[u8; 16]>::try_from(data).map_err(|_| Invalid)?),
        _ => return Err(Invalid),
    };
    Ok((addr, len))
}

fn table(header: u8, value: &[u8]) -> Result<u32> {
    let id = word(value)?;
    if header != u8::try_from(id).unwrap_or(252) {
        // RT_TABLE_COMPAT
        return Err(Invalid);
    }
    Ok(id)
}

// Attribute numbers follow linux/fib_rules.h (FRA_*).
fn rule(h: &[u8], family: u8) -> Result<Rule> {
    if h[5..7] != [0, 0] {
        return Err(Invalid);
    }
    let mut r = Rule {
        family,
        table: h[4].into(),
        action: h[7],
        flags: word(&h[8..12])?,
        tos: h[3],
        ..Rule::default()
    };
    attributes(&h[12..], |kind, v| {
        match kind {
            1 => r.dst = Some(prefix(v, family, h[1])?),
            2 => r.src = Some(prefix(v, family, h[2])?),
            3 => r.iif = Some(name(v)?),
            4 => r.goto = Some(word(v)?),
            6 => r.priority = word(v)?,
            10 => r.mark = Some(word(v)?),
            14 => r.suppress = Some(word(v)?).filter(|x| *x != u32::MAX),
            15 => r.table = table(h[4], v)?,
            tagged if tagged & 0x3fff == 15 => return Err(Invalid),
            16 => r.mask = Some(word(v)?),
            21 => r.protocol = byte(v)?,
            _ => r.unsupported = true,
        }
        Ok(())
    })?;
    if (h[1] > 0 && r.dst.is_none()) || (h[2] > 0 && r.src.is_none()) {
        return Err(Invalid);
    }
    Ok(r)
}

// linux/rtnetlink.h (RTA_*). Only volatile cache statistics are
// discarded. Explicit expiry and every other extension block exact use.
fn route(h: &[u8], family: u8) -> Result<Route> {
    let mut r = Route {
        family,
        table: h[4].into(),
        protocol: h[5],
        scope: h[6],
        kind: h[7],
        flags: word(&h[8..12])?,
        unsupported: h[2] != 0 || h[3] != 0,
        ..Route::default()
    };
    attributes(&h[12..], |kind, v| {
        match kind {
            1 => r.dst = Some(prefix(v, family, h[1])?),
            4 => {
                let index = word(v)?;
                if index == 0 || index > i32::MAX as u32 {
                    return Err(Invalid);
                }
                r.oif = Some(index);
            }
            6 => r.metric = Some(word(v)?),
            // RTA_PREFSRC on kernel IPv4 local/broadcast routes selects a
            // source for local output. Keep it unsupported on owned routes.
            7 if r.table == 255 && family == 2 => {
                prefix(v, family, 32)?;
            }
            12 => {
                if v.len() != 32 {
                    return Err(Invalid);
                }
                if word(&v[8..12])? != 0 || word(&v[12..16])? != 0 {
                    r.unsupported = true
                }
            }
            15 => r.table = table(h[4], v)?,
            tagged if tagged & 0x3fff == 15 => return Err(Invalid),
            20 => r.pref = Some(byte(v)?),
            _ => r.unsupported = true,
        }
        Ok(())
    })?;
    if h[1] > 0 && r.dst.is_none() {
        return Err(Invalid);
    }
    Ok(r)
}

impl Dump {
    fn response(self) -> u16 {
        match self {
            Self::Links => libc::RTM_NEWLINK,
            Self::Addresses(_) => libc::RTM_NEWADDR,
            Self::Qdiscs => libc::RTM_NEWQDISC,
            Self::Filters { .. } => libc::RTM_NEWTFILTER,
            Self::Rules(_) => libc::RTM_NEWRULE,
            Self::Routes(_) => libc::RTM_NEWROUTE,
        }
    }
    fn record(self, data: &[u8], out: &mut Inventory) -> Result<()> {
        if out.rules.len() + out.routes.len() + out.links.len() >= 16384 {
            return Err(Limit);
        }
        match self {
            Self::Addresses(_) | Self::Qdiscs | Self::Filters { .. } => return Err(Invalid),
            Self::Links => {
                let mut dev = None;
                attributes(data.get(16..).ok_or(Invalid)?, |k, v| {
                    if k == 3 {
                        dev = Some(name(v)?)
                    }
                    Ok(())
                })?;
                let id = word(&data[4..8])?;
                if id == 0
                    || id > i32::MAX as u32
                    || out.links.insert(id, dev.ok_or(Invalid)?).is_some()
                {
                    return Err(Invalid);
                }
            }
            Self::Rules(f) | Self::Routes(f) => {
                if data.len() < 12 || data[0] != f {
                    return Err(Invalid);
                }
                if matches!(self, Self::Rules(_)) {
                    out.rules.push(rule(data, f)?)
                } else {
                    out.routes.push(route(data, f)?)
                }
            }
        }
        Ok(())
    }
}

pub(crate) trait Records {
    fn push(&mut self, dump: Dump, data: &[u8]) -> Result<()>;
}
impl Records for Inventory {
    fn push(&mut self, dump: Dump, data: &[u8]) -> Result<()> {
        dump.record(data, self)
    }
}
fn packet(
    mut data: &[u8],
    sender: u32,
    seq: u32,
    port: u32,
    dump: Dump,
    out: &mut impl Records,
) -> Result<bool> {
    if sender != 0 || data.is_empty() {
        return Err(Invalid);
    }
    while !data.is_empty() {
        let header = data.get(..16).ok_or(Invalid)?;
        let len = word(&header[..4])? as usize;
        let kind = half(&header[4..]);
        if half(&header[6..]) != libc::NLM_F_MULTI as u16
            || word(&header[8..12])? != seq
            || word(&header[12..])? != port
        {
            return Err(Invalid);
        }
        let payload = data.get(16..len).ok_or(Invalid)?;
        data = data.get(len.next_multiple_of(4)..).ok_or(Invalid)?;
        if kind == libc::NLMSG_DONE as u16 {
            if !data.is_empty() || word(payload)? != 0 {
                return Err(Invalid);
            }
            return Ok(true);
        }
        if kind != dump.response() {
            return Err(Invalid);
        }
        out.push(dump, payload)?;
    }
    Ok(false)
}

// Only GET requests are representable. No multicast subscriptions.
fn request(dump: Dump, seq: u32) -> Vec<u8> {
    let (kind, family) = match dump {
        Dump::Links => (libc::RTM_GETLINK, 0),
        Dump::Addresses(f) => (libc::RTM_GETADDR, f),
        Dump::Qdiscs => (libc::RTM_GETQDISC, 0),
        Dump::Filters { .. } => (libc::RTM_GETTFILTER, 0),
        Dump::Rules(f) => (libc::RTM_GETRULE, f),
        Dump::Routes(f) => (libc::RTM_GETROUTE, f),
    };
    let len: u32 = if matches!(dump, Dump::Qdiscs | Dump::Filters { .. }) {
        36
    } else {
        20
    };
    let mut bytes = vec![0; len as usize];
    bytes[..4].copy_from_slice(&len.to_ne_bytes());
    bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
    bytes[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    bytes[8..12].copy_from_slice(&seq.to_ne_bytes());
    if let Dump::Filters { index, parent } = dump {
        bytes[20..24].copy_from_slice(&index.to_ne_bytes());
        bytes[28..32].copy_from_slice(&parent.to_ne_bytes());
    }
    bytes[16] = family;
    bytes
}

/// Query only an existing peer ID. Never allocate one via RTM_NEWNSID.
pub(crate) fn peer_id(ns: &std::fs::File, until: Instant) -> Result<i32> {
    let (fd, kernel, port) = connection()?;
    let size = std::mem::size_of_val(&kernel) as libc::socklen_t;
    let mut request = [0u8; 28];
    request[..4].copy_from_slice(&28u32.to_ne_bytes());
    request[4..6].copy_from_slice(&libc::RTM_GETNSID.to_ne_bytes());
    request[6..8].copy_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
    request[8..12].copy_from_slice(&1u32.to_ne_bytes());
    request[20..22].copy_from_slice(&8u16.to_ne_bytes());
    request[22..24].copy_from_slice(&3u16.to_ne_bytes()); // NETNSA_FD
    request[24..].copy_from_slice(&ns.as_raw_fd().to_ne_bytes());
    let mut from = kernel;
    let mut len = size;
    let mut buf = [0u8; 512];
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = until
        .checked_duration_since(Instant::now())
        .ok_or(Limit)?
        .as_millis()
        .min(500);
    // SAFETY: pinned namespace fd, live request/response buffers and initialized
    // sockaddr lengths. Only a single matching kernel reply is accepted.
    let n = unsafe {
        if libc::sendto(
            poll.fd,
            request.as_ptr().cast(),
            request.len(),
            0,
            (&raw const kernel).cast(),
            size,
        ) != 28
            || libc::poll(&mut poll, 1, ms as i32) != 1
            || poll.revents != libc::POLLIN
        {
            return Err(Io);
        }
        libc::recvfrom(
            poll.fd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::MSG_TRUNC,
            (&raw mut from).cast(),
            &mut len,
        )
    };
    if n < 20
        || n as usize > buf.len()
        || len != size
        || from.nl_family != kernel.nl_family
        || from.nl_groups != 0
        || from.nl_pid != 0
        || word(&buf[..4])? != n as u32
        || half(&buf[4..]) != libc::RTM_NEWNSID
        || half(&buf[6..]) != 0
        || word(&buf[8..12])? != 1
        || word(&buf[12..16])? != port
    {
        return Err(Invalid);
    }
    let mut id = None;
    attributes(&buf[20..n as usize], |k, v| {
        if k != 1 {
            return Err(Invalid);
        }
        id = Some(word(v)? as i32);
        Ok(())
    })?;
    id.filter(|n| *n >= 0).ok_or(Invalid)
}

fn connection() -> Result<(OwnedFd, libc::sockaddr_nl, u32)> {
    let size = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    // SAFETY: socket returns a fresh descriptor on success. A zeroed
    // sockaddr_nl with AF_NETLINK selects automatic local port allocation
    // on bind and the kernel as destination on sendto.
    unsafe {
        let raw = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        );
        if raw < 0 {
            return Err(Io);
        }
        let fd = OwnedFd::from_raw_fd(raw);
        let mut kernel: libc::sockaddr_nl = std::mem::zeroed();
        kernel.nl_family = libc::AF_NETLINK as _;
        let mut local = kernel;
        let mut length = size;
        if libc::bind(raw, (&kernel as *const libc::sockaddr_nl).cast(), size) != 0
            || libc::getsockname(
                raw,
                (&mut local as *mut libc::sockaddr_nl).cast(),
                &mut length,
            ) != 0
            || length != size
        {
            return Err(Io);
        }
        Ok((fd, kernel, local.nl_pid))
    }
}
pub(crate) fn collect(deadline: Instant, dumps: &[Dump], out: &mut impl Records) -> Result<()> {
    let mut buf = vec![0u8; 65536];
    let mut budget = 4usize << 20;
    let size = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    let (fd, kernel, port) = connection()?;
    let raw = fd.as_raw_fd();
    for (i, dump) in dumps.iter().copied().enumerate() {
        let seq = i as u32 + 1;
        let bytes = request(dump, seq);
        // SAFETY: immutable buffers of the indicated lengths remain live through sendto.
        let sent = unsafe {
            libc::sendto(
                raw,
                bytes.as_ptr().cast(),
                bytes.len(),
                0,
                (&kernel as *const libc::sockaddr_nl).cast(),
                size,
            )
        };
        if sent != bytes.len() as isize {
            return Err(Io);
        }
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(Limit)?;
            let mut poll = libc::pollfd {
                fd: raw,
                events: libc::POLLIN,
                revents: 0,
            };
            let mut from = kernel;
            let mut length = size;
            // SAFETY: one initialized pollfd. Both receive buffers are writable
            // at the supplied sizes. Check MSG_TRUNC's full length before slicing.
            let n = unsafe {
                match libc::poll(&mut poll, 1, remaining.as_millis() as i32) {
                    1 if poll.revents == libc::POLLIN => {}
                    0 => return Err(Limit),
                    _ => return Err(Io),
                }
                libc::recvfrom(
                    raw,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_TRUNC,
                    (&mut from as *mut libc::sockaddr_nl).cast(),
                    &mut length,
                )
            };
            let n = usize::try_from(n).map_err(|_| Io)?;
            budget = budget.checked_sub(n).ok_or(Limit)?;
            if length != size || from.nl_family != kernel.nl_family || from.nl_groups != 0 {
                return Err(Invalid);
            }
            if packet(
                buf.get(..n).ok_or(Limit)?,
                from.nl_pid,
                seq,
                port,
                dump,
                out,
            )? {
                break;
            }
        }
    }
    Ok(())
}
fn snapshot(deadline: Instant) -> Result<Inventory> {
    let mut out = Inventory::default();
    collect(
        deadline,
        &[
            Dump::Links,
            Dump::Rules(2),
            Dump::Rules(10),
            Dump::Routes(2),
            Dump::Routes(10),
        ],
        &mut out,
    )?;
    if out.links.values().collect::<BTreeSet<_>>().len() != out.links.len() {
        return Err(Invalid);
    }
    Ok(out)
}

pub(super) fn observe() -> Result<Inventory> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let first = snapshot(deadline)?;
    if first != snapshot(deadline)? {
        return Err(Error::Changed);
    }
    if Instant::now() >= deadline {
        return Err(Limit);
    }
    Ok(first)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn decode(bytes: &[u8], sender: u32) -> Result<Inventory> {
        let mut out = Inventory::default();
        packet(bytes, sender, 1, 7, Dump::Rules(2), &mut out)?;
        Ok(out)
    }
    fn message(attributes: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 16];
        bytes[4..6].copy_from_slice(&32u16.to_ne_bytes());
        bytes[6..8].copy_from_slice(&2u16.to_ne_bytes());
        bytes[8..12].copy_from_slice(&1u32.to_ne_bytes());
        bytes[12..].copy_from_slice(&7u32.to_ne_bytes());
        bytes.extend([2, 0, 0, 0, 255, 0, 0, 1, 0, 0, 0, 0]);
        bytes.extend(attributes);
        let len = bytes.len() as u32;
        bytes[..4].copy_from_slice(&len.to_ne_bytes());
        bytes
    }
    #[test]
    fn rejects_partial_untrusted_and_interrupted_dumps() {
        let valid = message(&[]);
        assert!(decode(&valid, 3).is_err());
        for end in 0..valid.len() {
            assert!(decode(&valid[..end], 0).is_err());
        }
        for (offset, value) in [
            (0, 27),
            (4, 2),
            (4, 4),
            (6, 0),
            (6, 18),
            (6, 34),
            (8, 3),
            (12, 4),
            (16, 10),
            (17, 1),
            (18, 1),
        ] {
            let mut bad = valid.clone();
            bad[offset] = value;
            assert!(decode(&bad, 0).is_err(), "{offset}");
        }
    }
    #[test]
    fn done_requires_success_and_no_trailing_data() {
        let mut done = message(&[]);
        done.truncate(20);
        done[16] = 0;
        done[0] = 20;
        done[4] = 3;
        let check = |data: &[u8]| packet(data, 0, 1, 7, Dump::Rules(2), &mut Inventory::default());
        assert_eq!(check(&done), Ok(true));
        assert!(check(&[done.clone(), message(&[])].concat()).is_err());
        done[16] = 1;
        assert!(check(&done).is_err());
    }
    #[test]
    fn rejects_duplicate_short_and_misaligned_attributes() {
        for attrs in [
            &[8, 0, 6, 0, 1, 0, 0, 0, 8, 0, 6, 0, 2, 0, 0, 0][..],
            &[4, 0, 6, 0],
            &[5, 0, 21, 0, 242],
            &[9, 0, 6, 0, 0, 0, 0, 0],
            &[3, 0, 0, 0],
            &[8, 0, 15, 0, 1, 0, 0, 0],
        ] {
            assert!(decode(&message(attrs), 0).is_err());
        }
    }
    #[test]
    fn preserves_duplicate_objects_and_scoped_rules() {
        let mut scoped = message(&[5, 0, 99, 0, 1, 0, 0, 0]);
        scoped[19] = 8;
        let out = decode(&[message(&[]), message(&[]), scoped].concat(), 0).unwrap();
        assert_eq!(out.rules.len(), 3);
        assert_eq!(out.rules[0], out.rules[1]);
        assert!(!out.rules[0].unsupported);
        assert!(out.rules[2].unsupported);
        assert_eq!(out.rules[2].tos, 8);
    }

    #[test]
    fn rejects_flagged_table_and_invalid_output_index() {
        for attr in [[8, 0, 15, 128, 255, 0, 0, 0], [8, 0, 15, 64, 255, 0, 0, 0]] {
            assert!(decode(&message(&attr), 0).is_err());
            assert!(route(&message(&attr)[16..], 2).is_err());
        }
        for id in [0u32, u32::MAX] {
            let mut attr = vec![8, 0, 4, 0];
            attr.extend(id.to_ne_bytes());
            assert!(route(&message(&attr)[16..], 2).is_err());
        }
    }
    #[test]
    fn preferred_source_is_metadata_only_in_the_kernel_local_table() {
        let mut data = message(&[8, 0, 7, 0, 127, 0, 0, 1])[16..].to_vec();
        data[7] = 2;
        assert!(!route(&data, 2).unwrap().unsupported);
        data[4] = 0;
        assert!(route(&data, 2).unwrap().unsupported);
        data[4] = 255;
        for kind in [5, 8, 9, 18, 22, 30, 99] {
            data[14] = kind;
            assert!(route(&data, 2).unwrap().unsupported);
        }
        assert!(route(&message(&[4, 0, 7, 0])[16..], 2).is_err());
    }

    #[test]
    fn volatile_cache_data_is_not_authority() {
        let mut attrs = vec![36, 0, 12, 0];
        attrs.resize(36, 0);
        let read = |attrs: &[u8]| route(&message(attrs)[16..], 2).unwrap();
        let baseline = read(&attrs);
        assert!(!baseline.unsupported);
        attrs[8] = 42;
        assert_eq!(baseline, read(&attrs));
        attrs[12] = 1;
        assert!(read(&attrs).unsupported);
    }
}
