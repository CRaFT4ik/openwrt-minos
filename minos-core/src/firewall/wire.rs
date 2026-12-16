//! Read-only NFT_MSG_GET* inventory. Keep the kernel's object order and
//! exact attribute bytes, excluding transport headers and global res_id.
use super::{receipt::require, Error::*, Result, Scope, MAX_BYTES};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::{BTreeMap, BTreeSet},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    time::{Duration, Instant},
};

#[path = "extensions.rs"]
pub mod extensions;

const NFT: u16 = 10 << 8;
const TABLE: u16 = 1;
const CHAIN: u16 = 4;
const RULE: u16 = 7;
const SET: u16 = 10;
const ELEMENT: u16 = 13;
const GEN: u16 = 16;
const OBJECT: u16 = 19;
const FLOW: u16 = 23;
const NAME: &[u8] = b"minos\0";

fn word(bytes: &[u8]) -> u16 {
    u16::from_ne_bytes([bytes[0], bytes[1]])
}

fn datagram(
    mut data: &[u8],
    seq: u32,
    family: u8,
    cmd: u16,
    mut visit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<bool> {
    require(!data.is_empty())?;
    while !data.is_empty() {
        require(data.len() >= 20)?;
        let len = u32::from_ne_bytes(data[..4].try_into().unwrap()) as usize;
        let kind = word(&data[4..]);
        let flags = word(&data[6..]);
        require(
            len >= 20
                && len.is_multiple_of(4)
                && len <= data.len()
                && data[8..12] == seq.to_ne_bytes(),
        )?;
        if kind == libc::NLMSG_DONE as u16 {
            require(
                cmd != GEN && flags == 2 && data.len() == 20 && len == 20 && data[16..20] == [0; 4],
            )?;
            return Ok(true);
        }
        require(kind == NFT + cmd - 1 && data[17] == 0)?;
        if cmd == GEN {
            require(flags == 0 && data[16] == 0 && len == data.len())?;
        } else {
            // Kernel dumps can carry NLM_F_APPEND alongside MULTI.
            require(
                (flags == 2 || (matches!(cmd, RULE | OBJECT | FLOW) && flags == 0x802))
                    && data[16] == family,
            )?;
        }
        visit(&data[20..len])?;
        data = &data[len..];
    }
    Ok(cmd == GEN)
}

struct Reader {
    family: u8,
    socket: Socket,
    seq: u32,
    left: usize,
    end: Instant,
    buf: Vec<u8>,
}
impl Reader {
    fn new() -> Result<Self> {
        let socket = Socket::new(
            Domain::from(libc::AF_NETLINK),
            Type::RAW,
            Some(Protocol::from(libc::NETLINK_NETFILTER)),
        )
        .map_err(|_| Io)?;
        socket
            .set_read_timeout(Some(Duration::from_millis(300)))
            .map_err(|_| Io)?;
        socket
            .set_write_timeout(Some(Duration::from_millis(300)))
            .map_err(|_| Io)?;
        Ok(Self {
            family: 1,
            socket,
            seq: 0,
            left: MAX_BYTES * 2,
            end: Instant::now() + Duration::from_secs(3),
            buf: vec![0; 65536],
        })
    }
    fn get(
        &mut self,
        cmd: u16,
        set: Option<&[u8]>,
        mut visit: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        self.seq += 1;
        if self.seq > 4096 || Instant::now() >= self.end {
            return Err(Limit);
        }
        let mut req = vec![0u8; 20];
        req[4..6].copy_from_slice(&(NFT + cmd).to_ne_bytes());
        req[6..8].copy_from_slice(&(if cmd == GEN { 1u16 } else { 0x301 }).to_ne_bytes());
        req[8..12].copy_from_slice(&self.seq.to_ne_bytes());
        req[16] = self.family;
        if let Some(name) = set {
            for (k, v) in [(1u16, NAME), (2, name)] {
                req.extend_from_slice(&((v.len() + 4) as u16).to_ne_bytes());
                req.extend_from_slice(&k.to_ne_bytes());
                req.extend_from_slice(v);
                req.resize(req.len().next_multiple_of(4), 0);
            }
        }
        let size = req.len();
        req[..4].copy_from_slice(&(size as u32).to_ne_bytes());
        if self.socket.send(&req).map_err(|_| Io)? != size {
            return Err(Io);
        }
        loop {
            if Instant::now() >= self.end {
                return Err(Limit);
            }
            // SAFETY: the source struct and buffer are writable for their
            // advertised lengths. MSG_TRUNC returns the full datagram size.
            let (n, from, len) = unsafe {
                let mut from: libc::sockaddr_nl = std::mem::zeroed();
                let mut len = std::mem::size_of_val(&from) as libc::socklen_t;
                let n = libc::recvfrom(
                    self.socket.as_raw_fd(),
                    self.buf.as_mut_ptr().cast(),
                    self.buf.len(),
                    libc::MSG_TRUNC,
                    (&raw mut from).cast(),
                    &mut len,
                );
                (usize::try_from(n).map_err(|_| Io)?, from, len)
            };
            require(
                len as usize == std::mem::size_of_val(&from)
                    && from.nl_family as i32 == libc::AF_NETLINK
                    && from.nl_pid == 0
                    && from.nl_groups == 0,
            )?;
            self.left = self.left.checked_sub(n).ok_or(Limit)?;
            if datagram(
                self.buf.get(..n).ok_or(Limit)?,
                self.seq,
                self.family,
                cmd,
                &mut visit,
            )? {
                return Ok(());
            }
        }
    }
    fn generation(&mut self) -> Result<u32> {
        let mut id = None;
        self.get(GEN, None, |data| {
            id = Some(attrs(data)?.number(1)?);
            Ok(())
        })?;
        id.ok_or(Invalid)
    }
}

fn each<'a>(mut data: &'a [u8], mut f: impl FnMut(u16, &'a [u8]) -> Result<()>) -> Result<()> {
    while !data.is_empty() {
        require(data.len() >= 4)?;
        let len = word(data) as usize;
        let kind = word(&data[2..]) & 0x3fff;
        f(kind, data.get(4..len).ok_or(Invalid)?)?;
        data = data.get(len.next_multiple_of(4)..).ok_or(Invalid)?;
    }
    Ok(())
}
struct Attrs<'a>(BTreeMap<u16, &'a [u8]>);
fn attrs(data: &[u8]) -> Result<Attrs<'_>> {
    let mut map = BTreeMap::new();
    each(data, |k, v| require(map.insert(k, v).is_none()))?;
    Ok(Attrs(map))
}
impl<'a> Attrs<'a> {
    fn get(&self, k: u16) -> Result<&'a [u8]> {
        self.0.get(&k).copied().ok_or(Invalid)
    }
    fn number(&self, k: u16) -> Result<u32> {
        Ok(u32::from_be_bytes(
            self.get(k)?.try_into().map_err(|_| Invalid)?,
        ))
    }
    fn handle(&self, k: u16) -> Result<u64> {
        Ok(u64::from_be_bytes(
            self.get(k)?.try_into().map_err(|_| Invalid)?,
        ))
    }
    fn name(&self, k: u16) -> Result<&'a [u8]> {
        let v = self.get(k)?;
        require((2..=256).contains(&v.len()) && std::ffi::CStr::from_bytes_with_nul(v).is_ok())?;
        Ok(v)
    }
}

fn record(h: &mut Sha256, cmd: u16, bytes: &[u8]) {
    h.update(cmd.to_be_bytes());
    h.update((bytes.len() as u32).to_be_bytes());
    h.update(bytes);
}

// Attribute numbers from linux/netfilter/nf_tables.h. Exclude stateful
// sets, chain counters, compatibility expressions and unknown object types.
fn owned(cmd: u16, data: &[u8]) -> Result<Option<Attrs<'_>>> {
    let a = attrs(data)?;
    if a.name(1)? != NAME {
        return Ok(None);
    }
    require(a.0.keys().all(|&key| match cmd {
        TABLE => matches!(key, 1..=6),
        CHAIN => matches!(key, 1..=7 | 9 | 10),
        RULE => matches!(key,1..=4|6..=8),
        SET => matches!(key, 1..=5 | 8 | 9 | 13 | 14 | 16 | 19 | 20),
        _ => false,
    }))?;
    Ok(Some(a))
}
fn element(h: &mut Sha256, value: &[u8]) -> Result<()> {
    let e = attrs(value)?;
    require(e.0.keys().all(|&k| matches!(k, 1 | 3 | 6 | 8 | 10)))?;
    let key = attrs(e.get(1)?)?;
    require(key.0.len() == 1 && !key.get(1)?.is_empty())?;
    record(h, ELEMENT, value);
    Ok(())
}

#[derive(PartialEq)]
pub(super) struct Identity {
    generation: u32,
    pub table: u64,
    pub chains: BTreeMap<Vec<u8>, (u64, Vec<u64>)>,
    pub digest: [u8; 32],
}

pub(super) fn read(scope: Scope, saved: &[u8; 32]) -> Result<Identity> {
    let ns = std::fs::metadata("/proc/thread-self/ns/net").map_err(|_| Io)?;
    let mut h = Sha256::new();
    h.update(b"minos/retirement/v1");
    h.update(ns.dev().to_be_bytes());
    h.update(ns.ino().to_be_bytes());
    h.update(scope.boot);
    h.update(scope.generation.to_be_bytes());
    h.update(saved);
    let mut reader = Reader::new()?;
    let generation = reader.generation()?;
    let mut table = 0;
    let mut chains = BTreeMap::new();
    let mut lookups = BTreeSet::new();
    let mut sets = BTreeSet::new();
    for cmd in [TABLE, CHAIN, RULE, OBJECT, FLOW, SET] {
        reader.get(cmd, None, |data| {
            let Some(a) = owned(cmd, data)? else {
                return Ok(());
            };
            match cmd {
                TABLE => {
                    require(table == 0 && a.number(2)? == 0)?;
                    table = a.handle(4)?;
                    require(table > 0)?;
                }
                CHAIN => {
                    require(
                        chains
                            .insert(a.name(3)?.to_vec(), (a.handle(2)?, vec![]))
                            .is_none(),
                    )?;
                }
                RULE => {
                    chains
                        .get_mut(a.name(2)?)
                        .ok_or(Invalid)?
                        .1
                        .push(a.handle(3)?);
                    each(a.get(4)?, |k, expr| {
                        require(k == 1)?;
                        let e = attrs(expr)?;
                        match e.name(1)? {
                            b"lookup\0" => {
                                require(lookups.insert(attrs(e.get(2)?)?.name(1)?.to_vec()))
                            }
                            b"meta\0" | b"cmp\0" | b"immediate\0" | b"payload\0" | b"bitwise\0"
                            | b"ct\0" | b"range\0" | b"fib\0" | b"tproxy\0" | b"redir\0"
                            | b"byteorder\0" => Ok(()),
                            _ => Err(Invalid),
                        }
                    })?;
                }
                SET => {
                    // Anonymous constant sets, optionally interval encoded.
                    require(
                        matches!(a.number(3)?, 3 | 7)
                            && a.handle(16)? > 0
                            && sets.insert(a.name(2)?.to_vec()),
                    )?;
                }
                _ => return Err(Invalid), // named objects and flowtables
            }
            record(&mut h, cmd, data);
            Ok(())
        })?;
    }
    require(table > 0 && !chains.is_empty() && sets == lookups)?;
    for name in sets {
        let mut found = false;
        reader.get(ELEMENT, Some(&name), |data| {
            let a = attrs(data)?;
            require(a.0.len() == 3 && a.name(1)? == NAME && a.name(2)? == name)?;
            // Frame individual elements, independent of multipart splits.
            each(a.get(3)?, |k, value| {
                require(k == 1 && !value.is_empty())?;
                found = true;
                element(&mut h, value)?;
                Ok(())
            })
        })?;
        require(found)?;
        record(&mut h, ELEMENT, &[]);
    }
    if reader.generation()? != generation {
        return Err(Changed);
    }
    Ok(Identity {
        generation,
        table,
        chains,
        digest: h.finalize().into(),
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rule_dump_must_match_family_and_complete_without_interrupt() {
        let mut rule = [0; 20];
        rule[..4].copy_from_slice(&20u32.to_ne_bytes());
        rule[4..6].copy_from_slice(&(NFT + RULE - 1).to_ne_bytes());
        rule[6..8].copy_from_slice(&2u16.to_ne_bytes());
        rule[8..12].copy_from_slice(&1u32.to_ne_bytes());
        rule[16] = 10;
        let parse = |data: &[u8], family| datagram(data, 1, family, RULE, |_| Ok(()));
        assert_eq!(parse(&rule, 10), Ok(false));
        assert!(parse(&rule, 2).is_err());
        rule[6..8].copy_from_slice(&0x12u16.to_ne_bytes());
        assert!(parse(&rule, 10).is_err());
    }
    #[test]
    fn foreign_flowtables_and_objects_only() {
        for cmd in [FLOW, OBJECT] {
            let mine = b"\x0a\0\x01\0minos\0\0\0";
            let foreign = b"\x0a\0\x01\0other\0\0\0";
            assert!(owned(cmd, mine).is_err());
            assert!(owned(cmd, foreign).unwrap().is_none());
        }
        assert!(owned(RULE, b"\x0a\0\x01\0minos\0\0\0\x04\0\x7f\0").is_err());
    }

    #[test]
    fn set_elements_require_key_and_preserve_order() {
        let a = b"\x0c\0\x01\0\x05\0\x01\0\x06\0\0\0";
        let b = b"\x0c\0\x01\0\x05\0\x01\0\x11\0\0\0";
        let mut h = Sha256::new();
        assert!(element(&mut h, b"\x04\0\x01\0").is_err());
        let hash = |x: &[u8], y: &[u8]| {
            let mut h = Sha256::new();
            element(&mut h, x).unwrap();
            element(&mut h, y).unwrap();
            h.finalize()
        };
        assert_ne!(hash(a, b), hash(b, a));
        assert_ne!(hash(a, b), hash(a, a));
    }
    #[test]
    fn interrupted_or_incomplete_dump_is_never_complete() {
        let mut done = vec![0u8; 20];
        done[..4].copy_from_slice(&20u32.to_ne_bytes());
        done[4..6].copy_from_slice(&3u16.to_ne_bytes());
        done[6..8].copy_from_slice(&2u16.to_ne_bytes());
        done[8..12].copy_from_slice(&1u32.to_ne_bytes());
        let parse = |data: &[u8]| datagram(data, 1, 1, RULE, |_| Ok(()));
        assert_eq!(parse(&done), Ok(true));
        for n in 0..20 {
            assert_ne!(parse(&done[..n]), Ok(true));
        }
        for i in [0, 4, 6, 8, 16] {
            let mut bad = done.clone();
            bad[i] ^= 16;
            assert!(parse(&bad).is_err());
        }
        assert!(parse(&done.repeat(2)).is_err());
    }
    #[test]
    fn ordered_framing_distinguishes_rules_and_elements() {
        let pair = |a: &[u8], b: &[u8]| {
            let mut h = Sha256::new();
            record(&mut h, RULE, a);
            record(&mut h, RULE, b);
            h.finalize()
        };
        assert_ne!(pair(b"a", b"bc"), pair(b"bc", b"a"));
        assert_ne!(pair(b"a", b"bc"), pair(b"ab", b"c"));
    }
}
