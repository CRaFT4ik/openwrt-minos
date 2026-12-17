//! Pin the Engine sandbox and require the task's netns, host peer ID,
//! reciprocal veth indexes, endpoint MAC and assigned address to agree.
use super::*;
use crate::{
    dns::observe::bounded,
    rpdb::netlink::{collect, peer_id, Dump},
};
use std::{
    fs::{self, File},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    time::Instant,
};

pub(super) fn namespace(path: &str) -> Result<(u64, u64)> {
    let m = fs::metadata(path).map_err(|_| Error::Io)?;
    Ok((m.dev(), m.ino()))
}
pub(super) fn gateway(text: &str, links: &Inventory) -> Result<Option<(u32, Ipv4Addr)>> {
    let mut lines = text.lines();
    need(lines.next().is_some_and(|s| {
        s.split_ascii_whitespace()
            .take(3)
            .eq(["Iface", "Destination", "Gateway"])
    }))?;
    let mut found = None;
    for line in lines {
        let f: Vec<_> = line.split_ascii_whitespace().collect();
        need(f.len() == 11)?;
        if f[7] != "00000000" {
            continue;
        }
        need(found.is_none() && f[1] == "00000000" && f[3] == "0003" && f[2].len() == 8)?;
        let address = Ipv4Addr::from(
            u32::from_str_radix(f[2], 16)
                .map_err(|_| Error::Invalid)?
                .to_ne_bytes(),
        );
        let (&id, _) = links
            .links
            .iter()
            .find(|(_, l)| l.name == f[0])
            .ok_or(Error::Conflict)?;
        found = Some((id, address));
    }
    Ok(found)
}
fn start(pid: u32) -> Result<u64> {
    let stat = File::open(format!("/proc/{pid}/stat")).map_err(|_| Error::Io)?;
    let s = bounded(stat, 4096).map_err(|_| Error::Io)?;
    s.rsplit_once(") ")
        .and_then(|(_, s)| s.split_ascii_whitespace().nth(19))
        .and_then(|s| s.parse().ok())
        .ok_or(Error::Invalid)
}
pub(super) fn read(c: &shape::Container, until: Instant) -> Result<Peer> {
    let pid = c.pid;
    let began = start(pid)?;
    let path = format!("/proc/{pid}/ns/net");
    let id = namespace(&path)?;
    need(id != namespace("/proc/thread-self/ns/net")? && id == namespace(&c.sandbox_key)?)?;
    let ns = File::open(&path).map_err(|_| Error::Io)?;
    let nsid = peer_id(&ns, until)?;
    // Only this short-lived thread enters the *network* namespace. No mounts,
    // container files, user code, probes or namespace creation. Join on all paths.
    let peer = std::thread::Builder::new()
        .spawn(move || -> Result<Peer> {
            // SAFETY: ns is pinned for the entire call and restricted to CLONE_NEWNET.
            if unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                return Err(Error::Io);
            }
            need(namespace("/proc/thread-self/ns/net")? == id)?;
            let mut links = Inventory::default();
            collect(
                until,
                &[Dump::Links, Dump::Addresses(2), Dump::Addresses(10)],
                &mut links,
            )?;
            need(links.links.len() <= 129 && links.addresses.len() <= 512)?;
            let route = File::open("/proc/thread-self/net/route").map_err(|_| Error::Io)?;
            let default = gateway(&bounded(route, 65536).map_err(|_| Error::Io)?, &links)?;
            Ok(Peer {
                nsid,
                identity: id,
                start: began,
                links,
                default,
            })
        })
        .map_err(|_| Error::Io)?
        .join()
        .map_err(|_| Error::Io)??;
    if start(pid)? != began || namespace(&path)? != id || namespace(&c.sandbox_key)? != id {
        return Err(Error::Changed);
    }
    Ok(peer)
}
