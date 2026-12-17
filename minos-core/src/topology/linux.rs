use super::*;
use crate::rpdb::netlink::{
    attributes, byte, collect, half, name, padded_attributes, prefix, word, Dump, Records,
};
use std::{collections::BTreeSet, time::Instant};
use Error::{Conflict, Invalid, Limit};

fn index(data: &[u8]) -> Result<u32> {
    let id = word(data)?;
    if id == 0 || id > i32::MAX as u32 {
        return Err(Invalid);
    }
    Ok(id)
}

fn boolean(data: &[u8]) -> Result<bool> {
    match byte(data)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Invalid),
    }
}

fn address(data: &[u8], family: u8) -> Result<Address> {
    let attrs = data.get(8..).ok_or(Invalid)?;
    if data[0] != family {
        return Err(Invalid);
    }
    let (mut addr, mut local, mut flags, mut cache, mut protocol) = (None, None, None, None, None);
    attributes(attrs, |k, v| {
        match k {
            1 => addr = Some(prefix(v, family, data[1])?.0),
            2 => local = Some(prefix(v, family, data[1])?.0),
            3 => {
                name(v)?;
            }
            4 => {
                prefix(v, family, data[1])?;
            }
            6 if v.len() == 16 => cache = Some(v),
            8 => flags = Some(word(v)?),
            9 => {
                word(v)?;
            }
            11 => protocol = Some(byte(v)?),
            _ => return Err(Conflict),
        }
        Ok(())
    })?;
    let addr = addr.ok_or(Invalid)?;
    let local = match (family, local) {
        (_, Some(a)) => a,
        (10, None) => addr,
        _ => return Err(Invalid),
    };
    let flags = flags.ok_or(Invalid)?;
    let cache = cache.ok_or(Invalid)?;
    let preferred = word(&cache[..4])?;
    let valid = word(&cache[4..8])?;
    if flags as u8 != data[2] || preferred > valid {
        return Err(Invalid);
    }
    Ok(Address {
        index: index(&data[4..8])?,
        local,
        peer: (addr != local).then_some(addr),
        prefix: data[1],
        scope: data[3],
        flags,
        preferred: preferred != 0,
        valid: valid != 0,
        dynamic: flags & 128 == 0 || valid != u32::MAX,
        protocol,
        created: word(&cache[8..12])?,
        updated: word(&cache[12..])?,
    })
}

fn xdp(data: &[u8]) -> Result<()> {
    let mut detached = false;
    attributes(data, |k, v| {
        if k != 2 || byte(v)? != 0 {
            return Err(Conflict);
        }
        detached = true;
        Ok(())
    })?;
    detached.then_some(()).ok_or(Invalid)
}

fn link_info(data: &[u8], link: &mut Link) -> Result<()> {
    let (mut info, mut slave) = (None, None);
    let mut slave_data = false;
    attributes(data, |k, v| {
        match k {
            1 => link.kind = Some(name(v)?),
            2 => info = Some(v),
            4 => slave = Some(name(v)?),
            5 => slave_data = true,
            _ => return Err(Conflict),
        }
        Ok(())
    })?;
    if slave_data && slave.is_none() {
        return Err(Invalid);
    }
    if slave.as_deref() != link.master.map(|_| "bridge") {
        return Err(Conflict);
    }
    match link.kind.as_deref() {
        Some("vrf") => return Err(Conflict),
        Some("dsa") => {
            // Linux net/dsa/netlink.c emits IFLA_DSA_CONDUIT (1).
            // ndo_get_iflink reports the same local device independently.
            let mut conduit = None;
            attributes(info.ok_or(Invalid)?, |k, v| {
                if k != 1 {
                    return Err(Conflict);
                }
                conduit = Some(index(v)?);
                Ok(())
            })?;
            if conduit.is_none() || conduit != link.peer || link.peer_netns.is_some() {
                return Err(Conflict);
            }
        }
        Some("bridge") => {
            padded_attributes(info.ok_or(Invalid)?, Some(40), |k, v| {
                if k == 7 {
                    link.vlan_filtering = Some(boolean(v)?)
                }
                Ok(())
            })?;
            link.vlan_filtering.ok_or(Invalid)?;
        }
        Some("vlan") => {
            attributes(info.ok_or(Invalid)?, |k, v| {
                if k == 1 {
                    link.vlan_id = Some(u16::from_ne_bytes(v.try_into().map_err(|_| Invalid)?))
                }
                Ok(())
            })?;
            if link.vlan_id.ok_or(Invalid)? >= 4095 {
                return Err(Invalid);
            }
        }
        None if slave.is_none() || info.is_some() => return Err(Invalid),
        _ => {}
    }
    Ok(())
}

pub(super) fn link(data: &[u8]) -> Result<(u32, Link)> {
    let attrs = data.get(16..).ok_or(Invalid)?;
    if data[0] != 0 {
        return Err(Invalid);
    }
    let mut dev = Link {
        group: 0,
        name: String::new(),
        kind: None,
        hardware_type: half(&data[2..]),
        flags: word(&data[8..12])?,
        operstate: 255,
        carrier: false,
        master: None,
        peer: None,
        peer_netns: None,
        vlan_filtering: None,
        vlan_id: None,
        qdisc: String::new(),
        hardware_address: Vec::new(),
        tx_queues: None,
    };
    let (mut info, mut hook, mut carrier, mut group) = (None, None, None, None);
    attributes(attrs, |k, v| {
        match k {
            1 if v.len() <= 32 => dev.hardware_address = v.to_owned(),
            3 => dev.name = name(v)?,
            5 => dev.peer = Some(index(v)?),
            6 => dev.qdisc = name(v)?,
            10 => dev.master = Some(index(v)?),
            16 => dev.operstate = byte(v)?,
            18 => info = Some(v),
            27 => group = Some(word(v)?), // IFLA_GROUP
            31 => dev.tx_queues = Some(word(v)?),
            33 => carrier = Some(boolean(v)?),
            37 => dev.peer_netns = Some(word(v)? as i32),
            39 if !boolean(v)? => {}
            43 => hook = Some(v),
            // Kernel statistics, queue sizes, aliases, AF configuration and
            // hardware metadata. Flagged variants of modeled fields fail closed.
            2
            | 4
            | 7
            | 13
            | 14
            | 17
            | 20
            | 21
            | 23
            | 26
            | 30
            | 32
            | 34..=36
            | 38
            | 40..=42
            | 47
            | 48
            | 50..=52
            | 54
            | 56..=61
            | 63
            | 64
            | 66..=69
            | 0x803e
            | 0x8041 => {}
            _ => return Err(Conflict),
        }
        Ok(())
    })?;
    if dev.name.is_empty()
        || dev.name.contains('/')
        || matches!(dev.name.as_str(), "." | ".." | "all" | "default")
        || dev.operstate > 6
        || dev.qdisc.is_empty()
        || (dev.hardware_type == 1 && dev.hardware_address.len() != 6)
    {
        return Err(Invalid);
    }
    dev.group = group.ok_or(Invalid)?;
    dev.carrier = carrier.ok_or(Invalid)?;
    xdp(hook.ok_or(Invalid)?)?;
    if let Some(info) = info {
        link_info(info, &mut dev)?
    } else if dev.master.is_some() {
        return Err(Conflict);
    }
    let id = index(&data[4..8])?;
    if dev.kind.as_deref() == Some("dsa") && dev.peer == Some(id) {
        return Err(Conflict);
    }
    Ok((id, dev))
}

// Restrict the classifier search to known qdisc hierarchies.
fn qdisc(data: &[u8]) -> Result<Qdisc> {
    let attrs = data.get(20..).ok_or(Invalid)?;
    if data[0] != 0 {
        return Err(Invalid);
    }
    let mut kind = None;
    padded_attributes(attrs, Some(9), |k, v| {
        match k {
            1 => kind = Some(name(v)?),
            2..=4 | 7 | 8 => {}
            12 if !boolean(v)? => {}
            _ => return Err(Conflict),
        }
        Ok(())
    })?;
    let kind = kind.ok_or(Invalid)?;
    if !matches!(kind.as_str(), "noqueue" | "mq" | "fq_codel") {
        return Err(Conflict);
    }
    Ok(Qdisc {
        index: index(&data[4..8])?,
        parent: word(&data[12..16])?,
        handle: word(&data[8..12])?,
        kind,
    })
}

impl Records for Inventory {
    fn push(&mut self, dump: Dump, data: &[u8]) -> Result<()> {
        if self.links.len() + self.addresses.len() + self.qdiscs.len() >= 16384 {
            return Err(Limit);
        }
        match dump {
            Dump::Links => {
                let (id, dev) = link(data)?;
                if self.links.insert(id, dev).is_some() {
                    return Err(Invalid);
                }
            }
            Dump::Addresses(f) => {
                let a = address(data, f)?;
                if !self.links.contains_key(&a.index) {
                    return Err(Invalid);
                }
                self.addresses.push(a)
            }
            Dump::Qdiscs => self.qdiscs.push(qdisc(data)?),
            Dump::Filters { .. } => return Err(Conflict),
            _ => return Err(Invalid),
        }
        Ok(())
    }
}

pub(super) fn snapshot(deadline: Instant) -> Result<Inventory> {
    let mut out = Inventory::default();
    collect(
        deadline,
        &[
            Dump::Links,
            Dump::Addresses(2),
            Dump::Addresses(10),
            Dump::Qdiscs,
        ],
        &mut out,
    )?;
    validate(&out)?;
    // A global GETTFILTER misses device-bound classifiers. Parent zero
    // selects the device root (including an implicit fq_codel). A child
    // with an assigned handle can independently own a filter block.
    let mut scopes: BTreeSet<_> = out.links.keys().map(|&id| (id, 0)).collect();
    scopes.extend(out.qdiscs.iter().map(|q| (q.index, q.handle)));
    if scopes.len() > 1024 {
        return Err(Limit);
    }
    let requests: Vec<_> = scopes
        .into_iter()
        .map(|(index, parent)| Dump::Filters { index, parent })
        .collect();
    // Two batches per snapshot, each bounded to 4 MiB, one shared
    // deadline across all batches and the stable recheck.
    collect(deadline, &requests, &mut out)?;
    Ok(out)
}
fn validate(out: &Inventory) -> Result<()> {
    let mut roots = BTreeMap::new();
    let mut handles = BTreeSet::new();
    let mut children = BTreeSet::new();
    for q in &out.qdiscs {
        let dev = out.links.get(&q.index).ok_or(Invalid)?;
        if q.handle & 0xffff != 0 || (q.handle != 0 && !handles.insert((q.index, q.handle))) {
            return Err(Invalid);
        }
        if q.parent == u32::MAX {
            if roots.insert(q.index, q).is_some() || q.kind != dev.qdisc {
                return Err(Invalid);
            }
        } else if dev.qdisc != "mq" || q.kind != "fq_codel" || !children.insert((q.index, q.parent))
        {
            return Err(Conflict);
        }
    }
    if out.links.is_empty() {
        return Err(Invalid);
    }
    for (id, dev) in &out.links {
        if !roots.contains_key(id) && (dev.flags & 1 != 0 || dev.qdisc != "noop") {
            return Err(Invalid);
        }
        if dev.qdisc == "mq" {
            let root = roots.get(id).ok_or(Invalid)?;
            // IFLA_NUM_TX_QUEUES is capacity. Only active queues
            // have leaves (e.g. one active of 24 allocated on veth).
            let capacity = dev.tx_queues.ok_or(Invalid)?;
            if !(1..=u16::MAX as u32).contains(&capacity)
                || !children.remove(&(*id, root.handle | 1))
            {
                return Err(Invalid);
            }
            // Any holes, out-of-range or foreign parents leave entries
            // in the set and invalidate the snapshot below.
            for queue in 2..=capacity {
                if !children.remove(&(*id, root.handle | queue)) {
                    break;
                }
            }
        }
        if let Some(master) = dev.master {
            let parent = out.links.get(&master).ok_or(Invalid)?;
            if parent.kind.as_deref() != Some("bridge") || parent.master.is_some() {
                return Err(Conflict);
            }
        }
    }
    if !children.is_empty() {
        return Err(Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_partial_unknown_and_wrong_family() {
        let mut bytes = vec![
            2, 24, 128, 0, 1, 0, 0, 0, 8, 0, 1, 0, 192, 0, 2, 2, 8, 0, 2, 0, 192, 0, 2, 1, 8, 0, 8,
            0, 128, 0, 0, 0, 20, 0, 6, 0,
        ];
        bytes.extend([255; 8]);
        bytes.extend([0; 8]);
        for i in 0..bytes.len() {
            assert!(address(&bytes[..i], 2).is_err())
        }
        assert!(address(&bytes, 10).is_err());
        let a = address(&bytes, 2).unwrap();
        assert_eq!(a.local.to_string(), "192.0.2.1");
        assert_eq!(a.peer.unwrap().to_string(), "192.0.2.2");
        bytes.extend([4, 0, 99, 0]);
        assert!(address(&bytes, 2).is_err());
    }
    #[test]
    fn requires_positive_xdp_evidence() {
        assert!(xdp(&[]).is_err());
        assert!(xdp(&[5, 0, 2, 0, 0, 0, 0, 0]).is_ok());
        for v in [1, 2, 3, 4, 255] {
            assert_eq!(xdp(&[5, 0, 2, 0, v, 0, 0, 0]), Err(Error::Conflict))
        }
    }

    #[test]
    fn rejects_malformed_offload_and_qdisc_blocks() {
        let mut q = vec![0; 20];
        q[4] = 1;
        q[12..16].fill(255);
        q.extend([7, 0, 1, 0, b'm', b'q', 0, 0]);
        assert!(qdisc(&q).is_ok());
        q[0] = 1;
        assert!(qdisc(&q).is_err());
        q[0] = 0;
        for attr in [
            [5, 0, 12, 0, 2, 0, 0, 0],
            [8, 0, 13, 0, 1, 0, 0, 0],
            [8, 0, 14, 0, 1, 0, 0, 0],
        ] {
            assert!(qdisc(&[q.clone(), attr.to_vec()].concat()).is_err())
        }
    }
    fn link_fixture() -> Vec<u8> {
        let mut dev = vec![0; 16];
        dev[4] = 1;
        dev.extend([
            7, 0, 3, 0, b'b', b'r', 0, 0, 9, 0, 6, 0, b'n', b'o', b'o', b'p', 0, 0, 0, 0, 5, 0, 16,
            0, 0, 0, 0, 0, 5, 0, 33, 0, 0, 0, 0, 0, 12, 0, 43, 0, 5, 0, 2, 0, 0, 0, 0, 0,
        ]);
        dev
    }

    #[test]
    fn dsa_requires_kernel_conduit_and_iflink_to_agree() {
        let mut dev = link_fixture();
        dev.extend([8, 0, 27, 0, 0, 0, 0, 0, 8, 0, 5, 0, 4, 0, 0, 0]);
        dev.extend([
            24, 0, 18, 0, 8, 0, 1, 0, b'd', b's', b'a', 0, 12, 0, 2, 0, 8, 0, 1, 0, 4, 0, 0, 0,
        ]);
        assert_eq!(link(&dev).unwrap().1.peer, Some(4));
        let end = dev.len();
        dev[end - 4] = 5;
        assert!(link(&dev).is_err());
        dev[end - 4] = 4;
        dev[end - 6] = 2;
        assert!(link(&dev).is_err());
    }
    #[test]
    fn group_required_exactly_once() {
        let mut dev = link_fixture();
        assert!(link(&dev).is_err());
        for attr in [[5, 0, 27, 0, 0, 0, 0, 0], [8, 0, 27, 128, 0, 0, 0, 0]] {
            assert!(link(&[dev.clone(), attr.to_vec()].concat()).is_err());
        }
        let zero = [8, 0, 27, 0, 0, 0, 0, 0];
        dev.extend(zero);
        assert!(link(&dev).is_ok());
        let mut changed = dev.clone();
        *changed.last_mut().unwrap() = 1;
        assert!(link(&dev).unwrap() != link(&changed).unwrap());
        dev.extend(zero);
        assert!(link(&dev).is_err());
    }

    #[test]
    fn repeated_empty_bridge_padding_is_not_duplicate_authority() {
        let mut dev = link_fixture();
        dev.extend([8, 0, 27, 0, 0, 0, 0, 0]);
        dev.extend([
            36, 0, 18, 0, 11, 0, 1, 0, b'b', b'r', b'i', b'd', b'g', b'e', 0, 0, 20, 0, 2, 0, 4, 0,
            40, 0, 5, 0, 7, 0, 1, 0, 0, 0, 4, 0, 40, 0,
        ]);
        assert_eq!(link(&dev).unwrap().1.vlan_filtering, Some(true));
        let last = dev.len() - 2;
        dev[last] = 7;
        assert!(link(&dev).is_err());
    }

    #[test]
    fn rejects_partial_or_ambiguous_mq() {
        let mut out = Inventory::default();
        out.links.insert(1, port());
        let child = |parent, handle| Qdisc {
            index: 1,
            parent,
            handle,
            kind: "fq_codel".into(),
        };
        out.qdiscs.push(Qdisc {
            index: 1,
            parent: u32::MAX,
            handle: 0x10000,
            kind: "mq".into(),
        });
        assert!(validate(&out).is_err());
        out.qdiscs.extend([child(0x10001, 0), child(0x10002, 0)]);
        assert!(validate(&out).is_ok());
        for bad in [
            child(0x10001, 0),
            child(0x20003, 0),
            child(0x10000, 0),
            child(0x10003, 0x10000),
            child(0x10003, 1),
            child(0x10004, 0),
        ] {
            out.qdiscs.push(bad);
            assert!(validate(&out).is_err());
            out.qdiscs.pop();
        }
        out.qdiscs.push(child(0x10003, 0x20000));
        assert!(validate(&out).is_ok());
        out.qdiscs.push(child(0x10004, 0x20000));
        assert!(validate(&out).is_err());
        out.qdiscs.pop();
        out.qdiscs.push(child(0x10004, 0));
        assert!(validate(&out).is_ok());
        out.qdiscs.push(child(0x10005, 0));
        assert!(validate(&out).is_err());
    }

    fn port() -> Link {
        Link {
            group: 0,
            name: "port".into(),
            kind: None,
            hardware_type: 1,
            flags: 1,
            operstate: 6,
            carrier: true,
            master: None,
            peer: None,
            peer_netns: None,
            vlan_filtering: None,
            vlan_id: None,
            qdisc: "mq".into(),
            hardware_address: vec![],
            tx_queues: Some(4),
        }
    }
    #[test]
    fn rejects_orphan_slave_data() {
        assert!(link_info(
            &[9, 0, 1, 0, b'v', b'e', b't', b'h', 0, 0, 0, 0, 4, 0, 5, 0],
            &mut port()
        )
        .is_err())
    }
    #[test]
    fn rejects_reserved_vlan() {
        assert!(link_info(
            &[
                9, 0, 1, 0, b'v', b'l', b'a', b'n', 0, 0, 0, 0, 12, 0, 2, 0, 6, 0, 1, 0, 255, 15,
                0, 0
            ],
            &mut port()
        )
        .is_err())
    }
}
