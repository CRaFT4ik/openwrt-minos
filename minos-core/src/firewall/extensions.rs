//! Read-only evidence for publication checks. Only the xt payloads are
//! interpreted here. Native policy and reachability require separate proof.
use super::{attrs, each, Reader, RULE};
use crate::firewall::{
    decode,
    observe::list,
    receipt::{fields, name, require, single},
    Error::*,
    Result,
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::{IpAddr, SocketAddr},
    os::unix::fs::MetadataExt,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Extension {
    LocalDestination,
    EstablishedRelated,
    Masquerade,
    Dnat(SocketAddr),
    RejectPortUnreachable,
}

pub struct Inventory {
    objects: Vec<Value>,
    extensions: BTreeMap<(usize, usize), Extension>,
    generation: u32,
    namespace: (u64, u64),
}
impl Inventory {
    pub fn objects(&self) -> &[Value] {
        &self.objects
    }
    /// Keyed by object index in objects(), then statement index in rule.expr.
    pub fn extensions(&self) -> &BTreeMap<(usize, usize), Extension> {
        &self.extensions
    }
    pub fn generation(&self) -> u32 {
        self.generation
    }
    /// Device and inode of the calling thread's pinned network namespace.
    pub fn namespace(&self) -> (u64, u64) {
        self.namespace
    }
}

fn namespace() -> Result<(u64, u64)> {
    let ns = std::fs::metadata("/proc/thread-self/ns/net").map_err(|_| Io)?;
    Ok((ns.dev(), ns.ino()))
}

// Exact Linux xtables UAPI layouts (including XT_ALIGN padding). Flags
// and masks use host order. Addresses and transport ports use wire order.
fn payload(
    family: &str,
    kind: &str,
    target: &str,
    revision: u32,
    data: &[u8],
) -> Result<Extension> {
    use Extension::*;
    require(matches!(family, "ip" | "ip6"))?;
    match (kind, target, revision) {
        ("match", "addrtype", 1) => {
            let mut local = [0; 8];
            local[2..4].copy_from_slice(&4u16.to_ne_bytes());
            require(data == local)?;
            Ok(LocalDestination)
        }
        ("match", "conntrack", 3) => {
            let mut state = [0; 168];
            state[146..148].copy_from_slice(&1u16.to_ne_bytes());
            state[150..152].copy_from_slice(&6u16.to_ne_bytes());
            require(data == state)?;
            Ok(EstablishedRelated)
        }
        ("target", "MASQUERADE", 0) => {
            if family == "ip" {
                let mut range = [0; 24];
                range[..4].copy_from_slice(&1u32.to_ne_bytes());
                require(data == range)?;
            } else {
                require(data == [0; 40])?;
            }
            Ok(Masquerade)
        }
        ("target", "REJECT", 0) if family == "ip" => {
            // ipt_reject_info.with = IPT_ICMP_PORT_UNREACHABLE.
            let mut reject = [0; 8];
            reject[..4].copy_from_slice(&3u32.to_ne_bytes());
            require(data == reject)?;
            Ok(RejectPortUnreachable)
        }
        ("target", "DNAT", 2) => {
            // nf_nat_range2: MAP_IPS | PROTO_SPECIFIED, exactly one endpoint.
            require(
                data.len() == 48
                    && data[..4] == 3u32.to_ne_bytes()
                    && data[4..20] == data[20..36]
                    && data[36..38] == data[38..40]
                    && data[40..] == [0; 8],
            )?;
            let port = u16::from_be_bytes([data[36], data[37]]);
            let ip = if family == "ip" {
                require(data[8..20] == [0; 12])?;
                IpAddr::from(<[u8; 4]>::try_from(&data[4..8]).unwrap())
            } else {
                let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&data[4..20]).unwrap());
                require(ip.to_ipv4_mapped().is_none())?;
                IpAddr::V6(ip)
            };
            require(port != 0 && !ip.is_unspecified() && !ip.is_multicast())?;
            Ok(Dnat(SocketAddr::new(ip, port)))
        }
        _ => Err(Invalid),
    }
}

type Chains<'a> = BTreeMap<(&'a str, String, String), VecDeque<usize>>;

fn index(objects: &[Value]) -> Result<Chains<'_>> {
    let header = objects.first().ok_or(Invalid)?;
    let m = &header["metainfo"];
    require(
        fields(header, &["metainfo"])
            && fields(m, &["version", "release_name", "json_schema_version"])
            && m["version"].is_string()
            && m["release_name"].is_string()
            && m["json_schema_version"] == 1,
    )?;
    let mut chains = Chains::new();
    let mut tables = BTreeSet::new();
    let mut handles = BTreeSet::new();
    for (i, object) in objects.iter().enumerate().skip(1) {
        let (kind, v) = single(object)?;
        let family = name(&v["family"])?;
        require(matches!(family, "inet" | "ip" | "ip6"))?;
        let table = name(&v[if kind == "table" { "name" } else { "table" }])?;
        let id = v["handle"].as_u64().filter(|n| *n > 0).ok_or(Invalid)?;
        require(handles.insert((family, if kind == "table" { "" } else { table }, kind, id)))?;
        if kind == "table" {
            require(tables.insert((family, table)))?;
            continue;
        }
        require(tables.contains(&(family, table)))?;
        match kind {
            "chain" => require(
                chains
                    .insert(
                        (family, table.into(), name(&v["name"])?.into()),
                        VecDeque::new(),
                    )
                    .is_none(),
            )?,
            "rule" => chains
                .get_mut(&(family, table.into(), name(&v["chain"])?.into()))
                .ok_or(Invalid)?
                .push_back(i),
            "set" | "map" | "counter" => {}
            "flowtable" => return Err(Offload),
            _ => return Err(Invalid),
        }
    }
    Ok(chains)
}

fn string(bytes: &[u8]) -> Result<&str> {
    std::ffi::CStr::from_bytes_with_nul(bytes)
        .map_err(|_| Invalid)?
        .to_str()
        .map_err(|_| Invalid)
}

// nft folds several native expressions into a single JSON statement.
// Match xt statements by order within the exact rule, never by raw offset.
fn associate(family: &str, rule: &Value, raw: &[u8]) -> Result<Vec<(usize, Extension)>> {
    let mut notrack = false;
    let mut xt = VecDeque::new();
    for (i, stmt) in rule["expr"].as_array().ok_or(Invalid)?.iter().enumerate() {
        let (kind, v) = single(stmt)?;
        if kind == "notrack" {
            require(!notrack && v.is_null())?;
            notrack = true;
        } else if kind == "xt" {
            require(fields(v, &["type", "name"]))?;
            xt.push_back((i, name(&v["type"])?, name(&v["name"])?));
        }
    }
    let mut result = vec![];
    each(raw, |key, expr| {
        require(key == 1)?;
        let e = attrs(expr)?;
        let kind = string(e.name(1)?)?;
        if kind == "notrack" {
            // Hook and loopback DNS restrictions remain in foreign::local_dns.
            require(notrack && e.0.len() == 1)?;
            notrack = false;
        } else if matches!(kind, "match" | "target") {
            require(e.0.len() == 2)?;
            let a = attrs(e.get(2)?)?;
            let target = string(a.name(1)?)?;
            let (i, k, n) = xt.pop_front().ok_or(Invalid)?;
            require(a.0.len() == 3 && k == kind && n == target)?;
            result.push((i, payload(family, kind, target, a.number(2)?, a.get(3)?)?));
        } else {
            // Gate even expressions the JSON frontend may fold or omit.
            // Their native semantics still require policy-level validation.
            require(matches!(
                kind,
                "meta"
                    | "payload"
                    | "cmp"
                    | "bitwise"
                    | "range"
                    | "byteorder"
                    | "immediate"
                    | "lookup"
                    | "counter"
                    | "ct"
                    | "fib"
                    | "exthdr"
                    | "rt"
                    | "limit"
                    | "reject"
                    | "log"
                    | "nat"
                    | "masq"
                    | "redir"
                    | "tproxy"
            ))?;
        }
        Ok(())
    })?;
    require(!notrack && xt.is_empty())?;
    Ok(result)
}

fn stable(before: u32, after: u32) -> Result<()> {
    if before != after {
        return Err(Changed);
    }
    Ok(())
}

/// Hold writer exclusion and pin the namespace throughout observation and
/// use. Treat objects as private. This does not authorize any publication.
pub fn observe() -> Result<Inventory> {
    let ns = namespace()?;
    let mut reader = Reader::new()?;
    let generation = reader.generation()?;
    let objects = decode(&list()?)?;
    let mut chains = index(&objects)?;
    let mut extensions = BTreeMap::new();
    for (id, family) in [(1, "inet"), (2, "ip"), (10, "ip6")] {
        reader.family = id;
        reader.get(RULE, None, |raw| {
            let a = attrs(raw)?;
            let key = (
                family,
                string(a.name(1)?)?.into(),
                string(a.name(2)?)?.into(),
            );
            let i = chains
                .get_mut(&key)
                .and_then(VecDeque::pop_front)
                .ok_or(Invalid)?;
            let rule = &objects[i]["rule"];
            require(rule["handle"] == a.handle(3)?)?;
            for (statement, value) in associate(family, rule, a.get(4)?)? {
                require(extensions.insert((i, statement), value).is_none())?;
            }
            Ok(())
        })?;
    }
    require(chains.values().all(VecDeque::is_empty))?;
    stable(generation, reader.generation()?)?;
    require(ns == namespace()?)?;
    Ok(Inventory {
        objects,
        extensions,
        generation,
        namespace: ns,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn restrict_reject_to_exact_ipv4_port_unreachable() {
        let mut info = [0; 8];
        info[..4].copy_from_slice(&3u32.to_ne_bytes());
        let parse = |family: &str, rev, d: &[u8]| payload(family, "target", "REJECT", rev, d);
        assert!(parse("ip", 0, &info).is_ok());
        assert!(parse("ip6", 0, &info).is_err());
        assert!(parse("ip", 1, &info).is_err());
        assert!(parse("ip", 0, &info[..4]).is_err());
        for i in 0..8 {
            let mut other = info;
            other[i] ^= 1;
            assert!(parse("ip", 0, &other).is_err());
        }
    }

    #[test]
    fn notrack_requires_empty_native_encoding_and_json_pair() {
        let rule = json!({"expr":[{"notrack":null}]});
        let name = nla(1, b"notrack\0");
        let raw = nla(1, &name);
        assert!(associate("inet", &rule, &raw).is_ok());
        assert!(associate("inet", &rule, &nla(1, &[name, nla(2, &[1])].concat())).is_err());
        assert!(associate("inet", &rule, &[]).is_err());
        assert!(associate("inet", &json!({"expr":[]}), &raw).is_err());
    }
    fn nla(k: u16, v: &[u8]) -> Vec<u8> {
        let mut bytes = ((4 + v.len()) as u16).to_ne_bytes().to_vec();
        bytes.extend(k.to_ne_bytes());
        bytes.extend(v);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes
    }

    #[test]
    fn exact_xt_statement_pairing() {
        let mut info = [0; 8];
        info[2..4].copy_from_slice(&4u16.to_ne_bytes());
        let build = |rev: &[u8]| {
            nla(
                1,
                &[
                    nla(1, b"match\0"),
                    nla(
                        2,
                        &[nla(1, b"addrtype\0"), nla(2, rev), nla(3, &info)].concat(),
                    ),
                ]
                .concat(),
            )
        };
        let rule = json!({"expr":[{"xt":{"type":"match","name":"addrtype"}}]});
        let raw = build(&1u32.to_be_bytes());
        assert_eq!(
            associate("ip", &rule, &raw),
            Ok(vec![(0, Extension::LocalDestination)])
        );
        for n in 0..raw.len() {
            assert!(associate("ip", &rule, &raw[..n]).is_err());
        }
        assert!(associate("ip", &rule, &build(&[1])).is_err());
        assert!(associate("ip", &rule, &raw.repeat(2)).is_err());
        assert!(associate("ip", &json!({"expr":[]}), &raw).is_err());
        assert!(associate(
            "ip",
            &json!({"expr":[{"xt":{"type":"target","name":"addrtype"}}]}),
            &raw
        )
        .is_err());
        let unknown = nla(1, &nla(1, b"unknown\0"));
        assert!(associate("ip", &rule, &[unknown, raw].concat()).is_err());
    }

    #[test]
    fn exact_revision_layout_and_family() {
        let mut data = [0u8; 48];
        data[..4].copy_from_slice(&3u32.to_ne_bytes());
        for i in [4, 20] {
            data[i..i + 4].copy_from_slice(&[172, 18, 0, 3]);
        }
        data[36..40].copy_from_slice(&[1, 187, 1, 187]);
        let parse = |rev, d: &[u8]| payload("ip", "target", "DNAT", rev, d);
        assert_eq!(
            parse(2, &data),
            Ok(Extension::Dnat("172.18.0.3:443".parse().unwrap()))
        );
        assert!(parse(1, &data).is_err());
        assert!(parse(2, &data[..47]).is_err());
        for i in 0..48 {
            let mut d = data;
            d[i] ^= 1;
            assert!(parse(2, &d).is_err());
        }
        assert!(payload("ip", "target", "other", 2, &data).is_err());
        assert!(payload("ip6", "target", "MASQUERADE", 0, &[0; 24]).is_err());
        for i in [4, 20] {
            data[i..i + 16].copy_from_slice(
                &"::ffff:172.18.0.3"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets(),
            );
        }
        assert!(payload("ip6", "target", "DNAT", 2, &data).is_err());
    }

    #[test]
    fn drift_and_duplicate_rule_identity() {
        assert_eq!(stable(1, 65537), Err(Changed));
        let mut objects = vec![
            json!({"metainfo":{"version":"1","release_name":"a","json_schema_version":1}}),
            json!({"table":{"family":"ip","name":"nat","handle":1}}),
            json!({"chain":{"family":"ip","table":"nat","name":"c","handle":1}}),
            json!({"rule":{"family":"ip","table":"nat","chain":"c","handle":2,"expr":[{"xt":{"type":"target","name":"DNAT"}}]}}),
        ];
        assert!(index(&objects).is_ok());
        objects.push(objects[3].clone());
        assert!(index(&objects).is_err());
    }
}
