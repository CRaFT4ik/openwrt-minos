use super::{
    decode,
    receipt::{fields, name, require, single},
    Active, Error, Receipt, Result,
};
use crate::transit::{Nft, Policy};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use Error::Invalid;

/// Compare two complete, fresh numeric listings from the same locked namespace.
/// None requires absence. Supply the active receipt and independent scope otherwise.
/// This proves only nft ownership and compatibility with the proposed mark mask.
/// Before activation independently check legacy xtables, tc/BPF, software and
/// hardware offload, RPDB, NAT/publications and actual topology. Hold writer
/// exclusion across the transition. Equal listings cannot exclude ABA changes.
pub fn assess(policy: &Policy, active: Active<'_>, first: &[u8], second: &[u8]) -> Result<Nft> {
    policy.validate_policy().map_err(|_| Invalid)?;
    let (_, before) = inspect(policy.mask(), active, first)?;
    let (state, after) = inspect(policy.mask(), active, second)?;
    if before != after {
        return Err(Error::Changed);
    }
    Ok(state)
}

fn inspect(mask: u32, active: Active<'_>, bytes: &[u8]) -> Result<(Nft, [u8; 32])> {
    let mut entries = decode(bytes)?;
    let (header, objects) = entries.split_first_mut().ok_or(Invalid)?;
    let m = &header["metainfo"];
    require(
        fields(header, &["metainfo"])
            && fields(m, &["version", "release_name", "json_schema_version"])
            && m["version"].is_string()
            && m["release_name"].is_string()
            && m["json_schema_version"] == 1,
    )?;
    let mut owned = vec![header.clone()];
    let mut tables = BTreeSet::new();
    let mut handles = BTreeSet::new();
    let mut chains = BTreeSet::new();
    let mut targets = BTreeSet::new();
    let mut regular = BTreeSet::new();
    for entry in objects {
        let (kind, v) = single(entry)?;
        if kind == "flowtable" {
            return Err(Error::Offload);
        }
        let family = name(&v["family"])?;
        require(matches!(family, "inet" | "ip" | "ip6"))?;
        let table = name(&v[if kind == "table" { "name" } else { "table" }])?;
        let id = v["handle"].as_u64().filter(|n| *n > 0).ok_or(Invalid)?;
        require(handles.insert((
            family.to_owned(),
            if kind == "table" {
                String::new()
            } else {
                table.to_owned()
            },
            kind.to_owned(),
            id,
        )))?;
        if kind == "table" {
            require(tables.insert((family.to_owned(), table.to_owned())))?
        } else {
            require(tables.contains(&(family.to_owned(), table.to_owned())))?
        }
        if family == "inet" && table == "minos" {
            owned.push(entry.clone());
            continue;
        }
        let scope = (family.to_owned(), table.to_owned());
        let count = v.as_object().ok_or(Invalid)?.len() - usize::from(v.get("comment").is_some());
        require(v.get("comment").is_none_or(Value::is_string))?;
        match kind {
            "table" => require(count == 3)?,
            "chain" => {
                let chain = name(&v["name"])?;
                let base = count != 4;
                if base {
                    let hook = name(&v["hook"])?;
                    require(
                        count == 8
                            && matches!(name(&v["policy"])?, "accept" | "drop")
                            && v["prio"].as_i64().is_some_and(|p| i32::try_from(p).is_ok())
                            && match name(&v["type"])? {
                                "filter" => matches!(
                                    hook,
                                    "input" | "output" | "forward" | "prerouting" | "postrouting"
                                ),
                                "nat" => matches!(
                                    hook,
                                    "input" | "output" | "prerouting" | "postrouting"
                                ),
                                "route" => hook == "output",
                                _ => false,
                            },
                    )?;
                }
                if !base {
                    regular.insert((scope.clone(), chain.to_owned()));
                }
                require(chains.insert((scope, chain.to_owned())))?;
            }
            "rule" => {
                require(
                    count == 5 && chains.contains(&(scope.clone(), name(&v["chain"])?.to_owned())),
                )?;
                let expr = entry["rule"]["expr"]
                    .as_array_mut()
                    .filter(|a| !a.is_empty())
                    .ok_or(Invalid)?;
                check_rule(expr, mask, scope, &mut targets)?;
            }
            _ => return Err(Invalid),
        }
    }
    require(targets.is_subset(&regular))?;
    let state = match (active, owned.len()) {
        (None, 1) => Nft::Absent,
        (Some((saved, scope)), 2..) => Receipt::reopen(
            saved,
            scope,
            &serde_json::to_vec(&json!({"nftables":owned})).map_err(|_| Invalid)?,
        )?,
        _ => return Err(Error::Changed),
    };
    let mut hash = Sha256::new();
    serde_json::to_writer(&mut hash, &entries).map_err(|_| Invalid)?;
    Ok((state, hash.finalize().into()))
}

fn array(v: &Value) -> Result<&[Value]> {
    v.as_array()
        .filter(|a| !a.is_empty())
        .map(Vec::as_slice)
        .ok_or(Invalid)
}
fn word(v: &Value) -> Result<u32> {
    v.as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(Invalid)
}
fn mark(v: &Value) -> bool {
    matches!(single(v),Ok(("meta"|"ct",arg)) if fields(arg,&["key"])&&arg["key"]=="mark")
}
fn write(v: &Value, mask: u32) -> Result<()> {
    require(fields(v, &["key", "value"]))?;
    let key = &v["key"];
    let mut value = &v["value"];
    if *key == json!({"tcp option":{"name":"maxseg","field":"size"}}) {
        return require(*value == json!({"rt":{"key":"mtu"}}));
    }
    require(mark(key))?;
    // Walk back to the same register. Every intervening bitwise operation
    // must independently preserve all three reserved bits.
    while value != key {
        let (op, args) = single(value).map_err(|_| Error::Conflict)?;
        if !matches!(op, "&" | "|" | "^") {
            return Err(Error::Conflict);
        }
        let [left, right] = array(args)? else {
            return Err(Invalid);
        };
        let bits = word(right)? & mask;
        if !match op {
            "&" => bits == mask,
            "|" | "^" => bits == 0,
            _ => false,
        } {
            return Err(Error::Conflict);
        }
        value = left;
    }
    Ok(())
}

fn operand(v: &Value, mask: u32) -> Result<()> {
    if v.is_u64() || v.is_string() {
        return Ok(());
    }
    if mark(v) {
        return Err(Error::Conflict);
    }
    let (op, arg) = single(v)?;
    match op {
        "meta" => require(
            fields(arg, &["key"])
                && matches!(
                    name(&arg["key"])?,
                    "iif" | "oif" | "iifname" | "oifname" | "l4proto" | "nfproto"
                ),
        ),
        "ct" => require(
            fields(arg, &["key"]) && matches!(name(&arg["key"])?, "state" | "status" | "direction"),
        ),
        "payload" => require(
            fields(arg, &["protocol", "field"])
                && matches!(
                    (name(&arg["protocol"])?, name(&arg["field"])?),
                    ("ip" | "ip6", "saddr" | "daddr")
                        | ("tcp" | "udp", "sport" | "dport")
                        | ("tcp", "flags")
                        | ("icmp" | "icmpv6", "type" | "code")
                ),
        ),
        "prefix" => {
            let addr = name(&arg["addr"])?
                .parse::<std::net::IpAddr>()
                .map_err(|_| Invalid)?;
            require(
                fields(arg, &["addr", "len"])
                    && word(&arg["len"])? <= if addr.is_ipv4() { 32 } else { 128 },
            )
        }
        "&" => {
            let [a, b] = array(arg)? else {
                return Err(Invalid);
            };
            if mark(a) {
                if word(b)? & mask != 0 {
                    return Err(Error::Conflict);
                }
                return Ok(());
            }
            operand(a, mask)?;
            operand(b, mask)
        }
        "set" | "concat" | "|" => array(arg)?.iter().try_for_each(|v| operand(v, mask)),
        _ => Err(Invalid),
    }
}

type Table = (String, String);
fn check_rule(
    expr: &mut [Value],
    mask: u32,
    scope: Table,
    targets: &mut BTreeSet<(Table, String)>,
) -> Result<()> {
    for stmt in expr {
        let (op, arg) = single(stmt)?;
        match op {
            "flow" => return Err(Error::Offload),
            "accept" | "drop" | "return" | "masquerade" => require(arg.is_null())?,
            "jump" | "goto" => {
                require(fields(arg, &["target"]))?;
                targets.insert((scope.clone(), name(&arg["target"])?.to_owned()));
            }
            "counter" => {
                require(
                    fields(arg, &["bytes", "packets"])
                        && arg["bytes"].is_u64()
                        && arg["packets"].is_u64(),
                )?;
                stmt["counter"] = Value::Null;
            }
            "reject" => require(
                *arg == json!({"type":"tcp reset"}) || *arg == json!({"type":"icmpx","expr":1}),
            )?,
            "limit" => require(
                fields(arg, &["rate", "burst", "per"])
                    && arg["rate"].is_u64()
                    && arg["burst"].is_u64()
                    && arg["per"] == "second",
            )?,
            "xt" => require(
                fields(arg, &["type", "name"])
                    && matches!(
                        (name(&arg["type"])?, name(&arg["name"])?),
                        ("match", "addrtype" | "conntrack") | ("target", "MASQUERADE" | "DNAT")
                    ),
            )?,
            "mangle" => write(arg, mask)?,
            "match" => {
                require(
                    fields(arg, &["op", "left", "right"])
                        && matches!(name(&arg["op"])?, "==" | "!=" | "in"),
                )?;
                operand(&arg["left"], mask)?;
                operand(&arg["right"], mask)?;
            }
            "vmap" => {
                require(fields(arg, &["key", "data"]) && fields(&arg["data"], &["set"]))?;
                operand(&arg["key"], mask)?;
                for pair in array(&arg["data"]["set"])? {
                    let [key, verdict] = array(pair)? else {
                        return Err(Invalid);
                    };
                    require(
                        key.is_u64()
                            && matches!(
                                single(verdict)?,
                                ("accept" | "drop" | "return", Value::Null)
                            ),
                    )?;
                }
            }
            _ => return Err(Invalid),
        }
    }
    Ok(())
}
