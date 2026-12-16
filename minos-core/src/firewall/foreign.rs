use super::{
    decode,
    receipt::{fields, name, require, single},
    Active, Error, Receipt, Result,
};
use crate::transit::{Nft, Policy};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use Error::Invalid;

/// Compare two complete, fresh numeric listings from the same locked namespace.
/// None requires absence. Supply the active receipt and independent scope otherwise.
/// This proves only nft ownership and compatibility with both active and proposed mark masks.
/// Before activation independently check legacy xtables, tc/BPF, software and
/// hardware offload, RPDB, NAT/publications and actual topology. Hold writer
/// exclusion across the transition. Equal listings cannot exclude ABA changes.
pub fn assess(policy: &Policy, active: Active<'_>, first: &[u8], second: &[u8]) -> Result<Nft> {
    policy.validate_policy().map_err(|_| Invalid)?;
    assess_mask(policy.mask(), active, first, second)
}

pub(super) fn assess_mask(
    mask: u32,
    active: Active<'_>,
    first: &[u8],
    second: &[u8],
) -> Result<Nft> {
    let (_, before) = inspect(mask, active, first)?;
    let (state, after) = inspect(mask, active, second)?;
    if before != after {
        return Err(Error::Changed);
    }
    Ok(state)
}

fn inspect(mask: u32, active: Active<'_>, bytes: &[u8]) -> Result<(Nft, [u8; 32])> {
    inspect_entries(mask, active, decode(bytes)?)
}

pub(super) fn inspect_entries(
    mask: u32,
    active: Active<'_>,
    mut entries: Vec<Value>,
) -> Result<(Nft, [u8; 32])> {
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
    let mut raw_output = BTreeSet::new();
    let mut rules = Vec::new();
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
                if base
                    && family != "ip6"
                    && v["hook"] == "output"
                    && v["type"] == "filter"
                    && v["prio"] == -300
                    && v["policy"] == "accept"
                {
                    raw_output.insert((scope.clone(), chain.to_owned()));
                }
                if !base {
                    regular.insert((scope.clone(), chain.to_owned()));
                }
                require(chains.insert((scope, chain.to_owned())))?;
            }
            "rule" => {
                let source = (scope, name(&v["chain"])?.to_owned());
                require(count == 5 && chains.contains(&source))?;
                let expr = entry["rule"]["expr"]
                    .as_array_mut()
                    .filter(|a| !a.is_empty())
                    .ok_or(Invalid)?;
                rules.push((source, expr));
            }
            _ => return Err(Invalid),
        }
    }
    let (state, live_mask) = match (active, owned.len()) {
        (None, 1) => (Nft::Absent, 0),
        (Some((saved, scope)), 2..) => Receipt::verified(
            saved,
            scope,
            &serde_json::to_vec(&json!({"nftables":owned})).map_err(|_| Invalid)?,
        )?,
        _ => return Err(Error::Changed),
    };
    let mut graph = Graph::default();
    for (source, expr) in rules {
        check_rule(
            expr,
            mask | live_mask,
            &source,
            raw_output.contains(&source),
            &mut graph,
        )?;
    }
    graph.validate(&regular)?;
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
    // must independently preserve every active and proposed reserved bit.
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
    if v.is_u64()
        || v.as_str()
            .is_some_and(|s| !s.is_empty() && !s.starts_with('@'))
    {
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
                        | ("tcp" | "udp" | "th", "sport" | "dport")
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
            // nft renders a union of TCP flag constants as a flat n-ary OR.
            if *a == json!({"payload":{"protocol":"tcp","field":"flags"}}) && fields(b, &["|"]) {
                let flags = array(&b["|"])?;
                return require(
                    flags.len() >= 2
                        && flags.len() <= 8
                        && flags
                            .iter()
                            .all(|n| word(n).is_ok_and(|w| w <= 255 && w.is_power_of_two())),
                );
            }
            operand(a, mask)?;
            operand(b, mask)
        }
        "set" | "concat" | "|" => {
            let items = array(arg)?;
            require(op == "set" || items.len() >= 2)?;
            require(op != "|" || items.len() == 2)?;
            items.iter().try_for_each(|v| operand(v, mask))
        }
        _ => Err(Invalid),
    }
}

type Table = (String, String);
fn check_rule(
    expr: &mut [Value],
    mask: u32,
    source: &Chain,
    raw_output: bool,
    graph: &mut Graph,
) -> Result<()> {
    if expr.iter().any(|s| s.get("notrack").is_some()) {
        return require(raw_output && local_dns(expr));
    }
    if expr.iter().any(|s| s.get("redirect").is_some()) {
        require(dns_redirect(expr))?;
    }
    for stmt in expr {
        let (op, arg) = single(stmt)?;
        match op {
            "redirect" => require(*arg == json!({"port":53}))?,
            "dnat" => {
                let addr = name(&arg["addr"])?
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| Invalid)?;
                let ((table_family, _), _) = source;
                let family = if addr.is_ipv4() { "ip" } else { "ip6" };
                require(
                    fields(arg, &["family", "addr", "port"])
                        && arg["family"] == family
                        && (table_family == "inet" || table_family == family)
                        && (1..=65535).contains(&word(&arg["port"])?),
                )?;
            }
            "flow" => return Err(Error::Offload),
            "accept" | "drop" | "return" | "masquerade" => require(arg.is_null())?,
            "jump" | "goto" => {
                require(fields(arg, &["target"]))?;
                graph.add(source, (source.0.clone(), name(&arg["target"])?.to_owned()));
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
            "xt" => {
                let ((family, table), chain) = source;
                // This JSON check covers mark compatibility only. The exact
                // REJECT revision and payload require extensions::observe.
                require(
                    fields(arg, &["type", "name"])
                        && match (name(&arg["type"])?, name(&arg["name"])?) {
                            ("match", "addrtype" | "conntrack")
                            | ("target", "MASQUERADE" | "DNAT") => true,
                            ("target", "REJECT") => {
                                family == "ip" && table == "filter" && chain == "DOCKER-USER"
                            }
                            _ => false,
                        },
                )?;
            }
            "mangle" => write(arg, mask)?,
            "match" => {
                require(
                    fields(arg, &["op", "left", "right"])
                        && matches!(name(&arg["op"])?, "==" | "!=" | "in"),
                )?;
                require(arg["left"].is_object())?;
                operand(&arg["left"], mask)?;
                operand(&arg["right"], mask)?;
            }
            "vmap" => {
                require(fields(arg, &["key", "data"]) && fields(&arg["data"], &["set"]))?;
                require(arg["key"].is_object())?;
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

fn port_literals(value: &Value) -> bool {
    let valid = |v: &Value| v.as_u64().is_some_and(|p| (1..=65535).contains(&p));
    if valid(value) {
        return true;
    }
    let Some(ports) = value["set"].as_array() else {
        return false;
    };
    let mut seen = BTreeSet::new();
    fields(value, &["set"])
        && (1..=65535).contains(&ports.len())
        && ports.iter().all(|v| valid(v) && seen.insert(v.as_u64()))
}

fn payload_eq(stmt: &Value, protocol: &str, field: &str, right: &Value) -> bool {
    *stmt
        == json!({"match":{
            "op":"==",
            "left":{"payload":{"protocol":protocol,"field":field}},
            "right":right
        }})
}

// Only screen mark and tracking effects here. The controller must separately
// reconcile the actual loopback listeners and NAT targets with its inventory.
fn local_dns(expr: &[Value]) -> bool {
    let [transport, ports, network, action] = expr else {
        return false;
    };
    let tcp_udp = json!({"match":{
        "op":"==","left":{"meta":{"key":"l4proto"}},"right":{"set":[6,17]}
    }});
    let loopback = json!({"prefix":{"addr":"127.0.0.0","len":8}});
    let literals = &ports["match"]["right"];
    *action == json!({"notrack":null})
        && *transport == tcp_udp
        && port_literals(literals)
        && [("dport", "daddr"), ("sport", "saddr")]
            .iter()
            .any(|(port, addr)| {
                payload_eq(ports, "th", port, literals)
                    && payload_eq(network, "ip", addr, &loopback)
            })
}

fn dns_redirect(expr: &[Value]) -> bool {
    let [filter, counter, redirect] = expr else {
        return false;
    };
    counter.get("counter").is_some()
        && redirect.get("redirect").is_some()
        && ["tcp", "udp"]
            .iter()
            .any(|proto| payload_eq(filter, proto, "dport", &json!(53)))
}

type Chain = (Table, String);
#[derive(Default)]
struct Graph {
    edges: BTreeMap<Chain, Vec<Chain>>,
    incoming: BTreeMap<Chain, usize>,
}
impl Graph {
    fn add(&mut self, source: &Chain, target: Chain) {
        self.incoming.entry(source.clone()).or_default();
        *self.incoming.entry(target.clone()).or_default() += 1;
        self.edges.entry(source.clone()).or_default().push(target);
    }
    // Kahn's algorithm avoids recursion even for adversarial chain depth.
    fn validate(mut self, regular: &BTreeSet<Chain>) -> Result<()> {
        let mut ready = Vec::new();
        for (chain, count) in &self.incoming {
            if *count == 0 {
                ready.push(chain.clone());
            } else {
                require(regular.contains(chain))?;
            }
        }
        while let Some(source) = ready.pop() {
            for target in self.edges.remove(&source).unwrap_or_default() {
                let count = self.incoming.get_mut(&target).ok_or(Invalid)?;
                *count -= 1;
                if *count == 0 {
                    ready.push(target);
                }
            }
        }
        require(self.edges.is_empty())
    }
}
