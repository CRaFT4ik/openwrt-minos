//! PassWall2's IPv4 TPROXY profile only. No inference about other hooks,
//! transparent sockets, set contents, destination reachability or forwarding.
use super::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(super) fn read() -> Option<Vec<u8>> {
    let mut command = std::process::Command::new("/usr/sbin/nft");
    command
        .env_clear()
        .current_dir("/")
        .args(["-nja", "list", "table", "inet", "passwall2"]);
    crate::transaction::exchange_limited(command, b"", Duration::from_secs(2), 1 << 20).ok()
}

impl Report {
    pub(super) fn valid_bypass(&self) -> bool {
        if self.enabled > self.acls
            || self.expected_full > self.enabled
            || self.full > self.enabled
            || self.dns > self.enabled - self.full
        {
            return false;
        }
        if self.state != State::Observed {
            return self.bypass == Bypass::Unchecked && self.enabled == 0;
        }
        if self.enabled == 0 {
            return self.bypass == Bypass::None;
        }
        match self.bypass {
            Bypass::Matched => {
                self.full == self.expected_full && self.dns == self.enabled - self.expected_full
            }
            Bypass::Unavailable | Bypass::Unsupported => self.full == 0 && self.dns == 0,
            Bypass::Different => true,
            _ => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Full,
    Dns,
}

pub(super) fn assess(doc: &Document, r: &mut Report, read: impl FnOnce() -> Option<Vec<u8>>) {
    let mut expected = BTreeMap::new();
    for acl in doc.acls.iter().filter(|a| a.enabled) {
        r.enabled += 1;
        let scope = if acl.selector.ports.is_empty() {
            r.expected_full += 1;
            Scope::Full
        } else {
            Scope::Dns
        };
        if let Some(name) = acl.selector.bridge.as_deref() {
            expected.insert(name, scope);
        }
    }
    if r.enabled == 0 {
        r.bypass = Bypass::None;
        return;
    }
    r.bypass = Bypass::Unsupported;
    if expected.len() != r.enabled {
        return;
    }
    let Some(bytes) = read() else {
        r.bypass = Bypass::Unavailable;
        return;
    };
    let Some(actual) = parse(&bytes) else {
        return;
    };
    let mut matched = actual.len() == expected.len();
    for (name, scope) in expected {
        let observed = actual.get(name).and_then(Returns::observed);
        match observed {
            Some(Scope::Full) => r.full += 1,
            Some(Scope::Dns) => r.dns += 1,
            None => (),
        }
        matched &= observed == Some(scope);
    }
    r.bypass = if matched {
        Bypass::Matched
    } else {
        Bypass::Different
    };
}

fn check(ok: bool) -> Option<()> {
    ok.then_some(())
}
type Chains = BTreeMap<String, Vec<Value>>;

// Read one table in kernel traversal order. Handles identify objects, not
// order. Never use comments or packet counters to establish a selector.
fn chains(bytes: &[u8]) -> Option<Chains> {
    let mut rows = crate::firewall::decode(bytes).ok()?.into_iter();
    let metadata = rows.next()?;
    check(metadata.as_object()?.len() == 1 && metadata["metainfo"]["json_schema_version"] == 1)?;
    let mut table = rows.next()?;
    check(table.as_object()?.len() == 1 && table["table"]["handle"].as_u64()? > 0)?;
    table["table"].as_object_mut()?.remove("handle");
    check(table["table"] == json!({"family":"inet","name":"passwall2"}))?;
    let mut chains = Chains::new();
    let mut sets = BTreeMap::new();
    let mut handles = BTreeSet::new();
    for row in rows {
        let Value::Object(map) = row else { return None };
        check(map.len() == 1)?;
        let (kind, mut obj) = map.into_iter().next()?;
        let m = obj.as_object_mut()?;
        check(m.remove("family")? == "inet" && m.remove("table")? == "passwall2")?;
        let handle = m.remove("handle")?.as_u64()?;
        check(handle > 0 && handles.insert((kind.clone(), handle)))?;
        if let Some(comment) = m.remove("comment") {
            comment.as_str()?;
        }
        match kind.as_str() {
            "set" => {
                let name = m.get("name")?.as_str()?.to_owned();
                check(
                    sets.insert(name, m.get("type")?.as_str()?.to_owned())
                        .is_none(),
                )?;
            }
            "chain" => {
                let name = m.remove("name")?.as_str()?.to_owned();
                let base = match name.as_str() {
                    "dstnat" => Some(("nat", "prerouting", -101)),
                    "mangle_prerouting" => Some(("filter", "prerouting", -151)),
                    "mangle_output" => Some(("route", "output", -151)),
                    "nat_output" => Some(("nat", "output", -1)),
                    _ => None,
                };
                if let Some((kind, hook, prio)) = base {
                    check(obj == json!({"type":kind,"hook":hook,"prio":prio,"policy":"accept"}))?;
                } else {
                    check(m.is_empty())?;
                }
                check(chains.insert(name, Vec::new()).is_none())?;
            }
            "rule" => {
                let target = m.remove("chain")?;
                let rules = chains.get_mut(target.as_str()?)?;
                let Value::Array(mut expr) = m.remove("expr")? else {
                    return None;
                };
                check(m.is_empty() && !expr.is_empty() && expr.len() <= 32)?;
                for e in &expr {
                    check(e.as_object()?.len() == 1)?;
                    if let Some(counter) = e.get("counter") {
                        check(counter.as_object()?.len() == 2)?;
                        counter["packets"].as_u64()?;
                        counter["bytes"].as_u64()?;
                    }
                }
                expr.retain(|e| e.get("counter").is_none());
                rules.push(Value::Array(expr));
            }
            _ => return None,
        }
    }
    for (name, kind) in [
        ("psw2_direct", "ipv4_addr"),
        ("psw2_direct6", "ipv6_addr"),
        ("psw2_vps", "ipv4_addr"),
        ("psw2_wan", "ipv4_addr"),
    ] {
        check(sets.get(name)? == kind)?;
    }
    Some(chains)
}

fn payload(protocol: &str, field: &str, right: Value) -> Value {
    json!({"match":{"op":"==","left":{"payload":{"protocol":protocol,"field":field}},"right":right}})
}
fn protocol(number: u8) -> Value {
    payload("ip", "protocol", json!(number))
}

// PassWall2 26.12.1, nft -nja. The IPv4 jump excludes direct
// destinations and an existing transparent socket has priority. The
// comparison concerns only the rules on entry to these ACL chains.
fn hooks(c: &Chains) -> Option<()> {
    let socket = json!([
        {"match":{"op":"==","left":{"meta":{"key":"nfproto"}},"right":2}},
        {"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":6}},
        {"match":{"op":"==","left":{"socket":{"key":"transparent"}},"right":1}},
        {"mangle":{"key":{"meta":{"key":"mark"}},"value":1342199602}},
        {"accept":null}
    ]);
    let jump = |p| {
        json!([
            {"match":{"op":"!=","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"@psw2_direct"}},
            protocol(p),
            {"jump":{"target":"PSW2_MANGLE"}}
        ])
    };
    check(c.get("mangle_prerouting")?.as_slice() == [socket, jump(17), jump(6)])?;
    let dns =
        |family, set| json!([payload(family,"saddr",json!(set)),{"jump":{"target":"PSW2_DNS"}}]);
    check(c.get("dstnat")?.as_slice() == [dns("ip6", "@psw2_direct6"), dns("ip", "@psw2_direct")])
}

#[derive(Default)]
struct Returns {
    first: [Option<usize>; 2],
    interleaved: bool,
    dns: [bool; 2],
    ipv4: [Option<Scope>; 2],
}
impl Returns {
    fn observed(&self) -> Option<Scope> {
        if self.dns == [true, true] && self.ipv4[0] == self.ipv4[1] {
            self.ipv4[0]
        } else {
            None
        }
    }
}

// Only count a contiguous prefix of exact interface returns. A later
// terminal return after a jump, redirect or mark cannot prove exemption.
fn collect(rules: &[Value], dns: bool, results: &mut BTreeMap<String, Returns>) -> Option<usize> {
    let mut prefix = 0;
    let mut previous = None;
    for (index, rule) in rules.iter().enumerate() {
        let Some(selector) = rule
            .as_array()?
            .iter()
            .find(|e| e["match"]["left"]["meta"]["key"] == "iifname")
        else {
            continue;
        };
        let name = selector["match"]["right"].as_str()?;
        check(index == prefix && crate::transit::validate_name(name).is_ok())?;
        let ingress = json!({"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":name}});
        let ret = json!({"return":null});
        let row = results.entry(name.to_owned()).or_default();
        // A bridge occurs as one uninterrupted group in each chain.
        if previous != Some(name) {
            row.interleaved |= row.first[usize::from(dns)].replace(index).is_some();
            previous = Some(name);
        }
        let mut recognized = false;
        for (i, p, transport) in [(0, 6, "tcp"), (1, 17, "udp")] {
            let port = payload(transport, "dport", json!(53));
            if dns {
                if rule == &json!([ingress, port, ret]) {
                    check(!row.dns[i])?;
                    row.dns[i] = true;
                    recognized = true;
                }
            } else if rule == &json!([protocol(p), ingress, ret]) {
                check(row.ipv4[i] != Some(Scope::Full))?;
                row.ipv4[i] = Some(Scope::Full);
                recognized = true;
            } else if rule == &json!([protocol(p), ingress, port, ret])
                || rule == &json!([ingress, protocol(p), port, ret])
            {
                check(row.ipv4[i].is_none())?;
                row.ipv4[i] = Some(Scope::Dns);
                recognized = true;
            }
        }
        check(recognized)?;
        prefix += 1;
    }
    Some(prefix)
}
fn parse(bytes: &[u8]) -> Option<BTreeMap<String, Returns>> {
    let c = chains(bytes)?;
    hooks(&c)?;
    let mut results = BTreeMap::new();
    collect(c.get("PSW2_DNS")?, true, &mut results)?;
    let m = c.get("PSW2_MANGLE")?;
    let early = |set| json!([payload("ip","daddr",json!(set)),{"return":null}]);
    let reply =
        json!([{"match":{"op":"==","left":{"ct":{"key":"direction"}},"right":1}},{"return":null}]);
    check(m.starts_with(&[early("@psw2_vps"), reply, early("@psw2_wan")]))?;
    let count = collect(&m[3..], false, &mut results)?;
    if results.values().any(|r| r.observed() == Some(Scope::Dns)) {
        defaults(&m[3 + count..], c.get("PSW2_RULE")?)?;
    }
    Some(results)
}

// A port-53 prefix alone does not exclude subsequent blanket returns.
// Only recognize the pinned release's remaining IPv4 processing, including
// the chain reached before each terminal return. This is a structure check,
// never proof of a functioning proxy or of actual packet delivery.
fn defaults(tail: &[Value], mark: &[Value]) -> Option<()> {
    let port = tail.get(4)?.get(2)?["tproxy"]["port"].as_u64()?;
    check((1..=65535).contains(&port))?;
    let meta = json!({"meta":{"key":"mark"}});
    let ct = json!({"ct":{"key":"mark"}});
    let marked = json!({"match":{"op":"==","left":meta,"right":1342199602}});
    let set = json!({"mangle":{"key":meta,"value":1342199602}});
    check(
        mark == [
            json!([{"mangle":{"key":meta,"value":ct}}]),
            json!([marked,{"return":null}]),
            json!([
                {"match":{"op":"==","left":{"&":[{"payload":{"protocol":"tcp","field":"flags"}},{"|":[1,2,4,16]}]},"right":2}},
                set
            ]),
            json!([
                {"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":17}},
                {"match":{"op":"==","left":{"ct":{"key":"state"}},"right":{"set":[4,8]}}},
                set
            ]),
            json!([{"mangle":{"key":ct,"value":meta}}]),
        ],
    )?;
    let accept = |p, proto| json!([protocol(p),payload(proto,"dport",json!(53)),{"accept":null}]);
    let mut expected = vec![accept(17, "udp"), accept(6, "tcp")];
    let fake = payload(
        "ip",
        "daddr",
        json!({"prefix":{"addr":"198.18.0.0","len":16}}),
    );
    let jump = json!({"jump":{"target":"PSW2_RULE"}});
    for p in [6, 17] {
        expected.extend([
            json!([protocol(p), fake, jump]),
            json!([protocol(p), jump]),
            json!([protocol(p),marked,{"tproxy":{"family":"ip","port":port}}]),
            json!([protocol(p),{"return":null}]),
        ]);
    }
    check(tail == expected)
}

type BridgeScopes = Vec<(String, bool)>;

/// Private source identity for adoption. Preserve rule order, handles and
/// every match and verdict. Only observed traffic counts may advance.
pub(super) fn evidence(bytes: &[u8]) -> Option<(BridgeScopes, Vec<u8>)> {
    let parsed = parse(bytes)?;
    let mut ordered = Vec::new();
    for (name, row) in parsed {
        check(!row.interleaved)?;
        ordered.push((
            row.first[0]?,
            row.first[1]?,
            name,
            row.observed()? == Scope::Full,
        ));
    }
    ordered.sort_unstable();
    check(ordered.windows(2).all(|p| p[0].1 < p[1].1))?;
    let mut rows = crate::firewall::decode(bytes).ok()?;
    for row in &mut rows {
        if let Some(rule) = row.get_mut("rule") {
            for e in rule["expr"].as_array_mut()? {
                if let Some(counter) = e.get_mut("counter") {
                    *counter = Value::Null;
                }
            }
        }
    }
    let pairs = ordered
        .into_iter()
        .map(|(_, _, name, full)| (name, full))
        .collect();
    Some((pairs, serde_json::to_vec(&rows).ok()?))
}
