use super::{decode, Error, Result};
use crate::transit::{Nft, Plan, Policy};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use Error::Invalid;

#[derive(Clone, Copy)]
pub struct Scope {
    pub boot: [u8; 16],
    pub generation: u64,
}

/// Trusted controller boundary. Under exclusive ownership, with the old
/// generation freshly verified (or absence established), execute exactly
/// these bytes with fixed nft -cnj -f - and nft -nje -f -, then independently
/// nft -nj list table inet minos. Require successful exit, bounded runtime
/// and complete stdout. Never accept user-supplied echoes or inventory.
pub trait Controller {
    fn check(&mut self, batch: &str) -> Result<()>;
    fn commit(&mut self, batch: &str) -> Result<Vec<u8>>;
    fn readback(&mut self) -> Result<Vec<u8>>;
}

#[derive(Debug)]
pub(crate) struct Seal {
    batch: [u8; 32],
    clear_mask: u32,
    guard: Vec<Value>,
}
impl Seal {
    pub(crate) fn new(p: &Policy, batch: &str) -> Self {
        let mut guard = Vec::new();
        if p.kill_switch {
            guard.push(json!([{"match":{"op":"!=","left":{"&":[{"meta":{"key":"mark"}},p.trusted]},"right":0}},{"accept":null}]));
            for l in &p.internal {
                let protocol = if l.network.is_ipv4() { "ip" } else { "ip6" };
                let dest = if matches!((protocol, l.prefix), ("ip", 32) | ("ip6", 128)) {
                    json!(l.network)
                } else {
                    json!({"prefix":{"addr":l.network,"len":l.prefix}})
                };
                guard.push(json!([
                    {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":l.dev}},
                    {"match":{"op":"==","left":{"payload":{"protocol":protocol,"field":"daddr"}},"right":dest}},
                    {"accept":null}
                ]));
            }
        }
        Self {
            clear_mask: p.clear_owned(u32::MAX),
            batch: Sha256::digest(batch).into(),
            guard,
        }
    }
}

/// A fingerprint, not a MAC. Save only in controller-private storage.
/// Never reuse a generation ID or trust a receipt across namespace teardown.
pub struct Receipt([u8; 32]);
/// Trusted controller holding the exclusive lock in the pinned namespace.
/// Check the independent forwarding barrier for both families. Maintain
/// it continuously through retirement and subsequent reconciliation.
pub trait RetirementController: Controller {
    fn verify_independent_barrier(&mut self) -> Result<()>;
}

impl Receipt {
    /// Like install, with a second private fingerprint for retirement only.
    /// Hold the controller lock across the entire installation and storage.
    pub fn install_with_retirement(
        plan: &Plan,
        scope: Scope,
        controller: &mut impl Controller,
    ) -> Result<(Self, [u8; 32])> {
        let receipt = Self::commit(plan, scope, controller)?;
        let before = super::wire::read(scope, &receipt.0)?;
        let list = controller.readback()?;
        Self::reopen(&receipt.0, scope, &list)?;
        let after = super::wire::read(scope, &receipt.0)?;
        if before != after {
            return Err(Error::Changed);
        }
        let current = Snapshot::parse(&list, false)?;
        require(current.table == after.table && current.chains.len() == after.chains.len())?;
        for (name, c) in current.chains {
            let (id, rules) = after
                .chains
                .get(format!("{name}\0").as_bytes())
                .ok_or(Invalid)?;
            require(
                c.definition["handle"] == *id
                    && c.rules
                        .iter()
                        .map(|r| r["handle"].as_u64())
                        .eq(rules.iter().copied().map(Some)),
            )?;
        }
        Ok((receipt, after.digest))
    }

    /// Check only immediately before retiring an independently known stale
    /// generation under continuous lock. Never use to reopen active service,
    /// remove the independent barrier, or bypass foreign inventory checks.
    pub fn verify_retirement(
        proof: &[u8; 32],
        saved: &[u8; 32],
        scope: Scope,
        controller: &mut impl RetirementController,
    ) -> Result<()> {
        controller.verify_independent_barrier()?;
        if super::wire::read(scope, saved)?.digest != *proof {
            return Err(Error::Changed);
        }
        controller.verify_independent_barrier()
    }

    pub fn install(plan: &Plan, scope: Scope, controller: &mut impl Controller) -> Result<Self> {
        let receipt = Self::commit(plan, scope, controller)?;
        Self::reopen(&receipt.0, scope, &controller.readback()?)?;
        Ok(receipt)
    }
    fn commit(plan: &Plan, scope: Scope, controller: &mut impl Controller) -> Result<Self> {
        let b = &plan.nft_batch;
        if scope.boot == [0; 16]
            || scope.generation == 0
            || b.len() > 1024 * 1024
            || plan.seal.batch != <[u8; 32]>::from(Sha256::digest(b))
        {
            return Err(Invalid);
        }
        // Bind both kernel outputs to these compiler bytes and this scope.
        // This public marker detects stale captures. It cannot authenticate
        // a dishonest writer, so exclusive control remains essential.
        let mut hash = Sha256::new();
        hash.update(b"minos/transaction/v1");
        hash.update(scope.boot);
        hash.update(scope.generation.to_be_bytes());
        hash.update(plan.seal.batch);
        let marker = format!("minos-{:x}", hash.finalize());
        let tagged = b.replacen(
            "create table inet minos\n",
            &format!("create table inet minos {{ comment \"{marker}\"; }}\n"),
            1,
        );
        require(tagged != *b && tagged.len() <= 1024 * 1024)?;
        controller.check(&tagged)?;
        let echo = Snapshot::parse(&controller.commit(&tagged)?, true)?;
        require(echo.comment == marker)?;
        echo.check(plan)?;
        let receipt = Self(echo.digest(scope));
        Ok(receipt)
    }
    pub fn bytes(&self) -> [u8; 32] {
        self.0
    }

    /// Supply the independently established active scope, never fields
    /// taken from the snapshot being checked. Recheck before any transition.
    pub fn reopen(saved: &[u8; 32], scope: Scope, list: &[u8]) -> Result<Nft> {
        Self::verified(saved, scope, list).map(|(state, _)| state)
    }
    pub(super) fn verified(saved: &[u8; 32], scope: Scope, list: &[u8]) -> Result<(Nft, u32)> {
        let current = Snapshot::parse(list, false)?;
        if *saved != current.digest(scope) {
            return Err(Error::Changed);
        }
        // Installation verified this exact first statement against the sealed
        // compiler mask. Only extract it after matching the complete digest.
        let first = current
            .chains
            .get("pre")
            .and_then(|c| c.rules.first())
            .ok_or(Invalid)?;
        let clear = first
            .pointer("/expr/1/mangle/value/&/1")
            .and_then(Value::as_u64)
            .and_then(|x| u32::try_from(x).ok())
            .ok_or(Invalid)?;
        require((!clear).count_ones() == 3)?;
        Ok((
            if current.chains.contains_key("guard") {
                Nft::OwnedGuarded
            } else {
                Nft::Owned
            },
            !clear,
        ))
    }
}

// Sort chains only. Hash every handle and statement including set order.
// A changed rendering can cause conservative rejection.
#[derive(Serialize)]
struct Snapshot {
    table: u64,
    comment: String,
    chains: BTreeMap<String, Chain>,
}
#[derive(Serialize)]
struct Chain {
    definition: Value,
    rules: Vec<Value>,
}

pub(super) fn require(valid: bool) -> Result<()> {
    valid.then_some(()).ok_or(Invalid)
}
pub(super) fn fields(v: &Value, keys: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|o| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)))
}
pub(super) fn single(v: &Value) -> Result<(&str, &Value)> {
    let obj = v.as_object().ok_or(Invalid)?;
    require(obj.len() == 1)?;
    let (k, v) = obj.iter().next().ok_or(Invalid)?;
    Ok((k, v))
}
pub(super) fn name(v: &Value) -> Result<&str> {
    v.as_str()
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .ok_or(Invalid)
}

impl Snapshot {
    fn digest(&self, scope: Scope) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"minos/inet/v1");
        hash.update(scope.boot);
        hash.update(scope.generation.to_be_bytes());
        serde_json::to_writer(&mut hash, self).expect("infallible fingerprint");
        hash.finalize().into()
    }
    fn parse(bytes: &[u8], echo: bool) -> Result<Self> {
        let mut entries = decode(bytes)?.into_iter();
        if !echo {
            let meta = entries.next().ok_or(Invalid)?;
            let m = &meta["metainfo"];
            require(
                fields(&meta, &["metainfo"])
                    && fields(m, &["version", "release_name", "json_schema_version"])
                    && m["json_schema_version"] == 1
                    && m["version"].is_string()
                    && m["release_name"].is_string(),
            )?;
        }
        let mut chains = BTreeMap::new();
        let mut ids = BTreeSet::new();
        let mut table = 0;
        let mut comment = String::new();
        for entry in entries {
            let object = if echo {
                let (action, body) = single(&entry)?;
                require(action == if table == 0 { "create" } else { "add" })?;
                body
            } else {
                &entry
            };
            let (kind, v) = single(object)?;
            let id = v["handle"].as_u64().ok_or(Invalid)?;
            require(id > 0 && v["family"] == "inet")?;
            if table == 0 {
                require(
                    kind == "table"
                        && fields(v, &["family", "name", "handle", "comment"])
                        && v["name"] == "minos",
                )?;
                let tag = v["comment"].as_str().ok_or(Invalid)?;
                let hex = tag.strip_prefix("minos-").ok_or(Invalid)?;
                require(
                    hex.len() == 64 && hex.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f')),
                )?;
                comment = tag.to_owned();
                table = id;
                continue;
            }
            require(v["table"] == "minos" && ids.insert(id))?;
            match kind {
                "chain" => {
                    let n = name(&v["name"])?;
                    require(
                        fields(v, &["family", "name", "table", "handle"])
                            || fields(
                                v,
                                &[
                                    "family", "name", "table", "handle", "type", "hook", "prio",
                                    "policy",
                                ],
                            ),
                    )?;
                    require(
                        chains
                            .insert(
                                n.to_owned(),
                                Chain {
                                    definition: v.clone(),
                                    rules: vec![],
                                },
                            )
                            .is_none(),
                    )?;
                }
                "rule" => {
                    require(fields(v, &["family", "table", "chain", "handle", "expr"]))?;
                    let expr = v["expr"].as_array().ok_or(Invalid)?;
                    require(!expr.is_empty() && expr.iter().all(statement))?;
                    chains
                        .get_mut(name(&v["chain"])?)
                        .ok_or(Invalid)?
                        .rules
                        .push(v.clone());
                }
                _ => return Err(Invalid),
            }
        }
        require(table > 0 && !chains.is_empty())?;
        Ok(Self {
            table,
            comment,
            chains,
        })
    }

    fn check(&self, plan: &Plan) -> Result<()> {
        // The compiler emits one command per line. Never infer the rule
        // count from the echo itself. nft omits the replacement delete.
        let mut counts = BTreeMap::new();
        for line in plan.nft_batch.lines() {
            let mut words = line.split_ascii_whitespace();
            if words.next() != Some("add") {
                continue;
            }
            let kind = words.next().ok_or(Invalid)?;
            let chain = words.nth(2).ok_or(Invalid)?;
            match kind {
                "chain" => require(counts.insert(chain, 0usize).is_none())?,
                "rule" => *counts.get_mut(chain).ok_or(Invalid)? += 1,
                _ => return Err(Invalid),
            }
        }
        require(counts.len() == self.chains.len())?;
        for (n, count) in counts {
            let c = self.chains.get(n).ok_or(Invalid)?;
            require(c.rules.len() == count)?;
            let d = &c.definition;
            let (ty, hook, prio, policy) = match n {
                "guard" => ("filter", "forward", -150, "drop"),
                "pre" => ("filter", "prerouting", -150, "accept"),
                "dns_check" => ("filter", "prerouting", -90, "accept"),
                "dns_nat" => ("nat", "prerouting", -110, "accept"),
                "out" => ("route", "output", -150, "accept"),
                "private" => ("filter", "input", -150, "accept"),
                _ => {
                    require(d.get("hook").is_none())?;
                    continue;
                }
            };
            require(
                d["type"] == ty && d["hook"] == hook && d["prio"] == prio && d["policy"] == policy,
            )?;
        }
        let clear = self
            .chains
            .get("pre")
            .and_then(|c| c.rules.first())
            .ok_or(Invalid)?;
        require(
            clear["expr"]
                == json!([
                    {"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"lo"}},
                    {"mangle":{"key":{"meta":{"key":"mark"}},"value":{"&":[{"meta":{"key":"mark"}},plan.seal.clear_mask]}}}
                ]),
        )?;
        let guard = self.chains.get("guard");
        require(guard.is_some() != plan.seal.guard.is_empty())?;
        if let Some(c) = guard {
            require(c.rules.iter().map(|r| &r["expr"]).eq(&plan.seal.guard))?;
        }
        Ok(())
    }
}

fn statement(v: &Value) -> bool {
    let Ok((k, b)) = single(v) else { return false };
    match k {
        "accept" | "drop" | "return" => b.is_null(),
        "jump" | "goto" => fields(b, &["target"]) && b["target"].is_string(),
        "match" => {
            fields(b, &["op", "left", "right"])
                && matches!(b["op"].as_str(), Some("==" | "!=" | "in"))
                && operand(&b["left"])
                && operand(&b["right"])
        }
        "mangle" => fields(b, &["key", "value"]) && operand(&b["key"]) && operand(&b["value"]),
        "redirect" | "tproxy" => {
            b["port"].as_u64().is_some_and(|p| (1..=65535).contains(&p))
                && (fields(b, &["port"])
                    || (k == "tproxy"
                        && fields(b, &["port", "addr", "family"])
                        && b["addr"].is_string()
                        && matches!(b["family"].as_str(), Some("ip" | "ip6"))))
        }
        _ => false,
    }
}
fn operand(v: &Value) -> bool {
    if v.is_string() || v.is_number() {
        return true;
    }
    let Ok((k, b)) = single(v) else { return false };
    match k {
        "meta" => fields(b, &["key"]) && b["key"].is_string(),
        "ct" => {
            b["key"].is_string()
                && (fields(b, &["key"])
                    || (b["dir"].is_string()
                        && (fields(b, &["key", "dir"])
                            || (fields(b, &["key", "dir", "family"]) && b["family"].is_string()))))
        }
        "payload" => {
            fields(b, &["protocol", "field"]) && b["protocol"].is_string() && b["field"].is_string()
        }
        "fib" => {
            fields(b, &["result", "flags"])
                && b["result"].is_string()
                && b["flags"]
                    .as_array()
                    .is_some_and(|a| a.iter().all(Value::is_string))
        }
        "prefix" => fields(b, &["addr", "len"]) && b["addr"].is_string() && b["len"].is_u64(),
        "set" | "range" | "&" | "|" => b.as_array().is_some_and(|a| {
            !a.is_empty() && (k == "set" || a.len() == 2) && a.iter().all(operand)
        }),
        _ => false,
    }
}
