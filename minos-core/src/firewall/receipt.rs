use super::{decode, Error, Result};
use crate::topology::Evidence;
use crate::transit::{Nft, Plan, Policy};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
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
/// and complete stdout with empty stderr through EOF. Never accept
/// user-supplied echoes or inventory.
pub trait Controller {
    fn check(&mut self, batch: &str) -> Result<()>;
    fn commit(&mut self, batch: &str) -> Result<Vec<u8>>;
    fn readback(&mut self) -> Result<Vec<u8>>;
}

#[derive(Debug)]
pub(crate) struct Seal {
    batch: [u8; 32],
    previous_guard: Option<bool>,
    routing: Option<[u8; 32]>,
    epoch: Option<Arc<()>>,
    clear_mask: u32,
    guard: Vec<Value>,
    egress: Vec<Value>,
}
fn routing_digest(rpdb: &[Vec<String>], undo: &[Vec<String>]) -> [u8; 32] {
    let mut hash = Sha256::new();
    serde_json::to_writer(&mut hash, &(rpdb, undo)).expect("infallible fingerprint");
    hash.finalize().into()
}
impl Seal {
    pub(crate) fn new(
        p: &Policy,
        batch: &str,
        pins: &crate::transit::Bindings,
        previous: &Nft,
        rpdb: &[Vec<String>],
        undo: &[Vec<String>],
    ) -> Self {
        let mut guard = Vec::new();
        let mut egress = Vec::new();
        if p.kill_switch {
            let trusted = json!({"match":{"op":"!=","left":{"&":[{"meta":{"key":"mark"}},p.trusted]},"right":0}});
            if pins.epoch.is_some() {
                for name in pins.trusted_outputs(p) {
                    guard.push(json!([
                        {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":name}},
                        {"match":{"op":"==","left":{"meta":{"key":"iif"}},"right":name}},
                        {"match":{"op":"==","left":{"meta":{"key":"iifgroup"}},"right":pins.group(name)}},
                        {"goto":{"target":"egress"}}
                    ]));
                    egress.push(json!([
                        {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":name}},
                        {"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":name}},
                        {"match":{"op":"==","left":{"meta":{"key":"oifgroup"}},"right":pins.group(name)}},
                        trusted,{"accept":null}
                    ]));
                }
            } else {
                guard.push(json!([trusted,{"accept":null}]));
            }
            for l in &p.internal {
                let protocol = if l.network.is_ipv4() { "ip" } else { "ip6" };
                let dest = if matches!((protocol, l.prefix), ("ip", 32) | ("ip6", 128)) {
                    json!(l.network)
                } else {
                    json!({"prefix":{"addr":l.network,"len":l.prefix}})
                };
                let mut rule = json!([
                    {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":l.dev}},
                    {"match":{"op":"==","left":{"payload":{"protocol":protocol,"field":"daddr"}},"right":dest}},
                    {"accept":null}
                ]);
                if pins.epoch.is_some() {
                    rule.as_array_mut().unwrap().insert(
                        1,
                        json!({"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":l.dev}}),
                    );
                    rule.as_array_mut().unwrap().insert(
                        2,
                        json!({"match":{"op":"==","left":{"meta":{"key":"oifgroup"}},"right":pins.group(&l.dev)}}),
                    );
                    egress.push(rule);
                } else {
                    guard.push(rule);
                }
            }
        }
        Self {
            routing: pins.epoch.as_ref().map(|_| routing_digest(rpdb, undo)),
            previous_guard: match previous {
                Nft::OwnedGuarded => Some(true),
                Nft::Owned => Some(false),
                _ => None,
            },
            epoch: pins.epoch.clone(),
            clear_mask: p.clear_owned(u32::MAX),
            batch: Sha256::digest(batch).into(),
            guard,
            egress,
        }
    }
}

/// A fingerprint, not a MAC. Save only in controller-private storage.
/// Never reuse a generation ID or trust a receipt across namespace teardown.
pub struct Receipt([u8; 32], Option<Arc<()>>);
/// Trusted controller holding the exclusive lock in the pinned namespace.
/// Check the independent forwarding barrier for both families. Maintain
/// it continuously through retirement and subsequent reconciliation.
pub trait RetirementController: Controller {
    fn verify_independent_barrier(&mut self) -> Result<()>;
}

impl Receipt {
    /// Offline controller fixtures only. Like install, with a second private fingerprint for retirement only.
    /// Hold the controller lock across the entire installation and storage.
    pub fn install_with_retirement(
        plan: &Plan,
        scope: Scope,
        controller: &mut impl Controller,
    ) -> Result<(Self, [u8; 32])> {
        require(plan.seal.epoch.is_none())?;
        let receipt = Self::commit(plan, scope, controller, || Ok(()))?;
        receipt.capture(scope, controller)
    }
    fn capture(self, scope: Scope, controller: &mut impl Controller) -> Result<(Self, [u8; 32])> {
        let receipt = self;
        let before = super::wire::read(scope, &receipt.bytes())?;
        let list = controller.readback()?;
        Self::reopen(&receipt.0, scope, &list)?;
        let after = super::wire::read(scope, &receipt.bytes())?;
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

    /// Offline controller fixtures only. Production requires install_pinned.
    pub fn install(plan: &Plan, scope: Scope, controller: &mut impl Controller) -> Result<Self> {
        require(plan.seal.epoch.is_none())?;
        let receipt = Self::commit(plan, scope, controller, || Ok(()))?;
        Self::reopen(&receipt.0, scope, &controller.readback()?)?;
        Ok(receipt)
    }
    /// Before changing routing under the RPDB journal gates, verify the
    /// exact commands, old guard, current lifetime and nft dry run.
    pub fn check_pinned(
        plan: &Plan,
        scope: Scope,
        controller: &mut impl Controller,
        evidence: &mut Evidence,
        previous: Option<(&Receipt, Scope)>,
    ) -> Result<()> {
        Self::previous(plan, scope, controller, evidence, previous)?;
        Self::dry_run(plan, scope, controller, previous, Self::verify_consumers)?;
        evidence
            .authorize(plan.seal.epoch.as_ref().ok_or(Invalid)?)
            .map_err(|_| Error::Changed)
    }
    fn dry_run(
        plan: &Plan,
        scope: Scope,
        controller: &mut impl Controller,
        previous: Option<(&Receipt, Scope)>,
        verify: impl FnOnce(&Plan, Option<(&Receipt, Scope)>) -> Result<()>,
    ) -> Result<()> {
        let (tagged, _) = Self::transaction(plan, scope)?;
        verify(plan, previous)?;
        controller.check(&tagged)
    }
    // Read-only checks immediately before one journalled route write. The
    // postflight resamples kernel state, netifd, offload and external owners
    // after the last read. A dry run alone cannot authorize any mutation.
    pub(crate) fn route_postflight<'a>(
        plan: &Plan,
        scope: Scope,
        controller: &mut impl Controller,
        evidence: &'a mut Evidence,
        previous: Option<(&Receipt, Scope)>,
    ) -> std::io::Result<crate::topology::Postflight<'a>> {
        Self::route_postflight_with(
            plan,
            scope,
            controller,
            evidence,
            previous,
            Self::verify_consumers,
        )
    }
    fn route_postflight_with<'a>(
        plan: &Plan,
        scope: Scope,
        controller: &mut impl Controller,
        evidence: &'a mut Evidence,
        previous: Option<(&Receipt, Scope)>,
        verify: impl FnOnce(&Plan, Option<(&Receipt, Scope)>) -> Result<()>,
    ) -> std::io::Result<crate::topology::Postflight<'a>> {
        let fail = |_| std::io::ErrorKind::InvalidData;
        let epoch = plan
            .seal
            .epoch
            .as_ref()
            .ok_or(std::io::ErrorKind::InvalidData)?;
        let (_, checked) = evidence.inspect(epoch, |read| {
            Self::inspect_previous(plan, scope, controller, previous, |old| {
                read.check(old).map_err(|_| Error::Changed)
            })
            .map_err(fail)?;
            Self::dry_run(plan, scope, controller, previous, verify).map_err(fail)?;
            Ok(())
        })?;
        Ok(checked)
    }
    fn verify_consumers(plan: &Plan, previous: Option<(&Receipt, Scope)>) -> Result<()> {
        crate::topology::groups::consumers(!plan.seal.clear_mask, previous.map(|(r, s)| (&r.0, s)))
            .map_err(|_| Error::Conflict)
    }
    fn previous(
        plan: &Plan,
        scope: Scope,
        controller: &mut impl Controller,
        evidence: &mut Evidence,
        previous: Option<(&Receipt, Scope)>,
    ) -> Result<()> {
        Self::inspect_previous(plan, scope, controller, previous, |epoch| {
            evidence.authorize(epoch).map_err(|_| Error::Changed)
        })
    }
    fn inspect_previous(
        plan: &Plan,
        scope: Scope,
        controller: &mut impl Controller,
        previous: Option<(&Receipt, Scope)>,
        mut verify: impl FnMut(&Arc<()>) -> Result<()>,
    ) -> Result<()> {
        let epoch = plan.seal.epoch.as_ref().ok_or(Invalid)?;
        require(plan.seal.previous_guard.is_some() == previous.is_some())?;
        verify(epoch)?;
        if let Some((old, old_scope)) = previous {
            require(old_scope.generation != scope.generation && old_scope.boot == scope.boot)?;
            let state = Self::reopen(&old.0, old_scope, &controller.readback()?)?;
            verify(old.1.as_ref().ok_or(Invalid)?)?;
            require(plan.seal.previous_guard == Some(matches!(state, Nft::OwnedGuarded)))?;
        }
        Ok(())
    }
    /// Production only. Supply the previous receipt for replacement, or
    /// establish absence under lock. Also verify both foreign inventories,
    /// RPDB barriers and attestations independently under that lock.
    /// An error can follow a successful kernel commit. Retain the independent
    /// barrier and re-inventory before recovery. Never assume rollback.
    pub fn install_pinned(
        plan: &Plan,
        scope: Scope,
        controller: &mut impl Controller,
        evidence: &mut Evidence,
        previous: Option<(&Receipt, Scope)>,
    ) -> Result<(Self, [u8; 32])> {
        Self::previous(plan, scope, controller, evidence, previous)?;
        let epoch = plan.seal.epoch.as_ref().ok_or(Invalid)?;
        Self::verify_consumers(plan, previous)?;
        let receipt = Self::commit(plan, scope, controller, || {
            Self::verify_consumers(plan, previous)?;
            evidence.authorize(epoch).map_err(|_| Error::Changed)
        })?;
        let installed = receipt.capture(scope, controller)?;
        Self::verify_consumers(plan, Some((&installed.0, scope)))?;
        evidence.authorize(epoch).map_err(|_| Error::Changed)?;
        Ok(installed)
    }
    /// Only valid inside Admission::inspect, which must succeed before
    /// any result can be used. No public receipt or reusable stamp escapes.
    pub(crate) fn inspect_live(
        &self,
        scope: Scope,
        policy: &Policy,
        first: &[u8],
        read: &mut crate::topology::Inspection<'_>,
        after_routes: impl FnOnce() -> std::io::Result<Vec<u8>>,
    ) -> std::io::Result<Nft> {
        let epoch = self.1.as_ref().ok_or(std::io::ErrorKind::InvalidData)?;
        read.check(epoch)?;
        let second = after_routes()?;
        // assess verifies the installed receipt independently in both
        // complete rulesets, including table handles and exact scope.
        let state = super::assess(policy, Some((&self.0, scope)), first, &second)
            .map_err(|_| std::io::ErrorKind::InvalidData)?;
        read.check(epoch)?;
        Ok(state)
    }
    /// Require the original live subscription even when JSON looks identical.
    pub fn reopen_pinned(&self, scope: Scope, list: &[u8], evidence: &mut Evidence) -> Result<Nft> {
        let state = Self::reopen(&self.0, scope, list)?;
        evidence
            .authorize(self.1.as_ref().ok_or(Invalid)?)
            .map_err(|_| Error::Changed)?;
        Ok(state)
    }
    /// Keep the active fingerprint internal and bound to the installation epoch.
    pub(super) fn pinned_digest(&self, evidence: &mut Evidence) -> Result<&[u8; 32]> {
        evidence
            .authorize(self.1.as_ref().ok_or(Invalid)?)
            .map_err(|_| Error::Changed)?;
        Ok(&self.0)
    }
    /// Fresh foreign inventory with the in-memory active fingerprint.
    pub fn observe_pinned(
        &self,
        scope: Scope,
        policy: &Policy,
        evidence: &mut Evidence,
    ) -> Result<Nft> {
        let state = super::observe(policy, Some((&self.0, scope)))?;
        evidence
            .authorize(self.1.as_ref().ok_or(Invalid)?)
            .map_err(|_| Error::Changed)?;
        Ok(state)
    }
    fn transaction(plan: &Plan, scope: Scope) -> Result<(String, String)> {
        let b = &plan.nft_batch;
        if scope.boot == [0; 16]
            || scope.generation == 0
            || b.len() > 1024 * 1024
            || plan
                .seal
                .routing
                .is_some_and(|expected| expected != routing_digest(&plan.rpdb, &plan.undo))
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
        Ok((tagged, marker))
    }
    fn commit(
        plan: &Plan,
        scope: Scope,
        controller: &mut impl Controller,
        authorize: impl FnOnce() -> Result<()>,
    ) -> Result<Self> {
        let (tagged, marker) = Self::transaction(plan, scope)?;
        controller.check(&tagged)?;
        authorize()?;
        let echo = Snapshot::parse(&controller.commit(&tagged)?, true)?;
        require(echo.comment == marker)?;
        echo.check(plan)?;
        let receipt = Self(echo.digest(scope), plan.seal.epoch.clone());
        Ok(receipt)
    }
    /// For pinned installations export only the retirement identity.
    /// The active fingerprint must never authorize a restarted controller.
    pub fn bytes(&self) -> [u8; 32] {
        if self.1.is_some() {
            return Sha256::new()
                .chain_update(b"minos/retirement/v1")
                .chain_update(self.0)
                .finalize()
                .into();
        }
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
                "rule" => {
                    let count = counts.get_mut(chain).ok_or(Invalid)?;
                    if plan.seal.epoch.is_some() {
                        let rule = self
                            .chains
                            .get(chain)
                            .and_then(|c| c.rules.get(*count))
                            .ok_or(Invalid)?;
                        check_interfaces(words.collect(), &rule["expr"])?;
                    }
                    *count += 1;
                }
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
        for (name, expected) in [("guard", &plan.seal.guard), ("egress", &plan.seal.egress)] {
            let chain = self.chains.get(name);
            require(chain.is_some() != expected.is_empty())?;
            if let Some(c) = chain {
                require(c.rules.iter().map(|r| &r["expr"]).eq(expected))?;
            }
        }
        Ok(())
    }
}

// Compare every interface comparison in order against the sealed compiler
// line. For index operands nft must echo the resolved primary name. Numeric
// fallbacks and alternative names never establish active authority.
fn check_interfaces(words: Vec<&str>, expr: &Value) -> Result<()> {
    let mut expected = Vec::new();
    for (i, &key) in words.iter().enumerate() {
        if !matches!(
            key,
            "iif" | "oif" | "iifname" | "oifname" | "iifgroup" | "oifgroup"
        ) {
            continue;
        }
        let left = if i >= 2 && words[i - 2..i] == ["fib", "daddr"] {
            json!({"fib":{"result":key,"flags":["daddr"]}})
        } else {
            json!({"meta":{"key":key}})
        };
        let neg = words.get(i + 1) == Some(&"!=");
        let right = words
            .get(i + 1 + usize::from(neg))
            .ok_or(Invalid)?
            .trim_matches('"');
        let right = if key.ends_with("group") {
            json!(right.parse::<u32>().map_err(|_| Invalid)?)
        } else {
            json!(right)
        };
        let op = if neg { "!=" } else { "==" };
        expected.push(json!({"match":{"left":left,"right":right,"op":op}}));
    }
    let actual = expr.as_array().ok_or(Invalid)?.iter().filter(|v| {
        let l = &v["match"]["left"];
        [&l["meta"]["key"], &l["fib"]["result"]].iter().any(|k| {
            matches!(
                k.as_str(),
                Some("iif" | "oif" | "iifname" | "oifname" | "iifgroup" | "oifgroup")
            )
        })
    });
    require(actual.eq(&expected))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transit::{acl::Ordered, Bindings, Inventory};

    #[test]
    fn missing_or_changed_group_rejected() {
        for key in ["iifgroup", "oifgroup"] {
            let rule = ["meta", key, "123"];
            assert!(check_interfaces(rule.to_vec(), &json!([])).is_err());
            for group in [0, 122, 123] {
                let expr =
                    json!([{"match":{"op":"==","left":{"meta":{"key": key}},"right": group}}]);
                assert_eq!(check_interfaces(rule.to_vec(), &expr).is_ok(), group == 123);
            }
        }
    }

    #[test]
    fn live_views_each_require_the_exact_table_and_matching_foreign_rules() {
        let listing = json!({"nftables":[
            {"metainfo":{"version":"1.1.3","release_name":"lab","json_schema_version":1}},
            {"table":{"family":"inet","name":"minos","handle":1,"comment":format!("minos-{}", "1".repeat(64))}},
            {"chain":{"family":"inet","table":"minos","name":"pre","handle":1,"type":"filter","hook":"prerouting","prio":-150,"policy":"accept"}},
            {"rule":{"family":"inet","table":"minos","chain":"pre","handle":2,"expr":[
                {"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"lo"}},
                {"mangle":{"key":{"meta":{"key":"mark"}},"value":{"&":[{"meta":{"key":"mark"}},4177526783u32]}}}
            ]}}
        ]});
        let scope = Scope {
            boot: [1; 16],
            generation: 1,
        };
        let digest = Snapshot::parse(listing.to_string().as_bytes(), false)
            .unwrap()
            .digest(scope);
        let mut full = listing;
        full["nftables"]
            .as_array_mut()
            .unwrap()
            .push(json!({"table":{"family":"inet","name":"fw4","handle":4}}));
        let check = |first: &Value, second: &Value| {
            let (mut e, _sock, epoch) = Evidence::controlled_watch(Default::default());
            let receipt = Receipt(digest, Some(epoch.clone()));
            e.inspect(&epoch, |r| {
                receipt.inspect_live(
                    scope,
                    &Policy::default(),
                    first.to_string().as_bytes(),
                    r,
                    || Ok(second.to_string().into_bytes()),
                )
            })
            .is_ok()
        };
        assert!(check(&full, &full));
        for (index, key) in [(1usize, "table"), (3, "rule"), (4, "table")] {
            let mut changed = full.clone();
            changed["nftables"][index][key]["handle"] = json!(12);
            assert!(!check(&full, &changed));
            assert!(!check(&changed, &full));
        }
    }

    #[test]
    fn route_postflight_rescans_after_dry_run_and_before_another_write() {
        use std::{
            os::unix::net::UnixDatagram,
            sync::atomic::{AtomicBool, Ordering},
        };
        struct DryRun {
            events: UnixDatagram,
            forwarding: Arc<AtomicBool>,
            change: u8,
            checked: bool,
        }
        impl Controller for DryRun {
            fn check(&mut self, _: &str) -> Result<()> {
                self.checked = true;
                match self.change {
                    1 => {
                        self.events.send(&[1]).unwrap();
                    }
                    2 => self.forwarding.store(true, Ordering::SeqCst),
                    _ => {}
                }
                Ok(())
            }
            fn commit(&mut self, _: &str) -> Result<Vec<u8>> {
                panic!("read only")
            }
            fn readback(&mut self) -> Result<Vec<u8>> {
                panic!("no predecessor")
            }
        }
        for change in 0..=2 {
            let forwarding = Arc::new(AtomicBool::new(false));
            let (mut live, events, epoch) = Evidence::controlled_watch(forwarding.clone());
            let mut probe = DryRun {
                events,
                forwarding,
                change,
                checked: false,
            };
            let (plan, scope) = plan_for(epoch);
            let result = Receipt::route_postflight_with(
                &plan,
                scope,
                &mut probe,
                &mut live,
                None,
                |_, _| Ok(()),
            );
            assert!(probe.checked);
            if change == 0 {
                let mut permit = result.unwrap();
                permit.check().unwrap();
                probe.events.send(&[1]).unwrap();
                assert!(permit.check().is_err());
            } else {
                assert!(result.is_err());
                assert!(live.check().is_err());
            }
        }
    }

    fn plan_for(epoch: Arc<()>) -> (Plan, Scope) {
        let bindings = Bindings::live(
            epoch,
            BTreeMap::from([("lo".to_owned(), 1)]),
            BTreeMap::new(),
        );
        let ordered = Ordered {
            rules: vec![],
            l2: vec![],
        };
        let plan = bindings
            .compile_inner(
                &Policy::default(),
                &Inventory::default(),
                None,
                Some(&ordered),
                None,
            )
            .unwrap();
        let scope = Scope {
            boot: [1; 16],
            generation: 1,
        };
        (plan, scope)
    }
    #[test]
    fn modified_routing_commands_cannot_pass_preflight() {
        let (mut plan, scope) = plan_for(Arc::new(()));
        Receipt::transaction(&plan, scope).unwrap();
        let original = plan.rpdb[0][3].clone();
        plan.rpdb[0][3] = "del".into();
        assert!(Receipt::transaction(&plan, scope).is_err());
        plan.rpdb[0][3] = original;
        let undo = plan.undo.pop().unwrap();
        assert!(Receipt::transaction(&plan, scope).is_err());
        plan.undo.push(undo);
        plan.rpdb.reverse();
        assert!(Receipt::transaction(&plan, scope).is_err());
    }
}
