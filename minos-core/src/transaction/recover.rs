//! Write-ahead ownership claims only. No subscription survives restart.
//! Even an incumbent must be independently fenced and retired after loss.
//! Callers supply observations *under* continuous exclusion and barriers.
use super::journal::require;
use crate::{
    rpdb,
    store::Store,
    transit::{self, Policy},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{ErrorKind, Result},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Generation {
    pub id: u64,
    pub revision: u64,
    pub policy: Policy,
    pub links: BTreeMap<u32, String>,
    pub owned: Vec<usize>,
    pub groups: BTreeMap<u32, u32>,
    pub proof: Option<Proof>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proof {
    pub receipt: [u8; 32],
    pub wire: [u8; 32],
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub(super) enum Target {
    Incumbent,
    Candidate,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) enum Effect {
    Group { index: u32, group: u32, add: bool },
    Route { index: usize, add: bool },
    Install,
    Retire,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    pub incumbent: Option<Generation>,
    pub candidate: Option<Generation>,
    pub pending: Option<(Target, Effect)>,
    pub degraded: bool,
    last: u64,
    spent: u32,
}

pub(super) enum Outcome {
    // Positive observation of the exact before or after state. Neither a
    // timeout nor an error ACK suffices. Installed only after install_pinned.
    Unchanged,
    Applied,
    Installed(Proof),
}
pub(super) enum Change<'a> {
    Begin {
        policy: Policy,
        revision: u64,
        links: BTreeMap<u32, String>,
        store: Option<&'a Store>,
    },
    Intent(Target, Effect, Option<&'a Store>),
    Observed(Outcome),
    Discard(Target),
    // Caller has independently verified continuous rescue protection.
    RetireBarrier(Target, usize),
    // Caller has verified admission, exact inventory, previous receipt
    // and watch continuity through the transfer. No kernel changes.
    Transfer(Option<&'a Store>),
    Degrade,
    /// Full inventory proves absence under continuous independent protection.
    TableAbsent,
    Activate(Option<&'a Store>),
}

fn invalid() -> std::io::Error {
    ErrorKind::InvalidData.into()
}
impl Generation {
    fn approved(&self, store: Option<&Store>) -> Result<()> {
        require(self.policy.kill_switch || store.is_some_and(|s| s.confirmed_disarm(self.revision)))
    }
    fn barrier(&self, index: usize) -> bool {
        matches!(
            transit::entries(&self.policy).get(index),
            Some((_, transit::Entry::Barrier))
        )
    }
    fn complete(&self) -> bool {
        self.owned.len() == transit::entries(&self.policy).len()
    }
    fn validate(&self) -> Result<()> {
        require(
            self.links.len() <= 1024
                && self.groups.len() <= 256
                && self.id > 0
                && (self.policy.kill_switch || self.revision > 0),
        )?;
        rpdb::Journal::full(&self.policy, &self.links).map_err(|_| invalid())?;
        rpdb::Journal::partial(&self.policy, &self.links, &self.owned).map_err(|_| invalid())?;
        for index in self.groups.keys() {
            require(self.links.get(index).is_some_and(|n| n != "lo"))?;
        }
        Ok(())
    }
}
impl State {
    fn slot(&mut self, t: Target) -> &mut Option<Generation> {
        match t {
            Target::Candidate => &mut self.candidate,
            Target::Incumbent => &mut self.incumbent,
        }
    }
    pub(super) fn get(&self, t: Target) -> Result<&Generation> {
        match t {
            Target::Candidate => &self.candidate,
            Target::Incumbent => &self.incumbent,
        }
        .as_ref()
        .ok_or_else(invalid)
    }
    pub(super) fn validate(&self, high: u32) -> Result<()> {
        require(self.spent <= high)?;
        let mut groups = BTreeSet::new();
        let mut prior = 0;
        let mut tables = 0;
        for g in self.incumbent.iter().chain(&self.candidate) {
            g.validate()?;
            require(g.id > prior && g.id <= self.last)?;
            prior = g.id;
            tables += usize::from(g.proof.is_some());
            for &id in g.groups.values() {
                require(id > 0 && id <= self.spent && groups.insert(id))?;
            }
        }
        require(tables <= 1)?;
        if let (Some(old), Some(new)) = (&self.incumbent, &self.candidate) {
            require(old.groups.keys().all(|i| !new.groups.contains_key(i)))?;
            if let Some((
                _,
                Effect::Group {
                    index, add: true, ..
                },
            )) = self.pending
            {
                require(!old.groups.contains_key(&index))?;
            }
            let common = Self::matching(old, new)?;
            let claimed = |t: Target, g: &Generation| {
                let mut set: BTreeSet<_> = g.owned.iter().copied().collect();
                if let Some((owner, Effect::Route { index, add: true })) = self.pending {
                    if owner == t {
                        set.insert(index);
                    }
                }
                set
            };
            let before = claimed(Target::Incumbent, old);
            let after = claimed(Target::Candidate, new);
            require(
                before
                    .iter()
                    .all(|i| !common.get(i).is_some_and(|j| after.contains(j))),
            )?;
        }
        if let Some((t, e)) = self.pending {
            let g = self.get(t)?;
            match e {
                Effect::Group { index, group, add } => {
                    require(g.links.get(&index).is_some_and(|n| n != "lo"))?;
                    if add {
                        require(
                            t == Target::Candidate
                                && group == self.spent
                                && group > 0
                                && !groups.contains(&group)
                                && !g.groups.contains_key(&index)
                                && g.groups.len() < 256,
                        )?;
                    } else {
                        require(g.groups.get(&index) == Some(&group))?;
                    }
                }
                Effect::Route { index, add } => require(
                    index < transit::entries(&g.policy).len() && g.owned.contains(&index) != add,
                )?,
                Effect::Install => {
                    require(t == Target::Candidate && g.complete() && g.proof.is_none())?
                }
                Effect::Retire => require(g.proof.is_some())?,
            }
        }
        Ok(())
    }

    fn matching(old: &Generation, new: &Generation) -> Result<BTreeMap<usize, usize>> {
        let from = rpdb::Journal::full(&old.policy, &old.links).map_err(|_| invalid())?;
        let to = rpdb::Journal::full(&new.policy, &new.links).map_err(|_| invalid())?;
        let count = transit::entries(&new.policy).len();
        let rules: BTreeMap<_, _> = (0..count)
            .filter_map(|i| to.rule(i).map(|r| (r, i)))
            .collect();
        let routes: BTreeMap<_, _> = (0..count)
            .filter_map(|i| to.route(i).map(|r| (r, i)))
            .collect();

        let mut common = BTreeMap::new();
        for i in 0..transit::entries(&old.policy).len() {
            if let Some(&j) = from
                .rule(i)
                .and_then(|r| rules.get(r))
                .or_else(|| from.route(i).and_then(|r| routes.get(r)))
            {
                common.insert(i, j);
            }
        }
        Ok(common)
    }
    /// Project the exact union onto one cold plan before Writer::routing.
    /// No mixed-link or partial projection can authorize an effect.
    pub(super) fn projection(&self, t: Target) -> Result<Vec<usize>> {
        let target = self.get(t)?;
        let other = match t {
            Target::Candidate => &self.incumbent,
            Target::Incumbent => &self.candidate,
        };
        let mut out = target.owned.clone();
        if let Some(source) = other.as_ref().filter(|g| !g.owned.is_empty()) {
            require(source.links == target.links)?;
            let common = Self::matching(source, target)?;
            for i in &source.owned {
                out.push(*common.get(i).ok_or_else(invalid)?);
            }
        }
        out.sort_unstable();
        require(out.windows(2).all(|pair| pair[0] != pair[1]))?;
        Ok(out)
    }
    fn transfer(&mut self, store: Option<&Store>) -> Result<()> {
        let old = self.incumbent.as_mut().ok_or_else(invalid)?;
        let new = self.candidate.as_mut().ok_or_else(invalid)?;
        new.approved(store)?;
        require(
            old.links == new.links
                && old.proof.is_some()
                && old.complete()
                && new.groups.is_empty()
                && new.owned.is_empty()
                && new.proof.is_none(),
        )?;
        let common = Self::matching(old, new)?;
        old.owned.retain(|i| {
            if let Some(&j) = common.get(i) {
                new.owned.push(j);
                false
            } else {
                true
            }
        });
        new.groups = std::mem::take(&mut old.groups);
        Ok(())
    }
    pub(super) fn transition(&mut self, change: Change<'_>, floor: u32) -> Result<()> {
        use Change::*;
        match change {
            Degrade => self.degraded = true,
            TableAbsent => {
                require(matches!(
                    self.pending,
                    None | Some((_, Effect::Install | Effect::Retire))
                ))?;
                self.degraded = true;
                self.pending = None;
                for g in self.incumbent.iter_mut().chain(&mut self.candidate) {
                    g.proof = None;
                }
            }
            Observed(outcome) => {
                let (t, e) = self.pending.take().ok_or_else(invalid)?;
                if matches!(outcome, Outcome::Unchanged) {
                    return Ok(());
                }
                let g = self.slot(t).as_mut().ok_or_else(invalid)?;
                match (e, outcome) {
                    (Effect::Group { index, group, add }, Outcome::Applied) => {
                        if add {
                            g.groups.insert(index, group);
                        } else {
                            g.groups.remove(&index);
                        }
                    }
                    (Effect::Route { index, add }, Outcome::Applied) => {
                        if add {
                            g.owned.push(index);
                        } else {
                            g.owned.retain(|i| *i != index);
                        }
                    }
                    (Effect::Retire, Outcome::Applied) => g.proof = None,
                    (Effect::Install, Outcome::Installed(p)) => {
                        g.proof = Some(p);
                        if let Some(old) = &mut self.incumbent {
                            old.proof = None;
                        }
                    }
                    _ => return Err(invalid()),
                }
            }
            _ if self.pending.is_some() => return Err(invalid()),
            Begin {
                policy,
                links,
                revision,
                store,
            } => {
                require(self.candidate.is_none())?;
                self.last = self.last.checked_add(1).ok_or_else(invalid)?;
                let g = Generation {
                    id: self.last,
                    revision,
                    policy,
                    links,
                    owned: vec![],
                    groups: BTreeMap::new(),
                    proof: None,
                };
                g.approved(store)?;
                self.candidate = Some(g);
            }
            Transfer(store) => self.transfer(store)?,
            RetireBarrier(t, index) => {
                require(self.get(t)?.barrier(index))?;
                self.pending = Some((t, Effect::Route { index, add: false }));
            }
            Intent(t, e, store) => {
                if let Effect::Route { index, add: false } = e {
                    if self.get(t)?.barrier(index) {
                        let next = self.get(Target::Candidate)?;
                        require(t == Target::Incumbent && !next.policy.kill_switch)?;
                        next.approved(store)?;
                    }
                }
                if let Effect::Group {
                    group, add: true, ..
                } = e
                {
                    require(group > floor && group > self.spent)?;
                    self.spent = group;
                }
                if matches!(e, Effect::Install) {
                    self.get(t)?.approved(store)?;
                }
                self.pending = Some((t, e));
            }
            Discard(t) => {
                let g = self.get(t)?;
                require(g.owned.is_empty() && g.groups.is_empty() && g.proof.is_none())?;
                *self.slot(t) = None;
            }
            Activate(store) => {
                let g = self.get(Target::Candidate)?;
                require(self.incumbent.is_none() && g.complete() && g.proof.is_some())?;
                g.approved(store)?;
                self.incumbent = self.candidate.take();
                self.degraded = false;
            }
        }
        Ok(())
    }
}
