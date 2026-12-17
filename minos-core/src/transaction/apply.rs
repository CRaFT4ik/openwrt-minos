//! Private controller entry. Rescue is external and must survive the writer.
//! No operation here releases it, including successful retirement.
mod adapter;
use super::{
    journal::{require, Log},
    recover::*,
    run::Nft,
};
use crate::{
    dispatch,
    dns::openwrt::DnsRead,
    firewall::{self, Controller, Receipt, RetirementController, Scope},
    model::Document,
    rpdb,
    service::{Authority, Completion, Preparation},
    store::Store,
    topology::{
        self, groups,
        policy::{self, Intent, Role},
        Evidence, Watch,
    },
    transit,
    xray::runtime::Supervisor,
};
pub(crate) use adapter::Replacement;
use std::io::{Error, ErrorKind, Result};
use std::time::{Duration, Instant};
use Target::{Candidate, Incumbent};

fn invalid() -> Error {
    ErrorKind::InvalidData.into()
}
fn trace(stage: &'static str, authority: Authority<'_>) {
    // Only fixed stage names and a duration. Never log the selector,
    // policy, peer, arguments, or underlying driver output.
    #[cfg(test)]
    if std::env::var_os("MINOS_RECOVERY").is_none() {
        return;
    }
    let ms = authority.remaining().map_or(0, |t| t.as_millis());
    eprintln!("minos: handoff {stage} remaining-ms {ms}");
}
#[cfg_attr(test, track_caller)]
fn verified<T, E>(v: std::result::Result<T, E>) -> Result<T> {
    #[cfg(test)]
    if v.is_err() && std::env::var_os("MINOS_RECOVERY").is_some() {
        let caller = std::panic::Location::caller();
        let file = caller
            .file()
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("unknown");
        eprintln!("handoff check failed {file} line {}", caller.line());
    }
    v.map_err(|_| invalid())
}

// One immutable document, one RPDB loop. No proof survives into the
// firewall, handoff, retry or a subsequent generation.
struct RouteChecks<'a> {
    doc: &'a Document,
    dns: Option<crate::dns::openwrt::Capture>,
}

/// Trusted, continuously held controller lease. Rescue must independently
/// deny forwarding (both families), alternate access to private listeners
/// and unsafe resolver paths, including on process death or nft loss.
/// Physical isolation is also sufficient. Exclude concurrent fw4, netifd,
/// mark, routing and opaque group users for both generations. Renew all
/// facts behind intent, including bindings and external mark reservations.
trait Safety {
    fn rescue(&self, state: &State) -> Result<()>;
    // None selects an independently fenced fixture. This is decided by
    // the trusted environment, never as fallback from an acquisition error.
    fn handoff(&self) -> Result<Option<crate::rescue::Held>> {
        Ok(None)
    }
    /// Stop and verify all prior engines, private sockets and proxied sessions
    /// including direct connections. Never flush unrelated conntrack.
    fn quiesce(&self, listeners: &[u16]) -> Result<()>;
    /// Prove DNS path and health, ports, ACL and session isolation. Require
    /// exact candidate service readiness if launched, no engines otherwise.
    fn services(&self, doc: &Document, launched: bool, mode: DnsRead) -> Result<()>;
    fn route_services(&self, checks: &mut RouteChecks<'_>, launched: bool) -> Result<()> {
        self.services(checks.doc, launched, DnsRead::Admission)
    }
    /// Renew publication evidence through Manifest::attest using this live
    /// subscription and receipt. Persisted retirement bytes cannot substitute.
    fn intent(
        &self,
        evidence: &mut Evidence,
        doc: &Document,
        active: Option<(&Receipt, Scope)>,
        held: Option<&crate::rescue::Held>,
        mode: DnsRead,
    ) -> Result<Intent>;
    /// Independent proof of original link lifetime for extant effects.
    /// A name, index or group match alone cannot supply it after watch loss.
    fn lifetime(&self, g: &Generation) -> Result<()>;
    fn synced(&self) -> bool;
    fn settings(&self, doc: &Document) -> Result<dispatch::Settings<'_>>;
    fn resolve(&self, name: &str) -> Option<std::net::IpAddr>;
    fn accepted_insecure(&self) -> &[&str];
    fn engines(&self) -> Result<(Supervisor, Supervisor)>;
    /// Opt in only with independently authorized Direct listener ownership.
    fn direct_engine(&self) -> Result<Supervisor> {
        Err(invalid())
    }
    fn qualification(&self, _: &Document) -> Option<crate::model::Health> {
        None
    }
    fn renew(&self, _: &Document, engines: &mut [Supervisor; 2], needed: [bool; 2]) -> Result<()> {
        renew_selected(engines, needed, None, || self.synced())
    }
}
fn renew_selected(
    engines: &mut [Supervisor; 2],
    needed: [bool; 2],
    required: Option<&str>,
    synced: impl Fn() -> bool,
) -> Result<()> {
    renew_after(engines, needed, required, Duration::from_secs(4), synced)
}
fn renew_after(
    engines: &mut [Supervisor; 2],
    needed: [bool; 2],
    required: Option<&str>,
    age: Duration,
    synced: impl Fn() -> bool,
) -> Result<()> {
    require(required.is_none() || needed == [true, true])?;
    let end = Instant::now() + Duration::from_secs(6);
    let before = synced();
    let result = renew_pair_after(
        engines,
        needed,
        age,
        |engine| verified(engine.peer_success(required)),
        |engine| verified(engine.renew_peers(end, || before)),
    );
    let after = synced();
    if !before || !after {
        for engine in engines {
            engine.invalidate_clock();
        }
        return Err(invalid());
    }
    result?;
    require(Instant::now() < end)
}
/// Keep both independent engines in the same cycle. Neither an early
/// failure nor a slow companion may detach a helper from the writer.
fn renew_pair_after<T: Send>(
    pair: &mut [T; 2],
    needed: [bool; 2],
    age: Duration,
    stamp: impl Fn(&T) -> Result<Option<Instant>>,
    refresh: impl Fn(&mut T) -> Result<()> + Sync,
) -> Result<()> {
    let [transit, local] = pair;
    let [mut transit, mut local] = [needed[0].then_some(transit), needed[1].then_some(local)];
    let stamp = |engine: &Option<&mut T>| {
        engine
            .as_deref()
            .map(&stamp)
            .transpose()
            .map(Option::flatten)
    };
    let refresh = |engine: &mut Option<&mut T>| engine.as_deref_mut().map_or(Ok(()), &refresh);
    let oldest = [stamp(&transit)?, stamp(&local)?]
        .into_iter()
        .flatten()
        .min();
    if oldest.is_some_and(|at| at.elapsed() >= age) {
        std::thread::scope(|scope| -> Result<()> {
            let other =
                std::thread::Builder::new().spawn_scoped(scope, || refresh(&mut transit))?;
            let result = refresh(&mut local);
            other.join().map_err(|_| invalid())??;
            result
        })?;
    }
    let oldest = [stamp(&transit)?, stamp(&local)?]
        .into_iter()
        .flatten()
        .min();
    require(
        oldest.is_none_or(|at| {
            at.elapsed() < Duration::from_secs(dispatch::ACTIVE_WINDOW_SECS.into())
        }),
    )
}
#[cfg(test)]
mod renewal_tests {
    use super::*;
    #[test]
    fn disarm_rechecks_both_recent_successes() {
        let mut pair = [false; 2];
        renew_pair_after(
            &mut pair,
            [true, true],
            Duration::ZERO,
            |_| Ok(Some(Instant::now())),
            |verified| {
                *verified = true;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(pair, [true, true]);
        assert!(renew_pair_after(
            &mut pair,
            [true, true],
            Duration::ZERO,
            |_| Ok(Some(Instant::now())),
            |_| Err(invalid())
        )
        .is_err());
    }
    #[test]
    fn disarm_only_deletes_both_guard_rules() {
        let mut policy = transit::Policy::default();
        let owned = transit::compile(&policy, &Default::default()).unwrap().rpdb;
        let inventory = transit::Inventory {
            nft: transit::Nft::OwnedGuarded,
            owned,
            ..Default::default()
        };
        policy.kill_switch = false;
        let mut plan = transit::compile(&policy, &inventory).unwrap();
        assert!(disarm_delta(&plan));
        plan.rpdb[0][3] = "add".into();
        assert!(!disarm_delta(&plan));
        plan.rpdb[0][3] = "del".into();
        plan.undo.swap(0, 1);
        assert!(!disarm_delta(&plan));
        plan.undo.swap(0, 1);
        plan.rpdb.pop();
        assert!(!disarm_delta(&plan));
    }
    #[test]
    fn only_intentionally_absent_origins_are_skipped() {
        for needed in [[true, false], [false, true], [false, false]] {
            let mut origins =
                needed.map(|active| active.then(|| Instant::now() - Duration::from_secs(5)));
            let stamp = |at: &Option<Instant>| at.map(Some).ok_or_else(invalid);
            renew_pair_after(&mut origins, needed, Duration::from_secs(4), stamp, |at| {
                *at.as_mut().expect("absent engine") = Instant::now();
                Ok(())
            })
            .unwrap();
            assert!(origins
                .iter()
                .flatten()
                .all(|at| at.elapsed() < Duration::from_secs(4)));
            assert!(renew_pair_after(
                &mut origins,
                [true, true],
                Duration::from_secs(4),
                stamp,
                |_| Ok(())
            )
            .is_err());
        }
    }
    #[test]
    fn paired_renewal_joins_and_rechecks_even_the_first_result() {
        let old = Instant::now() - Duration::from_secs(10);
        let mut pair = [old, Instant::now()];
        let same = pair;
        let stamp = |at: &Instant| Ok(Some(*at));
        assert!(renew_pair_after(
            &mut pair,
            [true, true],
            Duration::from_secs(4),
            stamp,
            |_| Ok(())
        )
        .is_err());
        assert_eq!(pair, same);
        let complete = std::sync::atomic::AtomicU8::new(0);
        assert!(renew_pair_after(
            &mut pair,
            [true, true],
            Duration::from_secs(4),
            stamp,
            |at| {
                complete.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if *at == old {
                    return Err(invalid());
                }
                *at = Instant::now();
                Ok(())
            }
        )
        .is_err());
        assert_eq!(complete.load(std::sync::atomic::Ordering::SeqCst), 2);
        renew_pair_after(
            &mut pair,
            [true, true],
            Duration::from_secs(4),
            stamp,
            |at| {
                *at = Instant::now();
                Ok(())
            },
        )
        .unwrap();
        let recent = pair;
        renew_pair_after(
            &mut pair,
            [true, true],
            Duration::from_secs(4),
            stamp,
            |_| panic!("duplicate qualification"),
        )
        .unwrap();
        assert_eq!(pair, recent);
    }
}
fn attach(log: &mut Log, s: &impl Safety) -> Result<()> {
    log.writer.check()?;
    require(log.writer.shield.is_none())?;
    log.writer.shield = s.handoff()?.map(Box::new);
    log.writer.check()
}
fn fenced(log: &Log, s: &impl Safety) -> Result<()> {
    s.rescue(log.state())?;
    if let Some(held) = &log.writer.shield {
        held.check()?;
    }
    verified(crate::dns::openwrt::clean_inputs())
}
struct Live {
    e: Evidence,
    admission: groups::Admission,
    receipt: Option<(Receipt, Scope)>,
}
fn disarm_delta(plan: &transit::Plan) -> bool {
    let rules = ["-4", "-6"].map(|family| transit::Entry::Barrier.command(family));
    plan.undo == rules
        && plan.rpdb
            == rules.map(|mut cmd| {
                cmd[3] = "del".into();
                cmd
            })
}

fn listener_ports(doc: &Document) -> Vec<u16> {
    doc.listeners
        .iter()
        .filter(|l| l.enabled)
        .map(|l| l.port)
        .collect()
}

// During a port move both sets must be free after shutdown. Retirement
// has no successor and cold startup has no in-memory predecessor.
fn listener_changes(retired: &[u16], next: &[u16]) -> Vec<u16> {
    [retired, next].concat()
}

struct Running {
    listener_ports: Vec<u16>,
    engines: [Supervisor; 2],
    needed: [bool; 2],
    direct: Option<Supervisor>,
}
#[derive(Clone, Copy)]
struct Transition<'a> {
    authority: Authority<'a>,
    doc: &'a Document,
}
struct Machine {
    log: Log,
    pool: groups::Pool,
    live: Option<Live>,
    running: Option<Running>,
}
impl Machine {
    fn new(mut log: Log) -> Result<Self> {
        let pool = log.burn()?;
        Ok(Self {
            log,
            pool,
            live: None,
            running: None,
        })
    }

    fn stop(&mut self, s: &impl Safety, next: &[u16]) -> Result<()> {
        self.log.writer.check()?;
        fenced(&self.log, s)?;
        let mut retired = Vec::new();
        if let Some(r) = &mut self.running {
            for engine in r.engines.iter_mut().chain(&mut r.direct) {
                verified(engine.stop())?;
            }
            retired = std::mem::take(&mut r.listener_ports);
            self.running = None;
        }
        s.quiesce(&listener_changes(&retired, next))?;
        fenced(&self.log, s)
    }
    // Cold start or reapplication accepts only a durable confirmation.
    fn apply(&mut self, store: &Store, s: &impl Safety, launch: bool) -> Result<()> {
        let authority = verified(Authority::current(store))?;
        let doc = verified(store.load())?;
        self.execute(
            s,
            Transition {
                authority,
                doc: &doc,
            },
            launch,
        )
    }

    fn prepare(&mut self, phase: &Preparation<'_>, s: &impl Safety, launch: bool) -> Result<()> {
        verified(phase.check())?;
        let doc = phase.guarded();
        self.execute(
            s,
            Transition {
                authority: phase.authority(),
                doc: &doc,
            },
            launch,
        )
    }

    fn complete(&mut self, phase: &Completion<'_>, s: &impl Safety, launch: bool) -> Result<()> {
        verified(phase.check())?;
        self.execute(
            s,
            Transition {
                authority: phase.authority(),
                doc: phase.selected(),
            },
            launch,
        )
    }

    fn execute(&mut self, s: &impl Safety, request: Transition<'_>, launch: bool) -> Result<()> {
        let doc = request.doc;
        require(doc.kill_switch || request.authority.store().confirmed_disarm(doc.revision))?;
        let result = self.transition(s, request, launch);
        if result.is_err() {
            trace("transition-stopped", request.authority);
            self.live = None;
            // Stop our own children even on journal poison. The independent
            // barrier remains mandatory until all shutdowns have been verified.
            self.stop_owned();
            let _ = self.log.change(Change::Degrade);
        }
        result
    }
    fn transition(&mut self, s: &impl Safety, request: Transition<'_>, launch: bool) -> Result<()> {
        let doc = request.doc;
        verified(request.authority.check())?;
        self.stop(s, &listener_ports(doc))?;
        let state = self.log.state();
        require(
            state.pending.is_none()
                && state.candidate.is_none()
                && state.incumbent.is_some() == self.live.is_some(),
        )?;
        // Even after a restart with persisted opt-out, establish and verify
        // a complete guarded baseline before attempting any disarm.
        if !doc.kill_switch && state.incumbent.is_none() {
            let mut baseline = doc.clone();
            baseline.kill_switch = true;
            #[cfg(test)]
            trace("baseline", request.authority);
            self.stage(
                s,
                Transition {
                    doc: &baseline,
                    ..request
                },
                Stage::Guard,
            )?;
        }
        #[cfg(test)]
        trace("selected", request.authority);
        if launch {
            let settings = s.settings(doc)?;
            self.stage(s, request, Stage::Prepare(settings.clone()))?;
            self.stage(s, request, Stage::Launch(settings))
        } else {
            self.stage(s, request, Stage::Guard)
        }
    }

    fn stage(&mut self, s: &impl Safety, request: Transition<'_>, stage: Stage) -> Result<()> {
        let doc = request.doc;
        verified(request.authority.check())?;
        fenced(&self.log, s)?;
        s.services(doc, false, DnsRead::Admission)?;
        let mut e = match self.live.take() {
            Some(live) => return self.replace(s, request, stage, live, false),
            None => verified(verified(Watch::subscribe())?.acquire())?,
        };
        trace("initial-inventory", request.authority);
        let i = s.intent(
            &mut e,
            doc,
            None,
            self.log.writer.shield.as_deref(),
            DnsRead::Admission,
        )?;
        let targets: Vec<_> = i
            .assignments
            .iter()
            .filter(|a| {
                !matches!(
                    a.role,
                    Role::Port | Role::DsaPort { .. } | Role::Conduit | Role::Dormant
                )
            })
            .map(|a| (a.index, a.name.clone()))
            .collect();
        let targets: Vec<_> = targets
            .iter()
            .map(|(index, name)| (*index, name.as_str()))
            .collect();
        let p = verified(policy::resolve(e.inventory(), doc, i))?
            .policy()
            .clone();
        let observed = verified(self.log.writer.routes())?;
        verified(verified(rpdb::Journal::cold(&p))?.inspect(&observed))?;
        let r = verified(self.pool.reserve(
            &mut e,
            &targets,
            groups::Checks {
                policy: &p,
                active: None,
                exclusive: true,
                opaque_users_excluded: true,
                durable_range: true,
            },
        ))?;
        // Begin owns the policy. Keep the reservation policy borrowed while
        // finishing the group transition under the original subscription.
        self.log.change(Change::Begin {
            policy: p.clone(),
            links: observed.links,
            revision: doc.revision,
            store: Some(request.authority.store()),
        })?;
        let (e, admission) = verified(r.assign(e, |writes| {
            for w in writes {
                let guard = |_: Error| rpdb::Error::Guard;
                self.log
                    .change(Change::Intent(
                        Candidate,
                        Effect::Group {
                            index: w.index(),
                            group: w.group(),
                            add: true,
                        },
                        None,
                    ))
                    .map_err(guard)?;
                fenced(&self.log, s).map_err(guard)?;
                groups::consumers(p.mask(), None)?;
                request.authority.check().map_err(|_| rpdb::Error::Guard)?;
                self.log.writer.assign(w)?;
                self.log
                    .change(Change::Observed(Outcome::Applied))
                    .map_err(guard)?;
            }
            Ok(())
        }))?;
        self.replace(
            s,
            request,
            stage,
            Live {
                e,
                admission,
                receipt: None,
            },
            true,
        )
    }

    fn replace(
        &mut self,
        s: &impl Safety,
        request: Transition<'_>,
        stage: Stage,
        mut live: Live,
        cold: bool,
    ) -> Result<()> {
        let doc = request.doc;
        verified(request.authority.check())?;
        trace(
            match &stage {
                Stage::Guard => "guard",
                Stage::Prepare(_) => "prepare",
                Stage::Launch(_) => "launch",
                Stage::Disarm(_) => "retained-disarm",
                Stage::Peer(_, dispatch::PeerPath::Native) => "native-forwarding",
                Stage::Peer(_, dispatch::PeerPath::Tunnel) => "resume-tunnel",
            },
            request.authority,
        );
        let old = if cold { Candidate } else { Incumbent };
        let inv = live.inventory(&self.log, old)?;
        let i = s.intent(
            &mut live.e,
            doc,
            live.receipt.as_ref().map(|(r, s)| (r, *s)),
            self.log.writer.shield.as_deref(),
            DnsRead::Admission,
        )?;
        if let Stage::Prepare(ref settings)
        | Stage::Launch(ref settings)
        | Stage::Disarm(ref settings)
        | Stage::Peer(ref settings, _) = stage
        {
            require(settings.dual_stack == i.verified.fw4_dual_stack)?;
        }
        let prepared = verified(live.e.prepare(&live.admission, doc, i, inv, true))?;
        let p = prepared.policy().clone();
        let prior = self.log.state().get(old)?;
        require(prior.policy.mask() == p.mask())?;
        if matches!(stage, Stage::Disarm(_)) {
            require(
                !cold
                    && !doc.kill_switch
                    && prior.policy.kill_switch
                    && prior.revision < doc.revision
                    && self.log.writer.shield.is_some()
                    && request.authority.store().confirmed_disarm(doc.revision),
            )?;
        }
        if cold {
            require(serde_json::to_vec(&prior.policy)? == serde_json::to_vec(&p)?)?;
        } else {
            self.log.change(Change::Begin {
                policy: p,
                links: verified(self.log.writer.routes())?.links,
                revision: doc.revision,
                store: Some(request.authority.store()),
            })?;
        }
        let scope = scope(&self.log, Candidate)?;
        let bound;
        let active;
        let plan = match stage {
            Stage::Guard => prepared.guarded(),
            Stage::Disarm(settings) => {
                let [node] = doc.nodes.as_slice() else {
                    return Err(invalid());
                };
                active = self.retain_pair(s, doc, prepared, settings)?;
                require(disarm_delta(&active))?;
                verified(request.authority.check())?;
                fenced(&self.log, s)?;
                let r = self.running.as_mut().ok_or_else(invalid)?;
                renew_after(
                    &mut r.engines,
                    r.needed,
                    Some(&node.id),
                    Duration::ZERO,
                    || s.synced(),
                )?;
                self.ready(s, doc)?;
                verified(request.authority.check())?;
                &active
            }
            Stage::Peer(settings, path) => {
                require(
                    !cold
                        && !doc.kill_switch
                        && self.log.writer.shield.is_some()
                        && request.authority.store().confirmed_disarm(doc.revision),
                )?;
                active = verified(prepared.peer_path(settings, path))?;
                &active
            }
            Stage::Prepare(settings) => {
                bound = verified(prepared.bind_controller(
                    settings,
                    &[],
                    |n| s.resolve(n),
                    s.accepted_insecure(),
                    s.qualification(doc).as_ref(),
                ))?;
                bound.preparation()
            }
            Stage::Launch(settings) => {
                bound = verified(prepared.bind_controller(
                    settings,
                    &[],
                    |n| s.resolve(n),
                    s.accepted_insecure(),
                    s.qualification(doc).as_ref(),
                ))?;
                let needed = [bound.transit().is_some(), bound.local().is_some()];
                let (a, b) = s.engines()?;
                let direct = bound.direct().map(|_| s.direct_engine()).transpose()?;
                let (plan, a, b, direct) = verified(bound.launch_all(
                    a,
                    b,
                    direct,
                    || {
                        request.authority.check().is_ok()
                            && fenced(&self.log, s).is_ok()
                            && live.inventory(&self.log, Incumbent).is_ok()
                    },
                    || s.synced(),
                ))?;
                self.running = Some(Running {
                    listener_ports: listener_ports(doc),
                    engines: [a, b],
                    direct,
                    needed,
                });
                active = plan;
                &active
            }
        };
        let previous = live.receipt.as_ref().map(|(r, k)| (r, *k));
        verified(
            Receipt::route_postflight(
                plan,
                scope,
                &mut Nft::new(&self.log.writer),
                &mut live.e,
                previous,
            )?
            .check(),
        )?;
        if !cold {
            self.log
                .change(Change::Transfer(Some(request.authority.store())))?;
        }
        trace("routing", request.authority);
        let mut checks = RouteChecks { doc, dns: None };
        for (command, inverse) in plan.rpdb.iter().zip(&plan.undo) {
            let (t, index, add) =
                if let Some(index) = lookup(self.log.state().get(Candidate)?, command) {
                    (Candidate, index, true)
                } else {
                    let g = self.log.state().get(Incumbent)?;
                    let index = lookup(g, inverse).ok_or_else(invalid)?;
                    require(matches!(
                        transit::entries(&g.policy)[index].1,
                        transit::Entry::Barrier
                    ))?;
                    (Incumbent, index, false)
                };
            self.log.change(Change::Intent(
                t,
                Effect::Route { index, add },
                Some(request.authority.store()),
            ))?;
            self.ready_checks(s)?;
            s.route_services(&mut checks, self.running.is_some())?;
            let postflight = Receipt::route_postflight(
                plan,
                scope,
                &mut Nft::new(&self.log.writer),
                &mut live.e,
                previous,
            )?;
            verified(request.authority.check())?;
            self.route(postflight, t, index, add)?;
        }
        drop(checks);
        trace("firewall", request.authority);
        self.log.change(Change::Intent(
            Candidate,
            Effect::Install,
            Some(request.authority.store()),
        ))?;
        self.ready(s, doc)?;
        complete(&self.log, Candidate)?;
        verified(request.authority.check())?;
        let (receipt, wire) = verified(Receipt::install_pinned(
            plan,
            scope,
            &mut Nft::new(&self.log.writer),
            &mut live.e,
            previous,
        ))?;
        self.log.change(Change::Observed(Outcome::Installed(Proof {
            receipt: receipt.bytes(),
            wire,
        })))?;
        trace("readback", request.authority);
        live.receipt = Some((receipt, scope));
        if !cold {
            self.log.change(Change::Discard(Incumbent))?;
        }
        self.ready(s, doc)?;
        // Service probes may take time. Require fresh kernel evidence
        // after their return, even on a replacement with an empty delta.
        live.inventory(&self.log, Candidate)?;
        fenced(&self.log, s)?;
        self.check_engines(s)?;
        verified(live.e.check())?;
        verified(request.authority.check())?;
        self.log
            .change(Change::Activate(Some(request.authority.store())))?;
        self.live = Some(live);
        Ok(())
    }
    fn ready(&mut self, s: &impl Safety, doc: &Document) -> Result<()> {
        self.ready_checks(s)?;
        s.services(doc, self.running.is_some(), DnsRead::Admission)
    }
    fn ready_checks(&mut self, s: &impl Safety) -> Result<()> {
        fenced(&self.log, s)?;
        self.check_engines(s)
    }
    fn stop_owned(&mut self) {
        if let Some(mut r) = self.running.take() {
            for engine in r.engines.iter_mut().chain(&mut r.direct) {
                let _ = engine.stop();
            }
        }
    }
    fn retain_pair(
        &mut self,
        s: &impl Safety,
        doc: &Document,
        prepared: dispatch::Prepared<'_>,
        settings: dispatch::Settings<'_>,
    ) -> Result<transit::Plan> {
        let r = self.running.as_mut().ok_or_else(invalid)?;
        require(r.needed == [true, true] && self.log.writer.shield.is_some())?;
        let bound = verified(prepared.bind_controller(
            settings,
            &[],
            |n| s.resolve(n),
            s.accepted_insecure(),
            s.qualification(doc).as_ref(),
        ))?;
        verified(bound.retain_pair(&mut r.engines, r.direct.as_mut(), || s.synced()))
    }
    fn check_engines(&mut self, s: &impl Safety) -> Result<()> {
        self.engine_pids(s).map(drop)
    }
    fn engine_pids(&mut self, s: &impl Safety) -> Result<[Option<u32>; 2]> {
        let mut ids = [None; 2];
        if let Some(r) = &mut self.running {
            for ((engine, needed), id) in r.engines.iter_mut().zip(r.needed).zip(&mut ids) {
                if needed {
                    *id = Some(verified(engine.ready(s.synced()))?);
                }
            }
        }
        if let Some(pid) = self.direct_pid(s)? {
            require(!ids.contains(&Some(pid)))?;
        }
        Ok(ids)
    }
    fn direct_pid(&mut self, s: &impl Safety) -> Result<Option<u32>> {
        self.running
            .as_mut()
            .and_then(|r| r.direct.as_mut())
            .map(|engine| verified(engine.ready(s.synced())))
            .transpose()
    }
    fn route(
        &mut self,
        e: topology::Postflight<'_>,
        t: Target,
        index: usize,
        add: bool,
    ) -> Result<()> {
        let g = self.log.state().get(t)?;
        let owned = self.log.state().projection(t)?;
        verified(
            self.log
                .writer
                .routing_checked(e, &g.policy, &g.links, &owned, index, add),
        )?;
        self.log.change(Change::Observed(Outcome::Applied))
    }

    fn retire(&mut self, s: &impl Safety) -> Result<()> {
        attach(&mut self.log, s)?;
        self.retire_checked(s, |_| Ok(()))
    }

    fn retire_checked(
        &mut self,
        s: &impl Safety,
        check: impl Fn(&State) -> Result<()>,
    ) -> Result<()> {
        check(self.log.state())?;
        self.live = None;
        self.log.change(Change::Degrade)?;
        self.stop(s, &[])?;
        let mask = self
            .log
            .state()
            .incumbent
            .iter()
            .chain(&self.log.state().candidate)
            .fold(0, |m, g| m | g.policy.mask());
        self.reconcile_pending()?;
        self.inspect_survivors()?;
        check(self.log.state())?;
        self.retire_table(s, mask, &check)?;
        self.retire_routes(s, mask, &check)?;
        self.retire_groups(s, mask, &check)?;
        verified(firewall::observe_mask(mask, None))?;
        verified(
            verified(rpdb::Journal::cold(&Default::default()))?
                .inspect(&verified(self.log.writer.routes())?),
        )?;
        fenced(&self.log, s)
    }
    // Detect conflicting route and group claims before removing even
    // an authenticated old table. Actual writes still repeat their exact
    // checks under independent exclusion immediately before mutation.
    fn inspect_survivors(&self) -> Result<()> {
        let state = self.log.state();
        if state.incumbent.is_none() && state.candidate.is_none() {
            return Ok(());
        }
        let inventory = verified(topology::observe())?;
        for g in state.incumbent.iter().chain(&state.candidate) {
            for (&index, &group) in &g.groups {
                observed_group(&inventory, g, index, group)?;
            }
        }
        let (g, indices) = [Incumbent, Candidate]
            .into_iter()
            .find_map(|t| Some((state.get(t).ok()?, state.projection(t).ok()?)))
            .ok_or_else(invalid)?;
        verified(
            verified(rpdb::Journal::partial(&g.policy, &g.links, &indices))?
                .inspect(&verified(self.log.writer.routes())?),
        )?;
        Ok(())
    }
    fn reconcile_pending(&mut self) -> Result<()> {
        // Resolve interrupted non-table writes from exact observations only.
        if let Some((t, effect)) = self.log.state().pending {
            let g = self.log.state().get(t)?;
            let applied = match effect {
                Effect::Group { index, group, add } => Some(group_present(g, index, group)? == add),
                Effect::Route { index, add } => {
                    // Pending deletion may belong to a transferred entry
                    // whose owner's policy omits a still-live old barrier.
                    let (g, mut indices, index) = projection(self.log.state(), t, index)?;
                    if add {
                        indices.push(index);
                    }
                    let r = verified(
                        verified(rpdb::Journal::partial(&g.policy, &g.links, &indices))?
                            .inspect(&verified(self.log.writer.routes())?),
                    )?;
                    Some(r.missing().contains(&index) != add)
                }
                _ => None,
            };
            if let Some(ok) = applied {
                self.log.change(Change::Observed(if ok {
                    Outcome::Applied
                } else {
                    Outcome::Unchanged
                }))?;
            }
        }
        Ok(())
    }
    fn retire_table(
        &mut self,
        s: &impl Safety,
        mask: u32,
        check: &impl Fn(&State) -> Result<()>,
    ) -> Result<()> {
        if matches!(firewall::observe_mask(mask, None), Ok(transit::Nft::Absent)) {
            self.log.change(Change::TableAbsent)?;
        } else {
            let t = [Incumbent, Candidate]
                .into_iter()
                .find(|&t| self.log.state().get(t).is_ok_and(|g| g.proof.is_some()))
                .ok_or_else(invalid)?;
            // A surviving incumbent can prove non-submission of an interrupted
            // replacement. An unknown candidate or a marker alone cannot.
            verify_table(&self.log, s, t, mask)?;
            if self.log.state().pending.is_some() {
                self.log.change(Change::Observed(Outcome::Unchanged))?;
            }
            self.log.change(Change::Intent(t, Effect::Retire, None))?;
            let mut nft = Nft::new(&self.log.writer);
            const DELETE: &str = "delete table inet minos\n";
            verified(nft.check(DELETE))?;
            verify_table(&self.log, s, t, mask)?;
            check(self.log.state())?;
            verified(nft.commit(DELETE))?;
            verified(firewall::observe_mask(mask, None))?;
            self.log.change(Change::Observed(Outcome::Applied))?;
        }
        Ok(())
    }
    fn retire_routes(
        &mut self,
        s: &impl Safety,
        mask: u32,
        check: &impl Fn(&State) -> Result<()>,
    ) -> Result<()> {
        let targets = [Incumbent, Candidate];
        let mut e = verified(verified(Watch::subscribe())?.acquire())?;
        // A toggle's guarded plan spans both owners. Relinquish verified
        // absences first so Writer sees the exact live union at each step.
        if let Some(view) = targets
            .into_iter()
            .find(|&t| self.log.state().projection(t).is_ok())
        {
            let indices = self.log.state().projection(view)?;
            let g = self.log.state().get(view)?;
            let report = verified(
                verified(rpdb::Journal::partial(&g.policy, &g.links, &indices))?
                    .inspect(&verified(self.log.writer.routes())?),
            )?;
            let mut entries = vec![];
            for index in indices.into_iter().rev() {
                let (family, entry) = transit::entries(&g.policy).swap_remove(index);
                let cmd = entry.command(family);
                let (owner, id) = targets
                    .into_iter()
                    .find_map(|t| {
                        let owner = self.log.state().get(t).ok()?;
                        let id = lookup(owner, &cmd)?;
                        owner.owned.contains(&id).then_some((t, id))
                    })
                    .ok_or_else(invalid)?;
                entries.push((
                    report.missing().contains(&index),
                    owner,
                    id,
                    matches!(entry, transit::Entry::Barrier),
                    index,
                ));
            }
            entries.sort_by_key(|r| !r.0);
            for (missing, t, index, barrier, projected) in entries {
                self.log.change(if barrier {
                    Change::RetireBarrier(t, index)
                } else {
                    Change::Intent(t, Effect::Route { index, add: false }, None)
                })?;
                if missing {
                    self.log.change(Change::Observed(Outcome::Applied))?;
                } else {
                    fenced(&self.log, s)?;
                    s.lifetime(self.log.state().get(t)?)?;
                    verified(groups::consumers(mask, None))?;
                    check(self.log.state())?;
                    self.route(verified(e.postflight())?, view, projected, false)?;
                }
            }
        }
        Ok(())
    }
    fn retire_groups(
        &mut self,
        s: &impl Safety,
        mask: u32,
        check: &impl Fn(&State) -> Result<()>,
    ) -> Result<()> {
        for t in [Incumbent, Candidate] {
            let Ok(g) = self.log.state().get(t) else {
                continue;
            };
            require(g.owned.is_empty())?;
            for (index, group) in g.groups.clone() {
                self.log.change(Change::Intent(
                    t,
                    Effect::Group {
                        index,
                        group,
                        add: false,
                    },
                    None,
                ))?;
                let g = self.log.state().get(t)?;
                if group_present(g, index, group)? {
                    fenced(&self.log, s)?;
                    s.lifetime(g)?;
                    verified(groups::consumers(mask, None))?;
                    check(self.log.state())?;
                    verified(self.log.writer.clear_group(index, &g.links[&index], group))?;
                }
                require(!group_present(g, index, group)?)?;
                self.log.change(Change::Observed(Outcome::Applied))?;
            }
            self.log.change(Change::Discard(t))?;
        }
        Ok(())
    }
}
fn projection(state: &State, t: Target, index: usize) -> Result<(&Generation, Vec<usize>, usize)> {
    let owner = state.get(t)?;
    if let Ok(indices) = state.projection(t) {
        return Ok((owner, indices, index));
    }
    let other = if t == Candidate { Incumbent } else { Candidate };
    let view = state.get(other)?;
    let (family, entry) = transit::entries(&owner.policy).swap_remove(index);
    let projected = lookup(view, &entry.command(family)).ok_or_else(invalid)?;
    Ok((view, state.projection(other)?, projected))
}
enum Stage<'a> {
    Guard,
    Prepare(dispatch::Settings<'a>),
    Launch(dispatch::Settings<'a>),
    Disarm(dispatch::Settings<'a>),
    Peer(dispatch::Settings<'a>, dispatch::PeerPath),
}
fn scope(log: &Log, t: Target) -> Result<Scope> {
    Ok(Scope {
        boot: log.boot(),
        generation: log.state().get(t)?.id,
    })
}
fn lookup(g: &Generation, cmd: &[String]) -> Option<usize> {
    transit::entries(&g.policy)
        .into_iter()
        .position(|(f, e)| e.command(f) == cmd)
}
fn group_present(g: &Generation, index: u32, group: u32) -> Result<bool> {
    observed_group(&verified(topology::observe())?, g, index, group)
}
fn observed_group(
    inventory: &topology::Inventory,
    g: &Generation,
    index: u32,
    group: u32,
) -> Result<bool> {
    // Only namespace-wide absence releases a claim. A rename, move or
    // duplicate makes the assignment ambiguous, even after a pending add.
    let mut present = false;
    for (&id, link) in &inventory.links {
        if link.group == group {
            require(id == index && g.links.get(&index) == Some(&link.name))?;
            present = true;
        }
    }
    Ok(present)
}
fn complete(log: &Log, t: Target) -> Result<()> {
    let g = log.state().get(t)?;
    let report = verified(
        verified(rpdb::Journal::full(&g.policy, &g.links))?
            .inspect(&verified(log.writer.routes())?),
    )?;
    require(report.missing().is_empty())
}
impl Live {
    fn inventory(&mut self, log: &Log, t: Target) -> Result<transit::Inventory> {
        let g = log.state().get(t)?;
        self.admission.inspect(&mut self.e, |read| {
            let nft = if let Some((r, k)) = &self.receipt {
                require(
                    k.generation == g.id
                        && k.boot == log.boot()
                        && g.proof.as_ref().is_some_and(|p| p.receipt == r.bytes()),
                )?;
                let nft = Nft::new(&log.writer);
                r.inspect_live(*k, &g.policy, &verified(nft.ruleset())?, read, || {
                    complete(log, t)?;
                    verified(nft.ruleset())
                })?
            } else {
                verified(firewall::observe(&g.policy, None))?
            };
            let j = verified(rpdb::Journal::partial(&g.policy, &g.links, &g.owned))?;
            let inv = verified(j.reinspect_for(
                &log.writer,
                rpdb::Evidence {
                    nft,
                    reserved_bits: 0,
                    lifetime_verified: true,
                },
            ))?;
            require(inv.owned.len() == g.owned.len())?;
            Ok(inv)
        })
    }
}
struct Retirement<'a, S> {
    s: &'a S,
    log: &'a Log,
}
impl<S> Controller for Retirement<'_, S> {
    fn check(&mut self, _: &str) -> std::result::Result<(), firewall::Error> {
        Err(firewall::Error::Invalid)
    }
    fn commit(&mut self, _: &str) -> std::result::Result<Vec<u8>, firewall::Error> {
        Err(firewall::Error::Invalid)
    }
    fn readback(&mut self) -> std::result::Result<Vec<u8>, firewall::Error> {
        Nft::new(&self.log.writer).readback()
    }
}
impl<S: Safety> RetirementController for Retirement<'_, S> {
    fn verify_independent_barrier(&mut self) -> std::result::Result<(), firewall::Error> {
        fenced(self.log, self.s).map_err(|_| firewall::Error::Conflict)
    }
}
fn verify_table(log: &Log, s: &impl Safety, t: Target, mask: u32) -> Result<()> {
    let p = log.state().get(t)?.proof.as_ref().ok_or_else(invalid)?;
    let k = scope(log, t)?;
    verified(firewall::retirement_consumers(mask))?;
    verified(Receipt::verify_retirement(
        &p.wire,
        &p.receipt,
        k,
        &mut Retirement { s, log },
    ))
}
#[cfg(test)]
mod tests;

mod platform;
#[cfg(feature = "isolated-rescue")]
pub(crate) use platform::open as guest;
pub(crate) use platform::{activate, check_dns_settings, probe_dependencies, StartupToken};
