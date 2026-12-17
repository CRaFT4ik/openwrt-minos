//! Private bridge between the selector owner and the network writer.
//! Optional independent guard handoff is confined to this writer. Generic
//! fixtures retain their own external fencing contract. A status sample,
//! activation timeout or prior process receipt never authorizes release.
mod retry;
use super::*;
use crate::service::{
    source, ActivationBudget, Observation, Outcome as Decision, Prepared, Protection, Route,
    Runtime,
};

/// Can only be constructed by this adapter while borrowing its live writer.
pub(crate) struct Replacement<'a> {
    probe: &'a mut dyn FnMut(Option<&crate::rescue::Held>) -> Result<()>,
    #[cfg(test)]
    disarmed: bool,
}
impl Replacement<'_> {
    pub(crate) fn check(&mut self, final_inventory: Option<&crate::rescue::Held>) -> Result<()> {
        self.check_at(final_inventory, std::path::Path::new("/"), 0)
    }
    fn check_at(
        &mut self,
        final_inventory: Option<&crate::rescue::Held>,
        root: &std::path::Path,
        uid: u32,
    ) -> Result<()> {
        (self.probe)(final_inventory)?;
        // A LuCI delta may arrive after the full inventory probe. Check
        // after every proof, including before each route or table removal.
        verified(crate::dns::openwrt::clean_inputs_at(root, uid))
    }
    #[cfg(test)]
    pub(crate) fn disarmed(&self) -> bool {
        self.disarmed
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Plan {
    /// Nonzero, never reused across changes to settings, resolution,
    /// approvals, service bindings or other external policy inputs.
    pub epoch: u64,
    pub launch: bool,
}

/// Trusted, bounded controller probes under the Safety exclusion contract.
/// Keep the plan stable during a transition. A guard-only plan can only
/// authorize the guarded/fallback dataplane, never assert engine success.
pub(super) trait Environment: Safety + Send + 'static {
    fn feed_checks(&self, _: &transit::Policy, _: u64) -> Option<crate::service::runner::Checks> {
        None
    }
    /// With a separately verified Direct supervisor, prove every other
    /// endpoint vacant and verify each retained service, including DNS.
    fn parked_direct(&self, _: &Document) -> Result<()> {
        Err(invalid())
    }
    // Only commissioned single-peer policies can opt into this path.
    fn native_forwarding(&self, _: &Document) -> bool {
        false
    }
    fn allow_recovery(&self) -> bool {
        false
    }
    fn peer_disconnected(&self, _: &Document, _: u32) -> Result<bool> {
        Err(invalid())
    }
    /// Independently attest continuous custody of surviving claims and
    /// reserved namespaces through the interruption. Byte-identical objects
    /// installed by another owner, or a gap in exclusion, must fail closed.
    /// On a new boot prove a clean isolated startup. Never infer this from
    /// a journal, matching PID, group number or a saved firewall receipt.
    fn custody(&self, state: &State, selected: &Document) -> Result<()>;
    fn plan(&self, doc: &Document) -> Result<Plan>;
    fn check_edit(
        &self,
        _: &Document,
        _: &Document,
        _: &topology::Inventory,
    ) -> std::result::Result<(), crate::service::Error> {
        Ok(())
    }
    fn preflight(&self, _: &Document, _: &Document, _: &topology::Inventory) -> Result<()> {
        Ok(())
    }
    /// Check actual route health and required service bindings against the
    /// exact document and the supervisor's live pair. Unknown facts are None.
    fn measure(&self, doc: &Document, pids: [Option<u32>; 2]) -> Result<[Option<Route>; 2]>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Binding {
    digest: [u8; 32],
    plan: Plan,
}
#[derive(Clone, Copy)]
struct Ticket {
    path: dispatch::PeerPath,
    binding: Binding,
    generation: u64,
}
fn protected_at(doc: &Document, revision: u64) -> Document {
    Document {
        revision,
        kill_switch: true,
        ..doc.clone()
    }
}
pub(super) fn disarm_only(old: &Document, next: &Document) -> Result<bool> {
    Ok(old.kill_switch
        && !next.kill_switch
        && next.revision > old.revision
        && verified(source(old))? == verified(source(&protected_at(next, old.revision)))?)
}
enum Pending {
    Disarm {
        target: Binding,
        previous: Ticket,
        revision: u64,
    },
    Activate(Binding, Ticket),
    Restore(Binding, Ticket),
}
pub(super) struct Adapter<S> {
    machine: Machine,
    safety: S,
    active: Option<Ticket>,
    pending: Option<Pending>,
    retry: retry::Retry,
}
impl<S: Environment> Adapter<S> {
    /// Open the Store first (discarding any pending trial) and the existing
    /// journal without factory permission. Burn a fresh allocation before
    /// touching kernel state. One deadline includes retirement and reapply.
    pub(super) fn recover(store: &Store, mut log: Log, safety: S) -> Result<Self> {
        let authority = verified(Authority::with_budget(store, ActivationBudget::ENGINE))?;
        let doc = verified(store.load())?;
        let next = verified(store.refresh_next(&doc))?;
        let plan = safety.plan(&doc)?;
        require(plan.epoch != 0)?;
        let check = |state: &State| {
            verified(authority.check())?;
            safety.rescue(state)?;
            safety.custody(state, &doc)?;
            for g in state.incumbent.iter().chain(&state.candidate) {
                // A discarded trial can exceed the confirmed revision, but
                // cannot exceed the durable high watermark.
                require(next.is_none_or(|n| g.revision < n))?;
                // This controller always replaces a disarmed incumbent
                // under guard before it advances durable confirmation.
                require(g.policy.kill_switch || store.confirmed_disarm(g.revision))?;
                safety.lifetime(g)?;
            }
            require(safety.plan(&doc)? == plan)?;
            verified(authority.check())
        };
        check(log.state())?;
        attach(&mut log, &safety)?;
        fenced(&log, &safety)?;
        check(log.state())?;
        safety.quiesce(&listener_ports(&doc))?;
        check(log.state())?;
        let mut machine = Machine::new(log)?;
        trace("retiring", authority);
        machine.retire_checked(&safety, check)?;
        trace("retired", authority);
        check(machine.log.state())?;
        #[cfg(test)]
        let authority = if std::env::var("MINOS_RECOVERY").as_deref() == Ok("expire-retired") {
            eprintln!("\nexpired-after-retirement");
            authority.expired_for_test()
        } else {
            authority
        };
        Self::activate(authority, machine, safety)
    }

    /// A recovered incumbent needs independent fenced retirement first.
    /// No journal record by itself grants readiness after process death.
    pub(super) fn start(store: &Store, mut machine: Machine, safety: S) -> Result<Self> {
        let authority = verified(Authority::with_budget(store, ActivationBudget::ENGINE))?;
        attach(&mut machine.log, &safety)?;
        Self::activate(authority, machine, safety)
    }
    fn activate(authority: Authority<'_>, machine: Machine, safety: S) -> Result<Self> {
        let mut a = Self {
            machine,
            safety,
            active: None,
            pending: None,
            retry: Default::default(),
        };
        verified(authority.check())?;
        let doc = verified(authority.store().load())?;
        let binding = a.bind(&doc)?;
        trace("activating", authority);
        a.machine.execute(
            &a.safety,
            Transition {
                authority,
                doc: &doc,
            },
            binding.plan.launch,
        )?;
        let ticket = a.ticket(binding)?;
        a.publish(&doc, ticket, authority)?;
        Ok(a)
    }

    fn bind(&self, doc: &Document) -> Result<Binding> {
        let plan = self.safety.plan(doc)?;
        require(plan.epoch != 0)?;
        Ok(Binding {
            digest: verified(source(doc))?,
            plan,
        })
    }
    fn ticket(&self, binding: Binding) -> Result<Ticket> {
        Ok(Ticket {
            path: dispatch::PeerPath::Tunnel,
            binding,
            generation: self.machine.log.state().get(Incumbent)?.id,
        })
    }
    fn rescue(&self) -> Result<()> {
        fenced(&self.machine.log, &self.safety)
    }
    fn current(&mut self, doc: &Document, ticket: Ticket) -> Result<()> {
        require(self.bind(doc)? == ticket.binding)?;
        let m = &mut self.machine;
        m.log.verify_live()?;
        let g = m.log.state().get(Incumbent)?;
        require(
            g.revision == doc.revision
                && g.id == ticket.generation
                && m.running.is_some() == ticket.binding.plan.launch,
        )?;
        verified(m.live.as_mut().ok_or_else(invalid)?.e.check())
    }
    fn verify(&mut self, doc: &Document, ticket: Ticket) -> Result<Observation> {
        self.verify_under(doc, ticket, None, DnsRead::Admission)
    }
    fn verify_under(
        &mut self,
        doc: &Document,
        ticket: Ticket,
        withdrawing: Option<&crate::rescue::Held>,
        mode: DnsRead,
    ) -> Result<Observation> {
        self.current(doc, ticket)?;
        if ticket.path == dispatch::PeerPath::Native {
            return self.verify_native(doc, ticket, withdrawing, mode);
        }
        let m = &mut self.machine;
        let s = &self.safety;
        if let Some(r) = &mut m.running {
            s.renew(doc, &mut r.engines, r.needed)?;
        }
        let pids = m.engine_pids(s)?;
        s.services(doc, m.running.is_some(), mode)?;
        let [client, router] = s.measure(doc, pids)?;
        // Timestamp at measurement, before potentially slow kernel and
        // engine checks. Never refresh a stale measurement by restamping.
        let observation = verified(Observation::now(
            doc.revision,
            client,
            router,
            Some(if doc.kill_switch {
                Protection::Active
            } else {
                Protection::Off
            }),
        ))?;
        self.inventory(doc, withdrawing, mode)?;
        require(self.machine.engine_pids(&self.safety)? == pids)?;
        self.current(doc, ticket)?;
        require(observation.timely())?;
        Ok(observation)
    }
    fn inventory<'a>(
        &mut self,
        doc: &'a Document,
        withdrawing: Option<&crate::rescue::Held>,
        mode: DnsRead,
    ) -> Result<dispatch::Prepared<'a>> {
        let m = &mut self.machine;
        let s = &self.safety;
        let live = m.live.as_mut().ok_or_else(invalid)?;
        let inv = live.inventory(&m.log, Incumbent)?;
        let (receipt, scope) = live.receipt.as_ref().ok_or_else(invalid)?;
        let intent = s.intent(
            &mut live.e,
            doc,
            Some((receipt, *scope)),
            withdrawing.or(m.log.writer.shield.as_deref()),
            mode,
        )?;
        let prepared = verified(live.e.prepare(&live.admission, doc, intent, inv, true))?;
        let g = m.log.state().get(Incumbent)?;
        require(serde_json::to_vec(prepared.policy())? == serde_json::to_vec(&g.policy)?)?;
        Ok(prepared)
    }
    fn stage(&mut self, phase: Preparation<'_>) -> Result<Prepared> {
        let old = self.active.take().ok_or_else(invalid)?;
        verified(phase.check())?;
        attach(&mut self.machine.log, &self.safety)?;
        self.rescue()?;
        let incumbent = self.verify(phase.confirmed(), old)?;
        verified(phase.check())?;
        let target = self.bind(phase.staged())?;
        let guard = phase.guarded();
        let guarded = self.bind(&guard)?;
        require(
            old.binding.plan.epoch == target.plan.epoch && target.plan.epoch == guarded.plan.epoch,
        )?;
        // The incumbent is exactly the protected view at its original
        // revision. Keep its actual ticket until durable selection. Never
        // relabel a generation or publish the candidate before confirmation.
        if self.safety.native_forwarding(phase.staged())
            && disarm_only(phase.confirmed(), phase.staged())?
        {
            require(
                old.path == dispatch::PeerPath::Tunnel
                    && target.plan.launch
                    && old.binding.plan == target.plan
                    && target.plan == guarded.plan,
            )?;
            let prepared = self.inventory(&guard, None, DnsRead::Admission)?;
            let plan = self.machine.retain_pair(
                &self.safety,
                &guard,
                prepared,
                self.safety.settings(&guard)?,
            )?;
            require(plan.rpdb.is_empty() && plan.undo.is_empty())?;
            self.rescue()?;
            self.current(phase.confirmed(), old)?;
            require(self.bind(phase.staged())? == target)?;
            verified(phase.check())?;
            require(incumbent.timely())?;
            verified(crate::dns::openwrt::clean_inputs())?;
            self.pending = Some(Pending::Disarm {
                target,
                previous: old,
                revision: phase.confirmed().revision,
            });
            return Ok(Prepared::Guarded);
        }
        // A partial machine transition has no affirmative live proof. Do
        // not retire, disarm or overwrite it in-band. Recovery requires
        // independent rescue and explicit journal reconciliation.
        self.machine
            .prepare(&phase, &self.safety, guarded.plan.launch)?;
        let ticket = self.ticket(guarded)?;
        let accepted = self.verify(&guard, ticket).is_ok();
        self.rescue()?;
        verified(phase.check())?;
        self.current(&guard, ticket)?;
        if accepted {
            require(self.bind(phase.staged())? == target)?;
            verified(crate::dns::openwrt::clean_inputs())?;
            self.pending = Some(Pending::Activate(target, ticket));
            Ok(Prepared::Guarded)
        } else {
            // The installed candidate failed its final probe. Retain the
            // guarded incumbent under rescue. Replacement rechecks its exact
            // ownership and live inventory before any network mutation.
            require(self.bind(phase.confirmed())? == old.binding)?;
            self.pending = Some(Pending::Restore(old.binding, ticket));
            Ok(Prepared::Restore)
        }
    }
    fn finish(&mut self, phase: Completion<'_>) -> Result<()> {
        verified(phase.check())?;
        self.rescue()?;
        let doc = phase.selected();
        let binding = self.bind(doc)?;
        self.machine.log.verify_live()?;
        let reuse = match self.pending.take().ok_or_else(invalid)? {
            Pending::Disarm {
                target,
                previous,
                revision,
            } => {
                let authority = phase.authority();
                require(
                    phase.committed()
                        && target == binding
                        && self.safety.native_forwarding(doc)
                        && authority.store().confirmed_disarm(doc.revision),
                )?;
                self.current(&protected_at(doc, revision), previous)?;
                self.machine.stage(
                    &self.safety,
                    Transition { authority, doc },
                    Stage::Disarm(self.safety.settings(doc)?),
                )?;
                let ticket = self.ticket(binding)?;
                require(ticket.generation != previous.generation)?;
                Some(ticket)
            }
            Pending::Activate(target, guarded) => {
                require(phase.committed() && target == binding)?;
                require(self.ticket(guarded.binding)?.generation == guarded.generation)?;
                if doc.kill_switch {
                    require(guarded.binding == binding)?;
                    Some(guarded)
                } else {
                    None
                }
            }
            Pending::Restore(old, guarded) => {
                require(self.ticket(guarded.binding)?.generation == guarded.generation)?;
                require(!phase.committed() && old == binding)?;
                None
            }
        };
        let ticket = if let Some(ticket) = reuse {
            ticket
        } else {
            self.machine
                .complete(&phase, &self.safety, binding.plan.launch)?;
            self.ticket(binding)?
        };
        verified(phase.check())?;
        self.publish(doc, ticket, phase.authority())
    }
    fn publish(&mut self, doc: &Document, ticket: Ticket, authority: Authority<'_>) -> Result<()> {
        require(self.active.is_none() && self.pending.is_none())?;
        trace("publish", authority);
        let mut sample = self.verify(doc, ticket)?;
        self.rescue()?;
        self.current(doc, ticket)?;
        verified(authority.check())?;
        if let Some(held) = self.machine.log.writer.shield.take() {
            held.release(Replacement {
                #[cfg(test)]
                disarmed: !doc.kill_switch,
                probe: &mut |final_inventory| {
                    trace(
                        if final_inventory.is_some() {
                            "revalidate"
                        } else {
                            "release"
                        },
                        authority,
                    );
                    if final_inventory.is_some() {
                        sample =
                            self.verify_under(doc, ticket, final_inventory, DnsRead::Admission)?;
                    }
                    verified(authority.check())?;
                    let store = authority.store();
                    let selected = verified(store.load())?;
                    require(
                        self.bind(&selected)? == ticket.binding
                            && (selected.kill_switch || store.confirmed_disarm(selected.revision)),
                    )?;
                    self.safety.custody(self.machine.log.state(), &selected)?;
                    if ticket.path == dispatch::PeerPath::Native {
                        self.parked(doc)?;
                    } else {
                        self.machine.check_engines(&self.safety)?;
                    }
                    self.current(doc, ticket)?;
                    if !sample.timely() {
                        eprintln!("handoff stale measurement");
                    }
                    require(
                        sample.timely()
                            && verified(authority.remaining())? > std::time::Duration::from_secs(3),
                    )
                },
            })?;
        }
        trace("published", authority);
        // Native forwarding is a recovery state, not a healthy proxy.
        if ticket.path == dispatch::PeerPath::Tunnel {
            self.active = Some(ticket);
        }
        Ok(())
    }
}
impl<S: Environment> Runtime for Adapter<S> {
    fn activation_budget(&self) -> ActivationBudget {
        ActivationBudget::ENGINE
    }
    fn check_edit(
        &self,
        confirmed: &Document,
        candidate: &Document,
    ) -> std::result::Result<(), crate::service::Error> {
        let live = self
            .machine
            .live
            .as_ref()
            .ok_or(crate::service::Error::Unavailable)?;
        self.safety
            .check_edit(confirmed, candidate, live.e.inventory())
    }
    fn supports(&self, confirmed: &Document, candidate: &Document) -> bool {
        self.safety.plan(candidate).is_ok()
            && self.machine.live.as_ref().is_some_and(|live| {
                self.safety
                    .preflight(confirmed, candidate, live.e.inventory())
                    .is_ok()
            })
    }
    fn feed_checks(&self) -> Option<crate::service::runner::Checks> {
        let ticket = self.active?;
        let generation = self.machine.log.state().get(Incumbent).ok()?;
        if ticket.generation != generation.id || self.pending.is_some() {
            return None;
        }
        self.safety.feed_checks(&generation.policy, generation.id)
    }
    fn recovery_pending(&self) -> bool {
        self.retry.waiting.is_some()
    }
    fn recovery(&mut self, doc: &Document) -> crate::service::RecoveryStatus {
        self.recovery_status(doc)
    }
    fn request_retry(
        &mut self,
        doc: &Document,
        ticket: &str,
        end: std::time::Duration,
    ) -> std::result::Result<(), crate::service::Error> {
        self.request(doc, ticket, end)
    }
    fn maintain(&mut self, lease: crate::service::Recovery<'_>) {
        if self.restore(lease.0).is_err() {
            eprintln!("minos: recovery unavailable");
            self.quarantine()
        }
    }
    fn periodic_observation(&self) -> bool {
        self.active.is_some()
    }
    fn ready(&mut self, doc: &Document) -> bool {
        if self.recovery_pending() {
            return false;
        }
        if self.active.is_some_and(|t| self.current(doc, t).is_ok()) {
            return true;
        }
        self.quarantine();
        false
    }
    fn observe(&mut self, doc: &Document) -> Option<Observation> {
        let ticket = self.active?;
        match self.verify_under(doc, ticket, None, DnsRead::Committed) {
            Ok(obs) => Some(obs),
            Err(_) => {
                if self.suspend(doc, ticket).is_err() {
                    self.quarantine()
                }
                None
            }
        }
    }
    fn quarantine(&mut self) {
        self.active = None;
        self.pending = None;
        self.retry.waiting = None;
        self.machine.stop_owned();
        // A latched controller will not poll again. Return the independent
        // writer to the watcher without removing any kernel protection.
        self.machine.log.writer.shield = None;
    }
    fn prepare(&mut self, phase: Preparation<'_>) -> Prepared {
        self.stage(phase).unwrap_or(Prepared::Uncertain)
    }
    fn complete(&mut self, phase: Completion<'_>) -> Decision {
        match self.finish(phase) {
            Ok(()) => Decision::Verified,
            Err(_) => Decision::Uncertain,
        }
    }
}

#[test]
fn pending_after_inventory_refuses_each_release_step() {
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    let root = std::env::temp_dir().join(format!("minos-release-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let uid = fs::metadata(&root).unwrap().uid();
    fs::create_dir_all(root.join("tmp/.uci")).unwrap();
    let delta = root.join("tmp/.uci/dhcp");
    let stage_during_probe = std::cell::Cell::new(false);
    let mut proof = Replacement {
        probe: &mut |_| {
            if stage_during_probe.get() {
                fs::write(&delta, b"+dhcp.cfg01=host\n")?;
            }
            Ok(())
        },
        disarmed: false,
    };
    proof.check_at(None, &root, uid).unwrap();
    // Pending at entry to a fast callback, or staged during a slower proof.
    fs::write(&delta, b"+dhcp.cfg01=host\n").unwrap();
    assert!(proof.check_at(None, &root, uid).is_err());
    fs::remove_file(&delta).unwrap();
    stage_during_probe.set(true);
    assert!(proof.check_at(None, &root, uid).is_err());
    fs::remove_dir_all(root).unwrap();
}
