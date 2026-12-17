#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_forwarding_needs_exact_confirmed_disarm_for_each_recovery() {
        let path = std::env::temp_dir().join(format!("minos-retry-{}", std::process::id()));
        let mut store = Store::open_for_test(&path).unwrap();
        let mut doc = store.load().unwrap();
        assert!(native_authority(&store, &doc).is_err());
        doc.kill_switch = false;
        doc.revision = store.stage(doc.clone(), 0).unwrap();
        assert!(native_authority(&store, &doc).is_err());
        store.confirm(doc.revision).unwrap();
        assert!(native_authority(&store, &doc).is_ok());
        let mut forged = doc.clone();
        forged.router_vpn = !forged.router_vpn;
        assert!(native_authority(&store, &forged).is_err());
        let mut rearmed = doc.clone();
        rearmed.kill_switch = true;
        let next = store.stage(rearmed, doc.revision).unwrap();
        assert!(native_authority(&store, &doc).is_err());
        store.confirm(next).unwrap();
        assert!(native_authority(&store, &doc).is_err());
        std::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn bounded_backoff_across_flapping_paths() {
        let mut backoff = Backoff::default();
        let mut now = Instant::now();
        for delay in [4, 8, 16, 32, 60] {
            let due = backoff.schedule(now).unwrap();
            assert_eq!(due, now + Duration::from_secs(delay));
            now = due;
            backoff.success(now);
        }
        // Compare separate outcomes after the last successful publication.
        let mut flapping = Backoff { ..backoff };
        assert!(flapping.schedule(now + Duration::from_secs(299)).is_none());
        assert_eq!(
            backoff.schedule(now + Duration::from_secs(300)),
            Some(now + Duration::from_secs(304))
        );
    }
    #[test]
    fn disconnected_pair_stays_parked_until_reachable() {
        let mut retry = Backoff::default();
        let mut now = Instant::now();
        let loss = PathLoss::Peer(Transient::Disconnect);
        for delay in [4, 8, 16] {
            let due = retry.schedule(now).unwrap();
            assert_eq!(due, now + Duration::from_secs(delay));
            assert!(still_down(loss, || Ok(true)).unwrap());
            now = due;
        }
        assert!(!still_down(loss, || Ok(false)).unwrap());
        assert!(still_down(loss, || Err(invalid())).is_err());
        // A child exit or HTTP reply is not a grant to open a direct socket.
        for other in [PathLoss::Exit, PathLoss::Peer(Transient::Reply)] {
            assert!(!still_down(other, || panic!("unexpected direct connection")).unwrap());
        }
    }
    #[test]
    fn backoff_maintains_continuity_before_due_and_before_guard_acquisition() {
        let start = Instant::now();
        for delay in [4, 8, 16, 32, 60] {
            let due = start + Duration::from_secs(delay);
            let mut expires = start + Duration::from_secs(10);
            for seconds in (4..=delay).step_by(4) {
                let at = start + Duration::from_secs(seconds);
                let ready = retry_due(at, Some(due), || {
                    require(at < expires)?;
                    expires = at + Duration::from_secs(10);
                    Ok(())
                })
                .unwrap();
                assert_eq!(ready, at == due);
            }
            // In the guest guard acquisition alone took three seconds.
            assert!(due + Duration::from_secs(3) < expires);
            for at in [start, due] {
                assert!(retry_due(at, Some(due), || Err(invalid())).is_err());
            }
        }
    }
    #[test]
    fn exhaustion_never_resumes_automatically() {
        let mut b = Backoff::default();
        let now = Instant::now();
        for _ in 0..5 {
            assert!(b.schedule(now).is_some());
        }
        assert!(b.schedule(now).is_none());
        assert!(!retry_due(now, None, || Ok(())).unwrap());
        assert!(retry_due(now, None, || Err(invalid())).is_err());
    }
    #[test]
    fn slow_operator_failure_has_full_cooldown_without_new_automatic_budget() {
        let start = Instant::now();
        let mut retry = Retry::default();
        for _ in 0..5 {
            assert!(retry.backoff.schedule(start).is_some());
        }
        let loss = PathLoss::Peer(Transient::Reply);
        retry.waiting = Some(Waiting {
            ticket: Ticket {
                binding: Binding {
                    digest: [0; 32],
                    plan: Plan {
                        epoch: 1,
                        launch: true,
                    },
                },
                generation: 1,
                path: PeerPath::Tunnel,
            },
            action: Action::Queued {
                expires: start + Duration::from_secs(10),
            },
            loss,
            direct: false,
        });
        let finish = start + Duration::from_secs(15);
        let action = retry.next(finish).unwrap();
        let status = action.report(1, retry.backoff.attempt, false, loss, finish);
        assert_eq!(status.seconds, 60);
        assert!(status.ticket.is_none());
        assert!(action.due(finish + WINDOW).unwrap().is_none());
        assert!(action
            .report(1, 5, false, loss, finish + WINDOW)
            .ticket
            .is_some());
    }
    #[test]
    fn long_outage_does_not_restart_the_budget() {
        let mut b = Backoff::default();
        let mut now = Instant::now();
        for _ in 0..5 {
            now = b.schedule(now).unwrap() + Duration::from_secs(70);
        }
        assert!(b.schedule(now).is_none());
    }
}

mod operator;
use super::*;
use crate::xray::runtime::{PathLoss, Transient};
use dispatch::PeerPath;
use operator::{Action, WINDOW};
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct Retry {
    pub(super) waiting: Option<Waiting>,
    cooldown: Option<Instant>,
    backoff: Backoff,
}
impl Retry {
    // Start the full cooldown on completion, even if a failed probe
    // consumed most of its own deadline. Never reset automatic backoff.
    fn finish(&mut self, now: Instant) {
        if self
            .waiting
            .take()
            .is_some_and(|w| matches!(w.action, Action::Queued { .. }))
        {
            self.cooldown = Some(now + WINDOW);
        }
    }
    fn next(&mut self, now: Instant) -> Result<Action> {
        self.finish(now);
        Action::new(
            self.backoff.schedule(now),
            self.cooldown.unwrap_or(now).max(now),
        )
    }
}
#[derive(Clone, Copy)]
pub(super) struct Waiting {
    ticket: Ticket,
    action: Action,
    loss: PathLoss,
    direct: bool,
}
#[derive(Default)]
struct Backoff {
    attempt: usize,
    healthy: Option<Instant>,
}
impl Backoff {
    fn success(&mut self, now: Instant) {
        self.healthy = Some(now)
    }
    fn schedule(&mut self, now: Instant) -> Option<Instant> {
        if self
            .healthy
            .take()
            .is_some_and(|start| now.duration_since(start) >= Duration::from_secs(300))
        {
            self.attempt = 0;
        }
        let delay = [4, 8, 16, 32, 60].get(self.attempt).copied()?;
        self.attempt += 1;
        Some(now + Duration::from_secs(delay))
    }
}

// The wait is longer than the topology lease. Sample on every timer
// tick, including the due tick before entering a slow guard acquisition.
fn retry_due(
    now: Instant,
    due: Option<Instant>,
    reobserve: impl FnOnce() -> Result<()>,
) -> Result<bool> {
    reobserve()?;
    Ok(due.is_some_and(|at| now >= at))
}

fn still_down(loss: PathLoss, check: impl FnOnce() -> Result<bool>) -> Result<bool> {
    Ok(loss == PathLoss::Peer(Transient::Disconnect) && check()?)
}
fn stage<T>(label: &'static str, result: Result<T>) -> Result<T> {
    result.inspect_err(|_| eprintln!("minos: recovery stopped during {label}"))
}

fn native_authority(store: &Store, d: &Document) -> Result<()> {
    require(
        !d.kill_switch
            && store.confirmed_disarm(d.revision)
            && verified(source(&verified(store.load())?))? == verified(source(d))?,
    )
}

impl<S: Environment> Adapter<S> {
    // No VPN status is issued from this measurement. Its deadline bounds
    // release only after checking listener vacancy and the new receipt.
    pub(super) fn verify_native(
        &mut self,
        doc: &Document,
        ticket: Ticket,
        withdrawing: Option<&crate::rescue::Held>,
        mode: DnsRead,
    ) -> Result<Observation> {
        require(!doc.kill_switch && self.safety.native_forwarding(doc))?;
        let direct = self.parked(doc)?;
        self.safety.services(doc, direct, mode)?;
        let stamp = verified(Observation::now(doc.revision, None, None, None))?;
        self.inventory(doc, withdrawing, mode)?;
        require(self.parked(doc)? == direct)?;
        self.current(doc, ticket)?;
        require(stamp.timely())?;
        Ok(stamp)
    }

    fn forward(
        &mut self,
        authority: Authority<'_>,
        doc: &Document,
        ticket: Ticket,
        path: PeerPath,
    ) -> Result<Ticket> {
        native_authority(authority.store(), doc)?;
        require(
            path != ticket.path
                && self.safety.native_forwarding(doc)
                && self.machine.log.writer.shield.is_some(),
        )?;
        self.current(doc, ticket)?;
        self.rescue()?;
        let parked = path == PeerPath::Native;
        if parked {
            self.parked(doc)?;
        } else {
            self.machine.check_engines(&self.safety)?;
        }
        let settings = self.safety.settings(doc)?;
        let m = &mut self.machine;
        let r = m.running.as_mut().ok_or_else(invalid)?;
        require(r.needed == [true, true])?;
        // Both tunnel engines are deliberately parked and their sockets
        // vacant. Keep checking any independent Direct engine in stage().
        if parked {
            r.needed = [false, false];
        }
        let result = m.stage(
            &self.safety,
            Transition { authority, doc },
            Stage::Peer(settings, path),
        );
        m.running.as_mut().ok_or_else(invalid)?.needed = [true, true];
        result?;
        let next = Ticket {
            path,
            ..self.ticket(ticket.binding)?
        };
        require(next.generation != ticket.generation)?;
        self.publish(doc, next, authority)?;
        Ok(next)
    }

    // Renew only by matching a full snapshot on the original uninterrupted
    // watch. An expired or invalid watch can never recover here.
    fn continuity(&mut self, doc: &Document, ticket: Ticket) -> Result<()> {
        self.current(doc, ticket)?;
        self.safety.custody(self.machine.log.state(), doc)?;
        let live = self.machine.live.as_mut().ok_or_else(invalid)?;
        verified(live.e.reobserve())?;
        self.current(doc, ticket)
    }
    pub(super) fn parked(&mut self, doc: &Document) -> Result<bool> {
        let r = self.machine.running.as_ref().ok_or_else(invalid)?;
        require(r.needed == [true, true])?;
        for engine in &r.engines {
            verified(engine.verify_parked())?;
        }
        let before = self.machine.direct_pid(&self.safety)?;
        if before.is_some() {
            self.safety.parked_direct(doc)?;
            require(self.machine.direct_pid(&self.safety)? == before)?;
            Ok(true)
        } else {
            self.safety.quiesce(&listener_ports(doc))?;
            Ok(false)
        }
    }
    fn intact(&mut self, doc: &Document, ticket: Ticket) -> Result<()> {
        require(
            self.safety.allow_recovery()
                && (doc.kill_switch || self.safety.native_forwarding(doc))
                && self.pending.is_none()
                && self.safety.synced(),
        )?;
        self.current(doc, ticket)?;
        self.safety.custody(self.machine.log.state(), doc)?;
        let direct = self.machine.direct_pid(&self.safety)?;
        self.safety
            .services(doc, direct.is_some(), DnsRead::Admission)?;
        self.inventory(doc, None, DnsRead::Admission)?;
        self.current(doc, ticket)
    }
    // Only after an observation of an active published generation or a
    // controlled reconnect. Never called by prepare, complete or startup.
    pub(super) fn suspend(&mut self, doc: &Document, ticket: Ticket) -> Result<()> {
        self.intact(doc, ticket)?;
        let mark = self.machine.log.state().get(Incumbent)?.policy.socket;
        let r = self.machine.running.as_mut().ok_or_else(invalid)?;
        require(r.needed == [true, true])?;
        let mut exited = false;
        let mut peer = false;
        let mut confirm = false;
        for engine in &mut r.engines {
            match verified(engine.loss(self.safety.synced()))? {
                Some(PathLoss::Exit) => exited = true,
                Some(PathLoss::Peer(loss)) => {
                    peer = true;
                    confirm |= loss == Transient::Disconnect;
                }
                None => (),
            }
        }
        let loss = if confirm {
            require(self.safety.peer_disconnected(doc, mark)?)?;
            PathLoss::Peer(Transient::Disconnect)
        } else if exited {
            PathLoss::Exit
        } else {
            require(peer)?;
            PathLoss::Peer(Transient::Reply)
        };
        for engine in &mut r.engines {
            verified(engine.park())?;
        }
        self.active = None;
        let direct = self.parked(doc)?;
        self.wait(ticket, loss, direct)
    }
    fn wait(&mut self, ticket: Ticket, loss: PathLoss, direct: bool) -> Result<()> {
        // Return the independent guard to the watcher between attempts. It
        // remains installed if the last attempt reached the relaunch boundary.
        let live = self.machine.live.as_mut().ok_or_else(invalid)?;
        verified(live.e.reobserve())?;
        // A failed attempt under native forwarding must prove the same
        // fallback again before removing a temporarily acquired rescue.
        if ticket.path == PeerPath::Tunnel {
            self.machine.log.writer.shield = None;
        }
        let action = self.retry.next(Instant::now())?;
        self.retry.waiting = Some(Waiting {
            ticket,
            action,
            loss,
            direct,
        });
        if matches!(action, Action::Exhausted { .. }) {
            eprintln!("minos: automatic retries exhausted, maintaining verified policy");
        } else if loss == PathLoss::Exit {
            eprintln!("minos: owned engine exited, waiting for recovery")
        } else {
            eprintln!("minos: peer unavailable, waiting for recovery")
        }
        Ok(())
    }
    pub(super) fn restore(&mut self, authority: Authority<'_>) -> Result<()> {
        let Waiting {
            ticket,
            action,
            loss,
            direct: expected,
        } = self.retry.waiting.ok_or_else(invalid)?;
        let due = action.due(Instant::now())?;
        require(self.active.is_none())?;
        verified(authority.check())?;
        let doc = verified(authority.store().load())?;
        if !doc.kill_switch {
            native_authority(authority.store(), &doc)?;
            require(self.safety.native_forwarding(&doc))?;
        } else {
            require(ticket.path == PeerPath::Tunnel)?;
        }
        let ready = stage(
            "backoff continuity",
            retry_due(Instant::now(), due, || self.continuity(&doc, ticket)),
        )?;
        let retained = self.machine.direct_pid(&self.safety)?.is_some();
        require(retained == expected)?;
        if !doc.kill_switch {
            // The first timer tick after classified loss replaces only the
            // client jump. No guard is acquired on idle or disconnected ticks.
            self.intact(&doc, ticket)?;
            require(self.parked(&doc)? == retained)?;
            verified(authority.check())?;
            if ticket.path == PeerPath::Tunnel {
                attach(&mut self.machine.log, &self.safety)?;
                let next = self.forward(authority, &doc, ticket, PeerPath::Native)?;
                self.retry.waiting.as_mut().ok_or_else(invalid)?.ticket = next;
                return Ok(());
            }
            if !ready {
                self.retry
                    .waiting
                    .as_mut()
                    .ok_or_else(invalid)?
                    .action
                    .refresh(Instant::now())?;
                return Ok(());
            }
            let mark = self.machine.log.state().get(Incumbent)?.policy.socket;
            if still_down(loss, || self.safety.peer_disconnected(&doc, mark))? {
                verified(authority.check())?;
                return self.wait(ticket, loss, retained);
            }
        }
        if !ready && !retained && due.is_some() {
            return Ok(());
        }
        if ready {
            eprintln!("minos: checking guard for recovery");
        }
        stage(
            "guard acquisition",
            attach(&mut self.machine.log, &self.safety),
        )?;
        // Relaunch only under the real independent guard and the original
        // kernel selection. Guarded recovery reuses the unchanged generation.
        // Opt-out needs a fresh journalled dispatch after requalification.
        require(self.machine.log.writer.shield.is_some())?;
        stage("guard check", self.rescue())?;
        stage("policy verification", self.intact(&doc, ticket))?;
        let direct = stage("listener check", self.parked(&doc))?;
        require(direct == retained)?;
        if !ready {
            // Keep checking guarded evidence on every tick while Direct
            // remains active or an exhausted generation awaits consent.
            self.continuity(&doc, ticket)?;
            verified(authority.check())?;
            self.machine.log.writer.shield = None;
            self.retry
                .waiting
                .as_mut()
                .ok_or_else(invalid)?
                .action
                .refresh(Instant::now())?;
            return Ok(());
        }
        if matches!(action, Action::Queued { .. }) {
            action.due(Instant::now())?;
        }
        verified(authority.check())?;
        let mark = self.machine.log.state().get(Incumbent)?.policy.socket;
        // A peer that returns during a failed TLS attempt can no longer be
        // proven disconnected. Avoid that attempt while refusal persists.
        // TCP success only permits the usual full authenticated qualification.
        if doc.kill_switch
            && stage(
                "endpoint check",
                still_down(loss, || self.safety.peer_disconnected(&doc, mark)),
            )?
        {
            self.rescue()?;
            verified(authority.check())?;
            return stage("retry scheduling", self.wait(ticket, loss, direct));
        }
        for index in 0..2 {
            stage("engine continuity", self.continuity(&doc, ticket))?;
            self.rescue()?;
            verified(authority.check())?;
            let engine = &mut self.machine.running.as_mut().ok_or_else(invalid)?.engines[index];
            if let Err(fault) = engine.resume(|| self.safety.synced()) {
                eprintln!("minos: engine requalification failed ({fault:?})");
                self.rescue()?;
                verified(authority.check())?;
                stage("loss confirmation", self.suspend(&doc, ticket))?;
                if ticket.path == PeerPath::Native {
                    self.publish(&doc, ticket, authority)?;
                }
                return Ok(());
            }
        }
        self.rescue()?;
        verified(authority.check())?;
        stage("publication continuity", self.continuity(&doc, ticket))?;
        if ticket.path == PeerPath::Native {
            self.forward(authority, &doc, ticket, PeerPath::Tunnel)?;
        } else {
            stage("publication", self.publish(&doc, ticket, authority))?;
        }
        let now = Instant::now();
        self.retry.finish(now);
        self.retry.backoff.success(now);
        eprintln!("minos: confirmed generation recovered");
        Ok(())
    }
}
