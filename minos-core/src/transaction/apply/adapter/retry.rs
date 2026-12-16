#[cfg(test)]
mod tests {
    use super::*;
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
    fn exhaustion_only_retains_verified_direct_and_never_resumes() {
        let mut b = Backoff::default();
        let now = Instant::now();
        for _ in 0..5 {
            assert!(b.next(now, true).unwrap().is_some());
        }
        assert!(b.next(now, true).unwrap().is_none());
        assert!(b.next(now, false).is_err());
        assert!(!retry_due(now, None, || Ok(())).unwrap());
        assert!(retry_due(now, None, || Err(invalid())).is_err());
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

use super::*;
use crate::xray::runtime::{PathLoss, Transient};
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct Retry {
    pub(super) waiting: Option<(Ticket, Option<Instant>, PathLoss)>,
    backoff: Backoff,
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
    fn next(&mut self, now: Instant, direct: bool) -> Result<Option<Instant>> {
        let at = self.schedule(now);
        require(at.is_some() || direct)?;
        Ok(at)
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

impl<S: Environment> Adapter<S> {
    // Renew only by matching a full snapshot on the original uninterrupted
    // watch. An expired or invalid watch can never recover here.
    fn continuity(&mut self, doc: &Document, ticket: Ticket) -> Result<()> {
        self.current(doc, ticket)?;
        self.safety.custody(self.machine.log.state(), doc)?;
        let live = self.machine.live.as_mut().ok_or_else(invalid)?;
        verified(live.e.reobserve())?;
        self.current(doc, ticket)
    }
    fn parked(&mut self, doc: &Document) -> Result<bool> {
        let before = self.machine.direct_pid(&self.safety)?;
        if before.is_some() {
            self.safety.parked_direct(doc)?;
            require(self.machine.direct_pid(&self.safety)? == before)?;
            Ok(true)
        } else {
            self.safety.quiesce()?;
            Ok(false)
        }
    }
    fn intact(&mut self, doc: &Document, ticket: Ticket) -> Result<()> {
        require(
            self.safety.allow_recovery()
                && doc.kill_switch
                && self.pending.is_none()
                && self.safety.synced(),
        )?;
        self.current(doc, ticket)?;
        self.safety.custody(self.machine.log.state(), doc)?;
        let direct = self.machine.direct_pid(&self.safety)?;
        self.safety.services(doc, direct.is_some())?;
        self.inventory(doc, None)?;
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
            require(self.safety.peer_disconnected(mark)?)?;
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
        self.machine.log.writer.shield = None;
        let due = self.retry.backoff.next(Instant::now(), direct)?;
        self.retry.waiting = Some((ticket, due, loss));
        if due.is_none() {
            eprintln!("minos: peer retries exhausted, supervising Direct only");
        } else if loss == PathLoss::Exit {
            eprintln!("minos: owned engine exited, waiting for recovery")
        } else {
            eprintln!("minos: peer unavailable, waiting for recovery")
        }
        Ok(())
    }
    pub(super) fn restore(&mut self, authority: Authority<'_>) -> Result<()> {
        let (ticket, due, loss) = self.retry.waiting.ok_or_else(invalid)?;
        require(self.active.is_none())?;
        verified(authority.check())?;
        let doc = verified(authority.store().load())?;
        let ready = stage(
            "backoff continuity",
            retry_due(Instant::now(), due, || self.continuity(&doc, ticket)),
        )?;
        let retained = self.machine.direct_pid(&self.safety)?.is_some();
        if !ready && !retained {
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
        // kernel selection. No allocator, policy install or journal advance.
        require(self.machine.log.writer.shield.is_some())?;
        stage("guard check", self.rescue())?;
        stage("policy verification", self.intact(&doc, ticket))?;
        let direct = stage("listener check", self.parked(&doc))?;
        require(direct == retained)?;
        if !ready {
            // The independently owned Direct service needs fresh kernel
            // evidence on every tick, even after the last peer retry.
            self.continuity(&doc, ticket)?;
            verified(authority.check())?;
            self.machine.log.writer.shield = None;
            return Ok(());
        }
        self.retry.waiting = None;
        verified(authority.check())?;
        let mark = self.machine.log.state().get(Incumbent)?.policy.socket;
        // A peer that returns during a failed TLS attempt can no longer be
        // proven disconnected. Avoid that attempt while refusal persists.
        // TCP success only permits the usual full authenticated qualification.
        if stage(
            "endpoint check",
            still_down(loss, || self.safety.peer_disconnected(mark)),
        )? {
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
                return stage("loss confirmation", self.suspend(&doc, ticket));
            }
        }
        self.rescue()?;
        verified(authority.check())?;
        stage("publication continuity", self.continuity(&doc, ticket))?;
        stage("publication", self.publish(&doc, ticket, authority))?;
        self.retry.backoff.success(Instant::now());
        eprintln!("minos: confirmed generation recovered");
        Ok(())
    }
}
