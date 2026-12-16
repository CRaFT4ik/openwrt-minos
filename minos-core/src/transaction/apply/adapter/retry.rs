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
    pub(super) waiting: Option<(Ticket, Instant)>,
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

impl<S: Environment> Adapter<S> {
    fn intact(&mut self, doc: &Document, ticket: Ticket) -> Result<()> {
        require(
            self.safety.allow_recovery()
                && doc.kill_switch
                && self.pending.is_none()
                && self.safety.synced(),
        )?;
        self.current(doc, ticket)?;
        self.safety.custody(self.machine.log.state(), doc)?;
        self.safety.services(doc, false)?;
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
        require((exited || peer) && (!confirm || self.safety.peer_disconnected(mark)))?;
        for engine in &mut r.engines {
            verified(engine.park())?;
        }
        self.active = None;
        self.safety.quiesce()?;
        // Return the independent guard to the watcher between attempts. It
        // remains installed if the last attempt reached the relaunch boundary.
        self.machine.log.writer.shield = None;
        let due = self
            .retry
            .backoff
            .schedule(Instant::now())
            .ok_or_else(invalid)?;
        self.retry.waiting = Some((ticket, due));
        if exited {
            eprintln!("minos: owned engine exited, waiting for recovery")
        } else {
            eprintln!("minos: peer unavailable, waiting for recovery")
        }
        Ok(())
    }
    pub(super) fn restore(&mut self, authority: Authority<'_>) -> Result<()> {
        let (ticket, due) = self.retry.waiting.ok_or_else(invalid)?;
        require(self.active.is_none())?;
        verified(authority.check())?;
        let doc = verified(authority.store().load())?;
        self.current(&doc, ticket)?;
        if Instant::now() < due {
            return Ok(());
        }
        self.retry.waiting = None;
        attach(&mut self.machine.log, &self.safety)?;
        // Relaunch only under the real independent guard and the original
        // kernel selection. No allocator, policy install or journal advance.
        require(self.machine.log.writer.shield.is_some())?;
        self.rescue()?;
        self.intact(&doc, ticket)?;
        self.safety.quiesce()?;
        for index in 0..2 {
            self.rescue()?;
            verified(authority.check())?;
            let engine = &mut self.machine.running.as_mut().ok_or_else(invalid)?.engines[index];
            if engine.resume(|| self.safety.synced()).is_err() {
                self.rescue()?;
                verified(authority.check())?;
                return self.suspend(&doc, ticket);
            }
        }
        self.rescue()?;
        verified(authority.check())?;
        self.publish(&doc, ticket, authority)?;
        self.retry.backoff.success(Instant::now());
        eprintln!("minos: confirmed generation recovered");
        Ok(())
    }
}
