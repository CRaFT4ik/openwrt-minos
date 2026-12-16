//! The action is part of the parked generation. A fresh random identifier
//! is minted only when entering exhaustion or renewing its consent window
//! on a maintenance tick. Reads cannot create, queue or extend attempts.
use super::*;
use crate::service::{
    self,
    reconnect::{Cause, Phase},
    RecoveryStatus,
};
use std::io::Read;

pub(super) const WINDOW: Duration = Duration::from_secs(60);
#[derive(Clone, Copy)]
pub(super) enum Action {
    Automatic(Instant),
    Exhausted { opens: Instant, id: u128 },
    Queued { expires: Instant },
}
impl Action {
    pub(super) fn new(due: Option<Instant>, opens: Instant) -> Result<Self> {
        if let Some(at) = due {
            return Ok(Self::Automatic(at));
        }
        let mut bytes = [0; 16];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        Ok(Self::Exhausted {
            opens,
            id: u128::from_be_bytes(bytes),
        })
    }
    pub(super) fn refresh(&mut self, now: Instant) -> Result<()> {
        if matches!(*self, Self::Exhausted { opens, .. } if now >= opens + WINDOW) {
            *self = Self::new(None, now)?;
        }
        Ok(())
    }
    fn ticket(self, now: Instant) -> Option<String> {
        match self {
            Self::Exhausted { opens, id } if (opens..opens + WINDOW).contains(&now) => {
                Some(format!("{id:032x}"))
            }
            _ => None,
        }
    }
    pub(super) fn accept(&mut self, expected: &str, now: Instant) -> Result<()> {
        require(self.ticket(now).as_deref() == Some(expected))?;
        *self = Self::Queued {
            expires: now + Duration::from_secs(10),
        };
        Ok(())
    }
    pub(super) fn due(self, now: Instant) -> Result<Option<Instant>> {
        Ok(match self {
            Self::Automatic(due) => Some(due),
            Self::Queued { expires } => {
                require(now < expires)?;
                Some(now)
            }
            Self::Exhausted { .. } => None,
        })
    }
    pub(super) fn report(
        self,
        revision: u64,
        attempt: usize,
        direct: bool,
        loss: PathLoss,
        now: Instant,
    ) -> RecoveryStatus {
        let (state, due) = match self {
            Self::Automatic(due) => (Phase::Waiting, due),
            Self::Exhausted { opens, .. } => (Phase::Exhausted, opens),
            Self::Queued { .. } => (Phase::Queued, now),
        };
        let delay = due.saturating_duration_since(now);
        let seconds = delay.as_secs() + u64::from(delay.subsec_nanos() != 0);
        RecoveryStatus {
            revision: revision.to_string(),
            state,
            attempt: attempt as u8,
            direct,
            cause: match loss {
                PathLoss::Peer(_) => Cause::Peer,
                PathLoss::Exit => Cause::Engine,
            },
            seconds: seconds.min(60) as u8,
            ticket: self.ticket(now),
        }
    }
}

impl<S: Environment> Adapter<S> {
    pub(in super::super) fn recovery_status(&mut self, doc: &Document) -> RecoveryStatus {
        let Some(wait) = self.retry.waiting else {
            return RecoveryStatus::inactive(doc.revision, self.active.is_some());
        };
        if self.active.is_some()
            || self.pending.is_some()
            || !self.safety.synced()
            || self.current(doc, wait.ticket).is_err()
            || self
                .machine
                .direct_pid(&self.safety)
                .map(|p| p.is_some())
                .ok()
                != Some(wait.direct)
        {
            return RecoveryStatus::inactive(doc.revision, false);
        }
        wait.action.report(
            doc.revision,
            self.retry.backoff.attempt,
            wait.direct,
            wait.loss,
            Instant::now(),
        )
    }
    pub(in super::super) fn request(
        &mut self,
        doc: &Document,
        expected: &str,
        end: Duration,
    ) -> std::result::Result<(), service::Error> {
        let state = self.recovery_status(doc);
        if state.ticket.as_deref() != Some(expected) {
            return Err(service::Error::ExpiredEdit);
        }
        let wait = self
            .retry
            .waiting
            .as_mut()
            .ok_or(service::Error::Unavailable)?;
        if service::now()? >= end {
            return Err(service::Error::Unavailable);
        }
        let now = Instant::now();
        wait.action
            .accept(expected, now)
            .map_err(|_| service::Error::ExpiredEdit)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ticket_expires_rotates_and_is_consumed_once() {
        let now = Instant::now();
        for direct in [true, false] {
            let mut action = Action::new(None, now).unwrap();
            let status =
                |a: &Action, at| a.report(7, 5, direct, PathLoss::Peer(Transient::Disconnect), at);
            let first = status(&action, now);
            assert!(first.valid());
            assert_eq!(first.direct, direct);
            let token = first.ticket.unwrap();
            assert_eq!(status(&action, now).ticket.as_ref(), Some(&token));
            assert!(action.accept("wrong", now).is_err());
            let expiry = now + WINDOW;
            assert!(status(&action, expiry).ticket.is_none());
            assert!(action.accept(&token, expiry).is_err());
            action.refresh(expiry).unwrap();
            let fresh = status(&action, expiry).ticket.unwrap();
            assert_ne!(token, fresh);
            assert!(action.accept(&token, expiry).is_err());
            action.accept(&fresh, expiry).unwrap();
            assert!(action.accept(&fresh, expiry).is_err());
            assert_eq!(status(&action, expiry).state, Phase::Queued);
            assert!(action.due(expiry + Duration::from_secs(30)).is_err());
            let mut next = Action::new(None, expiry + WINDOW).unwrap();
            assert_eq!(status(&next, expiry).seconds, 60);
            assert!(status(&next, expiry).ticket.is_none());
            assert!(next.accept(&fresh, expiry).is_err());
            let ticket = status(&next, expiry + WINDOW).ticket.unwrap();
            assert_ne!(fresh, ticket);
            assert!(next.accept(&ticket, expiry).is_err());
            next.accept(&ticket, expiry + WINDOW).unwrap();
        }
    }
}
