//! Internal first-adoption boundary only. No RPC, provider operations,
//! runtime approval or production receipt issuer in this phase.
use super::{now, Controller, Error, Scope, StoreError};
use crate::store::trial::Trial;
use std::time::Duration;

pub(super) struct Start {
    pub(super) id: String,
    pub(super) base_revision: String,
    pub(super) ticket: String,
}

pub(crate) struct Reconciled(Trial);
impl Reconciled {
    pub(crate) fn checked(self) -> Trial {
        self.0
    }

    // A real issuer must witness verified restoration or activation, with
    // exclusion held and the manifest checked. No such issuer is wired yet.
    #[cfg(test)]
    pub(crate) fn synthetic(due: &Trial, bytes: &[u8]) -> Result<Self, StoreError> {
        if !due.matches(bytes) {
            return Err(StoreError::Conflict);
        }
        Ok(Self(due.clone()))
    }
}

impl Controller {
    /// Future single-writer coordinator only. The caller must already hold
    /// independent rescue and have synced a recovery manifest for next.
    /// No client-provided path, candidate or recovery bytes are permitted.
    /// Any ambiguous error requires recovery before the writer may proceed.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn stage_adoption(
        &mut self,
        scope: Scope,
        start: &Start,
        next: u64,
        manifest: &[u8],
        end: Duration,
    ) -> Result<Trial, Error> {
        if self.uncertain || self.runtime.recovery_pending() {
            return Err(Error::Unavailable);
        }
        let current = self.store.first_revision().map_err(|e| {
            if e == StoreError::Conflict {
                Error::Conflict
            } else {
                Error::Uncertain
            }
        })?;
        if current != next {
            return Err(Error::Conflict);
        }
        let (confirmed, deadline) = self.proposals.consume(scope, start, next, end)?;
        let candidate = confirmed
            .revalidate(deadline)
            .map_err(|_| Error::ExpiredEdit)?;
        self.edits.clear();
        let live = self
            .store
            .stage_trial(candidate, next, manifest, || {
                now().is_ok_and(|at| at < deadline)
            })
            .map_err(|_| Error::Uncertain)?;
        if now().map_err(|_| Error::Uncertain)? >= deadline {
            return Err(Error::Uncertain);
        }
        Ok(live)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::Document, service::Unavailable, store::Store};
    #[test]
    fn closed_until_external_reconciliation_and_no_tickets_after_restart() {
        let path = std::env::temp_dir().join(format!("minos-trial-start-{}", std::process::id()));
        let open = || Store::open_for_test(&path).unwrap();
        let mut controller = Controller::new(open(), Unavailable).unwrap();
        let key = Start {
            id: "a".repeat(32),
            base_revision: "0".into(),
            ticket: "b".repeat(32),
        };
        assert!(matches!(
            controller.stage_adoption(
                [3; 32],
                &key,
                1,
                b"manifest",
                now().unwrap() + Duration::from_secs(30)
            ),
            Err(Error::ExpiredEdit)
        ));
        assert_eq!(controller.store.first_revision(), Ok(1));
        controller
            .store
            .stage_trial(Document::default(), 1, b"manifest", || true)
            .unwrap();
        drop(controller);
        assert!(matches!(
            Controller::new(open(), Unavailable),
            Err(Error::Uncertain)
        ));
        std::fs::remove_dir_all(path).unwrap();
    }
}
