//! First adoption is a special form of pending selection. Publish its
//! recovery identity in the same rename, never as a second commit record.
//! Even after rollback keep the candidate slot as evidence until reconciliation.
//! Thus missing state cannot masquerade as an empty factory directory.
use super::*;
use std::sync::Arc;
#[cfg(test)]
mod space;
#[cfg(test)]
mod tests;

pub(super) enum Mode {
    Edit,
    Refresh,
    Trial([u8; 32]),
}

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Anchor {
    candidate: [u8; 32],
    manifest: [u8; 32],
    checksum: [u8; 32],
}

fn manifest(next: u64, bytes: &[u8]) -> Result<[u8; 32]> {
    if bytes.is_empty() {
        return Err(StoreError::Invalid);
    }
    Ok(Sha256::new()
        .chain_update(b"minos-trial-manifest-v1")
        .chain_update(next.to_be_bytes())
        .chain_update(bytes)
        .finalize()
        .into())
}

impl State {
    fn sealed(mut self, mut a: Anchor) -> Result<Self> {
        a.checksum = [0; 32];
        self.format = Format::TrialV1(a);
        let bytes = serde_json::to_vec(&self).map_err(|_| StoreError::Invalid)?;
        a.checksum = Sha256::digest(bytes).into();
        self.format = Format::TrialV1(a);
        Ok(self)
    }
    pub(super) fn for_mode(self, mode: Mode, bytes: &[u8]) -> Result<Self> {
        let Mode::Trial(manifest) = mode else {
            return Ok(self);
        };
        self.sealed(Anchor {
            candidate: digest(Some(bytes)),
            manifest,
            checksum: [0; 32],
        })
    }
    pub(super) fn check_anchor(self, raw: &[u8]) -> Result<()> {
        let Format::TrialV1(a) = self.format else {
            return Ok(());
        };
        if self.high == 0
            || a.manifest == [0; 32]
            || a.candidate == [0; 32]
            || (self.confirmed != 0
                && (self.pending || self.confirmed != self.high || self.sha256 != a.candidate))
            || (self.confirmed == 0 && self.sha256 != [0; 32])
            || self.sealed(a)? != self
            || serde_json::to_vec(&self).map_err(|_| StoreError::Invalid)? != raw
        {
            return Err(StoreError::Invalid);
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Pending,
    Restore,
    Finalize,
}

/// A classification under this writer only. Never a claim of runtime health.
#[cfg_attr(test, derive(Clone))]
pub(crate) struct Trial {
    state: State,
    writer: Arc<()>,
}
impl Trial {
    pub(crate) fn outcome(&self) -> Outcome {
        if self.state.pending {
            Outcome::Pending
        } else if self.state.confirmed == 0 {
            Outcome::Restore
        } else {
            Outcome::Finalize
        }
    }
    pub(crate) fn revision(&self) -> u64 {
        self.state.high
    }
    pub(crate) fn matches(&self, bytes: &[u8]) -> bool {
        matches!(self.state.format,Format::TrialV1(a) if manifest(self.revision(),bytes)==Ok(a.manifest))
    }
    pub(crate) fn verify(&self, s: &Store) -> Result<()> {
        self.check(s).map(drop)
    }
    fn check(&self, s: &Store) -> Result<Anchor> {
        if self.state != s.state || !Arc::ptr_eq(&self.writer, &s.schedule_lock) {
            return Err(StoreError::Conflict);
        }
        s.trial()?.ok_or(StoreError::Conflict)?;
        let Format::TrialV1(a) = self.state.format else {
            return Err(StoreError::Conflict);
        };
        Ok(a)
    }
}

impl Store {
    pub(crate) fn first_revision(&self) -> Result<u64> {
        self.check_confirmed()?;
        if self.state.confirmed != 0 {
            return Err(StoreError::Conflict);
        }
        self.state.high.checked_add(1).ok_or(StoreError::Conflict)
    }
    /// The caller has persisted and verified its private recovery manifest.
    /// No external effect is allowed until after this call returns a current
    /// pending ticket and the caller checks the action deadline again.
    pub(crate) fn stage_trial(
        &mut self,
        doc: Document,
        next: u64,
        backup: &[u8],
        admit: impl FnOnce() -> bool,
    ) -> Result<Trial> {
        if self.first_revision()? != next {
            return Err(StoreError::Conflict);
        }
        self.stage_candidate(doc, 0, Mode::Trial(manifest(next, backup)?), admit)?;
        let live = self.trial()?.ok_or(StoreError::Invalid)?;
        if live.revision() != next || live.outcome() != Outcome::Pending || !live.matches(backup) {
            return Err(StoreError::Invalid);
        }
        Ok(live)
    }
    // Authenticate the same buffer we decode. A second slot read after
    // verifying the obligation would not be covered by its digest.
    pub(super) fn trial_document(&self) -> Result<Document> {
        self.check_locked()?;
        let Format::TrialV1(a) = self.state.format else {
            return Err(StoreError::Conflict);
        };
        let slot = if self.state.confirmed == 0 {
            !self.state.slot
        } else {
            self.state.slot
        };
        let raw = self.slot_bytes(self.state.high, slot)?;
        if digest(raw.as_deref()) != a.candidate || self.exists(SLOTS[usize::from(!slot)])? {
            return Err(StoreError::Invalid);
        }
        let candidate = document(self.state.high, raw.as_deref())?;
        self.check_locked()?;
        if self.state.current() == 0 {
            // Restore still requires the retained trial slot to be intact.
            return self.selected(0, None);
        }
        Ok(candidate)
    }
    pub(crate) fn trial(&self) -> Result<Option<Trial>> {
        if self.state.format == Format::Sha256 {
            self.check_locked()?;
            return Ok(None);
        }
        self.trial_document()?;
        Ok(Some(Trial {
            state: self.state,
            writer: self.schedule_lock.clone(),
        }))
    }
    /// Don't expose a second commit path through ordinary confirm/rollback.
    /// Recovery on restart can only choose rollback.
    pub(crate) fn select_trial(
        &mut self,
        live: &Trial,
        commit: bool,
        admit: impl FnOnce() -> bool,
    ) -> Result<()> {
        let a = live.check(self)?;
        if !self.state.pending {
            return Err(StoreError::Conflict);
        }
        let mut state = self.state;
        if commit {
            state.slot = !state.slot;
            state.confirmed = state.high;
            state.sha256 = a.candidate;
        }
        state.pending = false;
        let next = state.sealed(a)?;
        if !admit() {
            return Err(StoreError::Conflict);
        }
        self.publish(next)
    }
    /// Only the service can attest completed external reconciliation.
    pub(crate) fn close_trial(&mut self, receipt: crate::service::trial::Reconciled) -> Result<()> {
        let due = receipt.checked();
        due.check(self)?;
        if due.outcome() == Outcome::Pending || !receipt.fresh() {
            return Err(StoreError::Conflict);
        }
        self.publish(State {
            format: Format::Sha256,
            ..self.state
        })?;
        self.cleanup().map_err(|_| StoreError::CleanupAfterCommit)
    }
}
