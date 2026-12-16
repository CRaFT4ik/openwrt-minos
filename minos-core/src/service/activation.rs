//! Phase evidence borrows the controller's single locked selector. Neither
//! capability can survive a durable transition or be minted by an adapter.
use super::{now, Error, Store};
use crate::model::Document;
use std::time::Duration;
use Error::Uncertain;

pub(super) const BUDGET: Duration = Duration::from_secs(30);

/// Opaque boot-relative activation budget. Only the internal machine
/// adapter can select the longer bound for two engine transitions.
#[derive(Clone, Copy)]
pub struct ActivationBudget(Duration);
impl ActivationBudget {
    pub(super) const STANDARD: Self = Self(BUDGET);
    pub(crate) const ENGINE: Self = Self(Duration::from_secs(75));
    pub(crate) fn duration(self) -> Duration {
        self.0
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Prepared {
    /// Candidate verified with Kill Switch on under continuous independent
    /// rescue. Retain rescue through confirmation and completion.
    Guarded,
    /// No effects. The previous verified runtime is unchanged.
    Rejected,
    /// Effects possible. Retain rescue and fully restore the previous runtime
    /// in completion, only after durable rollback of the selector.
    Restore,
    /// Cannot establish a safe decision. Keep rescue and pending evidence.
    Uncertain,
}

#[derive(Clone, Copy, Debug)]
pub enum Outcome {
    /// Exact selected generation and runtime verified, including any rollback.
    Verified,
    /// Retain rescue. Do not retry or select another generation.
    Uncertain,
}

#[derive(Clone, Copy)]
pub(crate) struct Authority<'a> {
    store: &'a Store,
    pending: Option<[u8; 32]>,
    end: Duration,
}
impl<'a> Authority<'a> {
    // Deterministic isolated recovery fault. Keep the actual selector
    // and authority type, changing only the absolute boot-time deadline.
    #[cfg(test)]
    pub(crate) fn expired_for_test(self) -> Self {
        Self {
            end: Duration::ZERO,
            ..self
        }
    }

    pub(crate) fn current(store: &'a Store) -> Result<Self, Error> {
        Self::with_budget(store, ActivationBudget::STANDARD)
    }
    pub(crate) fn with_budget(store: &'a Store, budget: ActivationBudget) -> Result<Self, Error> {
        let authority = Self::confirmed(store, now()? + budget.duration());
        authority.check()?;
        Ok(authority)
    }
    pub(crate) fn store(self) -> &'a Store {
        self.store
    }
    fn confirmed(store: &'a Store, end: Duration) -> Self {
        Self {
            store,
            pending: None,
            end,
        }
    }
    pub(crate) fn remaining(self) -> Result<Duration, Error> {
        self.end
            .checked_sub(now().map_err(|_| Uncertain)?)
            .filter(|d| !d.is_zero())
            .ok_or(Uncertain)
    }
    pub(crate) fn check(self) -> Result<(), Error> {
        self.remaining()?;
        self.store
            .check_activation(self.pending)
            .map_err(|_| Uncertain)?;
        self.remaining().map(drop)
    }
}

pub struct Preparation<'a> {
    authority: Authority<'a>,
    confirmed: &'a Document,
    staged: &'a Document,
}
impl<'a> Preparation<'a> {
    pub(super) fn new(
        store: &'a Store,
        confirmed: &'a Document,
        staged: &'a Document,
        digest: [u8; 32],
        end: Duration,
    ) -> Self {
        Self {
            authority: Authority {
                store,
                pending: Some(digest),
                end,
            },
            confirmed,
            staged,
        }
    }
    pub fn confirmed(&self) -> &Document {
        self.confirmed
    }
    /// Desired values, including private fields. Not authority to disarm.
    pub fn staged(&self) -> &Document {
        self.staged
    }
    /// Only this derived view may be prepared. Never write it into the Store.
    pub fn guarded(&self) -> Document {
        Document {
            kill_switch: true,
            ..self.staged.clone()
        }
    }
    pub(crate) fn authority(&self) -> Authority<'a> {
        self.authority
    }
    pub fn check(&self) -> Result<(), Error> {
        self.authority.check()
    }
    pub fn remaining(&self) -> Result<Duration, Error> {
        self.authority.remaining()
    }
}

pub struct Completion<'a> {
    authority: Authority<'a>,
    selected: &'a Document,
    committed: bool,
}
impl<'a> Completion<'a> {
    pub(super) fn new(
        store: &'a Store,
        selected: &'a Document,
        committed: bool,
        end: Duration,
    ) -> Self {
        Self {
            authority: Authority::confirmed(store, end),
            selected,
            committed,
        }
    }
    pub fn selected(&self) -> &Document {
        self.selected
    }
    /// False means the prior generation must be restored and independently
    /// verified before a rejection may be reported.
    pub fn committed(&self) -> bool {
        self.committed
    }
    pub(crate) fn authority(&self) -> Authority<'a> {
        self.authority
    }
    pub fn check(&self) -> Result<(), Error> {
        self.authority.check()?;
        if !self.selected.kill_switch
            && !self
                .authority
                .store
                .confirmed_disarm(self.selected.revision)
        {
            return Err(Uncertain);
        }
        self.remaining().map(drop)
    }
    pub fn remaining(&self) -> Result<Duration, Error> {
        self.authority.remaining()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        service::{source, Controller, Method, Observation, Protection, Reply, Runtime},
        store::CUT,
    };
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        panic::{catch_unwind, AssertUnwindSafe},
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
    };

    struct Gate {
        reconciled: bool,
        finished: Arc<AtomicBool>,
    }
    impl Runtime for Gate {
        fn ready(&mut self, _: &Document) -> bool {
            self.reconciled
        }
        fn observe(&mut self, d: &Document) -> Option<Observation> {
            Observation::now(d.revision, None, None, Some(Protection::Off)).ok()
        }
        fn prepare(&mut self, phase: Preparation<'_>) -> Prepared {
            assert!(phase.guarded().kill_switch && !phase.staged().kill_switch);
            assert!(!phase
                .authority
                .store
                .confirmed_disarm(phase.staged().revision));
            Prepared::Guarded
        }
        fn complete(&mut self, phase: Completion<'_>) -> Outcome {
            assert!(phase.committed());
            assert!(phase
                .authority
                .store
                .confirmed_disarm(phase.selected().revision));
            self.finished.store(true, Ordering::Release);
            Outcome::Verified
        }
    }
    #[test]
    fn crashes_on_either_side_of_confirmation_never_authorize_activation() {
        for cut in 1..=13 {
            let path =
                std::env::temp_dir().join(format!("minos-phase-{}-{cut}", std::process::id()));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            let finished = Arc::new(AtomicBool::new(false));
            let open = |reconciled| {
                Controller::new(
                    Store::open_for_test(&path).unwrap(),
                    Gate {
                        reconciled,
                        finished: finished.clone(),
                    },
                )
                .unwrap()
            };
            let mut controller = open(true);
            let editor = Some([1; 32]);
            let end = now().unwrap() + BUDGET;
            let edit = controller
                .handle(
                    Method::Review,
                    editor,
                    br#"{"version":1,"base_revision":"0","patch":{"kill_switch":false}}"#,
                    end,
                )
                .unwrap();
            let id = serde_json::to_value(edit).unwrap();
            let approval=serde_json::to_vec(&serde_json::json!({"version":1,"base_revision":"0","edit_id":id["edit_id"],"acknowledge_disarm":true})).unwrap();
            CUT.set(cut);
            let result = catch_unwind(AssertUnwindSafe(|| {
                controller.handle(Method::Submit, editor, &approval, end)
            }));
            assert_eq!(CUT.get() == 0, cut <= 12);
            CUT.set(0);
            assert_eq!(result.is_err(), cut <= 12);
            assert_eq!(finished.load(Ordering::Acquire), cut == 13);
            drop(controller);
            let mut cold = open(false);
            let expected = if cut >= 11 { "1" } else { "0" };
            let Reply::Status {
                revision, runtime, ..
            } = cold.handle(Method::Status, None, b"{}", end).unwrap()
            else {
                panic!()
            };
            assert_eq!(revision, expected);
            assert!(runtime.is_none());
            assert!(matches!(
                cold.handle(Method::Submit, editor, &approval, end),
                Err(Error::ExpiredEdit)
            ));
            drop(cold);
            fs::remove_dir_all(path).unwrap();
        }
    }

    #[test]
    fn expired_evidence_never_grants_live_authority() {
        let path = std::env::temp_dir().join(format!("minos-phase-expire-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let mut store = Store::open_for_test(&path).unwrap();
        let confirmed = store.load().unwrap();
        let rev = store
            .stage(
                Document {
                    kill_switch: false,
                    ..Document::default()
                },
                0,
            )
            .unwrap();
        let staged = store.load().unwrap();
        let expired = Preparation::new(
            &store,
            &confirmed,
            &staged,
            source(&staged).unwrap(),
            Duration::ZERO,
        );
        assert!(expired.check().is_err() && expired.remaining().is_err());
        assert!(Authority::current(&store).is_err());
        store.confirm(rev).unwrap();
        let expired = Completion::new(&store, &staged, true, Duration::ZERO);
        assert!(expired.check().is_err() && expired.remaining().is_err());
        assert!(store
            .check_activation(Some(source(&staged).unwrap()))
            .is_err());
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }
}
