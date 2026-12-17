//! Retry read-only operational admission on the existing controller. Only
//! transaction::activate can return a fresh pre-journal capability. Never
//! infer one from a public blocker or retry a failed runtime transaction.
use super::{now, ActivationBlocker, Blocked, Controller, Error, Runtime, Store};
use crate::transaction::StartupToken;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

type Attempt<R> = Result<R, (ActivationBlocker, Option<StartupToken>)>;

pub(super) struct Deferred {
    token: StartupToken,
    pub(super) due: Duration,
    delay: Duration,
    reason: ActivationBlocker,
}

impl Deferred {
    fn schedule(
        reason: ActivationBlocker,
        token: Option<StartupToken>,
        at: Duration,
        delay: Duration,
    ) -> Option<Self> {
        if !matches!(
            reason,
            ActivationBlocker::Topology | ActivationBlocker::Resolver
        ) {
            return None;
        }
        let token = token?;
        let due = at.checked_add(delay)?;
        eprintln!(
            "minos: runtime admission deferred {reason:?} {}s",
            delay.as_secs()
        );
        Some(Self {
            token,
            due,
            delay,
            reason,
        })
    }
    fn first(reason: ActivationBlocker, token: Option<StartupToken>, at: Duration) -> Option<Self> {
        Self::schedule(reason, token, at, Duration::from_secs(15))
    }
    fn again(
        &self,
        reason: ActivationBlocker,
        token: Option<StartupToken>,
        at: Duration,
    ) -> Option<Self> {
        Self::schedule(
            reason,
            token,
            at,
            (self.delay * 2).min(Duration::from_secs(60)),
        )
    }
}

impl Controller {
    pub(super) fn operational(
        store: Store,
        stop: &AtomicBool,
        owns: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        match crate::transaction::activate(&store, None, stop, owns) {
            Ok(runtime) => Self::new(store, runtime),
            Err((reason, token)) => {
                let mut controller = Self::new(store, Blocked(reason))?;
                controller.startup = Deferred::first(reason, token, now()?);
                Ok(controller)
            }
        }
    }

    pub(super) fn retry<R: Runtime>(
        &mut self,
        at: Duration,
        stop: &AtomicBool,
        owns: impl Fn() -> bool,
        activate: impl FnOnce(&Store, Option<&StartupToken>, &AtomicBool) -> Attempt<R>,
    ) -> Result<(), Error> {
        let Some(deferred) = self.startup.take_if(|pending| at >= pending.due) else {
            return Ok(());
        };
        if self.uncertain
            || stop.load(Ordering::Acquire)
            || self.trials.busy()
            || self.runtime.blocker() != deferred.reason
        {
            return Ok(());
        }
        if !owns() {
            self.runtime = Box::new(Blocked(ActivationBlocker::Ownership));
            return Ok(());
        }
        if self.store.check_confirmed().is_err() || self.store.load().is_err() {
            self.runtime = Box::new(Blocked(ActivationBlocker::Recovery));
            return Ok(());
        }
        // Never carry preview-only edits into a newly writable generation.
        self.edits.clear();
        self.commissioning.clear();
        self.proposals.clear();
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        eprintln!("minos: retrying runtime admission");
        let attempt = activate(&self.store, Some(&deferred.token), stop);
        let finished = now()?;
        match attempt {
            Ok(runtime) => {
                self.runtime = Box::new(runtime);
                // No observation made while blocked is evidence for this runtime.
                self.since = finished;
                self.last_verified = finished;
            }
            Err((reason, token)) => {
                self.runtime = Box::new(Blocked(reason));
                if !stop.load(Ordering::Acquire) {
                    self.startup = deferred.again(reason, token, finished);
                }
            }
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::super::{Method, Reply};
    use super::*;
    use ActivationBlocker::*;

    fn fixture(label: &str, f: impl FnOnce(&mut Controller)) {
        let path = std::env::temp_dir().join(format!("minos-late-{label}-{}", std::process::id()));
        let mut ctl =
            Controller::new(Store::open_for_test(&path).unwrap(), Blocked(Resolver)).unwrap();
        ctl.startup = Deferred::first(Resolver, Some(StartupToken::fixture()), now().unwrap());
        f(&mut ctl);
        drop(ctl);
        std::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn only_a_prelog_token_with_a_transient_reason_can_wake() {
        let at = Duration::from_secs(8);
        for why in [
            NotCommissioned,
            Configuration,
            Topology,
            Resolver,
            Engine,
            Ownership,
            Recovery,
            NoObservation,
        ] {
            assert!(Deferred::first(why, None, at).is_none());
            let next = Deferred::first(why, Some(StartupToken::fixture()), at);
            assert_eq!(next.is_some(), matches!(why, Topology | Resolver));
            if let Some(next) = next {
                assert_eq!(next.due, at + Duration::from_secs(15));
                let later = at + Duration::from_secs(600);
                let mut next = next
                    .again(Resolver, Some(StartupToken::fixture()), later)
                    .unwrap();
                assert_eq!(next.due, later + Duration::from_secs(30));
                for delta in [60, 60] {
                    let later = next.due;
                    next = next
                        .again(Topology, Some(StartupToken::fixture()), later)
                        .unwrap();
                    assert_eq!(next.due, later + Duration::from_secs(delta));
                }
            }
        }
    }

    #[test]
    fn idle_admission_uses_same_store_once_and_invalidates_earlier_edits() {
        fixture("idle", |ctl| {
            let stop = AtomicBool::new(false);
            let due = ctl.startup.as_ref().unwrap().due;
            let early = due - Duration::from_nanos(1);
            let before = ctl
                .handle(
                    Method::Status,
                    None,
                    b"{}",
                    now().unwrap() + Duration::from_secs(4),
                )
                .unwrap();
            assert!(matches!(
                before,
                Reply::Status {
                    blocker: Some(Resolver),
                    runtime: None,
                    ..
                }
            ));
            ctl.handle(
                Method::Review,
                Some([4; 32]),
                br#"{"version":1,"base_revision":"0","patch":{"router_vpn":true}}"#,
                now().unwrap() + Duration::from_secs(4),
            )
            .unwrap();
            assert!(!ctl.edits.is_empty());
            let ptr = std::ptr::addr_of!(ctl.store);
            let mut count = 0;
            let mut admit = |store: &Store, token: Option<&StartupToken>, _: &AtomicBool| {
                assert!(token.is_some());
                assert!(std::ptr::eq(store, ptr));
                count += 1;
                Ok(super::super::Unavailable)
            };
            for at in [early, due, due + Duration::from_secs(100)] {
                ctl.retry(at, &stop, || true, &mut admit).unwrap();
            }
            assert_eq!(count, 1);
            assert!(ctl.edits.is_empty());
            assert!(ctl.startup.is_none());
            assert_eq!(ctl.runtime.blocker(), NotCommissioned);
        });
    }

    #[test]
    fn ownership_shutdown_pending_and_uncertain_are_terminal() {
        fixture("terminal", |ctl| {
            for mode in 0..4 {
                ctl.runtime = Box::new(Blocked(Resolver));
                ctl.startup =
                    Deferred::first(Resolver, Some(StartupToken::fixture()), Duration::ZERO);
                let stop = AtomicBool::new(mode == 0);
                ctl.uncertain = mode == 1;
                if mode == 3 {
                    let mut doc = ctl.store.load().unwrap();
                    doc.router_vpn = true;
                    ctl.store.stage(doc, 0).unwrap();
                }
                ctl.retry(
                    Duration::from_secs(20),
                    &stop,
                    || mode != 2,
                    |_, _, _| -> Attempt<Blocked> { panic!() },
                )
                .unwrap();
                assert!(ctl.startup.is_none());
            }
        });
    }

    #[test]
    fn stop_during_custody_or_denial_never_arms_a_later_attempt() {
        fixture("stop", |ctl| {
            for early in [true, false] {
                let stop = AtomicBool::new(false);
                ctl.runtime = Box::new(Blocked(Resolver));
                ctl.startup =
                    Deferred::first(Resolver, Some(StartupToken::fixture()), Duration::ZERO);
                let mut called = false;
                ctl.retry(
                    Duration::from_secs(30),
                    &stop,
                    || {
                        stop.store(early, Ordering::Release);
                        true
                    },
                    |_, _, flag| -> Attempt<Blocked> {
                        called = true;
                        flag.store(true, Ordering::Release);
                        Err((Resolver, Some(StartupToken::fixture())))
                    },
                )
                .unwrap();
                assert_ne!(called, early);
                assert!(ctl.startup.is_none());
            }
        });
    }

    #[test]
    fn repeated_denials_need_a_new_token_each_time() {
        fixture("token", |ctl| {
            let stop = AtomicBool::new(false);
            for (why, token) in [(Topology, Some(StartupToken::fixture())), (Resolver, None)] {
                let due = ctl.startup.as_ref().unwrap().due;
                ctl.retry(
                    due,
                    &stop,
                    || true,
                    |_, _, _| -> Attempt<Blocked> { Err((why, token)) },
                )
                .unwrap();
                assert_eq!(ctl.runtime.blocker(), why);
            }
            assert!(ctl.startup.is_none());
        });
    }
}
