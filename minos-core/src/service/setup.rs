//! Read-only eligibility for an owner-initiated first setup.
//! Nothing here can issue a grant or assert an active network configuration.
use super::{decode, ActivationBlocker, Controller, Empty, Error, Reply};
use serde::{Deserialize, Serialize};
use std::thread::{Builder, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupStatus {
    Checking,
    Staged,
    Eligible,
    WanChange,
    Installation,
    PriorState,
    Files,
    Pending,
    Profile,
    Topology,
    Offload,
    Engine,
    Unavailable,
}

fn inspect() -> SetupStatus {
    use crate::rescue::Ineligible as Reason;
    match crate::rescue::startup::plan::staged() {
        Ok(true) => return SetupStatus::Staged,
        Err(_) => return SetupStatus::Installation,
        Ok(false) => {}
    }
    match crate::rescue::eligibility() {
        Ok(info) if info.wan_change => SetupStatus::WanChange,
        Ok(_) => SetupStatus::Eligible,
        Err(Reason::Installation) => SetupStatus::Installation,
        Err(Reason::PriorState) => SetupStatus::PriorState,
        Err(Reason::Files) => SetupStatus::Files,
        Err(Reason::Pending) => SetupStatus::Pending,
        Err(Reason::Profile) => SetupStatus::Profile,
        Err(Reason::Topology) => SetupStatus::Topology,
        Err(Reason::Offload) => SetupStatus::Offload,
        Err(Reason::Engine) => SetupStatus::Engine,
        Err(Reason::Unavailable) => SetupStatus::Unavailable,
    }
}

// Hashing the installed engine must not block status or the watchdog.
// Expose at most one result to a caller, never the underlying snapshot.
#[derive(Default)]
pub(super) struct Check {
    task: Option<JoinHandle<(Instant, SetupStatus)>>,
    invalidated: bool,
}

impl Check {
    // Keep an in-flight reader bounded without waiting for its engine hash.
    pub(super) fn invalidate(&mut self) {
        self.invalidated = true;
    }

    fn poll(&mut self, read: fn() -> SetupStatus) -> SetupStatus {
        if let Some(task) = &self.task {
            if !task.is_finished() {
                return SetupStatus::Checking;
            }
            match self.task.take().map(JoinHandle::join) {
                Some(Ok((finished, result)))
                    if !self.invalidated && finished.elapsed() < Duration::from_secs(5) =>
                {
                    return result
                }
                Some(Err(_)) => return SetupStatus::Unavailable,
                _ => {}
            }
        }
        match Builder::new().spawn(move || {
            let result = read();
            (Instant::now(), result)
        }) {
            Ok(task) => {
                self.invalidated = false;
                self.task = Some(task);
                SetupStatus::Checking
            }
            Err(_) => SetupStatus::Unavailable,
        }
    }
}

impl Drop for Check {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}

impl Controller {
    pub(super) fn setup_available(&self, revision: u64) -> bool {
        self.runtime.blocker() == ActivationBlocker::NotCommissioned
            && revision == 0
            && matches!(self.store.first_revision(), Ok(1))
    }

    pub(super) fn setup_status(&mut self, payload: &[u8], revision: u64) -> Result<Reply, Error> {
        let _: Empty = decode(payload)?;
        if !self.setup_available(revision) {
            return Err(Error::Conflict);
        }
        Ok(Reply::Setup {
            setup: self.setup.poll(inspect),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stale_results_are_discarded_and_each_check_is_consumed_once() {
        let mut check = Check {
            task: Some(std::thread::spawn(|| {
                (
                    Instant::now() - Duration::from_secs(8),
                    SetupStatus::Eligible,
                )
            })),
            invalidated: false,
        };
        fn wait(check: &Check) {
            let deadline = Instant::now() + Duration::from_secs(3);
            while !check.task.as_ref().unwrap().is_finished() {
                assert!(Instant::now() < deadline);
                std::thread::yield_now();
            }
        }
        wait(&check);
        assert_eq!(check.poll(|| SetupStatus::Pending), SetupStatus::Checking);
        wait(&check);
        assert_eq!(check.poll(|| panic!()), SetupStatus::Pending);
        assert_eq!(check.poll(|| SetupStatus::Engine), SetupStatus::Checking);
        wait(&check);
        assert_eq!(check.poll(|| panic!()), SetupStatus::Engine);
        for before in [SetupStatus::Eligible, SetupStatus::WanChange] {
            check.task = Some(std::thread::spawn(move || (Instant::now(), before)));
            check.invalidate();
            wait(&check);
            assert_eq!(check.poll(|| SetupStatus::Staged), SetupStatus::Checking);
            wait(&check);
            assert_eq!(check.poll(|| panic!()), SetupStatus::Staged);
        }
    }

    #[test]
    fn wire_has_no_authority_or_local_paths() {
        let bytes = serde_json::to_string(&Reply::Setup {
            setup: SetupStatus::WanChange,
        })
        .unwrap();
        assert_eq!(bytes, r#"{"setup":"wan_change"}"#);
        for bad in [
            r#"{"setup":"active"}"#,
            r#"{"setup":"eligible","snapshot":"x"}"#,
        ] {
            assert!(serde_json::from_str::<Reply>(bad).is_err());
        }
    }
}
