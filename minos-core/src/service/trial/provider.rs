//! Private admission point. Only trusted, bounded implementations can be
//! installed by the daemon factory. Runtime implementations have no access.
//! Keep rescue independent of process lifetime. Never release on error.
use super::*;
use crate::model::Document;

type Result<T> = std::result::Result<T, Error>;
const RECOVERY: Duration = Duration::from_secs(105);

/// Every method must respect the absolute end including blocking I/O.
/// Callbacks cannot mutate the selector. available() is advisory only.
pub(in crate::service) trait Provider: Send {
    fn available(&self) -> bool;
    /// Acquire or reassert independently surviving exclusion. Idempotent.
    /// Must not replace the observed owner or conceal changes of custody.
    fn fence(&mut self, end: Duration) -> Result<()>;
    /// Check the ordinary owner and settle any *pre-stage* fence or backup
    /// after interrupted preparation. No rollback of an anchored trial.
    fn idle(&mut self, current: &Document, end: Duration) -> Result<()>;
    /// Sync an immutable, bounded provider manifest for one reservation.
    fn backup(&mut self, next: u64, end: Duration) -> Result<()>;
    /// Reread the durable manifest. Never return the original input buffer.
    fn manifest(&mut self, next: u64, end: Duration) -> Result<Vec<u8>>;
    /// Require guarded candidate readiness without making it permanent.
    fn install(&mut self, candidate: &Document, end: Duration) -> Result<()>;
    /// Fresh trial evidence including exclusion and actual path health.
    fn observe(&mut self, candidate: &Document, end: Duration) -> Result<()>;
    /// Restore/finalize only this selected owner. Success must attest the
    /// actual live paths and continued guard, including on repeated recovery.
    fn reconcile(
        &mut self,
        outcome: Outcome,
        next: u64,
        selected: &Document,
        end: Duration,
    ) -> Result<()>;
}

fn bounded(at: Duration, end: Duration) -> Result<()> {
    if at >= end {
        Err(Uncertain)
    } else {
        Ok(())
    }
}
fn admitted(end: Duration, stop: &AtomicBool) -> bool {
    !stop.load(Ordering::Acquire) && now().is_ok_and(|at| at < end)
}
fn manifest(p: &mut dyn Provider, next: u64, end: Duration) -> Result<Vec<u8>> {
    bounded(now()?, end)?;
    let bytes = p.manifest(next, end)?;
    if bytes.is_empty() || bytes.len() > 1024 * 1024 {
        return Err(Uncertain);
    }
    bounded(now()?, end)?;
    Ok(bytes)
}
fn checked(p: &mut dyn Provider, s: &Store, live: &Trial, end: Duration) -> Result<()> {
    if !live.matches(&manifest(p, live.revision(), end)?) {
        return Err(Uncertain);
    }
    live.verify(s).map_err(|_| Uncertain)?;
    bounded(now()?, end)
}
fn idle(p: &mut dyn Provider, s: &Store, end: Duration) -> Result<()> {
    s.check_confirmed().map_err(|_| Uncertain)?;
    let current = s.load().map_err(|_| Uncertain)?;
    bounded(now()?, end)?;
    p.idle(&current, end)?;
    s.check_activation(None).map_err(|_| Uncertain)?;
    bounded(now()?, end)
}

/// Re-read the decision and backup after publication. If the commit write
/// was ambiguous only a new writer may recover it, never try the opposite.
fn reconcile(p: &mut dyn Provider, s: &mut Store, due: Trial, end: Duration) -> Result<State> {
    let state = match due.outcome() {
        Outcome::Restore => State::Restored,
        Outcome::Finalize => State::Committed,
        Outcome::Pending => return Err(Uncertain),
    };
    checked(p, s, &due, end)?;
    let selected = s.load().map_err(|_| Uncertain)?;
    bounded(now()?, end)?;
    p.reconcile(due.outcome(), due.revision(), &selected, end)?;
    // Even a long restoration must leave a fresh final observation at
    // publication. Keep the durable obligation if verification ran late.
    let end = end.min(now()? + EVIDENCE);
    checked(p, s, &due, end)?;
    match s.close_trial(Reconciled(due, end)) {
        Ok(()) | Err(StoreError::CleanupAfterCommit) => (),
        Err(_) => return Err(Uncertain),
    }
    s.check_activation(None).map_err(|_| Uncertain)?;
    Ok(state)
}

// Setup and recovery have separate budgets. A procd stop can interrupt
// either. The fence survives interruption. Before stage only idle cleanup
// is legal. Once staged, the selector and manifest remain authoritative
// through repeated interruptions, including after a durable commit.
pub(super) fn recover(p: &mut dyn Provider, s: &mut Store) -> Result<()> {
    let end = now()? + RECOVERY;
    let due = s.trial().map_err(|_| Uncertain)?;
    if due.is_some() {
        p.fence(end)?;
    }
    if !p.available() {
        return Err(Uncertain);
    }
    if let Some(due) = due {
        reconcile(p, s, due, end)?;
    } else {
        idle(p, s, end)?;
    }
    Ok(())
}

pub(super) enum Next {
    Testing(Box<Test>),
    Done(State),
}

fn settle(
    p: &mut dyn Provider,
    s: &mut Store,
    live: Trial,
    commit_by: Option<Duration>,
    stop: &AtomicBool,
) -> Result<Next> {
    let end = now()? + RECOVERY;
    // Never let fence installation erase evidence of a failed trial.
    let commit_by =
        commit_by.filter(|&until| admitted(until, stop) && observe(p, s, &live, until).is_ok());
    p.fence(end)?;
    checked(p, s, &live, end)?;
    let commit =
        commit_by.is_some_and(|until| admitted(until, stop) && observe(p, s, &live, until).is_ok());
    let decision = s.select_trial(&live, commit, || {
        now().is_ok_and(|at| at < end)
            && (!commit || commit_by.is_some_and(|until| admitted(until, stop)))
    });
    if decision == Err(StoreError::Conflict)
        && commit
        && !admitted(commit_by.ok_or(Uncertain)?, stop)
    {
        // Admission expired before publication. Recheck the still-pending
        // selector and restore. Never replay a failed I/O operation.
        checked(p, s, &live, end)?;
        s.select_trial(&live, false, || now().is_ok_and(|at| at < end))
            .map_err(|_| Uncertain)?;
    } else {
        decision.map_err(|_| Uncertain)?;
    }
    let due = s.trial().map_err(|_| Uncertain)?.ok_or(Uncertain)?;
    Ok(Next::Done(reconcile(p, s, due, end)?))
}
fn observe(p: &mut dyn Provider, s: &Store, live: &Trial, end: Duration) -> Result<()> {
    let end = end.min(now()? + CHECK);
    checked(p, s, live, end)?;
    let d = s.load().map_err(|_| Uncertain)?;
    bounded(now()?, end)?;
    if !p.available() {
        return Err(Uncertain);
    }
    p.observe(&d, end)?;
    checked(p, s, live, end)
}

fn begin(p: &mut dyn Provider, s: &mut Store, setup: Setup, stop: &AtomicBool) -> Result<Next> {
    let Setup {
        next,
        confirmed,
        end,
        confirmation,
    } = setup;
    if !p.available() || !admitted(end, stop) {
        return Ok(Next::Done(State::Refused));
    }
    let reserve = (|| {
        p.fence(end)?;
        bounded(now()?, end)?;
        p.backup(next, end)?;
        let bytes = manifest(p, next, end)?;
        let candidate = confirmed.revalidate(end).map_err(|_| ExpiredEdit)?;
        if manifest(p, next, end)? != bytes || !admitted(end, stop) {
            return Err(Uncertain);
        }
        s.stage_trial(candidate, next, &bytes, || admitted(end, stop))
            .map_err(|_| Uncertain)
    })();
    let live = match reserve {
        Ok(live) => live,
        Err(_) => {
            // Clean refusal requires affirmative prior-owner evidence. A
            // poisoned store or published anchor prevents this shortcut.
            idle(p, s, now()? + RECOVERY)?;
            return Ok(Next::Done(State::Refused));
        }
    };
    let qualify = (|| {
        checked(p, s, &live, end)?;
        let d = s.load().map_err(|_| Uncertain)?;
        if !admitted(end, stop) {
            return Err(Uncertain);
        }
        p.install(&d, end)?;
        observe(p, s, &live, end)
    })();
    let at = now()?;
    if qualify.is_err() || at >= end || stop.load(Ordering::Acquire) {
        return settle(p, s, live, None, stop);
    }
    Ok(Next::Testing(Box::new(Test {
        live,
        confirmation,
        end: at + TESTING,
        beat: at + HEARTBEAT,
        observe: at + CHECK,
    })))
}
pub(super) fn advance(
    p: &mut dyn Provider,
    s: &mut Store,
    work: Work,
    stop: &AtomicBool,
) -> Result<Next> {
    match work {
        Work::Starting(setup) => begin(p, s, setup, stop),
        Work::Testing(mut t) => {
            let end = t.deadline();
            if !admitted(end, stop) || observe(p, s, &t.live, end).is_err() {
                return settle(p, s, t.live, None, stop);
            }
            let at = now()?;
            if at >= end || stop.load(Ordering::Acquire) {
                return settle(p, s, t.live, None, stop);
            }
            t.observe = at + CHECK;
            Ok(Next::Testing(Box::new(t)))
        }
        Work::Restoring(live) => settle(p, s, live, None, stop),
        Work::Committing(t) => {
            let end = t.deadline();
            settle(p, s, t.live, Some(end), stop)
        }
    }
}
