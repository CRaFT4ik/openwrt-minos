//! Private controller for the overview. No path, session token, document or
//! invocation of a program is part of the end-user protocol.
mod activation;
mod adoption;
mod commission;
mod commission_review;
mod events;
pub(crate) mod reconnect;
pub(crate) mod trial;
pub use reconnect::RecoveryStatus;
pub(crate) mod runner;
pub(crate) use activation::Authority;
pub use activation::{ActivationBudget, Completion, Outcome, Preparation, Prepared};
pub use events::{Code, Event};
mod setup;
mod startup;
pub use setup::SetupStatus;
mod transport;
use crate::{
    draft::{decode, Draft, DraftError, Review},
    model::Document,
    store::{Store, StoreError},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, time::Duration};
pub use transport::{call, Server};

/// Fixed guest-only provider. Never returns an adapter that can be rebound
/// to another store or selected by RPC.
#[cfg(feature = "isolated-rescue")]
pub fn isolated_guest() -> Result<Server, Error> {
    Server::bind_with(std::path::Path::new("/tmp/minos-control"), || {
        let (store, runtime) = crate::transaction::guest().map_err(|_| Error::Unavailable)?;
        Controller::new(store, runtime)
    })
}
use Error::*;

const REVIEW: Duration = Duration::from_secs(120);
const OBSERVATION: Duration = Duration::from_secs(5);
const CAPACITY: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    Status,
    Setup,
    SetupReview,
    SetupPoll,
    SetupCancel,
    SetupConfirm,
    SetupFinish,
    Events,
    Site,
    Resolver,
    Recovery,
    Migration,
    Propose,
    Proposal,
    Approve,
    Discard,
    TrialReady,
    TrialStart,
    TrialPoll,
    TrialFinish,
    TrialCancel,
    Reconnect,
    Jobs,
    Catalog,
    Review,
    Cancel,
    Submit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    Malformed,
    Conflict,
    NoChanges,
    ExpiredEdit,
    DisarmRequired,
    AccessRequired,
    Unavailable,
    Denied,
    Busy,
    Pending,
    Rejected,
    UnsupportedNodes,
    UnsupportedDns,
    UnsupportedListeners,
    UnsupportedRoutes,
    UnsupportedAcl,
    UnsupportedClientVpn,
    UnsupportedPolicy,
    PortBusy,
    Uncertain,
}
impl From<DraftError> for Error {
    fn from(e: DraftError) -> Self {
        match e {
            DraftError::Malformed => Malformed,
            DraftError::Conflict => Conflict,
            DraftError::NoChanges => NoChanges,
            DraftError::ExpiredEdit => ExpiredEdit,
            DraftError::DisarmRequired => DisarmRequired,
            DraftError::AccessRequired => AccessRequired,
            DraftError::Unavailable => Error::Unavailable,
        }
    }
}
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Error::Unavailable
    }
}

pub(crate) fn now() -> Result<Duration, Error> {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: t is writable. Suspend consumes review and I/O leases.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) } != 0 {
        return Err(Error::Unavailable);
    }
    Ok(Duration::new(
        t.tv_sec.try_into().map_err(|_| Error::Unavailable)?,
        t.tv_nsec as u32,
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    Vpn,
    Direct,
    Blocked,
    Error,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protection {
    Active,
    Off,
    Error,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Facts {
    client_vpn: Option<Route>,
    router_vpn: Option<Route>,
    kill_switch: Option<Protection>,
}

#[derive(Clone, Copy)]
pub struct Observation {
    revision: u64,
    at: Duration,
    facts: Facts,
}
impl Observation {
    /// Call only upon actual measurement. Do not refresh cached evidence by
    /// stamping it at display time.
    pub fn now(
        revision: u64,
        client_vpn: Option<Route>,
        router_vpn: Option<Route>,
        kill_switch: Option<Protection>,
    ) -> Result<Self, Error> {
        Ok(Self {
            revision,
            at: now()?,
            facts: Facts {
                client_vpn,
                router_vpn,
                kill_switch,
            },
        })
    }
    pub(crate) fn timely(self) -> bool {
        now()
            .ok()
            .and_then(|at| self.fresh(self.revision, Duration::ZERO, at))
            .is_some()
    }
    fn fresh(self, revision: u64, since: Duration, end: Duration) -> Option<Facts> {
        (self.revision == revision && self.at > since && end.checked_sub(self.at)? < OBSERVATION)
            .then_some(self.facts)
    }
}
/// A read-only recovery lease. Only the serialized timer can issue one.
/// It cannot stage, commit, or approve an edit.
pub struct Recovery<'a>(pub(crate) Authority<'a>);

/// Public status vocabulary. No paths, provider errors or configuration values.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivationBlocker {
    NotCommissioned,
    Configuration,
    Topology,
    Resolver,
    Engine,
    Ownership,
    Recovery,
    NoObservation,
}

/// Trusted, private-to-controller code. All methods run on the single writer
/// thread. Use bounded operations, no background mutations and no recursive
/// calls. The transport never waits on clients while a transition is owned.
/// A client timeout cannot cancel an already started durable transaction.
pub trait Runtime: Send + 'static {
    /// Public reason only. Never copy backend errors or private configuration.
    fn blocker(&self) -> ActivationBlocker {
        ActivationBlocker::NoObservation
    }

    /// One shared deadline across preparation and completion, including
    /// verification and any rollback. Independent evidence expires as usual.
    fn activation_budget(&self) -> ActivationBudget {
        ActivationBudget::STANDARD
    }
    /// Read-only gate for status and submit. Certify independent reconciliation with the
    /// confirmed document before any activation, including after process death.
    /// Store::open can already have discarded an interrupted pending document.
    /// A production adapter must maintain and reconcile its own runtime journal.
    /// This check must fit the one-second request admission budget. Longer
    /// runtime actions need independent operation tracking at the adapter.
    fn ready(&mut self, _confirmed: &Document) -> bool {
        false
    }
    /// Read-only feedback both before issuing consent and before storage.
    /// Final supports() still owns the full preflight and cannot be bypassed.
    fn check_edit(&self, _confirmed: &Document, _candidate: &Document) -> Result<(), Error> {
        Ok(())
    }
    /// Reject unsupported candidates before reserving a revision. This
    /// does not grant readiness or waive any preparation checks.
    fn supports(&self, _confirmed: &Document, _candidate: &Document) -> bool {
        true
    }
    /// Request autonomous full observations on the same single writer.
    /// The periodic check cannot extend a lost lease or grant authority
    /// after a scheduling stall.
    fn periodic_observation(&self) -> bool {
        false
    }
    /// Only recover a previously published path. Never process an edit
    /// through a timer, including one whose outcome is uncertain.
    fn recovery_pending(&self) -> bool {
        false
    }
    fn maintain(&mut self, _: Recovery<'_>) {}
    /// Inspect only. Never dial, extend a lease or mint consent on read.
    fn recovery(&mut self, doc: &Document) -> RecoveryStatus {
        RecoveryStatus::inactive(doc.revision, false)
    }
    /// Consume one exhaustion ticket in memory. Only maintain() may dial.
    fn request_retry(&mut self, _: &Document, _: &str, _: Duration) -> Result<(), Error> {
        Err(Error::Unavailable)
    }
    /// Issued only after a fresh positive observation of the exact document.
    fn feed_checks(&self) -> Option<runner::Checks> {
        None
    }
    fn observe(&mut self, _confirmed: &Document) -> Option<Observation> {
        None
    }
    /// Revoke all runtime evidence and stop owned children if the controller
    /// loses authority, including between preparation and completion.
    fn quarantine(&mut self) {}
    /// Establish and verify the guarded candidate beneath independent rescue.
    /// Both private snapshots are ephemeral. Never log or retain them.
    fn prepare(&mut self, phase: Preparation<'_>) -> Prepared;
    /// Finish activation or restore after durable selection. Bound all work
    /// by the phase budget, revalidate before releasing independent rescue,
    /// and never infer success from a timeout or a persisted revision.
    fn complete(&mut self, _phase: Completion<'_>) -> Outcome {
        Outcome::Uncertain
    }
}
pub struct Unavailable;
impl Runtime for Unavailable {
    fn blocker(&self) -> ActivationBlocker {
        ActivationBlocker::NotCommissioned
    }
    fn prepare(&mut self, _: Preparation<'_>) -> Prepared {
        Prepared::Rejected
    }
}

pub struct Blocked(pub ActivationBlocker);
impl Runtime for Blocked {
    fn blocker(&self) -> ActivationBlocker {
        self.0
    }
    fn prepare(&mut self, _: Preparation<'_>) -> Prepared {
        Prepared::Rejected
    }
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    client_vpn: bool,
    router_vpn: bool,
    kill_switch: bool,
}
#[derive(Serialize, Deserialize, Debug)]
#[serde(untagged, deny_unknown_fields)]
pub enum Reply {
    // No document is available. Never invent revision zero or a DNS policy.
    Diagnostic {
        blocker: ActivationBlocker,
    },
    SetupConfirm {
        operation: String,
        staged: bool,
    },
    SetupReview {
        operation: String,
        review: Option<String>,
        wan_change: Option<bool>,
    },
    Setup {
        setup: SetupStatus,
    },
    Status {
        revision: String,
        policy: Policy,
        runtime: Option<Facts>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        blocker: Option<ActivationBlocker>,
    },
    Events {
        events: Vec<Event>,
    },
    Site(crate::topology::site::Report),
    Resolver(crate::dns::path::Report),
    Recovery(RecoveryStatus),
    Migration(crate::import::migration::Report),
    Proposal(Box<adoption::Progress>),
    TrialReady {
        enabled: bool,
    },
    Trial(trial::Progress),
    Queued {
        queued: bool,
    },
    Jobs(runner::Page),
    Catalog(crate::draft::Catalog),
    Review(Review),
    Submitted {
        revision: String,
    },
    Cancelled {},
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

type Scope = [u8; 32];
struct Entry {
    draft: Draft,
    expires: Duration,
    source: [u8; 32],
}
struct Controller {
    // Drop and join the cancellable worker before surrendering either owner.
    runner: runner::Runner,
    setup: setup::Check,
    commissioning: commission_review::Reviews,
    site: crate::topology::site::Cache,
    resolver: crate::dns::path::Cache,
    migration: crate::import::migration::Cache,
    proposals: adoption::Jobs,
    trials: trial::Trials,
    store: Store,
    runtime: Box<dyn Runtime>,
    startup: Option<startup::Deferred>,
    edits: HashMap<Scope, Entry>,
    since: Duration,
    last_verified: Duration,
    uncertain: bool,
    diagnostic: Option<ActivationBlocker>,
    history: events::Journal,
}
pub(crate) fn source(doc: &Document) -> Result<[u8; 32], Error> {
    Ok(Sha256::digest(crate::private::encode(doc).map_err(|_| Error::Unavailable)?).into())
}
impl Controller {
    fn new(store: Store, runtime: impl Runtime) -> Result<Self, Error> {
        Self::with_provider(store, runtime, None)
    }
    fn with_provider(
        mut store: Store,
        runtime: impl Runtime,
        provider: Option<Box<dyn trial::Provider>>,
    ) -> Result<Self, Error> {
        let trials = trial::Trials::recover(&mut store, provider)?;
        store.check_selection().map_err(|_| Uncertain)?;
        store.check_confirmed().map_err(|e| {
            if e == StoreError::Conflict {
                Pending
            } else {
                Uncertain
            }
        })?;
        let diagnostic = match store.load() {
            Ok(_) => None,
            Err(_) => Some(store.origin_fault().ok_or(Uncertain)?),
        };
        let since = now()?;
        let mut controller = Self {
            store,
            runtime: Box::new(runtime),
            startup: None,
            edits: HashMap::new(),
            since,
            last_verified: since,
            uncertain: false,
            diagnostic,
            history: events::Journal::new(),
            runner: runner::Runner::default(),
            setup: Default::default(),
            commissioning: Default::default(),
            site: Default::default(),
            resolver: Default::default(),
            migration: Default::default(),
            proposals: Default::default(),
            trials,
        };
        if diagnostic.is_some() {
            controller.quarantine();
        }
        Ok(controller)
    }
    fn quarantine(&mut self) {
        self.uncertain = true;
        self.startup = None;
        self.commissioning.clear();
        self.proposals.clear();
        self.runner.pause();
        self.runtime.quarantine();
        self.edits.clear();
    }
    // Once the pinned origin has been lost, even a byte-identical file
    // cannot revive this controller. Only a new admission can recover.
    fn origin_diagnostic(&mut self) -> Option<ActivationBlocker> {
        if !self.uncertain && !self.trials.busy() {
            if let Some(reason) = self.store.origin_fault() {
                self.diagnostic = Some(reason);
                self.history.record(Code::Uncertain);
                self.quarantine();
            }
        }
        self.diagnostic
    }
    fn prune(&mut self, at: Duration) {
        self.edits.retain(|_, r| at < r.expires);
        self.commissioning.prune(at);
        self.proposals.prune(at);
        self.trials.prune(at);
    }
    fn tick(&mut self, deadline: Duration) {
        if !self.runtime.recovery_pending() {
            let _ = self.handle(Method::Status, None, b"{}", deadline);
            return;
        }
        if self.origin_diagnostic().is_some() {
            return;
        }
        self.edits.clear();
        let result = Authority::with_budget(&self.store, self.runtime.activation_budget())
            .and_then(|authority| {
                self.runtime.maintain(Recovery(authority));
                authority.check()?;
                self.since = now()?;
                Ok(())
            });
        if result.is_err() {
            self.uncertain = true;
            self.commissioning.clear();
            self.proposals.clear();
            self.history.record(Code::Uncertain);
            self.runtime.quarantine()
        }
    }
    fn staged(&self, expected: [u8; 32]) -> Result<Document, Error> {
        self.store.check_selection().map_err(|_| Uncertain)?;
        let staged = self.store.load().map_err(|_| Uncertain)?;
        if source(&staged).map_err(|_| Uncertain)? != expected {
            return Err(Uncertain);
        }
        Ok(staged)
    }
    fn handle(
        &mut self,
        method: Method,
        scope: Option<Scope>,
        payload: &[u8],
        end: Duration,
    ) -> Result<Reply, Error> {
        // Inspection remains available after quarantine. Do not prune
        // edits, read storage or solicit a new runtime measurement.
        if method == Method::Events {
            if now()? >= end {
                return Err(Error::Unavailable);
            }
            let _: Empty = decode(payload)?;
            return Ok(Reply::Events {
                events: self.history.snapshot(),
            });
        }
        if let Some(blocker) = self.origin_diagnostic() {
            if method != Method::Status {
                return Err(Uncertain);
            }
            let _: Empty = decode(payload)?;
            if now()? >= end {
                return Err(Error::Unavailable);
            }
            return Ok(Reply::Diagnostic { blocker });
        }
        if matches!(
            method,
            Method::TrialReady
                | Method::TrialStart
                | Method::TrialPoll
                | Method::TrialFinish
                | Method::TrialCancel
        ) {
            return self.trial_request(method, scope.ok_or(Denied)?, payload, end);
        }
        if self.trials.busy() {
            return Err(Busy);
        }
        if self.uncertain {
            return Err(Uncertain);
        }
        if self.runtime.recovery_pending() && matches!(method, Method::Review | Method::Submit) {
            return Err(Error::Unavailable);
        }
        let result = self.execute(method, scope, payload, end);
        if self.runtime.recovery_pending() {
            self.edits.clear();
        }
        match &result {
            Ok(Reply::Submitted { .. }) => self.history.record(Code::Applied),
            Ok(Reply::Status { runtime, .. }) => self.history.observe(*runtime),
            Err(Rejected) if method == Method::Submit => self.history.record(Code::Rejected),
            Err(Uncertain) => self.history.record(Code::Uncertain),
            _ => (),
        }
        if matches!(result, Err(Uncertain)) {
            // Catch a grant change racing the pre-dispatch observation.
            self.diagnostic = self.store.origin_fault();
            self.quarantine();
        }
        result
    }
    fn activate(
        &mut self,
        confirmed: &Document,
        fallback: [u8; 32],
        revision: u64,
        digest: [u8; 32],
        deadline: Duration,
        recheck: impl Fn(&Self) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.commissioning.clear();
        self.proposals.clear();
        let candidate = self.staged(digest)?;
        let start = now().map_err(|_| Uncertain)?;
        let end = start + self.runtime.activation_budget().duration();
        let phase = Preparation::new(&self.store, confirmed, &candidate, digest, end);
        let authority = phase.authority();
        phase.check()?;
        recheck(self)?;
        let prepared = if now().map_err(|_| Uncertain)? < deadline {
            self.runtime.prepare(phase)
        } else {
            Prepared::Rejected
        };
        authority.check()?;
        recheck(self)?;
        let committed = match prepared {
            Prepared::Uncertain => return Err(Uncertain),
            Prepared::Guarded => true,
            Prepared::Restore | Prepared::Rejected => false,
        };
        let result = if committed {
            self.store.confirm(revision)
        } else {
            self.store.rollback(revision)
        };
        if !matches!(result, Ok(()) | Err(StoreError::CleanupAfterCommit)) {
            return Err(Uncertain);
        }
        let selected = self.store.load().map_err(|_| Uncertain)?;
        let expected = if committed { digest } else { fallback };
        if source(&selected).map_err(|_| Uncertain)? != expected {
            return Err(Uncertain);
        }
        let completion = Completion::new(&self.store, &selected, committed, end);
        let authority = completion.authority();
        completion.check()?;
        if !matches!(prepared, Prepared::Rejected)
            && !matches!(self.runtime.complete(completion), Outcome::Verified)
        {
            return Err(Uncertain);
        }
        authority.check()?;
        self.since = now().map_err(|_| Uncertain)?;
        if !matches!(prepared, Prepared::Rejected) {
            self.last_verified = self.since;
        }
        if !committed {
            // The old revision is current again. Its earlier approvals
            // must not cross this intervening runtime generation.
            self.edits.clear();
            return Err(Rejected);
        }
        Ok(())
    }

    fn check_edit(
        &self,
        active: &Document,
        candidate: &Document,
        section: Option<crate::draft::Section>,
    ) -> Result<(), Error> {
        use crate::draft::Section::*;
        match self.runtime.check_edit(active, candidate) {
            Err(UnsupportedPolicy) => Err(match section {
                Some(Listeners) => UnsupportedListeners,
                Some(Nodes | NodeDetails) => UnsupportedNodes,
                Some(Dns | DnsProfiles) => UnsupportedDns,
                Some(Profiles | RouteProfiles | Rules | RuleIds) => UnsupportedRoutes,
                Some(Acls) => UnsupportedAcl,
                None if active.client_vpn != candidate.client_vpn => UnsupportedClientVpn,
                _ => UnsupportedPolicy,
            }),
            result => result,
        }
    }

    fn execute(
        &mut self,
        method: Method,
        scope: Option<Scope>,
        payload: &[u8],
        end: Duration,
    ) -> Result<Reply, Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Cancel {
            edit_id: String,
        }
        let at = now()?;
        if at >= end {
            return Err(Error::Unavailable);
        }
        self.prune(at);
        if method == Method::Cancel {
            let id = scope.ok_or(Denied)?;
            let cancel: Cancel = decode(payload)?;
            if !self
                .edits
                .get(&id)
                .is_some_and(|r| r.draft.matches(&cancel.edit_id))
            {
                return Err(ExpiredEdit);
            }
            self.edits.remove(&id);
            return Ok(Reply::Cancelled {});
        }
        self.store.check_confirmed().map_err(|_| Uncertain)?;
        let d = self.store.load().map_err(|_| Uncertain)?;
        match method {
            Method::Propose | Method::Proposal | Method::Approve | Method::Discard => {
                let owner = scope.ok_or(Denied)?;
                let next = match self.store.first_revision() {
                    Ok(generation) => generation,
                    Err(StoreError::Conflict) => {
                        self.commissioning.clear();
                        self.proposals.clear();
                        return Err(Conflict);
                    }
                    Err(_) => return Err(Uncertain),
                };
                self.proposals.request(method, owner, payload, end, next)
            }
            Method::Migration => {
                let _: Empty = decode(payload)?;
                Ok(Reply::Migration(self.migration.read(d.revision)))
            }
            Method::Recovery => {
                let _: Empty = decode(payload)?;
                Ok(Reply::Recovery(self.recovery_status(&d)?))
            }
            Method::Reconnect => self.reconnect(&d, scope, payload, end),
            Method::Resolver => {
                let _: Empty = decode(payload)?;
                Ok(Reply::Resolver(self.resolver.read(&d)))
            }
            Method::SetupReview
            | Method::SetupPoll
            | Method::SetupCancel
            | Method::SetupConfirm
            | Method::SetupFinish => {
                let owner = scope.ok_or(Denied)?;
                if !self.setup_available(d.revision) {
                    self.commissioning.clear();
                    return Err(Conflict);
                }
                if matches!(method, Method::SetupConfirm | Method::SetupFinish) {
                    let store = &self.store;
                    self.commissioning.confirm_request(
                        method,
                        owner,
                        payload,
                        end,
                        |expected, grant, expires| {
                            store.check_confirmed().map_err(|_| Conflict)?;
                            if !matches!(store.first_revision(), Ok(1)) {
                                return Err(Conflict);
                            }
                            self.setup.invalidate();
                            crate::rescue::startup::plan::stage(expected, grant, expires)
                                .map_err(|_| Error::Unavailable)
                        },
                    )
                } else {
                    self.commissioning.request(method, owner, payload, end)
                }
            }
            Method::Setup => self.setup_status(payload, d.revision),
            Method::Site => {
                let _: Empty = decode(payload)?;
                Ok(Reply::Site(self.site.read(&d)))
            }
            Method::Jobs => Ok(Reply::Jobs(self.runner.page(&d, payload)?)),
            Method::Catalog => Ok(Reply::Catalog(crate::draft::Catalog::read(&d, payload)?)),
            Method::Status => {
                let _: Empty = decode(payload)?;
                let obs = if self.runtime.ready(&d) {
                    self.runtime.observe(&d)
                } else {
                    None
                };
                self.store.check_activation(None).map_err(|_| Uncertain)?;
                let end = now()?;
                let runtime = obs.and_then(|o| o.fresh(d.revision, self.since, end));
                if runtime.is_some() {
                    self.last_verified = end;
                }
                let grant = runtime
                    .filter(|_| {
                        d.kill_switch && (!d.subscriptions.is_empty() || self.runner.tracking())
                    })
                    .and_then(|_| self.runtime.feed_checks());
                if let Some(promotion) = self.runner.observe(&mut self.store, &d, grant) {
                    self.promote(&d, promotion)?;
                    // The original observation may no longer be current.
                    return Err(Busy);
                }
                Ok(Reply::Status {
                    revision: d.revision.to_string(),
                    policy: Policy {
                        client_vpn: d.client_vpn,
                        router_vpn: d.router_vpn,
                        kill_switch: d.kill_switch,
                    },
                    blocker: runtime.is_none().then(|| self.runtime.blocker()),
                    runtime,
                })
            }
            Method::Review => {
                let id = scope.ok_or(Denied)?;
                self.edits.remove(&id);
                if self.edits.len() >= CAPACITY {
                    return Err(Busy);
                }
                let mut draft = Draft::default();
                let (review, preview) = draft.review_candidate(&d, payload)?;
                let review = review.clone();
                self.check_edit(&d, &preview, draft.section())?;
                self.edits.insert(
                    id,
                    Entry {
                        draft,
                        expires: at + REVIEW,
                        source: source(&d)?,
                    },
                );
                Ok(Reply::Review(review))
            }
            Method::Submit => {
                if self
                    .store
                    .schedule()
                    .map_err(|_| Error::Unavailable)?
                    .pending()
                    .is_some_and(|p| p.activating)
                {
                    return Err(Busy);
                }
                let id = scope.ok_or(Denied)?;
                if self
                    .edits
                    .get(&id)
                    .is_some_and(|r| r.draft.superseded(payload))
                {
                    return Err(ExpiredEdit);
                }
                let mut edit = self.edits.remove(&id).ok_or(ExpiredEdit)?;
                let section = edit.draft.section();
                let mut candidate = edit.draft.prepare(&d, payload)?;
                if edit.source != source(&d)? {
                    return Err(Conflict);
                }
                if !self.runtime.ready(&d) {
                    return Err(Error::Unavailable);
                }
                // The runtime boundary may take time. Revalidate the complete
                // private source and selection before the first durable write.
                self.store.check_confirmed().map_err(|_| Uncertain)?;
                let expected = self
                    .store
                    .refresh_next(&d)
                    .map_err(|_| Uncertain)?
                    .ok_or(Rejected)?;
                candidate.revision = expected;
                self.check_edit(&d, &candidate, section)?;
                if !self.runtime.supports(&d, &candidate) {
                    return Err(Rejected);
                }
                let digest = source(&candidate)?;
                let deadline = edit.expires.min(end);
                self.runner.pause();
                let revision = self
                    .store
                    .stage_reviewed(candidate, d.revision, || now().is_ok_and(|t| t < deadline))
                    .map_err(|e| match e {
                        StoreError::Conflict => ExpiredEdit,
                        StoreError::Invalid | StoreError::TooLarge => Rejected,
                        _ => Uncertain,
                    })?;
                // The selected generation is changing. Never retain another
                // editor's source material across activation or rollback.
                self.edits.retain(|_, entry| !entry.draft.has_private());
                self.activate(&d, edit.source, revision, digest, deadline, |_| Ok(()))?;
                Ok(Reply::Submitted {
                    revision: revision.to_string(),
                })
            }
            Method::Cancel
            | Method::Events
            | Method::TrialReady
            | Method::TrialStart
            | Method::TrialPoll
            | Method::TrialFinish
            | Method::TrialCancel => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_or_replaced_factory_authority_allows_diagnostics_only() {
        use std::{fs, io::Write, os::unix::fs::OpenOptionsExt};
        let path =
            std::env::temp_dir().join(format!("minos-invalid-origin-{}", std::process::id()));
        let open = || Store::open_for_test(&path).unwrap();
        let write = |bytes: &[u8]| {
            let name = path.join("replacement");
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&name)
                .unwrap()
                .write_all(bytes)
                .unwrap();
            fs::rename(name, path.join("runtime.json")).unwrap();
        };
        let check = |ctl: &mut Controller, code: &str| {
            let end = now().unwrap() + REVIEW;
            let response = ctl.handle(Method::Status, None, b"{}", end).unwrap();
            assert_eq!(
                serde_json::to_value(response).unwrap(),
                serde_json::json!({"blocker":code})
            );
            assert!(ctl
                .handle(Method::Status, None, br#"{"extra":1}"#, end)
                .is_err());
            assert!(matches!(
                ctl.handle(Method::Events, None, b"{}", end),
                Ok(Reply::Events { .. })
            ));
            for method in [
                Method::Review,
                Method::Submit,
                Method::SetupReview,
                Method::TrialReady,
                Method::Catalog,
                Method::Setup,
                Method::Resolver,
            ] {
                assert!(matches!(
                    ctl.handle(method, Some([1; 32]), b"{}", end),
                    Err(Uncertain)
                ));
            }
        };
        drop(open());
        write(br#"{"private":"must never escape"}"#);
        let mut ctl = Controller::new(open(), Unavailable).unwrap();
        check(&mut ctl, "configuration");
        let valid = format!(
            r#"{{"profile":"static-bridge-v1","xray_sha256":"{}","exclusive":true}}"#,
            "ab".repeat(32)
        );
        write(valid.as_bytes());
        check(&mut ctl, "configuration");
        drop(ctl);
        let mut ctl = Controller::new(open(), Unavailable).unwrap();
        ctl.handle(
            Method::Review,
            Some([1; 32]),
            br#"{"version":1,"base_revision":"0","patch":{"router_vpn":true}}"#,
            now().unwrap() + REVIEW,
        )
        .unwrap();
        assert_eq!(ctl.edits.len(), 1);
        write(valid.as_bytes());
        check(&mut ctl, "ownership");
        assert!(ctl.edits.is_empty());
        drop(ctl);
        let store = open();
        fs::remove_file(path.join("runtime.json")).unwrap();
        check(
            &mut Controller::new(store, Unavailable).unwrap(),
            "ownership",
        );
        let mut ctl = Controller::new(open(), Unavailable).unwrap();
        write(valid.as_bytes());
        check(&mut ctl, "ownership");
        fs::remove_file(path.join("runtime.json")).unwrap();
        check(&mut ctl, "ownership");
        drop(ctl);
        fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn activation_blocker_is_an_enum_and_never_grants_a_runtime() {
        let path = std::env::temp_dir().join(format!("minos-blocker-{}", std::process::id()));
        for (blocker, code) in [
            (ActivationBlocker::NotCommissioned, "not_commissioned"),
            (ActivationBlocker::Resolver, "resolver"),
            (ActivationBlocker::Ownership, "ownership"),
        ] {
            let mut ctl =
                Controller::new(Store::open_for_test(&path).unwrap(), Blocked(blocker)).unwrap();
            let reply = ctl
                .handle(Method::Status, None, b"{}", now().unwrap() + REVIEW)
                .unwrap();
            let mut wire = serde_json::to_value(reply).unwrap();
            assert_eq!(wire["blocker"], code);
            assert!(wire["runtime"].is_null());
            wire["blocker"] = "private details".into();
            assert!(serde_json::from_value::<Reply>(wire).is_err());
        }
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn suspend_expires_edits_and_observation() {
        let start = Duration::from_secs(10);
        let mut obs = Observation::now(7, None, Some(Route::Direct), None).unwrap();
        obs.at = start;
        assert!(obs.fresh(7, Duration::ZERO, start).is_some());
        assert!(obs.fresh(6, Duration::ZERO, start).is_none());
        assert!(obs.fresh(7, Duration::ZERO, start + OBSERVATION).is_none());
        assert!(obs.fresh(7, start, start).is_none());
        assert!(obs.fresh(7, Duration::ZERO, Duration::ZERO).is_none());
        let path = std::env::temp_dir().join(format!("minos-service-boot-{}", std::process::id()));
        let mut controller =
            Controller::new(Store::open_for_test(&path).unwrap(), Unavailable).unwrap();
        let at = now().unwrap();
        let id = Some([1; 32]);
        controller
            .handle(
                Method::Review,
                id,
                br#"{"version":1,"base_revision":"0","patch":{"router_vpn":true}}"#,
                at + REVIEW,
            )
            .unwrap();
        assert_eq!(controller.edits.len(), 1);
        let scope = [2; 32];
        let edit = serde_json::json!({"version":1,"base_revision":"0","patch":{"row":{
            "section":"feeds","op":"insert","id":"feed","index":0,"value":{"id":"feed","kind":"feed"}
        }},"private":{"url":"https://hidden.example/marker"}});
        controller
            .handle(
                Method::Review,
                Some(scope),
                edit.to_string().as_bytes(),
                at + REVIEW,
            )
            .unwrap();
        assert!(controller.edits[&scope].draft.has_private());
        // Advance the boot-relative observation beyond expiry without touching any clock.
        controller.prune(at + REVIEW + Duration::from_secs(1));
        assert!(controller.edits.is_empty());
        drop(controller);
        std::fs::remove_dir_all(path).unwrap();
    }
}
