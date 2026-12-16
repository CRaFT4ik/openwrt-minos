//! Router-local scheduling. Scheduler models decisions only. Use Store::schedule
//! for crash-safe admission. No implicit clock or timezone lookup.
mod calendar;
pub use calendar::{Calendar, Clock, Occurrence, Window, Zone};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    Clock,
    Zone,
    Schedule,
    Range,
    Document,
    Stale,
    Denied,
    Storage,
}

#[cfg(target_os = "linux")]
mod jobs;
#[cfg(target_os = "linux")]
mod state;
#[cfg(target_os = "linux")]
pub use jobs::{Jobs, Target};
#[cfg(target_os = "linux")]
pub use state::{
    Claim, Durable, Outcome, Pending, Permit, Phase, Recovery, Scheduler, Status, Tick,
};
