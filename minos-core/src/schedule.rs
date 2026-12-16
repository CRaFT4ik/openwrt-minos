//! Pure router-local scheduling. No implicit clock or timezone lookup.
mod calendar;
pub use calendar::{Calendar, Clock, Occurrence, Window, Zone};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    Clock,
    Zone,
    Schedule,
    Range,
}
