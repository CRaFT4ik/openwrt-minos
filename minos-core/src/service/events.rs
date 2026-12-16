//! Controller-local history. No formatting of user or runtime input.
use super::{Facts, Protection, Route};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) const LIMIT: usize = 24;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    Started,
    Applied,
    Rejected,
    Uncertain,
    ClientVpn,
    ClientDirect,
    ClientBlocked,
    ClientError,
    RouterVpn,
    RouterDirect,
    RouterBlocked,
    RouterError,
    ProtectionActive,
    ProtectionOff,
    ProtectionError,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub at: u64,
    pub code: Code,
}

pub(super) struct Journal {
    items: VecDeque<Event>,
    previous: Option<Facts>,
}
impl Journal {
    pub(super) fn new() -> Self {
        let mut history = Self {
            items: VecDeque::with_capacity(LIMIT),
            previous: None,
        };
        history.record(Code::Started);
        history
    }
    fn push(&mut self, event: Event) {
        if self.items.len() == LIMIT {
            self.items.pop_back();
        }
        self.items.push_front(event);
    }
    pub(super) fn record(&mut self, code: Code) {
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |t| t.as_secs());
        self.push(Event { at, code });
    }
    pub(super) fn snapshot(&self) -> Vec<Event> {
        self.items.iter().copied().collect()
    }
    pub(super) fn observe(&mut self, sample: Option<Facts>) {
        let new = sample.unwrap_or_default();
        let previous = self.previous.replace(new);
        if previous == Some(new) {
            return;
        }
        let old = previous.unwrap_or_default();
        let mut missing = new == Facts::default();
        if old.client_vpn != new.client_vpn {
            if let Some(route) = new.client_vpn {
                self.record(match route {
                    Route::Vpn => Code::ClientVpn,
                    Route::Direct => Code::ClientDirect,
                    Route::Blocked => Code::ClientBlocked,
                    Route::Error => Code::ClientError,
                });
            } else {
                missing = true;
            }
        }
        if old.router_vpn != new.router_vpn {
            if let Some(route) = new.router_vpn {
                self.record(match route {
                    Route::Vpn => Code::RouterVpn,
                    Route::Direct => Code::RouterDirect,
                    Route::Blocked => Code::RouterBlocked,
                    Route::Error => Code::RouterError,
                });
            } else {
                missing = true;
            }
        }
        if old.kill_switch != new.kill_switch {
            if let Some(protection) = new.kill_switch {
                self.record(match protection {
                    Protection::Active => Code::ProtectionActive,
                    Protection::Off => Code::ProtectionOff,
                    Protection::Error => Code::ProtectionError,
                });
            } else {
                missing = true;
            }
        }
        if missing {
            self.record(Code::Unavailable);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_newest_first_even_if_time_reverses() {
        let mut history = Journal::new();
        for n in 0..50 {
            history.push(Event {
                at: 50 - n,
                code: Code::Applied,
            });
        }
        let items = history.snapshot();
        assert_eq!(items.len(), 24);
        assert_eq!(items[0].at, 1);
        assert_eq!(items[23].at, 24);
    }
}
