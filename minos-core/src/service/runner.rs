//! One page contains only public feed IDs and bounded scheduling evidence.
use super::{decode, now, Document, Error};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    revision: String,
    jobs: Vec<Row>,
    more: bool,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Row {
    index: usize,
    id: String,
    enabled: bool,
    state: State,
    last_attempt: Option<i64>,
    next: Option<i64>,
}
#[derive(Clone, Copy, Debug, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Idle,
    Blocked,
    Checking,
    Changed,
    Unchanged,
    Failed,
    Backoff,
    Abandoned,
    Conflict,
}
const PAGE: usize = 32;
impl Page {
    pub(super) fn valid(&self) -> bool {
        self.revision
            .parse::<u64>()
            .is_ok_and(|v| v.to_string() == self.revision)
            && self.jobs.len() <= PAGE
            && (!self.more || self.jobs.len() == PAGE)
            && self.jobs.iter().all(|r| {
                r.index < 128
                    && !r.id.is_empty()
                    && r.id.len() <= 64
                    && r.id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
            })
            && self
                .jobs
                .windows(2)
                .all(|pair| pair[0].index + 1 == pair[1].index)
    }
}
#[derive(Default)]
pub(super) struct Runner {
    sample: Option<(u64, Duration, Vec<Row>)>,
}
impl Runner {
    pub(super) fn page(&self, doc: &Document, payload: &[u8]) -> Result<Page, Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Query {
            offset: usize,
        }
        let Query { offset } = decode(payload)?;
        if offset > doc.subscriptions.len() {
            return Err(Error::Malformed);
        }
        let at = now()?;
        let rows = self.sample.as_ref().filter(|(rev, stamp, _)| {
            *rev == doc.revision && at.saturating_sub(*stamp) < Duration::from_secs(10)
        });
        let jobs = doc
            .subscriptions
            .iter()
            .enumerate()
            .skip(offset)
            .take(PAGE)
            .map(|(index, s)| {
                rows.and_then(|(_, _, rows)| rows.get(index))
                    .filter(|r| r.id == s.id)
                    .cloned()
                    .unwrap_or_else(|| Row {
                        index,
                        id: s.id.clone(),
                        enabled: s.schedule.check,
                        state: if s.schedule.check {
                            State::Blocked
                        } else {
                            State::Idle
                        },
                        last_attempt: None,
                        next: None,
                    })
            })
            .collect();
        Ok(Page {
            revision: doc.revision.to_string(),
            jobs,
            more: offset + PAGE < doc.subscriptions.len(),
        })
    }
}
