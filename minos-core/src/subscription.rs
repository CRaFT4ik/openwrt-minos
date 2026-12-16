use crate::model::{Subscription, Vision};

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Conflict,
    Denied,
    Preflight,
    Storage,
}
pub struct Feed {
    nodes: Vec<Vision>,
}
impl Feed {
    pub fn len(&self) -> usize {
        self.nodes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}
impl std::fmt::Debug for Feed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Feed([redacted])")
    }
}
mod filter;
mod parse;
pub(crate) use parse::manual_link;
/// Parse one complete response in memory. The caller must enforce transfer
/// completeness and authenticate the source. Never apply partial results.
pub fn parse(subscription: &Subscription, body: &[u8]) -> Result<Feed, Error> {
    parse::feed(subscription, body).ok_or(Error::Invalid)
}
mod refresh;
#[cfg(target_os = "linux")]
pub(crate) use refresh::valid_node_ids;
#[cfg(all(target_os = "linux", any(test, debug_assertions)))]
pub use refresh::Approval;
#[cfg(all(target_os = "linux", not(any(test, debug_assertions))))]
pub(crate) use refresh::Approval;
pub use refresh::{preview, Changes, Refresh};

#[cfg(target_os = "linux")]
pub(crate) use refresh::{Offer, Report};

/// Only complete, authenticated feed responses enter this comparison.
/// A proposal carries no capability to stage or approve a revision.
#[cfg(all(target_os = "linux", feature = "isolated-rescue"))]
pub(crate) fn compare(
    source: &crate::model::Document,
    index: usize,
    body: &[u8],
    next: Option<u64>,
) -> Report {
    use crate::schedule::Outcome;
    let feed = &source.subscriptions[index];
    match refresh::reconcile(source, &feed.id, body, next) {
        Ok(proposal) => proposal.report(index),
        Err(_) if parse(feed, body).is_err() => Outcome::Permanent.into(),
        Err(_) => Outcome::Conflict.into(),
    }
}
