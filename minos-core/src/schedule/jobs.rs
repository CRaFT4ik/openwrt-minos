use super::Error;
use crate::model::{Component, Document, NodeSettings, Route, Schedule};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub(super) type Key = [u8; 32];

/// Indexes only have meaning in the exact snapshot that issued them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    Subscription(usize),
    Update(Component),
}

pub(super) struct Job<'a> {
    pub target: Target,
    pub config: Key,
    pub schedule: &'a Schedule,
    pub blocked: bool,
}

/// Build once per authoritative immutable confirmed document. Polling
/// never serializes the private graph or hashes credentials again.
pub struct Jobs<'a> {
    pub(super) revision: u64,
    pub(super) snapshot: Key,
    pub(super) rows: BTreeMap<Key, Job<'a>>,
}

fn start_hash(domain: &[u8]) -> Sha256 {
    let mut digest = Sha256::new();
    digest.update(b"minos/schedule/v1/");
    digest.update(domain);
    digest.update([0]);
    digest
}

pub(super) fn raw_snapshot(bytes: &[u8]) -> Key {
    start_hash(b"document")
        .chain_update(bytes)
        .finalize()
        .into()
}

fn hash(domain: &[u8], value: &impl serde::Serialize) -> Result<Key, Error> {
    let mut digest = start_hash(domain);
    serde_json::to_writer(&mut digest, value).map_err(|_| Error::Document)?;
    Ok(digest.finalize().into())
}

impl<'a> Jobs<'a> {
    /// Further restrict this poll to the commissioned check-only feeds.
    /// No new route or update component can be granted here.
    pub(crate) fn restrict_feeds(&mut self, eligible: impl Fn(usize) -> bool) {
        for job in self.rows.values_mut() {
            job.blocked |= !matches!(job.target, Target::Subscription(i) if eligible(i));
        }
    }

    pub fn new(source: &'a Document) -> Result<Self, Error> {
        source.validate().map_err(|_| Error::Document)?;
        let private = crate::private::value(source).map_err(|_| Error::Document)?;
        let snapshot = hash(b"document", &private)?;
        let mut rows = BTreeMap::new();
        let mut add = |key, target, schedule: &'a Schedule, raw: &serde_json::Value| {
            let (blocked, node) = match &schedule.route {
                Route::Direct => (false, None),
                Route::Node(id) => {
                    let (i, node) = source
                        .nodes
                        .iter()
                        .enumerate()
                        .find(|(_, n)| n.id == *id)
                        .ok_or(Error::Document)?;
                    (
                        matches!(node.settings, NodeSettings::Shunt { .. }),
                        Some(&private["nodes"][i]),
                    )
                }
                _ => (true, None),
            };
            let config = hash(b"configuration", &(raw, node))?;
            if rows
                .insert(
                    key,
                    Job {
                        target,
                        config,
                        schedule,
                        blocked,
                    },
                )
                .is_some()
            {
                return Err(Error::Document);
            }
            Ok(())
        };
        for (i, s) in source.subscriptions.iter().enumerate() {
            add(
                hash(b"subscription", &s.id)?,
                Target::Subscription(i),
                &s.schedule,
                &private["subscriptions"][i],
            )?;
        }
        for (i, u) in source.updates.iter().enumerate() {
            add(
                hash(b"component", &u.component)?,
                Target::Update(u.component),
                &u.schedule,
                &private["updates"][i],
            )?;
        }
        Ok(Self {
            revision: source.revision,
            snapshot,
            rows,
        })
    }
}
